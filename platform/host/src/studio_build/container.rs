//! A fresh profile with zero capabilities. One disposable AppContainer SID
//! receives access to one scratch directory. All compiler processes are in
//! the job before their first instruction. The diagnostic file is the only inherited handle.
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Result},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::*,
        Security::{
            Authorization::*,
            Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile},
            *,
        },
        Storage::FileSystem::*,
        System::{JobObjects::*, Threading::*},
    },
    core::{PCWSTR, PWSTR},
};
const PINNED_SDK_SHA256: &str = "a2980db1b712a9786266e1274bf3b50cdc17925e04548571175c627b22c308d6";
const MAX_WORK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_WORK_DEPTH: usize = 32;
const MAX_WORK_ENTRIES: usize = 4096;

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
}

fn open_regular_no_reparse(path: &Path) -> Result<fs::File> {
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_point(&meta) || !meta.is_file() {
        return Err(std::io::Error::other("reparse point rejected"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: valid file handle and initialized output struct.
    unsafe {
        GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)?;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    {
        return Err(std::io::Error::other("reparse point rejected"));
    }
    Ok(file)
}

fn work_dir_size(root: &Path) -> Result<u64> {
    fn walk(dir: &Path, depth: usize, entries: &mut usize, total: &mut u64) -> Result<()> {
        if depth > MAX_WORK_DEPTH {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "work depth limit",
            ));
        }
        for item in fs::read_dir(dir)? {
            let Ok(entry) = item else { continue };
            *entries += 1;
            if *entries > MAX_WORK_ENTRIES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "work entry limit",
                ));
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                walk(&path, depth + 1, entries, total)?;
            } else if meta.is_file() {
                *total = total.saturating_add(meta.len());
                if *total > MAX_WORK_BYTES {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
    let mut entries = 0usize;
    let mut total = 0u64;
    walk(root, 0, &mut entries, &mut total)?;
    Ok(total)
}

fn read_wasm_output(work: &Path) -> std::result::Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let file = open_regular_no_reparse(&work.join("dream.wasm"))
        .map_err(|_| "RUST_ISOLATION".to_owned())?;
    file.take(384 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "RUST_ISOLATION".to_owned())?;
    if !bytes.starts_with(b"\0asm\x01\0\0\0") || bytes.len() > 384 * 1024 {
        return Err("RUST_OUTPUT".into());
    }
    Ok(bytes)
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
struct Sid(PSID, Vec<u16>);
impl Drop for Sid {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeSid(self.0);
            for _ in 0..10 {
                if DeleteAppContainerProfile(PCWSTR(self.1.as_ptr())).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
            eprintln!("Studio container cleanup failed");
        }
    }
}
struct Block(HLOCAL);
impl Drop for Block {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(self.0));
        }
    }
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
struct Attributes(LPPROC_THREAD_ATTRIBUTE_LIST);
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.0) }
    }
}
impl Attributes {
    fn put<T>(&self, kind: u32, data: &T) -> Result<()> {
        unsafe {
            UpdateProcThreadAttribute(
                self.0,
                0,
                kind as usize,
                Some(std::ptr::from_ref(data).cast()),
                std::mem::size_of::<T>(),
                None,
                None,
            )?;
        }
        Ok(())
    }
}
fn sid_text(sid: PSID) -> Result<String> {
    unsafe {
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text)?;
        let _text = Block(HLOCAL(text.0.cast()));
        Ok(String::from_utf16_lossy(text.as_wide()))
    }
}
fn current_user() -> Result<String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = Handle(token);
        let mut data = [0usize; 128];
        let mut required = 0;
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(data.as_mut_ptr().cast()),
            std::mem::size_of_val(&data) as u32,
            &mut required,
        )?;
        sid_text((*(data.as_ptr().cast::<TOKEN_USER>())).User.Sid)
    }
}
fn create(path: &Path, sid: &Sid, writable: bool) -> Result<()> {
    let user = current_user()?;
    let app = sid_text(sid.0)?;
    let access = if writable { "0x1301ff" } else { "0x1200a9" };
    let label = if writable { "S:(ML;OICI;NW;;;LW)" } else { "" };
    let descriptor =
        wide(format!("D:P(A;OICI;FA;;;{user})(A;OICI;{access};;;{app}){label}").as_ref());
    let dir = wide(path.as_os_str());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(descriptor.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let _sd = Block(HLOCAL(sd.0));
        let attr = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            ..Default::default()
        };
        CreateDirectoryW(PCWSTR(dir.as_ptr()), Some(&attr))?;
    }
    Ok(())
}
fn identity() -> Result<Sid> {
    let name = wide(format!("Daydream.Worker.{}", uuid::Uuid::new_v4().simple()).as_ref());
    let label = PCWSTR(name.as_ptr());
    Ok(Sid(
        unsafe { CreateAppContainerProfile(label, label, label, None)? },
        name,
    ))
}
fn execute(root: &Path, work: &Path, tools: &Path, sid: &Sid, stop: &AtomicBool) -> Result<u32> {
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        ..Default::default()
    };
    let stderr = fs::File::create_new(root.join("diagnostic"))?;
    let log = HANDLE(stderr.as_raw_handle());
    let app = tools.join("kit").join("bin").join("rustc.exe");
    let bin = wide(app.as_os_str());
    let cwd = wide(work.as_os_str());
    let mut argv=wide(format!(r#""{}" --sysroot "{kit}" --crate-name dream --crate-type cdylib --edition 2024 --target wasm32-unknown-unknown --extern "daydream_guest={kit}/deps/libdaydream_guest.rlib" -L "dependency={kit}/deps" -Copt-level=z -Cstrip=symbols -Ccodegen-units=1 -Cpanic=abort -Clink-arg=--threads=1 --error-format=json ../lib.rs -o dream.wasm"#,app.display(),kit=tools.join("kit").display()).as_ref());
    let windir = std::env::var("SystemRoot").map_err(|_| std::io::Error::other("system"))?;
    let env=wide(format!("APPDATA={scratch}\0LOCALAPPDATA={scratch}\0PATH={windir}\\System32\0SystemRoot={windir}\0TEMP={scratch}\0TMP={scratch}\0USERPROFILE={scratch}\0WINDIR={windir}\0",scratch=work.display()).as_ref());
    unsafe {
        let job = Handle(CreateJobObjectW(None, PCWSTR::null())?);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.BasicLimitInformation.ActiveProcessLimit = 3;
        limits.JobMemoryLimit = 1024 * 1024 * 1024;
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            std::mem::size_of_val(&limits) as u32,
        )?;
        let mut size = 0;
        let _ = InitializeProcThreadAttributeList(None, 3, None, &mut size);
        let mut memory = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
        let ptr = LPPROC_THREAD_ATTRIBUTE_LIST(memory.as_mut_ptr().cast());
        InitializeProcThreadAttributeList(Some(ptr), 3, None, &mut size)?;
        let list = Attributes(ptr);
        list.put(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps)?;
        list.put(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job.0)?;
        list.put(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &log)?;
        let mut start = STARTUPINFOEXW {
            lpAttributeList: ptr,
            ..Default::default()
        };
        start.StartupInfo.cb = std::mem::size_of_val(&start) as u32;
        start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        start.StartupInfo.hStdError = log;
        start.StartupInfo.hStdOutput = log;
        let mut proc = PROCESS_INFORMATION::default();
        SetHandleInformation(log, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)?;
        CreateProcessW(
            PCWSTR(bin.as_ptr()),
            Some(PWSTR(argv.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            Some(env.as_ptr().cast()),
            PCWSTR(cwd.as_ptr()),
            &start.StartupInfo,
            &mut proc,
        )?;
        let child = Handle(proc.hProcess);
        let _thread = Handle(proc.hThread);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if !stop.load(Ordering::Acquire)
                || Instant::now() > deadline
                || stderr.metadata()?.len() > 4 * 1024 * 1024
                || work_dir_size(work).unwrap_or(MAX_WORK_BYTES + 1) > MAX_WORK_BYTES
            {
                TerminateJobObject(job.0, 1)?;
                let _ = WaitForSingleObject(child.0, 2000);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "cancelled",
                ));
            }
            match WaitForSingleObject(child.0, 50) {
                WAIT_TIMEOUT => continue,
                WAIT_OBJECT_0 => break,
                _ => return Err(std::io::Error::last_os_error()),
            }
        }
        let mut result = 0;
        GetExitCodeProcess(child.0, &mut result)?;
        Ok(result)
    }
}

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn fresh(base: &Path, sid: &Sid) -> Result<Self> {
        if !base.is_absolute() || base.to_string_lossy().starts_with("\\\\") {
            return Err(std::io::Error::other("local volume required"));
        }
        let root = base.join(format!("Daydream.Build.{}", uuid::Uuid::new_v4().simple()));
        // CreateDirectoryW rejects pre-existing objects. Never reuse a user's path.
        create(&root, sid, false)?;
        Ok(Self(root))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for _ in 0..10 {
            if fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        eprintln!("Studio scratch cleanup failed");
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KitManifest {
    sdk: String,
    files: BTreeMap<String, String>,
}

fn allowed_kit_path(name: &str) -> bool {
    if name.contains('\\') || name.contains(':') {
        return false;
    }
    if !(name.starts_with("bin/") || name.starts_with("deps/") || name.starts_with("lib/rustlib/")) {
        return false;
    }
    name.split('/').all(|s| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

fn directory_kit(source: &Path, dest: &Path, live: &AtomicBool) -> Result<()> {
    let corrupt = || std::io::Error::other("invalid toolchain");
    let mut json = Vec::new();
    open_regular_no_reparse(&source.join("kit.json"))?
        .take(65537)
        .read_to_end(&mut json)?;
    if json.len() > 65536 {
        return Err(corrupt());
    }
    if let Some(pinned_kit_sha) = option_env!("DAYDREAM_STUDIO_KIT_SHA256")
        && super::hash(&json) != pinned_kit_sha
    {
        return Err(corrupt());
    }
    let manifest: KitManifest = serde_json::from_slice(&json).map_err(|_| corrupt())?;
    let files = &manifest.files;
    if manifest.sdk != PINNED_SDK_SHA256
        || files.len() > 256
        || !files.contains_key("bin/rustc.exe")
        || !files.contains_key("deps/libdaydream_guest.rlib")
        || !files.contains_key("lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe")
    {
        return Err(corrupt());
    }
    if let Some(pinned_rlib_sha) = option_env!("DAYDREAM_STUDIO_GUEST_RLIB_SHA256")
        && files
            .get("deps/libdaydream_guest.rlib")
            .is_none_or(|h| h != pinned_rlib_sha)
    {
        return Err(corrupt());
    }
    let mut remaining = 700u64 * 1024 * 1024;
    for (name, hash) in files {
        if !live.load(Ordering::Acquire) || !allowed_kit_path(name) || !is_sha256_hex(hash) {
            return Err(corrupt());
        }
        let file = source.join(name);
        let mut input = open_regular_no_reparse(&file)?;
        let meta = input.metadata()?;
        if !meta.is_file() || meta.len() > remaining {
            return Err(corrupt());
        }
        remaining -= meta.len();
        let output = dest.join(name);
        fs::create_dir_all(output.parent().ok_or_else(corrupt)?)?;
        let mut target = fs::File::create_new(&output)?;
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        use std::io::Write;
        let mut buffer = vec![0u8; 256 * 1024];
        let mut n = 0;
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            n += read as u64;
            if n > meta.len() {
                return Err(corrupt());
            }
            ctx.update(&buffer[..read]);
            target.write_all(&buffer[..read])?;
        }
        if n != meta.len() || super::hex(ctx.finish().as_ref()) != *hash {
            return Err(corrupt());
        }
    }
    Ok(())
}
pub(super) fn compile(
    kit: &Path,
    lib: &str,
    bindings: Option<&str>,
    live: &AtomicBool,
) -> std::result::Result<Vec<u8>, String> {
    let setup = |_: std::io::Error| "RUST_ISOLATION".to_owned();
    let sid = identity().map_err(setup)?;
    let stage = Scratch::fresh(&std::env::temp_dir(), &sid).map_err(setup)?;
    let root = &stage.0;
    let work = root.join("work");
    create(&work, &sid, true).map_err(setup)?;
    fs::write(root.join("lib.rs"), lib).map_err(setup)?;
    if let Some(s) = bindings {
        fs::write(root.join("bindings.rs"), s).map_err(setup)?
    }
    // rust-lld on Windows needs to query the long name of every parent. Put
    // only the verified toolchain here. Never change permissions on ancestors.
    let common = std::env::var_os("ProgramData").ok_or("RUST_ISOLATION")?;
    let tools = Scratch::fresh(Path::new(&common), &sid).map_err(setup)?;
    directory_kit(kit, &tools.0.join("kit"), live).map_err(|_| "RUST_KIT")?;
    if !live.load(Ordering::Acquire) {
        return Err("CANCELLED".into());
    }
    let code = execute(root, &work, &tools.0, &sid, live).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            "RUST_TIMEOUT"
        } else {
            "RUST_ISOLATION"
        }
    })?;
    if code != 0 {
        let mut buf = Vec::new();
        fs::File::open(root.join("diagnostic"))
            .map_err(setup)?
            .take(65536)
            .read_to_end(&mut buf)
            .map_err(setup)?;
        for line in buf.split(|&v| v == b'\n') {
            if let Ok(reply) = serde_json::from_slice::<serde_json::Value>(line)
                && let Some(code) = reply["code"]["code"].as_str()
                && code.starts_with('E')
                && code.len() == 5
                && code[1..].bytes().all(|b| b.is_ascii_digit())
            {
                return Err(code.to_owned());
            }
        }
        return Err("RUST_FAILED".into());
    }
    read_wasm_output(&work)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_sdk_matches_windows_kit_source() {
        let sdk = include_str!("../../../sdk-rust/src/lib.rs").replace("\r\n", "\n");
        assert_eq!(super::super::hash(sdk.as_bytes()), PINNED_SDK_SHA256);
    }

    #[test]
    fn recursive_work_quota_counts_nested_subdirs_and_read_wasm_rejects_non_regular() {
        let root = std::env::temp_dir().join(format!("ddh-sec42-work-{}", uuid::Uuid::new_v4()));
        let sub = root.join("sub").join("nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join("top.bin"), vec![0u8; 1024]).unwrap();
        fs::write(sub.join("deep.bin"), vec![0u8; 4096]).unwrap();
        assert_eq!(work_dir_size(&root).unwrap(), 5120);

        // Regular dream.wasm passes; directory or invalid header fails.
        fs::write(root.join("dream.wasm"), b"\0asm\x01\0\0\0").unwrap();
        assert_eq!(read_wasm_output(&root).unwrap(), b"\0asm\x01\0\0\0");
        fs::remove_file(root.join("dream.wasm")).unwrap();
        fs::create_dir(root.join("dream.wasm")).unwrap();
        assert_eq!(read_wasm_output(&root).unwrap_err(), "RUST_ISOLATION");
        fs::remove_dir(root.join("dream.wasm")).unwrap();

        // Reparse point (directory junction on Windows requires no elevated privilege!)
        // is skipped by work_dir_size and rejected if placed at dream.wasm.
        let external =
            std::env::temp_dir().join(format!("ddh-sec42-ext-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&external).unwrap();
        fs::write(external.join("big.bin"), vec![0u8; 16384]).unwrap();
        let junction = root.join("junc");
        let _ = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &external.to_string_lossy(),
            ])
            .output();
        if junction.exists() {
            assert_eq!(
                work_dir_size(&root).unwrap(),
                5120,
                "reparse junction must be skipped by recursive quota scan"
            );
            let _ = fs::remove_dir(&junction);
        }
        let _ = fs::remove_dir_all(&external);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn directory_kit_validates_schema_hashes_and_paths_strictly() {
        let src = std::env::temp_dir().join(format!("ddh-sec42-kit-src-{}", uuid::Uuid::new_v4()));
        let dst = std::env::temp_dir().join(format!("ddh-sec42-kit-dst-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(src.join("deps")).unwrap();
        fs::create_dir_all(src.join("lib/rustlib/x86_64-pc-windows-msvc/bin")).unwrap();
        let b1 = b"rustc-placeholder";
        let b2 = b"guest-rlib-placeholder";
        let b3 = b"lld-placeholder";
        fs::write(src.join("bin/rustc.exe"), b1).unwrap();
        fs::write(src.join("deps/libdaydream_guest.rlib"), b2).unwrap();
        fs::write(
            src.join("lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe"),
            b3,
        )
        .unwrap();
        let live = AtomicBool::new(true);

        // 1. Unknown top-level field rejected.
        let bad_extra = serde_json::json!({
            "sdk": PINNED_SDK_SHA256,
            "extra": true,
            "files": {
                "bin/rustc.exe": super::super::hash(b1),
                "deps/libdaydream_guest.rlib": super::super::hash(b2),
                "lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe": super::super::hash(b3),
            }
        });
        fs::write(src.join("kit.json"), bad_extra.to_string()).unwrap();
        assert!(directory_kit(&src, &dst, &live).is_err());

        // 2. Non-hex hash rejected.
        let bad_hash = serde_json::json!({
            "sdk": PINNED_SDK_SHA256,
            "files": {
                "bin/rustc.exe": "not-a-sha256",
                "deps/libdaydream_guest.rlib": super::super::hash(b2),
                "lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe": super::super::hash(b3),
            }
        });
        fs::write(src.join("kit.json"), bad_hash.to_string()).unwrap();
        assert!(directory_kit(&src, &dst, &live).is_err());

        // 3. Disallowed prefix rejected.
        fs::write(src.join("evil.txt"), b"x").unwrap();
        let bad_prefix = serde_json::json!({
            "sdk": PINNED_SDK_SHA256,
            "files": {
                "bin/rustc.exe": super::super::hash(b1),
                "deps/libdaydream_guest.rlib": super::super::hash(b2),
                "lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe": super::super::hash(b3),
                "evil.txt": super::super::hash(b"x"),
            }
        });
        fs::write(src.join("kit.json"), bad_prefix.to_string()).unwrap();
        assert!(directory_kit(&src, &dst, &live).is_err());

        // 4. Valid manifest succeeds, then mutated file without matching hash fails.
        let good = serde_json::json!({
            "sdk": PINNED_SDK_SHA256,
            "files": {
                "bin/rustc.exe": super::super::hash(b1),
                "deps/libdaydream_guest.rlib": super::super::hash(b2),
                "lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe": super::super::hash(b3),
            }
        });
        fs::write(src.join("kit.json"), good.to_string()).unwrap();
        let dst_good =
            std::env::temp_dir().join(format!("ddh-sec42-kit-good-{}", uuid::Uuid::new_v4()));
        directory_kit(&src, &dst_good, &live).unwrap();
        fs::write(src.join("deps/libdaydream_guest.rlib"), b"tampered-rlib").unwrap();
        let dst2 = std::env::temp_dir().join(format!("ddh-sec42-kit-dst2-{}", uuid::Uuid::new_v4()));
        assert!(directory_kit(&src, &dst2, &live).is_err());

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_dir_all(&dst_good);
        let _ = fs::remove_dir_all(&dst2);
    }
    #[test]
    fn cancel_live_compiler() {
        let Some(path) = std::env::var_os("TEST_STUDIO_KIT") else {
            return;
        };
        let sid = identity().unwrap();
        let live = std::sync::Arc::new(AtomicBool::new(true));
        let stage = Scratch::fresh(&std::env::temp_dir(), &sid).unwrap();
        let tools =
            Scratch::fresh(Path::new(&std::env::var_os("ProgramData").unwrap()), &sid).unwrap();
        let work = stage.0.join("work");
        create(&work, &sid, true).unwrap();
        fs::write(
            stage.0.join("lib.rs"),
            include_bytes!("../../../fixtures/programs/notes/local/src/lib.rs"),
        )
        .unwrap();
        directory_kit(Path::new(&path), &tools.0.join("kit"), &live).unwrap();
        let flag = live.clone();
        let stop = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(12));
            flag.store(false, Ordering::Release);
        });
        let result = execute(&stage.0, &work, &tools.0, &sid, &live);
        stop.join().unwrap();
        let (one, two) = (stage.0.clone(), tools.0.clone());
        drop(stage);
        drop(tools);
        drop(sid);
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(!one.exists() && !two.exists());
    }
}
