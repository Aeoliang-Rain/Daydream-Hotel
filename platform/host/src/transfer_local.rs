//! Native confirmations and file pickers. Renderer input is never a file name,
//! shell argument, host key, private key, ticket or destination path.
use super::*;
use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
use windows::{
    Win32::{
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, GetDiskFreeSpaceExW, GetDriveTypeW, GetVolumePathNameW,
        },
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize,
        },
        UI::{
            Shell::{
                FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR,
                FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog,
                SIGDN_FILESYSPATH,
            },
            WindowsAndMessaging::{IDOK, MB_DEFBUTTON2, MB_ICONQUESTION, MB_OKCANCEL, MessageBoxW},
        },
    },
    core::{HSTRING, PCWSTR, w},
};

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
pub(super) fn choose(title: &str, folder: bool) -> Result<PathBuf> {
    // Called on a dedicated, fresh thread. No COM object is sent across it.
    let path = unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|_| IO)?;
        let _apartment = Apartment;
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).map_err(|_| IO)?;
        let mut options =
            FOS_DONTADDTORECENT | FOS_NOCHANGEDIR | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST;
        options |= if folder {
            FOS_PICKFOLDERS
        } else {
            FOS_FILEMUSTEXIST
        };
        dialog.SetOptions(options).map_err(|_| IO)?;
        dialog.SetTitle(&HSTRING::from(title)).map_err(|_| IO)?;
        dialog.Show(None).map_err(|_| CANCELLED)?;
        let item = dialog.GetResult().map_err(|_| IO)?;
        let text = item.GetDisplayName(SIGDN_FILESYSPATH).map_err(|_| IO)?;
        let result = text.to_string();
        CoTaskMemFree(Some(text.0.cast()));
        PathBuf::from(result.map_err(|_| IO)?)
    };
    check_local(&path)?;
    ensure(meta(&path)?.is_dir() == folder, IO)?;
    Ok(path)
}
pub(super) fn confirm(text: &str) -> Result<()> {
    let accepted = unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(text),
            w!("白日梦酒店后台 · 异机备份与接管"),
            MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2,
        ) == IDOK
    };
    ensure(accepted, CANCELLED)
}
pub(super) fn meta(path: &Path) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path).map_err(|_| IO)?;
    ensure(
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
        IO,
    )?;
    Ok(m)
}
fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain([0]).collect()
}
pub(super) fn check_local(p: &Path) -> Result<()> {
    use std::path::{Component, Prefix};
    ensure(
        p.is_absolute()
            && matches!(p.components().next(),Some(Component::Prefix(disk)) if matches!(disk.kind(),Prefix::Disk(_))),
        IO,
    )?;
    for dir in p.ancestors() {
        meta(dir)?;
    }
    let root = wide(p);
    let mut volume = [0; 32768];
    // All strings are null-terminated and stay alive across the Win32 calls.
    let kind = unsafe {
        GetVolumePathNameW(PCWSTR(root.as_ptr()), &mut volume).map_err(|_| IO)?;
        GetDriveTypeW(PCWSTR(volume.as_ptr()))
    };
    ensure(matches!(kind, 2 | 3), "LOCAL_DISK_REQUIRED")
}
pub(super) fn free(p: &Path) -> Result<u64> {
    let mut bytes = 0;
    let root = wide(p);
    unsafe {
        GetDiskFreeSpaceExW(PCWSTR(root.as_ptr()), Some(&mut bytes), None, None).map_err(|_| IO)?;
    }
    Ok(bytes)
}
pub(super) fn vault() -> Result<PathBuf> {
    let path = crate::preferences::root()
        .map_err(|_| IO)?
        .join("migration-v1")
        .join(crate::preferences::channel().map_err(|_| IO)?);
    fs::create_dir_all(&path).map_err(|_| IO)?;
    check_local(&path)?;
    Ok(path)
}
pub(super) fn save(p: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = fs::File::create_new(p).map_err(|_| IO)?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|_| IO)
}
pub(super) fn read(p: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let m = meta(p)?;
    ensure(m.is_file() && m.len() <= limit as u64, IO)?;
    let mut bytes = vec![];
    fs::File::open(p)
        .map_err(|_| IO)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| IO)?;
    ensure(bytes.len() as u64 == m.len(), IO)?;
    Ok(bytes)
}
pub(super) fn device() -> Result<Ed25519KeyPair> {
    let dir = vault()?;
    let path = dir.join("identity");
    let label = format!(
        "daydream.transfer.device.1.{}",
        crate::preferences::channel().map_err(|_| IO)?
    );
    if !path.try_exists().map_err(|_| IO)? {
        let private =
            Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).map_err(|_| IO)?;
        let sealed = crate::custody::protect(&label, true, private.as_ref()).map_err(|_| IO)?;
        let tmp = dir.join(Uuid::new_v4().to_string());
        save(&tmp, &sealed)?;
        // MoveFile fails if a parallel first-run already published its key.
        let result = unsafe {
            windows::Win32::Storage::FileSystem::MoveFileW(
                &HSTRING::from(tmp.as_os_str()),
                &HSTRING::from(path.as_os_str()),
            )
        };
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
    }
    let private = crate::custody::protect(&label, false, &read(&path, 8192)?).map_err(|_| IO)?;
    Ed25519KeyPair::from_pkcs8(&private).map_err(|_| IO)
}
pub(super) fn verify_block(dir: &Path, id: &str, n: usize) -> Result<Vec<u8>> {
    let data = read(&dir.join(id), n)?;
    ensure(data.len() == n && hash(&data) == id, BAD)?;
    Ok(data)
}
pub(super) fn catalog(path: &Path, authority: &[u8]) -> Result<(Index, Vec<u8>)> {
    check_local(path)?;
    ensure(meta(&path.join("blocks"))?.is_dir(), IO)?;
    let raw = read(&path.join("index.json"), INDEX_LIMIT)?;
    Ok((Index::parse(&raw, authority)?, raw))
}
pub(super) fn history(root: &Path, authority: &[u8], instance: &str) -> Result<Vec<Value>> {
    check_local(root)?;
    let mut entries = Vec::new();
    for f in fs::read_dir(root).map_err(|_| IO)? {
        let entry = f.map_err(|_| IO)?;
        let id = entry.file_name().into_string().unwrap_or_default();
        if valid_id(&id)
            && let Ok((i, raw)) = catalog(&entry.path(), authority)
            && i.package == id
            && i.instance == instance
        {
            let mut summary = i.summary();
            summary["digest"] = json!(hash(&raw));
            entries.push(summary);
        }
    }
    entries.sort_unstable_by_key(|i| std::cmp::Reverse(i["started"].as_u64().unwrap_or_default()));
    Ok(entries)
}
