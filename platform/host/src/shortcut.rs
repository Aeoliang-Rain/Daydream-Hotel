//! Windows shortcuts carry only a dream UUID and a non-secret account
//! selector. A signaled event can only focus a currently authorized surface.
use ring::digest::{SHA256, digest};
use std::{
    collections::HashMap,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, WAIT_OBJECT_0},
        Storage::FileSystem::MoveFileW,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoTaskMemFree, CoUninitialize, IPersistFile,
            },
            Threading::{
                CreateEventW, EVENT_MODIFY_STATE, OpenEventW, SetEvent, WaitForSingleObject,
            },
        },
        UI::{
            Shell::{
                FOLDERID_Desktop, IShellLinkW, KF_FLAG_DEFAULT, SHGetKnownFolderPath, ShellLink,
            },
            WindowsAndMessaging::{IDOK, MB_DEFBUTTON2, MB_ICONQUESTION, MB_OKCANCEL, MessageBoxW},
        },
    },
    core::{HSTRING, Interface, Result as WinResult, w},
};

pub(super) fn tag(instance: &str, traveler: Uuid) -> String {
    let data = format!(r#"["{instance}","{traveler}"]"#);
    digest(&SHA256, data.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn event_name(target: &str) -> HSTRING {
    let preview = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem()?.to_str().map(|s| s.ends_with("-preview")))
        .unwrap_or(false);
    let channel = if preview { "preview" } else { "stable" };
    HSTRING::from(format!(r"Local\Daydream.Hotel.{channel}.{target}"))
}

pub fn valid_target(target: &str) -> bool {
    target.split_once('.').is_some_and(|(id, owner)| {
        owner.len() == 64
            && owner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && id.parse::<Uuid>().is_ok_and(|uuid| uuid.to_string() == id)
    })
}
pub fn focus_existing(target: &str) -> bool {
    if !valid_target(target) {
        return false;
    }
    // SAFETY: the OS copies the name during the call. Every successful
    // open transfers a distinct handle, closed by OwnedHandle.
    unsafe {
        let Ok(handle) = OpenEventW(EVENT_MODIFY_STATE, false, &event_name(target)) else {
            return false;
        };
        let _guard = OwnedHandle::from_raw_handle(handle.0);
        SetEvent(handle).is_ok()
    }
}
pub(super) struct Surfaces {
    owner: String,
    events: HashMap<Uuid, OwnedHandle>,
}
pub(super) enum Reservation {
    New(Uuid, OwnedHandle),
    Reusing,
    OtherProcess,
}
impl Surfaces {
    pub fn new(instance: &str, traveler: Uuid) -> Self {
        Self {
            owner: tag(instance, traveler),
            events: HashMap::new(),
        }
    }
    pub fn target(&self, id: Uuid) -> String {
        format!("{id}.{}", self.owner)
    }
    pub fn matches(&self, instance: &str, user: Uuid) -> bool {
        self.owner == tag(instance, user)
    }
    pub fn close(&mut self, id: Uuid) {
        self.events.remove(&id);
    }
    pub fn poll(&self) -> Vec<Uuid> {
        self.events
            .iter()
            .filter_map(|(id, handle)| {
                // SAFETY: map and handles are borrowed throughout the nonblocking wait.
                (unsafe { WaitForSingleObject(HANDLE(handle.as_raw_handle()), 0) } == WAIT_OBJECT_0)
                    .then_some(*id)
            })
            .collect()
    }
    pub fn commit(&mut self, reservation: Reservation) {
        if let Reservation::New(id, guard) = reservation {
            self.events.insert(id, guard);
        }
    }
    #[cfg(test)]
    fn open(&mut self, id: Uuid) -> WinResult<bool> {
        let slot = self.reserve(id)?;
        if matches!(slot, Reservation::OtherProcess) {
            return Ok(false);
        }
        self.commit(slot);
        Ok(true)
    }
    pub fn reserve(&self, id: Uuid) -> WinResult<Reservation> {
        if self.events.contains_key(&id) {
            return Ok(Reservation::Reusing);
        }
        // SAFETY: the non-inheritable auto-reset event owns no application
        // data. Read the creation status before any other system call.
        unsafe {
            let h = CreateEventW(None, false, false, &event_name(&self.target(id)))?;
            let existing = GetLastError() == ERROR_ALREADY_EXISTS;
            let guard = OwnedHandle::from_raw_handle(h.0);
            if existing {
                SetEvent(h)?;
                return Ok(Reservation::OtherProcess);
            }
            Ok(Reservation::New(id, guard))
        }
    }
}
struct Apartment;
impl Apartment {
    fn new() -> WinResult<Self> {
        // SAFETY: the worker initializes and balances COM on the same thread.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        }
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
fn desktop() -> WinResult<PathBuf> {
    // SAFETY: the shell provides a NUL-terminated, task-allocated path.
    unsafe {
        let ptr = SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None)?;
        let path = ptr.to_string();
        CoTaskMemFree(Some(ptr.as_ptr().cast()));
        Ok(PathBuf::from(path?))
    }
}
fn save(folder: &Path, title: &str, target: &str) -> WinResult<()> {
    if !valid_target(target) {
        return Err(windows::core::Error::from(
            windows::Win32::Foundation::E_INVALIDARG,
        ));
    }
    let exe = std::env::current_exe().map_err(windows::core::Error::from)?;
    let path = folder.join(format!(
        "白日梦酒店 - {title} ({}-{}).lnk",
        &target[..8],
        &target[37..43]
    ));
    let temp = folder.join(format!(".ddh-{}.tmp", Uuid::new_v4()));
    let tmp = HSTRING::from(temp.as_os_str());
    // SAFETY: only the local executable and the strictly typed target are
    // used as executable/arguments. No shell or URL handler participates.
    let result = unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(exe.as_os_str()))?;
        link.SetArguments(&HSTRING::from(format!("--open-dream {target}")))?;
        let persist: IPersistFile = link.cast()?;
        persist
            .Save(&tmp, true)
            .and_then(|_| MoveFileW(&tmp, &HSTRING::from(path.as_os_str())))
    };
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}
fn label(title: &str) -> String {
    let clean: String = title
        .chars()
        .filter(|c| c.is_alphanumeric() || " -_".contains(*c))
        .take(48)
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        "梦境".into()
    } else {
        clean.into()
    }
}
pub(super) fn create(title: String, target: String) -> WinResult<bool> {
    let _co = Apartment::new()?;
    let title = label(&title);
    let text = HSTRING::from(format!(
        "在桌面创建“{title}”的快捷方式？\n打开时会重新核对酒店、账号和授权。"
    ));
    // SAFETY: fixed action, static caption and sanitized text. The default is Cancel.
    let ok = unsafe {
        MessageBoxW(
            None,
            &text,
            w!("白日梦酒店"),
            MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2,
        )
    };
    if ok != IDOK {
        return Ok(false);
    }
    save(&desktop()?, &title, &target)?;
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_focus_and_release() {
        let (a, u, d) = (Uuid::new_v4().to_string(), Uuid::new_v4(), Uuid::new_v4());
        let mut first = Surfaces::new(&a, u);
        let mut other = Surfaces::new(&a, u);
        let mut different = Surfaces::new(&a, Uuid::new_v4());
        let target = first.target(d);
        assert!(!focus_existing(&target));
        let pending = first.reserve(d).unwrap();
        assert!(!other.open(d).unwrap());
        drop(pending);
        assert!(!focus_existing(&target));
        assert!(first.open(d).unwrap());
        assert!(different.open(d).unwrap());
        assert!(!other.open(d).unwrap());
        assert_eq!(first.poll(), [d]);
        assert!(first.poll().is_empty() && different.poll().is_empty());
        assert!(focus_existing(&target));
        assert_eq!(first.poll(), [d]);
        first.close(d);
        assert!(other.open(d).unwrap());
        for invalid in [
            "".to_string(),
            format!("{target} --test"),
            target.to_uppercase(),
            format!("../{target}"),
        ] {
            assert!(!valid_target(&invalid));
        }
    }
    #[test]
    fn inspect_temporary_shortcut() -> WinResult<()> {
        use windows::Win32::System::Com::STGM_READ;
        let _co = Apartment::new()?;
        let folder = std::env::temp_dir().join(format!("ddh-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&folder).unwrap();
        let target =
            Surfaces::new(&Uuid::new_v4().to_string(), Uuid::new_v4()).target(Uuid::new_v4());
        let title = label("../云海:%/?");
        assert_eq!(title, "云海");
        save(&folder, &title, &target)?;
        assert!(save(&folder, &title, &target).is_err());
        let path = folder.join(format!(
            "白日梦酒店 - 云海 ({}-{}).lnk",
            &target[..8],
            &target[37..43]
        ));
        unsafe {
            let shell: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            let file: IPersistFile = shell.cast()?;
            file.Load(&HSTRING::from(path.as_os_str()), STGM_READ)?;
            let mut args = [0; 256];
            shell.GetArguments(&mut args)?;
            assert_eq!(
                String::from_utf16_lossy(&args).trim_end_matches('\0'),
                format!("--open-dream {target}")
            );
            let mut exe = [0; 1024];
            shell.GetPath(&mut exe, std::ptr::null_mut(), 0)?;
            let file = String::from_utf16_lossy(&exe);
            assert_eq!(
                Path::new(file.trim_end_matches('\0'))
                    .canonicalize()
                    .unwrap(),
                std::env::current_exe().unwrap().canonicalize().unwrap()
            );
        }
        // Explorer may still be reading the link after COM releases it.
        for attempt in 0..=40 {
            match std::fs::remove_file(&path) {
                Ok(()) => break,
                Err(e) if e.raw_os_error() == Some(32) && attempt < 40 => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => panic!("temporary link cleanup: {e}"),
            }
        }
        std::fs::remove_dir(folder).unwrap();
        Ok(())
    }
}
