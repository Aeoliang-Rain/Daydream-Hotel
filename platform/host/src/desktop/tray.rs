//! Explorer tray endpoint. Only open/focus requests cross process boundaries.
//! Login handles, credentials and exit decisions stay in this process.
use super::{Event, send};
use std::{cell::Cell, io, mem::size_of, path::Path, sync::mpsc, thread};
use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{
                TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDF_USE_COMMAND_LINKS, TaskDialogIndirect,
            },
            Shell::{
                NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::{BOOL, HSTRING, PCWSTR, w},
};
const SIGNAL: u32 = WM_APP + 1;
const MANAGER: u32 = WM_APP + 2;
const OPEN: usize = 12;
const QUIT: usize = 13;
thread_local! {
 static RESTART:Cell<u32>=const{Cell::new(0)};
 static ICON:Cell<Option<NOTIFYICONDATAW>>=const{Cell::new(None)};
}
#[repr(C)]
struct CopyData {
    kind: usize,
    len: u32,
    ptr: *const u8,
}

pub(super) fn signal(name: &str, target: Option<&str>) -> bool {
    // SAFETY: Windows marshals the fixed-size WM_COPYDATA payload synchronously.
    // The target string is immutable and alive until the call returns.
    unsafe {
        let Ok(hwnd) = FindWindowW(&HSTRING::from(name), PCWSTR::null()) else {
            return false;
        };
        let mut answer = 0;
        let packet = target.map(|s| CopyData {
            kind: 1,
            len: s.len() as u32,
            ptr: s.as_ptr(),
        });
        let (msg, arg) = match &packet {
            Some(v) => (WM_COPYDATA, LPARAM(std::ptr::from_ref(v) as isize)),
            None => (MANAGER, LPARAM(0)),
        };
        let _ = SendMessageTimeoutW(
            hwnd,
            msg,
            WPARAM(0),
            arg,
            SMTO_ABORTIFHUNG,
            3000,
            Some(&mut answer),
        );
        answer == 1
    }
}
fn menu(window: HWND) {
    // SAFETY: this function owns the popup menu until DestroyMenu. Captions
    // use static UTF-16 strings. Only local menu selection can request exit.
    unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let mut p = POINT::default();
        if AppendMenuW(m, MF_STRING, OPEN, w!("账号管理器")).is_ok()
            && AppendMenuW(m, MF_STRING, QUIT, w!("完全退出")).is_ok()
            && GetCursorPos(&mut p).is_ok()
        {
            let _ = SetForegroundWindow(window);
            match TrackPopupMenu(
                m,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                p.x,
                p.y,
                None,
                window,
                None,
            )
            .0 as usize
            {
                OPEN => {
                    send(Event::Manager);
                }
                QUIT => {
                    send(Event::Quit);
                }
                _ => {}
            }
            let _ = PostMessageW(Some(window), WM_NULL, WPARAM(0), LPARAM(0));
        }
        let _ = DestroyMenu(m);
    }
}
unsafe extern "system" fn proc(window: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        MANAGER => return LRESULT(send(Event::Manager) as isize),
        WM_COPYDATA if lp.0 != 0 => {
            // SAFETY: WM_COPYDATA is a marshalled synchronous Windows message.
            // Accept just the public shortcut selector. No external paths or URLs.
            let data = unsafe { &*(lp.0 as *const CopyData) };
            if data.kind == 1
                && data.len == 101
                && !data.ptr.is_null()
                && let Ok(target) =
                    std::str::from_utf8(unsafe { std::slice::from_raw_parts(data.ptr, 101) })
                && crate::shortcut::valid_target(target)
            {
                return LRESULT(send(Event::Shortcut(target.to_owned())) as isize);
            }
            return LRESULT(0);
        }
        SIGNAL => {
            match lp.0 as u32 {
                WM_LBUTTONUP => {
                    send(Event::Manager);
                }
                WM_RBUTTONUP => menu(window),
                _ => {}
            }
            return LRESULT(0);
        }
        WM_THEMECHANGED | WM_SETTINGCHANGE | WM_SYSCOLORCHANGE => super::theme_changed(),
        WM_DESTROY => unsafe { PostQuitMessage(0) },
        _ if msg != 0 && msg == RESTART.get() => {
            // SAFETY: structure is copied by value and owned by this thread.
            if let Some(icon) = ICON.get() {
                let _ = unsafe { Shell_NotifyIconW(NIM_ADD, &icon) };
            }
            return LRESULT(0);
        }
        _ => {}
    }
    // SAFETY: pass through unhandled messages without dereferencing parameters.
    unsafe { DefWindowProcW(window, msg, wp, lp) }
}

pub(super) struct Tray(isize);
impl Drop for Tray {
    fn drop(&mut self) {
        // SAFETY: asynchronous close, no borrowed parameters.
        let _ =
            unsafe { PostMessageW(Some(HWND(self.0 as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }
}
pub(super) fn spawn(name: String, title: String, dir: &Path) -> io::Result<Tray> {
    let path = dir.join("whale.ico");
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("hotel-tray".into())
        .spawn(move || {
            // SAFETY: all HWND, menu, and icon operations occur on the creating
            // thread. No GUI handle is dereferenced in the async service.
            unsafe {
                let Ok(instance) = GetModuleHandleW(None) else {
                    return;
                };
                let class = HSTRING::from(name);
                let wc = WNDCLASSW {
                    hInstance: instance.into(),
                    lpszClassName: PCWSTR(class.as_ptr()),
                    lpfnWndProc: Some(proc),
                    ..Default::default()
                };
                if RegisterClassW(&wc) == 0 {
                    return;
                }
                let Ok(window) = CreateWindowExW(
                    WINDOW_EX_STYLE::default(),
                    &class,
                    &HSTRING::from(&title),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    Some(instance.into()),
                    None,
                ) else {
                    return;
                };
                let own = LoadImageW(
                    None,
                    &HSTRING::from(path.as_os_str()),
                    IMAGE_ICON,
                    0,
                    0,
                    LR_LOADFROMFILE | LR_DEFAULTSIZE,
                )
                .ok()
                .map(|h| HICON(h.0));
                let Some(icon) = own.or_else(|| LoadIconW(None, IDI_APPLICATION).ok()) else {
                    return;
                };
                let mut item = NOTIFYICONDATAW {
                    cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: window,
                    uID: 1,
                    uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                    uCallbackMessage: SIGNAL,
                    hIcon: icon,
                    ..Default::default()
                };
                for (slot, b) in item.szTip.iter_mut().take(127).zip(title.encode_utf16()) {
                    *slot = b
                }
                RESTART.set(RegisterWindowMessageW(w!("TaskbarCreated")));
                ICON.set(Some(item));
                if !Shell_NotifyIconW(NIM_ADD, &item).as_bool() {
                    return;
                }
                if tx.send(window.0 as isize).is_ok() {
                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
                let _ = Shell_NotifyIconW(NIM_DELETE, &item);
                if own.is_some() {
                    let _ = DestroyIcon(icon);
                }
            }
        })?;
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .map(Tray)
        .map_err(|_| io::Error::other("Tray unavailable"))
}
pub(super) fn ask(title: &str) -> (bool, bool) {
    let title = HSTRING::from(title);
    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: 101,
            pszButtonText: w!("留在后台\n可从系统托盘重新打开。仅保持允许后台在线的账号。"),
        },
        TASKDIALOG_BUTTON {
            nButtonID: 102,
            pszButtonText: w!("完全退出\n停止本机后端和所有运行中的梦境。"),
        },
    ];
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_USE_COMMAND_LINKS,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: w!("最后一个窗口已关闭"),
        pszContent: w!("是否让本机后端继续运行？"),
        cButtons: 2,
        pButtons: buttons.as_ptr(),
        nDefaultButton: 101,
        pszVerificationText: w!("记住选择，可在账号管理器中修改"),
        ..Default::default()
    };
    let mut button = 0;
    let mut remember = BOOL(0);
    // SAFETY: all control text is live for this synchronous modal call.
    unsafe {
        if TaskDialogIndirect(&config, Some(&mut button), None, Some(&mut remember)).is_ok() {
            (button == 101, remember.as_bool())
        } else {
            (
                MessageBoxW(
                    None,
                    w!("是否让本机后端留在托盘？"),
                    &title,
                    MB_YESNO | MB_ICONQUESTION,
                ) == IDYES,
                false,
            )
        }
    }
}
pub(super) fn window(pid: u32, close: bool) {
    // SAFETY: EnumWindows synchronously visits top-level windows. Only touch
    // visible windows of the verified, still-running browser child.
    unsafe extern "system" fn visit(h: HWND, param: LPARAM) -> BOOL {
        let mut owner = 0;
        unsafe {
            GetWindowThreadProcessId(h, Some(&mut owner));
            if owner == param.0 as u32 && IsWindowVisible(h).as_bool() {
                if param.0 >> 32 != 0 {
                    let _ = PostMessageW(Some(h), WM_CLOSE, WPARAM(0), LPARAM(0));
                } else {
                    if IsIconic(h).as_bool() {
                        let _ = ShowWindow(h, SW_RESTORE);
                    }
                    let _ = SetForegroundWindow(h);
                }
            }
        }
        BOOL(1)
    }
    let _ = unsafe { EnumWindows(Some(visit), LPARAM(pid as isize | ((close as isize) << 32))) };
}
