//! Bind Windows Hello to the foreground app window of the exact Edge child
//! started for this local account. No PID lookup from renderer input.
use ::windows::{
    Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    },
    Win32::{
        Foundation::{HANDLE, HWND, LPARAM, LRESULT, WAIT_TIMEOUT, WPARAM},
        Graphics::Dwm::{
            DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT, DWMWA_TEXT_COLOR,
            DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
        },
        System::{
            LibraryLoader::GetModuleHandleW,
            Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
            RemoteDesktop::*,
            Threading::WaitForSingleObject,
            WinRT::{
                IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize,
            },
        },
        UI::WindowsAndMessaging::*,
    },
    core::{BOOL, HSTRING, PWSTR, factory, w},
};
use std::{
    collections::HashMap,
    os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
    process::Child,
    sync::{
        Arc, LazyLock, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use windows_future::{AsyncStatus, IAsyncOperation};

struct Renderer {
    process: OwnedHandle,
    pid: u32,
}

static WINDOWS: LazyLock<Mutex<HashMap<u16, Arc<Renderer>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) struct Registration(u16, Arc<Renderer>);

pub(crate) fn register(port: u16, child: &Child) -> Option<Registration> {
    let renderer = Arc::new(Renderer {
        process: child.as_handle().try_clone_to_owned().ok()?,
        pid: child.id(),
    });
    WINDOWS.lock().ok()?.insert(port, renderer.clone());
    Some(Registration(port, renderer))
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut records) = WINDOWS.lock()
            && records
                .get(&self.0)
                .is_some_and(|r| Arc::ptr_eq(&self.1, r))
        {
            records.remove(&self.0);
        }
    }
}

fn registered(port: u16) -> Option<Arc<Renderer>> {
    WINDOWS.lock().ok()?.get(&port).cloned()
}

fn owns(renderer: &Renderer, window: HWND) -> bool {
    let mut pid = 0;
    // The retained process handle prevents a stale registration being used
    // after an exited child and its PID are recycled.
    unsafe {
        !window.is_invalid()
            && GetWindowThreadProcessId(window, Some(&mut pid)) != 0
            && pid == renderer.pid
            && IsWindowVisible(window).as_bool()
            && !IsIconic(window).as_bool()
            && WaitForSingleObject(HANDLE(renderer.process.as_raw_handle()), 0) == WAIT_TIMEOUT
    }
}

pub(crate) fn foreground(port: u16) -> bool {
    registered(port)
        .is_some_and(|owner| owns(&owner, unsafe { GetForegroundWindow() }) && epoch() != 0)
}

pub(crate) fn system_prefers_dark() -> bool {
    let mut value: u32 = 1;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: stack-allocated u32 with RRF_RT_REG_DWORD writes at most 4 bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    status.is_ok() && value == 0
}

fn high_contrast() -> Option<bool> {
    use ::windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
    let mut state = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    // SAFETY: the system writes exactly one sized HIGHCONTRASTW to our stack.
    unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            state.cbSize,
            Some((&mut state as *mut HIGHCONTRASTW).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS::default(),
        )
    }
    .ok()?;
    Some(state.dwFlags.contains(HCF_HIGHCONTRASTON))
}

fn caption_colors(dark: bool, contrast: Option<bool>) -> (u32, u32) {
    // DWM uses COLORREF, in 0x00bbggrr order. Let Windows own both colors
    // in contrast mode or when its accessibility settings are unavailable.
    if contrast != Some(false) {
        (DWMWA_COLOR_DEFAULT, DWMWA_COLOR_DEFAULT)
    } else if dark {
        (0x00202020, 0x00ffffff)
    } else {
        (0x00f3f3f3, 0x001a1a1a)
    }
}

#[test]
fn caption_pair_follows_tone_without_overriding_system_contrast() {
    let system = (DWMWA_COLOR_DEFAULT, DWMWA_COLOR_DEFAULT);
    for dark in [false, true] {
        assert_eq!(caption_colors(dark, Some(true)), system);
        assert_eq!(caption_colors(dark, None), system);
        let (background, text) = caption_colors(dark, Some(false));
        assert_eq!(background < text, dark);
        assert!((background & 255).abs_diff(text & 255) > 200);
    }
}

pub(crate) fn apply_titlebar_theme(port: u16, dark: bool) -> bool {
    let Some(owner) = registered(port) else {
        return false;
    };
    // SAFETY: retained OwnedHandle guarantees the child is alive and PID unrecycled.
    let alive = unsafe {
        WaitForSingleObject(HANDLE(owner.process.as_raw_handle()), 0) == WAIT_TIMEOUT
    };
    if !alive {
        return false;
    }
    struct Ctx {
        pid: u32,
        dark: BOOL,
        colors: (u32, u32),
        applied: bool,
    }
    unsafe extern "system" fn visit(h: HWND, param: LPARAM) -> BOOL {
        // SAFETY: `param` points to stack-pinned `Ctx` for synchronous `EnumWindows`.
        unsafe {
            let ctx = &mut *(param.0 as *mut Ctx);
            let mut owner_pid = 0u32;
            if GetWindowThreadProcessId(h, Some(&mut owner_pid)) != 0
                && owner_pid == ctx.pid
                && IsWindowVisible(h).as_bool()
            {
                let immersive = DwmSetWindowAttribute(
                    h,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    (&ctx.dark as *const BOOL).cast(),
                    size_of::<BOOL>() as u32,
                )
                .is_ok();
                let set = |attribute, color: u32| {
                    DwmSetWindowAttribute(
                        h,
                        attribute,
                        (&color as *const u32).cast(),
                        size_of::<u32>() as u32,
                    )
                    .is_ok()
                };
                let caption = set(DWMWA_CAPTION_COLOR, ctx.colors.0);
                let text = set(DWMWA_TEXT_COLOR, ctx.colors.1);
                if caption != text {
                    // A partially supported pair must not reduce contrast.
                    set(DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT);
                    set(DWMWA_TEXT_COLOR, DWMWA_COLOR_DEFAULT);
                }
                ctx.applied |= immersive || (caption && text);
            }
        }
        BOOL(1)
    }
    let contrast = high_contrast();
    let mut ctx = Ctx {
        pid: owner.pid,
        dark: BOOL::from(dark && contrast == Some(false)),
        colors: caption_colors(dark, contrast),
        applied: false,
    };
    // SAFETY: `ctx` outlives synchronous `EnumWindows`.
    let _ = unsafe { EnumWindows(Some(visit), LPARAM((&mut ctx as *mut Ctx) as isize)) };
    ctx.applied
}

pub(crate) fn focus_window(port: u16) -> bool {
    let Some(owner) = registered(port) else {
        return false;
    };
    // SAFETY: retained OwnedHandle guarantees the child is alive and PID unrecycled.
    let alive = unsafe {
        WaitForSingleObject(HANDLE(owner.process.as_raw_handle()), 0) == WAIT_TIMEOUT
    };
    if !alive {
        return false;
    }
    // SAFETY: best-effort foreground allowance for our verified renderer PID.
    let _ = unsafe { AllowSetForegroundWindow(owner.pid) };
    struct Ctx {
        pid: u32,
        focused: bool,
    }
    unsafe extern "system" fn visit(h: HWND, param: LPARAM) -> BOOL {
        // SAFETY: `param` points to stack-pinned `Ctx` for synchronous `EnumWindows`.
        unsafe {
            let ctx = &mut *(param.0 as *mut Ctx);
            let mut owner_pid = 0u32;
            if GetWindowThreadProcessId(h, Some(&mut owner_pid)) != 0
                && owner_pid == ctx.pid
                && IsWindowVisible(h).as_bool()
            {
                if IsIconic(h).as_bool() {
                    let _ = ShowWindow(h, SW_RESTORE);
                }
                let _ = BringWindowToTop(h);
                let _ = SetForegroundWindow(h);
                ctx.focused = true;
                return BOOL(0);
            }
        }
        BOOL(1)
    }
    let mut ctx = Ctx {
        pid: owner.pid,
        focused: false,
    };
    // SAFETY: `ctx` outlives synchronous `EnumWindows`.
    let _ = unsafe { EnumWindows(Some(visit), LPARAM((&mut ctx as *mut Ctx) as isize)) };
    ctx.focused
}

// A message-only window would miss WM_POWERBROADCAST. Keep an ordinary,
// hidden top-level window for the lifetime of the interactive process.
static GENERATION: AtomicU64 = AtomicU64::new(1);
static LISTENING: AtomicBool = AtomicBool::new(false);

fn invalidate() {
    GENERATION.fetch_add(1, SeqCst);
}

unsafe extern "system" fn notify(window: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if matches!(
        msg,
        WM_WTSSESSION_CHANGE | WM_POWERBROADCAST | WM_ENDSESSION | WM_QUERYENDSESSION
    ) {
        invalidate();
    }
    if msg == WM_DESTROY {
        LISTENING.store(false, SeqCst);
        invalidate();
        unsafe {
            PostQuitMessage(0);
        }
    }
    unsafe { DefWindowProcW(window, msg, w, l) }
}

fn monitor(ready: mpsc::SyncSender<()>) -> ::windows::core::Result<()> {
    unsafe {
        let instance = GetModuleHandleW(None)?.into();
        let name = w!("Daydream.Hotel.Verification.Monitor");
        let class = WNDCLASSW {
            hInstance: instance,
            lpszClassName: name,
            lpfnWndProc: Some(notify),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return Err(::windows::core::Error::from_thread());
        }
        let window = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            name,
            w!(""),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )?;
        WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION)?;
        LISTENING.store(true, SeqCst);
        let mut message = MSG::default();
        if ready.send(()).is_ok() {
            while GetMessageW(&mut message, None, 0, 0).0 > 0 {
                DispatchMessageW(&message);
            }
        }
        LISTENING.store(false, SeqCst);
        let _ = WTSUnRegisterSessionNotification(window);
        let _ = DestroyWindow(window);
    }
    Ok(())
}

fn unlocked() -> bool {
    let mut raw = PWSTR::null();
    let mut bytes = 0;
    unsafe {
        if WTSQuerySessionInformationW(
            None,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut raw,
            &mut bytes,
        )
        .is_err()
            || raw.is_null()
        {
            return false;
        }
        let allowed = if (bytes as usize) >= size_of::<WTSINFOEXW>() {
            let info = &*raw.0.cast::<WTSINFOEXW>();
            info.Level == 1
                && info.Data.WTSInfoExLevel1.SessionState == WTSActive
                && info.Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
        } else {
            false
        };
        WTSFreeMemory(raw.0.cast());
        allowed
    }
}

pub(crate) fn epoch() -> u64 {
    static STARTED: OnceLock<bool> = OnceLock::new();
    let ok = STARTED.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .spawn(move || {
                let _ = monitor(tx);
            })
            .is_ok()
            && rx.recv_timeout(Duration::from_secs(2)).is_ok()
    });
    let stamp = GENERATION.load(SeqCst);
    if !ok || !LISTENING.load(SeqCst) || !unlocked() {
        invalidate();
        return 0;
    }
    if stamp == GENERATION.load(SeqCst) {
        stamp
    } else {
        0
    }
}

fn timed(limit: Duration, action: impl FnOnce(Instant) -> bool + Send + 'static) -> bool {
    let deadline = Instant::now() + limit;
    let (tx, rx) = mpsc::sync_channel(1);
    if thread::Builder::new()
        .spawn(move || {
            if unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_err() {
                return;
            }
            let result = action(deadline);
            unsafe {
                RoUninitialize();
            }
            let _ = tx.send(result);
        })
        .is_err()
    {
        return false;
    }
    rx.recv_timeout(limit).unwrap_or(false) && Instant::now() < deadline
}
type Availability = IAsyncOperation<UserConsentVerifierAvailability>;
type Verification = IAsyncOperation<UserConsentVerificationResult>;

fn configured(deadline: Instant) -> bool {
    if factory::<UserConsentVerifier, IUserConsentVerifierInterop>().is_err() {
        return false;
    }
    let Ok(op): Result<Availability, _> = UserConsentVerifier::CheckAvailabilityAsync() else {
        return false;
    };
    while Instant::now() < deadline {
        match op.Status() {
            Ok(AsyncStatus::Started) => thread::sleep(Duration::from_millis(40)),
            Ok(AsyncStatus::Completed) => {
                return matches!(
                    op.GetResults(),
                    Ok(UserConsentVerifierAvailability::Available)
                );
            }
            _ => break,
        }
    }
    let _ = op.Cancel();
    false
}

pub(crate) fn available() -> bool {
    epoch() != 0 && timed(Duration::from_secs(4), configured)
}

pub(super) fn request(port: u16) -> bool {
    static PENDING: Mutex<()> = Mutex::new(());
    let Some(owner) = registered(port) else {
        return false;
    };
    let stamp = epoch();
    if stamp == 0 {
        return false;
    }
    timed(Duration::from_secs(60), move |deadline| {
        let Ok(_guard) = PENDING.try_lock() else {
            return false;
        };
        if !configured(deadline.min(Instant::now() + Duration::from_secs(4))) {
            return false;
        }
        let Ok(api) = factory::<UserConsentVerifier, IUserConsentVerifierInterop>() else {
            return false;
        };
        let window = unsafe { GetForegroundWindow() };
        let current = || {
            registered(port).is_some_and(|r| Arc::ptr_eq(&r, &owner))
                && owns(&owner, window)
                && stamp == epoch()
                && Instant::now() < deadline
        };
        if !current() || unsafe { GetForegroundWindow() } != window {
            return false;
        }
        let message = HSTRING::from("白日梦酒店 · 解锁本机加密仓");
        let Ok(op): Result<Verification, _> =
            (unsafe { api.RequestVerificationForWindowAsync(window, &message) })
        else {
            return false;
        };
        while current() {
            match op.Status() {
                Ok(AsyncStatus::Started) => thread::sleep(Duration::from_millis(90)),
                Ok(AsyncStatus::Completed) => {
                    if !matches!(op.GetResults(), Ok(UserConsentVerificationResult::Verified)) {
                        return false;
                    }
                    let wait = Instant::now() + Duration::from_millis(1200);
                    while current() && Instant::now() < wait {
                        if unsafe { GetForegroundWindow() } == window {
                            return true;
                        }
                        thread::sleep(Duration::from_millis(40));
                    }
                    return false;
                }
                _ => break,
            }
        }
        let _ = op.Cancel();
        false
    })
}
