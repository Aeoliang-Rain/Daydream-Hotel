//! Backend-owned Windows interactions. A WebView is a renderer for one
//! operation, never the HTTP client for that operation.
use crate::protected::{Kind, View};
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use webview2_com::{
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
    Microsoft::Web::WebView2::Win32::*,
};
use windows::{
    Win32::{
        Foundation::{E_ACCESSDENIED, HWND, LPARAM, LRESULT, RECT, WPARAM},
        System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
        UI::WindowsAndMessaging::*,
    },
    core::{Error, HSTRING, Interface, PCWSTR, Result, w},
};

mod policy;
mod profile;
mod resources;
mod sockets;

const START_TIMEOUT: Duration = Duration::from_secs(25);

fn denied() -> Error {
    E_ACCESSDENIED.into()
}

struct Operation(View);
impl Drop for Operation {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(super) fn open(view: View) -> std::result::Result<(), ()> {
    let op = Operation(view.clone());
    let (started, ready) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("protected-view".into())
        .spawn(move || {
            let _ = run(&op.0, started);
        })
        .map_err(|_| ())?;
    if ready.recv_timeout(START_TIMEOUT).is_err() {
        view.close();
        return Err(());
    }
    Ok(())
}

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: this guard follows successful initialization on this thread.
        unsafe { CoUninitialize() }
    }
}

struct Controller(ICoreWebView2Controller);
impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: all WebView2 objects and callbacks stay on this STA.
        let _ = unsafe { self.0.Close() };
    }
}

struct Frame(HWND);
impl Drop for Frame {
    fn drop(&mut self) {
        // SAFETY: owned by this thread, never handed to another process.
        unsafe {
            let _ = KillTimer(Some(self.0), 1);
            let _ = DestroyWindow(self.0);
        }
    }
}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // No pointers, commands, or sensitive values are accepted over Windows
    // messages. WM_CLOSE is also how the system cancels an interaction.
    unsafe {
        match msg {
            WM_CLOSE => {
                let _ = ShowWindow(hwnd, SW_HIDE);
                PostQuitMessage(0);
                LRESULT(0)
            }
            WM_PRINT | WM_PRINTCLIENT | WM_SETTEXT => LRESULT(0),
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}

impl Frame {
    fn new(view: &View) -> Result<Self> {
        let (label, width) = match view.kind() {
            Kind::Login => ("酒店身份验证", 580),
            Kind::Privacy => ("酒店云端授权", 620),
            Kind::Community => ("造梦空间 · 代码社区", 1150),
        };
        // Display only the fixed origin, never an authorization URL, page
        // title, callback query, or pending request.
        let title = HSTRING::from(format!(
            "{label}  ·  {}",
            view.url().origin().ascii_serialization()
        ));
        let class = w!("DaydreamProtectedView");
        // SAFETY: owned window with a static procedure and no borrowed state.
        unsafe {
            let instance = windows::Win32::System::LibraryLoader::GetModuleHandleW(None)?.into();
            if RegisterClassW(&WNDCLASSW {
                hInstance: instance,
                lpfnWndProc: Some(procedure),
                lpszClassName: class,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                ..Default::default()
            }) == 0
                && windows::Win32::Foundation::GetLastError()
                    != windows::Win32::Foundation::ERROR_CLASS_ALREADY_EXISTS
            {
                return Err(denied());
            }
            let mut work = RECT::default();
            SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                Some((&raw mut work).cast()),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            )?;
            let width = width.min(work.right - work.left);
            let height = 840.min(work.bottom - work.top);
            let frame = Frame(CreateWindowExW(
                Default::default(),
                class,
                &title,
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                work.left + (work.right - work.left - width) / 2,
                work.top + (work.bottom - work.top - height) / 2,
                width,
                height,
                None,
                None,
                Some(instance),
                None,
            )?);
            SetWindowDisplayAffinity(frame.0, WDA_EXCLUDEFROMCAPTURE)?;
            // Also wakes idle windows for revocation and startup deadlines.
            if SetTimer(Some(frame.0), 1, 100, None) == 0 {
                return Err(denied());
            }
            Ok(frame)
        }
    }
}

fn pump() -> Result<()> {
    let mut msg = MSG::default();
    // SAFETY: dispatch only from the owning thread's message queue.
    unsafe {
        if GetMessageW(&mut msg, None, 0, 0).0 <= 0 {
            return Err(denied());
        }
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    Ok(())
}

fn wait<T>(view: &View, deadline: Instant, rx: mpsc::Receiver<Result<T>>) -> Result<T> {
    while view.active() && Instant::now() < deadline {
        match rx.try_recv() {
            Ok(value) => return value,
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => pump()?,
        }
    }
    Err(denied())
}

fn run(view: &View, started: mpsc::SyncSender<()>) -> Result<()> {
    let deadline = Instant::now() + START_TIMEOUT;
    if !view.active() || view.url().scheme() != "https" || !view.allows(view.url()) {
        return Err(denied());
    }
    let folder = profile::Folder::new()?;
    // SAFETY: newly-created UI thread, released after all controllers.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()? }
    let _apartment = Apartment;
    let frame = Frame::new(view)?;
    let options = profile::options()?;
    let (tx, rx) = mpsc::channel();
    // SAFETY: strings and options live through asynchronous creation. Only
    // the STA receives the COM pointers, never a Tokio worker.
    unsafe {
        CreateCoreWebView2EnvironmentWithOptions(
            PCWSTR::null(),
            &folder.path(),
            &options,
            &CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |status, env| {
                let _ = tx.send(status.and_then(|_| env.ok_or_else(denied)));
                Ok(())
            })),
        )?;
    }
    let environment = wait(view, deadline, rx)?;
    folder.verify(&environment)?;
    let (tx, rx) = mpsc::channel();
    // SAFETY: the environment, controller, and HWND share this apartment.
    unsafe {
        let env = environment.cast::<ICoreWebView2Environment10>()?;
        let opts = env.CreateCoreWebView2ControllerOptions()?;
        opts.SetIsInPrivateModeEnabled(true)?;
        env.CreateCoreWebView2ControllerWithOptions(
            frame.0,
            &opts,
            &CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
                move |status, controller| {
                    let _ = tx.send(status.and_then(|_| controller.ok_or_else(denied)));
                    Ok(())
                },
            )),
        )?;
    }
    let controller = Controller(wait(view, deadline, rx)?);
    let core = unsafe { controller.0.CoreWebView2()? };
    let requests = resources::Requests::install(view, &core, &environment)?;
    policy::install(view, &core, &controller.0)?;
    if matches!(view.kind(), Kind::Community) {
        sockets::install(view, &core, deadline)?;
    }
    if !view.active() {
        return Err(denied());
    }
    let mut bounds = RECT::default();
    // SAFETY: interception, display protection and navigation guards are in
    // place before any page is visible or navigated.
    unsafe {
        GetClientRect(frame.0, &mut bounds)?;
        controller.0.SetBounds(bounds)?;
        controller.0.SetIsVisible(true)?;
        core.Navigate(&HSTRING::from(view.url().as_str()))?;
        started.send(()).map_err(|_| denied())?;
        let _ = ShowWindow(frame.0, SW_SHOW);
        controller
            .0
            .MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC)?;
    }
    while view.active() {
        pump()?;
        requests.deliver(view, &environment)?;
        let mut rect = RECT::default();
        // SAFETY: use the actual client area, never an untrusted message's
        // dimensions or callback pointer.
        unsafe {
            GetClientRect(frame.0, &mut rect)?;
            if rect != bounds {
                controller.0.SetBounds(rect)?;
                bounds = rect;
            }
        }
    }
    Ok(())
}
