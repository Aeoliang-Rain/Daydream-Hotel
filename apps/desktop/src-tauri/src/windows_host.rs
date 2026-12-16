use super::*;
use futures_util::FutureExt;
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_runtime_wry::{tao, wry};
use webview2_com::{
    take_pwstr, Microsoft::Web::WebView2::Win32::*, NavigationCompletedEventHandler,
    WebMessageReceivedEventHandler, WebResourceRequestedEventHandler,
};
use windows::{
    core::{w, HSTRING, PCWSTR, PWSTR},
    Win32::{
        System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        },
        UI::{
            Controls::Dialogs::*,
            Shell::{
                FileOpenDialog, IFileOpenDialog, IShellItem, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS,
                SIGDN_FILESYSPATH,
            },
            WindowsAndMessaging::*,
        },
    },
};
use wry::WebViewExtWindows;
const DOCUMENT: &str = "http://tauri.localhost/native.html";
const AUTH_CALLBACK: &str = "/oauth/callback";

// The isolated process owns its own WebView profile and no app IPC port.
// Only the native window is parented, so external content cannot reach the host DOM.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct ParentSurface { hwnd:isize, process:u32 }
fn main_surface(app:&tauri::AppHandle)->Option<ParentSurface>{
 let main=app.get_webview_window("main")?;
 Some(ParentSurface{hwnd:main.hwnd().ok()?.0 as isize,process:std::process::id()})
}
impl ParentSurface {
 fn bounds(&self)->Res<(i32,i32)>{
  let parent=windows::Win32::Foundation::HWND(self.hwnd as _);
  let mut rect=windows::Win32::Foundation::RECT::default();
  let mut pid=0;
  unsafe{
   GetWindowThreadProcessId(parent,Some(&mut pid));
   require(pid!=0&&pid==self.process)?;
   GetClientRect(parent,&mut rect).map_err(|_|DENY)?;
  }
  Ok((rect.right,rect.bottom))
 }
 fn open(&self,event_loop:&tao::event_loop::EventLoop<()>,title:&str)->Res<tao::window::Window>{
  use tao::platform::windows::WindowBuilderExtWindows;
  self.bounds()?;
  let window=tao::window::WindowBuilder::new()
   .with_title(title).with_parent_window(self.hwnd).with_skip_taskbar(true)
   .with_decorations(title != channel::AUTH_WINDOW_TITLE).with_visible(false).with_resizable(false).with_minimizable(false).with_maximizable(false)
   .build(event_loop).map_err(|_|DENY)?;
  self.fit(&window,true)?;
  if title != channel::AUTH_WINDOW_TITLE { window.set_visible(true); window.set_focus(); }
  Ok(window)
 }
 fn fit(&self,window:&tao::window::Window,first:bool)->Res<()>{
  use tao::platform::windows::WindowExtWindows;
  let (w,h)=self.bounds()?;
  let child=windows::Win32::Foundation::HWND(window.hwnd() as _);
  if w<=0||h<=0{return Ok(())}
  let mut rect=windows::Win32::Foundation::RECT::default();
  unsafe{
    GetWindowRect(child,&mut rect).map_err(|_|DENY)?;
    if first || (rect.right-rect.left,rect.bottom-rect.top)!=(w,h) {
      SetWindowPos(child,Some(HWND_TOP),0,0,w,h,SWP_NOACTIVATE).map_err(|_|DENY)?;
    }
  }
  Ok(())
 }
}

#[derive(Clone)]
struct WebBase {
    scheme: String,
    host: String,
    port: u16,
    prefix: String,
}
impl WebBase {
    fn parse(raw: &str) -> Res<Self> {
        let url = transport::base_url(raw)?;
        let host = url.host_str().ok_or(DENY)?;
        let prefix = url.path().trim_end_matches('/').to_owned();
        require(prefix.is_empty() || prefix.starts_with('/'))?;
        Ok(Self {
            scheme: url.scheme().into(),
            host: host.into(),
            port: url.port_or_known_default().ok_or(DENY)?,
            prefix,
        })
    }
    fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.host == other.host && self.port == other.port
    }
    fn allows_url(&self, raw: &str) -> Option<Url> {
        let url = Url::parse(raw).ok()?;
        let path = url.path();
        let lower = path.to_ascii_lowercase();
        if url.scheme() != self.scheme
            || url.host_str()? != self.host
            || url.port_or_known_default() != Some(self.port)
            || !url.username().is_empty()
            || url.password().is_some()
            || path.contains('\\')
            || path.chars().any(|c| c.is_control() || c.is_whitespace())
            || lower.contains("%2f")
            || lower.contains("%5c")
            || lower.contains("%2e")
        {
            return None;
        }
        if !self.prefix.is_empty()
            && path != self.prefix
            && !path.starts_with(&format!("{}/", self.prefix))
        {
            return None;
        }
        Some(url)
    }
    fn allows(&self, raw: &str) -> bool {
        self.allows_url(raw).is_some()
    }
}
fn git_scope(p: &Profile) -> Res<(WebBase, Vec<WebBase>)> {
    let base = WebBase::parse(&p.services.git_origin)?;
    let others = [&p.services.platform_origin, &p.services.auth_origin]
        .into_iter()
        .filter_map(|raw| WebBase::parse(raw).ok())
        .filter(|other| other.same_origin(&base))
        .collect();
    Ok((base, others))
}
fn git_allowed(base: &WebBase, others: &[WebBase], raw: &str) -> bool {
    base.allows(raw)
        && !others
            .iter()
            .any(|other| other.prefix.len() > base.prefix.len() && other.allows(raw))
}
fn git_target(base_origin: &str, raw: &str) -> Res<String> {
    let base = transport::base_url(base_origin)?;
    let url = Url::parse(raw).map_err(|_| DENY)?;
    require(
        url.scheme() == base.scheme()
            && url.host_str() == base.host_str()
            && url.port_or_known_default() == base.port_or_known_default()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
    )?;
    let prefix = base.path().trim_end_matches('/');
    let path = url.path();
    let suffix = if prefix.is_empty() {
        path.to_owned()
    } else if path == prefix {
        "/".to_owned()
    } else if let Some(rest) = path.strip_prefix(prefix) {
        require(rest.starts_with('/'))?;
        rest.to_owned()
    } else {
        return Err(DENY);
    };
    require(suffix.starts_with('/'))?;
    let target = match url.query() {
        Some(query) => format!("{suffix}?{query}"),
        None => suffix,
    };
    transport::route(base_origin, &target)?;
    Ok(target)
}
fn plain_url(raw: &str) -> bool {
    !raw.contains('\\') && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
}
fn loopback_origin(url: &str) -> Res<String> {
    require(url.starts_with("http://127.0.0.1:") && plain_url(url))?;
    let parsed = Url::parse(url).map_err(|_| DENY)?;
    let port = parsed.port().ok_or(DENY)?;
    let origin = format!("http://127.0.0.1:{port}");
    require(
        port >= 1024
            && parsed.scheme() == "http"
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.fragment().is_none()
            && parsed.path().len() > 1
            && parsed.origin().ascii_serialization() == origin,
    )?;
    Ok(origin)
}
fn same_loopback(raw: &str, origin: &str) -> bool {
    plain_url(raw)
        && Url::parse(raw).is_ok_and(|url| {
            url.origin().ascii_serialization() == origin
                && url.scheme() == "http"
                && url.username().is_empty()
                && url.password().is_none()
        })
}
fn is_callback(raw: &str, origin: &str) -> bool {
    plain_url(raw)
        && Url::parse(raw).is_ok_and(|url| {
            url.origin().ascii_serialization() == origin
                && url.scheme() == "http"
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == AUTH_CALLBACK
        })
}
fn cleanup_profile(path: &std::path::Path) {
    for _ in 0..40 {
        if !path.exists() || std::fs::remove_dir_all(path).is_ok() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
struct AuthChild {
    child: Arc<Mutex<Child>>,
    _input: Mutex<ChildStdin>,
    profile: PathBuf,
}
struct RepoEntry {
    child: Arc<Mutex<Child>>,
    _input: Mutex<ChildStdin>,
    proxy: Arc<oidc_proxy::Handle>,
}
struct Windows {
    app: tauri::AppHandle,
    dir: PathBuf,
    repos: Mutex<Vec<Arc<RepoEntry>>>,
    auth: Mutex<Vec<Arc<AuthChild>>>,
}
impl Windows {
    fn close_auth(&self) {
        let children: Vec<_> = self.auth.lock().unwrap().drain(..).collect();
        for slot in children {
            terminate(&slot.child);
            cleanup_profile(&slot.profile);
        }
    }
}
fn terminate(child: &Mutex<Child>) {
    let mut child = child.lock().unwrap();
    let _ = child.kill();
    let _ = child.wait();
}
fn entry(key: &str) -> Res<keyring::Entry> {
    keyring::Entry::new(channel::APP_IDENTIFIER, key).map_err(|_| STORE)
}
fn download_target(raw: &str, origin: &str) -> Option<String> {
    if !same_loopback(raw, origin) {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let path = url.path();
    if !path.starts_with('/') || path.contains('\\') {
        return None;
    }
    let mut target = path.to_owned();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    Some(target)
}
fn download_save(
    app: &tauri::AppHandle,
    proxy: &oidc_proxy::Handle,
    runtime: &tokio::runtime::Handle,
    target: &str,
) -> Res<()> {
    let owner = app
        .get_webview_window("main")
        .and_then(|main| main.hwnd().ok());
    let title = HSTRING::from("选择下载文件保存位置");
    let mut file = [0u16; 1024];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFile: PWSTR(file.as_mut_ptr()),
        nMaxFile: file.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_OVERWRITEPROMPT,
        ..Default::default()
    };
    if let Some(owner) = owner {
        dialog.hwndOwner = owner;
    }
    require(unsafe { GetSaveFileNameW(&mut dialog) }.as_bool())?;
    let path = String::from_utf16(&file[..file.iter().position(|c| *c == 0).ok_or(DENY)?])
        .map_err(|_| DENY)?;
    let bytes = runtime.block_on(proxy.download_bytes(target))?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .map_err(|_| DENY)?;
    output.write_all(&bytes).map_err(|_| DENY)?;
    output.flush().map_err(|_| DENY)
}
impl Platform for Windows {
    fn path(&self) -> PathBuf {
        self.dir.clone()
    }
    fn read(&self, k: &str) -> Res<Option<String>> {
        match entry(k)?.get_password() {
            Ok(s) => Ok(Some(s)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(STORE),
        }
    }
    fn write(&self, k: &str, v: Option<&str>) -> Res<()> {
        let e = entry(k)?;
        if let Some(s) = v {
            e.set_password(s).map_err(|_| STORE)
        } else {
            match e.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                _ => Err(STORE),
            }
        }
    }
    fn pick_directory(&self, _default_dir: Option<&str>) -> Res<Option<String>> {
        let owner_raw = self
            .app
            .get_webview_window("main")
            .and_then(|main| main.hwnd().ok())
            .map(|hwnd| hwnd.0 as isize);
        std::thread::spawn(move || -> Res<Option<String>> {
            let hr = unsafe {
                CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
            };
            hr.ok().map_err(|_| DENY)?;
            let result = (|| -> Res<Option<String>> {
                let dialog: IFileOpenDialog =
                    unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }
                        .map_err(|_| DENY)?;
                unsafe {
                    dialog
                        .SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM)
                        .map_err(|_| DENY)?;
                    dialog
                        .SetTitle(&HSTRING::from("选择本地仓库保存目录"))
                        .map_err(|_| DENY)?;
                }
                let owner = owner_raw.map(|raw| windows::Win32::Foundation::HWND(raw as *mut _));
                match unsafe { dialog.Show(owner) } {
                    Ok(()) => {}
                    Err(error) if error.code().0 as u32 == 0x8007_04C7 => return Ok(None),
                    Err(_) => return Err(DENY),
                }
                let item: IShellItem = unsafe { dialog.GetResult() }.map_err(|_| DENY)?;
                let raw = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.map_err(|_| DENY)?;
                let path = take_pwstr(raw);
                require(!path.is_empty() && path.len() <= 32767)?;
                Ok(Some(path))
            })();
            unsafe {
                CoUninitialize();
            }
            result
        })
        .join()
        .map_err(|_| DENY)?
    }
    fn confirm(&self, msg: &str) -> bool {
        let owner = self
            .app
            .get_webview_window("main")
            .and_then(|main| main.hwnd().ok());
        unsafe {
            MessageBoxW(
                owner,
                &HSTRING::from(msg),
                &HSTRING::from(channel::APP_NAME),
                MB_YESNO | MB_DEFBUTTON2,
            ) == IDYES
        }
    }
    fn launch(&self, url: &str, on_exit: Arc<tokio::sync::Notify>) -> Res<()> {
        let _ = loopback_origin(url)?;
        self.close_auth();
        let root = self.dir.join("auth-webview-profiles");
        std::fs::create_dir_all(&root).map_err(|_| STORE)?;
        let profile = root.join(random()?);
        let profile_text = profile.to_str().ok_or(STORE)?.to_owned();
        std::fs::create_dir_all(&profile).map_err(|_| STORE)?;
        let mut child = match Command::new(std::env::current_exe().map_err(|_| DENY)?)
            .arg("--auth")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => {
                cleanup_profile(&profile);
                return Err(DENY);
            }
        };
        let Some(mut input) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            cleanup_profile(&profile);
            return Err(DENY);
        };
        let init = json!({
            "url": url,
            "profile": profile_text,
            "surface": main_surface(&self.app),
        });
        if writeln!(input, "{}", init).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            cleanup_profile(&profile);
            return Err(DENY);
        }
        let slot = Arc::new(AuthChild {
            child: Arc::new(Mutex::new(child)),
            _input: Mutex::new(input),
            profile,
        });
        self.auth.lock().unwrap().push(slot.clone());
        let app = self.app.clone();
        let started = std::time::Instant::now();
        std::thread::spawn(move || loop {
            let exited = {
                let mut child = slot.child.lock().unwrap();
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => true,
                    Ok(None) => false,
                }
            };
            if exited {
                cleanup_profile(&slot.profile);
                on_exit.notify_one();
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.set_focus();
                }
                break;
            }
            if started.elapsed() >= Duration::from_secs(300) {
                terminate(&slot.child);
                cleanup_profile(&slot.profile);
                on_exit.notify_one();
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.set_focus();
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        });
        Ok(())
    }
    fn repo(
        &self,
        _: u64,
        p: &Profile,
        url: &str,
        headers: Vec<CustomHeader>,
        ticket: Option<&str>,
    ) -> Res<()> {
        let (scope, others) = git_scope(p)?;
        require(git_allowed(&scope, &others, url))?;
        let target = git_target(&p.services.git_origin, url)?;
        let excluded_bases: Vec<oidc_proxy::ExcludedBase> = others
            .iter()
            .filter(|other| other.prefix.len() > scope.prefix.len() && !other.prefix.is_empty())
            .map(|other| oidc_proxy::ExcludedBase {
                prefix: other.prefix.clone(),
            })
            .collect();
        let public_origin = transport::base_url(&p.services.git_origin)?
            .origin()
            .ascii_serialization();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|_| NET)?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| NET)?;
        let start_proxy = |ticket: Option<String>| -> Res<oidc_proxy::Handle> {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|_| NET)?;
            listener.set_nonblocking(true).map_err(|_| NET)?;
            let addr = listener.local_addr().map_err(|_| NET)?;
            require(addr.ip().is_loopback() && addr.port() >= 1024)?;
            let port = addr.port();
            let config = oidc_proxy::Config {
                redirect_uri: format!("http://127.0.0.1:{port}/oauth/callback"),
                start_target: target.clone(),
                auth_origin: p.services.git_origin.clone(),
                public_origin: public_origin.clone(),
                public_origins: vec![public_origin.clone()],
                state: random()?,
                issuer: String::new(),
                instance_id: p.instance_id.clone(),
                client: client.clone(),
                mode: oidc_proxy::ProxyMode::Repository,
                custom_headers: headers.clone(),
                excluded_bases: excluded_bases.clone(),
                forgejo_login_path: ticket
                    .as_ref()
                    .map(|_| "/_daydream/forgejo/login".to_owned()),
                window_ticket: ticket,
            };
            let started = {
                let _guard = runtime.enter();
                let listener = tokio::net::TcpListener::from_std(listener).map_err(|_| NET)?;
                oidc_proxy::start(listener, config).now_or_never()
            };
            let Some(started) = started else {
                return Err(NET);
            };
            let (handle, _) = started?;
            Ok(handle)
        };
        let mut handle = start_proxy(ticket.map(str::to_owned))?;
        if ticket.is_some()
            && tokio::task::block_in_place(|| runtime.block_on(handle.preflight_forgejo()))
                .is_err()
        {
            let _ = tokio::task::block_in_place(|| runtime.block_on(handle.shutdown()));
            handle = start_proxy(None)?;
        }
        let port = Url::parse(handle.entry_url())
            .ok()
            .and_then(|value| value.port())
            .ok_or(NET)?;
        let handle = Arc::new(handle);
        let origin = format!("http://127.0.0.1:{port}");
        let entry = handle.entry_url().to_owned();
        let scope_key = format!(
            "{:x}",
            Sha256::digest(format!("{}|{}", p.instance_id, p.services.git_origin))
        );
        let profile_dir = self
            .dir
            .join("git-webview-profiles")
            .join(p.instance_id.as_str())
            .join(scope_key);
        std::fs::create_dir_all(&profile_dir).map_err(|_| STORE)?;
        let profile_text = profile_dir.to_str().ok_or(STORE)?.to_owned();
        let mut child = match Command::new(std::env::current_exe().map_err(|_| DENY)?)
            .arg("--repository")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => {
                handle.stop();
                return Err(DENY);
            }
        };
        let Some(mut input) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            handle.stop();
            return Err(DENY);
        };
        let Some(output) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            handle.stop();
            return Err(DENY);
        };
        let init = json!({
            "url": entry,
            "origin": origin,
            "profile": profile_text,
            "title": channel::REPO_WINDOW_TITLE,
            "surface": main_surface(&self.app),
        });
        if writeln!(input, "{}", init).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            handle.stop();
            return Err(DENY);
        }
        let child = Arc::new(Mutex::new(child));
        let entry_guard = Arc::new(RepoEntry {
            child: child.clone(),
            _input: Mutex::new(input),
            proxy: handle.clone(),
        });
        self.close_repos();
        self.repos.lock().unwrap().push(entry_guard);
        let app = self.app.clone();
        let proxy = handle;
        std::thread::spawn(move || {
            let reader = BufReader::new(output);
            for line in reader.lines().map_while(Result::ok) {
                let Ok(payload) = serde_json::from_str::<Value>(&line) else {
                    break;
                };
                if payload["action"] != "download" {
                    break;
                }
                let Some(url) = payload["url"].as_str() else {
                    break;
                };
                let Some(target) = download_target(url, &origin) else {
                    break;
                };
                let app = app.clone();
                let proxy = proxy.clone();
                let runtime = runtime.clone();
                std::thread::spawn(move || {
                    let _ = download_save(&app, &proxy, &runtime, &target);
                });
            }
            proxy.stop();
            terminate(&child);
        });
        Ok(())
    }
    fn close_repos(&self) {
        for entry in self.repos.lock().unwrap().drain(..) {
            entry.proxy.stop();
            terminate(&entry.child);
        }
        self.close_auth();
    }
    fn post(&self, packet: Value, g: u64) {
        let Some(main) = self.app.get_webview_window("main") else {
            return;
        };
        let app = self.app.clone();
        let _ = main.with_webview(move |view| unsafe {
            let Ok(core) = view.controller().CoreWebView2() else {
                return;
            };
            if source(&core).as_deref() != Ok(DOCUMENT) {
                return;
            }
            let host = app.state::<Arc<Host>>();
            let s = host.lock();
            let data = if s.generation == g {
                packet
            } else if packet["event"]["kind"] == "connection_invalidated" {
                json!({"subscriptionId":packet["subscriptionId"],"oldGeneration":packet["event"]["oldGeneration"],"error":CHANGED})
            } else if packet["id"].is_string() {
                json!({"id":packet["id"],"error":CHANGED})
            } else {
                return;
            };
            let _ = core.PostWebMessageAsJson(&HSTRING::from(data.to_string()));
        });
    }
}
fn source(core: &ICoreWebView2) -> Res<String> {
    let mut s = PWSTR::null();
    unsafe { core.Source(&mut s).map_err(|_| DENY)? };
    Ok(take_pwstr(s))
}
fn install(core: ICoreWebView2, host: Arc<Host>) -> windows::core::Result<()> {
    let mut cookie = 0;
    let main = core.clone();
    unsafe {
        core.add_WebMessageReceived(
            &WebMessageReceivedEventHandler::create(Box::new(move |sender, event| {
                let (Some(sender), Some(event)) = (sender, event) else {
                    return Ok(());
                };
                let mut origin = PWSTR::null();
                event.Source(&mut origin)?;
                let frame = Frame {
                    main: true,
                    host: sender == main && source(&sender).as_deref() == Ok(DOCUMENT),
                    source: take_pwstr(origin),
                };
                if frame.verify().is_err() {
                    return Ok(());
                }
                let mut raw = PWSTR::null();
                event.TryGetWebMessageAsString(&mut raw)?;
                tauri::async_runtime::spawn(host.clone().dispatch(frame, take_pwstr(raw)));
                Ok(())
            })),
            &mut cookie,
        )?;
        core.Navigate(w!("http://tauri.localhost/native.html"))?;
    }
    Ok(())
}
pub fn run() {
    if !tauri::webview_version()
        .ok()
        .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
        .is_some_and(|v| v >= 130)
    {
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--repository") {
        let _ = repository();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--auth") {
        let _ = auth_window();
        return;
    }
    let app = tauri::Builder::default()
        .setup(|app| {
            if app.config().identifier.as_str() != channel::APP_IDENTIFIER {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!(
                        "应用标识与发布通道不匹配：期望 {}，实际 {}",
                        channel::APP_IDENTIFIER,
                        app.config().identifier
                    ),
                )
                .into());
            }
            let os = Arc::new(Windows {
                app: app.handle().clone(),
                dir: app.path().app_local_data_dir()?,
                repos: Default::default(),
                auth: Default::default(),
            });
            let host = Host::new(os.clone())?;
            app.manage(host.clone());
            app.manage(os);
            let main = WebviewWindowBuilder::new(
                app,
                "main",
                WebviewUrl::External("about:blank".parse()?),
            )
            .title(channel::APP_NAME)
            .inner_size(1060.0, 760.0)
            .devtools(false)
            .on_navigation(|u| matches!(u.as_str(), "about:blank" | DOCUMENT))
            .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
            .on_download(|_, _| false)
            .build()?;
            main.with_webview(move |v| unsafe {
                if let Ok(core) = v.controller().CoreWebView2() {
                    let _ = install(core, host);
                }
            })?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("host initialization failed");
    app.run(|app, event| {
        if let tauri::RunEvent::Exit = event {
            let h = app.state::<Arc<Host>>();
            tauri::async_runtime::block_on(async {
                let leases = {
                    let mut s = h.lock();
                    s.stop.send_replace(true);
                    let mut leases: Vec<_> = s.readers.drain().map(|(_, v)| v).collect();
                    leases.extend(s.relay.take());
                    leases
                };
                let _ = h.shutdown();
                for lease in leases {
                    let _ = lease.revoke().await;
                }
            });
        }
    });
}
// Isolated repository surface. It never receives credentials or
// gateway headers: every resource is served by the parent loopback proxy.
fn repository() -> Res<()> {
    let mut init = String::new();
    std::io::stdin().read_line(&mut init).map_err(|_| DENY)?;
    let input: Value = serde_json::from_str(&init).map_err(|_| DENY)?;
    init.zeroize();
    let url = input["url"].as_str().ok_or(DENY)?;
    let origin = input["origin"].as_str().ok_or(DENY)?;
    let loopback = loopback_origin(url)?;
    require(loopback == origin && same_loopback(url, origin))?;
    require(input["title"].as_str() == Some(channel::REPO_WINDOW_TITLE))?;
    let entry = url.to_owned();
    let origin = origin.to_owned();
    let profile = PathBuf::from(input["profile"].as_str().ok_or(DENY)?);
    let parent:ParentSurface=serde_json::from_value(input["surface"].clone()).map_err(|_| DENY)?;
    require(
        profile.is_absolute()
            && profile.components().all(|part| {
                !matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
            && profile.components().any(|part| {
                matches!(part, std::path::Component::Normal(name) if name.to_str() == Some("git-webview-profiles"))
            }),
    )?;
    std::fs::create_dir_all(&profile).map_err(|_| STORE)?;
    std::thread::spawn(|| {
        let mut sink = [0u8; 64];
        loop {
            match std::io::stdin().read(&mut sink) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });
    let mut context = wry::WebContext::new(Some(profile));
    let loop_ = tao::event_loop::EventLoop::new();
    let window=parent.open(&loop_,channel::REPO_WINDOW_TITLE)?;

    let nav_origin = origin.clone();
    let download_origin = origin.clone();
    let resource_origin = origin.clone();
    let view = wry::WebViewBuilder::new_with_web_context(&mut context)
        .with_devtools(false)
        .with_navigation_handler(move |target| same_loopback(&target, &nav_origin))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_download_started_handler(move |url, _| {
            if same_loopback(&url, &download_origin) {
                let line = json!({"action":"download","url":url}).to_string();
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
            false
        })
        .build(&window)
        .map_err(|_| DENY)?;
    let core = view.webview();
    let mut token = 0;
    unsafe {
        core.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
            .map_err(|_| DENY)?;
        core.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(move |_, event| {
                if let Some(event) = event {
                    if let Ok(request) = event.Request() {
                        let mut uri = PWSTR::null();
                        let allowed = request.Uri(&mut uri).is_ok()
                            && same_loopback(&take_pwstr(uri), &resource_origin);
                        if !allowed {
                            let _ = request.SetUri(w!("about:blank"));
                        }
                    }
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|_| DENY)?;
    }
    view.load_url(&entry).map_err(|_| DENY)?;
    let _ = window.set_focus();
    loop_.run(move |event, _, flow| {
        let _keep = (&window, &view, &context);
        *flow = tao::event_loop::ControlFlow::WaitUntil(std::time::Instant::now()+Duration::from_millis(100));
        if parent.fit(&window,false).is_err(){*flow=tao::event_loop::ControlFlow::Exit;return;}
        if matches!(
            event,
            tao::event::Event::WindowEvent {
                event: tao::event::WindowEvent::CloseRequested,
                ..
            }
        ) {
            *flow = tao::event_loop::ControlFlow::Exit;
        }
    })
}
fn auth_window() -> Res<()> {
    // Standalone restricted Wry window: no Tauri, IPC, bridge or injected script.
    let mut init = String::new();
    std::io::stdin().read_line(&mut init).map_err(|_| DENY)?;
    let input: Value = serde_json::from_str(&init).map_err(|_| DENY)?;
    init.zeroize();
    let url = input["url"].as_str().ok_or(DENY)?;
    let entry = url.to_owned();
    let origin = loopback_origin(url)?;
    let parent:ParentSurface=serde_json::from_value(input["surface"].clone()).map_err(|_| DENY)?;
    let cancel_url = format!("{origin}/oauth/callback?error=access_denied");
    // Closing the inherited stdin pipe means the parent is gone: fail closed.
    std::thread::spawn(|| {
        let mut sink = [0u8; 64];
        loop {
            match std::io::stdin().read(&mut sink) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });
    let profile = PathBuf::from(input["profile"].as_str().ok_or(DENY)?);
    require(
        profile.is_absolute()
            && profile
                .parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str())
                == Some("auth-webview-profiles")
            && profile.components().all(|part| {
                !matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            }),
    )?;
    std::fs::create_dir_all(&profile).map_err(|_| STORE)?;
    let closed = Arc::new(AtomicBool::new(false));
    let finished = closed.clone();
    let callback_seen = Arc::new(AtomicBool::new(false));
    let callback_started = callback_seen.clone();
    let callback_done = callback_seen.clone();
    let callback_watch = callback_seen.clone();
    let cancel_mode = Arc::new(AtomicBool::new(false));
    let cancel_check = cancel_mode.clone();
    let entry_ready = Arc::new(AtomicBool::new(false));
    let entry_nav = entry_ready.clone();
    let callback_origin = origin.clone();
    let callback_check = origin.clone();
    let resources_origin = origin;
    let navigation = move |raw: &str| {
        if is_callback(raw, &callback_origin) {
            callback_started.store(true, Ordering::SeqCst);
        } else if raw != entry && same_loopback(raw, &callback_origin) {
            entry_nav.store(true, Ordering::SeqCst);
        }
        same_loopback(raw, &callback_origin)
    };
    let resources = move |raw: &str| same_loopback(raw, &resources_origin);
    let mut context = wry::WebContext::new(Some(profile));
    let loop_ = tao::event_loop::EventLoop::new();
    let window=parent.open(&loop_,channel::AUTH_WINDOW_TITLE)?;
    let painted = Arc::new(AtomicBool::new(false));
    let ready = painted.clone();
    let view = wry::WebViewBuilder::new_with_web_context(&mut context)
        .with_devtools(false)
        .with_navigation_handler(move |target| navigation(&target))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_download_started_handler(|_, _| false)
        .build(&window)
        .map_err(|_| DENY)?;
    let core = view.webview();
    let mut resource_token = 0;
    let mut navigation_token = 0;
    unsafe {
        core.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
            .map_err(|_| DENY)?;
        core.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(move |_, event| {
                if let Some(event) = event {
                    if let Ok(request) = event.Request() {
                        let mut uri = PWSTR::null();
                        if request.Uri(&mut uri).is_err()
                            || !resources(&take_pwstr(uri))
                        {
                            let _ = request.SetUri(w!("about:blank"));
                        }
                    }
                }
                Ok(())
            })),
            &mut resource_token,
        )
        .map_err(|_| DENY)?;
        core.add_NavigationCompleted(
            &NavigationCompletedEventHandler::create(Box::new(move |sender, _| {
                let loaded = sender.as_ref().is_some_and(|sender| {
                    source(sender).is_ok_and(|uri| is_callback(&uri, &callback_check))
                });
                ready.store(true, Ordering::SeqCst);
                if loaded
                    || (!cancel_check.load(Ordering::SeqCst)
                        && callback_done.load(Ordering::SeqCst))
                {
                    finished.store(true, Ordering::SeqCst);
                }
                Ok(())
            })),
            &mut navigation_token,
        )
        .map_err(|_| DENY)?;
    }
    view.load_url(url).map_err(|_| DENY)?;
    let opened = std::time::Instant::now();
    let mut visible = false;
    let mut cancel_started: Option<std::time::Instant> = None;
    let mut cancel_sent = false;
    let mut drain_started: Option<std::time::Instant> = None;
    loop_.run(move |event, _, flow| {
        let _keep = (&window, &view, &context);
        *flow = tao::event_loop::ControlFlow::WaitUntil(std::time::Instant::now()+Duration::from_millis(100));
        if parent.fit(&window,false).is_err(){*flow=tao::event_loop::ControlFlow::Exit;return;}
        if closed.load(Ordering::SeqCst) {
            *flow = tao::event_loop::ControlFlow::Exit;
            return;
        }
        if matches!(
            event,
            tao::event::Event::WindowEvent {
                event: tao::event::WindowEvent::CloseRequested,
                ..
            }
        ) {
            let now = std::time::Instant::now();
            if cancel_started.is_none() && drain_started.is_none() {
                if callback_watch.load(Ordering::SeqCst) {
                    drain_started = Some(now);
                } else {
                    cancel_mode.store(true, Ordering::SeqCst);
                    cancel_started = Some(now);
                }
            }
        }
        if !visible && !callback_watch.load(Ordering::SeqCst)
            && (painted.load(Ordering::SeqCst) || opened.elapsed() >= Duration::from_secs(5)) {
            window.set_visible(true);
            window.set_focus();
            visible = true;
        }
        if cancel_started.is_some() && !cancel_sent && entry_ready.load(Ordering::SeqCst) {
            cancel_sent = true;
            if view.load_url(&cancel_url).is_err() {
                *flow = tao::event_loop::ControlFlow::Exit;
                return;
            }
        }
        let now = std::time::Instant::now();
        let deadline = cancel_started
            .or(drain_started)
            .map(|started| started + Duration::from_secs(2));
        if deadline.is_some_and(|deadline| now >= deadline) {
            *flow = tao::event_loop::ControlFlow::Exit;
        } else if deadline.is_some() || callback_watch.load(Ordering::SeqCst) {
            *flow = tao::event_loop::ControlFlow::WaitUntil(now + Duration::from_millis(50));
        }
    })
}
