use super::*;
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
    core::{w, HSTRING, PWSTR},
    Win32::{
        Security::Credentials::*,
        UI::{Controls::Dialogs::*, WindowsAndMessaging::*},
    },
};
use wry::WebViewExtWindows;
const DOCUMENT: &str = "http://tauri.localhost/native.html";
const AUTH_CALLBACK: &str = "/oauth/callback";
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
struct Windows {
    app: tauri::AppHandle,
    dir: PathBuf,
    repos: Mutex<Vec<Arc<Mutex<Child>>>>,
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
    keyring::Entry::new("org.daydream.hotel", key).map_err(|_| STORE)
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
    fn edit(&self, service: &str) -> Res<Option<Header>> {
        let mut name = [0u16; 128];
        let mut value = [0u16; 768];
        let title = HSTRING::from(format!("Daydream · {service}"));
        let info = CREDUI_INFOW {
            cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
            pszCaptionText: windows::core::PCWSTR(title.as_ptr()),
            pszMessageText: w!(
                "Enter the gateway header name and value. Enter CLEAR to remove it."
            ),
            ..Default::default()
        };
        let rc = unsafe {
            CredUIPromptForCredentialsW(
                Some(&info),
                w!("Daydream"),
                None,
                0,
                &mut name,
                &mut value,
                None,
                CREDUI_FLAGS_GENERIC_CREDENTIALS
                    | CREDUI_FLAGS_ALWAYS_SHOW_UI
                    | CREDUI_FLAGS_DO_NOT_PERSIST,
            )
        };
        let text = |b: &[u16]| {
            String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())])
        };
        let mut h = Header(text(&name), text(&value));
        name.zeroize();
        value.zeroize();
        if rc.0 == 1223 {
            return Ok(None);
        }
        require(rc.0 == 0)?;
        if h.0 == "CLEAR" {
            h = Header(String::new(), String::new())
        }
        Ok(Some(h))
    }
    fn confirm(&self, msg: &str) -> bool {
        unsafe {
            MessageBoxW(
                None,
                &HSTRING::from(msg),
                w!("Daydream Hotel"),
                MB_YESNO | MB_DEFBUTTON2,
            ) == IDYES
        }
    }
    fn launch(&self, url: &str) -> Res<()> {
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
        if writeln!(input, "{}", json!({"url": url, "profile": profile_text})).is_err() {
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
                break;
            }
            if started.elapsed() >= Duration::from_secs(300) {
                terminate(&slot.child);
                cleanup_profile(&slot.profile);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        });
        Ok(())
    }
    fn repo(&self, g: u64, p: &Profile, url: &str, _: Option<Header>) -> Res<()> {
        let (scope, others) = git_scope(p)?;
        require(git_allowed(&scope, &others, url))?;
        let mut child = Command::new(std::env::current_exe().map_err(|_| DENY)?)
            .arg("--repository")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| DENY)?;
        let host = Arc::downgrade(self.app.state::<Arc<Host>>().inner());
        let mut input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        // The bootstrap contains no gateway header. Each subsequent use
        // requires its own grant from the parent over inherited pipes.
        if writeln!(input, "{}", json!([p, url])).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DENY);
        }
        let child = Arc::new(Mutex::new(child));
        let mut repos = self.repos.lock().unwrap();
        repos.retain(|c| c.lock().unwrap().try_wait().ok().flatten().is_none());
        repos.push(child.clone());
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            while let Ok(kind) = rx.recv() {
                let Some(host) = host.upgrade() else { break };
                if !matches!(kind.as_str(), "open" | "request") {
                    break;
                }
                if host
                    .with_repo(g, |_, header| {
                        let grant = if kind == "request" { header } else { None };
                        if writeln!(input, "{}", json!(grant)).is_ok()
                            && rx.recv_timeout(Duration::from_secs(5)).as_deref() == Ok("done")
                        {
                            return Ok(());
                        }
                        terminate(&child);
                        Err(DENY)
                    })
                    .is_err()
                {
                    break;
                }
            }
            terminate(&child);
        });
        Ok(())
    }
    fn close_repos(&self) {
        for child in self.repos.lock().unwrap().drain(..) {
            terminate(&child);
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
            .title("Daydream Hotel")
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
// Keep the parent's state lock until the actual side effect has completed.
// A lost or malformed grant terminates this isolated process fail-closed.
fn granted<T>(kind: &str, use_grant: impl FnOnce(Option<Header>) -> T) -> T {
    static PIPE: Mutex<()> = Mutex::new(());
    let _guard = PIPE.lock().unwrap();
    let mut reply = String::new();
    println!("{kind}");
    if std::io::stdin().read_line(&mut reply).is_err() {
        std::process::exit(1);
    }
    let Ok(header) = serde_json::from_str::<Option<Header>>(&reply) else {
        std::process::exit(1)
    };
    reply.zeroize();
    let result = use_grant(header);
    println!("done");
    result
}
fn download(url: String) -> Res<()> {
    let mut file = [0u16; 1024];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFile: PWSTR(file.as_mut_ptr()),
        nMaxFile: file.len() as u32,
        Flags: OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_OVERWRITEPROMPT,
        ..Default::default()
    };
    require(unsafe { GetSaveFileNameW(&mut dialog) }.as_bool())?;
    let path = String::from_utf16(&file[..file.iter().position(|c| *c == 0).ok_or(DENY)?])
        .map_err(|_| DENY)?;
    let rt = tokio::runtime::Runtime::new().map_err(|_| NET)?;
    let bytes = rt.block_on(async {
        let client = if url.starts_with("https://") {
            transport::Clients::new()?.git
        } else {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(45))
                .build()
                .map_err(|_| NET)?
        };
        let request = client.get(url.as_str());
        let request = granted("request", |header| match header {
            Some(h) => request.header(h.0, h.1),
            None => request,
        });
        let r = request.send().await.map_err(|_| NET)?;
        require(r.status().is_success())?;
        transport::bytes(r, 64 * 1024 * 1024).await
    })?;
    std::fs::File::create_new(path)
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|_| DENY)
}
fn repository() -> Res<()> {
    // Run Wry without Tauri initialization or IPC in this process.
    let mut init = String::new();
    std::io::stdin().read_line(&mut init).map_err(|_| DENY)?;
    let (p, url): (Profile, String) = serde_json::from_str(&init).map_err(|_| DENY)?;
    p.validate()?;
    let (base, others) = git_scope(&p)?;
    require(git_allowed(&base, &others, &url))?;
    let allowed = move |raw: &str| git_allowed(&base, &others, raw);
    let scope = format!(
        "{:x}",
        Sha256::digest(format!("{}|{}", p.instance_id, p.services.git_origin))
    );
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(STORE)?)
        .join("DaydreamHotel/git-webview-profiles")
        .join(p.instance_id.as_str())
        .join(scope);
    std::fs::create_dir_all(&dir).map_err(|_| STORE)?;
    let mut context = wry::WebContext::new(Some(dir));
    let loop_ = tao::event_loop::EventLoop::new();
    let window = granted("open", |_| {
        tao::window::WindowBuilder::new()
            .with_title("Git")
            .build(&loop_)
    })
    .map_err(|_| DENY)?;
    let nav = allowed.clone();
    let dl = allowed.clone();
    let view = wry::WebViewBuilder::new_with_web_context(&mut context)
        .with_devtools(false)
        .with_navigation_handler(move |u| nav(&u))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_download_started_handler(move |url, _| {
            if dl(&url) {
                std::thread::spawn(move || {
                    let _ = download(url);
                });
            }
            false
        })
        .build(&window)
        .map_err(|_| DENY)?;
    let core = view.webview();
    let mut cookie = 0;
    unsafe {
        core.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
            .map_err(|_| DENY)?;
        core.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(move |_, e| {
                let result = (|| -> windows::core::Result<()> {
                    let Some(e) = e else {std::process::exit(1)};
                    let r = e.Request()?;
                    let mut uri = PWSTR::null();
                    r.Uri(&mut uri)?;
                    if allowed(&take_pwstr(uri)) {
                        granted("request", |header| -> windows::core::Result<()> {
                            if let Some(h) = header {
                                r.Headers()?
                                    .SetHeader(&HSTRING::from(&h.0), &HSTRING::from(&h.1))?;
                            }
                            Ok(())
                        })?;
                    } else {
                        r.SetUri(w!("about:blank"))?;
                    }
                    Ok(())
                })();
                // An interceptor error must never allow an unprotected request.
                if result.is_err() {std::process::exit(1);}
                Ok(())
            })),
            &mut cookie,
        )
        .map_err(|_| DENY)?;
    }
    view.load_url(&url).map_err(|_| DENY)?;
    loop_.run(move |event, _, flow| {
        let _keep = (&window, &view, &context);
        *flow = tao::event_loop::ControlFlow::Wait;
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
    let cancel_url = format!("{origin}/oauth/callback?error=access_denied");
    // Closing the inherited stdin pipe means the parent is gone: fail closed.
    std::thread::spawn(|| {
        let mut sink = [0u8; 64];
        loop {
            match std::io::stdin().read(&mut sink) {
                Ok(0) | Err(_) => std::process::exit(1),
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
    let window = tao::window::WindowBuilder::new()
        .with_title("Daydream Hotel")
        .with_inner_size(tao::dpi::LogicalSize::new(520.0, 720.0))
        .build(&loop_)
        .map_err(|_| DENY)?;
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
                let result = (|| -> windows::core::Result<()> {
                    let Some(event) = event else {
                        std::process::exit(1);
                    };
                    let request = event.Request()?;
                    let mut uri = PWSTR::null();
                    request.Uri(&mut uri)?;
                    if !resources(&take_pwstr(uri)) {
                        request.SetUri(w!("about:blank"))?;
                    }
                    Ok(())
                })();
                if result.is_err() {
                    std::process::exit(1);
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
    let mut cancel_started: Option<std::time::Instant> = None;
    let mut cancel_sent = false;
    let mut drain_started: Option<std::time::Instant> = None;
    loop_.run(move |event, _, flow| {
        let _keep = (&window, &view, &context);
        *flow = tao::event_loop::ControlFlow::Wait;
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
            *flow = tao::event_loop::ControlFlow::WaitUntil(
                now + Duration::from_millis(50),
            );
        }
    })
}
