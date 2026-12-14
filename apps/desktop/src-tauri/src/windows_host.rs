use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_runtime_wry::{tao, wry};
use webview2_com::{
    take_pwstr, Microsoft::Web::WebView2::Win32::*, WebMessageReceivedEventHandler,
    WebResourceRequestedEventHandler,
};
use windows::{
    core::{w, HSTRING, PWSTR},
    Win32::{
        Security::Credentials::*,
        UI::{Controls::Dialogs::*, Shell::ShellExecuteW, WindowsAndMessaging::*},
    },
};
use wry::WebViewExtWindows;
const DOCUMENT: &str = "http://tauri.localhost/native.html";
struct Windows {
    app: tauri::AppHandle,
    dir: PathBuf,
    repos: Mutex<Vec<Arc<Mutex<Child>>>>,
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
        require(url.starts_with("https://"))?;
        require(
            unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(url), None, None, SW_SHOW) }.0
                as isize
                > 32,
        )
    }
    fn repo(&self, g: u64, p: &Profile, url: &str, _: Option<Header>) -> Res<()> {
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
    let app = tauri::Builder::default()
        .setup(|app| {
            let os = Arc::new(Windows {
                app: app.handle().clone(),
                dir: app.path().app_local_data_dir()?,
                repos: Default::default(),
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
        let request = transport::Clients::new()?.git.get(url);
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
    let origin = p.services.git_origin;
    let allowed = move |s: &str| {
        Url::parse(s).is_ok_and(|u| {
            u.origin().ascii_serialization() == origin
                && u.username().is_empty()
                && u.password().is_none()
        })
    };
    require(allowed(&url))?;
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(STORE)?)
        .join("DaydreamHotel/git-webview-profiles")
        .join(p.instance_id);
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
