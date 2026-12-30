//! One coordinator per product, release channel and interactive Windows session.
//! Accounts never share a listener, Edge user-data directory or activation ticket.
use super::*;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    path::Path,
    process::{Child, Command},
    sync::{
        Mutex as SyncMutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{sync::mpsc, task::JoinHandle};
use uuid::Uuid;
#[cfg(test)]
mod tests;
mod tray;
enum Event {
    Manager,
    Open(String),
    Shortcut(String),
    Quit,
}
static THEME_CHANGED: AtomicBool = AtomicBool::new(false);
pub(super) fn theme_changed() {
    THEME_CHANGED.store(true, Ordering::Relaxed);
}
static TX: OnceLock<mpsc::Sender<Event>> = OnceLock::new();
static STATUS: SyncMutex<BTreeMap<String, &'static str>> = SyncMutex::new(BTreeMap::new());
static SHORTCUTS: SyncMutex<BTreeMap<u16, VecDeque<String>>> = SyncMutex::new(BTreeMap::new());
fn send(msg: Event) -> bool {
    TX.get().is_some_and(|t| t.try_send(msg).is_ok())
}
pub(super) fn running() -> bool {
    TX.get().is_some_and(|tx| !tx.is_closed())
}
pub(super) fn open(target: String) -> bool {
    send(Event::Open(target))
}
pub(super) fn describe(out: &mut Value) {
    if running() {
        out["desktop"] = json!(true);
        out["windows"] = json!(*STATUS.lock().unwrap())
    }
}
// A visible renderer polls one request at a time. Bound the backlog per
// listener and drop the whole queue when that listener loses its window.
fn enqueue_shortcut(port: u16, target: &str) -> io::Result<()> {
    if !shortcut::valid_target(target) {
        return Err(io::Error::other("Invalid launcher"));
    }
    let mut windows = SHORTCUTS.lock().unwrap();
    let queue = windows.entry(port).or_default();
    if queue.len() >= 32 {
        return Err(io::Error::other("Too many pending shortcuts"));
    }
    queue.push_back(target.to_owned());
    Ok(())
}
pub(super) fn take_shortcut(port: u16) -> Option<String> {
    let mut windows = SHORTCUTS.lock().ok()?;
    let queue = windows.get_mut(&port)?;
    let target = queue.pop_front();
    if queue.is_empty() {
        windows.remove(&port);
    }
    target
}
fn clear_shortcuts(port: u16) {
    SHORTCUTS.lock().unwrap().remove(&port);
}
fn allowed(c: &Connection) -> bool {
    c.binding.policy.background
        && c.binding.owner.is_some()
        && c.session.is_some()
        && !c.disconnected
}
struct Window {
    local: Shared,
    server: JoinHandle<io::Result<()>>,
    visible: Option<Child>,
    browser: Option<Arc<SpawnedBrowser>>,
    startup_retry: Option<StartupRetry>,
    verifier: Option<crate::system_verification::Registration>,
    profile: Option<String>,
    scratch: Option<PathBuf>,
    background: Option<reminders::Background>,
    manager: bool,
}
impl Drop for Window {
    fn drop(&mut self) {
        self.server.abort();
        disarm_desktop_window(&self.local);
        if let Some(browser) = self.browser.take() {
            browser.terminate_job();
        }
        if let Some(mut child) = self.visible.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.cleanup();
        clear_shortcuts(self.local.port);
    }
}
fn is_ephemeral_profile(dir: &Path) -> bool {
    // Only a freshly created ephemeral Edge profile is eligible. Never
    // follow a replacement link, walk a parent or remove shared profiles.
    let Some(parent) = dir.parent() else {
        return false;
    };
    if parent != std::env::temp_dir()
        || !dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("daydream-"))
            .is_some_and(|s| Uuid::parse_str(s).is_ok())
    {
        return false;
    }
    let Ok(meta) = dir.symlink_metadata() else {
        return false;
    };
    use std::os::windows::fs::MetadataExt;
    meta.is_dir() && meta.file_attributes() & 0x400 == 0
}
fn ticket_headers(s: &Local) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "origin",
        HeaderValue::from_str(&format!("http://127.0.0.1:{}", s.port)).unwrap(),
    );
    h.insert(
        "x-native-session",
        HeaderValue::from_str(&s.access.lock().unwrap().ticket).unwrap(),
    );
    h
}
struct StartupRetry {
    shortcut: Option<String>,
}
fn should_retry_start(access: &Access, exit: Option<std::process::ExitStatus>) -> bool {
    exit.is_some_and(|status| !status.success())
        && access.boot.is_some()
        && access.born.elapsed() < Duration::from_secs(10)
}

impl Window {
    async fn new(
        dir: &Path,
        product: &str,
        profile: Option<String>,
        manager: bool,
    ) -> io::Result<Self> {
        let (_, local, server) = listener(dir.join("web"), product.to_owned()).await?;
        // Require a registered renderer even for the initial background-only
        // listener. Native auto-restore calls the local handlers directly.
        disarm_desktop_window(&local);
        Ok(Self {
            local,
            server: tokio::spawn(server),
            visible: None,
            browser: None,
            startup_retry: None,
            verifier: None,
            scratch: None,
            background: None,
            profile,
            manager,
        })
    }
    async fn auto(&self) -> bool {
        let Some(profile) = self.profile.as_deref() else {
            return false;
        };
        let h = ticket_headers(&self.local);
        let Ok(Json(info)) = profiles::handle(
            State(self.local.clone()),
            h.clone(),
            Json(json!({"action":"select","target":profile})),
        )
        .await
        else {
            return false;
        };
        if info["signed"] != true {
            return false;
        }
        // Re-read all retention policy from the encrypted record; settings may
        // have changed between the initial list and this session's admission.
        if !self
            .local
            .connection
            .lock()
            .await
            .as_ref()
            .is_some_and(|c| c.binding.can_auto_start())
        {
            return false;
        }
        let reply = call(
            State(self.local.clone()),
            h,
            Json(json!({"command":"me","data":{}})),
        )
        .await;
        reply.is_ok_and(|r| r.status().is_success())
            && self
                .local
                .connection
                .lock()
                .await
                .as_ref()
                .is_some_and(allowed)
    }
    fn cleanup(&mut self) {
        let Some(dir) = self.scratch.take() else {
            return;
        };
        if !is_ephemeral_profile(&dir) {
            return;
        }
        if std::fs::remove_dir_all(&dir).is_err() {
            // Child processes (Crashpad/GPU/NetworkService) may release profile locks
            // briefly after the main Edge process exits; retry cleanly off-thread.
            std::thread::spawn(move || {
                for _ in 0..10 {
                    std::thread::sleep(Duration::from_millis(150));
                    if !is_ephemeral_profile(&dir) || std::fs::remove_dir_all(&dir).is_ok() {
                        break;
                    }
                }
            });
        }
    }
    fn update_profile(&mut self) {
        if let Ok(lock) = self.local.connection.try_lock() {
            if let Some(c) = lock.as_ref() {
                self.profile = c.binding.profile_id().map(str::to_owned);
            } else if self.local.access.lock().unwrap().initial == "new" {
                self.profile = None;
            }
        }
    }
    fn visible(&mut self) -> bool {
        // A failed status query alone is not a close notification. The retained
        // handle identifies the same process even when a compatibility layer
        // cannot report its exit code through Child::try_wait.
        let Some(child) = self.visible.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(status) => status.is_none(),
            Err(_) => self
                .browser
                .as_ref()
                .is_some_and(|browser| browser.is_alive()),
        }
    }
    fn detach_renderer(&mut self) {
        self.verifier = None;
        self.visible = None;
        self.startup_retry = None;
        crate::disarm_desktop_window(&self.local);
        if let Some(browser) = self.browser.take() {
            browser.terminate_job();
        }
        self.cleanup();
    }
    async fn recover_startup(&mut self, edge: &Path) -> bool {
        let Some(retry) = self.startup_retry.take() else {
            return false;
        };
        let exit = self
            .visible
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten());
        let initial = {
            let access = self.local.access.lock().unwrap();
            if !should_retry_start(&access, exit) {
                return false;
            }
            access.initial.clone()
        };
        // Start with a fresh job, private directory and one-time activation.
        let recovered = self
            .show(edge, &initial, retry.shortcut.as_deref())
            .await
            .is_ok();
        self.startup_retry = None;
        recovered
    }
    async fn show(&mut self, edge: &Path, initial: &str, shortcut: Option<&str>) -> io::Result<()> {
        if self.visible() {
            if let Some(t) = shortcut {
                enqueue_shortcut(self.local.port, t)?;
            }
            tray::window(self.visible.as_ref().unwrap().id(), false);
            return Ok(());
        }
        if self.visible.is_some() {
            // An explicit reopen may arrive before the next coordinator tick.
            self.detach_renderer();
        }
        let signed = {
            let mut state = self.local.connection.lock().await;
            if let Some(c) = state.as_mut() {
                c.automation.start_views();
            }
            state
                .as_ref()
                .is_some_and(|c| c.binding.owner.is_some() && c.session.is_some())
        };
        let next_access = Access::new(if signed { "live" } else { initial });
        let boot = next_access.boot.as_deref().unwrap();
        let mut url = format!("http://127.0.0.1:{}/#native={boot}", self.local.port);
        if let Some(target) = shortcut {
            if !shortcut::valid_target(target) {
                return Err(io::Error::other("Invalid launcher"));
            }
            url.push_str("&open=");
            url.push_str(target);
        }
        let profile = std::env::temp_dir().join(format!("daydream-{}", Uuid::new_v4()));
        self.cleanup();
        crate::create_private_temp_dir(&profile)?;
        // Pass the one-time boot token via a user-only (0700-ACL) bootstrap.html
        // redirect rather than msedge.exe CLI argv (`SEC-P1-2`).
        let (bootstrap_path, launch_url) = match crate::write_bootstrap_redirect(&profile, &url) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&profile);
                return Err(err);
            }
        };
        let (mut child, browser) = match crate::SpawnedBrowser::prepare(
            Command::new(edge)
                .arg(format!("--app={launch_url}"))
                .arg("--no-first-run")
                .arg("--no-default-browser-check")
                .args(crate::EDGE_UI_ARGS)
                .arg("--disable-extensions")
                .arg("--disable-background-networking")
                .arg("--disable-sync")
                .arg("--disable-background-mode")
                .arg("--window-size=1280,840")
                .arg(format!("--user-data-dir={}", profile.display())),
            None,
        ) {
            Ok(child) => child,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&profile);
                return Err(err);
            }
        };
        crate::arm_desktop_window(&self.local, next_access, browser.clone(), bootstrap_path);
        self.scratch = Some(profile);
        if let Err(err) = browser.start() {
            disarm_desktop_window(&self.local);
            let _ = child.kill();
            let _ = child.wait();
            self.cleanup();
            return Err(err);
        }
        self.background.take();
        self.verifier = crate::system_verification::register(self.local.port, &child);
        let owner = Arc::downgrade(&browser);
        self.browser = Some(browser);
        self.visible = Some(child);
        self.startup_retry = Some(StartupRetry {
            shortcut: shortcut.map(str::to_owned),
        });
        let theme_port = self.local.port;
        let product = self.local.product.clone();
        tokio::spawn(async move {
            for _ in 0..25 {
                tokio::time::sleep(Duration::from_millis(120)).await;
                if !owner.upgrade().is_some_and(|browser| browser.is_alive()) {
                    break;
                }
                let dark = preferences::effective_dark_mode(&product);
                if crate::system_verification::apply_titlebar_theme(theme_port, dark) {
                    break;
                }
            }
        });
        Ok(())
    }
    async fn hide(&mut self) -> bool {
        self.detach_renderer();
        clear_shortcuts(self.local.port);
        let mut lock = self.local.connection.lock().await;
        let Some(c) = lock.as_mut() else { return false };
        if !allowed(c) {
            return false;
        }
        if let Some(p) = c.privacy.as_mut() {
            p.clear_active();
        }
        c.choices.locks.clear();
        c.runs.end_window();
        c.automation.end_views();
        self.background = reminders::background(&self.local, c);
        true
    }
    async fn release(&mut self) {
        self.background.take();
        crate::disarm_desktop_window(&self.local);
        if let Some(browser) = self.browser.take() {
            browser.terminate_job();
        }
        let mut lock = self.local.connection.lock().await;
        if let Some(c) = lock.take() {
            drop(lock);
            let _ = profiles::release(&c, &self.local.product, false).await;
        }
    }
}
struct Coordinator {
    dir: PathBuf,
    product: String,
    title: String,
    edge: PathBuf,
    windows: Vec<Window>,
}
impl Coordinator {
    fn refresh(&mut self) {
        let mut state = BTreeMap::new();
        for w in &mut self.windows {
            let activated = w.local.access.lock().unwrap().boot.is_none();
            if w.visible.is_some() && activated {
                w.startup_retry = None;
                w.update_profile()
            }
            if let Some(key) = &w.profile {
                state.insert(
                    key.clone(),
                    if w.visible.is_some() {
                        "open"
                    } else {
                        "background"
                    },
                );
            }
        }
        *STATUS.lock().unwrap() = state;
    }
    async fn show(&mut self, event: Event) -> io::Result<()> {
        self.refresh();
        let (manager, profile, initial, target) = match event {
            Event::Manager => (true, None, "manager".to_owned(), None),
            Event::Open(id) if id.is_empty() => (false, None, "new".to_owned(), None),
            Event::Open(id) => (false, Some(id.clone()), id, None),
            Event::Shortcut(t) => {
                let book = profiles::desktop_list(&self.product)
                    .await
                    .unwrap_or_default();
                let profile = shortcut_account(&book, &t);
                (
                    false,
                    profile.clone(),
                    profile.unwrap_or_else(|| "restore".into()),
                    Some(t),
                )
            }
            Event::Quit => return Ok(()),
        };
        if let Some(w) = self
            .windows
            .iter_mut()
            .find(|w| (manager && w.manager) || profile.is_some() && w.profile == profile)
        {
            return w.show(&self.edge, &initial, target.as_deref()).await;
        }
        if self.windows.len() >= 64 {
            return Err(io::Error::other("Account limit"));
        }
        let mut w = Window::new(&self.dir, &self.product, profile, manager).await?;
        w.show(&self.edge, &initial, target.as_deref()).await?;
        self.windows.push(w);
        Ok(())
    }
    async fn initial(&mut self, target: Option<String>) -> io::Result<()> {
        let book = profiles::desktop_list(&self.product)
            .await
            .unwrap_or_default();
        if let Some(t) = target {
            self.show(Event::Shortcut(t)).await?
        } else {
            let primary = initial_profile(&book);
            let mut w = Window::new(&self.dir, &self.product, primary, false).await?;
            w.show(&self.edge, "restore", None).await?;
            self.windows.push(w);
        }
        let mut pending = tokio::task::JoinSet::new();
        for p in rows(&book) {
            if p["policy"]["auto"] != true
                || p["policy"]["keepOnline"] != true
                || p["saved"] != true
            {
                continue;
            }
            let Some(id) = p["id"].as_str() else { continue };
            if self
                .windows
                .iter()
                .any(|w| w.profile.as_deref() == Some(id))
            {
                continue;
            }
            if self.windows.len() + pending.len() >= 63 {
                break;
            }
            let Ok(mut w) = Window::new(&self.dir, &self.product, Some(id.into()), false).await
            else {
                continue;
            };
            pending.spawn(async move {
                if tokio::time::timeout(Duration::from_secs(8), w.auto())
                    .await
                    .unwrap_or(false)
                {
                    if let Some(c) = w.local.connection.lock().await.as_mut() {
                        c.automation.end_views();
                        w.background = reminders::background(&w.local, c);
                    }
                    Some(w)
                } else {
                    None
                }
            });
        }
        while let Some(result) = pending.join_next().await {
            if let Ok(Some(w)) = result {
                self.windows.push(w)
            }
        }
        Ok(())
    }
    fn spawn_end_last(&self) -> tokio::sync::oneshot::Receiver<bool> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let product = self.product.clone();
        let title = self.title.clone();
        tokio::spawn(async move {
            let pref = profiles::desktop_list(&product).await.unwrap_or_default();
            let should_quit = match remembered_exit(&pref) {
                Some(quit) => quit,
                None => {
                    let (stay, remember) = tokio::task::spawn_blocking(move || tray::ask(&title))
                        .await
                        .unwrap_or((false, false));
                    if remember {
                        let _ = profiles::exit_setting(
                            &product,
                            if stay { "stay" } else { "quit" }.to_owned(),
                        )
                        .await;
                    }
                    !stay
                }
            };
            let _ = tx.send(should_quit);
        });
        rx
    }
    async fn tick(&mut self, retiring: &mut tokio::task::JoinSet<()>) -> bool {
        // Coalesce system notifications and preference writes across all
        // visible accounts. Hidden accounts pick up current settings on show.
        if THEME_CHANGED.swap(false, Ordering::Relaxed) {
            let dark = preferences::effective_dark_mode(&self.product);
            for window in &self.windows {
                if window.verifier.is_some() {
                    crate::system_verification::apply_titlebar_theme(window.local.port, dark);
                }
            }
        }
        let mut closed = false;
        for i in (0..self.windows.len()).rev() {
            let w = &mut self.windows[i];
            if w.visible.is_some() && !w.visible() {
                if w.recover_startup(&self.edge).await {
                    continue;
                }
                closed = true;
                if !w.hide().await {
                    let mut retired = self.windows.remove(i);
                    // Release borrowed credentials asynchronously so slow upstream logout
                    // never stalls tray actions, shortcuts or exit handling.
                    retiring.spawn(async move {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(5), retired.release()).await;
                    });
                }
            }
        }
        self.refresh();
        closed && self.windows.iter().all(|w| w.visible.is_none())
    }
}
fn rows(book: &Value) -> &[Value] {
    book["profiles"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}
// The profile book resolves first-use order and explicit changes to the default.
// A window must not infer it from list order, an existing session or a manager.
fn initial_profile(book: &Value) -> Option<String> {
    rows(book)
        .iter()
        .find(|p| p["default"] == true)
        .and_then(|p| p["id"].as_str())
        .map(str::to_owned)
}

fn remembered_exit(book: &Value) -> Option<bool> {
    match book["exit"].as_str() {
        Some("stay") => Some(false),
        Some("quit") => Some(true),
        _ => None,
    }
}

fn shortcut_account(book: &Value, target: &str) -> Option<String> {
    if !shortcut::valid_target(target) {
        return None;
    }
    let (_, wanted) = target.split_once('.')?;
    rows(book).iter().find_map(|p| {
        let user = p["user"].as_str()?.parse().ok()?;
        (shortcut::tag(p["instance"].as_str()?, user) == wanted)
            .then(|| p["id"].as_str().map(str::to_owned))
            .flatten()
    })
}
pub async fn run(dir: PathBuf, product: String, target: Option<String>) -> io::Result<()> {
    use std::fs::{OpenOptions, create_dir_all};
    let channel = preferences::channel().map_err(|_| io::Error::other("Invalid build metadata"))?;
    let base = preferences::root()
        .map_err(|_| io::Error::other("No user directory"))?
        .join("desktop")
        .join(channel)
        .join(&product);
    create_dir_all(&base)?;
    let name = format!("Daydream.Hotel.Desktop.{channel}.{product}");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(base.join("running"))?;
    if let Err(e) = lock.try_lock() {
        for _ in 0..24 {
            if tray::signal(&name, target.as_deref()) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        return Err(e.into());
    }
    let title = match product.as_str() {
        "traveler" => "白日梦酒店",
        "studio" => "造梦空间",
        "admin" => "白日梦酒店后台",
        _ => return Err(io::Error::other("Unknown client")),
    };
    let title = format!(
        "{title}{}",
        if channel == "preview" {
            " · 预览"
        } else {
            ""
        }
    );
    let edge = ["ProgramFiles(x86)", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|p| PathBuf::from(p).join("Microsoft/Edge/Application/msedge.exe"))
        .find(|p| p.is_file())
        .ok_or_else(|| io::Error::other("Microsoft Edge required"))?;
    let (tx, mut rx) = mpsc::channel(32);
    TX.set(tx)
        .map_err(|_| io::Error::other("Desktop already started"))?;
    let _tray = tray::spawn(name, title.clone(), &dir)?;
    let mut manager = Coordinator {
        dir,
        product,
        title,
        edge,
        windows: Vec::new(),
    };
    manager.initial(target).await?;
    let mut poll = tokio::time::interval(Duration::from_millis(250));
    let mut exiting: Option<std::time::Instant> = None;
    let mut exit_prompt: Option<tokio::sync::oneshot::Receiver<bool>> = None;
    let mut retiring = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
          event=rx.recv()=>{
             match event{
               Some(Event::Quit)|None=>{
                  exit_prompt = None;
                  for w in &mut manager.windows{
                     w.startup_retry = None;
                     if w.visible(){tray::window(w.visible.as_ref().unwrap().id(),true)}
                  }
                  exiting=Some(std::time::Instant::now());
               },
               Some(event)=>{
                  if exiting.is_none(){
                     let _=manager.show(event).await;
                     if manager.windows.iter().any(|w| w.visible.is_some()) {
                        exit_prompt = None;
                     }
                  }
               }
             }
          }
          decision = async {
             match exit_prompt.as_mut() {
                Some(rx) => rx.await.ok(),
                None => std::future::pending().await,
             }
          } => {
             exit_prompt = None;
             if decision == Some(true) && manager.windows.iter().all(|w| w.visible.is_none()) {
                break;
             }
          }
          Some(_) = retiring.join_next(), if !retiring.is_empty() => {}
          _=poll.tick()=>{
             if let Some(start)=exiting{
                if !manager.windows.iter_mut().any(|w|w.visible()){break}
                // The browser can veto WM_CLOSE for unsaved changes.
                if start.elapsed()>=Duration::from_secs(4){exiting=None}
             }
             if exiting.is_none() && manager.tick(&mut retiring).await && exit_prompt.is_none() {
                exit_prompt = Some(manager.spawn_end_last());
             }
          }
        }
    }
    let mut shutdown = retiring;
    for mut w in manager.windows {
        shutdown.spawn(async move {
            w.release().await;
        });
    }
    let _ = tokio::time::timeout(Duration::from_secs(6), async {
        while shutdown.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}
