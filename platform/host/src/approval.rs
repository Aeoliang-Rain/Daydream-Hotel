//! The issued guard belongs only to this native connection. Never serialize
//! it into an account, URL, user-controlled header or RPC response.
use super::*;
use reqwest::header::HeaderValue;
use tokio::time::Instant;
use uuid::Uuid;

pub(crate) const GUARD: &str = "x-hotel-privacy";
const TASK: &str = "x-hotel-prompt";
const TERMINAL_CHANNEL_GRACE: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(super) struct Login {
    pub(super) internal: bool,
    pub(super) revision: u64,
    pub(super) origin: String,
}
impl Login {
    pub(super) fn valid(&self, c: &Connection) -> bool {
        #[cfg(any(windows, target_os = "android"))]
        if !c
            .binding
            .services
            .authority()
            .is_ok_and(|origin| origin == self.origin)
        {
            return false;
        }
        !c.disconnected
            && c.login_revision == self.revision
            && c.modes.iter().any(|m| {
                m == if self.internal {
                    "internal"
                } else {
                    "external"
                }
            })
    }
}
pub(super) struct Session {
    pub(super) guard: HeaderValue,
    login: Login,
    launching: Option<Uuid>,
    active: Option<Task>,
}
struct Task {
    id: Uuid,
    is_manage: bool,
    until: Instant,
    channel: Option<Arc<protected::Window>>,
}
impl Task {
    fn close(self) {
        if let Some(window) = &self.channel {
            window.view().close();
        }
        drop(self.channel);
    }
}
fn secret(v: Option<&HeaderValue>) -> Option<HeaderValue> {
    let mut value = v?.clone();
    if value.as_bytes().len() != 43
        || !value
            .as_bytes()
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return None;
    }
    value.set_sensitive(true);
    Some(value)
}
fn invalid() -> (StatusCode, Json<Value>) {
    fail(StatusCode::FORBIDDEN, "PRIVACY_LOGIN_REQUIRED")
}

fn schedule_delayed_channel_drop(channel: Option<Arc<protected::Window>>, grace: Duration) {
    let Some(channel) = channel else {
        return;
    };
    if grace.is_zero() {
        drop(channel);
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep(grace).await;
            drop(channel);
        });
    } else {
        drop(channel);
    }
}

impl Session {
    pub(super) fn receive(login: Login, headers: &HeaderMap) -> Option<Self> {
        if headers.get_all(GUARD).iter().count() != 1 {
            return None;
        }
        Some(Self {
            login,
            guard: secret(headers.get(GUARD))?,
            launching: None,
            active: None,
        })
    }
    #[allow(dead_code)]
    pub(super) fn has_active(&self) -> bool {
        self.launching.is_some()
            || self
                .active
                .as_ref()
                .is_some_and(|a| a.until > Instant::now())
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn install_test_active(&mut self, id: Uuid, is_manage: bool) {
        let kind = if is_manage { "manage" } else { "privacy" };
        let url = Url::parse(&format!("{}/_ddh/{kind}/{id}", self.login.origin))
            .expect("valid test approval url");
        let channel = self
            .login
            .internal
            .then(|| Arc::new(protected::Window::fixture(&url, protected::Kind::Privacy)));
        if let Some(prev) = self.active.replace(Task {
            id,
            is_manage,
            until: Instant::now() + Duration::from_secs(120),
            channel,
        }) {
            prev.close();
        }
    }
    pub(super) fn clear_active(&mut self) {
        self.launching = None;
        if let Some(task) = self.active.take() {
            task.close();
        }
    }
    // Browser exit, timeout and RPC completion may race a later launch.
    // Only full logout/window teardown is allowed to clear unrelated reservations.
    fn finish_task(&mut self, id: Uuid, until: Instant) {
        if self
            .active
            .as_ref()
            .is_some_and(|task| task.id == id && task.until == until)
        {
            if self.launching == Some(id) {
                self.launching = None;
            }
            if let Some(task) = self.active.take() {
                task.close();
            }
        }
    }
    fn retire_active_gracefully(&mut self, grace: Duration) {
        if let Some(task) = self.active.take() {
            schedule_delayed_channel_drop(task.channel, grace);
        }
    }
    fn check(&self, v: &Value) -> Outcome<(Uuid, Url, bool)> {
        let id: Uuid = v["id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        let raw = v["url"].as_str().ok_or_else(invalid)?;
        let url = Url::parse(raw).map_err(|_| invalid())?;
        let is_privacy = raw == format!("{}/_ddh/privacy/{id}", self.login.origin);
        let is_manage = raw == format!("{}/_ddh/manage/{id}", self.login.origin);
        if url.scheme() != "https"
            || url.origin().ascii_serialization() != self.login.origin
            || !(is_privacy || is_manage)
            || v["mode"]
                != if self.login.internal {
                    "internal"
                } else {
                    "external"
                }
        {
            return Err(invalid());
        }
        Ok((id, url, is_manage))
    }
    pub(super) fn prepare(
        &self,
        c: &Connection,
        view: &protected::View,
    ) -> Result<(reqwest::RequestBuilder, interaction::Lease), ()> {
        let active = self
            .active
            .as_ref()
            .filter(|a| a.until > Instant::now())
            .ok_or(())?;
        if !self.login.internal || !self.login.valid(c) {
            return Err(());
        }
        let lease = active
            .channel
            .as_ref()
            .and_then(|v| v.lease(view))
            .ok_or(())?;
        let cookie = c.session.as_ref().ok_or(())?;
        let req = c
            .http
            .post(format!("{}/client/privacy", c.entry))
            .header(GUARD, self.guard.clone())
            .header(TASK, active.id.to_string())
            .header(header::COOKIE, combine(&c.routing, cookie).map_err(|_| ())?)
            .header(header::ORIGIN, &c.entry)
            .header("x-daydream", "4");
        Ok((req, lease))
    }
}

fn spawn_task_watcher(
    weak: std::sync::Weak<Local>,
    session_gen: u64,
    id: Uuid,
    until: Instant,
    exit_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) {
    tokio::spawn(async move {
        match exit_rx {
            Some(rx) => {
                tokio::select! {
                    _ = rx => {}
                    _ = tokio::time::sleep_until(until) => {}
                }
            }
            None => {
                tokio::time::sleep_until(until).await;
            }
        }
        if let Some(shared) = weak.upgrade() {
            let mut lock = shared.connection.lock().await;
            if let Some(c) = lock.as_mut()
                && c.session_gen == session_gen
                && let Some(session) = c.privacy.as_mut()
            {
                session.finish_task(id, until);
            }
        }
    });
}

fn apply_non_pending(c: &mut Connection, cmd: &str, data: &Value, grace: Duration) {
    let Some(session) = c.privacy.as_mut() else {
        return;
    };
    if matches!(cmd, "cancelPrivacy" | "endPrivacyRun")
        && session
            .launching
            .is_some_and(|id| data["prompt"] == id.to_string())
    {
        session.launching = None;
    }
    let should_clear = match session.active.as_ref() {
        Some(active) if cmd == "endPrivacyRun" => {
            data.get("prompt").is_none_or(Value::is_null) || data["prompt"] == active.id.to_string()
        }
        Some(active) => data["prompt"] == active.id.to_string(),
        None => false,
    };
    if should_clear {
        if matches!(cmd, "cancelPrivacy" | "endPrivacyRun") {
            if let Some(task) = session.active.as_ref() {
                session.finish_task(task.id, task.until);
            }
        } else {
            // Terminal polling states (completed / approved / cancelled / expired):
            // remove active task immediately so no new requests can arrive, while
            // keeping the existing channel alive briefly so the 200 OK completion
            // HTML flushes cleanly without losing the response.
            session.retire_active_gracefully(grace);
        }
    }
}

enum LaunchPlan {
    Done,
    Open {
        id: Uuid,
        url: Url,
        is_manage: bool,
        ttl: u64,
        internal: bool,
    },
}

fn plan_present(
    c: &mut Connection,
    cmd: &str,
    data: &Value,
    result: &Value,
    grace: Duration,
    reserve_launch: bool,
) -> Outcome<LaunchPlan> {
    if !matches!(
        cmd,
        "privacyRead" | "cancelPrivacy" | "endPrivacyRun" | "openCloudManage" | "checkManagePrompt"
    ) {
        return Ok(LaunchPlan::Done);
    }
    if cmd == "checkManagePrompt" && result["state"] == "pending" {
        return Ok(LaunchPlan::Done);
    }
    if result["state"] != "pending" || !matches!(cmd, "privacyRead" | "openCloudManage") {
        apply_non_pending(c, cmd, data, grace);
        return Ok(LaunchPlan::Done);
    }
    if !c.privacy.as_ref().is_some_and(|a| a.login.valid(c)) {
        return Err(invalid());
    }
    let account = c.privacy.as_mut().ok_or_else(invalid)?;
    let (id, url, is_manage) = account.check(result)?;
    if is_manage != (cmd == "openCloudManage") {
        return Err(invalid());
    }
    if account.launching.is_some() {
        return Err(fail(StatusCode::CONFLICT, "PRIVACY_IN_PROGRESS"));
    }
    let now = Instant::now();
    if let Some(active) = account.active.as_ref().filter(|a| a.until > now) {
        if active.id == id {
            return Ok(LaunchPlan::Done);
        }
        if cmd == "openCloudManage" && active.is_manage {
            // Retire stale manage task when a new openCloudManage succeeds.
            account.retire_active_gracefully(grace);
        } else {
            return Err(fail(StatusCode::CONFLICT, "PRIVACY_IN_PROGRESS"));
        }
    }
    // A poll never opens a second prompt and never changes presentation paths.
    if data.get("prompt").is_some() {
        return Err(invalid());
    }
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs();
    let ttl = result["expires"]
        .as_u64()
        .ok_or_else(invalid)?
        .saturating_sub(unix)
        .min(180);
    if ttl == 0 {
        return Err(invalid());
    }
    let internal = account.login.internal;
    if reserve_launch {
        account.launching = Some(id);
    }
    Ok(LaunchPlan::Open {
        id,
        url,
        is_manage,
        ttl,
        internal,
    })
}

async fn rollback_launch(weak: &std::sync::Weak<Local>, session_gen: u64, id: Uuid) {
    let Some(shared) = weak.upgrade() else {
        return;
    };
    let mut lock = shared.connection.lock().await;
    if let Some(c) = lock.as_mut()
        && c.session_gen == session_gen
        && let Some(account) = c.privacy.as_mut()
    {
        if account.launching == Some(id) {
            account.launching = None;
        }
        if let Some(task) = account.active.as_ref().filter(|a| a.id == id) {
            account.finish_task(id, task.until);
        }
    }
}

struct LaunchGuard {
    weak: std::sync::Weak<Local>,
    session_gen: u64,
    id: Uuid,
    armed: bool,
}
impl LaunchGuard {
    fn new(s: &Shared, session_gen: u64, id: Uuid) -> Self {
        Self {
            weak: Arc::downgrade(s),
            session_gen,
            id,
            armed: true,
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
    async fn rollback_now(mut self) {
        self.armed = false;
        rollback_launch(&self.weak, self.session_gen, self.id).await;
    }
}
impl Drop for LaunchGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let weak = self.weak.clone();
        let session_gen = self.session_gen;
        let id = self.id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                rollback_launch(&weak, session_gen, id).await;
            });
        }
    }
}

async fn preinstall_active(s: &Shared, session_gen: u64, id: Uuid, task: Task) -> Outcome<()> {
    let mut lock = s.connection.lock().await;
    let Some(c) = lock.as_mut() else {
        task.close();
        return Err(signed_out());
    };
    if c.session_gen != session_gen {
        task.close();
        return Err(signed_out());
    }
    let Some(account) = c.privacy.as_mut() else {
        task.close();
        return Err(invalid());
    };
    if account.launching != Some(id) {
        task.close();
        return Err(fail(StatusCode::CONFLICT, "PRIVACY_IN_PROGRESS"));
    }
    if let Some(prev) = account.active.replace(task) {
        prev.close();
    }
    Ok(())
}

async fn finish_preinstalled_launch(s: &Shared, session_gen: u64, id: Uuid) -> Outcome<()> {
    let mut lock = s.connection.lock().await;
    let Some(c) = lock.as_mut() else {
        return Err(signed_out());
    };
    if c.session_gen != session_gen {
        return Err(signed_out());
    }
    let Some(account) = c.privacy.as_mut() else {
        return Err(invalid());
    };
    if account.launching != Some(id) || !account.active.as_ref().is_some_and(|a| a.id == id) {
        return Err(fail(StatusCode::CONFLICT, "PRIVACY_IN_PROGRESS"));
    }
    account.launching = None;
    Ok(())
}

fn external(url: &Url) -> Result<(), ()> {
    #[cfg(windows)]
    {
        let launch_url = url;
        use windows::{
            Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
            core::{HSTRING, w},
        };
        // SAFETY: the validated HTTPS target lives through the synchronous ShellExecuteW call.
        let opened = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                &HSTRING::from(launch_url.as_str()),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        if opened.0 as isize > 32 {
            Ok(())
        } else {
            Err(())
        }
    }
    #[cfg(target_os = "android")]
    {
        android::privacy(url.as_str())
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = url;
        Err(())
    }
}

fn redact(result: &mut Value) {
    if result["state"] == "pending"
        && result["mode"] == "internal"
        && let Some(obj) = result.as_object_mut()
    {
        obj.remove("url");
    }
}

pub(super) async fn present_shared(
    s: &Shared,
    session_gen: u64,
    cmd: &str,
    data: &Value,
    result: &mut Value,
) -> Outcome<()> {
    let plan = {
        let mut lock = s.connection.lock().await;
        let Some(c) = lock.as_mut() else {
            return Err(signed_out());
        };
        if c.session_gen != session_gen {
            return Err(signed_out());
        }
        let plan = plan_present(c, cmd, data, result, TERMINAL_CHANNEL_GRACE, true)?;
        if matches!(cmd, "privacyRead" | "openCloudManage" | "checkManagePrompt") {
            redact(result);
        }
        plan
    };
    let LaunchPlan::Open {
        id,
        url,
        is_manage,
        ttl,
        internal,
    } = plan
    else {
        return Ok(());
    };
    let mut launch_guard = LaunchGuard::new(s, session_gen, id);
    let until = Instant::now() + Duration::from_secs(ttl);
    let window = internal.then(|| {
        Arc::new(protected::Window::new(
            s,
            url.clone(),
            protected::Kind::Privacy,
            session_gen,
            until,
        ))
    });
    let view = window.as_ref().map(|w| w.view());
    if let Err(err) = preinstall_active(
        s,
        session_gen,
        id,
        Task {
            id,
            is_manage,
            channel: window,
            until,
        },
    )
    .await
    {
        launch_guard.rollback_now().await;
        return Err(err);
    }
    let launch = view.clone();
    if !matches!(
        tokio::task::spawn_blocking(move || match launch {
            Some(v) => protected::open(v),
            None => external(&url),
        })
        .await,
        Ok(Ok(()))
    ) {
        launch_guard.rollback_now().await;
        return Err(invalid());
    }
    if let Err(err) = finish_preinstalled_launch(s, session_gen, id).await {
        launch_guard.rollback_now().await;
        return Err(err);
    }
    launch_guard.disarm();
    let exit = view.map(|view| {
        let (sent, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            view.closed().await;
            let _ = sent.send(());
        });
        rx
    });
    spawn_task_watcher(Arc::downgrade(s), session_gen, id, until, exit);
    if let Some(obj) = result.as_object_mut() {
        obj.insert("promptId".to_owned(), json!(id.to_string()));
        obj.insert("fallbackPollSupported".to_owned(), json!(true));
    }
    Ok(())
}

#[cfg(test)]
pub(super) async fn present(
    c: &mut Connection,
    port: u16,
    cmd: &str,
    data: &Value,
    result: &mut Value,
) -> Outcome<()> {
    present_with_grace(c, port, cmd, data, result, TERMINAL_CHANNEL_GRACE).await
}

#[cfg(test)]
async fn present_with_grace(
    c: &mut Connection,
    port: u16,
    cmd: &str,
    data: &Value,
    result: &mut Value,
    grace: Duration,
) -> Outcome<()> {
    let LaunchPlan::Open {
        id,
        url,
        is_manage,
        ttl,
        internal,
        ..
    } = plan_present(c, cmd, data, result, grace, false)?
    else {
        return Ok(());
    };
    if port != 0 {
        return Err(invalid());
    }
    let channel =
        internal.then(|| Arc::new(protected::Window::fixture(&url, protected::Kind::Privacy)));
    redact(result);
    let account = c.privacy.as_mut().ok_or_else(invalid)?;
    account.active = Some(Task {
        id,
        is_manage,
        channel,
        until: Instant::now() + Duration::from_secs(ttl),
    });
    if let Some(obj) = result.as_object_mut() {
        obj.insert("promptId".to_owned(), json!(id.to_string()));
        obj.insert("fallbackPollSupported".to_owned(), json!(true));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn login_origin_path_and_mode_are_pinned() {
        let mut h = HeaderMap::new();
        let login = || Login {
            internal: false,
            origin: "https://approval.example".into(),
            revision: 1,
        };
        assert!(Session::receive(login(), &h).is_none());
        h.insert(GUARD, "*".repeat(43).parse().unwrap());
        assert!(Session::receive(login(), &h).is_none());
        h.insert(GUARD, "v".repeat(43).parse().unwrap());
        let mut internal = login();
        internal.internal = true;
        assert!(Session::receive(internal, &h).is_some());
        let s = Session::receive(login(), &h).unwrap();
        assert!(s.guard.is_sensitive());
        let id = Uuid::new_v4();
        let u = format!("https://approval.example/_ddh/privacy/{id}");
        let v = json!({"id":id.to_string(),"url":u,"mode":"external"});
        assert!(s.check(&v).is_ok());
        for (field, value) in [
            ("url", format!("{u}?mode=internal")),
            ("url", format!("{u}#more")),
            ("url", u.replace("approval.", "other.")),
            ("url", u.replace("https:", "http:")),
            ("id", Uuid::new_v4().to_string()),
            ("mode", "internal".to_string()),
        ] {
            let mut changed = v.clone();
            changed[field] = json!(value);
            assert!(s.check(&changed).is_err());
        }
        h.append(GUARD, "w".repeat(43).parse().unwrap());
        assert!(Session::receive(login(), &h).is_none());
    }

    fn connection_with_active_prompt(prompt_id: Uuid) -> Connection {
        let mut h = HeaderMap::new();
        h.insert(GUARD, "g".repeat(43).parse().unwrap());
        let mut session = Session::receive(
            Login {
                internal: true,
                origin: "https://approval.example".into(),
                revision: 1,
            },
            &h,
        )
        .unwrap();
        let manage_url =
            Url::parse(&format!("https://approval.example/_ddh/manage/{prompt_id}")).unwrap();
        let channel = Some(Arc::new(protected::Window::fixture(
            &manage_url,
            protected::Kind::Privacy,
        )));
        session.active = Some(Task {
            id: prompt_id,
            is_manage: true,
            until: Instant::now() + Duration::from_secs(120),
            channel,
        });
        let entry = "https://hotel.example".to_owned();
        #[cfg(any(windows, target_os = "android"))]
        let binding = profiles::Binding::new(
            profiles::Route {
                entry: entry.clone(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        #[cfg(any(windows, target_os = "android"))]
        binding.services.test_identity("https://approval.example");
        Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: Some(session),
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding,
            #[cfg(windows)]
            surfaces: None,
            http: crate::AccountHttp::fixture(&entry),
            entry,
            routing: String::new(),
            instance: Uuid::new_v4().to_string(),
            pending: None,
            staged: None,
            login_revision: 1,
            session: None,
            modes: vec!["internal".into()],
            legal: json!({}),
            session_gen: next_session_gen(),
            #[cfg(any(windows, target_os = "android"))]
            verified_custody: None,
            #[cfg(any(windows, target_os = "android"))]
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        }
    }

    #[tokio::test]
    async fn check_manage_prompt_pending_preserves_active_window_until_terminal_or_cancel() {
        let prompt_id = Uuid::new_v4();
        let other_id = Uuid::new_v4();

        // 1. Repeated checkManagePrompt polls returning "pending" must keep session.active alive.
        let mut conn = connection_with_active_prompt(prompt_id);
        for _ in 0..3 {
            let mut pending = json!({"state": "pending"});
            present(
                &mut conn,
                0,
                "checkManagePrompt",
                &json!({"prompt": prompt_id.to_string()}),
                &mut pending,
            )
            .await
            .unwrap();
            let active = conn
                .privacy
                .as_ref()
                .and_then(|s| s.active.as_ref())
                .expect("active manage window must stay alive while pending");
            assert_eq!(active.id, prompt_id);
        }

        // A terminal status for a different prompt ID must not clear the current active task.
        let mut other_done = json!({"state": "completed"});
        present(
            &mut conn,
            0,
            "checkManagePrompt",
            &json!({"prompt": other_id.to_string()}),
            &mut other_done,
        )
        .await
        .unwrap();
        assert!(conn.privacy.as_ref().unwrap().active.is_some());

        // 2. Terminal checkManagePrompt states clear session.active cleanly.
        for terminal_state in ["completed", "cancelled", "expired"] {
            let mut c = connection_with_active_prompt(prompt_id);
            let mut reply = json!({"state": terminal_state});
            present(
                &mut c,
                0,
                "checkManagePrompt",
                &json!({"prompt": prompt_id.to_string()}),
                &mut reply,
            )
            .await
            .unwrap();
            assert!(
                c.privacy.as_ref().unwrap().active.is_none(),
                "expected session.active cleared on checkManagePrompt state={terminal_state}"
            );
        }

        // 3. Explicit cancelPrivacy and endPrivacyRun always clear session.active (even without prompt field).
        for (stop_cmd, payload) in [
            ("cancelPrivacy", json!({"prompt": prompt_id.to_string()})),
            ("endPrivacyRun", json!({"prompt": prompt_id.to_string()})),
            ("endPrivacyRun", json!({"run": "run-without-prompt"})),
        ] {
            let mut c = connection_with_active_prompt(prompt_id);
            let mut reply = json!({"state": "pending"});
            present(&mut c, 0, stop_cmd, &payload, &mut reply)
                .await
                .unwrap();
            assert!(
                c.privacy.as_ref().unwrap().active.is_none(),
                "expected session.active cleared on {stop_cmd} payload={payload}"
            );
        }
    }

    #[tokio::test]
    async fn perf_p1_2_privacy_channel_allows_6_parallel_streams_and_delayed_drop_flushes_inflight()
    {
        let prompt_id = Uuid::new_v4();
        let mut c = connection_with_active_prompt(prompt_id);
        let channel = c
            .privacy
            .as_ref()
            .unwrap()
            .active
            .as_ref()
            .unwrap()
            .channel
            .clone()
            .expect("privacy channel present");

        // Bounded 6-stream concurrency cap: 6 leases succeed, 7th fails while all 6 are held.
        let mut leases = Vec::new();
        for _ in 0..6 {
            leases.push(
                channel
                    .streams
                    .acquire(Duration::from_secs(30))
                    .expect("within 6-stream budget"),
            );
        }
        assert!(
            channel.streams.acquire(Duration::from_secs(30)).is_none(),
            "7th stream must be capped"
        );
        // Drop local channel handle & 5 leases, keep 1 in-flight lease to simulate 200 OK HTML flushing.
        drop(channel);
        leases.truncate(1);
        let inflight = leases.pop().unwrap();
        let inflight_task =
            tokio::spawn(async move { inflight.run(std::future::pending::<()>()).await });

        // Terminal poll clears `session.active` immediately (blocking new requests) while
        // keeping the in-flight lease alive during grace, then cancelling it after grace elapses.
        let mut reply = json!({"state": "completed"});
        present_with_grace(
            &mut c,
            0,
            "checkManagePrompt",
            &json!({"prompt": prompt_id.to_string()}),
            &mut reply,
            Duration::from_millis(80),
        )
        .await
        .unwrap();
        assert!(!c.privacy.as_ref().unwrap().has_active());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !inflight_task.is_finished(),
            "in-flight lease must stay alive during grace window"
        );
        let outcome = tokio::time::timeout(Duration::from_millis(500), inflight_task)
            .await
            .expect("grace task must terminate channel after grace window")
            .unwrap();
        assert!(
            outcome.is_none(),
            "in-flight lease must be cancelled after grace window elapses"
        );
    }

    #[tokio::test]
    async fn sec_p0_3_stale_manage_task_retired_on_new_open_cloud_manage_and_exit_watcher_clears_active()
     {
        let old_id = Uuid::new_v4();
        let new_id = Uuid::new_v4();
        let mut c = connection_with_active_prompt(old_id);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut reply = json!({
            "state": "pending",
            "id": new_id.to_string(),
            "url": format!("https://approval.example/_ddh/manage/{new_id}"),
            "mode": "internal",
            "expires": now_secs + 120
        });
        // Re-entering openCloudManage retires the stale manage task instead of returning 409.
        present(&mut c, 0, "openCloudManage", &json!({}), &mut reply)
            .await
            .unwrap();
        assert_eq!(
            c.privacy.as_ref().unwrap().active.as_ref().unwrap().id,
            new_id
        );

        // Conversely, an active non-manage privacy prompt STILL rejects concurrent openCloudManage with 409.
        c.privacy
            .as_mut()
            .unwrap()
            .active
            .as_mut()
            .unwrap()
            .is_manage = false;
        let third_id = Uuid::new_v4();
        let mut third_reply = json!({
            "state": "pending",
            "id": third_id.to_string(),
            "url": format!("https://approval.example/_ddh/manage/{third_id}"),
            "mode": "internal",
            "expires": now_secs + 120
        });
        assert!(
            present(&mut c, 0, "openCloudManage", &json!({}), &mut third_reply)
                .await
                .is_err()
        );

        // The watcher is bound to this particular installation of the task.
        let until = c.privacy.as_ref().unwrap().active.as_ref().unwrap().until;
        let session_gen = c.session_gen;
        let host: Shared = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("ticket")),
            port: 0,
            product: "traveler".into(),
            connection: tokio::sync::Mutex::new(Some(c)),
        });
        let (tx, rx) = tokio::sync::oneshot::channel();
        spawn_task_watcher(Arc::downgrade(&host), session_gen, new_id, until, Some(rx));
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let guard = host.connection.lock().await;
        assert!(
            !guard
                .as_ref()
                .unwrap()
                .privacy
                .as_ref()
                .unwrap()
                .has_active(),
            "browser exit watcher must clear active task immediately"
        );
    }

    #[tokio::test]
    async fn late_watcher_preserves_new_reservation_and_reissued_task() {
        let id = Uuid::new_v4();
        let mut c = connection_with_active_prompt(id);
        let session = c.privacy.as_mut().unwrap();
        let old = session.active.as_ref().unwrap().until;
        let next = Uuid::new_v4();
        session.launching = Some(next);
        session.finish_task(id, old);
        assert_eq!(session.launching, Some(next));
        session.install_test_active(id, false);
        session.active.as_mut().unwrap().until = old + Duration::from_secs(5);
        session.finish_task(id, old);
        assert_eq!(session.active.as_ref().unwrap().id, id);
        assert_eq!(session.launching, Some(next));
    }

    #[tokio::test]
    async fn concurrent_launch_reservation_blocks_double_launch_and_rolls_back_preinstalled_active()
    {
        let mut c = connection_with_active_prompt(Uuid::new_v4());
        c.privacy.as_mut().unwrap().clear_active();
        let session_gen = c.session_gen;
        let host: Shared = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("ticket")),
            port: 0,
            product: "traveler".into(),
            connection: tokio::sync::Mutex::new(Some(c)),
        });
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        let first_reply = json!({
            "state": "pending",
            "id": first_id.to_string(),
            "url": format!("https://approval.example/_ddh/manage/{first_id}"),
            "mode": "internal",
            "expires": now_secs + 120
        });
        let second_reply = json!({
            "state": "pending",
            "id": second_id.to_string(),
            "url": format!("https://approval.example/_ddh/manage/{second_id}"),
            "mode": "internal",
            "expires": now_secs + 120
        });

        // 1. Reserve launch #1 under lock (simulating present_shared dropping lock to launch).
        let first_url = {
            let mut lock = host.connection.lock().await;
            let conn = lock.as_mut().unwrap();
            let LaunchPlan::Open { id, url, .. } = plan_present(
                conn,
                "openCloudManage",
                &json!({}),
                &first_reply,
                TERMINAL_CHANNEL_GRACE,
                true,
            )
            .unwrap() else {
                panic!("expected LaunchPlan::Open");
            };
            assert_eq!(id, first_id);
            assert!(conn.privacy.as_ref().unwrap().has_active());
            url
        };
        let guard = LaunchGuard::new(&host, session_gen, first_id);

        // 2. Concurrent second launch MUST be rejected with 409 PRIVACY_IN_PROGRESS.
        {
            let mut lock = host.connection.lock().await;
            let conn = lock.as_mut().unwrap();
            let err = plan_present(
                conn,
                "openCloudManage",
                &json!({}),
                &second_reply,
                TERMINAL_CHANNEL_GRACE,
                true,
            )
            .err()
            .expect("concurrent launch must be rejected");
            assert_eq!(err.0, StatusCode::CONFLICT);
            assert_eq!(err.1.0["error"], "PRIVACY_IN_PROGRESS");
        }

        // 3. Pre-install active task (window ordering: active ready BEFORE Activity launch).
        let until = Instant::now() + Duration::from_secs(120);
        preinstall_active(
            &host,
            session_gen,
            first_id,
            Task {
                id: first_id,
                is_manage: true,
                channel: Some(Arc::new(protected::Window::fixture(
                    &first_url,
                    protected::Kind::Privacy,
                ))),
                until,
            },
        )
        .await
        .unwrap();
        {
            let lock = host.connection.lock().await;
            let privacy = lock.as_ref().unwrap().privacy.as_ref().unwrap();
            assert_eq!(privacy.active.as_ref().map(|t| t.id), Some(first_id));
            assert_eq!(privacy.launching, Some(first_id));
        }

        // 4. Simulated launch failure rolls back BOTH `launching` AND pre-installed `active`.
        guard.rollback_now().await;
        {
            let lock = host.connection.lock().await;
            let privacy = lock.as_ref().unwrap().privacy.as_ref().unwrap();
            assert!(!privacy.has_active());
            assert!(privacy.active.is_none());
            assert!(privacy.launching.is_none());
        }

        // 5. After rollback, launch #2 reserves, pre-installs, and finishes cleanly without launching a real browser.
        let second_url = {
            let mut lock = host.connection.lock().await;
            let conn = lock.as_mut().unwrap();
            let LaunchPlan::Open { id, url, .. } = plan_present(
                conn,
                "openCloudManage",
                &json!({}),
                &second_reply,
                TERMINAL_CHANNEL_GRACE,
                true,
            )
            .unwrap() else {
                panic!("expected LaunchPlan::Open");
            };
            assert_eq!(id, second_id);
            url
        };
        preinstall_active(
            &host,
            session_gen,
            second_id,
            Task {
                id: second_id,
                is_manage: true,
                channel: Some(Arc::new(protected::Window::fixture(
                    &second_url,
                    protected::Kind::Privacy,
                ))),
                until: Instant::now() + Duration::from_secs(120),
            },
        )
        .await
        .unwrap();
        finish_preinstalled_launch(&host, session_gen, second_id)
            .await
            .unwrap();
        {
            let lock = host.connection.lock().await;
            let privacy = lock.as_ref().unwrap().privacy.as_ref().unwrap();
            assert_eq!(privacy.active.as_ref().map(|t| t.id), Some(second_id));
            assert!(privacy.launching.is_none());
        }

        // 6. Mid-launch clear_active (e.g. tray hide) prevents stale commit from resurrecting task.
        let third_id = Uuid::new_v4();
        let third_reply = json!({
            "state": "pending",
            "id": third_id.to_string(),
            "url": format!("https://approval.example/_ddh/manage/{third_id}"),
            "mode": "internal",
            "expires": now_secs + 120
        });
        let third_url = {
            let mut lock = host.connection.lock().await;
            let conn = lock.as_mut().unwrap();
            let LaunchPlan::Open { url, .. } = plan_present(
                conn,
                "openCloudManage",
                &json!({}),
                &third_reply,
                TERMINAL_CHANNEL_GRACE,
                true,
            )
            .unwrap() else {
                panic!("expected LaunchPlan::Open");
            };
            // Simulate tray hide clearing active/launching while browser spawn is in flight.
            conn.privacy.as_mut().unwrap().clear_active();
            url
        };
        let commit_err = preinstall_active(
            &host,
            session_gen,
            third_id,
            Task {
                id: third_id,
                is_manage: true,
                channel: Some(Arc::new(protected::Window::fixture(
                    &third_url,
                    protected::Kind::Privacy,
                ))),
                until: Instant::now() + Duration::from_secs(120),
            },
        )
        .await
        .expect_err("stale commit after clear_active must fail");
        assert_eq!(commit_err.0, StatusCode::CONFLICT);
        {
            let lock = host.connection.lock().await;
            let privacy = lock.as_ref().unwrap().privacy.as_ref().unwrap();
            assert!(!privacy.has_active());
            assert!(privacy.active.is_none());
        }
    }
}
