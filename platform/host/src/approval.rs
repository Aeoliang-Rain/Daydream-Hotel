//! The issued guard belongs only to this native connection. Never serialize
//! it into an account, URL, user-controlled header or RPC response.
use super::*;
use reqwest::header::HeaderValue;
use tokio::time::Instant;
use uuid::Uuid;

const GUARD: &str = "x-hotel-privacy";
const TASK: &str = "x-hotel-prompt";

pub(super) struct Login {
    pub(super) internal: bool,
    pub(super) tunnel: bool,
    pub(super) origin: String,
}
pub(super) struct Session {
    pub(super) guard: HeaderValue,
    login: Login,
    active: Option<Task>,
}
struct Task {
    id: Uuid,
    until: Instant,
    channel: Option<BrowserChannel>,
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

impl Session {
    pub(super) fn receive(login: Login, headers: &HeaderMap) -> Option<Self> {
        if headers.get_all(GUARD).iter().count() != 1 {
            return None;
        }
        Some(Self {
            login,
            guard: secret(headers.get(GUARD))?,
            active: None,
        })
    }
    fn check(&self, v: &Value) -> Outcome<(Uuid, Url)> {
        let id: Uuid = v["id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        let raw = v["url"].as_str().ok_or_else(invalid)?;
        let url = Url::parse(raw).map_err(|_| invalid())?;
        let valid_path = raw == format!("{}/_ddh/privacy/{id}", self.login.origin)
            || raw == format!("{}/_ddh/manage/{id}", self.login.origin);
        if url.scheme() != "https"
            || url.origin().ascii_serialization() != self.login.origin
            || !valid_path
            || v["mode"]
                != if self.login.internal {
                    "internal"
                } else {
                    "external"
                }
            || v["transport"]
                != if self.login.internal && self.login.tunnel {
                    "tunnel"
                } else {
                    "direct"
                }
        {
            return Err(invalid());
        }
        Ok((id, url))
    }
    pub(super) fn tunnel(
        &self,
        c: &Connection,
        req: &axum::extract::Request,
        local_port: u16,
    ) -> Outcome<(
        reqwest::RequestBuilder,
        tls_channel::Lease,
        Option<tokio::sync::OwnedSemaphorePermit>,
    )> {
        let active = self.active.as_ref().ok_or_else(invalid)?;
        let duration = active
            .until
            .checked_duration_since(Instant::now())
            .ok_or_else(invalid)?;
        let stream = active.channel.as_ref().ok_or_else(invalid)?;
        stream.accepts_peer(req, local_port).map_err(|_| invalid())?;
        let (lease, extra) = stream.acquire_lease(duration).ok_or_else(invalid)?;
        let request = c
            .http
            .get(format!("{}/client/privacy-tunnel", c.entry))
            .header(header::ORIGIN, &c.entry)
            .header("x-daydream", "4")
            .header(GUARD, self.guard.clone())
            .header(TASK, active.id.to_string())
            .header(
                header::COOKIE,
                combine(&c.routing, c.session.as_ref().ok_or_else(invalid)?)?,
            );
        Ok((request, lease, extra))
    }
}

pub(super) async fn present(
    c: &mut Connection,
    port: u16,
    cmd: &str,
    data: &Value,
    result: &mut Value,
) -> Outcome<()> {
    if !matches!(
        cmd,
        "privacyRead" | "cancelPrivacy" | "endPrivacyRun" | "openCloudManage" | "checkManagePrompt"
    ) {
        return Ok(());
    }
    if cmd == "checkManagePrompt" && result["state"] == "pending" {
        return Ok(());
    }
    if result["state"] != "pending" || !matches!(cmd, "privacyRead" | "openCloudManage") {
        if let Some(session) = c.privacy.as_mut()
            && session
                .active
                .as_ref()
                .is_some_and(|a| data["prompt"] == a.id.to_string())
        {
            session.active = None;
        }
        return Ok(());
    }
    let account = c.privacy.as_mut().ok_or_else(invalid)?;
    let (id, url) = account.check(result)?;
    let now = Instant::now();
    if let Some(active) = account.active.as_ref().filter(|a| a.until > now) {
        if active.id != id {
            return Err(fail(StatusCode::CONFLICT, "PRIVACY_IN_PROGRESS"));
        }
        return Ok(());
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
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut channel = if internal && account.login.tunnel {
        Some(BrowserChannel::new_single_stream(&url).ok_or_else(invalid)?)
    } else {
        None
    };
    #[cfg(windows)]
    if internal {
        let browser = open_isolated(&url, true, port)?;
        if let Some(ch) = channel.as_mut() {
            ch.attach_browser(browser);
        }
    } else {
        use windows::{
            Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
            core::{HSTRING, w},
        };
        // SAFETY: the validated HTTPS target lives through the synchronous ShellExecuteW call.
        let opened = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                &HSTRING::from(url.as_str()),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        if opened.0 as isize <= 32 {
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"));
        }
    }
    #[cfg(target_os = "android")]
    {
        let activation = if internal && !account.login.tunnel {
            let proof = c
                .http
                .post(format!("{}/client/privacy-activate", c.entry))
                .header(header::ORIGIN, &c.entry)
                .header("x-daydream", "4")
                .header(GUARD, account.guard.clone())
                .header(TASK, id.to_string())
                .header(
                    header::COOKIE,
                    combine(&c.routing, c.session.as_ref().ok_or_else(invalid)?)?,
                )
                .send()
                .await
                .map_err(|_| upstream())?;
            if proof.status() != StatusCode::NO_CONTENT {
                return Err(invalid());
            }
            Some(secret(proof.headers().get("x-hotel-approval")).ok_or_else(invalid)?)
        } else {
            None
        };
        android::privacy(
            url.as_str(),
            activation
                .as_ref()
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default(),
            if channel.is_some() { port } else { 0 },
        )
        .map_err(|_| invalid())?;
    }
    #[cfg(not(any(target_os = "android", windows)))]
    if port != 0 {
        return Err(invalid());
    }
    account.active = Some(Task {
        id,
        channel,
        until: now + Duration::from_secs(ttl),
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
    fn login_origin_path_mode_and_transport_are_pinned() {
        let mut h = HeaderMap::new();
        let login = || Login {
            internal: false,
            tunnel: false,
            origin: "https://approval.example".into(),
        };
        assert!(Session::receive(login(), &h).is_none());
        h.insert(GUARD, "*".repeat(43).parse().unwrap());
        assert!(Session::receive(login(), &h).is_none());
        h.insert(GUARD, "v".repeat(43).parse().unwrap());
        let s = Session::receive(login(), &h).unwrap();
        assert!(s.guard.is_sensitive());
        let id = Uuid::new_v4();
        let u = format!("https://approval.example/_ddh/privacy/{id}");
        let v = json!({"id":id.to_string(),"url":u,"mode":"external","transport":"direct"});
        assert!(s.check(&v).is_ok());
        for (field, value) in [
            ("url", format!("{u}?mode=internal")),
            ("url", format!("{u}#more")),
            ("url", u.replace("approval.", "other.")),
            ("url", u.replace("https:", "http:")),
            ("id", Uuid::new_v4().to_string()),
            ("mode", "internal".to_string()),
            ("transport", "tunnel".into()),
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
                tunnel: true,
                origin: "https://approval.example".into(),
            },
            &h,
        )
        .unwrap();
        let manage_url = Url::parse(&format!("https://approval.example/_ddh/manage/{prompt_id}"))
            .unwrap();
        let channel = BrowserChannel::new_single_stream(&manage_url);
        session.active = Some(Task {
            id: prompt_id,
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
            entry,
            routing: String::new(),
            instance: Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: true,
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
    async fn check_manage_prompt_pending_preserves_active_tunnel_until_terminal_or_cancel() {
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
                .expect("active manage tunnel must stay alive while pending");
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

        // 3. Explicit cancelPrivacy and endPrivacyRun always clear session.active.
        for stop_cmd in ["cancelPrivacy", "endPrivacyRun"] {
            let mut c = connection_with_active_prompt(prompt_id);
            let mut reply = json!({"state": "pending"});
            present(
                &mut c,
                0,
                stop_cmd,
                &json!({"prompt": prompt_id.to_string()}),
                &mut reply,
            )
            .await
            .unwrap();
            assert!(
                c.privacy.as_ref().unwrap().active.is_none(),
                "expected session.active cleared on {stop_cmd}"
            );
        }
    }
}
