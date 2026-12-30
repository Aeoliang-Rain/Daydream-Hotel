//! Local authority for device egress. The renderer supplies neither a route
//! nor a preapproval bit. A live run and its current ticket are checked at
//! the gateway. Recheck the run after every asynchronous user decision.
use super::*;
use crate::login_policy::LoginPermission;
use std::sync::atomic::AtomicU64;

#[derive(Default)]
pub(super) struct Grants {
    // One exact route per service/provider in a running dream.
    entries: StdMutex<BTreeMap<(Uuid, String, String), (Uuid, String)>>,
    // A network-only pseudonym represents a verified local run and its
    // attached channel. The hotel never receives either local handle.
    runs: StdMutex<BTreeMap<Uuid, (String, String, Uuid)>>,
    revision: AtomicU64,
}
impl Grants {
    pub(super) fn network_run(&self, data: &Value) -> Result<Uuid> {
        let dream: Uuid = data["dream"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .ok_or(INVALID)?;
        let session = data["localSession"].as_str().ok_or(INVALID)?;
        let channel = data["localChannel"].as_str().ok_or(INVALID)?;
        let mut runs = self.runs.lock().unwrap();
        if let Some((current, attached, id)) = runs.get(&dream)
            && session == current
            && channel == attached
        {
            return Ok(*id);
        }
        let id = Uuid::new_v4();
        runs.insert(dream, (session.to_owned(), channel.to_owned(), id));
        Ok(id)
    }
    pub(super) fn revoke(&self, dream: Option<Uuid>) {
        self.runs
            .lock()
            .unwrap()
            .retain(|app, _| dream.is_some_and(|id| id != *app));
        self.entries
            .lock()
            .unwrap()
            .retain(|(app, _, _), _| dream.is_some_and(|id| id != *app));
        self.revision.fetch_add(1, Ordering::SeqCst);
    }
    pub(super) fn current(&self, grant: &Grant) -> bool {
        self.revision.load(Ordering::SeqCst) == grant.revision
    }
    pub(super) fn invalidate_pending(&self) {
        self.revision.fetch_add(1, Ordering::SeqCst);
    }
    fn covers(&self, key: &(Uuid, String, String), link: Uuid, approval: &str) -> bool {
        self.entries
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|(network, scope)| *network == link && scope == approval)
    }
}

pub(super) struct Grant {
    pub(super) run: String,
    pub(super) channel: String,
    pub(super) scope: String,
    pub(super) explicit: bool,
    pub(super) preset: Vec<LoginPermission>,
    request_call: Option<String>,
    revision: u64,
    pub(super) link: environment::Link,
}
impl Grant {
    pub(super) fn matches(&self, data: &Value) -> bool {
        data["localSession"] == self.run
            && data["localChannel"] == self.channel
            && self
                .request_call
                .as_ref()
                .is_none_or(|call| data["dreamCall"].as_str() == Some(call.as_str()))
    }
}

fn summary(dream: Uuid, route: &Value) -> Result<String> {
    let zone = match route["zone"].as_str() {
        Some("netPublic") => "公网",
        Some("netLan") => "局域网",
        Some("netLocal") => "本机",
        _ => return Err(INVALID),
    };
    let source = match route["provider"].as_str() {
        Some("developer") => "造梦者提供",
        Some("instance") => "酒店提供",
        Some("traveler") => "我的设置",
        _ => return Err(INVALID),
    };
    let protocol = match route["protocol"].as_str() {
        Some("request") => "普通请求",
        Some("stream") => "流式传输",
        Some("sse") => "服务器发送事件",
        Some("socket") => "双向消息",
        _ => return Err(INVALID),
    };
    let method = match route["method"].as_str() {
        Some(m @ ("GET" | "POST")) => m,
        _ => return Err(INVALID),
    };
    let safe = |s: &str| {
        !s.chars().any(|c| c.is_control() ||
            matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
    };
    let url = route["url"].as_str().ok_or(INVALID)?;
    let title = route["dreamName"]
        .as_str()
        .filter(|s| safe(s) && s.chars().count() <= 100)
        .unwrap_or("当前梦境");
    let purpose = route["purpose"]
        .as_str()
        .filter(|s| safe(s))
        .ok_or(INVALID)?;
    let categories = route["data"]
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .map(|v| v.as_str().filter(|s| safe(s)).ok_or(INVALID))
        .collect::<Result<Vec<_>>>()?
        .join("、");
    let warning = if route["cleartext"] == true {
        "\n此目标使用明文，内容可能被窃取或篡改。请勿发送私密内容。"
    } else {
        ""
    };
    Ok(format!(
        "允许「{title}」在本次运行中连接下列服务吗？\n梦境编号 {dream}\n{source} · {zone} · {protocol}\n{method} {url}\n用途为「{purpose}」。\n声明数据包括{categories}。{warning}\n仅限当前网络和此目标。切换网络后需要重新核准。"
    ))
}

#[cfg(windows)]
fn prompt(text: &str) -> bool {
    use ::windows::{
        Win32::UI::WindowsAndMessaging::{
            IDOK, MB_DEFBUTTON2, MB_ICONQUESTION, MB_OKCANCEL, MessageBoxW,
        },
        core::{HSTRING, w},
    };
    // SAFETY: both strings live through the modal call and no HWND is borrowed.
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(text),
            w!("白日梦酒店 · 确认梦境联网"),
            MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2,
        ) == IDOK
    }
}
#[cfg(target_os = "android")]
fn prompt(text: &str) -> bool {
    crate::android::network_notice(text)
}
#[cfg(not(any(windows, target_os = "android")))]
fn prompt(_: &str) -> bool {
    false
}

pub(super) fn run_matches(c: &Connection, data: &Value) -> bool {
    c.runs
        .probe(&json!({
            "method":"invoke","dream":data["dream"],"digest":data["digest"],
            "epoch":data["epoch"],"session":data["localSession"],"channel":data["localChannel"]
        }))
        .is_ok_and(|v| v.is_some())
}

fn needs_prompt(pre: NetworkPerms, required: &[LoginPermission]) -> bool {
    // Removing a login preset closes only its dependent streams. A new
    // foreground request can still receive an independent run grant.
    // A private/local service or cleartext target requires confirmation
    // of the exact destination on this network, even if the general
    // capability was selected during login.
    required
        .iter()
        .any(|&p| !pre.allows(p) || p != LoginPermission::OutboundNetwork)
}

pub(super) async fn prepare(
    host: &Shared,
    headers: &HeaderMap,
    data: &Value,
    state: &Arc<Pool>,
    gate: &mut Gate,
    pre: NetworkPerms,
) -> Outcome<Grant> {
    let forbidden = |err| fail(StatusCode::FORBIDDEN, err);
    let dream: Uuid = data["dream"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    let run = data["localSession"].as_str().ok_or_else(bad)?.to_owned();
    let channel = data["localChannel"].as_str().ok_or_else(bad)?.to_owned();
    let revision = state.grants.revision.load(Ordering::SeqCst);
    let link = environment::Link::subscribe().map_err(forbidden)?;
    let route = gate.ask("status", 0).await.map_err(forbidden)?;
    let required = transport::required_permissions(&route).map_err(forbidden)?;
    let initial_text = match data.get("text") {
        None => "",
        Some(value) => value.as_str().ok_or_else(bad)?,
    };
    transport::validate_initial(&route, initial_text).map_err(forbidden)?;
    let request_call = if route["protocol"] == "request" {
        Some(
            data["dreamCall"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(bad)?
                .to_owned(),
        )
    } else {
        None
    };
    let scope = route["approval"].as_str().ok_or_else(bad)?.to_owned();
    let key = (
        dream,
        run.clone(),
        format!("{}/{}", data["service"], data["provider"]),
    );
    let covered = state.grants.covers(&key, link.id(), &scope);
    let ask = needs_prompt(pre, &required) && !covered;
    link.check().map_err(forbidden)?;
    if ask {
        static PROMPTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let permit = PROMPTS
            .try_acquire()
            .map_err(|_| forbidden("NETWORK_CONFIRMATION_BUSY"))?;
        let text = summary(dream, &route).map_err(forbidden)?;
        let accepted = tokio::task::spawn_blocking(move || {
            let _guard = permit;
            prompt(&text)
        })
        .await
        .map_err(|_| forbidden(DENY))?;
        if !accepted {
            return Err(forbidden("NETWORK_CANCELLED"));
        }
    }
    {
        let lock = host.connection.lock().await;
        check(host, headers)?;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        #[cfg(any(windows, target_os = "android"))]
        c.binding.verify(headers)?;
        if c.disconnected
            || c.session.is_none()
            || !Arc::ptr_eq(&c.network.state, state)
            || state.grants.revision.load(Ordering::SeqCst) != revision
            || !run_matches(c, data)
        {
            return Err(forbidden(CLOSED));
        }
        let perms = NetworkPerms::from_choices(&c.choices);
        if needs_prompt(perms, &required) && !(ask || covered) {
            return Err(forbidden("LOCAL_PERMISSION_DENIED"));
        }
        link.check().map_err(forbidden)?;
        if ask {
            let mut grants = state.grants.entries.lock().unwrap();
            grants.retain(|(app, session, _), (network, _)| {
                *network == link.id() && (*app != dream || session == &run)
            });
            if grants.len() >= 512 {
                return Err(forbidden("NETWORK_CONNECTION_LIMIT"));
            }
            grants.insert(key, (link.id(), scope.clone()));
        }
    }
    // Acquire only after the trusted decision. The server compares this
    // fingerprint with all endpoint revisions again before reserving a slot.
    gate.probe["approval"] = json!(scope);
    let reservation = gate.ask("acquire", 0).await.map_err(forbidden)?;
    gate.probe["lease"] = reservation["lease"].clone();
    Ok(Grant {
        run,
        channel,
        scope,
        explicit: ask || covered,
        request_call,
        preset: if ask || covered { Vec::new() } else { required },
        revision,
        link,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run_alias_changes_on_reattach_or_release() {
        let grants = Grants::default();
        let dream = Uuid::new_v4();
        let mut data =
            json!({"dream":dream.to_string(),"localSession":"local","localChannel":"first"});
        let id = grants.network_run(&data).unwrap();
        assert_eq!(grants.network_run(&data).unwrap(), id);
        data["localChannel"] = json!("other");
        let other = grants.network_run(&data).unwrap();
        assert_ne!(other, id);
        grants.revoke(Some(dream));
        assert_ne!(grants.network_run(&data).unwrap(), other);
    }
    #[test]
    fn approval_is_per_running_dream_service_and_network() {
        let grants = Grants::default();
        let dream = Uuid::new_v4();
        let key = (dream, "run".to_owned(), "service".to_owned());
        let link = Uuid::new_v4();
        grants
            .entries
            .lock()
            .unwrap()
            .insert(key.clone(), (link, "route".into()));
        assert!(grants.covers(&key, link, "route"));
        assert!(!grants.covers(&key, link, "new-target"));
        assert!(!grants.covers(&key, Uuid::new_v4(), "route"));
        assert!(!grants.covers(&(dream, "other".into(), key.2.clone()), link, "route"));
        grants.revoke(Some(Uuid::new_v4()));
        assert!(grants.covers(&key, link, "route"));
        grants.revoke(Some(dream));
        assert!(!grants.covers(&key, link, "route"));
    }
    #[test]
    fn unchecked_or_revoked_preset_prompts_for_a_new_run_grant() {
        let public = [LoginPermission::OutboundNetwork];
        let mut perms = NetworkPerms::default();
        assert!(needs_prompt(perms, &public));
        perms.outbound = true;
        assert!(!needs_prompt(perms, &public));
        perms.plaintext = true;
        assert!(needs_prompt(
            perms,
            &[
                LoginPermission::OutboundNetwork,
                LoginPermission::PlaintextNetwork
            ]
        ));
        perms.outbound = false;
        assert!(needs_prompt(perms, &public));
    }
}
