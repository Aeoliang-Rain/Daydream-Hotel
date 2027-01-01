//! The product process never treats an OIDC callback as a native session.
//! These receipts are scoped to one login, rotate at each transition and are
//! never placed in the browser/session map or returned to the renderer.
use super::*;

const LOCAL_TTL: u64 = 120;
const DELIVERY_TTL: u64 = 30;
const LIMIT: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Summary,
    Confirmation,
    Confirming,
    Delivery,
    Activating,
}

pub(super) struct Waiting {
    phase: Phase,
    until: u64,
    deadline: Instant,
    revision: i64,
    method: String,
    account: Account,
    choices: Value,
    cleanup: retirement::Guard,
}

impl Waiting {
    fn live(&self) -> bool {
        self.until > now() && self.deadline > Instant::now()
    }

    fn validate(&self, h: &HeaderMap, phase: Phase) -> Res<()> {
        if self.phase != phase || !self.live() {
            return Err(Fault(401, "LOGIN_EXPIRED"));
        }
        let auth = &self.account.auth;
        if auth
            .interaction
            .as_ref()
            .is_some_and(|i| h.get_all(privacy::GUARD).iter().count() != 1 || !i.authenticated(h))
            || auth.native_guard.as_ref().is_some_and(|expected| {
                h.get_all("x-hotel-visit").iter().count() != 1
                    || h.get("x-hotel-visit")
                        .is_none_or(|v| !ct_eq_str(&digest(v.as_bytes()), expected))
            })
        {
            return Err(Fault(403, "LOGIN_MISMATCH"));
        }
        Ok(())
    }
}

pub(super) fn stage(
    s: &Shared,
    callback: &retirement::Callback,
    mut cleanup: retirement::Guard,
    account: Account,
    me: &Value,
    method: String,
    revision: i64,
    mut r: Response,
) -> Res<Response> {
    let mut waiting = s.native_waiting.lock().unwrap();
    callback.check()?;
    if waiting.len() >= LIMIT
        || waiting.values().filter(|w| w.account.auth.subject == account.auth.subject).count()
            >= MAX_SESSIONS_PER_SUBJECT
    {
        return Err(Fault(429, "BUSY"));
    }
    let t = now();
    let until = (t + LOCAL_TTL).min(account.auth.expires);
    if until <= t {
        return Err(Fault(401, "LOGIN_EXPIRED"));
    }
    let handle = secret();
    let key = digest(handle.as_bytes());
    cleanup.remember(key.clone());
    waiting.insert(
        key,
        Waiting {
            phase: Phase::Summary,
            until,
            deadline: Instant::now() + Duration::from_secs(until - t),
            method,
            revision,
            account,
            choices: me["loginChoices"].clone(),
            cleanup,
        },
    );
    s.set(&mut r, "staged", &handle, until - t);
    s.set(&mut r, "pending", "", 0);
    Ok(r)
}

fn rotate(
    s: &Site,
    waiting: &mut HashMap<String, Waiting>,
    id: &str,
    old: &str,
    new: &str,
    phase: Phase,
    mut r: Response,
) -> Res<Response> {
    let mut entry = waiting.remove(id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
    let handle = secret();
    entry.phase = phase;
    if phase == Phase::Delivery {
        // A lost confirmation response must not leave a usable server session.
        entry.until = entry.until.min(now() + DELIVERY_TTL);
        entry.deadline = entry
            .deadline
            .min(Instant::now() + Duration::from_secs(DELIVERY_TTL));
    }
    let expires = if phase == Phase::Delivery {
        entry.account.auth.expires
    } else {
        entry.until
    };
    s.set(&mut r, new, &handle, expires.saturating_sub(now()));
    s.set(&mut r, old, "", 0);
    let key = digest(handle.as_bytes());
    entry.cleanup.remember(key.clone());
    waiting.insert(key, entry);
    Ok(r)
}

pub(super) async fn summary(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    s.source(&h)?;
    s.require_native(NativeService::Identity)?;
    let id = digest(cookie(&h, &s.name("staged"))?.as_bytes());
    let mut waiting = s.native_waiting.lock().unwrap();
    let entry = waiting.get(&id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
    entry.validate(&h, Phase::Summary)?;
    let r = Json(json!({
        "instance": s.instance,
        "product": s.product,
        "id": entry.account.id,
        "name": entry.account.name,
        "loginChoices": entry.choices
    })).into_response();
    rotate(&s, &mut waiting, &id, "staged", "confirm", Phase::Confirmation, r)
}

pub(super) async fn confirm(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    s.source(&h)?;
    s.require_native(NativeService::Identity)?;
    let id = digest(cookie(&h, &s.name("confirm"))?.as_bytes());
    {
        let mut waiting = s.native_waiting.lock().unwrap();
        let entry = waiting.get_mut(&id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
        entry.validate(&h, Phase::Confirmation)?;
        entry.phase = Phase::Confirming;
    }
    let _claim = Claim(&s, &id);
    let (modes, revision) = active_methods(&s).await?;
    let mut waiting = s.native_waiting.lock().unwrap();
    let entry = waiting.get(&id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
    entry.validate(&h, Phase::Confirming)?;
    if revision != entry.revision || !modes.contains(&entry.method) {
        return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
    }
    let r = StatusCode::NO_CONTENT.into_response();
    rotate(&s, &mut waiting, &id, "confirm", "session", Phase::Delivery, r)
}

// A disconnected request drops the future during its upstream await. Retire
// the original claim unless it was already cancelled, rotated or installed.
struct Claim<'a>(&'a Site, &'a str);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.native_waiting.lock().unwrap().remove(self.1);
    }
}

pub(super) fn cancel(s: &Site, id: &str) -> Option<retirement::Receipt> {
    let mut pending = s.native_waiting.lock().unwrap();
    // A lost response can leave the client with the preceding cookie. It can
    // only discard that same uninstalled attempt, never resume or accept it.
    let key = pending
        .iter()
        .find(|(_, e)| e.cleanup.matches(id))
        .map(|(k, _)| k.clone());
    if let Some(key) = key {
        return pending.remove(&key).map(|e| e.cleanup.cancel());
    }
    s.retirements.cancel_callback(id)
}

pub(super) fn prune(s: &Shared) {
    s.native_waiting
        .lock()
        .unwrap()
        .retain(|_, entry| entry.live());
    s.retirements.prune();
}

// Transmit no application data before local consent. Even after confirmation,
// the new cookie must return from the same client within the delivery window.
pub(super) async fn accept(s: &Shared, h: &HeaderMap, id: &str) -> Res<Option<Response>> {
    let (auth, user, method, revision) = {
        let mut pending = s.native_waiting.lock().unwrap();
        let Some(entry) = pending.get_mut(id) else { return Ok(None) };
        entry.validate(h, Phase::Delivery)?;
        entry.phase = Phase::Activating;
        (entry.account.auth.clone(), entry.account.id, entry.method.clone(), entry.revision)
    };
    let _claim = Claim(s, id);
    {
        s.require_native(NativeService::Identity)?;
        let (modes, current) = active_methods(s).await?;
        if revision != current || !modes.contains(&method) {
            return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
        }
        {
            let pending = s.native_waiting.lock().unwrap();
            let entry = pending.get(id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
            entry.validate(h, Phase::Activating)?;
            entry.cleanup.activating();
        }
        let response = s.confirmed_login(&auth).await?;
        if !response.status().is_success() {
            return Err(Fault(response.status().as_u16(), "LOGIN_REJECTED"));
        }
        let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await.map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
        let me: Value = serde_json::from_slice(&bytes).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
        if id_check(&me) != Some(user) || me["product"] != s.product
            || me["instance"] != json!(s.instance)
        {
            return Err(Fault(409, "ACCOUNT_CHANGED"));
        }
        let budget = s.subject_budget(&auth.subject);
        // Lock in this order only. No HTTP or workload execution under either lock.
        let mut pending = s.native_waiting.lock().unwrap();
        let entry = pending.remove(id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
        entry.validate(h, Phase::Activating)?;
        let mut sessions = s.sessions.lock().unwrap();
        sessions.retain(|_, b| b.expire());
        if sessions.len() >= 10000
            || sessions.values()
                .filter(|b| b.active.as_ref().is_some_and(|a| a.auth.subject == auth.subject))
                .count() >= MAX_SESSIONS_PER_SUBJECT
        {
            return Err(Fault(429, "BUSY"));
        }
        let mut browser = Browser::new(false, budget);
        browser.active = Some(entry.account);
        sessions.insert(id.to_owned(), browser);
        entry.cleanup.disarm();
        Ok(Some(Json(me).into_response()))
    }
}
