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
        if auth.interaction.as_ref().is_some_and(|i| !i.authenticated(h))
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
    account: Account,
    me: &Value,
    method: String,
    revision: i64,
    mut r: Response,
) -> Res<Response> {
    let mut waiting = s.native_waiting.lock().unwrap();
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
    waiting.insert(
        digest(handle.as_bytes()),
        Waiting {
            phase: Phase::Summary,
            until,
            deadline: Instant::now() + Duration::from_secs(until - t),
            method,
            revision,
            account,
            choices: me["loginChoices"].clone(),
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
        entry.until = entry.account.auth.expires.min(now() + DELIVERY_TTL);
        entry.deadline = Instant::now() + Duration::from_secs(DELIVERY_TTL);
    }
    let expires = if phase == Phase::Delivery { entry.account.auth.expires } else { entry.until };
    s.set(&mut r, new, &handle, expires.saturating_sub(now()));
    s.set(&mut r, old, "", 0);
    waiting.insert(digest(handle.as_bytes()), entry);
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
        let waiting = s.native_waiting.lock().unwrap();
        waiting.get(&id).ok_or(Fault(401, "LOGIN_EXPIRED"))?.validate(&h, Phase::Confirmation)?;
    }
    let (modes, revision) = active_methods(&s).await?;
    let mut waiting = s.native_waiting.lock().unwrap();
    let entry = waiting.get(&id).ok_or(Fault(401, "LOGIN_EXPIRED"))?;
    entry.validate(&h, Phase::Confirmation)?;
    if revision != entry.revision || !modes.contains(&entry.method) {
        return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
    }
    let r = StatusCode::NO_CONTENT.into_response();
    rotate(&s, &mut waiting, &id, "confirm", "session", Phase::Delivery, r)
}

// The private visit record is unusable without its product session. Clear it
// as well. Never rotate the user's other keys for a login that did not start.
async fn retire(s: &Site, mut auth: Session, activated: bool) {
    if !activated {
        auth.interaction = None;
    }
    if auth.operation.is_some() || auth.interaction.is_some() {
        let _ = s.rpc(&auth, "endCloudLogin", Value::Null).await;
    }
}

pub(super) async fn cancel(s: &Site, h: &HeaderMap) {
    let removed = {
        let mut pending = s.native_waiting.lock().unwrap();
        ["staged", "confirm", "session"].iter().filter_map(|name| {
            let raw = cookie(h, &s.name(name)).ok()?;
            pending.remove(&digest(raw.as_bytes()))
        }).collect::<Vec<_>>()
    };
    for entry in removed {
        if entry.phase != Phase::Activating {
            retire(s, entry.account.auth, false).await;
        }
    }
}

pub(super) fn prune(s: &Shared) {
    let expired = s.native_waiting.lock().unwrap()
        .extract_if(|_, entry| !entry.live()).map(|(_, entry)| entry).collect::<Vec<_>>();
    if !expired.is_empty() {
        let site = s.clone();
        tokio::spawn(async move {
            for entry in expired {
                if entry.phase != Phase::Activating {
                    retire(&site, entry.account.auth, false).await;
                }
            }
        });
    }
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
    let mut requested = false;
    let result = async {
        s.require_native(NativeService::Identity)?;
        let (modes, current) = active_methods(s).await?;
        if revision != current || !modes.contains(&method) {
            return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
        }
        requested = true;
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
        Ok(Some(Json(me).into_response()))
    }.await;
    if result.is_err() {
        s.native_waiting.lock().unwrap().remove(id);
        retire(s, auth, requested).await;
    }
    result
}
