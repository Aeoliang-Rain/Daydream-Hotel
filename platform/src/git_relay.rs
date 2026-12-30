//! Studio applies the live login to each Git request. Only the native
//! backend handles tool credentials, approvals and their stored verifiers.
use super::*;
use crate::forge::git::{Binding, LIMIT, Scope, Ticket};
use axum::body::Bytes;
const DENIED: Fault = Fault(403, "GIT_DENIED");
fn text<'a>(v: &'a Value, k: &str, max: usize) -> Res<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .ok_or(DENIED)
}
pub(super) fn live(s: &Site, id: &str) -> Res<Session> {
    s.require_native(NativeService::Repository)?;
    let mut lock = s.sessions.lock().unwrap();
    let browser = lock.get_mut(id).ok_or(DENIED)?;
    browser.expire();
    if browser.web {
        return Err(DENIED);
    }
    Ok(browser.active.as_ref().ok_or(DENIED)?.auth.clone())
}
async fn relay(
    s: &Site,
    id: &str,
    session: &Session,
    t: Ticket,
    body: Bytes,
) -> Res<(String, Vec<u8>)> {
    if live(s, id)?.push != session.push {
        return Err(DENIED);
    }
    let packed = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&t).map_err(|_| DENIED)?);
    let mut upstream = s
        .http
        .post(format!("{}/private/git", s.upstream))
        .header("x-hotel-key", &s.key)
        .header("x-hotel-git", packed)
        .body(body)
        .send()
        .await?;
    if upstream.status() != 200 {
        return Err(DENIED);
    }
    let kind = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(DENIED)?
        .to_string();
    let mut data = Vec::new();
    while let Some(bytes) = upstream.chunk().await? {
        if bytes.len() > LIMIT - data.len() {
            return Err(DENIED);
        }
        data.extend_from_slice(&bytes)
    }
    if live(s, id)?.push != session.push {
        return Err(DENIED);
    }
    Ok((kind, data))
}
struct CreatorSlot {
    subject: String,
}
impl Drop for CreatorSlot {
    fn drop(&mut self) {
        if let Some(m) = PER_CREATOR_SLOTS.get()
            && let Ok(mut map) = m.lock()
            && let Some(c) = map.get_mut(&self.subject)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.subject);
            }
        }
    }
}
static PER_CREATOR_SLOTS: std::sync::OnceLock<Mutex<HashMap<String, usize>>> =
    std::sync::OnceLock::new();

pub(super) async fn route(
    State(s): State<Shared>,
    h: HeaderMap,
    request: axum::extract::Request,
) -> Res<Response> {
    if s.product != "studio" {
        return Err(DENIED);
    }
    s.source(&h)?;
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let session = live(&s, &id)?;
    let _creator_slot = {
        let mut map = PER_CREATOR_SLOTS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap();
        let entry = map.entry(session.subject.clone()).or_insert(0);
        if *entry >= 2 {
            return Err(Fault(429, "GIT_LIMIT"));
        }
        *entry += 1;
        CreatorSlot {
            subject: session.subject.clone(),
        }
    };
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let _slot = SLOTS.try_acquire().map_err(|_| Fault(429, "GIT_LIMIT"))?;
    let value = h
        .get("x-daydream-git")
        .filter(|v| v.len() <= 4096)
        .ok_or(DENIED)?;
    let data: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(value.as_bytes())
            .map_err(|_| DENIED)?,
    )
    .map_err(|_| DENIED)?;
    let op = text(&data, "op", 16)?;
    if op == "check" {
        return Ok(Json(json!({"ok":true})).into_response());
    }
    let scope: Scope = serde_json::from_value(data["scope"].clone()).map_err(|_| DENIED)?;
    let binding: Option<Binding> =
        serde_json::from_value(data["binding"].clone()).map_err(|_| DENIED)?;
    let grant = hotel::id(&data, "id")?;
    let now = now();
    let mut expires = (now + 15).min(session.expires);
    let body = match op {
        "prepareCreate" | "inspect" if binding.is_none() => Bytes::new(),
        "create" if binding.is_some() => Bytes::new(),
        "read" | "write" | "readInfo" | "writeInfo" if binding.is_some() => {
            if !data["until"].is_null() {
                expires = expires.min(data["until"].as_u64().ok_or(DENIED)?)
            }
            axum::body::to_bytes(request.into_body(), LIMIT)
                .await
                .map_err(|_| DENIED)?
        }
        _ => return Err(DENIED),
    };
    let ticket = Ticket {
        instance: s.instance,
        subject: session.subject.clone(),
        grant,
        scope,
        binding,
        operation: op.to_owned(),
        expires,
    };
    let (kind, data) = relay(&s, &id, &session, ticket, body).await?;
    Ok(([(header::CONTENT_TYPE, kind)], data).into_response())
}
