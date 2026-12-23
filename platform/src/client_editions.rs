use super::*;
#[path = "../release_channel.rs"]
mod channel;

pub(super) async fn upgrade(
    State(site): State<Shared>,
    h: HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    let Ok(sid) = cookie(&h, &site.name("session")) else {
        return Fault(401, "SIGNED_OUT").into_response();
    };
    let id = digest(sid.as_bytes());
    let guard = {
        let Ok(mut sessions) = site.sessions.lock() else {
            return Fault(503, "UNAVAILABLE").into_response();
        };
        let Some(b) = sessions.get_mut(&id) else {
            return Fault(401, "SIGNED_OUT").into_response();
        };
        if !b.expire() || !b.web {
            return Fault(401, "SIGNED_OUT").into_response();
        }
        let Some(active) = b.active.as_ref() else {
            return Fault(401, "SIGNED_OUT").into_response();
        };
        match active.auth.ws_slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return Fault(429, "LISTENER_LIMIT").into_response(),
        }
    };
    channel::upgrade_with_guard(site.origin.clone(), h, ws, Some(guard))
}

pub(super) fn issue(
    s: Shared,
    id: String,
    actor: Session,
    generation: Uuid,
    bindings: Value,
) -> Res<Response> {
    let limited = || Fault(429, "LISTENER_LIMIT");
    if !bindings
        .as_array()
        .is_some_and(|b| (1..=16).contains(&b.len()))
        || bindings.to_string().len() > 16000
    {
        return Err(Fault(400, "INVALID_EDITION_WATCH"));
    }
    let permit = actor
        .listeners
        .clone()
        .try_acquire_owned()
        .map_err(|_| limited())?;
    let ticket = channel::register(s.origin.clone(), move |mut data| {
        let _lease = &permit;
        let site = s.clone();
        let session = actor.clone();
        let id = id.clone();
        data["bindings"] = bindings.clone();
        async move {
            let valid = || {
                let mut sessions = site.sessions.lock().ok()?;
                let b = sessions.get_mut(&id)?;
                b.expire();
                (b.context == generation && b.active.as_ref()?.auth.push == session.push)
                    .then_some(())
            };
            valid()?;
            let r = site.rpc(&session, "watchEditions", data).await.ok()?;
            if !r.status().is_success() {
                return None;
            }
            let body = axum::body::to_bytes(r.into_body(), 32768).await.ok()?;
            valid()?;
            serde_json::from_slice(&body).ok()
        }
    })
    .ok_or_else(limited)?;
    Ok(Json(ticket).into_response())
}
