use super::*;
use std::sync::{LazyLock, Weak};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// Share the pending handshake allowance across all sessions of an account.
// Established channels continue using the original per-session limits.
type Pending = HashMap<(Uuid, String), Weak<Semaphore>>;
static PENDING: LazyLock<Mutex<Pending>> = LazyLock::new(Default::default);

fn pending_slot(instance: Uuid, subject: &str) -> Option<OwnedSemaphorePermit> {
    let key = (instance, digest(subject.as_bytes()));
    let mut slots = PENDING.lock().ok()?;
    // Only in-flight upgrades retain a strong reference (64 process-wide).
    slots.retain(|_, entry| entry.strong_count() != 0);
    let capacity = match slots.get(&key).and_then(Weak::upgrade) {
        Some(capacity) => capacity,
        None => {
            let capacity = Arc::new(Semaphore::new(4));
            slots.insert(key, Arc::downgrade(&capacity));
            capacity
        }
    };
    capacity.try_acquire_owned().ok()
}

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
        let Ok(permit) = active.auth.ws_slots.clone().try_acquire_owned() else {
            return Fault(429, "LISTENER_LIMIT").into_response();
        };
        let Some(pending) = pending_slot(site.instance, &active.auth.subject) else {
            return Fault(429, "LISTENER_LIMIT").into_response();
        };
        (permit, pending)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_limits_are_per_principal_and_return_on_release() {
        let site = Uuid::new_v4();
        let mut slow = (0..4)
            .map(|_| pending_slot(site, "slow").unwrap())
            .collect::<Vec<_>>();
        assert!(pending_slot(site, "slow").is_none());
        // Another account at this site, and the same subject at a different
        // site, should still be admitted immediately.
        let other = pending_slot(site, "other").unwrap();
        let elsewhere = pending_slot(Uuid::new_v4(), "slow").unwrap();
        drop(slow.pop());
        slow.push(pending_slot(site, "slow").unwrap());
        assert!(pending_slot(site, "slow").is_none());
        drop((slow, other, elsewhere));
        let resumed = (0..4)
            .map(|_| pending_slot(site, "slow").unwrap())
            .collect::<Vec<_>>();
        assert_eq!(resumed.len(), 4);
    }
}
