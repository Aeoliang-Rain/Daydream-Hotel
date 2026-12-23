//! Authenticated POST SSE for the hotel's own push channel. Only a constant
//! wake hint passes through. The normal RPC must redeem each notice afresh.
use super::*;
use axum::response::sse::{Event, Sse};
use futures_util::stream;
use std::convert::Infallible;

pub(super) async fn listen(s: Shared, id: String, session: Session) -> Res<Response> {
    if s.product != "traveler" {
        return Err(Fault(403, "WRONG_ROLE"));
    }
    let permit = session
        .listeners
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault(429, "LISTENER_LIMIT"))?;
    let wake_rx = session.push_wake.subscribe();
    let first = pending(&s, &session, None).await?;
    let initial = (s, id, session, permit, wake_rx, Some(first), false);
    let body = stream::unfold(
        initial,
        |(site, id, actor, permit, mut wake_rx, first, was_ready)| async move {
            let active = || {
                site.sessions.lock().ok().and_then(|mut l| {
                    let b = l.get_mut(&id)?;
                    b.expire();
                    (b.active.as_ref()?.auth.push == actor.push).then_some(())
                })
            };
            active()?;
            let ready = if let Some(ready) = first {
                ready
            } else {
                // After emitting a wake, wait a short cooldown (raced against local
                // watch-based forget/logout/switch) so unread notices do not busy-spin.
                let mut woke_early = false;
                if was_ready {
                    tokio::select! {
                        changed = wake_rx.changed() => {
                            if changed.is_err() {
                                return None;
                            }
                            active()?;
                            woke_early = true;
                        }
                        _ = tokio::time::sleep(Duration::from_secs(4)) => {
                            active()?;
                        }
                    }
                }
                if woke_early {
                    pending(&site, &actor, None).await.ok()?
                } else {
                    // Event-driven long-poll wake (zero DB connection held on hotel while
                    // parked), raced against watch-based session teardown / pushDevice forget.
                    let result = tokio::select! {
                        changed = wake_rx.changed() => {
                            if changed.is_err() {
                                return None;
                            }
                            active()?;
                            pending(&site, &actor, None).await.ok()?
                        }
                        res = pending(&site, &actor, Some(15_000)) => res.ok()?,
                    };
                    active()?;
                    result
                }
            };
            active()?;
            let event = if ready {
                Event::default().event("wake").data("1")
            } else {
                Event::default().comment("live")
            };
            Some((
                Ok::<_, Infallible>(event),
                (site, id, actor, permit, wake_rx, None, ready),
            ))
        },
    );
    Ok((
        [("x-accel-buffering", "no"), ("cache-control", "no-store")],
        Sse::new(body),
    )
        .into_response())
}

async fn pending(s: &Site, actor: &Session, wait_ms: Option<u64>) -> Res<bool> {
    let payload = match wait_ms {
        Some(ms) => json!({"op": "wake", "waitMs": ms}),
        None => json!({"op": "wake"}),
    };
    let timeout = if wait_ms.is_some() {
        Duration::from_secs(21)
    } else {
        Duration::from_secs(12)
    };
    let r = s
        .send_with_timeout(actor, "pushInbox", payload, None, false, timeout)
        .await?;
    if !r.status().is_success() {
        return Err(Fault(403, "PUSH_DISABLED"));
    }
    let bytes = axum::body::to_bytes(r.into_body(), 256)
        .await
        .map_err(|_| Fault(502, "INVALID_WAKE"))?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v["pending"].as_bool())
        .ok_or(Fault(502, "INVALID_WAKE"))
}
