use super::*;
#[path = "../../release_channel.rs"]
mod channel;
use std::sync::LazyLock;

fn origin(s: &Local) -> String {
    format!("http://127.0.0.1:{}", s.port)
}
pub(super) async fn upgrade(
    State(site): State<Shared>,
    h: HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    channel::upgrade(origin(&site), h, ws)
}
pub(super) fn issue(s: Shared, h: HeaderMap, bindings: Value) -> Outcome<Response> {
    static SLOTS: LazyLock<Arc<tokio::sync::Semaphore>> =
        LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(32)));
    let limited = || fail(StatusCode::TOO_MANY_REQUESTS, "LISTENER_LIMIT");
    if !bindings
        .as_array()
        .is_some_and(|b| (1..=16).contains(&b.len()))
        || bindings.to_string().len() > 16000
    {
        return Err(bad());
    }
    let permit = SLOTS.clone().try_acquire_owned().map_err(|_| limited())?;
    let ticket = channel::register(origin(&s), move |mut data| {
        let _lease = &permit;
        let s = s.clone();
        let h = h.clone();
        data["bindings"] = bindings.clone();
        async move {
            let (request, generation) = {
                let guard = s.connection.lock().await;
                check(&s, &h).ok()?;
                let c = guard.as_ref()?;
                c.binding.verify(&h).ok()?;
                if c.disconnected {
                    return None;
                }
                c.binding.services.require(crate::Service::Delivery).ok()?;
                let cookie = c.session.as_ref()?;
                let request = c
                    .http
                    .post(format!("{}/client/rpc", c.entry))
                    .header(header::COOKIE, combine(&c.routing, cookie).ok()?)
                    .header("origin", &c.entry)
                    .header("x-daydream", "4")
                    .timeout(Duration::from_secs(11))
                    .json(&json!({"command":"watchEditions","data":data}));
                (request, c.binding.generation.clone())
            };
            let r = request.send().await.ok()?;
            if !r.status().is_success() {
                return None;
            }
            let body = parse(r).await.ok()?;
            let guard = s.connection.lock().await;
            check(&s, &h).ok()?;
            let c = guard.as_ref()?;
            c.binding.verify(&h).ok()?;
            if c.disconnected || c.session.is_none() || c.binding.generation != generation {
                return None;
            }
            Some(body)
        }
    })
    .ok_or_else(limited)?;
    Ok(Json(ticket).into_response())
}
