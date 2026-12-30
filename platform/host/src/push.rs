//! Forward just the authenticated hotel's ticketless SSE wake stream. Neither
//! the UI nor a dream chooses the upstream origin or any authorization header.
use super::*;
use futures_util::stream;
pub(super) async fn listen(State(s): State<Shared>, h: HeaderMap) -> Outcome<Response> {
    let (request, generation) = {
        let lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if c.disconnected || s.product != "traveler" {
            return Err(signed_out());
        }
        c.binding.services.require(crate::Service::Delivery)?;
        let cookie = c.session.as_ref().ok_or_else(signed_out)?;
        let request = c
            .http
            .post(format!("{}/client/rpc", c.entry))
            .header(header::COOKIE, combine(&c.routing, cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .timeout(Duration::from_secs(90))
            .json(&json!({"command":"pushListen"}));
        (request, c.binding.generation.clone())
    };
    let r = request.send().await.map_err(|_| upstream())?;
    if !r.status().is_success()
        || !r
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == "text/event-stream")
    {
        return Err(fail(StatusCode::FORBIDDEN, "PUSH_DISABLED"));
    }
    let body = stream::unfold(
        (s, h, generation, r),
        |(s, h, generation, mut r)| async move {
            let bytes = tokio::time::timeout(Duration::from_secs(18), r.chunk())
                .await
                .ok()?
                .ok()??;
            let lock = s.connection.lock().await;
            let c = lock.as_ref()?;
            c.binding.services.require(crate::Service::Delivery).ok()?;
            if bytes.len() > 1024
                || check(&s, &h).is_err()
                || c.session.is_none()
                || c.disconnected
                || c.binding.generation != generation
            {
                return None;
            }
            drop(lock);
            Some((
                Ok::<_, std::convert::Infallible>(bytes),
                (s, h, generation, r),
            ))
        },
    );
    Ok((
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response())
}
