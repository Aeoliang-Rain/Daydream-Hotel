//! Private, short-lived requests dispatched to a restricted router. Only
//! product services can attach the binding. No renderer chooses an upstream.
use super::*;
use axum::extract::Request;
use serde_json::Value;
use tower::ServiceExt;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MAX_REPLY: usize = 4 * 1024 * 1024;
const MAX_REQUEST: usize = 1024 * 1024 + 32 * 1024 + 1;

pub(crate) fn protected_bytes(bytes: Zeroizing<Vec<u8>>) -> Bytes {
    Bytes::from_owner(bytes)
}

// Take ownership before encoding, including on the error path. Keep the
// serialized body in its wiping owner until the last HTTP reference goes away.
pub(super) fn clear(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Object(map) => map.values_mut().for_each(clear),
        Value::Array(arr) => arr.iter_mut().for_each(clear),
        _ => (),
    }
}
pub(super) fn encode_json(mut value: Value) -> Res<Bytes> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(16 * 1024));
    let encoded = serde_json::to_writer(&mut *bytes, &value);
    clear(&mut value);
    encoded.map_err(|_| deny())?;
    Ok(protected_bytes(bytes))
}

pub(crate) fn protected_json(value: Value) -> Res<Response> {
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        encode_json(value)?,
    )
        .into_response())
}

pub(crate) fn interaction_headers(h: &HeaderMap) -> Res<()> {
    if h.get_all(header::CONTENT_TYPE).iter().count() != 1
        || !h
            .get(header::CONTENT_TYPE)
            .is_some_and(|t| t == interaction::MEDIA)
        || h.contains_key(header::UPGRADE)
        || h.contains_key(header::CONTENT_ENCODING)
    {
        return Err(deny());
    }
    Ok(())
}

pub(crate) async fn read_interaction(body: Body) -> Res<Bytes> {
    read_bounded(body, MAX_REQUEST).await
}

pub(super) async fn read_bounded(body: Body, limit: usize) -> Res<Bytes> {
    use axum::body::HttpBody;
    use futures_util::StreamExt;
    let hint = body.size_hint();
    if hint.lower() > limit as u64 {
        return Err(Fault(413, "INTERACTION_SIZE"));
    }
    // Reserve room for the bounded credential form even on chunked delivery.
    let capacity = hint.exact().unwrap_or(16 * 1024).min(limit as u64) as usize;
    let mut data = body.into_data_stream();
    let mut packet = Zeroizing::new(Vec::with_capacity(capacity));
    while let Some(bytes) = data.next().await {
        let bytes = bytes.map_err(|_| deny())?;
        if bytes.len() > limit - packet.len() {
            return Err(Fault(413, "INTERACTION_SIZE"));
        }
        packet.extend_from_slice(&bytes);
    }
    Ok(protected_bytes(packet))
}

fn request(origin: &str, body: Bytes, login: bool) -> Res<Request> {
    let mut req = interaction::decode_request(body).ok_or_else(deny)?;
    if !matches!(*req.method(), Method::GET | Method::POST)
        || req.headers().iter().any(|(name, v)| {
            v.len() > 8192
                || !(matches!(name.as_str(), "accept" | "origin" | "content-type")
                    || login && matches!(name.as_str(), "cookie" | "x-hotel-identity"))
        })
    {
        return Err(deny());
    }
    if req.method() == Method::POST || req.headers().contains_key(header::ORIGIN) {
        check(req.headers(), "origin", origin)?;
    }
    let host = origin.strip_prefix("https://").ok_or_else(deny)?;
    req.headers_mut()
        .insert(header::HOST, host.parse().map_err(|_| deny())?);
    Ok(req)
}

pub(crate) fn login_request(origin: &str, body: Bytes) -> Res<Request> {
    let req = request(origin, body, true)?;
    let path = req.uri().path();
    if let Some(id) = path.strip_prefix("/_ddh/start/") {
        if !opaque(id)
            || req.method() != Method::GET
            || req.uri().query().is_some()
            || req.headers().contains_key(header::COOKIE)
        {
            return Err(deny());
        }
    } else {
        if !target(path) {
            return Err(deny());
        }
        let cookie = req
            .headers()
            .get(header::COOKIE)
            .and_then(|h| h.to_str().ok())
            .ok_or_else(deny)?;
        if !cookie
            .split_once('=')
            .is_some_and(|(name, value)| name == COOKIE && opaque(value))
        {
            return Err(deny());
        }
        if req.method() == Method::POST {
            if req.uri().query().is_some() || independent_ui::asset_path(path) {
                return Err(deny());
            }
            check(req.headers(), "x-hotel-identity", "1")?;
            if path != "/auth/v1/pow" {
                check(req.headers(), "content-type", "application/json")?;
            }
        }
    }
    Ok(req)
}

pub(crate) fn approval_request(origin: &str, body: Bytes, id: uuid::Uuid) -> Res<Request> {
    let req = request(origin, body, false)?;
    let path = req.uri().path();
    if req.uri().query().is_some()
        || !(path == format!("/_ddh/privacy/{id}")
            || path == format!("/_ddh/manage/{id}")
            || req.method() == Method::GET
                && matches!(
                    path,
                    "/_ddh/privacy-assets/hotel.woff2" | "/_ddh/privacy-assets/logo.svg"
                ))
    {
        return Err(deny());
    }
    if req.method() == Method::POST {
        check(
            req.headers(),
            "content-type",
            "application/x-www-form-urlencoded",
        )?;
    }
    Ok(req)
}

pub(crate) fn safe_headers(h: &HeaderMap) -> bool {
    h.keys().all(|k| {
        matches!(
            k.as_str(),
            "content-type"
                | "cache-control"
                | "x-content-type-options"
                | "referrer-policy"
                | "content-security-policy"
                | "cross-origin-opener-policy"
                | "cross-origin-resource-policy"
                | "x-frame-options"
                | "permissions-policy"
                | "content-disposition"
                | "location"
                | "set-cookie"
        ) && h.get_all(k).iter().count() == 1
    })
}

pub(super) async fn dispatch(router: Router, req: Request) -> Res<Response> {
    let mut response = router
        .oneshot(req)
        .await
        .unwrap_or_else(|never| match never {});
    response.headers_mut().remove(header::CONTENT_LENGTH);
    if !safe_headers(response.headers()) {
        return Err(deny());
    }
    interaction::encode_response(response, MAX_REPLY)
        .await
        .ok_or_else(deny)
}

pub(super) async fn interact(State(g): State<Shared>, request: Request) -> Res<Response> {
    let h = request.headers();
    interaction_headers(h)?;
    if request.uri().query().is_some() || h.get_all("x-identity-handle").iter().count() != 1 {
        return Err(deny());
    }
    let handle = h
        .get("x-identity-handle")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(deny)?;
    let account = key(&g, h, handle)?;
    let lease = {
        let t = g.tickets.lock().unwrap();
        let a = g.active.lock().unwrap();
        let ts = now();
        let login = t
            .values()
            .filter(|l| l.ticket_expires > ts)
            .chain(a.values().filter(|l| l.expires > ts))
            .find(|l| l.account_key == account)
            .ok_or_else(deny)?;
        login
            .native
            .as_ref()
            .ok_or_else(deny)?
            .acquire(Duration::from_secs(login.expires.saturating_sub(ts)))
            .ok_or(Fault(429, "LOGIN_LIMIT"))?
    };
    lease
        .run(async {
            let inner = login_request(&g.origin, read_interaction(request.into_body()).await?)?;
            dispatch(
                public_routes()
                    .layer(axum::Extension(Bound(account)))
                    .with_state(g),
                inner,
            )
            .await
        })
        .await
        .ok_or_else(deny)?
}

// Enforce the same envelope in both directions. Never promote a private
// redirect or a Set-Cookie header into the product origin.
pub(crate) async fn post_private(outgoing: reqwest::RequestBuilder, body: Bytes) -> Res<Response> {
    let mut reply = outgoing
        .header(header::CONTENT_TYPE, interaction::MEDIA)
        .timeout(Duration::from_secs(28))
        .body(body)
        .send()
        .await
        .map_err(|_| Fault(502, "GATEWAY_UNAVAILABLE"))?;
    let unavailable = || Fault(502, "GATEWAY_RESPONSE");
    match reply.status() {
        StatusCode::OK => interaction_headers(reply.headers()).map_err(|_| unavailable())?,
        StatusCode::FORBIDDEN => return Err(deny()),
        StatusCode::TOO_MANY_REQUESTS => return Err(Fault(429, "INTERACTION_LIMIT")),
        StatusCode::PAYLOAD_TOO_LARGE => return Err(Fault(413, "INTERACTION_SIZE")),
        StatusCode::SERVICE_UNAVAILABLE => return Err(Fault(503, "GATEWAY_UNAVAILABLE")),
        _ => return Err(unavailable()),
    }
    let max = MAX_REPLY + 64 * 1024;
    let mut frame = zeroize::Zeroizing::new(Vec::<u8>::new());
    while let Some(chunk) = reply.chunk().await.map_err(|_| unavailable())? {
        if chunk.len() > max - frame.len() {
            return Err(unavailable());
        }
        frame.extend_from_slice(&chunk);
    }
    let bytes = protected_bytes(frame);
    let inner = interaction::decode_response(bytes.clone()).ok_or_else(unavailable)?;
    if inner.body().len() > MAX_REPLY || !safe_headers(inner.headers()) {
        return Err(unavailable());
    }
    Ok((
        [
            (header::CONTENT_TYPE, interaction::MEDIA),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_nested_fields_without_persisting_values() {
        let mut body = json!({"account": ["sample", {"password":"secret"}], "flag": true});
        clear(&mut body);
        assert!(body == json!({"account":["", {"password":""}], "flag":true}));
    }

    #[tokio::test]
    async fn both_fixed_and_chunked_bodies_enforce_the_limit() {
        for length in [12, 13] {
            let fixed = Body::from(vec![0u8; length]);
            let chunks = futures_util::stream::iter([
                Ok::<_, std::io::Error>(Bytes::from(vec![0; 8])),
                Ok(Bytes::from(vec![0; length - 8])),
            ]);
            for body in [fixed, Body::from_stream(chunks)] {
                let result = read_bounded(body, 12).await;
                if length == 12 {
                    assert!(result.is_ok_and(|v| v.len() == length));
                } else {
                    assert!(matches!(result, Err(Fault(413, _))));
                }
            }
        }
    }
}
