//! Only the sealed identity origin owns Rauthy's cookie jar and CSRF token.
//! No provider response headers or HTML are returned to the product.
use super::*;
use base64::engine::general_purpose::STANDARD;

const DATA_LIMIT: usize = 2 * 1024 * 1024;
const IMAGE_LIMIT: usize = 720 * 1024;

pub(super) fn image_file(v: &Value) -> Res<(&'static str, Vec<u8>)> {
    let data = v.as_str().filter(|s| s.len() <= IMAGE_LIMIT * 4 / 3).ok_or_else(bad)?;
    let bytes = STANDARD.decode(data).map_err(|_| bad())?;
    let mime = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        "image/webp"
    } else if bytes.starts_with(b"\x00\x00\x01\x00") {
        "image/x-icon"
    } else {
        return Err(bad());
    };
    Ok((mime, bytes))
}

pub(super) async fn request(
    caller: &Caller<'_>,
    method: Method,
    path: &str,
    data: Option<Value>,
    upload: bool,
    operation: Option<&str>,
) -> Res<reqwest::Response> {
    if now() >= caller.l.expires || !path.starts_with("/auth/v1/") {
        return Err(bad());
    }
    let url = url::Url::parse(&format!("{}{path}", caller.g.origin)).map_err(|_| bad())?;
    if url.origin().ascii_serialization() != caller.g.origin || url.path() != path.split('?').next().unwrap_or_default() {
        return Err(bad());
    }
    let cookies = caller.l.jar.cookies(&url).ok_or_else(bad)?;
    let empty = matches!(method, Method::POST | Method::PUT | Method::PATCH) && data.is_none();
    let mut request = caller.g.http
        .request(method, format!("{}{path}", caller.g.private))
        .header("host", &caller.g.origin[8..])
        .header("x-forwarded-proto", "https")
        .header(header::ORIGIN, &caller.g.origin)
        .header(header::ACCEPT, if path.starts_with("/auth/v1/events/stream") {
            "text/event-stream"
        } else if path.starts_with("/auth/v1/backup/") {
            "application/octet-stream"
        } else { "application/json" })
        .header(header::COOKIE, cookies)
        .header("x-csrf-token", &caller.csrf);
    for field in ["user-agent", "accept-language"] {
        if let Some(value) = caller.h.get(field) {
            request = request.header(field, value);
        }
    }
    if path == "/auth/v1/timezones" {
        // Rauthy requires an Accept-Encoding header on this endpoint.
        request = request.header(header::ACCEPT_ENCODING, "identity");
    }
    if matches!(operation, Some("backup.local" | "backup.s3")) {
        // The normal request deadline includes body streaming. Bound a
        // potentially long download by the authenticated window lifetime.
        request = request.timeout(Duration::from_secs(caller.l.expires.saturating_sub(now()).max(1)));
    }
    if upload {
        let value = data.as_ref().ok_or_else(bad)?;
        let (mime, bytes) = image_file(&value["file"])?;
        let boundary = uuid::Uuid::new_v4().simple().to_string();
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"picture\"\r\nContent-Type: {mime}\r\n\r\n"
        ).into_bytes();
        body.extend(bytes);
        body.extend(format!("\r\n--{boundary}--\r\n").into_bytes());
        request = request.header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}")).body(body);
    } else if let Some(payload) = data {
        request = request.json(&payload);
    } else if empty {
        request = request.header(header::CONTENT_LENGTH, "0");
    }
    let response = request.send().await?;
    caller.l.jar.set_cookies(&mut response.headers().get_all(header::SET_COOKIE).iter(), &url);
    if now() >= caller.l.expires { return Err(bad()); }
    match response.status() {
        // These are typed, read-only results of specific pinned endpoints.
        // A deletion preflight has no operation and must still fail closed.
        StatusCode::NOT_ACCEPTABLE if matches!(operation, Some("provider.linked" | "self.deleteCheck")) => Ok(response),
        StatusCode::INTERNAL_SERVER_ERROR if operation == Some("system.health") => Ok(response),
        StatusCode::TOO_MANY_REQUESTS => Err(Fault(429, "IDENTITY_ADMIN_LIMITED")),
        StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED => Err(Fault(404, "IDENTITY_FEATURE_UNAVAILABLE")),
        StatusCode::CONFLICT | StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => Err(failed()),
        status if status.is_success() => Ok(response),
        _ => Err(bad()),
    }
}

fn mime(reply: &reqwest::Response) -> &str {
    reply.headers().get(header::CONTENT_TYPE)
        .and_then(|v|v.to_str().ok()).unwrap_or_default().split(';').next().unwrap_or_default().trim()
}

pub(super) async fn data(reply: reqwest::Response, allow_text: bool) -> Res<Value> {
    let plain = mime(&reply) == "text/plain";
    let bytes = limited(reply, DATA_LIMIT).await?;
    if bytes.is_empty() { return Ok(Value::Null); }
    if plain {
        if allow_text {
            return Ok(json!({"value":String::from_utf8(bytes).map_err(|_|unavailable())?}));
        }
        // Some writes return only a display string. Do not pass through
        // arbitrary provider text or expose unrelated provider internals.
        return Ok(Value::Null);
    }
    serde_json::from_slice(&bytes).map_err(|_| unavailable())
}

pub(super) async fn image(reply: reqwest::Response) -> Res<Value> {
    let kind = mime(&reply).to_owned();
    if !matches!(kind.as_str(), "image/png" | "image/jpeg" | "image/webp" | "image/x-icon" | "image/vnd.microsoft.icon") {
        return Err(unavailable());
    }
    let bytes = limited(reply, DATA_LIMIT).await?;
    Ok(json!({"type":kind,"content":STANDARD.encode(bytes)}))
}

pub(super) fn download(reply: reqwest::Response) -> Res<Option<Response>> {
    if mime(&reply) != "application/octet-stream" || reply.status() != StatusCode::OK {
        return Err(unavailable());
    }
    // Never buffer a database in the gateway. Keep the filename local.
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"identity-backup.bin\"")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    if let Some(size) = reply.content_length() {
        response = response.header(header::CONTENT_LENGTH, size.to_string());
    }
    Ok(Some(response.body(Body::from_stream(reply.bytes_stream())).map_err(|_| unavailable())?))
}

// Each sample requires a fresh authorized account call. Only complete SSE
// event records are rendered, never heartbeat data or executable markup.
pub(super) async fn events(mut reply: reqwest::Response) -> Res<Value> {
    if mime(&reply) != "text/event-stream" { return Err(unavailable()); }
    let mut data = Vec::new();
    let until = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(item) = tokio::time::timeout_at(until, reply.chunk()).await {
        let Some(chunk) = item? else { break };
        if data.len() + chunk.len() > 256 * 1024 { break; }
        data.extend_from_slice(&chunk);
        if data.iter().filter(|c| **c == b'\n').count() >= 100 { break; }
    }
    let mut events = Vec::new();
    for record in data.split_inclusive(|c| *c == b'\n').filter(|s| s.ends_with(b"\n")) {
        if let Some(payload) = record.strip_prefix(b"data:")
            && let Ok(row) = serde_json::from_slice::<Value>(payload)
        {
            events.push(row);
        }
    }
    Ok(Value::Array(events))
}
