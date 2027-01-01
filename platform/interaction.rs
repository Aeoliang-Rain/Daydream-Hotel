//! The native client sends one bounded operation per HTTP request. Each
//! service selects its own destination and authorizes the operation before
//! dispatch. Never derive an upstream host or credentials from this envelope.
//!
//! The first line is JSON metadata. Bytes following LF are the unmodified
//! entity, including binary uploads. No credential belongs in the outer URL.
use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{self, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    response::Response,
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use zeroize::{Zeroize, Zeroizing};

pub const MEDIA: &str = "application/octet-stream";
const MAX_HEAD: usize = 32 * 1024;
const MAX_FIELDS: usize = 64;
const MAX_PATH: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestHead {
    method: String,
    path: String,
    headers: Fields,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseHead {
    status: u16,
    headers: Fields,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Fields(Vec<(String, String)>);

impl Drop for Fields {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            value.zeroize();
        }
    }
}

fn reserved(name: &HeaderName) -> bool {
    let key = name.as_str();
    matches!(
        key,
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "authorization"
            | "forwarded"
            | "via"
            | "x-real-ip"
            | "x-daydream"
            | "x-loopback-port"
            | "sec-daydream-native"
    ) || key.starts_with("proxy-")
        || key.starts_with("x-forwarded-")
        || key.starts_with("x-identity-")
        || key.starts_with("x-daydream-")
        || (key.starts_with("x-hotel-") && !matches!(key, "x-hotel-identity" | "x-hotel-approval"))
}

impl Fields {
    fn parse(&self, response: bool) -> Option<HeaderMap> {
        if self.0.len() > MAX_FIELDS {
            return None;
        }
        let mut map = HeaderMap::new();
        for (key, text) in &self.0 {
            let name = HeaderName::from_bytes(key.as_bytes()).ok()?;
            if reserved(&name)
                || (!response && name == header::SET_COOKIE)
                || (response && name == header::COOKIE)
                || (map.contains_key(&name)
                    && !(response
                        && matches!(
                            name.as_str(),
                            "set-cookie" | "link" | "vary" | "content-security-policy"
                        )))
            {
                return None;
            }
            let mut value = HeaderValue::from_str(text).ok()?;
            value.set_sensitive(true);
            map.append(name, value);
        }
        Some(map)
    }
}

fn split<T: serde::de::DeserializeOwned>(bytes: Bytes) -> Option<(T, Bytes)> {
    let lf = bytes.iter().take(MAX_HEAD + 1).position(|&b| b == b'\n')?;
    let head = &bytes[..lf];
    if head.first() != Some(&b'{') || head.last() != Some(&b'}') || head.contains(&b'\r') {
        return None;
    }
    Some((serde_json::from_slice(head).ok()?, bytes.slice(lf + 1..)))
}

fn endpoint(method: &str, path: &str) -> Option<(Method, Uri)> {
    if !matches!(
        method,
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) || path.len() > MAX_PATH
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
        || !path.is_ascii()
    {
        return None;
    }
    let uri: Uri = path.parse().ok()?;
    if uri.scheme().is_some()
        || uri.authority().is_some()
        || uri.path_and_query()?.as_str() != path
        || uri.path().split('/').any(|part| matches!(part, "." | ".."))
    {
        return None;
    }
    Some((method.parse().ok()?, uri))
}

fn frame(head: impl Serialize, body: &[u8]) -> Option<Vec<u8>> {
    // Serialize metadata into a bounded buffer. Only append the body once
    // capacity has been reserved, avoiding a growing string of form data.
    let mut metadata = Zeroizing::new(vec![0u8; MAX_HEAD]);
    let used = {
        let mut dst = metadata.as_mut_slice();
        serde_json::to_writer(&mut dst, &head).ok()?;
        MAX_HEAD - dst.len()
    };
    let mut out = Vec::with_capacity((used + 1).checked_add(body.len())?);
    out.extend_from_slice(&metadata[..used]);
    out.push(b'\n');
    out.extend_from_slice(body);
    Some(out)
}

fn fields(map: &HeaderMap, response: bool) -> Option<Vec<(&str, &str)>> {
    if map.len() > MAX_FIELDS {
        return None;
    }
    let mut pairs = Vec::with_capacity(map.len());
    for (name, value) in map {
        // Axum may compute these from the response. They are properties of
        // this hop. The receiving view uses the actual byte length.
        if response
            && matches!(
                name.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            )
        {
            continue;
        }
        if reserved(name)
            || (!response && name == header::SET_COOKIE)
            || (response && name == header::COOKIE)
            || (!response && map.get_all(name).iter().count() != 1)
        {
            return None;
        }
        pairs.push((name.as_str(), value.to_str().ok()?));
    }
    Some(pairs)
}

// The same source builds into both endpoints. Each binary needs only its
// own half of the codec.
#[allow(dead_code)]
pub fn encode_request(
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<Vec<u8>> {
    #[derive(Serialize)]
    struct Head<'a> {
        method: &'a str,
        path: &'a str,
        headers: Vec<(&'a str, &'a str)>,
    }
    endpoint(method, path)?;
    if matches!(method, "GET" | "HEAD") && !body.is_empty() {
        return None;
    }
    frame(
        Head {
            method,
            path,
            headers: fields(headers, false)?,
        },
        body,
    )
}

#[allow(dead_code)]
pub fn decode_request(bytes: Bytes) -> Option<Request> {
    let (head, body) = split::<RequestHead>(bytes)?;
    let (method, uri) = endpoint(&head.method, &head.path)?;
    if matches!(method, Method::GET | Method::HEAD) && !body.is_empty() {
        return None;
    }
    let mut request = Request::new(Body::from(body));
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = head.headers.parse(false)?;
    Some(request)
}

#[allow(dead_code)]
pub async fn encode_response(response: Response, max_body: usize) -> Option<Response> {
    #[derive(Serialize)]
    struct Head<'a> {
        status: u16,
        headers: Vec<(&'a str, &'a str)>,
    }
    let (parts, body) = response.into_parts();
    let status = parts.status.as_u16();
    if !(200..600).contains(&status) {
        return None;
    }
    let bytes = axum::body::to_bytes(body, max_body).await.ok()?;
    let encoded = frame(
        Head {
            status,
            headers: fields(&parts.headers, true)?,
        },
        &bytes,
    )?;
    Response::builder()
        .header(header::CONTENT_TYPE, MEDIA)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(Bytes::from_owner(Zeroizing::new(encoded))))
        .ok()
}

#[allow(dead_code)]
pub fn decode_response(bytes: Bytes) -> Option<http::Response<Bytes>> {
    let (head, body) = split::<ResponseHead>(bytes)?;
    if !(200..600).contains(&head.status)
        || (matches!(head.status, 204 | 205 | 304) && !body.is_empty())
    {
        return None;
    }
    let mut response = http::Response::new(body);
    *response.status_mut() = StatusCode::from_u16(head.status).ok()?;
    *response.headers_mut() = head.headers.parse(true)?;
    Some(response)
}

pub struct Window {
    slots: Arc<Semaphore>,
    end: watch::Sender<()>,
}

impl Window {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::with_limit(8)
    }
    pub fn with_limit(limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit.max(1))),
            end: watch::channel(()).0,
        }
    }
    #[allow(dead_code)]
    pub fn close(&self) {
        self.slots.close();
        self.end.send_replace(());
    }
    pub fn acquire(&self, ttl: Duration) -> Option<Lease> {
        // Subscribe first. A concurrent close either refuses the permit
        // or wakes this lease before it can start its next operation.
        let end = self.end.subscribe();
        Some(Lease {
            _slot: self.slots.clone().try_acquire_owned().ok()?,
            end,
            deadline: tokio::time::Instant::now() + ttl.min(Duration::from_secs(300)),
        })
    }
}
pub struct Lease {
    _slot: OwnedSemaphorePermit,
    end: watch::Receiver<()>,
    deadline: tokio::time::Instant,
}
impl Lease {
    pub async fn run<T>(mut self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            _=self.end.changed()=>None,
            _=tokio::time::sleep_until(self.deadline)=>None,
            value=work=>Some(value)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bounded_and_revoked_on_drop() {
        let w = Window::new();
        let mut open: Vec<_> = (0..8)
            .map(|_| w.acquire(Duration::from_secs(300)).unwrap())
            .collect();
        assert!(w.acquire(Duration::from_secs(30)).is_none());
        drop(open.pop());
        let slot = w.acquire(Duration::from_secs(30)).unwrap();
        assert_eq!(slot.run(async { 3 }).await, Some(3));
        let slot = w.acquire(Duration::from_secs(30)).unwrap();
        drop(w);
        assert_eq!(slot.run(async { 7 }).await, None);
    }

    #[tokio::test]
    async fn custom_limit_enforces_exact_concurrency_bound() {
        let w = Window::with_limit(6);
        let mut open: Vec<_> = (0..6)
            .map(|_| w.acquire(Duration::from_secs(30)).unwrap())
            .collect();
        assert!(w.acquire(Duration::from_secs(30)).is_none());
        drop(open.pop());
        let replacement = w.acquire(Duration::from_secs(30)).unwrap();
        assert_eq!(replacement.run(async { 42 }).await, Some(42));
        let held = w.acquire(Duration::from_secs(30)).unwrap();
        drop(w);
        assert_eq!(held.run(async { 99 }).await, None);
    }

    #[tokio::test]
    async fn close_cancels_leases_even_when_the_owner_is_still_alive() {
        let shared = Arc::new(Window::new());
        let handle = shared.clone();
        let operation = shared.acquire(Duration::from_secs(30)).unwrap();
        handle.close();
        assert!(shared.acquire(Duration::from_secs(5)).is_none());
        assert_eq!(operation.run(async { 4 }).await, None);
    }

    #[tokio::test]
    async fn binary_request_does_not_augment_or_reinterpret_the_body() {
        let mut headers = HeaderMap::new();
        headers.insert("x-csrf", "test".parse().unwrap());
        let body = b"\x00\n\xFF\r\n{\"method\":\"GET\"}";
        let data = encode_request("POST", "/form?page=2", &headers, body).unwrap();
        let decoded = decode_request(data.into()).unwrap();
        assert_eq!(decoded.uri(), "/form?page=2");
        assert_eq!(decoded.method(), Method::POST);
        assert!(decoded.headers()["x-csrf"].is_sensitive());
        assert_eq!(
            &axum::body::to_bytes(decoded.into_body(), 64).await.unwrap()[..],
            body
        );
    }

    #[tokio::test]
    async fn location_and_cookies_belong_to_the_view_only() {
        let view = Response::builder()
            .status(303)
            .header("location", "/next")
            .header("set-cookie", "a=1")
            .header("set-cookie", "b=2")
            .body(Body::empty())
            .unwrap();
        let outer = encode_response(view, 1).await.unwrap();
        assert_eq!(outer.status(), 200);
        assert_eq!(outer.headers()["cache-control"], "no-store");
        assert!(!outer.headers().contains_key("location"));
        assert!(!outer.headers().contains_key("set-cookie"));
        let inner =
            decode_response(axum::body::to_bytes(outer.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(inner.status(), 303);
        assert_eq!(inner.headers()["location"], "/next");
        assert_eq!(inner.headers().get_all("set-cookie").iter().count(), 2);
        assert!(inner.headers()["set-cookie"].is_sensitive());
        assert!(
            encode_response(Response::new(Body::from("ab")), 1)
                .await
                .is_none()
        );
    }

    #[test]
    fn ambiguous_or_out_of_scope_messages_are_rejected() {
        for bad in [
            r#"{"method":"GET","method":"POST","path":"/","headers":[]}"#,
            r#"{"method":"GET","path":"/","host":"other","headers":[]}"#,
            r#"{"method":"GET","path":"https://other/","headers":[]}"#,
            r#"{"method":"GET","path":"//other/","headers":[]}"#,
            r#"{"method":"GET","path":"/../x","headers":[]}"#,
            r#"{"method":"CONNECT","path":"/","headers":[]}"#,
            r#"{"method":"GET","path":"/","headers":[["x-identity-key","x"]]}"#,
            r#"{"method":"GET","path":"/","headers":[["X-Forwarded-Host","other"]]}"#,
            r#"{"method":"GET","path":"/","headers":[["cookie","a"],["Cookie","b"]]}"#,
            r#"{"method":"POST","path":"/","headers":[["content-length","0"]]}"#,
            r#"{"method":"POST","path":"/","headers":[["origin","a\r\nb"]]}"#,
        ] {
            assert!(decode_request(format!("{bad}\n").into()).is_none());
        }
        assert!(decode_request(Bytes::from_static(b"{}\n")).is_none());
        assert!(
            decode_response(Bytes::from_static(b"{\"status\":101,\"headers\":[]}\n")).is_none()
        );
        assert!(
            decode_response(Bytes::from_static(b"{\"status\":204,\"headers\":[]}\na")).is_none()
        );
        assert!(
            decode_response(Bytes::from_static(b"{\"status\":200,\"headers\":[]}\r\n")).is_none()
        );
        assert!(
            decode_response(
                format!(
                    "{{\"status\":200,\"headers\":[]{} }}\n",
                    " ".repeat(MAX_HEAD)
                )
                .into()
            )
            .is_none()
        );
    }
}
