//! Fixed-target Forgejo user interface. Only the Studio service can reach
//! this route. It cannot select an upstream address or attach Git credentials.
use super::*;
use axum::{
    body::Body,
    extract::Request,
    http::{Method, Uri},
};
use relay::{Socket, Transfer, single};
use std::sync::{Arc, OnceLock};

pub(super) const BLOCK: Fault = Fault(403, "COMMUNITY_DENIED");
const LIMIT: Fault = Fault(429, "COMMUNITY_LIMIT");

pub(crate) struct Gateway {
    http: Client,
    upstream: String,
    origin: String,
    web: bool,
}

pub(crate) fn configured() -> bool {
    env::var_os("FORGEJO_UI_ORIGIN").is_some()
        || env::var("ENABLE_FORGEJO_WEB").as_deref() == Ok("1")
}

pub(crate) fn configure(base: &str) -> Res<Option<Arc<Gateway>>> {
    if !configured() {
        return Ok(None);
    }
    let origin = required("FORGEJO_UI_ORIGIN");
    valid_origin(&origin)?;
    let http = Client::builder()
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|_| invalid())?;
    Ok(Some(Arc::new(Gateway {
        http,
        upstream: site(base)?,
        origin,
        web: env::var("ENABLE_FORGEJO_WEB").as_deref() == Ok("1"),
    })))
}

pub(crate) fn valid_origin(origin: &str) -> Res<url::Url> {
    let url = web_url(origin)?;
    if origin != url.origin().ascii_serialization()
        || url.scheme() != "https"
        || !url
            .domain()
            .is_some_and(|d| d.contains('.') && !d.ends_with(".localhost") && !d.ends_with('.'))
    {
        return Err(BLOCK);
    }
    Ok(url)
}

// Authenticated service metadata. The optional binding is the digest of an
// already established login, never the actual identity proof or user cookie.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    pub(crate) instance: Uuid,
    pub(crate) subject: String,
    pub(crate) login: Uuid,
    pub(crate) legal: i64,
    pub(crate) expires: u64,
    pub(crate) cloud: Option<(String, String, i64)>,
    pub(crate) web: bool,
    pub(crate) origin: Option<String>,
}
impl Ticket {
    pub(crate) fn parse(h: &HeaderMap, instance: Uuid) -> Res<Self> {
        let value = single(h, "x-hotel-community")?;
        if value.len() > 4096 {
            return Err(BLOCK);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(value.as_bytes())
            .map_err(|_| BLOCK)?;
        let ticket: Self = serde_json::from_slice(&bytes).map_err(|_| BLOCK)?;
        let time = now();
        if ticket.instance != instance
            || ticket.subject.is_empty()
            || ticket.subject.len() > 512
            || ticket.login.is_nil()
            || ticket.expires <= time
            || ticket.expires > time + 3600
            || ticket.cloud.as_ref().is_some_and(|(op, binding, _)| {
                [op, binding]
                    .iter()
                    .any(|s| s.len() != 64 || !s.bytes().all(|v| v.is_ascii_hexdigit()))
            })
        {
            return Err(BLOCK);
        }
        Ok(ticket)
    }
}

pub(crate) async fn open(
    gateway: Arc<Gateway>,
    pool: deadpool_postgres::Pool,
    ticket: Ticket,
    request: Request,
) -> Res<Response> {
    let h = request.headers();
    let socket = h.contains_key(header::UPGRADE);
    let metadata = request.method() == Method::GET && !socket;
    if request.uri().query().is_some()
        || ticket.web && !gateway.web
        || (ticket.web || !metadata) && ticket.origin.as_ref() != Some(&gateway.origin)
        || h.contains_key(header::AUTHORIZATION)
        || h.contains_key(header::PROXY_AUTHORIZATION)
        || h.contains_key(header::COOKIE)
        || h.contains_key("x-hotel-site-check") && (!ticket.web || !metadata)
    {
        return Err(BLOCK);
    }
    static RATE: OnceLock<RateLimiter> = OnceLock::new();
    static STREAMS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);
    if !RATE
        .get_or_init(|| RateLimiter::new(1200, Duration::from_secs(60)))
        .allow_owner(&ticket.subject)
    {
        return Err(LIMIT);
    }
    let permit = STREAMS.try_acquire().map_err(|_| LIMIT)?;
    if metadata {
        let check_only = h.contains_key("x-hotel-site-check");
        if check_only && single(h, "x-hotel-site-check")? != "1" || h.contains_key(relay::WINDOW) {
            return Err(BLOCK);
        }
        relay::payload(request).await?;
        hotel::community_authorized(&pool, &ticket, !check_only).await?;
        return Ok(Json(json!({"origin":gateway.origin})).into_response());
    }
    let (socket, inner) = if socket {
        let (socket, inner) = Socket::decode(request, 32 * 1024).await?;
        (Some(socket), inner)
    } else {
        (None, relay::decode(request).await?)
    };
    let actor = hotel::community_authorized(&pool, &ticket, false).await?;
    let deadline = Duration::from_secs(ticket.expires.saturating_sub(now()).min(300));
    let ticket = Arc::new(ticket);
    let watch = {
        let pool = pool.clone();
        let ticket = ticket.clone();
        async move {
            let _permit = permit;
            let monitor = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let check = hotel::community_authorized(&pool, &ticket, false);
                    if !matches!(tokio::time::timeout(Duration::from_secs(2), check).await,
                        Ok(Ok(current)) if current == actor)
                    {
                        return;
                    }
                }
            };
            let _ = tokio::time::timeout(deadline, monitor).await;
        }
    };
    relay::monitored(watch, async {
        let result = proxy(&gateway, inner, socket).await?;
        if hotel::community_authorized(&pool, &ticket, false).await? != actor {
            return Err(BLOCK);
        }
        Ok(result)
    })
    .await
}

pub(crate) fn location(origin: &str, requested: &url::Url, target: &str) -> Res<String> {
    let to = requested.join(target).map_err(|_| BLOCK)?;
    if to.origin().ascii_serialization() != origin
        || !to.username().is_empty()
        || to.password().is_some()
        || to.scheme() != "https"
    {
        return Err(BLOCK);
    }
    Ok(to.to_string())
}
pub(crate) fn hotel_cookie(item: &str) -> bool {
    let name = item
        .trim()
        .split('=')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    name.starts_with("ddh-") || name.starts_with("__host-ddh-") || name.starts_with("__secure-ddh-")
}
fn local_path(uri: &Uri) -> Res<&str> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(BLOCK);
    }
    let mut raw = uri.path().as_bytes();
    let mut decoded = Vec::with_capacity(raw.len());
    while let Some((&b, tail)) = raw.split_first() {
        if b == b'%' {
            let digits = tail
                .get(..2)
                .filter(|s| s.iter().all(u8::is_ascii_hexdigit))
                .ok_or(BLOCK)?;
            let escaped = u8::from_str_radix(std::str::from_utf8(digits).map_err(|_| BLOCK)?, 16)
                .map_err(|_| BLOCK)?;
            if escaped.is_ascii_control() || matches!(escaped, b'/' | b'%' | b'\\' | b'.') {
                return Err(BLOCK);
            }
            decoded.push(escaped);
            raw = &tail[2..];
        } else {
            decoded.push(b);
            raw = tail;
        }
    }
    let path = std::str::from_utf8(&decoded)
        .map_err(|_| BLOCK)?
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if uri.path() == "/" {
        return Ok(uri.path_and_query().ok_or(BLOCK)?.as_str());
    }
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('\\')
        || path.contains("//")
        || path.split('/').any(|v| matches!(v, "." | ".."))
        || matches!(path.as_str(), "/.daydream-community" | "/v2")
        || path.starts_with("/v2/")
        || path.ends_with("/info/refs")
        || path.ends_with("/git-upload-pack")
        || path.ends_with("/git-receive-pack")
        || path.ends_with(".git")
        || path.contains(".git/")
        || path.contains("/info/lfs")
    {
        return Err(BLOCK);
    }
    Ok(uri.path_and_query().ok_or(BLOCK)?.as_str())
}

pub(crate) fn allowed_header(name: &str) -> bool {
    matches!(
        name,
        "accept"
            | "accept-language"
            | "content-type"
            | "origin"
            | "referer"
            | "user-agent"
            | "range"
            | "if-range"
            | "if-none-match"
            | "if-modified-since"
            | "x-csrf-token"
            | "x-csrf"
            | "x-requested-with"
            | "sec-fetch-site"
            | "sec-fetch-mode"
            | "sec-fetch-dest"
            | "sec-fetch-user"
    )
}

// The same allowlist is applied twice. Only Studio may attach a cookie from
// its window jar, and only the hotel derives Host and the forwarding headers.
pub(crate) fn target(
    origin: &str,
    request: &Request,
    socket: bool,
    private: bool,
) -> Res<url::Url> {
    let h = request.headers();
    let method = request.method();
    let path = local_path(request.uri())?;
    let url = valid_origin(origin)?.join(path).map_err(|_| BLOCK)?;
    if url.origin().ascii_serialization() != origin
        || url.path() != request.uri().path()
        || !matches!(
            *method,
            Method::HEAD
                | Method::GET
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
        )
        || socket && *method != Method::GET
        || h.get("sec-fetch-dest")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"serviceworker"))
    {
        return Err(BLOCK);
    }
    for name in h.keys() {
        let value = single(h, name.as_str())?;
        if name == header::COOKIE && private {
            if value.len() > 8192
                || value
                    .to_str()
                    .map_err(|_| BLOCK)?
                    .split(';')
                    .any(hotel_cookie)
            {
                return Err(BLOCK);
            }
        } else if !allowed_header(name.as_str()) {
            return Err(BLOCK);
        }
    }
    if socket || !matches!(*method, Method::GET | Method::HEAD) || h.contains_key(header::ORIGIN) {
        check(h, "origin", origin)?;
    }
    if let Some(referer) = h.get(header::REFERER) {
        location(origin, &url, referer.to_str().map_err(|_| BLOCK)?)?;
    }
    Ok(url)
}

pub(crate) fn cookie_allowed(cookie: &str) -> bool {
    cookie.len() <= 4096
        && cookie.split(';').next().is_some_and(|pair| {
            pair.split_once('=')
                .is_some_and(|(name, _)| !name.trim().is_empty())
        })
        && !hotel_cookie(cookie)
        && !cookie.split(';').skip(1).any(|attr| {
            attr.split('=')
                .next()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("domain"))
        })
}

async fn proxy(g: &Gateway, request: Request, socket: Option<Socket>) -> Res<Transfer> {
    let url = target(&g.origin, &request, socket.is_some(), true)?;
    let path = local_path(request.uri())?;
    let authority = &g.origin[8..];
    let method = request.method().clone();
    let mut headers = request.headers().clone();
    if let Some(cookie) = headers.get_mut(header::COOKIE) {
        cookie.set_sensitive(true);
    }
    let mut out = g
        .http
        .request(method.clone(), format!("{}{path}", g.upstream))
        .headers(headers)
        .header(header::HOST, authority)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", authority);
    let body = relay::payload(request).await?;
    if let Some(socket) = &socket {
        out = socket.attach(out);
    } else if !matches!(method, Method::GET | Method::HEAD) {
        out = out.body(body);
    }
    let res = out.send().await.map_err(|_| unavailable())?;
    if let Some(socket) = socket {
        return socket.finish(res).await;
    }
    if res.status().is_informational() {
        return Err(BLOCK);
    }
    let headers = res.headers();
    let mut reply = Response::builder()
        .status(res.status())
        .header(header::REFERRER_POLICY, "same-origin")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .header("cross-origin-opener-policy", "same-origin")
        .header("cross-origin-resource-policy", "same-origin")
        .header(header::CONTENT_SECURITY_POLICY, format!(
            "default-src 'self'; connect-src 'self' wss://{authority}; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; worker-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
        ));
    for k in [
        "content-type",
        "content-language",
        "content-disposition",
        "content-encoding",
        "content-range",
        "etag",
        "last-modified",
        "accept-ranges",
        "content-security-policy",
        "permissions-policy",
        "x-csrf-token",
        "x-csrf",
        "retry-after",
    ] {
        for v in headers.get_all(k) {
            reply = reply.header(k, v);
        }
    }
    for value in headers.get_all(header::SET_COOKIE) {
        let cookie = value.to_str().map_err(|_| BLOCK)?;
        if !cookie_allowed(cookie) {
            return Err(BLOCK);
        }
        reply = reply.header(
            header::SET_COOKIE,
            relay::private(&format!("{cookie}; Secure"))?,
        );
    }
    if headers.contains_key(header::LOCATION) {
        let value = single(headers, "location")?;
        reply = reply.header(
            header::LOCATION,
            location(&g.origin, &url, value.to_str().map_err(|_| BLOCK)?)?,
        );
    }
    let response = reply
        .body(Body::from_stream(res.bytes_stream()))
        .map_err(|_| BLOCK)?;
    Ok(Transfer::http(relay::frame(response).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn community_does_not_escape() {
        let origin = "https://forge.hotel.test";
        let url = web_url(origin).unwrap();
        for path in [
            "//other.invalid/",
            "https://other.invalid",
            "http://forge.hotel.test",
            "https://user@forge.hotel.test",
            "javascript:alert(0)",
        ] {
            assert!(location(origin, &url, path).is_err());
        }
        assert_eq!(
            location(origin, &url, "/user/login").unwrap(),
            format!("{origin}/user/login")
        );
        for path in [
            "/owner/repo.git/info/refs",
            "/owner/repo/git-upload-pack",
            "/owner/repo/g%69t-upload-pack",
            "https://forge.hotel.test/",
            "//r.test/",
        ] {
            assert!(local_path(&path.parse().unwrap()).is_err(), "{path}");
        }
        for path in [
            "/",
            "/assets/theme.css",
            "/owner/repo/raw/branch/main/my%20file.png",
        ] {
            assert!(local_path(&path.parse().unwrap()).is_ok());
        }
        assert!(hotel_cookie("__Host-ddh-studio-session=secret"));
        assert!(!hotel_cookie("i_like_gitea=test"))
    }
}
