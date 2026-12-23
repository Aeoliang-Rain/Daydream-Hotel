//! Fixed-origin, private-only Forgejo site. TLS is accepted *inside* an
//! authenticated tunnel. No public listener, service token, Git capability
//! or hotel routing header is available to the web application.
use super::*;
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode, Uri},
};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

const BLOCK: Fault = Fault(403, "COMMUNITY_DENIED");
pub(crate) struct Gateway {
    tls: TlsAcceptor,
    http: Client,
    upstream: String,
    origin: String,
    name: String,
}
pub(crate) fn configured() -> bool {
    ["FORGEJO_UI_ORIGIN", "FORGEJO_UI_CHAIN", "FORGEJO_UI_KEY"]
        .iter()
        .any(|k| env::var_os(k).is_some())
}
pub(crate) fn configure(base: &str) -> Res<Option<Arc<Gateway>>> {
    if !configured() {
        return Ok(None);
    }
    let origin = required("FORGEJO_UI_ORIGIN");
    let url = web_url(&origin)?;
    let name = url
        .domain()
        .filter(|d| d.contains('.') && !d.ends_with(".localhost") && !d.ends_with('.'))
        .ok_or(BLOCK)?
        .to_string();
    if origin != url.origin().ascii_serialization() || url.scheme() != "https" {
        return Err(BLOCK);
    }
    let cert = CertificateDer::pem_file_iter(required("FORGEJO_UI_CHAIN"))
        .map_err(|_| BLOCK)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BLOCK)?;
    let key = PrivateKeyDer::from_pem_file(required("FORGEJO_UI_KEY")).map_err(|_| BLOCK)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| BLOCK)?
    .with_no_client_auth()
    .with_single_cert(cert, key)
    .map_err(|_| BLOCK)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let http = Client::builder()
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|_| invalid())?;
    Ok(Some(Arc::new(Gateway {
        tls: Arc::new(tls).into(),
        http,
        upstream: base.into(),
        origin,
        name,
    })))
}
pub(crate) async fn open(
    g: Arc<Gateway>,
    pool: deadpool_postgres::Pool,
    subject: String,
    mut request: Request,
) -> Res<Response> {
    // A Studio site proxy may request an HTTP stream only for its own pinned
    // origin. The private hop still runs through HOTEL_ENTRY. The web ingress
    // terminates the dedicated site's TLS, so no browser CONNECT is required.
    let portal = request.headers().contains_key("x-hotel-forge-site");
    if portal {
        check(request.headers(), "x-hotel-forge-site", &g.origin)?;
        if env::var("ENABLE_FORGEJO_WEB").as_deref() != Ok("1") {
            return Err(BLOCK);
        }
    }
    let db = pool.get().await.map_err(|_| unavailable())?;
    let actor: Uuid = db
        .query_opt(
            "SELECT id FROM traveler WHERE subject=$1 AND enabled AND creator",
            &[&subject],
        )
        .await?
        .ok_or(BLOCK)?
        .get(0);
    if !channel_server::requested(&request) {
        if request.headers().contains_key(header::UPGRADE) {
            return Err(BLOCK);
        }
        if portal
            && request
                .headers()
                .get("x-hotel-site-check")
                .is_some_and(|v| v == "1")
        {
            return Ok(Json(json!({"origin":g.origin})).into_response());
        }
        db.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,'forgeCommunity', '{}'::jsonb)",
            &[&actor],
        )
        .await?;
        return Ok(Json(json!({"origin":g.origin})).into_response());
    }
    static STREAMS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);
    let permit = STREAMS
        .try_acquire()
        .map_err(|_| Fault(429, "COMMUNITY_LIMIT"))?;
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _permit = permit;
        let run = async {
            let Ok(raw) = upgrade.await else { return };
            if portal {
                return serve_site(TokioIo::new(raw), g).await;
            }
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(8), g.tls.accept(TokioIo::new(raw))).await
            else {
                return;
            };
            if tls.get_ref().1.server_name() != Some(g.name.as_str()) {
                return;
            }
            serve_site(tls, g).await;
        };
        let watch = async {
            loop {
                tokio::time::sleep(Duration::from_secs(4)).await;
                let Ok(db) = pool.get().await else { return };
                if !matches!(
                    db.query_opt(
                        "SELECT 1 FROM traveler WHERE id=$1 AND enabled AND creator AND subject=$2",
                        &[&actor, &subject]
                    )
                    .await,
                    Ok(Some(_))
                ) {
                    return;
                }
            }
        };
        tokio::select! {_=run=>{},_=watch=>{},_=tokio::time::sleep(Duration::from_secs(300))=>{}}
    });
    Ok(channel_server::switching())
}
async fn serve_site<T>(tls: T, g: Arc<Gateway>)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Keep the upgraded connection under the same role monitor, stream
    // quota and deadline as the HTTP request that initiated it.
    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<(hyper::upgrade::OnUpgrade, reqwest::Upgraded)>(1);
    let web = Router::new()
        .fallback(proxy)
        .layer(axum::Extension(tx))
        .with_state::<()>(g);
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(65536)
        .serve_connection(
            TokioIo::new(tls),
            hyper_util::service::TowerToHyperService::new(web),
        )
        .with_upgrades()
        .await;
    if let Ok((incoming, mut ws)) = rx.try_recv()
        && let Ok(stream) = incoming.await
    {
        let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(stream), &mut ws).await;
    }
}
fn location(origin: &str, requested: &url::Url, target: &str) -> Res<String> {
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
fn hotel_cookie(item: &str) -> bool {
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
type UpgradeSender = tokio::sync::mpsc::Sender<(hyper::upgrade::OnUpgrade, reqwest::Upgraded)>;
async fn proxy(
    State(g): State<Arc<Gateway>>,
    axum::Extension(tx): axum::Extension<UpgradeSender>,
    mut request: Request,
) -> Res<Response> {
    let h = request.headers();
    let method = request.method().clone();
    let path = local_path(request.uri())?;
    let url = web_url(&g.origin)?.join(path).map_err(|_| BLOCK)?;
    let authority = &g.origin[8..];
    if url.origin().ascii_serialization() != g.origin
        || url.path() != request.uri().path()
        || h.get_all(header::HOST).iter().count() != 1
        || h.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(authority)
        || !matches!(
            method,
            Method::HEAD
                | Method::GET
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
        )
        || h.contains_key(header::AUTHORIZATION)
        || h.contains_key(header::PROXY_AUTHORIZATION)
    {
        return Err(BLOCK);
    }
    let socket = h.contains_key(header::UPGRADE);
    if socket || !matches!(method, Method::GET | Method::HEAD) || h.contains_key(header::ORIGIN) {
        if h.get_all(header::ORIGIN).iter().count() != 1 {
            return Err(BLOCK);
        }
        check(h, "origin", &g.origin)?;
    }
    let mut out = g
        .http
        .request(method.clone(), format!("{}{path}", g.upstream))
        .header(header::HOST, authority)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", authority);
    if let Some(referer) = h.get(header::REFERER) {
        location(&g.origin, &url, referer.to_str().map_err(|_| BLOCK)?)?;
        out = out.header(header::REFERER, referer);
    }
    for k in [
        "accept",
        "accept-language",
        "content-type",
        "origin",
        "user-agent",
        "range",
        "if-range",
        "if-none-match",
        "if-modified-since",
        "x-csrf-token",
        "x-csrf",
        "x-requested-with",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
    ] {
        if let Some(v) = h.get(k) {
            out = out.header(k, v)
        }
    }
    for v in h.get_all(header::COOKIE) {
        if v.to_str().map_err(|_| BLOCK)?.split(';').any(hotel_cookie) {
            return Err(BLOCK);
        }
        out = out.header(header::COOKIE, v)
    }
    let incoming = if socket {
        if method != Method::GET
            || h.get(header::UPGRADE)
                .is_none_or(|v| !v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        {
            return Err(BLOCK);
        }
        out = out
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket");
        for k in [
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-protocol",
        ] {
            if let Some(v) = h.get(k) {
                out = out.header(k, v)
            }
        }
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };
    let body = axum::body::to_bytes(request.into_body(), git::LIMIT)
        .await
        .map_err(|_| Fault(413, "COMMUNITY_LIMIT"))?;
    if socket && !body.is_empty() {
        return Err(BLOCK);
    }
    if !body.is_empty() || !matches!(method, Method::GET | Method::HEAD) {
        out = out.body(body)
    }
    let res = out.send().await.map_err(|_| unavailable())?;
    let status = res.status();
    let headers = res.headers();
    let mut reply=Response::builder().status(status).header(header::REFERRER_POLICY,"same-origin")
       .header(header::X_CONTENT_TYPE_OPTIONS,"nosniff").header(header::CACHE_CONTROL,"no-store")
       .header(header::CONTENT_SECURITY_POLICY,"default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; worker-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'");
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
        if hotel_cookie(cookie)
            || cookie.split(';').skip(1).any(|attr| {
                attr.split('=')
                    .next()
                    .is_some_and(|k| k.trim().eq_ignore_ascii_case("domain"))
            })
        {
            return Err(BLOCK);
        }
        reply = reply.header(header::SET_COOKIE, format!("{cookie}; Secure"));
    }
    if let Some(v) = headers.get(header::LOCATION) {
        reply = reply.header(
            header::LOCATION,
            location(&g.origin, &url, v.to_str().map_err(|_| BLOCK)?)?,
        );
    }
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let incoming = incoming.ok_or(BLOCK)?;
        if headers
            .get(header::UPGRADE)
            .is_none_or(|v| !v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        {
            return Err(BLOCK);
        }
        reply = reply
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade");
        for k in ["sec-websocket-accept", "sec-websocket-protocol"] {
            if let Some(v) = headers.get(k) {
                reply = reply.header(k, v)
            }
        }
        let ws = res.upgrade().await.map_err(|_| BLOCK)?;
        tx.try_send((incoming, ws)).map_err(|_| BLOCK)?;
        return reply.body(Body::empty()).map_err(|_| BLOCK);
    }
    reply
        .body(Body::from_stream(res.bytes_stream()))
        .map_err(|_| BLOCK)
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
