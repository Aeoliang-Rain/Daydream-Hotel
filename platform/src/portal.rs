//! Optional, dedicated web community host. Studio never sees a Forgejo
//! password or session in its UI. A single form POST binds a new cookie
//! jar to the activating Studio web login, without a ticket in any URL.
use super::*;
use axum::{body::Body, extract::Request, http::Method, response::Html};
use hyper_util::rt::TokioIo;
use reqwest::cookie::{CookieStore, Jar};
use std::net::SocketAddr;
use tokio::time::timeout;
const DENIED: Fault = Fault(403, "COMMUNITY_DENIED");
const COOKIE: &str = "__Host-ddh-community";
const HANDOFF: &str = "/.daydream-community";
pub(super) struct Portal {
    bind: SocketAddr,
    pub(super) origin: String,
    grants: Mutex<HashMap<String, Grant>>,
}
#[derive(Clone)]
struct Grant {
    sid: String,
    login: Uuid,
    context: Uuid,
    deadline: u64,
    jar: Option<Arc<Jar>>,
}
fn live(s: &Site, id: &str) -> Res<(Uuid, Session)> {
    let mut sessions = s.sessions.lock().unwrap();
    let browser = sessions.get_mut(id).ok_or(DENIED)?;
    if !browser.web || !browser.expire() {
        return Err(DENIED);
    }
    let actor = browser.active.as_ref().ok_or(DENIED)?;
    actor.auth.web_access.as_ref().ok_or(DENIED)?.studio()?;
    Ok((
        browser.context,
        actor.auth.clone(),
    ))
}
impl Grant {
    fn check(&self, s: &Site) -> Res<Session> {
        let (ctx, session) = live(s, &self.sid)?;
        if self.deadline <= now()
            || !ct_eq_bytes(ctx.as_bytes(), self.context.as_bytes())
            || !ct_eq_bytes(session.push.as_bytes(), self.login.as_bytes())
        {
            return Err(DENIED);
        }
        Ok(session)
    }
}
impl Portal {
    fn current(&self, key: &str, s: &Site) -> Res<(Grant, Session)> {
        let grant = self
            .grants
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .filter(|g| g.jar.is_some())
            .ok_or(DENIED)?;
        let session = grant.check(s)?;
        Ok((grant, session))
    }
    fn hotel(&self, s: &Site, session: &Session) -> Res<reqwest::RequestBuilder> {
        let packed = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&(s.instance, &session.subject, session.expires))
                .map_err(|_| DENIED)?,
        );
        Ok(s.http
            .get(format!("{}/private/forge-ui", s.upstream))
            .header("x-hotel-key", &s.key)
            .header("x-hotel-community", packed)
            .header("x-hotel-forge-site", &self.origin))
    }
}
fn independent(origin: &str, studio: &str, auth: &str) -> bool {
    let (Ok(url), Ok(site), Ok(identity)) = (web_url(origin), web_url(studio), web_url(auth))
    else {
        return false;
    };
    site.scheme() == "https"
        && url.scheme() == "https"
        && url
            .domain()
            .is_some_and(|v| v.contains('.') && !v.ends_with('.') && !v.ends_with(".localhost"))
        && url.origin().ascii_serialization() == origin
        && url.host() != site.host()
        && url.host() != identity.host()
}
pub(super) fn configure(web: bool, product: &str, studio: &str, auth: &str) -> Option<Portal> {
    if product != "studio" || env::var("ENABLE_FORGEJO_WEB").as_deref() != Ok("1") {
        return None;
    }
    let bind = required("FORGEJO_WEB_BIND")
        .parse::<SocketAddr>()
        .expect("invalid web community binding");
    let origin = required("FORGEJO_WEB_ORIGIN");
    assert!(
        web && bind.ip().is_loopback() && bind.port() > 0 && independent(&origin, studio, auth),
        "community requires a dedicated HTTPS domain and private binding"
    );
    Some(Portal {
        origin,
        bind,
        grants: Default::default(),
    })
}
pub(super) async fn start(s: &Shared) -> Option<tokio::task::JoinHandle<()>> {
    let p = s.portal.as_ref()?;
    let listener = tokio::net::TcpListener::bind(p.bind)
        .await
        .expect("bind isolated Studio community");
    let app = Router::new()
        .fallback(forward)
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(25),
        ))
        .with_state(s.clone());
    let state = s.clone();
    Some(tokio::spawn(async move {
        let prune = async {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if let Some(p) = &state.portal {
                    p.grants
                        .lock()
                        .unwrap()
                        .retain(|_, g| g.check(&state).is_ok())
                }
            }
        };
        tokio::select! {
           _=prune=>{},
           _=crate::serve_listener(listener, app, 512, std::future::pending::<()>())=>{}
        }
    }))
}
pub(super) async fn control(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Res<Json<Value>> {
    s.source(&h)?;
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let (context, session) = live(&s, &id)?;
    if session.web_access.as_ref().is_none_or(|a| a.expired_visit(&s,&h)) {
        return Err(DENIED);
    }
    check(&h, "x-daydream-context", &context.to_string())?;
    let Some(p) = &s.portal else {
        return Ok(Json(json!({"configured":false})));
    };
    if body["action"] == "disconnect" {
        p.grants
            .lock()
            .unwrap()
            .retain(|_, g| g.login != session.push);
    } else if body["action"] == "status" {
        let req = p.hotel(&s, &session)?.header("x-hotel-site-check", "1");
        let response = web::execute(&s,session.web_route.as_ref(),req).await?;
        let configured =
            response.status() == 200 && response.json::<Value>().await?["origin"] == p.origin;
        return Ok(Json(json!({"configured":configured})));
    } else {
        return Err(DENIED);
    }
    Ok(Json(json!({"configured":true})))
}
fn document(content: String, policy: String) -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY.as_str(), policy),
            ("cache-control", "no-store".to_string()),
            ("cross-origin-opener-policy", "same-origin".to_string()),
            ("x-content-type-options", "nosniff".to_string()),
        ],
        Html(content),
    )
        .into_response()
}
pub(super) async fn open(
    State(s): State<Shared>,
    h: HeaderMap,
    Query(args): Query<HashMap<String, String>>,
) -> Res<Response> {
    let p = s.portal.as_ref().ok_or(DENIED)?;
    check(&h, "sec-fetch-site", "same-origin")?;
    check(&h, "sec-fetch-dest", "document")?;
    check(&h, "sec-fetch-mode", "navigate")?;
    check(&h, "sec-fetch-user", "?1")?;
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let (context, session) = live(&s, &id)?;
    if session.web_access.as_ref().is_none_or(|a| a.expired_visit(&s,&h)) {
        return Err(DENIED);
    }
    let expected_ctx = context.to_string();
    if !args
        .get("context")
        .is_some_and(|actual| ct_eq_str(actual, &expected_ctx))
    {
        return Err(DENIED);
    }
    let response = web::execute(&s,session.web_route.as_ref(),p.hotel(&s, &session)?).await?;
    if response.status() != 200 || response.json::<Value>().await?["origin"] != p.origin {
        return Err(DENIED);
    }
    let grant = Grant {
        sid: id,
        context,
        login: session.push,
        deadline: (now() + 30).min(session.expires),
        jar: None,
    };
    grant.check(&s)?;
    let token = secret();
    {
        let mut entries = p.grants.lock().unwrap();
        entries.retain(|_, v| v.deadline > now() && (v.login != session.push || v.jar.is_some()));
        if entries.len() >= 1024 {
            return Err(Fault(429, "COMMUNITY_LIMIT"));
        }
        entries.insert(digest(token.as_bytes()), grant);
    }
    let nonce = secret();
    let html = format!(
        r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="referrer" content="origin"><title>连接 Forgejo 社区</title><form action="{}{HANDOFF}" method="post"><input type="hidden" name="ticket" value="{token}"><button>进入社区</button></form><script nonce="{nonce}">document.forms[0].submit()</script></html>"#,
        p.origin
    );
    Ok(document(
        html,
        format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; form-action {}; base-uri 'none'; frame-ancestors 'none'",
            p.origin
        ),
    ))
}
async fn activate(s: &Site, p: &Portal, request: Request) -> Res<Response> {
    let h = request.headers();
    check(h, "origin", &s.origin)?;
    check(h, "sec-fetch-dest", "document")?;
    check(h, "sec-fetch-mode", "navigate")?;
    check(h, "content-type", "application/x-www-form-urlencoded")?;
    if request.method() != Method::POST || request.uri().query().is_some() {
        return Err(DENIED);
    }
    let body = timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(request.into_body(), 128),
    )
    .await
    .map_err(|_| DENIED)?
    .map_err(|_| DENIED)?;
    let token = body
        .strip_prefix(b"ticket=")
        .filter(|v| v.len() == 43)
        .ok_or(DENIED)?;
    let key = digest(token);
    let mut lock = p.grants.lock().unwrap();
    if !lock.get(&key).is_some_and(|g| g.jar.is_none()) {
        return Err(DENIED);
    }
    let mut g = lock.remove(&key).ok_or(DENIED)?;
    let session = g.check(s)?;
    g.deadline = (now() + 1800).min(session.expires);
    g.jar = Some(Arc::new(Jar::default()));
    let fresh = secret();
    lock.retain(|_, v| v.login != g.login);
    lock.insert(digest(fresh.as_bytes()), g);
    let nonce = secret();
    let mut out = document(
        format!(
            r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>Forgejo 社区</title><a href="/">进入社区</a><script nonce="{nonce}">location.replace("/")</script></html>"#
        ),
        format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; base-uri 'none'; frame-ancestors 'none'"
        ),
    );
    out.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{COOKIE}={fresh}; HttpOnly; Path=/; Secure; SameSite=Strict; Max-Age=1800"
        ))
        .map_err(|_| DENIED)?,
    );
    Ok(out)
}
async fn forward(State(s): State<Shared>, mut request: Request) -> Res<Response> {
    let p = s.portal.as_ref().ok_or(DENIED)?;
    let h = request.headers();
    check(h, "host", &p.origin[8..])?;
    check(h, "x-forwarded-proto", "https")?;
    if h.contains_key("service-worker")
        || h.get("sec-fetch-dest")
            .is_some_and(|d| d == "serviceworker")
        || h.get_all(header::HOST).iter().count() != 1
        || request.uri().authority().is_some()
        || request.uri().scheme().is_some()
        || h.contains_key(header::AUTHORIZATION)
        || h.contains_key(header::PROXY_AUTHORIZATION)
    {
        return Err(DENIED);
    }
    if request.uri().path() == HANDOFF {
        return activate(&s, p, request).await;
    }
    let key = digest(cookie(h, COOKIE)?.as_bytes());
    let (g, session) = p.current(&key, &s)?;
    let jar = g.jar.ok_or(DENIED)?;
    let lease = session
        .community
        .acquire(Duration::from_secs(g.deadline.saturating_sub(now())))
        .ok_or(Fault(429, "COMMUNITY_LIMIT"))?;
    let socket = h.contains_key(header::UPGRADE);
    if socket
        && !h
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
    {
        return Err(DENIED);
    }
    let incoming = socket.then(|| hyper::upgrade::on(&mut request));
    let (mut parts, body) = request.into_parts();
    let uri = parts.uri.path_and_query().ok_or(DENIED)?.as_str();
    let url = web_url(&p.origin)?.join(uri).map_err(|_| DENIED)?;
    if url.origin().ascii_serialization() != p.origin || url.path() != parts.uri.path() {
        return Err(DENIED);
    }
    let mut headers = allowed_headers(&parts.headers);
    if let Some(cookies) = jar.cookies(&url) {
        headers.insert(header::COOKIE, cookies);
    }
    if socket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    }
    parts.headers = headers;
    parts.version = axum::http::Version::HTTP_11;
    let body = timeout(
        Duration::from_secs(20),
        axum::body::to_bytes(body, 16 * 1024 * 1024),
    )
    .await
    .map_err(|_| DENIED)?
    .map_err(|_| Fault(413, "COMMUNITY_LIMIT"))?;
    let outbound = p.hotel(&s, &session)?
        .version(axum::http::Version::HTTP_11)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, tls_channel::PROTOCOL);
    let upgrade = web::execute(&s,session.web_route.as_ref(),outbound).await?;
    if upgrade.status() != StatusCode::SWITCHING_PROTOCOLS || !tls_channel::accepts(upgrade.headers()) {
        return Err(DENIED);
    }
    let stream = upgrade.upgrade().await.map_err(|_|DENIED)?;
    p.current(&key, &s)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| DENIED)?;
    let (tx, rx) =
        tokio::sync::oneshot::channel::<(hyper::upgrade::OnUpgrade, hyper::upgrade::OnUpgrade)>();
    let site = s.clone();
    let active = key.clone();
    tokio::spawn(lease.run(async move {
        let worker = async {
            if connection.with_upgrades().await.is_ok()
                && let Ok((a, b)) = rx.await
                && let (Ok(a), Ok(b)) = tokio::join!(a, b)
            {
                let _ =
                    tokio::io::copy_bidirectional(&mut TokioIo::new(a), &mut TokioIo::new(b)).await;
            }
        };
        let ended = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if !site
                    .portal
                    .as_ref()
                    .is_some_and(|v| v.current(&active, &site).is_ok())
                {
                    return;
                }
            }
        };
        tokio::select! {_=worker=>{},_=ended=>{}}
    }));
    let mut response = timeout(
        Duration::from_secs(20),
        sender.send_request(Request::from_parts(parts, Body::from(body))),
    )
    .await
    .map_err(|_| DENIED)?
    .map_err(|_| DENIED)?;
    p.current(&key, &s)?;
    jar.set_cookies(
        &mut response.headers().get_all(header::SET_COOKIE).iter(),
        &url,
    );
    let h = response.headers_mut();
    h.remove(header::SET_COOKIE);
    h.remove(header::TRANSFER_ENCODING);
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        tx.send((incoming.ok_or(DENIED)?, hyper::upgrade::on(&mut response)))
            .map_err(|_| DENIED)?;
    } else {
        response.headers_mut().remove(header::CONNECTION);
    }
    Ok(response.map(Body::new))
}
fn allowed_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in incoming {
        if matches!(
            k.as_str(),
            "host"
                | "origin"
                | "referer"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-protocol"
                | "accept"
                | "accept-language"
                | "content-type"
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
        ) {
            out.append(k, v.clone());
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_origins() {
        let studio = "https://creator.example.test";
        let auth = "https://identity.example.test";
        assert!(independent("https://forge.example.test", studio, auth));
        for bad in [
            studio,
            auth,
            "https://creator.example.test:8080",
            "http://127.0.0.1:4942",
            "https://forge.example.test/mount",
            "https://forge.localhost",
            "https://127.0.0.1",
            "https://forge.example.test#target",
        ] {
            assert!(!independent(bad, studio, auth))
        }
    }
    #[test]
    fn keep_site_metadata_only() {
        let mut incoming = HeaderMap::new();
        for header in [
            "cookie",
            "x-hotel-key",
            "x-daydream",
            "x-daydream-git",
            "authorization",
            "proxy-authorization",
            "forwarded",
            "x-native-session",
            "x-hotel-community",
            "x-forwarded-host",
            "content-length",
            "transfer-encoding",
            "connection",
            "service-worker",
        ] {
            incoming.insert(header, HeaderValue::from_static("forbidden"));
        }
        incoming.insert(
            "origin",
            HeaderValue::from_static("https://forge.example.test"),
        );
        incoming.insert("x-csrf-token", HeaderValue::from_static("bound"));
        let out = allowed_headers(&incoming);
        assert_eq!(out.len(), 2);
        assert_eq!(out["x-csrf-token"], "bound");
    }
}
