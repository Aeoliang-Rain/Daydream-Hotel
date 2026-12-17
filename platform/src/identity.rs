//! Only the trusted TLS edge can contact this listener. Never route /private to the edge.
//! The browser gets a short, host-only gate cookie. Rauthy cookies stay in a
//! separate jar per login. They are never reused across accounts or returned to the app.
use super::*;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{OriginalUri, Path, State},
    http::{HeaderValue, Method, header},
    response::Redirect,
    routing::{any, get, post},
};
use reqwest::cookie::{CookieStore, Jar};
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

const COOKIE: &str = "__Host-ddh-identity";
const BASE: &str = "/auth/v1/";
const AUTH: &str = "/auth/v1/oidc/authorize";
struct Login {
    account_key: String,
    expires: u64,
    authorize: String,
    callback: String,
    jar: Jar,
}
type Entries = HashMap<String, Arc<Login>>;
struct Gateway {
    origin: String,
    private: String,
    http: reqwest::Client,
    keys: Vec<String>,
    tickets: Mutex<Entries>,
    active: Mutex<Entries>,
}
type Shared = Arc<Gateway>;
#[derive(Deserialize)]
struct Permit {
    handle: String,
    authorize: Option<String>,
}
fn opaque(v: &str) -> bool {
    v.len() == 43
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
fn deny() -> Fault {
    Fault(403, "IDENTITY_DENIED")
}
fn allowed_url(g: &Gateway, s: &str) -> Res<url::Url> {
    let u = url::Url::parse(s).map_err(|_| deny())?;
    if u.origin().ascii_serialization() != g.origin
        || u.path() != AUTH
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(deny());
    }
    Ok(u)
}
fn key(g: &Gateway, h: &HeaderMap, p: &Permit) -> Res<String> {
    if !opaque(&p.handle) {
        return Err(deny());
    }
    let k = g
        .keys
        .iter()
        .find(|k| check(h, "x-identity-key", k).is_ok())
        .ok_or_else(deny)?;
    Ok(digest(format!("{k}.{}", p.handle).as_bytes()))
}
async fn grant(
    State(g): State<Shared>,
    h: HeaderMap,
    Json(p): Json<Permit>,
) -> Res<Json<serde_json::Value>> {
    let account_key = key(&g, &h, &p)?;
    let authorize = p.authorize.ok_or_else(deny)?;
    let url = allowed_url(&g, &authorize)?;
    let field = |name: &str| -> Res<String> {
        let mut found = url.query_pairs().filter(|(k, _)| k == name);
        let (_, v) = found.next().ok_or_else(deny)?;
        if found.next().is_some() || v.is_empty() {
            return Err(deny());
        }
        Ok(v.into_owned())
    };
    if field("response_type")? != "code"
        || field("code_challenge_method")? != "S256"
        || !opaque(&field("state")?)
        || !opaque(&field("nonce")?)
        || !opaque(&field("code_challenge")?)
    {
        return Err(deny());
    }
    let callback = field("redirect_uri")?;
    let cb = web_url(&callback)?;
    if cb.path() != "/client/callback" || cb.origin() == url.origin() {
        return Err(deny());
    }
    let mut t = g.tickets.lock().unwrap();
    t.retain(|_, v| v.expires > now());
    if t.len() >= 1024 {
        return Err(Fault(429, "LOGIN_LIMIT"));
    }
    let token = secret();
    t.insert(
        digest(token.as_bytes()),
        Arc::new(Login {
            account_key,
            expires: now() + 300,
            authorize,
            callback,
            jar: Jar::default(),
        }),
    );
    Ok(Json(json!({"ticket":token})))
}
async fn finish(State(g): State<Shared>, h: HeaderMap, Json(p): Json<Permit>) -> Res<StatusCode> {
    let account = key(&g, &h, &p)?;
    let mut t = g.tickets.lock().unwrap();
    let mut a = g.active.lock().unwrap();
    for list in [&mut *t, &mut *a] {
        list.retain(|_, v| v.account_key != account && v.expires > now());
    }
    Ok(StatusCode::NO_CONTENT)
}
fn check_host(g: &Gateway, h: &HeaderMap) -> Res<()> {
    check(
        h,
        "host",
        g.origin.strip_prefix("https://").ok_or_else(deny)?,
    )?;
    if h.contains_key("origin") {
        check(h, "origin", &g.origin)?;
    }
    Ok(())
}
async fn launch(State(g): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> Res<Response> {
    check_host(&g, &h)?;
    if !opaque(&id) {
        return Err(deny());
    }
    let mut t = g.tickets.lock().unwrap();
    let l = t
        .remove(&digest(id.as_bytes()))
        .filter(|v| v.expires > now())
        .ok_or_else(deny)?;
    let mut a = g.active.lock().unwrap();
    a.retain(|_, v| v.expires > now());
    if a.len() >= 1024 {
        return Err(Fault(429, "LOGIN_LIMIT"));
    }
    let token = secret();
    let mut r = Redirect::to(&l.authorize).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300"
        ))
        .unwrap(),
    );
    a.insert(digest(token.as_bytes()), l);
    Ok(r)
}
fn target(path: &str) -> bool {
    if !path.starts_with(BASE)
        || path.contains(['%', '\\'])
        || path.contains("//")
        || path.split('/').any(|v| matches!(v, "." | ".."))
    {
        return false;
    }
    let name = path.trim_start_matches(BASE);
    let group = name.split('/').next().unwrap_or_default();
    // Only the interactive session. The code exchange and key discovery are back-channel.
    if group == "oidc" {
        return matches!(
            name,
            "oidc/authorize"
                | "oidc/authorize/refresh"
                | "oidc/authorize/refresh/"
                | "oidc/authorize/mfa"
                | "oidc/logout"
        );
    }
    matches!(
        group,
        "" | "_app"
            | "assets"
            | "static"
            | "auth"
            | "session"
            | "sessions"
            | "webauthn"
            | "users"
            | "pow"
            | "login"
            | "register"
            | "password_reset"
            | "i18n"
            | "i18n_config"
            | "keep_alive"
            | "fonts"
            | "favicon.ico"
            | "logout"
            | "account"
            | "mfa"
            | "fed_cm"
            | "theme"
            | "themes"
    ) || (group == "clients" && name.ends_with("/logo"))
}
async fn forward(
    State(g): State<Shared>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    h: HeaderMap,
    body: Bytes,
) -> Res<Response> {
    check_host(&g, &h)?;
    if !target(uri.path())
        || !matches!(
            method,
            Method::GET | Method::POST | Method::HEAD | Method::PUT | Method::DELETE
        )
    {
        return Err(deny());
    }
    if !matches!(method, Method::GET | Method::HEAD) {
        check(&h, "origin", &g.origin)?;
    }
    let mut cookies = h
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|v| v.trim().split_once('='))
        .filter(|(k, _)| *k == COOKIE);
    let (_, token) = cookies.next().ok_or_else(deny)?;
    if cookies.next().is_some() || !opaque(token) {
        return Err(deny());
    }
    let l = g
        .active
        .lock()
        .unwrap()
        .get(&digest(token.as_bytes()))
        .filter(|l| l.expires > now())
        .cloned()
        .ok_or_else(deny)?;
    let path = uri.path_and_query().ok_or_else(deny)?.as_str();
    let public = url::Url::parse(&format!("{}{path}", g.origin)).map_err(|_| deny())?;
    if public.path() != uri.path() || public.origin().ascii_serialization() != g.origin {
        return Err(deny());
    }
    if method == Method::GET && uri.path() == AUTH && public.as_str() != l.authorize {
        return Err(deny());
    }
    let mut req = g
        .http
        .request(method, format!("{}{path}", g.private))
        .header(header::CONTENT_LENGTH, body.len())
        .body(body)
        .header("host", &g.origin[8..])
        .header("x-forwarded-proto", "https");
    for k in [
        "accept",
        "accept-language",
        "content-type",
        "user-agent",
        "origin",
        "x-csrf-token",
        "x-csrf",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
    ] {
        if let Some(v) = h.get(k) {
            req = req.header(k, v);
        }
    }
    if let Some(v) = l.jar.cookies(&public) {
        req = req.header(header::COOKIE, v);
    }
    let response = req.send().await?;
    let status = response.status();
    let headers = response.headers();
    l.jar
        .set_cookies(&mut headers.get_all(header::SET_COOKIE).iter(), &public);
    let mut out = Response::builder().status(status);
    for k in [
        "content-type",
        "content-encoding",
        "content-language",
        "content-security-policy",
        "permissions-policy",
        "www-authenticate",
        "retry-after",
        "x-csrf-token",
        "x-csrf",
    ] {
        for v in headers.get_all(k) {
            out = out.header(k, v);
        }
    }
    if let Some(v) = headers.get(header::LOCATION) {
        let u = public
            .join(v.to_str().map_err(|_| deny())?)
            .map_err(|_| deny())?;
        if !((u.origin() == public.origin() && target(u.path()))
            || u.as_str().split('?').next() == Some(l.callback.as_str()))
        {
            return Err(deny());
        }
        out = out.header(header::LOCATION, u.as_str());
    }
    out.body(Body::from_stream(response.bytes_stream()))
        .map_err(|_| deny())
}
pub async fn start() {
    let origin = required("IDENTITY_ORIGIN");
    let private = required("IDENTITY_UPSTREAM");
    assert_eq!(
        web_url(&origin).unwrap().origin().ascii_serialization(),
        origin
    );
    assert!(origin.starts_with("https://"));
    assert_eq!(
        web_url(&private).unwrap().origin().ascii_serialization(),
        private
    );
    assert_ne!(origin, private);
    let keys: Vec<_> = [
        "IDENTITY_KEY_TRAVELER",
        "IDENTITY_KEY_STUDIO",
        "IDENTITY_KEY_ADMIN",
    ]
    .into_iter()
    .filter_map(|k| env::var(k).ok())
    .collect();
    assert!(!keys.is_empty() && keys.iter().all(|v| v.len() >= 32));
    let mut routing = HeaderMap::new();
    if let Ok(name) = env::var("IDENTITY_ROUTE_HEADER") {
        let name = name.to_ascii_lowercase();
        assert!(
            name.starts_with("x-")
                && !name.starts_with("x-forwarded")
                && !matches!(
                    name.as_str(),
                    "x-identity-key" | "x-hotel-key" | "x-csrf" | "x-csrf-token"
                )
        );
        let mut v = HeaderValue::from_str(&required("IDENTITY_ROUTE_VALUE")).expect("route header");
        v.set_sensitive(true);
        routing.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            v,
        );
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(16))
        .default_headers(routing)
        .build()
        .unwrap();
    let g = Arc::new(Gateway {
        origin,
        private,
        http,
        keys,
        tickets: Mutex::default(),
        active: Mutex::default(),
    });
    let sweep = g.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            sweep
                .tickets
                .lock()
                .unwrap()
                .retain(|_, l| l.expires > now());
            sweep
                .active
                .lock()
                .unwrap()
                .retain(|_, l| l.expires > now());
        }
    });
    use tower_http::set_header::SetResponseHeaderLayer;
    let app = Router::new()
        .route("/private/grant", post(grant))
        .route("/private/finish", post(finish))
        .route("/_ddh/start/{id}", get(launch))
        .route("/auth/v1/{*path}", any(forward))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ))
        .with_state(g);
    serve(app, "127.0.0.1:4935").await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundary() {
        for p in [
            "/auth/v1/oidc/token",
            "/auth/v1/oidc/certs",
            "/auth/v1/admin",
            "/auth/v1/users/../admin",
            "/auth/v1/assets/%2e%2e/admin",
            "//auth/v1/login",
            "/private/grant",
            "/auth/v1/clients/other",
        ] {
            assert!(!target(p), "{p}");
        }
        assert!(target(AUTH));
        assert!(target("/auth/v1/clients/traveler/logo"));
    }
}
