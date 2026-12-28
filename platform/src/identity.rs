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
const TICKET_TTL_SECS: u64 = 180;
const ACTIVE_TTL_SECS: u64 = 300;

fn product_slot_cap(product: &str) -> usize {
    match product {
        "admin" => 128,
        "studio" => 128,
        _ => 768,
    }
}

mod approval;
mod independent_ui;
struct Login {
    product: &'static str,
    tool: Option<visit::LoginTool>,
    request: Option<(uuid::Uuid, &'static str, String)>,
    verified: Mutex<Option<String>>,
    interaction: Mutex<Option<String>>,
    mode: String,
    web: bool,
    admin_client: bool,
    screen: tokio::sync::Mutex<independent_ui::Screen>,
    tunnel: Option<tls_channel::Window>,
    account_key: String,
    ticket_expires: u64,
    expires: u64,
    authorize: String,
    callback: String,
    jar: Jar,
}
type Entries = HashMap<String, Arc<Login>>;
struct Gateway {
    web_callbacks: HashMap<&'static str, String>,
    visit_key: Option<ring::hmac::Key>,
    activations: approval::Activations,
    admin_key: Option<String>,
    hotel_ui: bool,
    tls: Option<tokio_rustls::TlsAcceptor>,
    origin: String,
    private: String,
    http: reqwest::Client,
    hotel_http: reqwest::Client,
    keys: Vec<String>,
    tickets: Mutex<Entries>,
    active: Mutex<Entries>,
    launch_rate: RateLimiter,
    approval_rate: RateLimiter,
}
type Shared = Arc<Gateway>;
#[derive(Deserialize)]
struct Permit {
    tool: Option<visit::LoginTool>,
    instance: Option<uuid::Uuid>,
    #[serde(default)]
    tunnel: bool,
    handle: String,
    authorize: Option<String>,
    mode: Option<String>,
    web: Option<bool>,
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
fn key(g: &Gateway, h: &HeaderMap, handle: &str) -> Res<String> {
    if !opaque(handle) {
        return Err(deny());
    }
    let k = g
        .keys
        .iter()
        .find(|k| check(h, "x-identity-key", k).is_ok())
        .ok_or_else(deny)?;
    Ok(digest(format!("{k}.{handle}").as_bytes()))
}
pub(super) fn caller_product(h: &HeaderMap) -> Option<&'static str> {
    ["traveler", "studio", "admin"]
        .into_iter()
        .find(|product| {
            env::var(format!("IDENTITY_KEY_{}", product.to_ascii_uppercase()))
                .is_ok_and(|value| check(h, "x-identity-key", &value).is_ok())
        })
}
fn valid_web_callback(raw: &str) -> bool {
    web_url(raw).is_ok_and(|cb| {
        cb.scheme() == "https"
            && cb.as_str() == raw
            && cb.path().strip_suffix("client/callback").is_some_and(client::valid_web_prefix)
    })
}
async fn grant(
    State(g): State<Shared>,
    h: HeaderMap,
    Json(p): Json<Permit>,
) -> Res<Json<serde_json::Value>> {
    let account_key = key(&g, &h, &p.handle)?;
    if p.tunnel && g.tls.is_none() {
        return Err(Fault(503, "IDENTITY_TLS_NOT_CONFIGURED"));
    }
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
    let product = caller_product(&h).ok_or_else(deny)?;
    if field("scope")? != "openid" && !(product == "traveler" && field("scope")? == "openid email") {
        return Err(deny());
    }
    let valid = if p.web.unwrap_or(true) {
        g.web_callbacks.get(product) == Some(&callback)
    } else {
        cb.path() == "/client/callback"
            && cb.scheme() == "http"
            && cb.host_str() == Some("127.0.0.1")
            && cb.port().is_some_and(|p| p >= 1024)
            && cb.as_str() == callback
    };
    if p.tool.as_ref().is_some_and(|tool| !tool.valid() || product!="traveler" || p.web!=Some(false) || g.visit_key.is_none() || p.instance.is_none()) {
        return Err(deny());
    }
    if !valid || cb.origin() == url.origin() {
        return Err(deny());
    }
    let mut t = g.tickets.lock().unwrap();
    let ts = now();
    t.retain(|_, v| v.ticket_expires > ts);
    let product_count = t.values().filter(|v| v.product == product).count();
    if t.len() >= 1024 || product_count >= product_slot_cap(product) {
        return Err(Fault(429, "LOGIN_LIMIT"));
    }
    let token = secret();
    let ticket_expires = ts + TICKET_TTL_SECS;
    let expires = ts + ACTIVE_TTL_SECS;
    t.insert(
        digest(token.as_bytes()),
        Arc::new(Login {
            product,
            tool: p.tool,
            request: if let (Some(_), Some(instance)) = (&g.visit_key, p.instance) {
                Some((instance, product, field("nonce")?))
            } else {
                None
            },
            verified: Mutex::default(),
            interaction: Mutex::default(),
            mode: p.mode.unwrap_or_else(|| "external".into()),
            web: p.web.unwrap_or(true),
            admin_client: g
                .admin_key
                .as_ref()
                .is_some_and(|k| check(&h, "x-identity-key", k).is_ok()),
            screen: Default::default(),
            tunnel: p.tunnel.then(tls_channel::Window::new),
            account_key,
            ticket_expires,
            expires,
            authorize,
            callback,
            jar: Jar::default(),
        }),
    );
    Ok(Json(json!({
        "ticket": token,
        "tunnel": p.tunnel,
        "ticketExpiresAt": ticket_expires.saturating_mul(1000),
        "loginExpiresAt": expires.saturating_mul(1000),
    })))
}
async fn finish(State(g): State<Shared>, h: HeaderMap, Json(p): Json<Permit>) -> Res<Response> {
    let account = key(&g, &h, &p.handle)?;
    let mut t = g.tickets.lock().unwrap();
    let mut a = g.active.lock().unwrap();
    let ts = now();
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(l) = a
        .values()
        .find(|l| l.account_key == account && l.expires > ts)
        && let Some(proof) = l.verified.lock().unwrap().take()
    {
        let mut v = HeaderValue::from_str(&proof).map_err(|_| deny())?;
        v.set_sensitive(true);
        response.headers_mut().insert(visit::HEADER, v);
    }
    if let Some(l) = a
        .values()
        .find(|l| l.account_key == account && l.expires > ts)
        && let Some(proof) = l.interaction.lock().unwrap().take()
    {
        let mut v = HeaderValue::from_str(&proof).map_err(|_| deny())?;
        v.set_sensitive(true);
        response.headers_mut().insert(privacy::ATTEST, v);
    }
    t.retain(|_, v| v.account_key != account && v.ticket_expires > ts);
    a.retain(|_, v| v.account_key != account && v.expires > ts);
    Ok(response)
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
async fn launch(
    State(g): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    scope: Option<axum::Extension<Bound>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Res<Response> {
    check_host(&g, &h)?;
    if scope.is_none() && !g.launch_rate.allow(client_ip(peer.map(|p| p.0), &h)) {
        return Err(Fault(429, "LOGIN_LIMIT"));
    }
    if !opaque(&id) {
        return Err(deny());
    }
    let ts = now();
    let mut t = g.tickets.lock().unwrap();
    let hash = digest(id.as_bytes());
    if !t
        .get(&hash)
        .is_some_and(|v| v.ticket_expires > ts && matches_scope(v, scope.as_ref()))
    {
        return Err(deny());
    }
    let owner = &t.get(&hash).ok_or_else(deny)?.account_key;
    if !g.launch_rate.allow_owner(owner) {
        return Err(Fault(429, "LOGIN_LIMIT"));
    }
    let l = t.remove(&hash).ok_or_else(deny)?;
    let mut a = g.active.lock().unwrap();
    a.retain(|_, v| v.expires > ts);
    let product_count = a.values().filter(|v| v.product == l.product).count();
    if a.len() >= 1024 || product_count >= product_slot_cap(l.product) {
        return Err(Fault(429, "LOGIN_LIMIT"));
    }
    let token = secret();
    let mut r = Redirect::to(&l.authorize).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={ACTIVE_TTL_SECS}"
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
    if group == "hotel" {
        return independent_ui::asset_path(path) || independent_ui::action(path);
    }
    if group == "users" {
        // The provider's login page may complete a challenge. Its session
        // must never become a generic identity administration proxy.
        return matches!(
            name,
            "users/register"
                | "users/request_reset"
                | "users/otp_start"
                | "users/otp_finish"
                | "users/otp_resend"
                | "users/webauthn_start"
                | "users/webauthn_finish"
                | "users/values_config"
        );
    }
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
            | "webauthn"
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
    scope: Option<axum::Extension<Bound>>,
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
        .filter(|l| l.expires > now() && matches_scope(l, scope.as_ref()))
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
    if g.hotel_ui
        && let Some(result) = independent_ui::handle(&g, &l, &method, &public, &h, &body).await?
    {
        return Ok(result);
    }
    if uri.path().starts_with(independent_ui::ROOT) {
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
    let mut completed_operation: Option<String> = None;
    if let Some(v) = headers.get(header::LOCATION) {
        let u = public
            .join(v.to_str().map_err(|_| deny())?)
            .map_err(|_| deny())?;
        let is_callback = u.as_str().split('?').next() == Some(l.callback.as_str());
        if !((u.origin() == public.origin() && target(u.path())) || is_callback) {
            return Err(deny());
        }
        if is_callback {
            completed_operation = record_provider_callback(&g, &l, &u);
        }
        out = out.header(header::LOCATION, u.as_str());
    }
    let mut built = out
        .body(Body::from_stream(response.bytes_stream()))
        .map_err(|_| deny())?;
    if let Some(operation) = completed_operation {
        approval::complete(&g, &l, &operation, &mut built)?;
    }
    Ok(built)
}

fn record_provider_callback(g: &Gateway, l: &Login, u: &url::Url) -> Option<String> {
    if u.fragment().is_some() || l.expires <= now() {
        return None;
    }
    let (Some((instance, product, nonce)), Some(key)) = (&l.request, &g.visit_key) else {
        return None;
    };
    let params: Vec<_> = u.query_pairs().collect();
    let codes: Vec<_> = params.iter().filter(|(k, _)| k == "code").collect();
    let states: Vec<_> = params.iter().filter(|(k, _)| k == "state").collect();
    let expected_state = allowed_url(g, &l.authorize).ok().and_then(|auth| {
        auth.query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
    });
    if codes.len() != 1
        || codes[0].1.is_empty()
        || states.len() != 1
        || !expected_state
            .as_deref()
            .is_some_and(|exp| ct_eq_str(exp, states[0].1.as_ref()))
    {
        return None;
    }
    let operation = visit::operation(*instance, product, nonce, &codes[0].1);
    let mut verified = l.verified.lock().unwrap();
    if verified.is_none() {
        *verified = Some(visit::receipt_v2(
            key,
            &operation,
            l.tool.as_ref(),
            "personal",
            &std::collections::BTreeSet::new(),
        ));
        return Some(operation);
    }
    None
}
// This rustls endpoint lives only inside an authenticated protocol upgrade.
// Its router exposes neither the product API nor the gateway control plane.
#[derive(Clone)]
struct Bound(String);
fn matches_scope(l: &Login, scope: Option<&axum::Extension<Bound>>) -> bool {
    match (&l.tunnel, scope) {
        (None, None) => true,
        (Some(_), Some(axum::Extension(Bound(k)))) => l.account_key == *k,
        _ => false,
    }
}
fn tls_settings() -> Option<tokio_rustls::TlsAcceptor> {
    use tokio_rustls::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    if env::var_os("IDENTITY_TLS_CHAIN").is_none() && env::var_os("IDENTITY_TLS_KEY").is_none() {
        return None;
    }
    let cert = CertificateDer::pem_file_iter(required("IDENTITY_TLS_CHAIN"))
        .expect("read identity chain")
        .collect::<Result<Vec<_>, _>>()
        .expect("identity certificate");
    let key = PrivateKeyDer::from_pem_file(required("IDENTITY_TLS_KEY")).expect("identity TLS key");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(cert, key)
    .expect("identity certificate/key mismatch");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivacyEntryStatus {
    NotNeeded,
    Configured,
    Missing,
    Invalid,
}

fn evaluate_privacy_entry(
    origin: &str,
    visit_key_configured: bool,
    privacy_entry: Option<&str>,
    hotel_entry: Option<&str>,
) -> PrivacyEntryStatus {
    if !visit_key_configured {
        return PrivacyEntryStatus::NotNeeded;
    }
    let Some(target) = privacy_entry
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| hotel_entry.map(str::trim).filter(|s| !s.is_empty()))
    else {
        return PrivacyEntryStatus::Missing;
    };
    match web_url(target) {
        Ok(url) if url.origin().ascii_serialization() != origin && url.path() == "/" => {
            PrivacyEntryStatus::Configured
        }
        _ => PrivacyEntryStatus::Invalid,
    }
}

fn current_privacy_entry_status(origin: &str, visit_key_configured: bool) -> PrivacyEntryStatus {
    let privacy_entry = env::var("PRIVACY_HOTEL_ENTRY").ok();
    let hotel_entry = env::var("HOTEL_ENTRY").ok();
    evaluate_privacy_entry(
        origin,
        visit_key_configured,
        privacy_entry.as_deref(),
        hotel_entry.as_deref(),
    )
}

async fn status(State(g): State<Shared>, h: HeaderMap) -> Res<Json<serde_json::Value>> {
    if !g.keys.iter().any(|k| check(&h, "x-identity-key", k).is_ok()) {
        return Err(deny());
    }
    let visit_key_configured = g.visit_key.is_some();
    let privacy_entry_configured = matches!(
        current_privacy_entry_status(&g.origin, visit_key_configured),
        PrivacyEntryStatus::Configured
    );
    Ok(Json(json!({
        "tls": g.tls.is_some(),
        "visitKeyConfigured": visit_key_configured,
        "privacyEntryConfigured": privacy_entry_configured,
    })))
}

async fn tunnel(State(g): State<Shared>, mut request: axum::extract::Request) -> Res<Response> {
    if !channel_server::requested(&request) {
        return Err(deny());
    }
    let tls = g
        .tls
        .clone()
        .ok_or(Fault(503, "IDENTITY_TLS_NOT_CONFIGURED"))?;
    let h = request.headers();
    let handle = h
        .get("x-identity-handle")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(deny)?;
    let account_key = key(&g, h, handle)?;
    // A single grant can span several browser connections, even across the
    // atomic switch from one-use ticket to authenticated window cookie.
    let lease = {
        let t = g.tickets.lock().unwrap();
        let a = g.active.lock().unwrap();
        let login = t
            .values()
            .filter(|l| l.ticket_expires > now())
            .chain(a.values().filter(|l| l.expires > now()))
            .find(|l| l.account_key == account_key)
            .ok_or_else(deny)?;
        login
            .tunnel
            .as_ref()
            .ok_or_else(deny)?
            .acquire(Duration::from_secs(login.expires.saturating_sub(now())))
            .ok_or(Fault(429, "LOGIN_LIMIT"))?
    };
    let up = hyper::upgrade::on(&mut request);
    tokio::spawn(lease.run(async move {
        use hyper_util::{
            rt::{TokioIo, TokioTimer},
            service::TowerToHyperService,
        };
        let Ok(raw) = up.await else { return };
        let Ok(Ok(tls)) =
            tokio::time::timeout(Duration::from_secs(12), tls.accept(TokioIo::new(raw))).await
        else {
            return;
        };
        let app = public_routes()
            .layer(axum::Extension(Bound(account_key)))
            .with_state::<()>(g);
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .max_buf_size(65536)
            .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
            .await;
    }));
    Ok(channel_server::switching())
}
fn public_routes() -> Router<Shared> {
    use tower_http::set_header::SetResponseHeaderLayer;
    Router::new()
        .route("/_ddh/start/{id}", get(launch))
        .route("/auth/v1/{*path}", any(forward))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(25),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ))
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
    for (i, key) in keys.iter().enumerate() {
        assert!(!keys[..i].contains(key), "identity client keys must differ");
    }
    let mut web_callbacks = HashMap::new();
    let mut owners = std::collections::HashSet::new();
    for product in ["traveler", "studio", "admin"] {
        let upper = product.to_ascii_uppercase();
        let name = format!("IDENTITY_WEB_CALLBACK_{upper}");
        if env::var_os(&name).is_some() {
            let callback = required(&name);
            assert!(valid_web_callback(&callback), "invalid {name}");
            let target = web_url(&callback).unwrap().origin().ascii_serialization();
            assert!(target != origin && owners.insert(target), "isolate web origins");
            assert!(env::var_os(format!("IDENTITY_KEY_{upper}")).is_some());
            web_callbacks.insert(product, callback);
        }
    }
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
    // Separate shared client for hotel /private/cloud-approval without identity routing headers.
    let hotel_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap();
    let visit_key = visit::configured();
    match current_privacy_entry_status(&origin, visit_key.is_some()) {
        PrivacyEntryStatus::Missing => {
            eprintln!(
                "{}",
                json!({
                    "event": "identity_config_warning",
                    "code": "PRIVACY_HOTEL_ENTRY_MISSING",
                    "message": "HOTEL_VISIT_KEY is configured without PRIVACY_HOTEL_ENTRY or HOTEL_ENTRY; cloud privacy approval and /_ddh/manage routes will return 503 PRIVACY_HOTEL_ENTRY_UNCONFIGURED until configured"
                })
            );
        }
        PrivacyEntryStatus::Invalid => {
            eprintln!(
                "{}",
                json!({
                    "event": "identity_config_warning",
                    "code": "PRIVACY_HOTEL_ENTRY_INVALID",
                    "message": "PRIVACY_HOTEL_ENTRY / HOTEL_ENTRY must be a root URL distinct from IDENTITY_ORIGIN; cloud privacy approval and /_ddh/manage routes will return 503 PRIVACY_HOTEL_ENTRY_UNCONFIGURED until fixed"
                })
            );
        }
        PrivacyEntryStatus::NotNeeded | PrivacyEntryStatus::Configured => {}
    }
    let g = Arc::new(Gateway {
        web_callbacks,
        visit_key,
        activations: Default::default(),
        admin_key: env::var("IDENTITY_KEY_ADMIN").ok(),
        hotel_ui: match env::var("IDENTITY_UI").as_deref() {
            Err(env::VarError::NotPresent) | Ok("hotel") => true,
            Ok("provider") => false,
            _ => panic!("invalid IDENTITY_UI"),
        },
        tls: tls_settings(),
        origin,
        private,
        http,
        hotel_http,
        keys,
        tickets: Mutex::default(),
        active: Mutex::default(),
        launch_rate: RateLimiter::new(120, Duration::from_secs(60)),
        approval_rate: RateLimiter::new(600, Duration::from_secs(60)),
    });
    let sweep = g.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let ts = now();
            sweep
                .tickets
                .lock()
                .unwrap()
                .retain(|_, l| l.ticket_expires > ts);
            sweep
                .active
                .lock()
                .unwrap()
                .retain(|_, l| l.expires > ts);
            sweep.launch_rate.prune();
            sweep.approval_rate.prune();
        }
    });
    let app = public_routes()
        .merge(approval::routes())
        .route("/private/status", get(status))
        .route("/private/privacy-tunnel", get(approval::tunnel))
        .route("/private/privacy-activate", post(approval::activate))
        .route("/private/grant", post(grant))
        .route("/private/finish", post(finish))
        .route("/private/tunnel", get(tunnel))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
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
            "/auth/v1/sessions",
            "/auth/v1/sessions/id/other",
            "/auth/v1/users",
            "/auth/v1/users/other",
            "/auth/v1/users/other/mfa_token",
            "/auth/v1/users/other/consents",
            "/auth/v1/groups",
            "/auth/v1/roles",
            "/auth/v1/users/../admin",
            "/auth/v1/assets/%2e%2e/admin",
            "//auth/v1/login",
            "/private/grant",
            "/auth/v1/clients/other",
        ] {
            assert!(!target(p), "{p}");
        }
        assert!(target(AUTH));
        assert!(target("/auth/v1/users/otp_start"));
        assert!(target("/auth/v1/clients/traveler/logo"));
        assert!(!target("/private/status"));
    }

    #[test]
    fn ticket_ttl_and_privacy_entry_validation() {
        assert_eq!(TICKET_TTL_SECS, 180);
        assert_eq!(ACTIVE_TTL_SECS, 300);
        let origin = "https://auth.example.test:8443";
        assert_eq!(
            evaluate_privacy_entry(origin, false, None, None),
            PrivacyEntryStatus::NotNeeded
        );
        assert_eq!(
            evaluate_privacy_entry(origin, true, None, None),
            PrivacyEntryStatus::Missing
        );
        assert_eq!(
            evaluate_privacy_entry(origin, true, Some("  "), Some("")),
            PrivacyEntryStatus::Missing
        );
        assert_eq!(
            evaluate_privacy_entry(origin, true, Some("http://127.0.0.1:4920"), None),
            PrivacyEntryStatus::Configured
        );
        assert_eq!(
            evaluate_privacy_entry(origin, true, None, Some("http://127.0.0.1:4920")),
            PrivacyEntryStatus::Configured
        );
        assert_eq!(
            evaluate_privacy_entry(origin, true, Some(origin), None),
            PrivacyEntryStatus::Invalid
        );
        assert_eq!(
            evaluate_privacy_entry(origin, true, Some("http://127.0.0.1:4920/sub"), None),
            PrivacyEntryStatus::Invalid
        );
    }

    #[test]
    fn provider_callback_completes_privacy_interaction_and_sets_cookie_for_external() {
        let visit_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[7u8; 32]);
        let g = Gateway {
            web_callbacks: HashMap::new(),
            visit_key: Some(visit_key),
            activations: Default::default(),
            admin_key: None,
            hotel_ui: false,
            tls: None,
            origin: "https://auth.example.test".into(),
            private: "http://127.0.0.1:8080".into(),
            http: reqwest::Client::new(),
            hotel_http: reqwest::Client::new(),
            keys: vec![],
            tickets: Mutex::default(),
            active: Mutex::default(),
            launch_rate: RateLimiter::new(10, Duration::from_secs(60)),
            approval_rate: RateLimiter::new(10, Duration::from_secs(60)),
        };
        let instance = uuid::Uuid::new_v4();
        let state_tok = "a".repeat(43);
        let nonce_tok = "b".repeat(43);
        let make_login = |mode: &str, web: bool| Login {
            product: "traveler",
            tool: None,
            request: Some((instance, "traveler", nonce_tok.clone())),
            verified: Mutex::default(),
            interaction: Mutex::default(),
            mode: mode.into(),
            web,
            admin_client: false,
            screen: Default::default(),
            tunnel: None,
            account_key: "acct".into(),
            ticket_expires: now() + 180,
            expires: now() + 300,
            authorize: format!(
                "https://auth.example.test/auth/v1/oidc/authorize?client_id=hotel-web&state={state_tok}&nonce={nonce_tok}"
            ),
            callback: "https://app.example.test/client/callback".into(),
            jar: Jar::default(),
        };

        // 1. External provider callback records verified receipt, interaction proof, and privacy cookie.
        let ext = make_login("external", true);
        let good_cb = url::Url::parse(&format!(
            "https://app.example.test/client/callback?code=authcode123&state={state_tok}"
        ))
        .unwrap();
        let op = record_provider_callback(&g, &ext, &good_cb).expect("callback operation");
        assert!(ext.verified.lock().unwrap().is_some());
        let mut resp = StatusCode::FOUND.into_response();
        approval::complete(&g, &ext, &op, &mut resp).unwrap();
        assert!(ext.interaction.lock().unwrap().is_some());
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("external provider login must set privacy browser cookie");
        assert!(set_cookie.starts_with(&format!("{}=", privacy::cookie_name(&op))));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("Secure"));
        // Second call is idempotent/no-op once verified is populated.
        assert!(record_provider_callback(&g, &ext, &good_cb).is_none());

        // 2. Native internal provider callback records interaction proof without setting external cookie.
        let native_internal = make_login("internal", false);
        let op2 = record_provider_callback(&g, &native_internal, &good_cb).expect("op");
        let mut resp2 = StatusCode::FOUND.into_response();
        approval::complete(&g, &native_internal, &op2, &mut resp2).unwrap();
        assert!(native_internal.interaction.lock().unwrap().is_some());
        assert!(resp2.headers().get(header::SET_COOKIE).is_none());

        // 3. Mismatched state, fragment, duplicate code, or expired login are rejected.
        let bad_state = make_login("external", true);
        let wrong_cb = url::Url::parse(&format!(
            "https://app.example.test/client/callback?code=authcode123&state={}",
            "z".repeat(43)
        ))
        .unwrap();
        assert!(record_provider_callback(&g, &bad_state, &wrong_cb).is_none());
        let frag_cb = url::Url::parse(&format!(
            "https://app.example.test/client/callback?code=authcode123&state={state_tok}#frag"
        ))
        .unwrap();
        assert!(record_provider_callback(&g, &bad_state, &frag_cb).is_none());
        assert!(bad_state.verified.lock().unwrap().is_none());
        assert!(bad_state.interaction.lock().unwrap().is_none());
    }
}
