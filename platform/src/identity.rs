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
// Both proofs are consumed together. A failed or interrupted callback must
// never leave a partially verified visit for /private/finish.
struct LoginProofs {
    visit: String,
    interaction: String,
}
struct Login {
    isolation: Option<String>,
    product: &'static str,
    tool: Option<visit::LoginTool>,
    request: Option<(uuid::Uuid, &'static str, String)>,
    proofs: Mutex<Option<LoginProofs>>,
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
    web_isolation: Mutex<HashMap<String, (u64, String)>>,
    web_callbacks: HashMap<&'static str, String>,
    visit_key: Option<ring::hmac::Key>,
    admin_key: Option<String>,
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
    isolation: Option<String>,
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
fn container_required() -> bool {
    env::var("WEB_ISOLATED_EXTENSION").as_deref() == Ok("firefox-container")
}
fn container_proof(h: &HeaderMap, bound: Option<&str>) -> bool {
    bound.is_none_or(|hash| {
        let key = "sec-daydream-isolated";
        h.get_all(key).iter().count() == 1 && h.get(key).is_some_and(|v| {
            v.as_bytes().len() == 43 && ct_eq_str(&digest(v.as_bytes()), hash)
        })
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
    let mode = p.mode.as_deref().unwrap_or("external");
    if !matches!(mode, "internal" | "external")
        || p.tunnel != (mode == "internal" && p.web == Some(false))
    {
        return Err(deny());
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
    if url.query_pairs().count() != 8
        || field("client_id")?.len() > 128
        || field("response_type")? != "code"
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
    let shared = cb.origin() == url.origin();
    let isolated = p.isolation.as_ref().is_some_and(|v|
        v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    if !valid || (shared && !(container_required() && p.web == Some(true)
        && cb.path() == format!("/{product}/client/callback") && isolated))
        || (!shared && p.isolation.is_some())
    {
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
            isolation: p.isolation,
            product,
            tool: p.tool,
            request: if let (Some(_), Some(instance)) = (&g.visit_key, p.instance) {
                Some((instance, product, field("nonce")?))
            } else {
                None
            },
            proofs: Mutex::default(),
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
        && let Some(proofs) = l.proofs.lock().unwrap().take()
    {
        let mut visit = HeaderValue::from_str(&proofs.visit).map_err(|_| deny())?;
        let mut interaction = HeaderValue::from_str(&proofs.interaction).map_err(|_| deny())?;
        visit.set_sensitive(true);
        interaction.set_sensitive(true);
        response.headers_mut().insert(visit::HEADER, visit);
        response.headers_mut().insert(privacy::ATTEST, interaction);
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
        .is_some_and(|v| v.ticket_expires > ts && matches_scope(v, scope.as_ref())
            && container_proof(&h, v.isolation.as_deref()))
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
    // There is no raw proxy for Rauthy UI, assets, session, or management.
    matches!(path, AUTH | "/auth/v1/pow")
        || independent_ui::asset_path(path)
        || independent_ui::action(path)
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
    if !target(uri.path()) || !matches!(method, Method::GET | Method::POST) {
        return Err(deny());
    }
    if method == Method::POST {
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
        .filter(|l| l.expires > now() && matches_scope(l, scope.as_ref())
            && container_proof(&h, l.isolation.as_deref()))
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
    independent_ui::handle(&g, &l, &method, &public, &h, &body)
        .await?
        .ok_or_else(deny)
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
    let product = caller_product(&h).ok_or_else(deny)?;
    let visit_key_configured = g.visit_key.is_some();
    let privacy_entry_configured = matches!(
        current_privacy_entry_status(&g.origin, visit_key_configured),
        PrivacyEntryStatus::Configured
    );
    Ok(Json(json!({
        "tls": g.tls.is_some(),
        "origin": g.origin,
        "product": product,
        "webCallback": g.web_callbacks.get(product),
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
            if target == origin {
                assert!(container_required() && callback == format!("{origin}/{product}/client/callback"),
                    "shared identity origin requires the isolated extension and a product prefix");
            } else {
                assert!(web_url(&target).unwrap().host() != web_url(&origin).unwrap().host()
                    && owners.insert(web_url(&target).unwrap().host_str().unwrap().to_owned()),
                    "isolate web origins and cookies");
            }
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
    assert!(
        matches!(env::var("IDENTITY_UI").as_deref(), Err(env::VarError::NotPresent) | Ok("hotel")),
        "identity UI must be hotel"
    );
    let g = Arc::new(Gateway {
        web_isolation: Mutex::default(),
        web_callbacks,
        visit_key,
        admin_key: env::var("IDENTITY_KEY_ADMIN").ok(),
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
            sweep.web_isolation.lock().unwrap().retain(|_,(expiry,_)| *expiry > ts);
            sweep.launch_rate.prune();
            sweep.approval_rate.prune();
        }
    });
    let app = public_routes()
        .merge(approval::routes())
        .route("/private/status", get(status))
        .route("/private/privacy-tunnel", get(approval::tunnel))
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
        assert!(target("/auth/v1/pow"));
        assert!(target("/auth/v1/hotel/access.js"));
        assert!(!target("/auth/v1/users/otp_start"));
        assert!(!target("/auth/v1/clients/traveler/logo"));
        assert!(!target("/auth/v1/hotel/provider"));
        assert!(target("/auth/v1/hotel/federation"));
        assert!(target("/auth/v1/providers/callback"));
        for raw in ["/auth/v1/providers/login", "/auth/v1/providers/minimal", "/auth/v1/providers/link",
            "/auth/v1/oidc/device/verify", "/auth/v1/device", "/auth/v1/users/id/revoke/code"] {
            assert!(!target(raw), "{raw}");
        }
        assert!(!target("/auth/v1/session"));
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
    fn hotel_callback_completes_privacy_interaction_and_sets_cookie_for_external() {
        let visit_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[7u8; 32]);
        let g = Gateway {
            web_isolation: Mutex::default(),
            web_callbacks: HashMap::new(),
            visit_key: Some(visit_key),
            admin_key: None,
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
            isolation: None,
            product: "traveler",
            tool: None,
            request: Some((instance, "traveler", nonce_tok.clone())),
            proofs: Mutex::default(),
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

        // Login, receipt and privacy evidence use the same validated callback.
        let ext = make_login("external", true);
        let good_cb = url::Url::parse(&format!(
            "https://app.example.test/client/callback?code=authcode123&state={state_tok}"
        ))
        .unwrap();
        let mut ui = independent_ui::Screen::default();
        let resp = independent_ui::test_complete(&ext, &g, &mut ui, good_cb.as_str()).unwrap();
        let op = visit::operation(instance, "traveler", &nonce_tok, "authcode123");
        assert!(ext.proofs.lock().unwrap().as_ref()
            .is_some_and(|pair| !pair.visit.is_empty() && !pair.interaction.is_empty()));
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("external provider login must set privacy browser cookie");
        assert!(set_cookie.starts_with(&format!("{}=", privacy::cookie_name(&op))));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("Secure"));
        assert!(independent_ui::test_complete(&ext, &g, &mut ui, good_cb.as_str()).is_err());

        let native_internal = make_login("internal", false);
        let mut ui = independent_ui::Screen::default();
        let resp2 = independent_ui::test_complete(
            &native_internal, &g, &mut ui, good_cb.as_str()
        ).unwrap();
        assert!(native_internal.proofs.lock().unwrap().as_ref()
            .is_some_and(|pair| !pair.visit.is_empty() && !pair.interaction.is_empty()));
        assert!(resp2.headers().get(header::SET_COOKIE).is_none());

        let mut isolated = make_login("internal", true);
        let proof = secret();
        isolated.isolation = Some(digest(proof.as_bytes()));
        let mut ui = independent_ui::Screen::default();
        let out = independent_ui::test_complete(&isolated, &g, &mut ui, good_cb.as_str()).unwrap();
        assert!(isolated.proofs.lock().unwrap().as_ref()
            .is_some_and(|pair| !pair.visit.is_empty() && !pair.interaction.is_empty()));
        assert!(out.headers()[header::SET_COOKIE].to_str().unwrap().contains("HttpOnly"));
        let mut h = HeaderMap::new();
        assert!(!container_proof(&h,isolated.isolation.as_deref()));
        h.insert("sec-daydream-isolated",HeaderValue::from_str(&proof).unwrap());
        assert!(container_proof(&h,isolated.isolation.as_deref()));
        h.append("sec-daydream-isolated",HeaderValue::from_str(&proof).unwrap());
        assert!(!container_proof(&h,isolated.isolation.as_deref()));

        // Invalid callbacks cannot issue either receipt.
        let mut ui = independent_ui::Screen::default();
        let bad_state = make_login("external", true);
        let wrong_cb = url::Url::parse(&format!(
            "https://app.example.test/client/callback?code=authcode123&state={}",
            "z".repeat(43)
        ))
        .unwrap();
        assert!(independent_ui::test_complete(&bad_state, &g, &mut ui, wrong_cb.as_str()).is_err());
        let frag_cb = url::Url::parse(&format!(
            "https://app.example.test/client/callback?code=authcode123&state={state_tok}#frag"
        ))
        .unwrap();
        assert!(independent_ui::test_complete(&bad_state, &g, &mut ui, frag_cb.as_str()).is_err());
        let duplicate = format!("{good_cb}&code=second");
        assert!(independent_ui::test_complete(&bad_state, &g, &mut ui, &duplicate).is_err());
        let mut expired = make_login("external", true);
        expired.expires = now();
        assert!(independent_ui::test_complete(&expired, &g, &mut ui, good_cb.as_str()).is_err());
        assert!(expired.proofs.lock().unwrap().is_none());
        assert!(bad_state.proofs.lock().unwrap().is_none());

        // No proof pair can survive failure to reserve a container binding.
        let mut full = make_login("internal", true);
        full.isolation = Some(digest(secret().as_bytes()));
        let mut ui = independent_ui::Screen::default();
        let until = now() + 3600;
        g.web_isolation.lock().unwrap().extend(
            (0..10000).map(|i| (i.to_string(), (until, String::new()))),
        );
        assert!(matches!(
            independent_ui::test_complete(&full, &g, &mut ui, good_cb.as_str()),
            Err(Fault(429, "LOGIN_LIMIT"))
        ));
        assert!(full.proofs.lock().unwrap().is_none());
    }
}
