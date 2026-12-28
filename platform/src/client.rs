use super::*;
use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderValue, header},
    response::Redirect,
    routing::{get, post},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;
#[path = "privacy/client.rs"]
mod cloud_consent;
#[path="client_editions.rs"]
mod editions;
#[path="push/listen.rs"]
mod listen;
#[path="git_relay.rs"]
mod git;
#[path="community.rs"]
mod community;
#[path="portal.rs"]
mod portal;
#[derive(Clone)]
struct Session {
    // Issued only by the verified hotel during the interactive identity callback.
    legal_sequence:i64,
    community: Arc<tls_channel::Window>,
    push: Uuid,
    push_wake: Arc<tokio::sync::watch::Sender<u64>>,
    listeners: Arc<tokio::sync::Semaphore>,
    ws_slots: Arc<tokio::sync::Semaphore>,
    interaction: Option<cloud_consent::Interactive>,
    ordinary_restore: bool,
    visit_required: bool,
    tool_bound: bool,
    visit_enforced: bool,
    operation: Option<String>,
    native_guard: Option<String>,
    subject: String,
    expires: u64,
    auth_time: u64,
}
// The context is a generation identifier. It cannot be used in place of the HttpOnly cookie.
struct Account {
    id: Uuid,
    name: String,
    auth: Session,
}
struct Browser {
    runs: device_runtime::Sessions,
    active: Option<Account>,
    others: Vec<Account>,
    context: Uuid,
    web: bool,
}
impl Browser {
    fn new(web: bool, budget: Arc<device_runtime::Budget>) -> Self {
        Self {
            runs: device_runtime::Sessions::with_budget(budget),
            active: None,
            others: Vec::new(),
            context: Uuid::new_v4(),
            web,
        }
    }
    fn reset_runs(&mut self, s: &Site) {
        let budget = self
            .active
            .as_ref()
            .map(|a| s.subject_budget(&a.auth.subject))
            .unwrap_or_else(|| Arc::new(device_runtime::Budget::new(8, 2, 4)));
        self.runs = device_runtime::Sessions::with_budget(budget);
    }
    fn expire(&mut self) -> bool {
        let time = now();
        self.others.retain(|a| a.auth.expires > time);
        if self.active.as_ref().is_some_and(|a| a.auth.expires <= time) {
            self.active = None;
            self.runs = device_runtime::Sessions::with_budget(Arc::new(
                device_runtime::Budget::new(8, 2, 4),
            ));
            self.context = Uuid::new_v4();
        }
        self.active.is_some() || !self.others.is_empty()
    }
    fn guard(&self, h: &HeaderMap) -> Res<()> {
        if self.web
            && !h
                .get("x-daydream-context")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<Uuid>().ok())
                .is_some_and(|parsed| ct_eq_bytes(parsed.as_bytes(), self.context.as_bytes()))
        {
            return Err(Fault(409, "ACCOUNT_CHANGED"));
        }
        Ok(())
    }
    fn describe(&self) -> Value {
        let accounts: Vec<_> = self
            .others
            .iter()
            .map(|a| json!({"id":a.id,"name":a.name}))
            .collect();
        json!({"context":self.context,"current":self.active.as_ref().map(|a|a.id),"others":accounts})
    }
    fn install(mut self, s: &Site, lock: &mut HashMap<String, Browser>, r: &mut Response) {
        self.reset_runs(s);
        self.context = Uuid::new_v4();
        let until = self
            .others
            .iter()
            .chain(self.active.iter())
            .map(|a| a.auth.expires)
            .max()
            .unwrap_or(0);
        if until <= now() {
            s.set(r, "session", "", 0);
            return;
        }
        let sid = secret();
        s.set(r, "session", &sid, until.saturating_sub(now()));
        lock.insert(digest(sid.as_bytes()), self);
    }
}
async fn accounts(State(s): State<Shared>, h: HeaderMap, Json(v): Json<Value>) -> Res<Response> {
    s.source(&h)?;
    if s.client.is_empty() {
        return Err(Fault(403, "WEB_DISABLED"));
    }
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let mut lock = s.sessions.lock().unwrap();
    let b = lock.get_mut(&id).ok_or(Fault(401, "SIGNED_OUT"))?;
    if !b.expire() {
        return Err(Fault(401, "SIGNED_OUT"));
    }
    if !b.web {
        return Err(Fault(403, "WEB_DISABLED"));
    }
    if v["action"] == "list" {
        return Ok(Json(b.describe()).into_response());
    }
    b.guard(&h)?;
    let prior = b.active.as_ref().map(|a| a.auth.clone());
    match v["action"].as_str() {
        Some("add") => {
            if b.others.len() >= 7 {
                return Err(Fault(409, "ACCOUNT_LIMIT"));
            }
            let mut old = b.active.take().ok_or(Fault(409, "ACCOUNT_CHANGED"))?;
            old.auth.operation = None;
            old.auth.interaction = None;
            b.others.push(old);
        }
        Some(action @ ("switch" | "forget")) => {
            let target = hotel::id(&v, "target")?;
            let index = b
                .others
                .iter()
                .position(|a| a.id == target)
                .ok_or(Fault(409, "ACCOUNT_CHANGED"))?;
            let next = b.others.remove(index);
            if action == "switch"
                && let Some(mut old) = b.active.replace(next)
            {
                old.auth.operation = None;
                old.auth.interaction = None;
                b.others.push(old)
            }
        }
        Some("clear") => {
            b.active = None;
            b.others.clear();
        }
        _ => return Err(Fault(400, "INVALID_COMMAND")),
    }
    // Removing a parked account neither changes the current authority nor
    // restarts its running programs. Other tabs may have unsaved work.
    if v["action"] == "forget" {
        let mut r = Json(b.describe()).into_response();
        if b.active.is_none() && b.others.is_empty() {
            lock.remove(&id);
            s.set(&mut r, "session", "", 0);
        }
        return Ok(r);
    }
    if let Some(prior) = prior {
        prior.push_wake.send_modify(|n| *n = n.wrapping_add(1));
        let site = s.clone();
        tokio::spawn(async move {
            let _ = site.rpc(&prior, "pushDevice", json!({"op":"forget"})).await;
            if prior.interaction.is_some(){
                let _ = site.rpc(&prior, "endCloudLogin", Value::Null).await;
            }
        });
    }
    let mut r = Json(json!({"changed":true})).into_response();
    let b = lock.remove(&id).unwrap();
    b.install(&s, &mut lock, &mut r);
    Ok(r)
}

struct Pending {
    legal: Value,
    enrollment: bool,
    tool_bound: bool,
    tunnel: Option<tls_channel::Window>,
    browser: Option<String>,
    web: bool,
    client: String,
    redirect: String,
    expires: u64,
    state: String,
    nonce: String,
    verifier: String,
    gated: bool,
    method: String,
    policy_revision: i64,
}
struct Site {
    portal: Option<portal::Portal>,
    web_prefix: String,
    tunnel: bool,
    product: &'static str,
    modes: Vec<String>,
    identity: Option<String>,
    identity_key: String,
    origin: String,
    upstream: String,
    instance: Uuid,
    key: String,
    client: String,
    native: Option<String>,
    issuer: String,
    authorize: String,
    token: String,
    jwks: String,
    http: reqwest::Client,
    pending: Mutex<HashMap<String, Pending>>,
    pending_inflight: AtomicUsize,
    sessions: Mutex<HashMap<String, Browser>>,
    budgets: Mutex<HashMap<String, (Arc<device_runtime::Budget>, u64)>>,
    login_rate: RateLimiter,
    jwks_cache: tokio::sync::Mutex<Option<(JwkSet, Instant)>>,
    info_cache: tokio::sync::Mutex<Option<(Value, Instant)>>,
}
const MAX_SESSIONS_PER_SUBJECT: usize = 16;
const MAX_UPSTREAM_JSON_BYTES: usize = 4 * 1024 * 1024;
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const INFO_CACHE_TTL: Duration = Duration::from_secs(2);
type Shared = Arc<Site>;
// Exactly one web client may own this origin. A dedicated proxy can
// strip this static mount before forwarding requests to the loopback site.
pub(crate) fn valid_web_prefix(path: &str) -> bool {
    path == "/"
        || (path.len() <= 160
            && path.starts_with('/')
            && path.ends_with('/')
            && path[1..path.len() - 1].split('/').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }))
}
fn url(k: &str) -> String {
    let v = required(k);
    web_url(&v).unwrap_or_else(|_| panic!("invalid {k}"));
    v
}
fn cookie(headers: &HeaderMap, name: &str) -> Res<String> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(';'))
        .map(str::trim)
        .filter_map(|s| s.split_once('='))
        .filter(|(n, v)| *n == name && v.len() == 43);
    let value = values.next().ok_or(Fault(401, "SIGNED_OUT"))?.1.to_string();
    if values.next().is_some() {
        return Err(Fault(401, "AMBIGUOUS_SESSION"));
    }
    Ok(value)
}
impl Site {
    fn subject_budget(&self, subject: &str) -> Arc<device_runtime::Budget> {
        let mut map = self.budgets.lock().unwrap();
        let t = now();
        if map.len() > 2048 {
            map.retain(|_, (_, seen)| t.saturating_sub(*seen) < 3600);
        }
        let entry = map
            .entry(subject.to_owned())
            .or_insert_with(|| (Arc::new(device_runtime::Budget::new(8, 2, 4)), t));
        entry.1 = t;
        entry.0.clone()
    }
    async fn fetch_jwk(&self, kid: &str) -> Res<jsonwebtoken::jwk::Jwk> {
        let bad = || Fault(401, "INVALID_IDENTITY");
        let mut cache = self.jwks_cache.lock().await;
        if let Some((keys, fetched)) = cache.as_ref()
            && fetched.elapsed() < JWKS_CACHE_TTL
            && let Some(jwk) = keys.find(kid)
        {
            return Ok(jwk.clone());
        }
        let mut res = self
            .http
            .get(&self.jwks)
            .send()
            .await?
            .error_for_status()?;
        let mut buf = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            if buf.len() + chunk.len() > 256 * 1024 {
                return Err(Fault(502, "UPSTREAM_RESPONSE"));
            }
            buf.extend_from_slice(&chunk);
        }
        let keys: JwkSet = serde_json::from_slice(&buf).map_err(|_| bad())?;
        let found = keys.find(kid).cloned();
        *cache = Some((keys, Instant::now()));
        found.ok_or_else(bad)
    }
    async fn retire(&self, handle: &str) -> Option<(Option<String>, Option<String>)> {
        let base = self.identity.as_ref()?;
        let res = self
            .http
            .post(format!("{base}/private/finish"))
            .header("x-identity-key", &self.identity_key)
            .json(&json!({"handle":handle}))
            .send()
            .await
            .ok()?;
        if res.status() != StatusCode::NO_CONTENT {
            return None;
        }
        let proof = |name| {
            res.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .filter(|s| s.len() < 512)
                .map(str::to_owned)
        };
        Some((proof(visit::HEADER), proof(privacy::ATTEST)))
    }
    fn name(&self, kind: &str) -> String {
        format!(
            "{}ddh-{}-{kind}",
            if self.origin.starts_with("https:") {
                "__Host-"
            } else {
                ""
            },
            self.product
        )
    }
    fn set(&self, r: &mut Response, kind: &str, value: &str, age: u64) {
        let name = self.name(kind);
        let flags = if self.origin.starts_with("https:") {
            "; Secure"
        } else {
            ""
        };
        let same = if kind == "pending" { "Lax" } else { "Strict" };
        r.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_str(&format!(
                "{name}={value}; HttpOnly; SameSite={same}; Path=/; Max-Age={age}{flags}"
            ))
            .unwrap(),
        );
    }
    fn source(&self, h: &HeaderMap) -> Res<()> {
        check(h, "origin", &self.origin)?;
        check(h, "x-daydream", "4")
    }
    async fn rpc(&self, session: &Session, command: &str, data: Value) -> Res<Response> {
        self.send(session, command, data, None, false).await
    }
    async fn send(
        &self,
        session: &Session,
        command: &str,
        data: Value,
        proof: Option<String>,
        interactive: bool,
    ) -> Res<Response> {
        self.send_with_timeout(
            session,
            command,
            data,
            proof,
            interactive,
            Duration::from_secs(12),
        )
        .await
    }
    async fn send_with_timeout(
        &self,
        session: &Session,
        command: &str,
        data: Value,
        proof: Option<String>,
        interactive: bool,
        timeout: Duration,
    ) -> Res<Response> {
        let payload = json!({"subject":session.subject,"authenticated":session.auth_time,"instance":self.instance,"product":self.product,"command":command,"data":data,
           "fromClientProxy":true,"visitRequired":session.visit_required,"visitEnforced":session.visit_enforced,"legalSequence":session.legal_sequence,"pushSession":session.push,"visit":session.operation,"visitReceipt":proof,"visitExpires":session.expires,"interactive":interactive,"ordinaryRestore":session.ordinary_restore,"privacySession":session.interaction.as_ref().map(|i|&i.envelope)});
        let mut res = self
            .http
            .post(format!("{}/v2", self.upstream))
            .header("x-hotel-key", &self.key)
            .timeout(timeout)
            .json(&payload)
            .send()
            .await?;
        let status = res.status();
        if status.is_redirection() {
            return Err(Fault(502, "UPSTREAM_REDIRECT"));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            if buf.len() + chunk.len() > MAX_UPSTREAM_JSON_BYTES {
                return Err(Fault(502, "UPSTREAM_RESPONSE"));
            }
            buf.extend_from_slice(&chunk);
        }
        let body: Value =
            serde_json::from_slice(&buf).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
        Ok((status, Json(body)).into_response())
    }
}
pub async fn start(product: &'static str) {
    let web = env::var("ENABLE_WEB").as_deref() == Ok("1");
    let native = env::var("OIDC_NATIVE_CLIENT")
        .ok()
        .filter(|s| !s.is_empty());
    assert!(web || native.is_some(), "client routes disabled");
    let web_prefix = env::var("PUBLIC_PATH").unwrap_or_else(|_| "/".into());
    assert!(
        valid_web_prefix(&web_prefix) && (web || web_prefix == "/"),
        "invalid PUBLIC_PATH"
    );
    let origin = url("PUBLIC_ORIGIN");
    assert_eq!(
        web_url(&origin).unwrap().origin().ascii_serialization(),
        origin
    );
    let upstream = url("HOTEL_ENTRY");
    let key = required("CLIENT_KEY");
    assert!(key.len() >= 32);
    let issuer = url("OIDC_ISSUER");
    let authorize = url("OIDC_AUTHORIZE");
    let auth_origin = web_url(&authorize).unwrap().origin().ascii_serialization();
    let modes: Vec<String> = env::var("AUTH_METHODS")
        .unwrap_or_else(|_| "external".into())
        .split(',')
        .map(|v| v.trim().to_owned())
        .collect();
    assert!(
        modes.len() <= 2
            && modes
                .iter()
                .all(|v| matches!(v.as_str(), "external" | "internal"))
            && (modes.len() == 1 || modes[0] != modes[1]),
        "invalid AUTH_METHODS"
    );
    let tunnel = match env::var("NATIVE_IDENTITY_TRANSPORT").as_deref() {
        Ok("direct") | Err(env::VarError::NotPresent) => false,
        Ok("tunnel") => true,
        _ => panic!("invalid NATIVE_IDENTITY_TRANSPORT"),
    };
    assert!(
        !tunnel
            || (native.is_some()
                && modes.iter().any(|m| m == "internal")
                && origin.starts_with("https://")),
        "identity tunnel requires a native HTTPS product with internal sign-in"
    );
    let identity = env::var("IDENTITY_GATEWAY").ok();
    let identity_key = if identity.is_some() {
        let secret = required("IDENTITY_KEY");
        assert!(
            secret.len() >= 32 && secret != key,
            "set a separate IDENTITY_KEY"
        );
        secret
    } else {
        String::new()
    };
    assert!(
        !modes.iter().any(|s| s == "internal") || identity.is_some(),
        "internal login requires an identity gateway"
    );
    if let Some(ref base) = identity {
        assert_eq!(web_url(base).unwrap().origin().ascii_serialization(), *base);
        assert_eq!(authorize, format!("{auth_origin}/auth/v1/oidc/authorize"));
        assert_eq!(issuer, format!("{auth_origin}/auth/v1/"));
        assert!(auth_origin.starts_with("https://"));
    }
    if web {
        assert_ne!(auth_origin, origin, "isolate authentication origin");
    }
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap();
    let portal=portal::configure(web,product,&origin,&auth_origin);
    let state = Arc::new(Site {
        portal,
        web_prefix,
        tunnel,
        product,
        modes,
        identity,
        identity_key,
        origin,
        upstream,
        instance: required("HOTEL_ID").parse().unwrap(),
        key,
        client: if web {
            required("OIDC_CLIENT")
        } else {
            String::new()
        },
        native,
        issuer,
        authorize,
        token: url("OIDC_TOKEN"),
        jwks: url("OIDC_JWKS"),
        http,
        pending: Mutex::default(),
        pending_inflight: AtomicUsize::new(0),
        sessions: Mutex::default(),
        budgets: Mutex::default(),
        login_rate: RateLimiter::new(120, Duration::from_secs(60)),
        jwks_cache: tokio::sync::Mutex::new(None),
        info_cache: tokio::sync::Mutex::new(None),
    });
    let reaper = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let t = now();
            reaper.pending.lock().unwrap().retain(|_, p| p.expires > t);
            let live_runs: Vec<device_runtime::Sessions> = {
                let mut sessions = reaper.sessions.lock().unwrap();
                sessions.retain(|_, b| b.expire());
                sessions.values().map(|b| b.runs.clone()).collect()
            };
            for runs in live_runs {
                runs.prune_idle(Duration::from_secs(900));
            }
            reaper
                .budgets
                .lock()
                .unwrap()
                .retain(|_, (_, seen)| t.saturating_sub(*seen) < 3600);
            reaper.login_rate.prune();
        }
    });
    let probe_state = state.clone();
    if probe_state.identity.is_some() {
        tokio::spawn(async move {
            probe_identity_readiness(&probe_state).await;
        });
    }
    let _community=portal::start(&state).await;
    let app = Router::new()
        .route("/client/info", get(info))
        .route("/client/legal/{digest}",get(snapshot))
        .route("/client/versions", get(editions::upgrade))
        .route("/client/community", post(portal::control))
        .route("/client/community-open", get(portal::open))
        .route("/client/forge-ui", get(community::route))
        .route("/client/git", post(git::route))
        .route("/client/identity-tunnel", get(identity_tunnel))
        .route("/client/privacy-tunnel", get(cloud_consent::tunnel))
        .route("/client/privacy-activate", post(cloud_consent::activate))
        .route("/client/login", post(login))
        .route("/client/callback", get(callback))
        .route("/client/logout", post(logout))
        .route("/client/accounts", post(accounts))
        .route("/client/rpc", post(call));
    let app = if web {
        let root = required("WEB_ROOT");
        let index = std::fs::read_to_string(std::path::Path::new(&root).join("index.html"))
            .expect("WEB_ROOT/index.html");
        assert!(
            index.contains(&format!("data-product=\"{product}\"")),
            "web product mismatch"
        );
        device_worker::assets(app, root)
    } else {
        app
    };
    let app=app
 .layer(axum::extract::DefaultBodyLimit::max(1024*1024))
 .layer(tower_http::set_header::SetResponseHeaderLayer::if_not_present(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")))
 .with_state(state);
    serve(
        app,
        match product {
            "admin" => "127.0.0.1:4933",
            "studio" => "127.0.0.1:4932",
            _ => "127.0.0.1:4931",
        },
    )
    .await
}
async fn active_methods(s: &Site) -> Res<(Vec<String>, i64)> {
    let (modes, revision, _, _) = login_policy(s).await?;
    Ok((modes, revision))
}

async fn login_policy(s: &Site) -> Res<(Vec<String>, i64, Option<hotel::enrollment::Policy>,Value)> {
    let value: Value = s
        .http
        .get(format!("{}/ready", s.upstream))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if id_check(&value) != Some(s.instance) {
        return Err(Fault(409, "INSTANCE_CHANGED"));
    }
    let policy = value["modes"]
        .as_array()
        .ok_or(Fault(503, "POLICY_UNAVAILABLE"))?;
    let rev = value["loginRevision"]
        .as_i64()
        .ok_or(Fault(503, "POLICY_UNAVAILABLE"))?;
    Ok((
        s.modes
            .iter()
            .filter(|v| policy.iter().any(|m| m == v.as_str()))
            .cloned()
            .collect(),
        rev,
        serde_json::from_value(value["enrollment"].clone()).map_err(|_| Fault(503,"POLICY_UNAVAILABLE"))?,
        value["legal"].clone(),
    ))
}
/// This route carries a second TLS connection. Never derive its destination
/// from browser input. The product only knows its configured private gateway.
async fn identity_tunnel(
    State(s): State<Shared>,
    mut request: axum::extract::Request,
) -> Res<Response> {
    if !s.tunnel || !channel_server::requested(&request) {
        return Err(Fault(403, "TUNNEL_DISABLED"));
    }
    let h = request.headers();
    s.source(h)?;
    let handle = cookie(h, &s.name("pending"))?;
    let (lease, revision) = {
        let pending = s.pending.lock().unwrap();
        let p = pending
            .get(&digest(handle.as_bytes()))
            .filter(|p| !p.web && p.gated && p.method == "internal" && p.expires > now())
            .ok_or(Fault(401, "LOGIN_EXPIRED"))?;
        let lease = p
            .tunnel
            .as_ref()
            .ok_or(Fault(403, "TUNNEL_DISABLED"))?
            .acquire(Duration::from_secs(p.expires.saturating_sub(now())))
            .ok_or(Fault(429, "LOGIN_LIMIT"))?;
        (lease, p.policy_revision)
    };
    let (allowed, rev) = active_methods(&s).await?;
    if rev != revision || !allowed.iter().any(|v| v == "internal") {
        return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
    }
    let base = s
        .identity
        .as_deref()
        .ok_or(Fault(503, "GATEWAY_REQUIRED"))?;
    let reply = s
        .http
        .get(format!("{base}/private/tunnel"))
        .header("x-identity-key", &s.identity_key)
        .header("x-identity-handle", handle)
        .version(axum::http::Version::HTTP_11)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, tls_channel::PROTOCOL)
        .send()
        .await
        .map_err(|_| Fault(502, "GATEWAY_UNAVAILABLE"))?;
    if reply.status() == StatusCode::SWITCHING_PROTOCOLS && tls_channel::accepts(reply.headers()) {
        let out = reply
            .upgrade()
            .await
            .map_err(|_| Fault(502, "GATEWAY_UNAVAILABLE"))?;
        tls_channel::relay(lease, hyper::upgrade::on(&mut request), out);
        return Ok(channel_server::switching());
    }
    if reply.status() == StatusCode::SERVICE_UNAVAILABLE {
        let body = reply.json::<Value>().await.unwrap_or_default();
        if body["error"].as_str() == Some("IDENTITY_TLS_NOT_CONFIGURED") {
            return Err(Fault(503, "IDENTITY_TLS_NOT_CONFIGURED"));
        }
    }
    Err(Fault(502, "GATEWAY_UNAVAILABLE"))
}

fn identity_config_warnings(product: &str, tunnel: bool, status: &Value) -> Vec<Value> {
    let mut warnings = Vec::new();
    if tunnel && status["tls"] != true {
        warnings.push(json!({
            "event": "client_config_warning",
            "code": "IDENTITY_TLS_MISMATCH",
            "product": product,
            "nativeIdentityTransport": "tunnel",
            "identityTlsConfigured": false,
            "message": "NATIVE_IDENTITY_TRANSPORT=tunnel is enabled, but identity gateway does not have IDENTITY_TLS_CHAIN/IDENTITY_TLS_KEY configured; internal native login and privacy tunnel will return 503 IDENTITY_TLS_NOT_CONFIGURED"
        }));
    }
    if status["visitKeyConfigured"] == true && status["privacyEntryConfigured"] != true {
        warnings.push(json!({
            "event": "client_config_warning",
            "code": "IDENTITY_PRIVACY_ENTRY_MISSING",
            "product": product,
            "message": "identity gateway has HOTEL_VISIT_KEY configured without PRIVACY_HOTEL_ENTRY or HOTEL_ENTRY; cloud privacy approval and /_ddh/manage routes will return 503 PRIVACY_HOTEL_ENTRY_UNCONFIGURED"
        }));
    }
    warnings
}

async fn probe_identity_readiness(s: &Site) {
    let Some(base) = s.identity.as_deref() else {
        return;
    };
    let url = format!("{base}/private/status");
    for attempt in 0..3 {
        match s
            .http
            .get(&url)
            .header("x-identity-key", &s.identity_key)
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(status) = resp.json::<Value>().await {
                    for warning in identity_config_warnings(s.product, s.tunnel, &status) {
                        eprintln!("{warning}");
                    }
                }
                return;
            }
            Ok(resp) => {
                if s.tunnel && resp.status() == StatusCode::NOT_FOUND {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "client_config_warning",
                            "code": "IDENTITY_STATUS_UNAVAILABLE",
                            "product": s.product,
                            "nativeIdentityTransport": "tunnel",
                            "message": "identity gateway did not respond to /private/status; verify identity TLS readiness (IDENTITY_TLS_CHAIN/IDENTITY_TLS_KEY)"
                        })
                    );
                }
                return;
            }
            Err(_) if attempt < 2 => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(_) => {
                if s.tunnel {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "client_config_warning",
                            "code": "IDENTITY_GATEWAY_UNREACHABLE",
                            "product": s.product,
                            "nativeIdentityTransport": "tunnel",
                            "message": "could not reach identity gateway /private/status during startup readiness check"
                        })
                    );
                }
                return;
            }
        }
    }
}

fn browser_auth_flags(b: &mut Browser) -> (bool, bool) {
    if !b.expire() {
        return (false, false);
    }
    (b.active.is_some(), b.active.is_some() || !b.others.is_empty())
}

fn session_auth_flags(s: &Site, h: &HeaderMap) -> (bool, bool) {
    let Ok(sid) = cookie(h, &s.name("session")) else {
        return (false, false);
    };
    let id = digest(sid.as_bytes());
    let mut lock = s.sessions.lock().unwrap();
    let Some(b) = lock.get_mut(&id) else {
        return (false, false);
    };
    browser_auth_flags(b)
}

async fn snapshot(State(s):State<Shared>,axum::extract::Path(key):axum::extract::Path<String>)->Res<Json<Value>>{
 if key.len()!=64||!key.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()){return Err(Fault(400,"INVALID_ISSUE"))}
 let response=s.http.get(format!("{}/legal/{key}",s.upstream)).send().await?;
 if !response.status().is_success(){return Err(Fault(404,"UNKNOWN_TERMS"))}
 let v:Value=response.json().await?;
 if v["instance"]!=s.instance.to_string()||v["digest"]!=key{return Err(Fault(409,"INSTANCE_CHANGED"))}
 Ok(Json(v))
}
async fn info(State(s): State<Shared>, h: HeaderMap) -> Res<Json<Value>> {
    let mut payload = {
        let mut cache = s.info_cache.lock().await;
        if let Some((cached, at)) = cache.as_ref()
            && at.elapsed() < INFO_CACHE_TTL
        {
            cached.clone()
        } else {
            let (modes, rev, _, legal) = login_policy(&s).await?;
            let fresh = json!({"instance":s.instance,"product":s.product,"legal":legal,"publicOrigin":s.origin,"publicPath":s.web_prefix,"native":s.native.is_some(),"nativeIdentityTransport":if s.tunnel {"tunnel"}else{"direct"},"modes":modes,"loginRevision":rev,"approvalOrigin":web_url(&s.authorize)?.origin().ascii_serialization(),"version":VERSION,"channel":CHANNEL});
            *cache = Some((fresh.clone(), Instant::now()));
            fresh
        }
    };
    let (authenticated, has_accounts) = session_auth_flags(&s, &h);
    payload["authenticated"] = json!(authenticated);
    payload["hasAccounts"] = json!(has_accounts);
    Ok(Json(payload))
}
fn id_check(v: &Value) -> Option<Uuid> {
    v["id"].as_str()?.parse().ok()
}
#[derive(Deserialize)]
struct Mode {
    mode: Option<String>,
}
struct InflightGuard<'a>(&'a AtomicUsize);
impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
async fn login(
    State(s): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    h: HeaderMap,
    Query(q): Query<Mode>,
    body: axum::body::Bytes,
) -> Res<Response> {
    s.source(&h)?;
    let ip = client_ip(peer.map(|p| p.0), &h);
    if !s.login_rate.allow(ip) {
        return Err(Fault(429, "BUSY"));
    }
    let mode = q.mode.as_deref().unwrap_or("external");
    let (available, policy_revision, policy, snapshot) = login_policy(&s).await?;
    let selected=if body.is_empty(){Value::Null}else{serde_json::from_slice::<Value>(&body).map_err(|_|Fault(400,"INVALID_ISSUE"))?["legal"].clone()};
    let legal=if snapshot.is_null(){
      if s.product!="admin"{return Err(Fault(409,"POLICY_NOT_PUBLISHED"))}
      Value::Null
    }else{
      let expected=json!({"issue":snapshot["digest"],"accepted":snapshot["agreementDigest"],"informed":snapshot["privacyDigest"]});
      if selected!=expected{
        *s.info_cache.lock().await = None;
        return Err(Fault(409,"LEGAL_REVIEW_STALE"))
      }
      expected
    };
    if !available.iter().any(|m| m == mode) {
        return Err(Fault(403, "AUTH_METHOD_DISABLED"));
    }
    let (client, redirect) = if let Some(v) = h.get("x-loopback-port") {
        let port = v
            .to_str()
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| *v >= 1024)
            .ok_or(Fault(400, "INVALID_PORT"))?;
        (
            s.native.clone().ok_or(Fault(403, "NATIVE_DISABLED"))?,
            format!("http://127.0.0.1:{port}/client/callback"),
        )
    } else if !s.client.is_empty() {
        (
            s.client.clone(),
            format!("{}{}client/callback", s.origin, s.web_prefix),
        )
    } else {
        return Err(Fault(403, "WEB_DISABLED"));
    };
    let handle = secret();
    let web = !h.contains_key("x-loopback-port");
    let tool=if let Some(raw)=h.get("x-hotel-login-tool"){
        if web || s.product!="traveler" || s.identity.is_none() || raw.as_bytes().len()>512 || h.get_all("x-hotel-login-tool").iter().count()!=1 {
            return Err(Fault(403,"LOGIN_TOOL_DENIED"));
        }
        let bytes=URL_SAFE_NO_PAD.decode(raw.as_bytes()).map_err(|_|Fault(400,"INVALID_LOGIN_TOOL"))?;
        let selected:visit::LoginTool=serde_json::from_slice(&bytes).map_err(|_|Fault(400,"INVALID_LOGIN_TOOL"))?;
        if !selected.valid(){return Err(Fault(400,"INVALID_LOGIN_TOOL"));}
        Some(selected)
    } else {None};
    let mut browser = None;
    if web && let Ok(old) = cookie(&h, &s.name("session")) {
        let id = digest(old.as_bytes());
        let mut sessions = s.sessions.lock().unwrap();
        if let Some(b) = sessions.get_mut(&id)
            && b.expire()
        {
            if !b.web || b.active.is_some() {
                return Err(Fault(409, "ACCOUNT_CHANGED"));
            }
            browser = Some(id);
        }
    }
    let tunnel = s.tunnel && !web && mode == "internal";
    if tunnel {
        check(&h, "x-identity-transport", "tunnel")?
    } else if h.contains_key("x-identity-transport") {
        return Err(Fault(409, "TRANSPORT_CHANGED"));
    }
    // Check pending capacity BEFORE calling /private/grant so full pending maps never leak orphan tickets.
    let inflight = InflightGuard(&s.pending_inflight);
    let current_inflight = s.pending_inflight.fetch_add(1, Ordering::AcqRel) + 1;
    {
        let mut pending = s.pending.lock().unwrap();
        pending.retain(|_, p| p.expires > now());
        if pending.len() + current_inflight > 1024 {
            return Err(Fault(429, "BUSY"));
        }
    }
    let p = Pending {
        legal,
        enrollment: policy.is_some_and(|p| p.allows(s.product, &s.issuer, &client)),
        tool_bound: tool.is_some(),
        tunnel: tunnel.then(tls_channel::Window::new),
        web,
        browser,
        client,
        redirect,
        state: secret(),
        nonce: secret(),
        verifier: secret(),
        gated: s.identity.is_some(),
        method: mode.to_string(),
        policy_revision,
        expires: now() + 300,
    };
    let mut u = web_url(&s.authorize)?;
    u.query_pairs_mut()
        .append_pair("client_id", &p.client)
        .append_pair("redirect_uri", &p.redirect)
        .append_pair("response_type", "code")
        .append_pair("scope", if p.enrollment { "openid email" } else { "openid" })
        .append_pair("state", &p.state)
        .append_pair("nonce", &p.nonce)
        .append_pair("code_challenge_method", "S256")
        .append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest(p.verifier.as_bytes())),
        );
    let mut login_expires_at = p.expires.saturating_mul(1000);
    let mut ticket_expires_at: Option<u64> = None;
    let gate = if let Some(base) = &s.identity {
        let resp = s
            .http
            .post(format!("{base}/private/grant"))
            .header("x-identity-key", &s.identity_key)
            .json(&json!({"handle":handle,"authorize":u.as_str(),"tunnel":tunnel,"instance":s.instance,"mode":p.method,"web":web,"tool":tool}))
            .send()
            .await?;
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
            let err_body = resp.json::<Value>().await.unwrap_or_default();
            if err_body["error"].as_str() == Some("IDENTITY_TLS_NOT_CONFIGURED") {
                return Err(Fault(503, "IDENTITY_TLS_NOT_CONFIGURED"));
            }
            return Err(Fault(503, "GATEWAY_UNAVAILABLE"));
        }
        let v: Value = resp.error_for_status()?.json().await?;
        if tunnel && v["tunnel"] != true {
            return Err(Fault(502, "GATEWAY_TRANSPORT"));
        }
        let id = v["ticket"]
            .as_str()
            .filter(|v| {
                v.len() == 43
                    && v.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            })
            .ok_or(Fault(502, "GATEWAY_RESPONSE"))?;
        if let Some(exp) = v["loginExpiresAt"].as_u64() {
            login_expires_at = login_expires_at.min(exp);
        }
        ticket_expires_at = v["ticketExpiresAt"]
            .as_u64()
            .map(|t| t.min(login_expires_at));
        Some(format!(
            "{}/_ddh/start/{id}",
            u.origin().ascii_serialization()
        ))
    } else {
        None
    };
    let mut value = json!({
        "authorize": gate.as_deref().unwrap_or(u.as_str()),
        "mode": mode,
        "loginExpiresAt": login_expires_at,
    });
    if let Some(ticket_exp) = ticket_expires_at {
        value["ticketExpiresAt"] = json!(ticket_exp);
    }
    if gate.is_some() && h.contains_key("x-loopback-port") {
        value["nativeState"] = json!(p.state);
        if tunnel {
            value["nativeIdentityTransport"] = json!("tunnel");
        }
    }
    let inserted = {
        let mut pending = s.pending.lock().unwrap();
        pending.retain(|_, p| p.expires > now());
        if pending.len() >= 1024 {
            false
        } else {
            pending.insert(digest(handle.as_bytes()), p);
            true
        }
    };
    drop(inflight);
    if !inserted {
        if s.identity.is_some() {
            let _ = s.retire(&handle).await;
        }
        return Err(Fault(429, "BUSY"));
    }
    let mut r = Json(value).into_response();
    s.set(&mut r, "pending", &handle, 300);
    Ok(r)
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    iss: Option<String>,
}
fn denied_page(product: &str) -> Response {
    let role = match product {
        "admin" => "酒店管理权限",
        "studio" => "创作者权限",
        _ => "此产品的访问权限",
    };
    // Relative navigation preserves the configured product prefix. Never echo
    // callback parameters or turn a rejected attempt into a session.
    let page = format!(
        r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>未能进入 · 白日梦酒店</title>
<style>html{{color-scheme:light dark}}body{{font:1.125rem/1.65 system-ui;margin:12vh auto;padding:1.5rem;max-width:32rem}}h1{{font-size:1.6rem}}a{{display:inline-block;padding-block:.75rem}}</style>
<main><p>白日梦酒店</p><h1>此账号未获准进入</h1>
<p>本次登录未完成。请确认账号具有{role}，或返回登录页选择其他账号。</p>
<a href="../" rel="noreferrer">返回登录页并切换账号</a></main></html>"#
    );
    (
        axum::http::StatusCode::FORBIDDEN,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        axum::response::Html(page),
    )
        .into_response()
}

async fn callback(
    State(s): State<Shared>,
    h: HeaderMap,
    Query(q): Query<Callback>,
) -> Res<Response> {
    let handle = cookie(&h, &s.name("pending"))?;
    let pending = s
        .pending
        .lock()
        .unwrap()
        .remove(&digest(handle.as_bytes()))
        .ok_or(Fault(401, "LOGIN_EXPIRED"))?;
    let (proof, interaction) = if pending.gated {
        s.retire(&handle).await.unwrap_or_default()
    } else {
        (None, None)
    };
    let (modes, rev, policy, snapshot) = login_policy(&s).await?;
    if snapshot["digest"]!=pending.legal["issue"]{return Err(Fault(409,"LEGAL_REVIEW_STALE"))}
    if rev != pending.policy_revision || !modes.contains(&pending.method) {
        return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
    }
    if !ct_eq_str(&q.state, &pending.state)
        || pending.expires <= now()
        || q.iss.is_some_and(|i| i != s.issuer)
    {
        return Err(Fault(401, "INVALID_LOGIN"));
    }
    let home = if pending.web { &*s.web_prefix } else { "/" };
    let Some(code) = q.code else {
        return Ok(Redirect::to(&format!("{home}?cancelled")).into_response());
    };
    let reply: Value = s
        .http
        .post(&s.token)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &pending.redirect),
            ("client_id", &pending.client),
            ("code_verifier", &pending.verifier),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let bad = || Fault(401, "INVALID_IDENTITY");
    let token = reply["id_token"].as_str().ok_or_else(bad)?;
    let header = decode_header(token).map_err(|_| bad())?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::EdDSA | Algorithm::ES256
    ) {
        return Err(bad());
    }
    let jwk = s.fetch_jwk(header.kid.as_deref().ok_or_else(bad)?).await?;
    let key = DecodingKey::from_jwk(&jwk).map_err(|_| bad())?;
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[&pending.client]);
    validation.set_issuer(&[&s.issuer]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    // An issuer on another machine may already be a few seconds ahead.
    // Wait for nbf and re-verify locally, never redeem a code twice or accept an early token.
    let until = tokio::time::Instant::now() + Duration::from_secs(6);
    let claims = loop {
        match decode::<Value>(token, &key, &validation) {
            Ok(t) => break t.claims,
            Err(e)
                if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ImmatureSignature)
                    && tokio::time::Instant::now() < until =>
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(_) => return Err(bad()),
        }
    };
    let subject = claims["sub"]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 512)
        .ok_or_else(bad)?
        .to_owned();
    let issued = claims["iat"].as_u64().ok_or_else(bad)?;
    let exp = claims["exp"].as_u64().ok_or_else(bad)?;
    if !claims["nonce"]
        .as_str()
        .is_some_and(|n| ct_eq_str(n, &pending.nonce))
        || issued > now() + 30
        || issued + 300 < now()
        || exp <= now()
        || ((claims.get("azp").is_some() || claims["aud"].as_array().is_some_and(|v| v.len() != 1))
            && claims["azp"] != pending.client)
    {
        return Err(bad());
    }
    let mut admission = if pending.enrollment
        && policy.is_some_and(|p| p.allows(s.product, &s.issuer, &pending.client))
    {
        hotel::enrollment::evidence(&claims, &pending.client, &s.issuer, &subject)
    } else {
        Value::Null
    };
    let guard = (!pending.web && proof.is_some()).then(secret);
    let mut r = Redirect::to(home).into_response();
    let mut session = Session {
        legal_sequence:0,
        community: Arc::new(tls_channel::Window::new()),
        push: Uuid::new_v4(),
        push_wake: Arc::new(tokio::sync::watch::channel(0u64).0),
        listeners: Arc::new(tokio::sync::Semaphore::new(6)),
        ws_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        ordinary_restore: false,
        visit_required: s.identity.is_some(),
        tool_bound: pending.tool_bound,
        visit_enforced: pending.tool_bound,
        interaction: cloud_consent::Interactive::create(
            &s,
            &pending,
            &h,
            &code,
            exp,
            interaction,
            &mut r,
        )?,
        operation: proof
            .as_ref()
            .map(|_| visit::operation(s.instance, s.product, &pending.nonce, &code)),
        native_guard: guard.as_ref().map(|v| digest(v.as_bytes())),
        subject: subject.clone(),
        expires: exp.min(now() + 3600),
        auth_time: claims["auth_time"].as_u64().unwrap_or(0),
    };
    admission["legal"]=pending.legal;
    let check = s.send(&session, "me", admission, proof, true).await?;
    if !check.status().is_success() {
        if pending.web
            && check.status() == axum::http::StatusCode::FORBIDDEN
            && h.get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|mime| mime.split(';').next().unwrap_or("").trim() == "text/html")
                })
        {
            let mut response = denied_page(s.product);
            s.set(&mut response, "pending", "", 0);
            return Ok(response);
        }
        return Err(Fault(403, "NOT_AUTHORIZED"));
    }
    let bytes = axum::body::to_bytes(check.into_body(), 128 * 1024)
        .await
        .map_err(|_| bad())?;
    let me: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    session.legal_sequence=me["legalSequence"].as_i64().unwrap_or(0);
    let id = hotel::id(&me, "id")?;
    let name = me["name"].as_str().ok_or_else(bad)?.to_owned();
    let preset = me["loginChoices"]["preset"].as_str().unwrap_or("personal");
    let visit_active = me["visitActive"] == true || has_active_visit(&me["loginChoices"]);
    let visit_unverified = pending.gated && me["visitConfigured"] == true && !visit_active;
    let server_enforced = me["visitEnforced"] == true;
    session.visit_enforced =
        session_enforces_visit(session.tool_bound, preset, visit_unverified || server_enforced);
    if !visit_active {
        session.operation = None;
        session.native_guard = None;
    } else if let Some(key) = guard {
        let mut header = HeaderValue::from_str(&key).map_err(|_| bad())?;
        header.set_sensitive(true);
        r.headers_mut().insert("x-hotel-visit", header);
    }
    let budget = s.subject_budget(&subject);
    let mut sessions = s.sessions.lock().unwrap();
    sessions.retain(|_, p| p.expire());
    if pending.browser.is_none() {
        let per_subject = sessions
            .values()
            .filter(|b| b.active.as_ref().is_some_and(|a| a.auth.subject == subject))
            .count();
        if sessions.len() >= 10000 || per_subject >= MAX_SESSIONS_PER_SUBJECT {
            return Err(Fault(429, "BUSY"));
        }
    }
    let mut b = match pending.browser {
        Some(old) => sessions.remove(&old).ok_or(Fault(409, "ACCOUNT_CHANGED"))?,
        None => Browser::new(pending.web, budget),
    };
    b.others.retain(|a| a.id != id);
    b.active = Some(Account {
        id,
        name,
        auth: session,
    });
    b.install(&s, &mut sessions, &mut r);
    s.set(&mut r, "pending", "", 0);
    Ok(r)
}
async fn logout(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    s.source(&h)?;
    let mut r = Json(json!({"signedOut":true})).into_response();
    let mut prior = None;
    if let Ok(sid) = cookie(&h, &s.name("session")) {
        let id = digest(sid.as_bytes());
        let mut lock = s.sessions.lock().unwrap();
        if let Some(b) = lock.get_mut(&id)
            && b.expire()
            && b.active.is_some()
        {
            b.guard(&h)?;
            let mut b = lock.remove(&id).unwrap();
            prior = b.active.take().map(|a| a.auth);
            b.install(&s, &mut lock, &mut r);
        }
    }
    if let Some(prior) = prior {
        prior.push_wake.send_modify(|n| *n = n.wrapping_add(1));
        if s.product=="traveler" {
            let _ = s.rpc(&prior, "pushDevice", json!({"op":"forget"})).await;
        }
        if prior.interaction.is_some(){
            let _ = s.rpc(&prior, "endCloudLogin", Value::Null).await;
        }
    }
    if let Ok(id) = cookie(&h, &s.name("pending")) {
        s.pending.lock().unwrap().remove(&digest(id.as_bytes()));
        s.retire(&id).await;
    }
    s.set(&mut r, "pending", "", 0);
    Ok(r)
}
async fn call(State(s): State<Shared>, h: HeaderMap, Json(v): Json<Value>) -> Res<Response> {
    s.source(&h)?;
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let cmd = v["command"].as_str().ok_or(Fault(400, "INVALID_COMMAND"))?;
    if cmd == "endCloudLogin" {
        return Err(Fault(403, "OPERATION_DENIED"));
    }
    if matches!(cmd, "closeLoginChoice" | "forgetPrivacy") {
        return Err(Fault(403, "HIGHER_PRIVILEGE_REQUIRED"));
    }
    let (actor, context, generation, runs) = {
        let mut lock = s.sessions.lock().unwrap();
        let b = lock.get_mut(&id).ok_or(Fault(401, "SIGNED_OUT"))?;
        b.expire();
        if cmd != "me" {
            b.guard(&h)?;
        }
        let native_profile = !b.web
            && !h.contains_key(privacy::GUARD)
            && !h.contains_key(visit::HEADER)
            && !h.contains_key("x-hotel-visit");
        let current = b.active.as_mut().ok_or(Fault(401, "SIGNED_OUT"))?;
        let mut auth = current.auth.clone();
        // Record whether this session is bound to an identity visit BEFORE stripping
        // unverified native headers so omitting headers cannot bypass SEC-24 checks.
        auth.visit_required = auth.visit_required
            || s.identity.is_some()
            || auth.operation.is_some()
            || auth.interaction.is_some()
            || auth.native_guard.is_some();
        let privacy_invalid = auth
            .interaction
            .as_ref()
            .is_some_and(|i| !i.authenticated(&h));
        let visit_invalid = auth.native_guard.as_ref().is_some_and(|guard| {
            !h.get("x-hotel-visit")
                .is_some_and(|v| ct_eq_str(&digest(v.as_bytes()), guard))
        });
        let tampered_native = !b.web
            && ((h.contains_key("x-hotel-visit") && visit_invalid)
                || (h.contains_key(privacy::GUARD) && privacy_invalid));
        auth.visit_enforced = request_enforces_visit(
            auth.visit_enforced || auth.tool_bound,
            &h,
            &v["data"],
            tampered_native,
        );
        // Only the per-request clone may mark a cookie-only native restore.
        // Never recover the visit, an approval, or a private run from disk.
        auth.ordinary_restore = native_profile
            && auth.interaction.as_ref().is_some_and(|i| i.envelope["web"] == false)
            && matches!(cmd, "startPrivacyRun" | "endPrivacyRun" | "privacyRead");
        if privacy_invalid {
            auth.interaction = None;
        }
        // A persisted native profile only stores the login cookie. A new
        // process never receives the in-memory proof from this interaction.
        if visit_invalid {
            auth.operation = None;
        }
        // Bind every in-flight response to the actual session generation.
        // Native clients do not expose the web context header.
        (auth, b.web.then_some(b.context), b.context, b.runs.clone())
    };
    if cmd == "setLoginPolicy"
        && s.product == "admin"
        && !v["data"]["modes"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| s.modes.iter().any(|m| x == m.as_str())))
    {
        return Err(Fault(409, "ADMIN_LOCKOUT"));
    }
    let local = context.is_some() && s.product == "traveler";
    let still_active = || -> Res<()> {
        let mut lock = s.sessions.lock().unwrap();
        let b = lock.get_mut(&id).ok_or(Fault(401, "SIGNED_OUT"))?;
        b.expire();
        if b.active.is_none() || b.context != generation {
            return Err(Fault(409, "ACCOUNT_CHANGED"));
        }
        Ok(())
    };
    if cmd=="versionChannel" && local {
        return editions::issue(s,id,actor,generation,v["data"]["bindings"].clone());
    }
    if cmd=="watchEditions" && (context.is_some() || s.product!="traveler") {
        return Err(Fault(403,"OPERATION_DENIED"));
    }
    let failure = |e| Fault(403, e);
    if cmd=="peer"{
        if !local{return Err(Fault(403,"OPERATION_DENIED"))}
        let request=&v["data"];
        let check=runs.peer_probe(request).map_err(failure)?;
        let answer=if let Some(binding)=&check{
            let mut probe=binding.clone();
            probe["delegationProbe"]["webUpload"]=json!(true);
            let response=s.rpc(&actor,"check",probe).await?;
            still_active()?;
            if !response.status().is_success(){return Ok(response)}
            let bytes=axum::body::to_bytes(response.into_body(),16384).await.map_err(|_|Fault(502,"UPSTREAM_RESPONSE"))?;
            serde_json::from_slice(&bytes).map_err(|_|Fault(502,"UPSTREAM_RESPONSE"))?
        }else{Value::Null};
        still_active()?;
        let result=runs.peer_call(request,check,answer).await.map_err(failure)?;
        still_active()?;
        return Ok(Json(result).into_response())
    }
    if cmd == "local" {
        if !local {
            return Err(Fault(403, "OPERATION_DENIED"));
        }
        // Local device packets stay in the native host. A remote web
        // deployment must never be offered as the device processor.
        if v["data"].get("processing").is_some() || matches!(v["data"]["operation"].as_str(),Some("compute.reply"|"compute.authorize")) {
            return Err(Fault(403, "NATIVE_REQUIRED"));
        }
        if let Some(check) = runs.probe(&v["data"]).map_err(failure)? {
            let response = s.rpc(&actor, "check", check.clone()).await?;
            still_active()?;
            if !response.status().is_success() {
                if response.status().is_client_error() {
                    runs.forget(&check["dream"])
                }
                return Ok(response);
            }
            let body = axum::body::to_bytes(response.into_body(), 16384)
                .await
                .map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            let mut answer: Value =
                serde_json::from_slice(&body).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            runs.accepted("check", &check, &mut answer)
                .await
                .map_err(failure)?;
        }
        let result = runs.call(v["data"].clone()).await.map_err(failure)?;
        still_active()?;
        return Ok(Json(result).into_response());
    }
    if cmd=="pushListen"{
        return listen::listen(s,id,actor).await
    }
    let response = s.rpc(&actor, cmd, v["data"].clone()).await?;
    still_active()?;
    if cmd == "pushDevice" && v["data"]["op"] == "forget" && response.status().is_success() {
        actor.push_wake.send_modify(|n| *n = n.wrapping_add(1));
    }
    if matches!(cmd, "setLoginPolicy" | "legalPublish") && response.status().is_success() {
        *s.info_cache.lock().await = None;
    }
    if local && matches!(cmd, "open" | "check" | "revoke" | "close" | "legalWithdraw") {
        let status = response.status();
        if status.is_success() {
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            let mut value: Value =
                serde_json::from_slice(&bytes).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            runs.accepted(cmd, &v["data"], &mut value)
                .await
                .map_err(failure)?;
            still_active()?;
            return Ok((status, Json(value)).into_response());
        }
        if status.is_client_error() && matches!(cmd, "check" | "open") {
            runs.forget(&v["data"]["dream"])
        }
    }
    if cmd == "me"
        && let Some(context) = context
        && response.status().is_success()
    {
        let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
        let mut me: Value =
            serde_json::from_slice(&bytes).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
        still_active()?;
        me["context"] = json!(context);
        return Ok(Json(me).into_response());
    }
    Ok(response)
}

fn has_active_visit(choices: &Value) -> bool {
    choices["cloudPrivacy"] == true
        || choices["preset"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s != "personal")
        || choices["cloudAllowed"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
}

fn session_enforces_visit(tool_bound: bool, preset: &str, visit_unverified: bool) -> bool {
    visit_unverified || tool_bound || preset == "script"
}

fn request_enforces_visit(
    session_enforced: bool,
    headers: &HeaderMap,
    data: &Value,
    tampered_native: bool,
) -> bool {
    session_enforced
        || data.get("pairedReader").is_some()
        || headers.contains_key("x-hotel-automation")
        || tampered_native
}

#[cfg(test)]
fn clears_visit_operation(scope: Option<&str>) -> bool {
    matches!(scope, Some("all" | "cloudPrivacy"))
}

#[cfg(test)]
mod visit_tests {
    use super::*;

    #[tokio::test]
    async fn role_rejection_retains_error_and_safe_navigation() {
        for (product, role) in [("admin", "酒店管理权限"), ("studio", "创作者权限")] {
            let r = denied_page(product);
            assert_eq!(r.status(), 403);
            assert_eq!(r.headers()[header::REFERRER_POLICY], "no-referrer");
            assert!(!r.headers().contains_key(header::SET_COOKIE));
            let bytes = axum::body::to_bytes(r.into_body(), 8192).await.unwrap();
            let html = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(html.contains(role) && html.contains("href=\"../\""));
        }
    }
    #[test]
    fn v2_preset_and_granular_capabilities_retain_visit_operation() {
        assert!(!has_active_visit(&json!({"cloudPrivacy": false, "localPrivacy": false, "device": false})));
        assert!(has_active_visit(&json!({"cloudPrivacy": true, "localPrivacy": false, "device": false})));
        assert!(has_active_visit(&json!({"cloudPrivacy": false, "preset": "temporary", "cloudAllowed": []})));
        assert!(has_active_visit(&json!({"cloudPrivacy": false, "preset": "incognito", "cloudAllowed": []})));
        assert!(has_active_visit(&json!({"cloudPrivacy": false, "cloudAllowed": ["studioPublish"]})));
        assert!(clears_visit_operation(Some("all")));
        assert!(clears_visit_operation(Some("cloudPrivacy")));
        assert!(!clears_visit_operation(Some("studioPublish")));
        assert!(!clears_visit_operation(Some("cloudPrivacyRead")));
        assert!(!clears_visit_operation(Some("payment")));
        assert!(!clears_visit_operation(Some("localPrivacy")));
        assert!(!clears_visit_operation(Some("device")));
    }

    #[test]
    fn provenance_enforces_script_tool_and_automation_without_trusting_body_flags() {
        assert!(!session_enforces_visit(false, "personal", false));
        assert!(!session_enforces_visit(false, "temporary", false));
        assert!(!session_enforces_visit(false, "incognito", false));
        assert!(!session_enforces_visit(false, "custom", false));
        assert!(session_enforces_visit(false, "script", false));
        assert!(session_enforces_visit(true, "personal", false));
        assert!(session_enforces_visit(true, "custom", false));
        // Stripping or tampering `&visit=` on an identity-gated callback MUST fail closed.
        assert!(session_enforces_visit(false, "personal", true));

        let empty_headers = HeaderMap::new();
        assert!(!request_enforces_visit(
            false,
            &empty_headers,
            &json!({"interactive": true}),
            false
        ));
        assert!(request_enforces_visit(
            true,
            &empty_headers,
            &json!({"interactive": true}),
            false
        ));
        assert!(request_enforces_visit(
            false,
            &empty_headers,
            &json!({"pairedReader": {"pair": "1"}, "interactive": true}),
            false
        ));
        let mut auto_headers = HeaderMap::new();
        auto_headers.insert("x-hotel-automation", HeaderValue::from_static("1"));
        assert!(request_enforces_visit(
            false,
            &auto_headers,
            &json!({"interactive": true}),
            false
        ));
        assert!(request_enforces_visit(
            false,
            &empty_headers,
            &json!({"interactive": true}),
            true
        ));
    }

    #[test]
    fn startup_identity_diagnostics_detect_tls_and_privacy_entry_mismatches() {
        let ok = json!({"tls": true, "visitKeyConfigured": true, "privacyEntryConfigured": true});
        assert!(identity_config_warnings("traveler", true, &ok).is_empty());
        assert!(identity_config_warnings("traveler", false, &ok).is_empty());

        let no_tls =
            json!({"tls": false, "visitKeyConfigured": true, "privacyEntryConfigured": true});
        let tls_warns = identity_config_warnings("traveler", true, &no_tls);
        assert_eq!(tls_warns.len(), 1);
        assert_eq!(tls_warns[0]["code"], "IDENTITY_TLS_MISMATCH");
        assert!(identity_config_warnings("traveler", false, &no_tls).is_empty());

        let no_privacy_entry =
            json!({"tls": true, "visitKeyConfigured": true, "privacyEntryConfigured": false});
        let entry_warns = identity_config_warnings("studio", true, &no_privacy_entry);
        assert_eq!(entry_warns.len(), 1);
        assert_eq!(entry_warns[0]["code"], "IDENTITY_PRIVACY_ENTRY_MISSING");

        let both_missing =
            json!({"tls": false, "visitKeyConfigured": true, "privacyEntryConfigured": false});
        let both_warns = identity_config_warnings("admin", true, &both_missing);
        assert_eq!(both_warns.len(), 2);
    }

    #[test]
    fn browser_auth_flags_distinguishes_active_stashed_and_expired_sessions() {
        let make_account = |expires: u64| Account {
            id: Uuid::new_v4(),
            name: "Alice".to_owned(),
            auth: Session {
                legal_sequence: 1,
                community: Arc::new(tls_channel::Window::new()),
                push: Uuid::new_v4(),
                push_wake: Arc::new(tokio::sync::watch::channel(0u64).0),
                listeners: Arc::new(tokio::sync::Semaphore::new(1)),
                ws_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                interaction: None,
                ordinary_restore: false,
                visit_required: false,
                tool_bound: false,
                visit_enforced: false,
                operation: None,
                native_guard: None,
                subject: "alice".to_owned(),
                expires,
                auth_time: now(),
            },
        };
        let budget = Arc::new(device_runtime::Budget::new(8, 2, 4));
        let mut empty = Browser::new(true, budget.clone());
        assert_eq!(browser_auth_flags(&mut empty), (false, false));

        let mut active = Browser::new(true, budget.clone());
        active.active = Some(make_account(now() + 300));
        assert_eq!(browser_auth_flags(&mut active), (true, true));

        let mut stashed = Browser::new(true, budget.clone());
        stashed.others.push(make_account(now() + 300));
        assert_eq!(browser_auth_flags(&mut stashed), (false, true));

        let mut expired = Browser::new(true, budget);
        expired.active = Some(make_account(now().saturating_sub(1)));
        assert_eq!(browser_auth_flags(&mut expired), (false, false));
    }

    #[test]
    fn browser_guard_enforces_constant_time_context_uuid() {
        let budget = Arc::new(device_runtime::Budget::new(8, 2, 4));
        let web = Browser::new(true, budget.clone());
        let mut h = HeaderMap::new();
        assert!(matches!(web.guard(&h), Err(Fault(409, "ACCOUNT_CHANGED"))));
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&Uuid::new_v4().to_string()).unwrap(),
        );
        assert!(matches!(web.guard(&h), Err(Fault(409, "ACCOUNT_CHANGED"))));
        h.insert(
            "x-daydream-context",
            HeaderValue::from_static("not-a-uuid"),
        );
        assert!(matches!(web.guard(&h), Err(Fault(409, "ACCOUNT_CHANGED"))));
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&web.context.to_string()).unwrap(),
        );
        assert!(web.guard(&h).is_ok());

        let native = Browser::new(false, budget);
        assert!(native.guard(&HeaderMap::new()).is_ok());
    }
}
