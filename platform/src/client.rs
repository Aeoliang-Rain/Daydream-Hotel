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
#[path = "../native_services.rs"]
mod native_services;
use native_services::{Policy as NativePolicy, Service as NativeService};
#[path = "browser_proof.rs"]
mod browser_proof;
#[path = "privacy/client.rs"]
mod cloud_consent;
#[path = "community.rs"]
mod community;
#[path = "client_editions.rs"]
mod editions;
#[path = "git_relay.rs"]
mod git;
#[path = "push/listen.rs"]
mod listen;
#[path = "client_native.rs"]
mod native;
#[path = "portal.rs"]
mod portal;
#[path = "client_retirement.rs"]
mod retirement;
#[path = "web.rs"]
mod web;
#[derive(Clone)]
struct Session {
    // Set only on the temporary clone used to finish local confirmation.
    confirming: bool,
    // Set only on a request clone after the browser runtime proof was checked.
    browser_verified: bool,
    web_route: Option<Arc<web::Route>>,
    web_access: Option<web::Access>,
    // Issued only by the verified hotel during the interactive identity callback.
    legal_sequence: i64,
    community: Arc<community::Windows>,
    push: Uuid,
    push_wake: Arc<tokio::sync::watch::Sender<u64>>,
    listeners: Arc<tokio::sync::Semaphore>,
    ws_slots: Arc<tokio::sync::Semaphore>,
    interaction: Option<cloud_consent::Interactive>,
    ordinary_restore: bool,
    visit_verified: bool,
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
// A remembered account is an identity hint, optionally with a verified route.
// It never contains a login, visit proof, approval or device credential.
struct Profile {
    id: Uuid,
    name: String,
    route: Option<Arc<web::Route>>,
    expires: u64,
}
struct Browser {
    profiles: Vec<Profile>,
    selected: Option<Uuid>,
    windows: Option<web::windows::Windows>,
    // Expiry can be detected by a synchronous request or a timer. Join that
    // cleanup before handing the browser's next login a different route.
    retiring: Option<tokio::sync::watch::Receiver<()>>,
    runs: device_runtime::Sessions,
    active: Option<Account>,
    others: Vec<Account>,
    context: Uuid,
    web: bool,
}
impl Browser {
    fn new(web: bool, budget: Arc<device_runtime::Budget>) -> Self {
        Self {
            profiles:vec![],
            selected:None,
            windows:None,
            retiring: None,
            runs: device_runtime::Sessions::for_site(web,budget),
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
        self.runs = device_runtime::Sessions::for_site(self.web,budget);
    }
    fn expire(&mut self) -> bool {
        if let Some(site) = self.windows.as_ref().and_then(web::windows::Windows::expired_site) {
            self.end_web_visit(&site);
        }
        let time = now();
        self.others.retain(|a| a.auth.expires > time);
        self.profiles.retain(|p| p.expires > time);
        if !self.profiles.iter().any(|p| Some(p.id) == self.selected) {
            self.selected = None;
        }
        if self.active.as_ref().is_some_and(|a| a.auth.expires <= time) {
            self.windows = None;
            self.active = None;
            self.runs = device_runtime::Sessions::for_site(self.web,Arc::new(
                device_runtime::Budget::new(8, 2, 4),
            ));
            self.context = Uuid::new_v4();
        }
        self.active.is_some() || !self.others.is_empty() || !self.profiles.is_empty()
    }
    fn restore_web(&mut self, s: &Shared, h: &HeaderMap) {
        let Some(current) = self.active.as_ref() else { return };
        let Some(access) = current.auth.web_access.as_ref() else { return };
        if access.expired_visit(s,h) { self.end_web_visit(s); }
    }
    fn end_web_visit(&mut self, s: &Shared) {
        self.windows = None;
        let Some(current) = self.active.as_mut() else { return };
        let Some(access) = current.auth.web_access.as_ref() else { return };
        let (keep, auto) = (access.keep(), access.auto_login());
        let prior = current.auth.clone();
        let (done, signal) = tokio::sync::watch::channel(());
        let previous = self.retiring.replace(signal);
        let receipt = retirement::visit(s, prior, &[]);
        tokio::spawn(async move {
            receipt.confirmed().await;
            wait_for_retirement(previous).await;
            drop(done);
        });
        if let Some(access) = current.auth.web_access.as_mut() {
            access.suspend();
        }
        suspend_visit(&mut current.auth);
        if !keep {
            self.active = None;
        } else if !auto {
            self.others.push(self.active.take().unwrap());
        }
        self.context = Uuid::new_v4();
        self.reset_runs(s);
    }
    fn guard(&self, h: &HeaderMap) -> Res<()> {
        if self.web
            && (h.get_all("x-daydream-context").iter().count() != 1 || !h
                .get("x-daydream-context")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<Uuid>().ok())
                .is_some_and(|parsed| ct_eq_bytes(parsed.as_bytes(), self.context.as_bytes())))
        {
            return Err(Fault(409, "ACCOUNT_CHANGED"));
        }
        Ok(())
    }
    fn remembered(&self) -> impl Iterator<Item=&Profile> {
        self.profiles.iter().filter(move |profile| {
            !self.active.iter().chain(&self.others).any(|a| a.id == profile.id)
        })
    }
    fn selected_profile(&self) -> Option<(Uuid, Option<Arc<web::Route>>)> {
        let target = self.selected?;
        let profile = self.profiles.iter().find(|p| p.id == target)?;
        // A custom login may keep its session without retaining local data.
        // Its route lives only as long as that particular login.
        let route = self
            .others
            .iter()
            .find(|a| a.id == target)
            .and_then(|a| a.auth.web_route.clone())
            .or_else(|| profile.route.clone());
        Some((target, route))
    }
    fn can_reconfigure(&self, target: Uuid) -> bool {
        self.active.as_ref().is_some_and(|a| {
            a.id == target
                && a.auth
                    .web_access
                    .as_ref()
                    .is_some_and(web::Access::remember)
        }) && self.profiles.iter().any(|p| p.id == target)
    }
    fn describe(&self) -> Value {
        let accounts: Vec<_> = self
            .others
            .iter()
            .filter(|a| {
                !self
                    .active
                    .as_ref()
                    .is_some_and(|current| current.id == a.id)
            })
            .map(|a| json!({"id":a.id,"name":a.name,"hasRoute":a.auth.web_route.is_some()}))
            .chain(self.remembered().map(|a| {
                json!({"id":a.id,"name":a.name,
                "requiresLogin":true,"hasRoute":a.route.is_some()})
            }))
            .collect();
        json!({"context":self.context,"current":self.active.as_ref().map(|a|a.id),
            "selected":self.selected, "others":accounts,
            "canReconfigure":self.active.as_ref().is_some_and(|a|self.can_reconfigure(a.id))})
    }
    fn park(&mut self) {
        let Some(mut old) = self.active.take() else {
            return;
        };
        suspend_visit(&mut old.auth);
        if let Some(access) = old.auth.web_access.as_mut() {
            access.suspend();
            if access.keep() {
                self.others.push(old);
            }
        }
    }
    fn install(mut self, s: &Shared, lock: &mut HashMap<String, Browser>, r: &mut Response) {
        self.reset_runs(s);
        self.context = Uuid::new_v4();
        self.windows = None;
        let until = self
            .others
            .iter()
            .chain(self.active.iter())
            .map(|a| a.auth.expires)
            .chain(self.profiles.iter().map(|p| p.expires))
            .max()
            .unwrap_or(0);
        if until <= now() {
            s.set(r, "session", "", 0);
            return;
        }
        let sid = secret();
        let key = digest(sid.as_bytes());
        let transient = self.active.as_ref().and_then(|a| a.auth.web_access.as_ref()).is_some_and(|v| !v.keep());
        if transient {
            self.windows = Some(web::windows::Windows::start(s, key.clone(), self.context));
        }
        if self.profiles.is_empty() && transient {
            web::session_cookie(s, r, "session", &sid);
        } else {
            s.set(r, "session", &sid, until.saturating_sub(now()));
        }
        lock.insert(key, self);
    }
}
// A successful account change invalidates the prior browser context before
// any I/O. Finish its cleanup on the original route before acknowledging the
// change. Disconnecting the browser must not cancel the cleanup.
async fn wait_for_retirement(signal: Option<tokio::sync::watch::Receiver<()>>) {
    if let Some(mut signal) = signal {
        // Only the retirement task holds a sender. Its drop also releases
        // waiters if the upstream failed or the runtime cancelled the task.
        let _ = signal.changed().await;
    }
}

fn suspend_visit(auth: &mut Session) {
    auth.community = Arc::new(community::Windows::default());
    auth.operation = None;
    auth.interaction = None;
    // A parked account may be selected again while retirement is retrying.
    // Its next device binding must never be confused with the previous one.
    auth.push = Uuid::new_v4();
    auth.push_wake = Arc::new(tokio::sync::watch::channel(0u64).0);
}

async fn accounts(State(s): State<Shared>, h: HeaderMap, Json(v): Json<Value>) -> Res<Response> {
    s.source(&h)?;
    if s.client.is_empty() {
        return Err(Fault(403, "WEB_DISABLED"));
    }
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let (r, prior, retiring) = {
        let mut lock = s.sessions.lock().unwrap();
        let b = lock.get_mut(&id).ok_or(Fault(401, "SIGNED_OUT"))?;
        if v["action"] == "presence" {
            return web::windows::update(b, &s, &h, &v);
        }
        b.restore_web(&s, &h);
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
                if b.others.len() + b.remembered().count() >= 7 {
                    return Err(Fault(409, "ACCOUNT_LIMIT"));
                }
                if b.active.is_none() { return Err(Fault(409, "ACCOUNT_CHANGED")); }
                b.selected = None;
                b.park();
            }
            Some("switch") => {
                let target = hotel::id(&v, "target")?;
                if b.active.as_ref().is_some_and(|a| a.id == target) {
                    return Err(Fault(409, "ACCOUNT_CHANGED"));
                }
                let index = b.others.iter().position(|a| a.id == target)
                    .ok_or(Fault(409, "ACCOUNT_CHANGED"))?;
                let next = b.others.remove(index);
                b.park();
                b.selected = None;
                b.active = Some(next);
            }
            Some("reconfigure") => {
                let target = hotel::id(&v, "target")?;
                if !b.can_reconfigure(target) { return Err(Fault(409, "ACCOUNT_CHANGED")); }
                b.park();
                b.selected = Some(target);
            }
            Some("reenter") => {
                let target = hotel::id(&v, "target")?;
                if !b.remembered().any(|a| a.id == target) {
                    return Err(Fault(409, "ACCOUNT_CHANGED"));
                }
                b.park();
                b.selected = Some(target);
            }
            Some("deselect") if b.active.is_none() => { b.selected = None; }
            Some("forget") => {
                let target = hotel::id(&v, "target")?;
                if b.active.as_ref().is_some_and(|a| a.id == target)
                    || (!b.others.iter().any(|a| a.id == target)
                        && !b.remembered().any(|a| a.id == target))
                { return Err(Fault(409, "ACCOUNT_CHANGED")); }
                b.others.retain(|a| a.id != target);
                b.profiles.retain(|a| a.id != target);
                if b.selected == Some(target) { b.selected = None; }
            }
            Some("clear") => {
                b.active = None;
                b.selected = None;
                b.others.clear();
                b.profiles.clear();
            }
            _ => return Err(Fault(400, "INVALID_COMMAND")),
        }
        // Removing a parked account neither changes the current authority nor
        // restarts its running programs. Other tabs may have unsaved work.
        if v["action"] == "forget" {
            let mut r = Json(b.describe()).into_response();
            if b.active.is_none() && b.others.is_empty() && b.profiles.is_empty() {
                lock.remove(&id);
                s.set(&mut r, "session", "", 0);
            }
            return Ok(r);
        }
        let mut r = Json(json!({"changed":true})).into_response();
        let mut b = lock.remove(&id).unwrap();
        let retiring = b.retiring.take();
        b.install(&s, &mut lock, &mut r);
        s.set(&mut r, "visit", "", 0);
        (r, prior, retiring)
    };
    let receipt = prior.map(|auth| retirement::visit(&s, auth, &[id]));
    wait_for_retirement(retiring).await;
    if let Some(receipt) = receipt {
        receipt.confirmed().await;
    }
    Ok(r)
}

struct NativeInteraction {
    proof_hash: String,
    window: interaction::Window,
}

impl NativeInteraction {
    fn new(proof: &str) -> Self {
        Self {
            proof_hash: digest(proof.as_bytes()),
            window: interaction::Window::new(),
        }
    }

    fn verify(&self, h: &HeaderMap) -> Res<()> {
        let key = "x-hotel-interaction";
        if h.get_all(key).iter().count() == 1
            && h.get(key).is_some_and(|v| {
                v.len() == 43 && ct_eq_str(&self.proof_hash, &digest(v.as_bytes()))
            })
        {
            return Ok(());
        }
        Err(INTERACTION_DENIED)
    }
}

struct Pending {
    web_route: Option<Arc<web::Route>>,
    web_isolation: Option<String>,
    web_profile: Option<Uuid>,
    legal: Value,
    enrollment: bool,
    native: Option<NativeInteraction>,
    browser: Option<String>,
    web: bool,
    client: String,
    redirect: String,
    expires: u64,
    state: String,
    nonce: String,
    verifier: String,
    method: String,
    policy_revision: i64,
}
struct Site {
    native_policy: NativePolicy,
    native_waiting: Mutex<HashMap<String, native::Waiting>>,
    retirements: retirement::Registry,
    web: web::Gateway,
    portal: Option<portal::Portal>,
    web_prefix: String,
    product: &'static str,
    modes: Vec<String>,
    identity: String,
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
    interaction_rate: RateLimiter,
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
        .filter(|(n, _)| *n == name);
    let value = values.next().ok_or(Fault(401, "SIGNED_OUT"))?.1.to_string();
    if values.next().is_some()
        || value.len() != 43
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(Fault(401, "AMBIGUOUS_SESSION"));
    }
    Ok(value)
}
impl Site {
    fn require_native(&self, service: NativeService) -> Res<()> {
        if self.native_policy.business.revoked || self.native_policy.service(service).revoked {
            return Err(Fault(503, "SERVICE_REVOKED"));
        }
        Ok(())
    }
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
    async fn fetch_jwk(&self, kid: &str, route: Option<&Arc<web::Route>>) -> Res<jsonwebtoken::jwk::Jwk> {
        let bad = || Fault(401, "INVALID_IDENTITY");
        let mut cache = self.jwks_cache.lock().await;
        if let Some((keys, fetched)) = cache.as_ref()
            && fetched.elapsed() < JWKS_CACHE_TTL
            && let Some(jwk) = keys.find(kid)
        {
            return Ok(jwk.clone());
        }
        let mut res = web::execute(self, route, self.http.get(&self.jwks)).await?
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
    async fn retire_on(&self, handle: &str, route: Option<&Arc<web::Route>>) -> Option<(Option<String>, Option<String>)> {
        let base = &self.identity;
        let request = self.http.post(format!("{base}/private/finish"))
            .header("x-identity-key", &self.identity_key)
            .json(&json!({"handle":handle}));
        let res = web::execute(self, route, request).await.ok()?;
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
        let mut value = HeaderValue::from_str(&format!(
            "{name}={value}; HttpOnly; SameSite={same}; Path=/; Max-Age={age}{flags}"
        ))
        .unwrap();
        value.set_sensitive(true);
        r.headers_mut().append(header::SET_COOKIE, value);
    }
    fn source(&self, h: &HeaderMap) -> Res<()> {
        if ["origin", "x-daydream"]
            .iter()
            .any(|name| h.get_all(*name).iter().count() != 1)
        {
            return Err(Fault(403, "DENIED"));
        }
        check(h, "origin", &self.origin)?;
        check(h, "x-daydream", "4")
    }
    async fn rpc(&self, session: &Session, command: &str, data: Value) -> Res<Response> {
        self.send(session, command, data, None, false).await
    }
    async fn confirmed_login(&self, session: &Session) -> Res<Response> {
        let mut verified = session.clone();
        verified.confirming = true;
        self.rpc(&verified, "me", json!({})).await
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
        let delivery = command == "sealed" && data["sealed"]["action"] == "send"
            && session.web_route.is_some() && !session.browser_verified;
        let payload = json!({"subject":session.subject,"authenticated":session.auth_time,"instance":self.instance,"product":self.product,"command":command,"data":data,
           "fromClientProxy":true,"browserBackend":session.browser_verified,"visitRequired":true,"visitVerified":session.visit_verified,"legalSequence":session.legal_sequence,"pushSession":session.push,"visit":session.operation,"visitReceipt":proof,"visitExpires":session.expires,"interactive":interactive,"confirmedLogin":session.confirming,"ordinaryRestore":session.ordinary_restore,"privacySession":session.interaction.as_ref().map(|i|&i.envelope)});
        let request = self.http.post(format!("{}/v2", self.upstream))
            .header("x-hotel-key", &self.key)
            .timeout(timeout)
            .json(&payload);
        let mut res = web::execute(self, session.web_route.as_ref(), request).await
            .map_err(|e| if delivery && e.1 == "UPSTREAM_UNAVAILABLE" {
                Fault(502, "DELIVERY_TRANSPORT_LOST")
            } else { e })?;
        let status = res.status();
        if status.is_redirection() {
            return Err(Fault(502, "UPSTREAM_REDIRECT"));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|e| {
            if delivery && status.is_success() { Fault(502, "DELIVERY_TRANSPORT_LOST") }
            else { Fault::from(e) }
        })? {
            if buf.len() + chunk.len() > MAX_UPSTREAM_JSON_BYTES {
                return Err(Fault(502, "UPSTREAM_RESPONSE"));
            }
            buf.extend_from_slice(&chunk);
        }
        let body: Value =
            serde_json::from_slice(&buf).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
        if delivery && body["error"] == "DELIVERY_TRANSPORT_LOST" {
            return Err(Fault(502, "UPSTREAM_RESPONSE"));
        }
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
    assert!(
        native.is_none()
            || !modes.iter().any(|m| m == "internal")
            || origin.starts_with("https://"),
        "native internal sign-in requires a public HTTPS origin"
    );
    // Both login methods begin with the hotel's one-use ticket. Neither
    // the browser nor a native shell receives the provider's raw URL.
    let identity = required("IDENTITY_GATEWAY");
    let identity_key = required("IDENTITY_KEY");
    assert!(
        identity_key.len() >= 32 && identity_key != key,
        "set a separate IDENTITY_KEY"
    );
    assert_eq!(
        web_url(&identity).unwrap().origin().ascii_serialization(),
        identity
    );
    assert_eq!(authorize, format!("{auth_origin}/auth/v1/oidc/authorize"));
    assert_eq!(issuer, format!("{auth_origin}/auth/v1/"));
    assert!(auth_origin.starts_with("https://"));
    let instance = required("HOTEL_ID").parse().unwrap();
    let web_gateway =
        web::Gateway::configure(web, product, &origin, &web_prefix, &auth_origin, instance);
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap();
    let portal = portal::configure(web, product, &origin, &auth_origin);
    let native_policy: NativePolicy = match env::var("NATIVE_SERVICE_POLICY") {
        Ok(value) => serde_json::from_str(&value).expect("invalid NATIVE_SERVICE_POLICY"),
        Err(env::VarError::NotPresent) => NativePolicy::default(),
        Err(_) => panic!("invalid NATIVE_SERVICE_POLICY"),
    };
    assert!(
        native_policy.valid(),
        "invalid native service lifetime or trust revision"
    );
    let state = Arc::new(Site {
        native_policy,
        native_waiting: Mutex::default(),
        retirements: retirement::Registry::default(),
        web: web_gateway,
        portal,
        web_prefix,
        product,
        modes,
        identity,
        identity_key,
        origin,
        upstream,
        instance,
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
        interaction_rate: RateLimiter::new(240, Duration::from_secs(60)),
        jwks_cache: tokio::sync::Mutex::new(None),
        info_cache: tokio::sync::Mutex::new(None),
    });
    let reaper = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let t = now();
            native::prune(&reaper);
            reaper.web.prune(t);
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
            reaper.interaction_rate.prune();
        }
    });
    let probe_state = state.clone();
    tokio::spawn(async move {
        probe_identity_readiness(&probe_state).await;
    });
    let _community = portal::start(&state).await;
    let app = Router::new()
        .route("/client/info", get(info))
        .route(
            "/index.html-runtime/browser-worker.js",
            get(browser_proof::bootstrap),
        )
        .route("/client/legal/{digest}", get(snapshot))
        .route("/client/versions", get(editions::upgrade))
        .route("/client/community", post(portal::control))
        .route("/client/community-open", get(portal::open))
        .route(
            "/client/forge-ui",
            get(community::route)
                .post(community::interact)
                .delete(community::disconnect),
        )
        .route("/client/forge-socket", get(community::socket))
        .route("/client/git", post(git::route))
        .route("/client/native-summary", post(native::summary))
        .route("/client/native-confirm", post(native::confirm))
        .route("/client/identity", post(identity_interaction))
        .route("/client/privacy", post(cloud_consent::interact))
        .route("/client/native-callback", post(native_callback))
        .route("/client/login", post(login))
        .route("/client/callback", get(callback))
        .route("/client/logout", post(logout))
        .route("/client/connection", post(web::connect))
        .route("/client/channel", post(web::channel))
        .route("/client/cancel", post(web::cancel))
        .route("/client/confirmation", get(web::confirmation))
        .route("/client/confirm", post(web::confirm))
        .route("/client/permissions", get(web::permissions).post(web::revoke))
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
    policy_from_ready(s,value)
}

fn policy_from_ready(s: &Site, value: Value) -> Res<(Vec<String>, i64, Option<hotel::enrollment::Policy>,Value)> {
    if id_check(&value) != Some(s.instance) {
        return Err(Fault(409, "INSTANCE_CHANGED"));
    }
    let policy = value["modes"]
        .as_array()
        .ok_or(Fault(503, "POLICY_UNAVAILABLE"))?;
    let rev = value["loginRevision"]
        .as_i64()
        .filter(|revision| *revision >= 0)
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
/// Report only sign-in modes supported by the gateway that is actually
/// serving this product. Issuance, callback and every native interaction still
/// check the live policy; an explicit attempt gets the underlying error.
async fn advertised_login_policy(
    s: &Site,
) -> Res<(Vec<String>, i64, Option<hotel::enrollment::Policy>, Value)> {
    let mut policy = login_policy(s).await?;
    if s.native.is_some()
        && policy.0.iter().any(|mode| mode == "internal")
        && !identity_ready(s).await
    {
        policy.0.retain(|mode| mode != "internal");
    }
    Ok(policy)
}

async fn identity_ready(s: &Site) -> bool {
    let base = &s.identity;
    let Ok(response) = s.http.get(format!("{base}/private/status"))
        .header("x-identity-key", &s.identity_key)
        .timeout(Duration::from_secs(2))
        .send().await
    else {
        return false;
    };
    if !response.status().is_success() {
        return false;
    }
    let Ok(status) = response.json::<Value>().await else {
        return false;
    };
    status["product"] == s.product
        && status["origin"]
            .as_str()
            .is_some_and(|origin| s.authorize == format!("{origin}/auth/v1/oidc/authorize"))
        && status["visitKeyConfigured"] == true
        && status["privacyEntryConfigured"] == true
}

const INTERACTION_DENIED: Fault = Fault(403, "INTERACTION_DENIED");

// The Sec- marker keeps page scripts from using the native initiation path.
// It is not a credential. Only the attempt's independent proof and cookie can
// continue the interaction, and neither one can redeem a browser callback.
fn native_request(h: &HeaderMap) -> Res<()> {
    if [
        "sec-fetch-site",
        "sec-fetch-dest",
        "sec-fetch-user",
        "sec-daydream-isolated",
        "upgrade",
        "content-encoding",
    ]
    .iter()
    .any(|name| h.contains_key(*name))
        || h.get_all(header::CONNECTION).iter().any(|v| {
            v.to_str().is_err()
                || v.to_str().is_ok_and(|v| {
                    v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                })
        })
    {
        return Err(INTERACTION_DENIED);
    }
    Ok(())
}

fn native_start(h: &HeaderMap, web: bool, mode: &str) -> Res<bool> {
    let builtin = !web && mode == "internal";
    let marker = "sec-daydream-native";
    if !web {
        native_request(h)?;
        if h.get_all("x-loopback-port").iter().count() != 1 {
            return Err(INTERACTION_DENIED);
        }
    }
    if builtin {
        if h.get_all(marker).iter().count() != 1 || check(h, marker, "1").is_err() {
            return Err(INTERACTION_DENIED);
        }
    } else if h.contains_key(marker) {
        return Err(INTERACTION_DENIED);
    }
    if h.contains_key("x-hotel-interaction") {
        return Err(INTERACTION_DENIED);
    }
    Ok(builtin)
}

impl Pending {
    fn native_interaction(&self, h: &HeaderMap) -> Res<&NativeInteraction> {
        let auth = self.native.as_ref().ok_or(INTERACTION_DENIED)?;
        if self.web
            || self.web_route.is_some()
            || self.web_isolation.is_some()
            || self.method != "internal"
            || now() >= self.expires
        {
            return Err(INTERACTION_DENIED);
        }
        auth.verify(h)?;
        Ok(auth)
    }

    fn check_callback(&self, h: &HeaderMap, builtin: bool) -> Res<()> {
        if builtin {
            self.native_interaction(h)?;
        } else if self.native.is_some()
            || (!self.web && self.method == "internal")
            || h.contains_key("x-hotel-interaction")
        {
            return Err(INTERACTION_DENIED);
        }
        web::verify_isolation(h, self.web_isolation.as_deref())
    }
}

async fn identity_interaction(
    State(s): State<Shared>,
    request: axum::extract::Request,
) -> Res<Response> {
    let h = request.headers();
    s.source(h)?;
    s.require_native(NativeService::Identity)?;
    native_request(h)?;
    if request.uri().query().is_some() {
        return Err(INTERACTION_DENIED);
    }
    let handle = cookie(h, &s.name("pending")).map_err(|_| INTERACTION_DENIED)?;
    let key = digest(handle.as_bytes());
    let (lease, revision, issue) = {
        let pending = s.pending.lock().unwrap();
        let p = pending.get(&key).ok_or(INTERACTION_DENIED)?;
        let auth = p.native_interaction(h)?;
        if !s.interaction_rate.allow_owner(&key) {
            return Err(Fault(429, "LOGIN_LIMIT"));
        }
        let lease = auth
            .window
            .acquire(Duration::from_secs(p.expires.saturating_sub(now())))
            .ok_or(Fault(429, "LOGIN_LIMIT"))?;
        (lease, p.policy_revision, p.legal["issue"].clone())
    };
    identity::interaction_headers(h)?;
    // Cancelling the attempt drops its Window. The lease covers policy checks,
    // body reads and both sides of the private request, including late replies.
    lease
        .run(async {
            let (modes, rev, _, snapshot) = login_policy(&s).await?;
            if rev != revision || !modes.iter().any(|v| v == "internal") {
                return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
            }
            if snapshot["digest"] != issue {
                return Err(Fault(409, "LEGAL_REVIEW_STALE"));
            }
            let body = identity::read_interaction(request.into_body()).await?;
            let origin = web_url(&s.authorize)?.origin().ascii_serialization();
            identity::login_request(&origin, body.clone())?;
            let mut key = HeaderValue::from_str(&s.identity_key).map_err(|_| INTERACTION_DENIED)?;
            let mut handle = HeaderValue::from_str(&handle).map_err(|_| INTERACTION_DENIED)?;
            key.set_sensitive(true);
            handle.set_sensitive(true);
            identity::post_private(
                s.http
                    .post(format!("{}/private/identity", s.identity))
                    .header("x-identity-key", key)
                    .header("x-identity-handle", handle),
                body,
            )
            .await
        })
        .await
        .ok_or(INTERACTION_DENIED)?
}

fn identity_config_warnings(product: &str, status: &Value) -> Vec<Value> {
    let mut warnings = Vec::new();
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
    let base = &s.identity;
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
                    for warning in identity_config_warnings(s.product, &status) {
                        eprintln!("{warning}");
                    }
                }
                return;
            }
            Ok(resp) => {
                if resp.status() == StatusCode::NOT_FOUND {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "client_config_warning",
                            "code": "IDENTITY_STATUS_UNAVAILABLE",
                            "product": s.product,
                            "message": "identity gateway did not respond to /private/status"
                        })
                    );
                }
                return;
            }
            Err(_) if attempt < 2 => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(_) => {
                if s.modes.iter().any(|mode| mode == "internal") {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "client_config_warning",
                            "code": "IDENTITY_GATEWAY_UNREACHABLE",
                            "product": s.product,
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
    (b.active.is_some(), b.active.is_some() || !b.others.is_empty() || !b.profiles.is_empty())
}

fn session_auth_flags(s: &Shared, h: &HeaderMap) -> (bool, bool) {
    let Ok(sid) = cookie(h, &s.name("session")) else {
        return (false, false);
    };
    let id = digest(sid.as_bytes());
    let mut lock = s.sessions.lock().unwrap();
    let Some(b) = lock.get_mut(&id) else {
        return (false, false);
    };
    b.restore_web(s,h);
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
            let (modes, rev, _, legal) = advertised_login_policy(&s).await?;
            let fresh = json!({"instance":s.instance,"product":s.product,"legal":legal,"publicOrigin":s.origin,"publicPath":s.web_prefix,"native":s.native.is_some(),"modes":modes,"loginRevision":rev,"approvalOrigin":web_url(&s.authorize)?.origin().ascii_serialization(),"version":VERSION,"channel":CHANNEL});
            *cache = Some((fresh.clone(), Instant::now()));
            fresh
        }
    };
    if let Some(client) = &s.native {
        payload["nativeServices"] = json!(s.native_policy);
        payload["nativeClient"] = json!(client);
        payload["nativeIssuer"] = json!(s.issuer);
        let available: Vec<_> = payload["modes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|_| s.require_native(NativeService::Identity).is_ok())
            .cloned()
            .collect();
        payload["nativeModes"] = json!(available);
    }
    let (authenticated, has_accounts) = session_auth_flags(&s, &h);
    payload["authenticated"] = json!(authenticated);
    payload["hasAccounts"] = json!(has_accounts);
    payload["communityOrigin"] = json!(s.portal.as_ref().map(|p| p.origin.as_str()));
    if !s.client.is_empty() {
        s.web.describe(&mut payload);
    }
    Ok(Json(payload))
}
fn id_check(v: &Value) -> Option<Uuid> {
    v["id"].as_str()?.parse().ok()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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
    let web = !h.contains_key("x-loopback-port");
    let builtin = native_start(&h, web, mode)?;
    let input = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice::<Value>(&body).map_err(|_| Fault(400, "INVALID_ISSUE"))?
    };
    let mut browser = None;
    let mut profile = None;
    let mut retiring = None;
    if web && let Ok(old) = cookie(&h, &s.name("session")) {
        let id = digest(old.as_bytes());
        let mut sessions = s.sessions.lock().unwrap();
        if let Some(b) = sessions.get_mut(&id) {
            b.restore_web(&s,&h);
            retiring = b.retiring.clone();
            if b.expire() {
                if !b.web || b.active.is_some() { return Err(Fault(409, "ACCOUNT_CHANGED")); }
                profile = b.selected_profile();
                browser = Some(id);
            }
        }
    }
    wait_for_retirement(retiring).await;
    let web_route = if web {
        if s.client.is_empty() { return Err(Fault(403, "WEB_DISABLED")); }
        let expected = input.get("route").map(|v| v.as_str().ok_or(Fault(400,"CONNECTION_FORMAT"))).transpose()?;
        if let Some((_, Some(route))) = &profile && expected.is_none() {
            if h.get_all("x-daydream-route").iter().count() > 1 {
                return Err(Fault(409, "ACCOUNT_CHANGED"));
            }
            if h.contains_key("x-daydream-route") { check(&h, "x-daydream-route",&route.id)?; }
            Some(route.clone())
        } else {
            Some(s.web.select(&s, &h, expected, &browser)?)
        }
    } else { None };
    let isolation = (web && s.web.isolated()).then(secret);
    let (available, policy_revision, policy, snapshot) = web::policy_for(&s, web_route.as_ref()).await?;
    let selected = input["legal"].clone();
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
    let tool=if let Some(raw)=h.get("x-hotel-login-tool"){
        if web || s.product!="traveler" || raw.as_bytes().len()>512 || h.get_all("x-hotel-login-tool").iter().count()!=1 {
            return Err(Fault(403,"LOGIN_TOOL_DENIED"));
        }
        let bytes=URL_SAFE_NO_PAD.decode(raw.as_bytes()).map_err(|_|Fault(400,"INVALID_LOGIN_TOOL"))?;
        let selected:visit::LoginTool=serde_json::from_slice(&bytes).map_err(|_|Fault(400,"INVALID_LOGIN_TOOL"))?;
        if !selected.valid(){return Err(Fault(400,"INVALID_LOGIN_TOOL"));}
        Some(selected)
    } else {None};
    if !web {
        s.require_native(NativeService::Identity)?;
    }
    if builtin && !identity_ready(&s).await {
        return Err(Fault(503, "GATEWAY_UNAVAILABLE"));
    }
    let native_proof = builtin.then(|| zeroize::Zeroizing::new(secret()));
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
        web_route: web_route.clone(),
        web_isolation: isolation.as_deref().map(|v| digest(v.as_bytes())),
        web_profile: profile.map(|p| p.0),
        legal,
        enrollment: policy.is_some_and(|p| p.allows(s.product, &s.issuer, &client)),
        native: native_proof
            .as_ref()
            .map(|proof| NativeInteraction::new(proof)),
        web,
        browser,
        client,
        redirect,
        state: secret(),
        nonce: secret(),
        verifier: secret(),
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
    let (gate, ticket_expires_at) = {
        let base = &s.identity;
        let request = s.http.post(format!("{base}/private/grant"))
            .header("x-identity-key", &s.identity_key)
            .json(&json!({"handle":handle,"authorize":u.as_str(),"policyRevision":p.policy_revision,"instance":s.instance,"mode":p.method,"web":web,"tool":tool,"isolation":p.web_isolation}));
        let resp = web::execute(&s, web_route.as_ref(), request).await?;
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
            return Err(Fault(503, "GATEWAY_UNAVAILABLE"));
        }
        let v: Value = resp.error_for_status()?.json().await?;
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
        let ticket_expires_at = v["ticketExpiresAt"]
            .as_u64()
            .map(|t| t.min(login_expires_at));
        (format!("{}/_ddh/start/{id}", u.origin().ascii_serialization()), ticket_expires_at)
    };
    let mut value = json!({
        "authorize": gate,
        "mode": mode,
        "loginRevision": p.policy_revision,
        "loginExpiresAt": login_expires_at,
    });
    if let Some(ticket_exp) = ticket_expires_at {
        value["ticketExpiresAt"] = json!(ticket_exp);
    }
    if h.contains_key("x-loopback-port") {
        value["nativeState"] = json!(p.state);
    }
    if web {
        if let Ok(previous) = cookie(&h, &s.name("pending")) {
            let key = digest(previous.as_bytes());
            s.web.discard(&key);
            let old = {
                let mut all = s.pending.lock().unwrap();
                if all.get(&key).is_some_and(|p| p.web) {
                    all.remove(&key)
                } else {
                    None
                }
            };
            if let Some(old) = old {
                retirement::ticket(&s, previous, old.web_route, old.expires)
                    .confirmed()
                    .await;
            }
        }
        s.web.begin(&handle)?;
        value["loginAttempt"] = json!(digest(handle.as_bytes()));
        value["webIsolation"] = json!(if isolation.is_some() {
            "firefox-container"
        } else {
            "separate-origin"
        });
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
        s.web.discard(&digest(handle.as_bytes()));
        retirement::ticket(&s, handle, web_route, now() + 300);
        return Err(Fault(429, "BUSY"));
    }
    if let Some(proof) = native_proof {
        value["nativeProof"] = json!(proof.as_str());
    }
    let mut r = identity::protected_json(value)?;
    s.set(&mut r, "pending", &handle, 300);
    if let Some(isolation) = isolation {
        s.set(&mut r, "isolation", &isolation, 300);
    }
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
    complete_callback(s, h, q, false).await
}

fn native_result(raw: &[u8]) -> Res<Callback> {
    if raw.len() > 8192 {
        return Err(Fault(413, "INTERACTION_SIZE"));
    }
    let invalid = || Fault(400, "INVALID_CALLBACK");
    let mut values = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(raw) {
        if !matches!(
            key.as_ref(),
            "state"
                | "code"
                | "iss"
                | "session_state"
                | "error"
                | "error_description"
                | "error_uri"
        ) || value.is_empty()
            || value.chars().any(|c| c.is_control() || c == '\u{FFFD}')
            || values.insert(key, value).is_some()
        {
            return Err(invalid());
        }
    }
    if values.contains_key("code") && values.keys().any(|k| k.starts_with("error")) {
        return Err(invalid());
    }
    Ok(Callback {
        state: values.remove("state").ok_or_else(invalid)?.into_owned(),
        code: values.remove("code").map(|v| v.into_owned()),
        iss: values.remove("iss").map(|v| v.into_owned()),
    })
}

async fn native_callback(
    State(s): State<Shared>,
    request: axum::extract::Request,
) -> Res<Response> {
    let (parts, body) = request.into_parts();
    let h = parts.headers;
    s.source(&h)?;
    native_request(&h)?;
    s.require_native(NativeService::Identity)?;
    if parts.uri.query().is_some() {
        return Err(INTERACTION_DENIED);
    }
    if h.get_all(header::CONTENT_TYPE).iter().count() != 1
        || check(&h, "content-type", "application/x-www-form-urlencoded").is_err()
    {
        return Err(Fault(415, "INTERACTION_TYPE"));
    }
    let raw = tokio::time::timeout(Duration::from_secs(10), axum::body::to_bytes(body, 8192))
        .await
        .map_err(|_| Fault(408, "INTERACTION_TIMEOUT"))?
        .map_err(|_| Fault(413, "INTERACTION_SIZE"))?;
    let raw = zeroize::Zeroizing::new(Vec::from(raw));
    let q = native_result(&raw)?;
    drop(raw);
    let mut r = complete_callback(s, h, q, true).await?;
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

async fn complete_callback(s: Shared, h: HeaderMap, q: Callback, builtin: bool) -> Res<Response> {
    let expired = || {
        if builtin {
            INTERACTION_DENIED
        } else {
            Fault(401, "LOGIN_EXPIRED")
        }
    };
    let handle = cookie(&h, &s.name("pending")).map_err(|_| expired())?;
    let (pending, mut callback) = {
        let key = digest(handle.as_bytes());
        let mut map = s.pending.lock().unwrap();
        let current = map.get(&key).ok_or_else(expired)?;
        current.check_callback(&h, builtin)?;
        // An old tab must not consume a newer pending login on a state mismatch.
        if !ct_eq_str(&q.state, &current.state) {
            return Err(Fault(401, "INVALID_LOGIN"));
        }
        if let Some(auth) = &current.native {
            auth.window.close();
        }
        let callback = retirement::Callback::start(&s, &handle, current)?;
        (
            map.remove(&key).ok_or(Fault(401, "LOGIN_EXPIRED"))?,
            callback,
        )
    };
    let (proof, interaction) = s
        .retire_on(&handle, pending.web_route.as_ref())
        .await
        .ok_or(Fault(503, "GATEWAY_UNAVAILABLE"))?;
    callback.finished();
    callback.check()?;
    if !pending.web {
        s.require_native(NativeService::Identity)?;
    }
    let (modes, rev, policy, snapshot) = web::policy_for(&s, pending.web_route.as_ref()).await?;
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
        let mut r = Redirect::to(&format!("{home}?cancelled")).into_response();
        s.set(&mut r, "pending", "", 0);
        if pending.web {
            s.web.discard(&digest(handle.as_bytes()));
            s.set(&mut r, "isolation", "", 0);
        }
        return Ok(r);
    };
    if builtin && (proof.is_none() || interaction.is_none()) {
        return Err(INTERACTION_DENIED);
    }
    let request = s.http.post(&s.token).form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &pending.redirect),
        ("client_id", &pending.client),
        ("code_verifier", &pending.verifier),
    ]);
    let reply: Value = web::execute(&s, pending.web_route.as_ref(), request)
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
    let jwk = s.fetch_jwk(header.kid.as_deref().ok_or_else(bad)?, pending.web_route.as_ref()).await?;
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
        confirming: false,
        browser_verified: false,
        web_route: pending.web_route.clone(),
        web_access: None,
        legal_sequence: 0,
        community: Arc::new(community::Windows::default()),
        push: Uuid::new_v4(),
        push_wake: Arc::new(tokio::sync::watch::channel(0u64).0),
        listeners: Arc::new(tokio::sync::Semaphore::new(6)),
        ws_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        ordinary_restore: false,
        visit_verified: false,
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
    if builtin && session.interaction.is_none() {
        return Err(INTERACTION_DENIED);
    }
    admission["legal"] = pending.legal.clone();
    // Verify admission and redeem the login choices now. The cloud privacy
    // session is established only by confirmed_login, never by this callback.
    let mut preview = session.clone();
    preview.interaction = None;
    callback.check()?;
    let cleanup = retirement::Guard::new(&s, &session, &handle);
    let check = s.send(&preview, "me", admission, proof, true).await?;
    if !check.status().is_success() {
        if check.status().is_client_error() {
            cleanup.disarm();
        }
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
    let visit_active = session.operation.is_some() && me["visitActive"] == true;
    if builtin && (!visit_active || me["visitConfigured"] != true) {
        return Err(INTERACTION_DENIED);
    }
    // Only the private hotel response can attest to the interactive login.
    // A tool selection and the preset label have no effect on this check.
    session.visit_verified = me["visitConfigured"] != true || visit_active;
    if !visit_active {
        session.operation = None;
        session.native_guard = None;
    } else if let Some(key) = guard {
        let mut header = HeaderValue::from_str(&key).map_err(|_| bad())?;
        header.set_sensitive(true);
        r.headers_mut().insert("x-hotel-visit", header);
    }
    if !pending.web {
        return native::stage(
            &s,
            &callback,
            cleanup,
            Account {
                id,
                name,
                auth: session,
            },
            &me,
            pending.method,
            pending.policy_revision,
            r,
        );
    }
    web::stage(&s, &handle, pending, session, id, name, me, cleanup)
}
async fn logout(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    s.source(&h)?;
    let read = |kind| match cookie(&h, &s.name(kind)) {
        Ok(value) => Ok(Some(value)),
        Err(Fault(401, "SIGNED_OUT")) => Ok(None),
        Err(error) => Err(error),
    };
    let session = read("session")?;
    let staged = read("staged")?;
    let confirm = read("confirm")?;
    let pending = read("pending")?;
    if [session.is_some(), staged.is_some(), confirm.is_some()]
        .into_iter()
        .filter(|v| *v)
        .count()
        > 1
        || (pending.is_some() && (staged.is_some() || confirm.is_some()))
    {
        return Err(Fault(401, "AMBIGUOUS_SESSION"));
    }
    let mut r = Json(json!({"signedOut":true,"revoked":true})).into_response();
    let mut receipt = None;
    if let Some(sid) = session {
        let id = digest(sid.as_bytes());
        receipt = native::cancel(&s, &id).or_else(|| s.retirements.status(&id));
        let mut lock = s.sessions.lock().unwrap();
        if let Some(b) = lock.get_mut(&id)
            && b.expire()
            && b.active.is_some()
        {
            b.guard(&h)?;
            let mut b = lock.remove(&id).unwrap();
            // Signing out ends this login only. Saved accounts, including a
            // matching one beneath a private login, require explicit removal.
            receipt = b
                .active
                .take()
                .map(|a| retirement::visit(&s, a.auth, &[id]));
            b.install(&s, &mut lock, &mut r);
        } else if !lock.contains_key(&id) {
            s.set(&mut r, "session", "", 0);
            receipt = receipt.or_else(|| s.retirements.status(&id));
        }
    }
    if let Some(raw) = staged.or(confirm) {
        let id = digest(raw.as_bytes());
        receipt = native::cancel(&s, &id).or_else(|| s.retirements.status(&id));
    }
    if let Some(raw) = pending
        && receipt.is_none()
    {
        let attempt = digest(raw.as_bytes());
        s.web.discard(&attempt);
        let pending = s.pending.lock().unwrap().remove(&attempt);
        receipt = if let Some(p) = pending {
            if let Some(route) = &p.web_route {
                s.web.retire_candidate(route);
            }
            Some(retirement::ticket(&s, raw, p.web_route, p.expires))
        } else {
            native::cancel(&s, &attempt).or_else(|| s.retirements.status(&attempt))
        };
    }
    // Invalidate all local handles before waiting for the original route.
    if let Some(receipt) = receipt
        && !receipt.confirmed().await
    {
        *r.status_mut() = StatusCode::ACCEPTED;
        *r.body_mut() = Json(json!({"signedOut":true,"revoked":false}))
            .into_response()
            .into_body();
    }
    s.set(&mut r, "staged", "", 0);
    s.set(&mut r, "confirm", "", 0);
    s.set(&mut r, "pending", "", 0);
    if cookie(&h, &s.name("route")).is_ok() {
        s.set(&mut r, "route", "", 0);
    }
    s.set(&mut r, "visit", "", 0);
    s.set(&mut r, "isolation", "", 0);
    Ok(r)
}
// A signed MLS page may contain 2 MiB of encoded commits or welcomes,
// plus JSON coordinates. Other local control replies stay at 1 MiB.
fn local_reply_limit(mls: bool) -> usize {
    if mls { 3 * 1024 * 1024 } else { 1024 * 1024 }
}

async fn call(State(s): State<Shared>, h: HeaderMap, body: axum::body::Bytes) -> Res<Response> {
    s.source(&h)?;
    if !h.get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok())
        .and_then(|v|v.split(';').next()).is_some_and(|v|v.trim().eq_ignore_ascii_case("application/json")) {
        return Err(Fault(415,"INVALID_COMMAND"));
    }
    let mut v: Value = serde_json::from_slice(&body).map_err(|_|Fault(400,"INVALID_COMMAND"))?;
    let inactive = web::inactive(&s,&h,&v);
    let id = digest(cookie(&h, &s.name("session")).map_err(|e| {
        if e.1 == "SIGNED_OUT" { Fault(inactive.0,inactive.1) } else { e }
    })?.as_bytes());
    let command = v["command"].clone();
    let cmd = command.as_str().ok_or(Fault(400, "INVALID_COMMAND"))?;
    if cmd == "me" && let Some(response) = native::accept(&s, &h, &id).await? {
        return Ok(response);
    }
    if cmd == "endCloudLogin" {
        return Err(Fault(403, "OPERATION_DENIED"));
    }
    if matches!(cmd, "closeLoginChoice" | "forgetPrivacy") {
        return Err(Fault(403, "HIGHER_PRIVILEGE_REQUIRED"));
    }
    let (mut actor, context, generation, runs) = {
        let mut lock = s.sessions.lock().unwrap();
        let b = lock.get_mut(&id).ok_or(Fault(401, "SIGNED_OUT"))?;
        b.expire();
        if !b.web {
            s.require_native(NativeService::command(cmd))?;
        }
        b.restore_web(&s,&h);
        if cmd != "me" {
            b.guard(&h)?;
        }
        let native_profile = !b.web
            && !h.contains_key(privacy::GUARD)
            && !h.contains_key(visit::HEADER)
            && !h.contains_key("x-hotel-visit");
        let current = b.active.as_mut().ok_or(inactive)?;
        let mut auth = current.auth.clone();
        // A saved cookie alone never restores interactive grants or proofs.
        let privacy_invalid = auth
            .interaction
            .as_ref()
            .is_some_and(|i| !i.authenticated(&h));
        let visit_invalid = auth.native_guard.as_ref().is_some_and(|guard| {
            !h.get("x-hotel-visit")
                .is_some_and(|v| ct_eq_str(&digest(v.as_bytes()), guard))
        });
        auth.visit_verified &= !visit_invalid && !privacy_invalid;
        validate_tool_request(&h, cmd, &v["data"], b.web)?;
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
    if context.is_some() && s.web.browser() {
        if matches!(cmd, "local" | "peer") {
            return Err(Fault(403, "OPERATION_DENIED"));
        }
        browser_proof::verify(&s,&h,&body,generation,cmd,actor.expires)?;
        actor.browser_verified = true;
    }
    if cmd == "setLoginPolicy"
        && s.product == "admin"
        && !v["data"]["modes"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| s.modes.iter().any(|m| x == m.as_str())))
    {
        return Err(Fault(409, "ADMIN_LOCKOUT"));
    }
    if cmd == "setLoginPolicy"
        && s.product == "admin"
        && v["data"]["modes"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m == "internal"))
        && s.modes.iter().any(|m| m == "internal")
        && !identity_ready(&s).await
    {
        return Err(Fault(503, "GATEWAY_UNAVAILABLE"));
    }
    if context.is_some() {
        if actor.web_route.is_none() {
            return Err(Fault(401, "SIGNED_OUT"));
        }
        web::check_access(&s, &actor, &h, cmd, &v["data"])?;
        if cmd == "manageLocalPermissions" {
            let mut sessions = s.sessions.lock().unwrap();
            let b = sessions
                .get_mut(&id)
                .filter(|b| b.context == generation)
                .ok_or(Fault(409, "ACCOUNT_CHANGED"))?;
            let access = b
                .active
                .as_mut()
                .and_then(|a| a.auth.web_access.as_mut())
                .ok_or(Fault(401, "SIGNED_OUT"))?;
            return access.management(&v["data"]);
        }
    }
    let local = context.is_some() && s.product == "traveler" && !s.web.browser();
    if local {
        runs.preflight(cmd, &v["data"]).map_err(|e| Fault(403, e))?;
    }
    let still_active = || -> Res<()> {
        let mut lock = s.sessions.lock().unwrap();
        let b = lock.get_mut(&id).ok_or(Fault(401, "SIGNED_OUT"))?;
        b.expire();
        if b.active.is_none() || b.context != generation
            || actor.web_access.as_ref().is_some_and(|prior| {
                !b.active.as_ref().and_then(|a| a.auth.web_access.as_ref())
                    .is_some_and(|current| current.unchanged(prior))
            })
        {
            return Err(Fault(409, "ACCOUNT_CHANGED"));
        }
        Ok(())
    };
    if cmd=="versionChannel" && context.is_some() && s.product=="traveler" {
        return editions::issue(s,id,actor,generation,v["data"]["bindings"].clone());
    }
    if cmd=="watchEditions" && (context.is_some() || s.product!="traveler") {
        return Err(Fault(403,"OPERATION_DENIED"));
    }
    let failure = |e| Fault(403, e);
    // A device worker obtains authorization directly. The same request is
    // checked in the browser backend or in this compatibility session.
    // Never forward a local-device authorization to the cloud.
    if cmd=="roomDevice" {
        let data=&v["data"];
        let denied=|| Fault(403, "OPERATION_DENIED");
        if context.is_none() || s.product!="traveler" || (!local && !actor.browser_verified) {
            return Err(denied());
        }
        let op=data["op"].as_str().ok_or_else(denied)?;
        let nonce=data["nonce"].as_str().ok_or_else(denied)?;
        let device=data["device"].as_str().ok_or_else(denied)?;
        if [nonce,device].iter().any(|id| Uuid::parse_str(id).is_err()) {return Err(denied())}
        let args=&data["args"];
        if local {
            runs.verify_web_room_device(op,data,args).map_err(failure)?;
        } else if !data["requestDigest"].as_str().is_some_and(|hash|hash.len()==64&&hash.bytes().all(|b|b.is_ascii_hexdigit()))
            || data.get("ref").is_some_and(|v|*v!=true)
            || !data.as_object().is_some_and(|o|o.keys().all(|k|matches!(k.as_str(),"op"|"nonce"|"device"|"args"|"ref"|"requestDigest")))
            || !args.as_object().is_some_and(|o|o.keys().all(|k|k=="groupIdB64")){
            return Err(denied());
        }
        still_active()?;
        let mut reply=json!({"approved":true,"nonce":nonce,"op":op,"device":device});
        if let Some(group)=args.get("groupIdB64") { reply["groupIdB64"]=group.clone(); }
        return Ok(Json(reply).into_response());
    }
    let mls_ticket = if local {
        device_runtime::Sessions::mls_ticket(cmd, &v["data"])
    } else {
        None
    };
    if local {
        runs.verify_business(cmd,&mut v["data"]).map_err(failure)?;
    }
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
                    runs.forget_checked(&check)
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
    if local && cmd == "close" {
        runs.close_view(&v["data"]).map_err(failure)?;
    }
    let response = match s.rpc(&actor, cmd, device_runtime::remote_data(cmd, &v["data"])).await {
        Err(e @ Fault(502, "DELIVERY_TRANSPORT_LOST")) if local && cmd == "sealed" => {
            still_active()?;
            let ticket = mls_ticket.as_deref().ok_or(Fault(403, "OPERATION_DENIED"))?;
            runs.lost_room_receipt(ticket, &v["data"]).map_err(failure)?;
            return Err(e);
        }
        result => result?,
    };
    still_active()?;
    if cmd == "pushDevice" && v["data"]["op"] == "forget" && response.status().is_success() {
        actor.push_wake.send_modify(|n| *n = n.wrapping_add(1));
    }
    if matches!(cmd, "setLoginPolicy" | "legalPublish") && response.status().is_success() {
        *s.info_cache.lock().await = None;
    }
    if context.is_some() && s.product=="traveler"
        && (mls_ticket.is_some() || matches!(cmd, "open" | "check" | "revoke" | "legalWithdraw")) {
        let status = response.status();
        if cmd == "mlsSubmitCommit" && status == StatusCode::CONFLICT && let Some(ticket) = mls_ticket.as_deref() {
            let bytes = axum::body::to_bytes(response.into_body(), local_reply_limit(true))
                .await.map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            let value: Value = serde_json::from_slice(&bytes).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            still_active()?;
            if value["error"] == "MLS_EPOCH_CONFLICT" {
                runs.mls_conflict(ticket, &v["data"], &value).map_err(failure)?;
            }
            still_active()?;
            return Ok((status, Json(value)).into_response());
        }
        if status.is_success() {
            let bytes = axum::body::to_bytes(response.into_body(), local_reply_limit(mls_ticket.is_some()))
                .await
                .map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            let mut value: Value =
                serde_json::from_slice(&bytes).map_err(|_| Fault(502, "UPSTREAM_RESPONSE"))?;
            if cmd == "open" {
                actor.web_access.as_ref().ok_or(Fault(401,"SIGNED_OUT"))?.check_package(&value["result"])?;
            }
            if cmd == "check" { web::device_answer(&actor, &v["data"], &mut value)?; }
            if let Some(ticket) = mls_ticket {
                still_active()?;
                runs.accepted_mls(&ticket, cmd, &v["data"], &value).map_err(failure)?;
            } else if local {
                runs.accepted(cmd, &v["data"], &mut value)
                    .await
                    .map_err(failure)?;
            }
            still_active()?;
            return Ok((status, Json(value)).into_response());
        }
        if local && status.is_client_error() && cmd == "check" {
            // A denied device operation must stop its own flow without
            // terminating unrelated work while the package remains valid.
            if cmd=="check" && status==StatusCode::FORBIDDEN
                && let Some(base)=runs.revoke_device_probe(&v["data"])
                && let Ok(reply)=s.rpc(&actor,"check",base.clone()).await
                && reply.status().is_success()
                && let Ok(bytes)=axum::body::to_bytes(reply.into_body(),16384).await
                && let Ok(mut verified)=serde_json::from_slice::<Value>(&bytes)
                && matches!(verified["state"].as_str(),Some("CURRENT"|"UPDATE_AVAILABLE"))
                && verified["epoch"]==base["epoch"]
                && runs.accepted("check",&base,&mut verified).await.is_ok()
            {
                still_active()?;
                return Ok(response)
            }
            runs.forget_checked(&v["data"])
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
        me["route"] = json!(actor.web_route.as_ref().map(|r| &r.id));
        if let Some(access) = &actor.web_access { access.describe(&mut me); }
        return Ok(Json(me).into_response());
    }
    Ok(response)
}

// A paired reader uses a separate, read-only native protocol. Both markers
// must travel together. The cloud validates the precise object, run and proof.
fn validate_tool_request(h: &HeaderMap, cmd: &str, data: &Value, web: bool) -> Res<()> {
    let paired = data.get("pairedReader").is_some();
    let header = h.get("x-hotel-automation");
    if !paired && header.is_none() {
        return Ok(());
    }
    if !web && paired && data["pairedReader"].is_object()
        && header.is_some_and(|v| v == "1")
        && h.get_all("x-hotel-automation").iter().count() == 1
        && matches!(cmd, "startPrivacyRun" | "privacyRead" | "cancelPrivacy" | "endPrivacyRun")
    {
        return Ok(());
    }
    Err(Fault(403, "LOGIN_PERMISSION_DENIED"))
}

#[cfg(test)]
mod visit_tests {
    use super::*;

    #[tokio::test]
    async fn signed_mls_pages_fit_without_expanding_other_control_responses() {
        use axum::body::{Body, to_bytes};
        let page = vec![b'x'; 2 * 1024 * 1024 + 4096];
        assert!(to_bytes(Body::from(page.clone()), local_reply_limit(true)).await.is_ok());
        assert!(to_bytes(Body::from(page), local_reply_limit(false)).await.is_err());
        let oversized = Body::from(vec![0u8; local_reply_limit(true) + 1]);
        assert!(to_bytes(oversized, local_reply_limit(true)).await.is_err());
        assert!(local_reply_limit(true) <= MAX_UPSTREAM_JSON_BYTES);
    }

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
    fn paired_requests_are_bound_to_the_read_protocol_not_the_login_preset() {
        let body = json!({"interactive": true});
        let reader = json!({"pairedReader":{"pair":"fixture"}, "interactive":true});
        let mut h = HeaderMap::new();
        assert!(validate_tool_request(&h, "publish", &body, false).is_ok());
        assert!(validate_tool_request(&h, "privacyRead", &reader, false).is_err());
        h.insert("x-hotel-automation", HeaderValue::from_static("1"));
        assert!(validate_tool_request(&h, "publish", &body, false).is_err());
        assert!(validate_tool_request(&h, "privacyRead", &body, false).is_err());
        assert!(validate_tool_request(&h, "check", &reader, false).is_err());
        assert!(validate_tool_request(&h, "privacyRead", &reader, true).is_err());
        assert!(validate_tool_request(&h, "privacyRead", &reader, false).is_ok());
        h.append("x-hotel-automation", HeaderValue::from_static("1"));
        assert!(validate_tool_request(&h, "privacyRead", &reader, false).is_err());
    }

    #[test]
    fn startup_identity_diagnostics_check_privacy_entry() {
        let mut status = json!({"visitKeyConfigured":true, "privacyEntryConfigured":true});
        assert!(identity_config_warnings("traveler", &status).is_empty());
        status["privacyEntryConfigured"] = json!(false);
        let warnings = identity_config_warnings("studio", &status);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0]["code"], "IDENTITY_PRIVACY_ENTRY_MISSING");
        status["visitKeyConfigured"] = json!(false);
        assert!(identity_config_warnings("admin", &status).is_empty());
    }

    #[test]
    fn browser_auth_flags_distinguishes_active_stashed_and_expired_sessions() {
        let make_account = |expires: u64| Account {
            id: Uuid::new_v4(),
            name: "Alice".to_owned(),
            auth: Session {
                confirming: false,
                browser_verified:false,
                web_route: None,
                web_access: None,
                legal_sequence: 1,
                community: Arc::new(community::Windows::default()),
                push: Uuid::new_v4(),
                push_wake: Arc::new(tokio::sync::watch::channel(0u64).0),
                listeners: Arc::new(tokio::sync::Semaphore::new(1)),
                ws_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                interaction: None,
                ordinary_restore: false,
                visit_verified: true,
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
