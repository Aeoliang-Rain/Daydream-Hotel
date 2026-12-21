#![deny(unsafe_op_in_unsafe_fn)]
mod approval;
mod choices;
pub mod login_policy;
pub mod sync_cache;
#[cfg(any(windows, target_os = "android"))]
mod locker;
#[cfg(any(windows, target_os = "android"))]
mod system_verification;
#[cfg(any(windows, target_os = "android"))]
mod automation;
mod network;
#[cfg(any(windows, target_os = "android"))]
mod push;
#[cfg(any(windows, target_os = "android"))]
mod editions;
#[cfg(any(windows,target_os="android"))]
mod reminders;
#[cfg(windows)]
pub use reminders::notification_target;
#[cfg(any(windows, target_os = "android"))]
mod custody;
#[path = "../../device_runtime.rs"]
mod device_runtime;
#[path = "../../device_worker.rs"]
mod device_worker;
#[cfg(any(windows, target_os = "android"))]
mod preferences;
#[cfg(any(windows, target_os = "android"))]
mod profiles;
#[cfg(windows)]
pub mod shortcut;
#[cfg(windows)]
pub mod desktop;
#[path = "../../tls_channel.rs"]
mod tls_channel;
#[cfg(windows)]
mod transfer;
#[cfg(windows)]
mod git;
#[cfg(windows)]
mod community;
#[cfg(windows)]
mod studio_build;
use axum::{
    Json, Router,
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Mutex};
use tower_http::set_header::SetResponseHeaderLayer;
use url::Url;
struct StagedLogin {
    operation_id: uuid::Uuid,
    session: String,
    visit: Option<reqwest::header::HeaderValue>,
    privacy: Option<approval::Session>,
    #[cfg(any(windows, target_os = "android"))]
    tool: Option<automation::login::Candidate>,
}
struct Connection {
    disconnected: bool,
    choices: choices::Choices,
    privacy: Option<approval::Session>,
    visit: Option<reqwest::header::HeaderValue>,
    runs: device_runtime::Sessions,
    network: network::Sessions,
    sync_keys: sync_cache::SyncKeyCache,
    #[cfg(any(windows, target_os = "android"))]
    automation: automation::Hub,
    #[cfg(any(windows, target_os = "android"))]
    binding: profiles::Binding,
    #[cfg(windows)]
    surfaces: Option<shortcut::Surfaces>,
    entry: String,
    routing: String,
    instance: String,
    http: reqwest::Client,
    pending: Option<Pending>,
    staged: Option<StagedLogin>,
    tunnel: bool,
    session: Option<String>,
    modes: Vec<String>,
    legal: Value,
}
struct Local {
    access: std::sync::Mutex<Access>,
    port: u16,
    product: String,
    connection: Mutex<Option<Connection>>,
}
type Shared = Arc<Local>;
type Outcome<T> = Result<T, (StatusCode, Json<Value>)>;
fn fail(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error":code})))
}
fn bad() -> (StatusCode, Json<Value>) {
    fail(StatusCode::BAD_REQUEST, "INVALID_ENTRY")
}
fn upstream() -> (StatusCode, Json<Value>) {
    fail(StatusCode::BAD_GATEWAY, "CONNECTION_FAILED")
}
fn signed_out() -> (StatusCode, Json<Value>) {
    fail(StatusCode::UNAUTHORIZED, "SIGNED_OUT")
}
fn connection_owner(c: &Connection) -> Option<&str> {
    #[cfg(any(windows, target_os = "android"))]
    {
        c.binding.owner.as_deref()
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = c;
        None
    }
}
fn product_route(k: &str, value: &Value, expected: &str) -> bool {
    k == "x-hotel-product"
        && matches!(expected, "traveler" | "studio" | "admin")
        && value.as_str() == Some(expected)
}
fn address(v: &str) -> Outcome<String> {
    let u = Url::parse(v).map_err(|_| bad())?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.path() != "/"
    {
        return Err(bad());
    }
    Ok(u.origin().ascii_serialization())
}
struct Access {
    ticket: String,
    boot: Option<String>,
    born: std::time::Instant,
    initial: String,
}
impl Access {
    fn new(initial: &str) -> Self {
        let secret = || {
            let mut bytes = [0u8; 32];
            SystemRandom::new().fill(&mut bytes).expect("entropy");
            URL_SAFE_NO_PAD.encode(bytes)
        };
        Self {
            ticket: secret(),
            boot: Some(secret()),
            born: std::time::Instant::now(),
            initial: initial.into(),
        }
    }
}
#[cfg(any(windows, target_os = "android"))]
fn rotate(s: &Local, next: &str) -> String {
    let mut key = s.access.lock().unwrap();
    *key = Access::new(next);
    key.boot.clone().unwrap()
}
async fn activate(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    #[cfg(windows)]
    let context = s.connection.lock().await.as_ref().filter(|c|c.binding.owner.is_some()).map(|c|c.binding.generation.clone());
    #[cfg(not(windows))]
    let context:Option<String>=None;
    let mut key = s.access.lock().unwrap();
    let boot = key
        .boot
        .as_ref()
        .filter(|_| key.born.elapsed() < Duration::from_secs(90))
        .ok_or_else(signed_out)?;
    verify(&s, &h, boot)?;
    key.boot.take();
    Ok(Json(json!({
        "session":key.ticket,"initial":key.initial,"context":context,
        "platform":std::env::consts::OS
    })))
}
fn check(s: &Local, h: &HeaderMap) -> Outcome<()> {
    verify(s, h, &s.access.lock().unwrap().ticket)
}
fn verify(s: &Local, h: &HeaderMap, key: &str) -> Outcome<()> {
    let origin = format!("http://127.0.0.1:{}", s.port);
    let ticket = h
        .get("x-native-session")
        .is_some_and(|v| bool::from(v.as_bytes().ct_eq(key.as_bytes())));
    if !ticket || h.get("origin").and_then(|s| s.to_str().ok()) != Some(origin.as_str()) {
        return Err(fail(StatusCode::FORBIDDEN, "UNTRUSTED_CALLER"));
    }
    Ok(())
}
fn credential(r: &reqwest::Response, name: &str) -> Outcome<String> {
    r.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .find(|c| {
            c.split_once('=').is_some_and(|(k, v)| {
                k == name
                    && v.len() == 43
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        })
        .map(str::to_owned)
        .ok_or_else(upstream)
}
async fn parse(mut res: reqwest::Response) -> Outcome<Value> {
    let mut b = vec![];
    while let Some(chunk) = res.chunk().await.map_err(|_| upstream())? {
        if b.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(upstream());
        }
        b.extend_from_slice(&chunk)
    }
    serde_json::from_slice(&b).map_err(|_| upstream())
}
fn routing_cookie(headers: &HeaderMap) -> Outcome<String> {
    let Some(value) = headers.get(header::COOKIE) else {
        return Ok(String::new());
    };
    let text = value.to_str().map_err(|_| bad())?;
    for pair in text.split(';') {
        let (name, _) = pair.trim().split_once('=').ok_or_else(bad)?;
        if name.trim().is_empty() || name.trim().to_ascii_lowercase().starts_with("__host-ddh-") {
            return Err(bad());
        }
    }
    Ok(format!("{text}; "))
}
fn combine(routing: &str, credential: &str) -> Outcome<HeaderValue> {
    let mut header = HeaderValue::from_str(&format!("{routing}{credential}")).map_err(|_| bad())?;
    header.set_sensitive(true);
    Ok(header)
}
pub(crate) async fn revoke_cloud_session(
    http: &reqwest::Client,
    entry: &str,
    routing: &str,
    cookie: &str,
) -> Outcome<()> {
    let reply = http
        .post(format!("{entry}/client/logout"))
        .header(header::COOKIE, combine(routing, cookie)?)
        .header("origin", entry)
        .header("x-daydream", "4")
        .send()
        .await
        .map_err(|_| upstream())?;
    if !reply.status().is_success() && reply.status() != StatusCode::UNAUTHORIZED {
        return Err(upstream());
    }
    Ok(())
}
async fn fetch_staged_me(
    c: &Connection,
    session: &str,
    visit: Option<&HeaderValue>,
    privacy: Option<&approval::Session>,
) -> Value {
    let Ok(cookie) = combine(&c.routing, session) else {
        return Value::Null;
    };
    let mut req = c
        .http
        .post(format!("{}/client/rpc", c.entry))
        .timeout(Duration::from_secs(4))
        .header(header::COOKIE, cookie)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&json!({"command":"me","data":{}}));
    if let Some(p) = privacy {
        req = req.header("x-hotel-privacy", p.guard.clone());
    }
    if let Some(v) = visit {
        req = req.header("x-hotel-visit", v.clone());
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => parse(resp).await.unwrap_or(Value::Null),
        _ => Value::Null,
    }
}
async fn connect(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    if lock
        .as_ref()
        .is_some_and(|v| v.session.is_some() || v.pending.is_some() || v.staged.is_some())
    {
        return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
    }
    let c = resolve(&s, v).await?;
    let out = json!({"instance":c.instance,"product":s.product,"modes":c.modes,"legal":c.legal});
    *lock = Some(c);
    Ok(Json(out))
}
async fn resolve(s: &Local, v: Value) -> Outcome<Connection> {
    resolve_with_cache(s, v, None).await
}
#[cfg(not(any(windows, target_os = "android")))]
fn loopback_test_ca(_entry: &str) -> Option<reqwest::Certificate> {
    None
}

#[cfg(any(windows, target_os = "android"))]
fn loopback_test_ca(entry: &str) -> Option<reqwest::Certificate> {
    let parsed = Url::parse(entry).ok()?;
    if parsed.scheme() != "https" || !matches!(parsed.host_str(), Some("127.0.0.1" | "localhost")) {
        return None;
    }
    #[cfg(windows)]
    let path = std::env::var_os("DAYDREAM_LOOPBACK_CA_PEM").map(PathBuf::from)?;
    #[cfg(target_os = "android")]
    let path = {
        let root = crate::android::storage_root().ok()?;
        let root_str = root.to_string_lossy();
        let pkg = if root_str.contains("top.aeoliang.hotel.admin.preview.emulator") {
            "top.aeoliang.hotel.admin.preview.emulator"
        } else if root_str.contains("top.aeoliang.hotel.preview.emulator") {
            "top.aeoliang.hotel.preview.emulator"
        } else {
            return None;
        };
        PathBuf::from(format!(
            "/sdcard/Android/data/{pkg}/files/emulator-test-ca.pem"
        ))
    };
    let pem = std::fs::read(path).ok()?;
    reqwest::Certificate::from_pem(&pem).ok()
}

async fn resolve_with_cache(s: &Local, v: Value, cached: Option<&str>) -> Outcome<Connection> {
    let entry = address(v["entry"].as_str().ok_or_else(bad)?)?;
    let mut headers = HeaderMap::new();
    if let Some(map) = v["headers"].as_object() {
        if map.len() > 16 {
            return Err(bad());
        }
        for (k, value) in map {
            let k = k.to_ascii_lowercase();
            if !(k.starts_with("x-") || k == "cookie")
                || k.starts_with("x-forwarded")
                || k.starts_with("x-identity-")
                || (k.starts_with("x-hotel-") && !product_route(&k, value, &s.product))
                || k.starts_with("x-daydream-")
                || headers.contains_key(&k)
                || matches!(
                    k.as_str(),
                    "x-daydream"
                        | "x-hotel-key"
                        | "x-hotel-visit"
                        | "x-hotel-cloud-receipt"
                        | "x-native-session"
                        | "x-loopback-port"
                )
            {
                return Err(bad());
            }
            let mut value =
                HeaderValue::from_str(value.as_str().filter(|s| s.len() <= 2048).ok_or_else(bad)?)
                    .map_err(|_| bad())?;
            value.set_sensitive(true);
            headers.insert(
                header::HeaderName::from_bytes(k.as_bytes()).map_err(|_| bad())?,
                value,
            );
        }
    }
    let routing = routing_cookie(&headers)?;
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .default_headers(headers);
    if let Some(proxy) = v["proxy"].as_str().filter(|s| !s.is_empty()) {
        let u = Url::parse(proxy).map_err(|_| bad())?;
        if u.scheme() != "https" && !(u.scheme() == "http" && u.host_str() == Some("127.0.0.1")) {
            return Err(bad());
        }
        builder = builder.proxy(reqwest::Proxy::all(u).map_err(|_| bad())?)
    }
    if let Some(ca) = loopback_test_ca(&entry) {
        builder = builder.add_root_certificate(ca);
    }
    let http = builder.build().map_err(|_| bad())?;
    let (info, disconnected) = match http.get(format!("{entry}/client/info")).send().await {
        Ok(response) if response.status().is_success() => (parse(response).await?, false),
        Err(e) if cached.is_some() && (e.is_connect() || e.is_timeout()) => (
            json!({"instance":cached,"product":"traveler","native":true,"modes":[]}),
            true,
        ),
        _ => return Err(upstream()),
    };
    if info["product"] != s.product || info["native"] != true {
        return Err(fail(StatusCode::CONFLICT, "UNSUPPORTED_PRODUCT"));
    }
    let instance = info["instance"]
        .as_str()
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
        .ok_or_else(upstream)?
        .to_string();
    let tunnel = match &info["nativeIdentityTransport"] {
        v if v.is_null() || v == "direct" => false,
        v if v == "tunnel" => true,
        _ => return Err(fail(StatusCode::CONFLICT, "UNKNOWN_IDENTITY_TRANSPORT")),
    };
    let modes = info["modes"]
        .as_array()
        .ok_or_else(upstream)?
        .iter()
        .filter_map(Value::as_str)
        .filter(|m| {
            *m == "external"
                || (*m == "internal" && (!tunnel || cfg!(any(windows, target_os = "android"))))
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if modes.is_empty() && tunnel && !cfg!(any(windows, target_os = "android")) {
        return Err(fail(StatusCode::CONFLICT, "IDENTITY_TRANSPORT_UNAVAILABLE"));
    }
    if modes.is_empty() && !disconnected {
        return Err(fail(StatusCode::CONFLICT, "NO_LOGIN_METHOD"));
    }
    #[cfg(any(windows, target_os = "android"))]
    let binding = profiles::Binding::new(
        profiles::Route {
            entry: entry.clone(),
            headers: match v.get("headers") {
                Some(x) => serde_json::from_value(x.clone()).map_err(|_| bad())?,
                None => Default::default(),
            },
            proxy: v["proxy"].as_str().unwrap_or_default().into(),
        },
        &v,
    )?;
    Ok(Connection {
        legal:info["legal"].clone(),
        disconnected,
        runs: Default::default(),
        network: Default::default(),
        sync_keys: Default::default(),
        #[cfg(any(windows, target_os = "android"))]
        automation: Default::default(),
        #[cfg(any(windows, target_os = "android"))]
        binding,
        #[cfg(windows)]
        surfaces: None,
        tunnel,
        entry,
        routing,
        instance: instance.clone(),
        http,
        pending: None,
        staged: None,
        choices: Default::default(),
        visit: None,
        privacy: None,
        session: None,
        modes,
    })
}
struct Pending {
    #[cfg(any(windows,target_os="android"))]
    tool: Option<automation::login::Candidate>,
    login: approval::Login,
    state: String,
    credential: String,
    expires: tokio::time::Instant,
    channel: Option<BrowserChannel>,
}

struct BrowserChannel {
    authority: String,
    streams: tls_channel::Window,
}
impl BrowserChannel {
    fn new(url: &Url) -> Option<Self> {
        let authority = format!("{}:{}", url.host()?, url.port_or_known_default()?);
        Some(Self {
            authority,
            streams: tls_channel::Window::new(),
        })
    }
    fn accepts(&self, r: &axum::extract::Request) -> bool {
        r.method() == axum::http::Method::CONNECT
            && r.version() == axum::http::Version::HTTP_11
            && r.uri().scheme().is_none()
            && r.uri().path_and_query().is_none()
            && r.uri()
                .authority()
                .is_some_and(|target| target.as_str().eq_ignore_ascii_case(&self.authority))
            && r.headers().get_all(header::HOST).iter().count() == 1
            && r.headers()
                .get(header::HOST)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(self.authority.as_bytes()))
            && ![
                header::ORIGIN,
                header::CONTENT_LENGTH,
                header::TRANSFER_ENCODING,
                header::UPGRADE,
            ]
            .iter()
            .any(|k| r.headers().contains_key(k))
    }
}
// CONNECT is accepted only on the existing application listener. Never use
// the request URI as an outbound URL. The browser terminates TLS with the
// remote identity gateway, even if the account itself needs a forward proxy.
async fn browser_channel(
    State(s): State<Shared>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Outcome<Response> {
    if req.method() != axum::http::Method::CONNECT {
        if req.uri().authority().is_some() {
            return Err(bad());
        }
        return Ok(next.run(req).await);
    }
    let (request, lease) = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        #[cfg(windows)]
        let community=c.binding.community.as_ref().map(|v|v.proxy(c,&req));
        #[cfg(not(windows))]
        let community:Option<Outcome<(reqwest::RequestBuilder,tls_channel::Lease)>>=None;
        if let Some(result)=community {
            result?
        } else if let Some(privacy) = c.privacy.as_ref() {
            privacy.tunnel(c, &req)?
        } else {
            let p = c.pending.as_ref().ok_or_else(signed_out)?;
            let remain = p
                .expires
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(signed_out)?;
            let tunnel = p
                .channel
                .as_ref()
                .filter(|t| t.accepts(&req))
                .ok_or_else(|| fail(StatusCode::FORBIDDEN, "AUTH_TARGET_DENIED"))?;
            let lease = tunnel
                .streams
                .acquire(remain)
                .ok_or_else(|| fail(StatusCode::TOO_MANY_REQUESTS, "AUTH_STREAM_LIMIT"))?;
            let r = c
                .http
                .get(format!("{}/client/identity-tunnel", c.entry))
                .header(header::ORIGIN, &c.entry)
                .header("x-daydream", "4")
                .header(header::COOKIE, combine(&c.routing, &p.credential)?);
            (r, lease)
        }
    };
    let out = tls_channel::open(request).await.ok_or_else(upstream)?;
    tls_channel::relay(lease, hyper::upgrade::on(&mut req), out);
    Ok(StatusCode::OK.into_response())
}

#[cfg(windows)]
fn open_isolated(url: &Url, tunnel: bool, port: u16) -> Outcome<()> {
    open_profile(url,tunnel,port,None)
}
#[cfg(windows)]
fn open_profile(url: &Url, tunnel: bool, port: u16, done:Option<tokio::sync::oneshot::Sender<()>>) -> Outcome<()> {
    let profile = std::env::temp_dir().join(format!("ddh-auth-{}", uuid::Uuid::new_v4()));
    let edge = ["ProgramFiles(x86)", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|v| PathBuf::from(v).join("Microsoft/Edge/Application/msedge.exe"))
        .find(|v| v.is_file())
        .ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"))?;
    let mut cmd = std::process::Command::new(edge);
    cmd.args([
        "--inprivate",
        "--new-window",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
    ])
    .arg(format!("--user-data-dir={}", profile.display()));
    if done.is_some() {
        cmd.arg(format!("--proxy-server=http://127.0.0.1:{port}"))
           .arg("--proxy-bypass-list=<-loopback>")
           .arg("--disable-background-mode")
           .arg("--disable-quic")
           .arg("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1")
           .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
    } else if tunnel {
        cmd.arg(format!("--proxy-server=http://127.0.0.1:{port}"))
            .arg(format!(
                "--proxy-bypass-list=<-loopback>;http://127.0.0.1:{port}"
            ))
            .arg("--disable-quic");
    }
    let mut agent = cmd
        .arg(url.as_str())
        .spawn()
        .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"))?;
    std::thread::spawn(move || {
        // Only the dedicated temporary community profile belongs to this
        // window. End it on logout, replacement or explicit disconnect.
        if let Some(signal)=done.as_ref() {
            loop {
                match agent.try_wait() {
                    Ok(None) if signal.is_closed() => { let _ = agent.kill(); break; }
                    Ok(None) => std::thread::sleep(Duration::from_millis(150)),
                    _=>break,
                }
            }
        }
        let _ = agent.wait();
        if let Some(callback)=done { let _=callback.send(()); }
        if profile.parent() == Some(std::env::temp_dir().as_path())
            && profile
                .file_name()
                .is_some_and(|s| s.to_string_lossy().starts_with("ddh-auth-"))
            && profile
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !m.is_symlink())
        {
            let _ = std::fs::remove_dir_all(profile);
        }
    });
    Ok(())
}

async fn login(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock.as_mut().ok_or_else(bad)?;
    let mode = v["mode"].as_str().unwrap_or("external");
    if !c.modes.iter().any(|m| m == mode) {
        return Err(fail(StatusCode::FORBIDDEN, "AUTH_METHOD_DISABLED"));
    }
    if c.pending.is_some() || c.session.is_some() || c.staged.is_some() {
        return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
    }
    #[cfg(any(windows,target_os="android"))]
    let tool = c.automation.bind_login(v.get("pairing"))?;
    let tunnel = c.tunnel && mode == "internal";
    let mut start = c
        .http
        .post(format!("{}/client/login", c.entry))
        .query(&[("mode", mode)])
        .json(&json!({"legal":v["legal"]}))
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .header("x-loopback-port", s.port);
    #[cfg(any(windows,target_os="android"))]
    if let Some(candidate) = &tool {
        let mut header = HeaderValue::from_str(&candidate.header()).map_err(|_| bad())?;
        header.set_sensitive(true);
        start = start.header("x-hotel-login-tool", header)
    }
    if tunnel {
        start = start.header("x-identity-transport", "tunnel")
    }
    let reply = start.send().await.map_err(|_| upstream())?;
    if !reply.status().is_success() {
        return Err(upstream());
    }
    let pending = credential(&reply, &format!("__Host-ddh-{}-pending", s.product))?;
    let value = parse(reply).await?;
    let url =
        Url::parse(value["authorize"].as_str().ok_or_else(upstream)?).map_err(|_| upstream())?;
    let get = |key: &str| {
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.to_string())
            .unwrap_or_default()
    };
    let gated = value["nativeState"].as_str();
    let state = gated.map(str::to_owned).unwrap_or_else(|| get("state"));
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || state.len() != 43
        || url.fragment().is_some()
        || value["mode"] != mode
        || (value["nativeIdentityTransport"] == "tunnel") != tunnel
        || (mode == "internal" && gated.is_none())
        || (gated.is_some()
            && (url.query().is_some()
                || !url.path().strip_prefix("/_ddh/start/").is_some_and(|id| {
                    id.len() == 43
                        && id
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                })))
        || (gated.is_none()
            && (get("code_challenge_method") != "S256"
                || get("redirect_uri") != format!("http://127.0.0.1:{}/client/callback", s.port)))
    {
        return Err(upstream());
    }
    let channel = if tunnel {
        Some(BrowserChannel::new(&url).ok_or_else(upstream)?)
    } else {
        None
    };
    c.pending = Some(Pending {
        #[cfg(any(windows,target_os="android"))]
        tool,
        login: approval::Login {
            internal: mode == "internal",
            tunnel: mode == "internal" && (tunnel || cfg!(windows)),
            origin: url.origin().ascii_serialization(),
        },
        state,
        credential: pending,
        channel,
        expires: tokio::time::Instant::now() + Duration::from_secs(300),
    });
    #[cfg(windows)]
    if mode == "internal" {
        if let Err(error) = open_isolated(&url, tunnel, s.port) {
            c.pending = None;
            return Err(error);
        }
        return Ok(Json(json!({"opened":true,"mode":mode})));
    }
    #[cfg(target_os = "android")]
    if mode == "internal" {
        if android::login(url.as_str(), s.port, tunnel).is_err() {
            c.pending = None;
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "ISOLATED_LOGIN_REQUIRED",
            ));
        }
        return Ok(Json(json!({"opened":true,"mode":mode})));
    }
    Ok(Json(json!({"authorize":url.as_str(),"mode":mode})))
}
async fn callback(State(s): State<Shared>, RawQuery(raw): RawQuery) -> Outcome<&'static str> {
    let query = raw.filter(|v| v.len() < 8192).ok_or_else(bad)?;
    let params = url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
    let states = params
        .iter()
        .filter(|(k, _)| k == "state")
        .collect::<Vec<_>>();
    let mut lock = s.connection.lock().await;
    let c = lock.as_mut().ok_or_else(bad)?;
    if c.session.is_some()
        || c.staged.is_some()
        || states.len() != 1
        || !c
            .pending
            .as_ref()
            .is_some_and(|p| p.expires > tokio::time::Instant::now() && p.state == states[0].1)
    {
        return Err(signed_out());
    }
    let pending = c.pending.take().unwrap();
    // Retire a cancelled operation at the hotel as well, without forwarding
    // an ambiguous code or allowing any consent from this failed sign-in.
    let mut codes = params.iter().filter(|(k, _)| k == "code");
    let cancelled = params.iter().any(|(k, _)| k == "error")
        || codes.next().is_none_or(|(_, v)| v.is_empty())
        || codes.next().is_some();
    let params = if cancelled {
        vec![states[0].clone()]
    } else {
        params
    };
    let res = c
        .http
        .get(format!("{}/client/callback", c.entry))
        .query(&params)
        .header(header::COOKIE, combine(&c.routing, &pending.credential)?);
    let res = if pending.login.tunnel {
        res.header("x-hotel-privacy-transport", "tunnel")
    } else {
        res
    };
    let res = res.send().await.map_err(|_| upstream())?;
    if res.status() != StatusCode::SEE_OTHER {
        return Err(signed_out());
    }
    if cancelled || res.headers().get(header::LOCATION).is_some_and(|v| v == "/?cancelled") {
        return Err(fail(StatusCode::UNAUTHORIZED, "LOGIN_CANCELLED"));
    }
    // Nothing in the active connection changes until the new cookie is valid.
    let session = credential(&res, &format!("__Host-ddh-{}-session", s.product))?;
    let visit = res
        .headers()
        .get("x-hotel-visit")
        .filter(|v| v.as_bytes().len() == 43 && v.as_bytes().iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        }))
        .cloned()
        .map(|mut v| {
            v.set_sensitive(true);
            v
        });
    let privacy = approval::Session::receive(pending.login, res.headers());
    let me_preview = fetch_staged_me(c, &session, visit.as_ref(), privacy.as_ref()).await;
    #[cfg(any(windows, target_os = "android"))]
    let retention: login_policy::AccountRetention = c.binding.policy.into();
    #[cfg(not(any(windows, target_os = "android")))]
    let retention =
        login_policy::AccountRetention::for_preset(login_policy::LoginPreset::Personal);
    let chosen_preset = choices::parse_preset(me_preview["loginChoices"]["preset"].as_str(), retention);
    let mut cloud_granted = std::collections::BTreeSet::new();
    if let Some(items) = me_preview["loginChoices"]["cloudAllowed"].as_array() {
        for item in items {
            if let Ok(perm) = serde_json::from_value::<login_policy::LoginPermission>(item.clone())
                && perm.authority() == login_policy::PermissionAuthority::Cloud
                && (!perm.studio_only() || s.product == "studio")
            {
                cloud_granted.insert(perm);
            }
        }
    }
    if visit.is_some() && me_preview["loginChoices"]["cloudPrivacy"] == true {
        cloud_granted.insert(login_policy::LoginPermission::CloudPrivacyRead);
    }
    let op_id = uuid::Uuid::new_v4();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let staged_choices = match choices::Choices::stage_handshake(
        op_id,
        &s.product,
        session.clone(),
        chosen_preset,
        retention,
        cloud_granted,
        now_secs,
        120,
    ) {
        Ok(staged) => staged,
        Err(_) => {
            let http = c.http.clone();
            let entry = c.entry.clone();
            let routing = c.routing.clone();
            drop(lock);
            let _ = revoke_cloud_session(&http, &entry, &routing, &session).await;
            return Err(signed_out());
        }
    };
    c.network = Default::default();
    c.staged = Some(StagedLogin {
        operation_id: op_id,
        session,
        visit,
        privacy,
        #[cfg(any(windows, target_os = "android"))]
        tool: pending.tool,
    });
    c.choices = staged_choices;
    choices::begin_staged_confirmation(&s, c, &me_preview);
    Ok("认证已完成。请关闭此页并返回白日梦酒店客户端。")
}
#[cfg(windows)]
async fn focus(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let lock = s.connection.lock().await;
    let c = lock
        .as_ref()
        .filter(|c| c.session.is_some() && s.product == "traveler")
        .ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    let desk = c.surfaces.as_ref().ok_or_else(signed_out)?;
    Ok(Json(
        json!({"shortcut":desktop::take_shortcut(s.port),"focus":desk.poll().into_iter().map(|x|x.to_string()).collect::<Vec<_>>()}),
    ))
}
#[cfg(target_os = "android")]
async fn shortcut_request(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let lock = s.connection.lock().await;
    let c = lock
        .as_ref()
        .filter(|c| c.session.is_some() && s.product == "traveler")
        .ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    let ack = v["ack"].as_str().unwrap_or("");
    if !ack.is_empty() && ack.parse::<uuid::Uuid>().is_err() {
        return Err(bad());
    }
    let queued = android::pending(ack).map_err(|_| upstream())?;
    match queued.split_once(':') {
        Some((request, target)) if request.parse::<uuid::Uuid>().is_ok() => {
            Ok(Json(json!({"request":request,"target":target})))
        }
        _ => Ok(Json(json!({}))),
    }
}
#[cfg(any(windows, target_os = "android"))]
async fn shortcut_file(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let id = v["dream"]
        .as_str()
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
        .ok_or_else(bad)?;
    let (title, target) = {
        let lock = s.connection.lock().await;
        let c = lock
            .as_ref()
            .filter(|_| s.product == "traveler")
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        #[cfg(windows)]
        let desk = c.surfaces.as_ref().ok_or_else(signed_out)?;
        #[cfg(target_os = "android")]
        let traveler = c.binding.owner.as_ref().ok_or_else(signed_out)?;
        let cookie = c.session.as_ref().ok_or_else(signed_out)?;
        let reply = c
            .http
            .post(format!("{}/client/rpc", c.entry))
            .header(header::COOKIE, combine(&c.routing, cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .json(&json!({"command":"catalog","data":{}}))
            .send()
            .await
            .map_err(|_| upstream())?;
        if !reply.status().is_success() {
            return Err(upstream());
        }
        let catalog = parse(reply).await?;
        let title = catalog
            .as_array()
            .ok_or_else(upstream)?
            .iter()
            .find(|x| x["id"] == id.to_string())
            .and_then(|x| x["title"].as_str())
            .ok_or_else(bad)?
            .to_owned();
        #[cfg(windows)]
        let target = desk.target(id);
        #[cfg(target_os = "android")]
        let target = {
            use ring::digest::{SHA256, digest};
            let key = json!([c.instance, traveler]).to_string();
            let hash: String = digest(&SHA256, key.as_bytes())
                .as_ref()
                .iter()
                .map(|n| format!("{n:02x}"))
                .collect();
            format!("{id}.{hash}")
        };
        (title, target)
    };
    #[cfg(target_os = "android")]
    let created = tokio::task::spawn_blocking(move || android::pin(&title, &target))
        .await
        .map_err(|_| upstream())?
        .map_err(|_| fail(StatusCode::CONFLICT, "SHORTCUT_UNAVAILABLE"))?;
    #[cfg(windows)]
    let created = tokio::task::spawn_blocking(move || shortcut::create(title, target))
        .await
        .map_err(|_| upstream())?
        .map_err(|_| fail(StatusCode::CONFLICT, "SHORTCUT_FAILED"))?;
    Ok(Json(json!({"created":created})))
}
fn with_connection(offline: bool, mut response: Response) -> Response {
    if offline {
        response
            .headers_mut()
            .insert("x-hotel-offline", HeaderValue::from_static("1"));
    }
    response
}
fn probe_request(c: &Connection, cookie: &str, probe: &Value) -> Outcome<reqwest::RequestBuilder> {
    Ok(c.http
        .post(format!("{}/client/rpc", c.entry))
        .header(header::COOKIE, combine(&c.routing, cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&json!({"command":"check","data":probe})))
}
// A policy 403 can mean either the device or the whole program was
// disabled. Only keep a run when the hotel still accepts its exact package.
// This repeats a read-only base check, never the denied operation.
async fn only_capture_refused(
    c: &Connection, cookie: &str, status: StatusCode, check: &Value, failure: &Value,
) -> bool {
    if status != StatusCode::FORBIDDEN
        || !matches!(failure["error"].as_str(),
            Some("CAPABILITY_DISABLED" | "POLICY_DENIED" | "APPROVAL_REQUIRED"))
    {
        return false;
    }
    let Some(base) = c.runs.revoke_capture(check) else {
        return false;
    };
    let Ok(request) = probe_request(c, cookie, &base) else {
        return false;
    };
    let Ok(reply) = request.timeout(Duration::from_secs(4)).send().await else {
        return false;
    };
    if !reply.status().is_success() {
        return false;
    }
    let Ok(mut checked) = parse(reply).await else {
        return false;
    };
    matches!(checked["state"].as_str(), Some("CURRENT" | "UPDATE_AVAILABLE"))
        && checked["epoch"] == base["epoch"]
        && c.runs.accepted("check", &base, &mut checked).await.is_ok()
}
#[cfg(any(windows, target_os = "android"))]
async fn invalidate_legal_login(c: &Connection, response: reqwest::Response) -> Outcome<()> {
    if let Ok(reason) = parse(response).await
        && reason["error"] == "LEGAL_LOGIN_REQUIRED"
        && let Some(cookie) = c.session.as_deref()
    {
        profiles::offline::withdrawn(&c.binding, cookie, None).await?;
    }
    Ok(())
}
#[cfg(any(windows, target_os = "android"))]
async fn revalidate(c: &Connection, cookie: &str) -> Outcome<()> {
    for probe in profiles::offline::probes(&c.binding).await? {
        let response = probe_request(c, cookie, &probe)?
            .send()
            .await
            .map_err(|_| upstream())?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            if invalidate_legal_login(c, response).await.is_err() {
                // Preserve the unauthorized status so the caller also drops the login.
                return Err(fail(StatusCode::UNAUTHORIZED, "LOCAL_STORAGE_UNAVAILABLE"));
            }
            return Err(signed_out());
        }
        if status.is_success() {
            let reply = parse(response).await?;
            profiles::offline::refresh(&c.binding, &probe, &reply).await?;
        } else if matches!(status.as_u16(), 400 | 403 | 404 | 409 | 410) {
            profiles::offline::denied(&c.binding, &probe).await?;
            c.runs.forget(&probe["dream"]);
        } else {
            return Err(upstream());
        }
    }
    Ok(())
}
async fn call(State(s): State<Shared>, h: HeaderMap, Json(body): Json<Value>) -> Outcome<Response> {
    check(&s, &h)?;
    if body["command"]=="pushListen" || body["command"]=="watchEditions" {return Err(bad())}
    #[cfg(any(windows, target_os = "android"))]
    if body["command"]=="versionChannel" && s.product=="traveler" {
        let lock=s.connection.lock().await;
        let c=lock.as_ref().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if c.session.is_none() {
            return Err(signed_out());
        }
        // An offline profile still owns its local capability and data.
        if c.disconnected {
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "OFFLINE"));
        }
        drop(lock);
        return editions::issue(s,h,body["data"]["bindings"].clone())
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product=="traveler"
        && let Some(cmd @ ("localVault" | "lockVault" | "setLocalVault"))=body["command"].as_str()
    {
        return locker::control(&s,&h,cmd,&body["data"]).await;
    }
    if s.product == "traveler" && body["command"] == "netIO" {
        return network::dispatch(&s,&h,&body["data"]).await;
    }
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    if c.session.is_none() {
        return Err(signed_out());
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] != "me" || c.binding.owner.is_some() {
        c.binding.verify(&h)?;
    }
    #[cfg(any(windows, target_os = "android"))]
    let permission = if s.product == "traveler"
        && body["command"] == "local"
        && matches!(body["data"]["method"].as_str(), Some("invoke" | "resource"))
        && let Some(scope) = c
            .runs
            .disclosure(&body["data"])
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?
    {
        if c.choices.allows_private() {
            Some((scope, false))
        } else {
            let store = c.binding.vault().ok_or_else(signed_out)?;
            drop(lock);
            let decision = profiles::offline::confirm(store, scope.clone()).await?;
            lock = s.connection.lock().await;
            check(&s, &h)?;
            let current = lock.as_mut().ok_or_else(signed_out)?;
            current.binding.verify(&h)?;
            if current
                .runs
                .disclosure(&body["data"])
                .map_err(|_| signed_out())?
                .as_ref()
                != Some(&scope)
            {
                return Err(signed_out());
            }
            if decision == 3 {
                current
                    .binding
                    .vault()
                    .ok_or_else(signed_out)?
                    .remember_read(&scope)
                    .map_err(|e| fail(StatusCode::CONFLICT, e))?;
            }
            Some((scope, decision == 2))
        }
    } else {
        None
    };
    #[cfg(not(any(windows, target_os = "android")))]
    let permission = None;
    #[cfg(any(windows, target_os = "android"))]
    let guard = if s.product=="traveler" && body["command"]=="local" {
        let mut g=locker::Pending::prepare(lock.as_mut().ok_or_else(signed_out)?,s.port,&body["data"])?;
        if let Some(pending)=g.as_mut(){
            drop(lock);
            pending.approve().await?;
            lock=s.connection.lock().await;
            check(&s,&h)?;
            lock.as_ref().ok_or_else(signed_out)?.binding.verify(&h)?;
        }
        g
    }else{None};
    let c = lock.as_mut().ok_or_else(signed_out)?;
    let cookie = c.session.as_ref().ok_or_else(signed_out)?;
    if matches!(
        body["command"].as_str(),
        Some("closeLoginChoice" | "forgetLocalPrivacy" | "forgetPrivacy")
    ) {
        return Err(fail(StatusCode::FORBIDDEN, "HIGHER_PRIVILEGE_REQUIRED"));
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] == "manageLocalPermissions" {
        let owner = connection_owner(c).ok_or_else(signed_out)?.to_owned();
        let instance = c.instance.clone();
        let focus_object = body["data"]["object"].as_str().map(str::to_owned);
        let active_local = c.choices.active_local_permissions();
        let preset = c.choices.staged_preset();
        let local_preferences: Vec<choices::LocalManagePreferenceItem> = if s.product == "traveler"
            && let Some(v) = c.binding.vault()
            && let Ok(Value::Array(items)) = v.manage_read("localPrivacyPreferences", &Value::Null)
        {
            items
                .into_iter()
                .filter_map(|item| {
                    let object = item["object"].as_str()?.to_owned();
                    let dream = item["dream"].as_str().unwrap_or_default().to_owned();
                    let resource = item["resource"].as_str().unwrap_or_default().to_owned();
                    let label = item["label"]
                        .as_str()
                        .unwrap_or(&resource)
                        .to_owned();
                    let purpose = item["declaration"]["purpose"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    let contents = item["declaration"]["contents"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(choices::LocalManagePreferenceItem {
                        object,
                        dream,
                        resource,
                        label,
                        purpose,
                        contents,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let req = choices::LocalManageRequest {
            summary: format!(
                "白日梦酒店（{}）· 独立本机权限与隐私管理\n仅限本次登录；撤销后立即生效并中止无其他授权的在途采集、联网或后台任务。",
                s.product
            ),
            preset,
            active_local,
            local_preferences,
            focus_object,
        };
        drop(lock);
        let decision = tokio::task::spawn_blocking(move || choices::ask_manage(&req))
            .await
            .unwrap_or(None);
        let Some(decision) = decision else {
            return Ok(Json(json!({"managed":true,"changed":false,"revoked":[],"clearedLocal":[]})).into_response());
        };
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if c.instance != instance || connection_owner(c) != Some(owner.as_str()) {
            return Err(signed_out());
        }
        let mut revoked = Vec::new();
        for scope in decision.revoke_permissions {
            let valid_local = matches!(scope.as_str(), "localPrivacy" | "device")
                || login_policy::LoginPermission::from_wire_name(&scope)
                    .is_ok_and(|p| p.authority() == login_policy::PermissionAuthority::Local);
            if !valid_local {
                continue;
            }
            if c.choices.close(&scope) {
                revoked.push(scope.clone());
                match scope.as_str() {
                    "device" => {
                        c.network.withdraw(None);
                        #[cfg(windows)]
                        {
                            let apps: Vec<String> =
                                c.automation.jobs_keys();
                            for app in apps {
                                automation::background::retire(
                                    &mut c.automation,
                                    &c.runs,
                                    c.surfaces.as_mut(),
                                    &app,
                                );
                            }
                        }
                    }
                    "backgroundRun" => {
                        #[cfg(windows)]
                        {
                            let apps: Vec<String> = c.automation.jobs_keys();
                            for app in apps {
                                automation::background::retire(
                                    &mut c.automation,
                                    &c.runs,
                                    c.surfaces.as_mut(),
                                    &app,
                                );
                            }
                        }
                    }
                    "lanAndLocalhost" => {
                        c.network
                            .withdraw_permission(login_policy::LoginPermission::LanAndLocalhost);
                    }
                    "plaintextNetwork" => {
                        c.network
                            .withdraw_permission(login_policy::LoginPermission::PlaintextNetwork);
                    }
                    "outboundNetwork" => {
                        c.network
                            .withdraw_permission(login_policy::LoginPermission::OutboundNetwork);
                    }
                    _ => {}
                }
            }
        }
        let mut cleared_local = Vec::new();
        if s.product == "traveler"
            && !decision.forget_local_objects.is_empty()
            && let Some(v) = c.binding.vault()
        {
            for obj in decision.forget_local_objects {
                if let Ok(res) = v.manage_read("forgetLocalPrivacy", &json!({"object": obj}))
                    && res["cleared"] == true
                {
                    cleared_local.push(obj);
                }
            }
        }
        let changed = !revoked.is_empty() || !cleared_local.is_empty();
        return Ok(Json(json!({
            "managed": true,
            "changed": changed,
            "revoked": revoked,
            "clearedLocal": cleared_local,
        }))
        .into_response());
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && body["command"] == "localPrivacyPreferences" {
        let v = c
            .binding
            .vault()
            .ok_or_else(|| fail(StatusCode::CONFLICT, "LOCAL_STORAGE_UNAVAILABLE"))?;
        return Ok(Json(
            v.manage_read("localPrivacyPreferences", &body["data"])
                .map_err(|e| fail(StatusCode::CONFLICT, e))?,
        )
        .into_response());
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && body["command"] == "syncCachedRead" {
        let dream = body["data"]["dream"]
            .as_str()
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
            .ok_or_else(bad)?
            .to_string();
        let resource = body["data"]["resource"].as_str().ok_or_else(bad)?;
        let local_digest = body["data"]["localDigest"].as_str().ok_or_else(bad)?;
        let run_id = body["data"]["run"].as_str();
        let owner = connection_owner(c).ok_or_else(signed_out)?.to_owned();
        if let Some(vault) = c.binding.vault()
            && let Ok(Some(saved)) = vault.load_sync_packets(&dream)
            && let Some(objects) = saved["objects"].as_array()
        {
            c.sync_keys
                .store_pulled_objects(&c.instance, &owner, &dream, objects);
        }
        let once_key = if let Some(sk) = body["data"].get("syncKey").filter(|v| v.is_object()) {
            let ver = sk["version"].as_u64().filter(|&v| v > 0).ok_or_else(bad)?;
            let key_b64 = sk["keyB64"].as_str().ok_or_else(bad)?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(key_b64)
                .map_err(|_| bad())?;
            if decoded.len() != 32 {
                return Err(bad());
            }
            let mut raw = zeroize::Zeroizing::new([0u8; 32]);
            raw.copy_from_slice(&decoded);
            Some((ver, raw))
        } else {
            None
        };
        let opened = c
            .sync_keys
            .open_cached_object(
                &c.instance,
                &owner,
                &dream,
                resource,
                local_digest,
                run_id,
                once_key,
            )
            .map_err(|code| fail(StatusCode::CONFLICT, code))?;
        return Ok(with_connection(c.disconnected, Json(opened).into_response()));
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler"
        && matches!(
            body["command"].as_str(),
            Some("offlineStatus" | "removeDownload" | "clearCloudSnapshot")
        )
    {
        let cmd = body["command"].as_str().ok_or_else(bad)?.to_string();
        let data = body["data"].clone();
        let out = profiles::offline::dispatch(&c.binding, &cmd, data).await?;
        return Ok(Json(out).into_response());
    }
    if body["command"]=="peer" && s.product=="traveler" {
        let request=&body["data"];
        let reject=|e|fail(StatusCode::FORBIDDEN,e);
        let check=c.runs.peer_probe(request).map_err(reject)?;
        let answer=if let Some(binding)=&check{
            if c.disconnected{return Err(reject("OFFLINE"))}
            let response=probe_request(c,cookie,binding)?.timeout(Duration::from_secs(5))
                .send().await.map_err(|_|upstream())?;
            let status=response.status();
            let result=parse(response).await?;
            if !status.is_success(){return Ok((status,Json(result)).into_response())}
            result
        }else{Value::Null};
        return Ok(Json(c.runs.peer_call(request,check,answer).await.map_err(reject)?).into_response())
    }
    if body["command"] == "local" && s.product == "traveler" {
        if let Some(check) = c
            .runs
            .probe(&body["data"])
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?
        {
            let remote = if c.disconnected {
                None
            } else {
                match probe_request(c, cookie, &check)?.send().await {
                    Ok(r) => Some(r),
                    #[cfg(any(windows, target_os = "android"))]
                    Err(e) if (e.is_connect() || e.is_timeout()) && c.binding.can_disconnect() => {
                        None
                    }
                    Err(_) => return Err(upstream()),
                }
            };
            #[cfg(any(windows, target_os = "android"))]
            if remote.is_none() {
                c.disconnected = true;
                c.sync_keys.discard_all();
                let mut local =
                    profiles::offline::dispatch(&c.binding, "check", check.clone()).await?;
                c.runs
                    .accepted("check", &check, &mut local)
                    .await
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
                let answer = locker::execute(c,body["data"].clone(),permission,guard).await?;
                return Ok(with_connection(true, Json(answer).into_response()));
            }
            let response = remote.ok_or_else(upstream)?;
            let status = response.status();
            if status == StatusCode::UNAUTHORIZED {
                #[cfg(any(windows, target_os = "android"))]
                let cleanup = invalidate_legal_login(c, response).await;
                #[cfg(any(windows, target_os = "android"))]
                c.binding.expire(&s.product).await?;
                c.sync_keys.discard_all();
                *lock = None;
                #[cfg(any(windows, target_os = "android"))]
                cleanup?;
                return Err(signed_out());
            }
            if status.is_redirection() {
                return Err(upstream());
            }
            let mut answer = parse(response).await?;
            if !status.is_success() {
                if status.is_client_error()
                    && !only_capture_refused(c, cookie, status, &check, &answer).await
                {
                    #[cfg(any(windows, target_os = "android"))]
                    profiles::offline::denied(&c.binding, &check).await?;
                    c.runs.forget(&check["dream"])
                }
                return Ok((status, Json(answer)).into_response());
            }
            #[cfg(any(windows, target_os = "android"))]
            profiles::offline::refresh(&c.binding, &check, &answer).await?;
            c.runs
                .accepted("check", &check, &mut answer)
                .await
                .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
        }
        #[cfg(any(windows, target_os = "android"))]
        let answer = locker::execute(c,body["data"].clone(),permission,guard).await?;
        #[cfg(not(any(windows, target_os = "android")))]
        let answer = c
            .runs
            .call_approved(body["data"].clone(), permission)
            .await
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
        #[cfg(windows)]
        let answer={
            let mut checked=answer;
            automation::media::effect(c,&body["data"],&mut checked).await?;
            checked
        };
        return Ok(Json(answer).into_response());
    }
    #[cfg(windows)]
    let admitted =
        if body["command"] == "open" && s.product == "traveler" && body["data"]["download"] != true
        {
            let app = body["data"]["dream"]
                .as_str()
                .and_then(|v| v.parse::<uuid::Uuid>().ok())
                .ok_or_else(bad)?;
            let surfaces = c.surfaces.as_mut().ok_or_else(signed_out)?;
            match surfaces.reserve(app).map_err(|_| upstream())? {
                shortcut::Reservation::OtherProcess => {
                    return Err(fail(StatusCode::CONFLICT, "ALREADY_RUNNING"));
                }
                guard => Some(guard),
            }
        } else {
            None
        };
    #[cfg(windows)]
    if body["command"] == "close"
        && let Some(app) = body["data"]["dream"]
            .as_str()
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
        && let Some(surfaces) = c.surfaces.as_mut()
    {
        if c.automation.jobs.contains(&app.to_string()) {
            c.automation.jobs.close_view(&app.to_string(),true);
            c.runs.detach_hosted(&app.to_string());
            return Ok(Json(json!({"background":true})).into_response());
        }
        surfaces.close(app);
        c.automation.deck.stop(&app.to_string());
    }
    let cmd = body["command"].as_str().ok_or_else(bad)?;
    #[cfg(any(windows, target_os = "android"))]
    let initial_verification = c.binding.owner.is_none();
    if body["data"].get("pairedReader").is_some() {
        return Err(fail(StatusCode::FORBIDDEN,"AUTOMATION_DENIED"));
    }
    #[cfg(any(windows, target_os = "android"))]
    let snapshot = s.product == "traveler" && cmd == "records"
        && body["data"]["operation"]["kind"] == "cacheGet";
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && cmd == "records" {
        let q = &body["data"];
        let kind = &q["operation"]["kind"];
        if kind == "cacheClear" || (snapshot && c.disconnected) {
            let value = profiles::offline::record_cache::read(&c.binding, q.clone(), None).await?;
            return Ok(with_connection(c.disconnected, Json(value).into_response()));
        }
        if kind == "commit" {
            // A write with an unknown outcome must not leave a stale snapshot.
            profiles::offline::record_cache::invalidate(&c.binding, q).await?;
        }
    }
    let reconnect = cmd == "me" && body["data"]["reconnect"] == true;
    let mut request = c.http.post(format!("{}/client/rpc", c.entry));
    if let Some(session) = &c.privacy {
        request = request.header("x-hotel-privacy", session.guard.clone());
    }
    if let Some(proof) = &c.visit {
        request = request.header("x-hotel-visit", proof.clone());
    }
    let reply = if c.disconnected && !reconnect {
        None
    } else {
        match request
            .header(header::COOKIE, combine(&c.routing, cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .json(&body)
            .send()
            .await
        {
            Ok(reply) => Some(reply),
            #[cfg(any(windows, target_os = "android"))]
            Err(e)
                if s.product == "traveler"
                    && !reconnect
                    && (snapshot || matches!(cmd, "check" | "me" | "open" | "catalog"))
                    && (e.is_connect() || e.is_timeout())
                    && c.binding.can_disconnect() =>
            {
                c.disconnected = true;
                c.sync_keys.discard_all();
                if snapshot {
                    let cached = profiles::offline::record_cache::read(&c.binding, body["data"].clone(), None).await?;
                    return Ok(with_connection(true, Json(cached).into_response()));
                }
                None
            }
            Err(_) => return Err(upstream()),
        }
    };
    let status = reply
        .as_ref()
        .map_or(StatusCode::OK, reqwest::Response::status);
    if status == StatusCode::UNAUTHORIZED {
        #[cfg(any(windows, target_os = "android"))]
        let cleanup = if s.product == "traveler" {
            invalidate_legal_login(c, reply.ok_or_else(upstream)?).await
        } else {
            Ok(())
        };
        #[cfg(any(windows, target_os = "android"))]
        c.binding.expire(&s.product).await?;
        c.sync_keys.discard_all();
        *lock = None;
        #[cfg(any(windows, target_os = "android"))]
        cleanup?;
        return Err(signed_out());
    }
    if status.is_redirection() {
        return Err(upstream());
    }
    let from_server = reply.is_some();
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && from_server
        && ((cmd == "records" && (!status.is_success() || body["data"]["operation"]["kind"] == "kvGet"))
            || (cmd == "revoke" && body["data"]["cap"] == "read")) {
        profiles::offline::record_cache::invalidate(&c.binding, &body["data"]).await?;
    }
    let mut value = match reply {
        Some(reply) => parse(reply).await?,
        #[cfg(any(windows, target_os = "android"))]
        None => profiles::offline::dispatch(&c.binding, cmd, body["data"].clone()).await?,
        #[cfg(not(any(windows, target_os = "android")))]
        None => return Err(upstream()),
    };
    if s.product == "traveler" {
        #[cfg(any(windows, target_os = "android"))]
        if from_server && status.is_success() {
            if snapshot {
                value = profiles::offline::record_cache::read(&c.binding, body["data"].clone(), Some(value)).await?;
            }
            if cmd == "open" && let Some(vault) = c.binding.vault() {
                vault.review_open(&body["data"], &value)
                    .map_err(|e| fail(StatusCode::CONFLICT, e))?;
            }
            if cmd == "open" && body["data"]["download"] == true {
                let summary =
                    profiles::offline::download(&c.binding, body["data"].clone(), value).await?;
                return Ok(Json(summary).into_response());
            }
            if cmd == "check"
                && body["data"]["validationOnly"] == true
                && (body["data"].get("locationProbe").is_some()
                    || body["data"].get("captureProbe").is_some()
                    || body["data"].get("clipboardProbe").is_some())
                && let Some(result) = value["result"].as_object_mut()
            {
                // The hotel reports policy. Only the verified native login can
                // waive the matching per-capability prompt. A system grant is separate.
                let mut revoked_clipboard = false;
                let allowed_by_login = if let Some(cap) = body["data"].get("captureProbe") {
                    let dev = cap["device"].as_str().unwrap_or_default();
                    let bg = cap["background"] == true;
                    c.choices.allows_capture(dev, bg)
                } else if let Some(loc) = body["data"].get("locationProbe") {
                    let continuous = loc["continuous"] == true
                        || loc["background"] == true
                        || matches!(loc["mode"].as_str(), Some("continuous" | "watch"));
                    c.choices.allows_location(continuous)
                } else if let Some(clip) = body["data"].get("clipboardProbe") {
                    let perm = match clip["direction"].as_str() {
                        Some("write") => Some(login_policy::LoginPermission::ClipboardWrite),
                        Some("read") => Some(login_policy::LoginPermission::ClipboardRead),
                        _ => None,
                    };
                    if let Some(p) = perm {
                        revoked_clipboard = c.choices.is_local_denied(p);
                        c.choices.allows_local_permission(p)
                    } else {
                        false
                    }
                } else {
                    false
                };
                if revoked_clipboard {
                    result.insert("allowed".into(), Value::Bool(false));
                }
                let automatic = c.binding.owner.is_some()
                    && !c.disconnected
                    && allowed_by_login
                    && result.get("allowed") == Some(&Value::Bool(true));
                result.insert("automaticDevice".into(), Value::Bool(automatic));
            }
            if matches!(cmd, "open" | "check") {
                profiles::offline::refresh(&c.binding, &body["data"], &value).await?;
            }
        }
        if status.is_success() {
            #[cfg(windows)]
            if cmd == "backgroundSettings" && body["data"]["op"] == "block" && let Some(app) = body["data"]["dream"].as_str(){
                automation::background::retire(&mut c.automation,&c.runs,c.surfaces.as_mut(),app);
            }
            #[cfg(windows)]
            let resumed = if cmd == "open"
                && let Some(app) = body["data"]["dream"].as_str()
                && (c.automation.deck.contains(app) || c.automation.jobs.contains(app))
            {
                c.automation.jobs.close_view(app,false);
                let ok = c.runs.resume_playing(&body["data"], &mut value);
                if !ok {
                    c.automation.deck.stop(app);
                    c.automation.jobs.stop(&c.runs,app);
                }
                ok
            } else {
                false
            };
            #[cfg(not(windows))]
            let resumed = false;
            if !resumed {
                c.runs
                    .accepted(cmd, &body["data"], &mut value)
                    .await
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
            }
            if from_server
                && cmd == "revoke"
                && (body["data"]["cap"] == "read" || device_runtime::closes_run(&body["data"]["cap"]))
                && let Some(dream) = body["data"]["dream"].as_str()
            {
                let owner = connection_owner(c).map(str::to_owned);
                c.sync_keys.discard_dream(&c.instance, owner.as_deref(), dream);
            }
            #[cfg(any(windows, target_os = "android"))]
            if from_server && cmd == "revoke" && device_runtime::closes_run(&body["data"]["cap"]) {
                let app = body["data"]["dream"].as_str()
                    .and_then(|s| s.parse::<uuid::Uuid>().ok()).ok_or_else(bad)?;
                c.network.withdraw(Some(app));
                #[cfg(windows)]
                {
                    c.automation.deck.stop(&app.to_string());
                    c.automation.jobs.stop(&c.runs,&app.to_string());
                    if let Some(surfaces) = c.surfaces.as_mut() {
                        surfaces.close(app);
                    }
                }
                // Stop the live execution above before attempting disk cleanup.
                profiles::offline::denied(&c.binding, &json!({"dream":app.to_string()})).await?;
            }
            #[cfg(any(windows, target_os = "android"))]
            if from_server && cmd == "legalWithdraw" {
                let scope = body["data"].get("dream");
                let app = scope
                    .map(|id| id.as_str().and_then(|s| s.parse::<uuid::Uuid>().ok()).ok_or_else(bad))
                    .transpose()?;
                c.network.withdraw(app);
                let dream = app.map(|id| id.to_string());
                if let Some(id) = dream.as_deref() {
                    let owner = connection_owner(c).map(str::to_owned);
                    c.sync_keys.discard_dream(&c.instance, owner.as_deref(), id);
                }
                let tools = dream.as_deref().map(|id| c.automation.withdraw(id)).transpose();
                #[cfg(windows)]
                if let Some(id) = app {
                    c.automation.deck.stop(&id.to_string());
                    c.automation.jobs.stop(&c.runs,&id.to_string());
                    if let Some(surfaces) = c.surfaces.as_mut() {
                        surfaces.close(id);
                    }
                }
                if app.is_none() {
                    c.automation = Default::default();
                    c.choices = Default::default();
                    c.sync_keys.discard_all();
                    c.privacy = None;
                    c.visit = None;
                    #[cfg(windows)]
                    { c.surfaces = None; }
                }
                let cleanup = profiles::offline::withdrawn(&c.binding, cookie, dream).await;
                if scope.is_none() {
                    c.binding.expire(&s.product).await?;
                }
                if reminders::clear(c, scope).await.is_err() {
                    value["reminders"] = json!("SYSTEM_CLEANUP_REQUIRED");
                }
                cleanup?;
                tools?;
            }
        } else if matches!(cmd, "check" | "open") && status.is_client_error()
            && !(cmd == "check"
                && only_capture_refused(c, cookie, status, &body["data"], &value).await)
        {
            #[cfg(any(windows, target_os = "android"))]
            profiles::offline::denied(&c.binding, &body["data"]).await?;
            c.runs.forget(&body["data"]["dream"]);
        }
    }
    // Commit only after decoding an accepted response. On failure or
    // cancellation the pending handle drops with this request.
    #[cfg(windows)]
    if let Some(guard) = admitted
        && status.is_success()
        && let Some(surfaces) = c.surfaces.as_mut()
    {
        surfaces.commit(guard);
    }
    if body["command"] == "me"
        && status.is_success()
        && (value["instance"] != c.instance || value["product"] != s.product)
    {
        #[cfg(any(windows, target_os = "android"))]
        c.binding.expire(&s.product).await?;
        c.sync_keys.discard_all();
        *lock = None;
        return Err(signed_out());
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] == "me"
        && status.is_success()
        && let Err(e) = c
            .binding
            .identify(&s.product, &c.instance, cookie, &mut value)
            .await
    {
        // A callback selecting the wrong traveler cannot claim the saved profile.
        let _ = profiles::release(c, &s.product, false).await;
        c.sync_keys.discard_all();
        *lock = None;
        return Err(e);
    }
    #[cfg(windows)]
    if s.product == "traveler" && body["command"] == "me" && status.is_success() {
        let user = value["id"]
            .as_str()
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
            .ok_or_else(upstream)?;
        if c.surfaces
            .as_ref()
            .is_none_or(|v| !v.matches(&c.instance, user))
        {
            c.surfaces = Some(shortcut::Surfaces::new(&c.instance, user));
        }
    }
    if status.is_success() {
        if body["command"] == "me" {
            if from_server {
                #[cfg(any(windows, target_os = "android"))]
                if s.product == "traveler"
                    && (c.disconnected || initial_verification)
                    && let Err(e) = revalidate(c, cookie).await
                {
                    if e.0 == StatusCode::UNAUTHORIZED {
                        c.binding.expire(&s.product).await?;
                        c.sync_keys.discard_all();
                        *lock = None;
                    }
                    return Err(e);
                }
                c.disconnected = false;
            }
            #[cfg(any(windows, target_os = "android"))]
            if s.product == "traveler"
                && let Some(vault) = c.binding.vault()
            {
                c.runs.bind(Arc::new(vault));
            }
            #[cfg(any(windows, target_os = "android"))]
            if initial_verification && s.product == "traveler" {
                c.automation.restore(&c.binding,cookie);
            }
            value["disconnected"] = json!(c.disconnected);
            choices::confirm(&s, c, &mut value);
        }
    }
    if from_server && status.is_success() {
        if s.product == "traveler" {
            #[cfg(any(windows,target_os="android"))]
            if cmd=="revoke" && body["data"]["cap"]=="open"
                && reminders::clear(c,Some(&body["data"]["dream"])).await.is_err() {
                value["reminders"]=json!("SYSTEM_CLEANUP_REQUIRED");
            }
            let owner = connection_owner(c).map(str::to_owned);
            c.sync_keys.observe_rpc(
                &c.instance,
                owner.as_deref(),
                cmd,
                &body["data"],
                &value,
            );
            #[cfg(any(windows, target_os = "android"))]
            if cmd == "syncPull"
                && let (Some(u), Some(dream), Some(vault)) = (
                    owner.as_deref(),
                    body["data"]["dream"].as_str(),
                    c.binding.vault(),
                )
            {
                let snapshot = c.sync_keys.export_dream_packets(&c.instance, u, dream);
                let _ = vault.save_sync_packets(dream, snapshot);
            }
            #[cfg(any(windows, target_os = "android"))]
            if matches!(cmd, "revoke" | "legalWithdraw")
                && let (Some(dream), Some(vault)) = (
                    body["data"]["dream"].as_str(),
                    c.binding.vault(),
                )
            {
                let _ = vault.forget_sync_packets(dream);
            }
        }
        approval::present(c, s.port, cmd, &body["data"], &mut value).await?;
    }
    Ok(with_connection(
        c.disconnected,
        (status, Json(value)).into_response(),
    ))
}
async fn logout(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    #[cfg(any(windows, target_os = "android"))]
    {
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let mut revoked = true;
        if let Some(c) = lock.as_mut() {
            if c.binding.owner.is_some() {
                c.binding.verify(&h)?
            }
            if s.product=="traveler" && c.binding.owner.is_some() {
                // Logout must still revoke the authenticated session even if
                // the OS has already removed access to its notification store.
                if reminders::clear(c,None).await.is_err(){eprintln!("system reminder cleanup unavailable")}
            }
            revoked = profiles::release(c, &s.product, true).await?;
            c.sync_keys.discard_all();
        }
        let boot = lock
            .as_ref()
            .filter(|c| c.binding.owner.is_some())
            .map(|_| rotate(&s, "new"));
        *lock = None;
        Ok(Json(json!({"ok":true,"revoked":revoked,"boot":boot})))
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        if let Some(mut c) = s.connection.lock().await.take() {
            c.sync_keys.discard_all();
            if let Some(cookie) = c
                .session
                .or_else(|| c.staged.map(|v| v.session))
                .or_else(|| c.pending.map(|v| v.credential))
            {
                let _ = revoke_cloud_session(&c.http, &c.entry, &c.routing, &cookie).await;
            }
        }
        Ok(Json(json!({"ok":true})))
    }
}
pub async fn launch(
    root: PathBuf,
    product: String,
) -> std::io::Result<(String, impl Future<Output = std::io::Result<()>>)> {
    let (url,_,server)=listener(root,product).await?;
    Ok((url,server))
}
async fn listener(root: PathBuf,product:String)->std::io::Result<(String,Shared,impl Future<Output = std::io::Result<()>>)> {
    let index = std::fs::read_to_string(root.join("index.html"))?;
    if !matches!(product.as_str(), "traveler" | "studio" | "admin")
        || !index.contains(&format!("data-product=\"{product}\""))
    {
        return Err(std::io::Error::other("Invalid client bundle"));
    }
    let access = Access::new("restore");
    let ticket = access.boot.as_deref().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}/#native={ticket}");
    let state = Arc::new(Local {
        port,
        product,
        access: std::sync::Mutex::new(access),
        connection: Mutex::new(None),
    });
    let router = Router::new();
    #[cfg(windows)]
    let router = router
        .route("/client/studio-build",post(studio_build::native))
        .route("/agent/v1/studio-build",post(studio_build::agent))
        .route("/client/forge-ui", post(community::launch))
        .route("/client/git", post(git::console))
        .route("/git/{owner}/{repo}/info/refs",get(git::transport))
        .route("/git/{owner}/{repo}/{service}",post(git::transport))
        .route("/client/transfer", post(transfer::handle))
        .route("/client/focus", post(focus));
    #[cfg(target_os = "android")]
    let router = router.route("/client/shortcut-request", post(shortcut_request));
    #[cfg(any(windows, target_os = "android"))]
    let router = router
        .route("/client/shortcut", post(shortcut_file))
        .route("/client/push", post(push::listen))
        .route("/client/versions", get(editions::upgrade))
        .route("/client/reminders",post(reminders::handle))
        .route("/client/login-tools", post(automation::login::console))
        .route("/client/automation", post(automation::console))
        .route("/agent/v1", post(automation::client))
        .route("/client/accounts", post(profiles::handle))
        .route("/client/device", post(custody::handle))
        .route("/client/preferences", post(preferences::handle));
    #[cfg(windows)]
    let router=router.route("/client/audio",post(automation::media::play))
        .route("/client/playback",post(automation::media::manage))
        .route("/client/background",post(automation::background::manage));
    let router = router
        .route("/client/activate", post(activate))
        .route("/client/connect", post(connect))
        .route("/client/login", post(login))
        .route("/client/logout", post(logout))
        .route("/client/callback", get(callback))
        .route("/client/rpc", post(call));
    let router=device_worker::assets(router,root)
 .layer(axum::middleware::from_fn_with_state(state.clone(),browser_channel))
 .layer(axum::extract::DefaultBodyLimit::max(1024*1024))
 .layer(SetResponseHeaderLayer::if_not_present(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")))
 .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL,HeaderValue::from_static("no-store")))
 .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY,HeaderValue::from_static("no-referrer"))).with_state(state.clone());
    Ok((url,state, async move { axum::serve(listener, router).await }))
}
#[cfg(target_os = "android")]
mod android;
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn one_use() {
        let s = Arc::new(Local {
            access: std::sync::Mutex::new(Access {
                ticket: "session".to_string(),
                boot: Some("boot".to_owned()),
                ..Access::new("restore")
            }),
            port: 54321,
            product: "admin".to_string(),
            connection: Mutex::new(None),
        });
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54321"));
        h.insert("x-native-session", HeaderValue::from_static("boot"));
        assert!(check(&s, &h).is_err());
        assert!(activate(State(s.clone()), h.clone()).await.is_ok());
        assert!(activate(State(s.clone()), h.clone()).await.is_err());
        h.insert("x-native-session", HeaderValue::from_static("session"));
        assert!(check(&s, &h).is_ok());
        #[cfg(any(windows, target_os = "android"))]
        {
            let next = rotate(&s, "new");
            assert!(check(&s, &h).is_err());
            h.insert("x-native-session", HeaderValue::from_str(&next).unwrap());
            let reply = activate(State(s.clone()), h.clone()).await.unwrap();
            assert_eq!(reply.0["initial"], "new");
            assert_eq!(reply.0["platform"], std::env::consts::OS);
            assert!(activate(State(s.clone()), h.clone()).await.is_err());
            h.insert(
                "x-native-session",
                HeaderValue::from_str(reply.0["session"].as_str().unwrap()).unwrap(),
            );
            assert!(check(&s, &h).is_ok());
        }
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54322"));
        assert!(check(&s, &h).is_err());
    }
    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            HeaderValue::from_static("route=1; __Host-ddh-admin-session=forged"),
        );
        assert!(routing_cookie(&h).is_err());
        h.insert("cookie", HeaderValue::from_static("route=1"));
        let h = combine(&routing_cookie(&h).unwrap(), "__Host-ddh-admin-session=abc").unwrap();
        assert_eq!(h, "route=1; __Host-ddh-admin-session=abc");
        assert!(h.is_sensitive());
    }
    #[test]
    fn product_route_never_overrides_the_authorized_application() {
        assert!(product_route(
            "x-hotel-product",
            &json!("traveler"),
            "traveler"
        ));
        assert!(!product_route(
            "x-hotel-product",
            &json!("admin"),
            "traveler"
        ));
        assert!(!product_route(
            "x-hotel-key",
            &json!("traveler"),
            "traveler"
        ));
        assert!(!product_route("x-hotel-privacy", &json!("admin"), "admin"));
    }
    #[test]
    fn exact_browser_destination() {
        use axum::{body::Body, extract::Request};
        let endpoint = Url::parse("https://login.example.test:16090/_ddh/start/test").unwrap();
        let channel = BrowserChannel::new(&endpoint).unwrap();
        let request = |target: &str| {
            Request::builder()
                .method("CONNECT")
                .uri(target)
                .header("Host", "login.example.test:16090")
                .body(Body::empty())
                .unwrap()
        };
        assert!(channel.accepts(&request("login.example.test:16090")));
        for dst in [
            "login.example.test:443",
            "login.example.test:80",
            "127.0.0.1:16090",
            "other.example.test:16090",
            "https://login.example.test:16090/path",
        ] {
            assert!(!channel.accepts(&request(dst)), "{dst}");
        }
        for (k, v) in [
            ("host", "second.example.test:16090"),
            ("origin", "https://untrusted.invalid"),
            ("upgrade", "websocket"),
            ("content-length", "6"),
        ] {
            let mut r = request("login.example.test:16090");
            r.headers_mut().append(k, HeaderValue::from_static(v));
            assert!(!channel.accepts(&r))
        }
        assert_eq!(
            BrowserChannel::new(&Url::parse("https://login.example.test").unwrap())
                .unwrap()
                .authority,
            "login.example.test:443"
        );
    }

    #[tokio::test]
    async fn listener_refuses_connect_outside_window() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("ddh-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("index.html"), r#"<body data-product="traveler">"#).unwrap();
        let (url, srv) = launch(dir.clone(), "traveler".into()).await.unwrap();
        let task = tokio::spawn(srv);
        let mut conn = tokio::net::TcpStream::connect((
            "127.0.0.1",
            Url::parse(&url).unwrap().port().unwrap(),
        ))
        .await
        .unwrap();
        conn.write_all(b"CONNECT login.example.test:443 HTTP/1.1\r\nHost: login.example.test:443\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = vec![0; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), conn.read(&mut response))
            .await
            .unwrap()
            .unwrap();
        task.abort();
        let _ = task.await;
        std::fs::remove_file(dir.join("index.html")).unwrap();
        std::fs::remove_dir(dir).unwrap();
        assert!(response[..n].starts_with(b"HTTP/1.1 401 "));
    }

    #[test]
    fn endpoints() {
        for url in [
            "http://example.org",
            "https://user@host",
            "javascript:alert(1)",
            "https://host/p",
            "https://host/?q=1",
        ] {
            assert!(address(url).is_err())
        }
        assert_eq!(
            address("https://hotel.example/").unwrap(),
            "https://hotel.example"
        );
    }

    #[tokio::test]
    async fn stage2_local_cancel_and_timeout_revoke_cloud_session_atomically() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let active_cloud = Arc::new(AtomicBool::new(true));
        let revoked_cookie = Arc::new(std::sync::Mutex::new(Option::<String>::None));
        let active_for_logout = active_cloud.clone();
        let revoked_for_logout = revoked_cookie.clone();
        let active_for_rpc = active_cloud.clone();
        let mock = Router::new()
            .route(
                "/client/logout",
                post(move |h: HeaderMap| {
                    let active = active_for_logout.clone();
                    let revoked = revoked_for_logout.clone();
                    async move {
                        let cookie = h
                            .get(header::COOKIE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        *revoked.lock().unwrap() = cookie;
                        active.store(false, Ordering::SeqCst);
                        Json(json!({"signedOut": true}))
                    }
                }),
            )
            .route(
                "/client/rpc",
                post(move || {
                    let active = active_for_rpc.clone();
                    async move {
                        if active.load(Ordering::SeqCst) {
                            (StatusCode::OK, Json(json!({"id": "user-1"})))
                        } else {
                            (StatusCode::UNAUTHORIZED, Json(json!({"error": "SIGNED_OUT"})))
                        }
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });
        let entry = format!("http://{addr}");
        let session_cookie = format!("__Host-ddh-traveler-session={}", "a".repeat(43));

        let make_state = |session_cookie: String, op_id: uuid::Uuid, now_secs: u64| {
            let mut staged_choices = choices::Choices::stage_handshake(
                op_id,
                "traveler",
                session_cookie.clone(),
                login_policy::LoginPreset::Personal,
                login_policy::AccountRetention::for_preset(login_policy::LoginPreset::Personal),
                std::collections::BTreeSet::new(),
                now_secs,
                60,
            )
            .unwrap();
            assert_eq!(staged_choices.begin(), Some(op_id));
            let conn = Connection {
                disconnected: false,
                choices: staged_choices,
                privacy: None,
                visit: None,
                runs: Default::default(),
                network: Default::default(),
                sync_keys: Default::default(),
                #[cfg(any(windows, target_os = "android"))]
                automation: Default::default(),
                #[cfg(any(windows, target_os = "android"))]
                binding: profiles::Binding::new(
                    profiles::Route {
                        entry: entry.clone(),
                        proxy: String::new(),
                        headers: Default::default(),
                    },
                    &json!({}),
                )
                .unwrap(),
                #[cfg(windows)]
                surfaces: None,
                entry: entry.clone(),
                routing: String::new(),
                instance: uuid::Uuid::new_v4().to_string(),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                pending: None,
                staged: Some(StagedLogin {
                    operation_id: op_id,
                    session: session_cookie,
                    visit: None,
                    privacy: None,
                    #[cfg(any(windows, target_os = "android"))]
                    tool: None,
                }),
                tunnel: false,
                session: None,
                modes: vec!["external".into()],
                legal: Value::Null,
            };
            Arc::new(Local {
                access: std::sync::Mutex::new(Access::new("restore")),
                port: 54321,
                product: "traveler".into(),
                connection: Mutex::new(Some(conn)),
            })
        };

        // 1. Cancel path: staged session discarded, cloud session revoked via /client/logout, me -> 401
        let op1 = uuid::Uuid::new_v4();
        let s1 = make_state(session_cookie.clone(), op1, 1000);
        let res = choices::resolve_staged_confirmation(&s1, op1, choices::CANCELLED, 1010).await;
        assert_eq!(
            res,
            choices::HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some(session_cookie.clone()),
                reason: "LOCAL_CONFIRM_CANCELLED",
            }
        );
        {
            let guard = s1.connection.lock().await;
            let c = guard.as_ref().unwrap();
            assert!(c.session.is_none(), "cancelled login must not commit session");
            assert!(c.staged.is_none(), "staged login must be cleared on rollback");
            assert!(matches!(
                c.choices.handshake_state(),
                Some(login_policy::HandshakeState::RolledBack {
                    cloud_session_to_revoke: Some(sid),
                    reason: "LOCAL_CONFIRM_CANCELLED",
                    ..
                }) if sid == &session_cookie
            ));
        }
        assert_eq!(
            revoked_cookie.lock().unwrap().as_deref(),
            Some(session_cookie.as_str())
        );
        // Host me returns 401 SIGNED_OUT
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54321"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&s1.access.lock().unwrap().ticket).unwrap(),
        );
        let me_host = call(State(s1.clone()), h, Json(json!({"command":"me","data":{}}))).await;
        assert_eq!(me_host.unwrap_err().0, StatusCode::UNAUTHORIZED);
        // Mock hotel me also returns 401 because /client/logout revoked the cloud session
        let me_cloud = reqwest::Client::new()
            .post(format!("{entry}/client/rpc"))
            .json(&json!({"command":"me","data":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(me_cloud.status(), StatusCode::UNAUTHORIZED);

        // 2. Timeout path: past deadline rolls back and revokes cloud session
        active_cloud.store(true, Ordering::SeqCst);
        *revoked_cookie.lock().unwrap() = None;
        let op2 = uuid::Uuid::new_v4();
        let s2 = make_state(session_cookie.clone(), op2, 2000);
        let res2 = choices::resolve_staged_confirmation(&s2, op2, 3, 2065).await;
        assert_eq!(
            res2,
            choices::HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some(session_cookie.clone()),
                reason: "LOCAL_CONFIRM_TIMEOUT",
            }
        );
        assert_eq!(
            revoked_cookie.lock().unwrap().as_deref(),
            Some(session_cookie.as_str())
        );
        assert!(!active_cloud.load(Ordering::SeqCst));

        // 3. Confirm path: commits staged session cleanly
        active_cloud.store(true, Ordering::SeqCst);
        *revoked_cookie.lock().unwrap() = None;
        let op3 = uuid::Uuid::new_v4();
        let s3 = make_state(session_cookie.clone(), op3, 3000);
        let res3 = choices::resolve_staged_confirmation(&s3, op3, 2, 3010).await;
        assert!(matches!(res3, choices::HandshakeResolution::Confirmed { .. }));
        {
            let guard = s3.connection.lock().await;
            let c = guard.as_ref().unwrap();
            assert_eq!(c.session.as_deref(), Some(session_cookie.as_str()));
            assert!(c.staged.is_none());
            assert!(c.choices.allows_device());
            assert!(!c.choices.allows_private());
        }
        assert!(revoked_cookie.lock().unwrap().is_none());
        assert!(active_cloud.load(Ordering::SeqCst));

        srv.abort();
    }

    #[tokio::test]
    async fn direct_frontend_permission_mutations_require_higher_privilege() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        let access = Access::new("restore");
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54322"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        #[cfg(any(windows, target_os = "android"))]
        let binding = {
            let mut b = profiles::Binding::new(
                profiles::Route {
                    entry: "http://127.0.0.1:1".into(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap();
            b.owner = Some(uuid::Uuid::new_v4().to_string());
            h.insert(
                "x-daydream-context",
                HeaderValue::from_str(&b.generation).unwrap(),
            );
            b
        };
        let mut choices = choices::Choices::default();
        choices.apply_unified_policy(
            UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry: "http://127.0.0.1:1".into(),
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec!["external".into()],
            legal: Value::Null,
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54322,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        for payload in [
            json!({"command":"closeLoginChoice","data":{"scope":"all"}}),
            json!({"command":"closeLoginChoice","data":{"scope":"foregroundMicrophone"}}),
            json!({"command":"forgetLocalPrivacy","data":{"object":"obj-1"}}),
            json!({"command":"forgetPrivacy","data":{"object":uuid::Uuid::new_v4().to_string()}}),
        ] {
            let err = call(State(host.clone()), h.clone(), Json(payload))
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
            assert_eq!(err.1.0["error"], "HIGHER_PRIVILEGE_REQUIRED");
        }
        // None of the rejected direct calls mutated any permission!
        let guard = host.connection.lock().await;
        let c = guard.as_ref().unwrap();
        assert!(c.choices.allows_local_permission(LoginPermission::ForegroundMicrophone));
        assert!(c.choices.allows_local_permission(LoginPermission::Notifications));
    }

    #[cfg(any(windows, target_os = "android"))]
    #[tokio::test]
    async fn clipboard_capture_location_and_script_minus_each_normal_permission() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        let mock = Router::new().route(
            "/client/rpc",
            post(|| async {
                Json(json!({
                    "state": "CURRENT",
                    "epoch": 1,
                    "result": { "allowed": true, "clipboardBytes": 8192, "revision": "1" }
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });
        let entry = format!("http://{addr}");

        let access = Access::new("restore");
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: entry.clone(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(uuid::Uuid::new_v4().to_string());
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54323"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&binding.generation).unwrap(),
        );
        let mut choices = choices::Choices::default();
        choices.apply_unified_policy(
            UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry,
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec!["external".into()],
            legal: Value::Null,
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54323,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        let check_probe = |probe: Value| {
            let host = host.clone();
            let h = h.clone();
            async move {
                let mut data = json!({
                    "dream": uuid::Uuid::new_v4().to_string(),
                    "version": "1.0.0",
                    "digest": "a".repeat(64),
                    "epoch": 1,
                    "sdk": 5,
                    "protocolVersion": 5,
                    "manifestVersion": 1,
                    "validationOnly": true
                });
                for (k, v) in probe.as_object().unwrap() {
                    data[k] = v.clone();
                }
                let resp = call(State(host), h, Json(json!({"command":"check","data":data})))
                    .await
                    .unwrap();
                let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
                serde_json::from_slice::<Value>(&bytes).unwrap()
            }
        };

        // Under Script preset: ClipboardWrite is automatic=true, ClipboardRead is automatic=false.
        let cw = check_probe(json!({"clipboardProbe": {"source":"main","direction":"write","format":"text","bytes":4}})).await;
        assert_eq!(cw["result"]["automaticDevice"], true);
        let cr = check_probe(json!({"clipboardProbe": {"source":"main","direction":"read","format":"text","bytes":4}})).await;
        assert_eq!(cr["result"]["automaticDevice"], false);

        // Grant ClipboardRead -> automatic=true; then single-item revoke -> allowed=false & automatic=false, ClipboardWrite still true!
        {
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().unwrap();
            let mut p = UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
            p.set_local_permission(LoginPermission::ClipboardRead, true)
                .unwrap();
            c.choices.apply_unified_policy(p);
        }
        let cr_on = check_probe(json!({"clipboardProbe": {"source":"main","direction":"read","format":"text","bytes":4}})).await;
        assert_eq!(cr_on["result"]["automaticDevice"], true);
        {
            let mut guard = host.connection.lock().await;
            assert!(guard.as_mut().unwrap().choices.close("clipboardRead"));
        }
        let cr_revoked = check_probe(json!({"clipboardProbe": {"source":"main","direction":"read","format":"text","bytes":4}})).await;
        assert_eq!(cr_revoked["result"]["automaticDevice"], false);
        assert_eq!(cr_revoked["result"]["allowed"], false);
        let cw_still_on = check_probe(json!({"clipboardProbe": {"source":"main","direction":"write","format":"text","bytes":4}})).await;
        assert_eq!(cw_still_on["result"]["automaticDevice"], true);
        srv.abort();
    }

    #[test]
    fn script_preset_minus_each_normal_permission_leaves_others_active() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        // Script preset minus ANY 1 of the 6 normal SDK permissions leaves ONLY that 1 denied and the other 5 allowed!
        for &removed in LoginPermission::NORMAL_SDK_PERMISSIONS {
            let mut policy =
                UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
            policy.set_local_permission(removed, false).unwrap();
            assert_eq!(policy.preset, LoginPreset::Custom);
            let mut ch = choices::Choices::default();
            ch.apply_unified_policy(policy);
            assert!(
                !ch.allows_local_permission(removed),
                "removed {removed:?} must be denied"
            );
            for &other in LoginPermission::NORMAL_SDK_PERMISSIONS {
                if other != removed {
                    assert!(
                        ch.allows_local_permission(other),
                        "removing {removed:?} must not disable {other:?}"
                    );
                }
            }
            for &high in LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS {
                assert!(!ch.allows_local_permission(high));
            }
        }
    }

    #[test]
    fn loopback_test_ca_ignores_non_loopback_hosts() {
        assert!(loopback_test_ca("https://example.com").is_none());
        assert!(loopback_test_ca("https://hotel.daydream.test:8443").is_none());
        assert!(loopback_test_ca("http://127.0.0.1:8080").is_none());
    }
}
