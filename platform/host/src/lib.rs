#![deny(unsafe_op_in_unsafe_fn)]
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
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};
use url::Url;
struct Connection {
    entry: String,
    routing: String,
    instance: String,
    http: reqwest::Client,
    pending: Option<(String, String)>,
    session: Option<String>,
    modes: Vec<String>,
}
struct Local {
    ticket: String,
    boot: std::sync::Mutex<Option<String>>,
    born: std::time::Instant,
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
async fn activate(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    let mut boot = s.boot.lock().unwrap();
    let key = boot
        .as_ref()
        .filter(|_| s.born.elapsed() < Duration::from_secs(90))
        .ok_or_else(signed_out)?;
    verify(&s, &h, key)?;
    boot.take();
    Ok(Json(json!({"session":s.ticket})))
}
fn check(s: &Local, h: &HeaderMap) -> Outcome<()> {
    verify(s, h, &s.ticket)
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
async fn connect(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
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
                || matches!(
                    k.as_str(),
                    "x-daydream" | "x-hotel-key" | "x-native-session" | "x-loopback-port"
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
    let http = builder.build().map_err(|_| bad())?;
    let response = http
        .get(format!("{entry}/client/info"))
        .send()
        .await
        .map_err(|_| upstream())?;
    if !response.status().is_success() {
        return Err(upstream());
    }
    let info = parse(response).await?;
    if info["product"] != s.product || info["native"] != true {
        return Err(fail(StatusCode::CONFLICT, "UNSUPPORTED_PRODUCT"));
    }
    let instance = info["instance"]
        .as_str()
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
        .ok_or_else(upstream)?
        .to_string();
    let mut lock = s.connection.lock().await;
    if lock
        .as_ref()
        .is_some_and(|v| v.session.is_some() || v.pending.is_some())
    {
        return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
    }
    let modes = info["modes"]
        .as_array()
        .ok_or_else(upstream)?
        .iter()
        .filter_map(Value::as_str)
        .filter(|m| matches!(*m, "external" | "internal"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if modes.is_empty() {
        return Err(fail(StatusCode::CONFLICT, "NO_LOGIN_METHOD"));
    }
    *lock = Some(Connection {
        entry,
        routing,
        instance: instance.clone(),
        http,
        pending: None,
        session: None,
        modes: modes.clone(),
    });
    Ok(Json(
        json!({"instance":instance,"product":s.product,"modes":modes}),
    ))
}
async fn login(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let mut lock = s.connection.lock().await;
    let c = lock.as_mut().ok_or_else(bad)?;
    let mode = v["mode"].as_str().unwrap_or("external");
    if !c.modes.iter().any(|m| m == mode) {
        return Err(fail(StatusCode::FORBIDDEN, "AUTH_METHOD_DISABLED"));
    }
    if c.pending.is_some() || c.session.is_some() {
        return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
    }
    let reply = c
        .http
        .post(format!("{}/client/login", c.entry))
        .query(&[("mode", mode)])
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .header("x-loopback-port", s.port)
        .send()
        .await
        .map_err(|_| upstream())?;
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
    c.pending = Some((state, pending));
    #[cfg(windows)]
    if mode == "internal" {
        let profile = std::env::temp_dir().join(format!("ddh-auth-{}", uuid::Uuid::new_v4()));
        let edge = ["ProgramFiles(x86)", "ProgramFiles"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|v| PathBuf::from(v).join("Microsoft/Edge/Application/msedge.exe"))
            .find(|v| v.is_file())
            .ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"))?;
        let mut agent = std::process::Command::new(edge)
            .arg("--inprivate")
            .arg("--new-window")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-extensions")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(url.as_str())
            .spawn()
            .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"))?;
        std::thread::spawn(move || {
            let _ = agent.wait();
            if profile.parent() == Some(std::env::temp_dir().as_path())
                && profile
                    .file_name()
                    .is_some_and(|s| s.to_string_lossy().starts_with("ddh-auth-"))
            {
                let _ = std::fs::remove_dir_all(profile);
            }
        });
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
    if states.len() != 1
        || !c
            .pending
            .as_ref()
            .is_some_and(|(state, _)| state == &states[0].1)
    {
        return Err(signed_out());
    }
    let (_, pending) = c.pending.take().unwrap();
    let res = c
        .http
        .get(format!("{}/client/callback", c.entry))
        .query(&params)
        .header(header::COOKIE, combine(&c.routing, &pending)?)
        .send()
        .await
        .map_err(|_| upstream())?;
    if res.status() != StatusCode::SEE_OTHER {
        return Err(signed_out());
    }
    c.session = Some(credential(
        &res,
        &format!("__Host-ddh-{}-session", s.product),
    )?);
    Ok("认证已完成。请关闭此页并返回白日梦酒店客户端。")
}
async fn call(State(s): State<Shared>, h: HeaderMap, Json(body): Json<Value>) -> Outcome<Response> {
    check(&s, &h)?;
    let mut lock = s.connection.lock().await;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    let cookie = c.session.as_ref().ok_or_else(signed_out)?;
    let reply = c
        .http
        .post(format!("{}/client/rpc", c.entry))
        .header(header::COOKIE, combine(&c.routing, &cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&body)
        .send()
        .await
        .map_err(|_| upstream())?;
    let status = reply.status();
    if status == StatusCode::UNAUTHORIZED {
        c.session = None;
        return Err(signed_out());
    }
    if status.is_redirection() {
        return Err(upstream());
    }
    let value = parse(reply).await?;
    if body["command"] == "me"
        && status.is_success()
        && (value["instance"] != c.instance || value["product"] != s.product)
    {
        c.session = None;
        return Err(signed_out());
    }
    Ok((status, Json(value)).into_response())
}
async fn logout(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    if let Some(c) = s.connection.lock().await.take()
        && let Some(cookie) = c.session.or_else(|| c.pending.map(|v| v.1))
    {
        let _ = c
            .http
            .post(format!("{}/client/logout", c.entry))
            .header(header::COOKIE, combine(&c.routing, &cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .send()
            .await;
    }
    Ok(Json(json!({"ok":true})))
}
pub async fn launch(
    root: PathBuf,
    product: String,
) -> std::io::Result<(String, impl Future<Output = std::io::Result<()>>)> {
    let index = std::fs::read_to_string(root.join("index.html"))?;
    if !matches!(product.as_str(), "traveler" | "studio" | "admin")
        || !index.contains(&format!("data-product=\"{product}\""))
    {
        return Err(std::io::Error::other("Invalid client bundle"));
    }
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).expect("entropy");
    let ticket = URL_SAFE_NO_PAD.encode(bytes);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}/#native={ticket}");
    SystemRandom::new().fill(&mut bytes).expect("entropy");
    let state = Arc::new(Local {
        port,
        product,
        ticket: URL_SAFE_NO_PAD.encode(bytes),
        boot: std::sync::Mutex::new(Some(ticket)),
        born: std::time::Instant::now(),
        connection: Mutex::new(None),
    });
    let router=Router::new().route("/client/activate",post(activate)).route("/client/connect",post(connect)).route("/client/login",post(login)).route("/client/logout",post(logout)).route("/client/callback",get(callback)).route("/client/rpc",post(call))
 .fallback_service(ServeDir::new(root)).layer(axum::extract::DefaultBodyLimit::max(100*1024))
 .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")))
 .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL,HeaderValue::from_static("no-store")))
 .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY,HeaderValue::from_static("no-referrer"))).with_state(state);
    Ok((url, async move { axum::serve(listener, router).await }))
}
#[cfg(target_os = "android")]
mod android;
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn one_use() {
        let s = Arc::new(Local {
            ticket: "session".to_string(),
            port: 54321,
            product: "admin".to_string(),
            connection: Mutex::new(None),
            boot: std::sync::Mutex::new(Some("boot".to_owned())),
            born: std::time::Instant::now(),
        });
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54321"));
        h.insert("x-native-session", HeaderValue::from_static("boot"));
        assert!(check(&s, &h).is_err());
        assert!(activate(State(s.clone()), h.clone()).await.is_ok());
        assert!(activate(State(s.clone()), h.clone()).await.is_err());
        h.insert("x-native-session", HeaderValue::from_static("session"));
        assert!(check(&s, &h).is_ok());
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
}
