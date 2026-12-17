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
    sync::{Arc, Mutex},
    time::Duration,
};
use tower_http::services::ServeDir;
use uuid::Uuid;
struct Session {
    subject: String,
    expires: u64,
    auth_time: u64,
}
struct Pending {
    client: String,
    redirect: String,
    expires: u64,
    state: String,
    nonce: String,
    verifier: String,
}
struct Site {
    product: &'static str,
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
    sessions: Mutex<HashMap<String, Session>>,
}
type Shared = Arc<Site>;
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
        let payload = json!({"subject":session.subject,"authenticated":session.auth_time,"instance":self.instance,"product":self.product,"command":command,"data":data});
        let res = self
            .http
            .post(format!("{}/v2", self.upstream))
            .header("x-hotel-key", &self.key)
            .json(&payload)
            .send()
            .await?;
        let status = res.status();
        if status.is_redirection() {
            return Err(Fault(502, "UPSTREAM_REDIRECT"));
        }
        let body: Value = res.json().await?;
        Ok((status, Json(body)).into_response())
    }
}
pub async fn start(product: &'static str) {
    let web = env::var("ENABLE_WEB").as_deref() == Ok("1");
    let native = env::var("OIDC_NATIVE_CLIENT")
        .ok()
        .filter(|s| !s.is_empty());
    assert!(web || native.is_some(), "client routes disabled");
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
    assert_ne!(
        web_url(&authorize).unwrap().origin().ascii_serialization(),
        origin,
        "isolate authentication origin"
    );
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap();
    let state = Arc::new(Site {
        product,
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
        sessions: Mutex::default(),
    });
    let app = Router::new()
        .route("/client/info", get(info))
        .route("/client/login", post(login))
        .route("/client/callback", get(callback))
        .route("/client/logout", post(logout))
        .route("/client/rpc", post(call));
    let app = if web {
        let root = required("WEB_ROOT");
        let index = std::fs::read_to_string(std::path::Path::new(&root).join("index.html"))
            .expect("WEB_ROOT/index.html");
        assert!(
            index.contains(&format!("data-product=\"{product}\"")),
            "web product mismatch"
        );
        app.fallback_service(ServeDir::new(root))
    } else {
        app
    };
    let app=app
 .layer(axum::extract::DefaultBodyLimit::max(100*1024))
 .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")))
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
async fn info(State(s): State<Shared>) -> Res<Json<Value>> {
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
    Ok(Json(
        json!({"instance":s.instance,"product":s.product,"native":s.native.is_some(),"modes":["external"],"version":VERSION,"channel":CHANNEL}),
    ))
}
fn id_check(v: &Value) -> Option<Uuid> {
    v["id"].as_str()?.parse().ok()
}
async fn login(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    s.source(&h)?;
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
        (s.client.clone(), format!("{}/client/callback", s.origin))
    } else {
        return Err(Fault(403, "WEB_DISABLED"));
    };
    let handle = secret();
    let p = Pending {
        client,
        redirect,
        state: secret(),
        nonce: secret(),
        verifier: secret(),
        expires: now() + 300,
    };
    let mut u = web_url(&s.authorize)?;
    u.query_pairs_mut()
        .append_pair("client_id", &p.client)
        .append_pair("redirect_uri", &p.redirect)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid")
        .append_pair("state", &p.state)
        .append_pair("nonce", &p.nonce)
        .append_pair("code_challenge_method", "S256")
        .append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest(p.verifier.as_bytes())),
        );
    let mut pending = s.pending.lock().unwrap();
    pending.retain(|_, p| p.expires > now());
    if pending.len() >= 1024 {
        return Err(Fault(429, "BUSY"));
    }
    pending.insert(digest(handle.as_bytes()), p);
    let mut r = Json(json!({"authorize":u.as_str()})).into_response();
    s.set(&mut r, "pending", &handle, 300);
    Ok(r)
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    iss: Option<String>,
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
    if q.state != pending.state || pending.expires <= now() || q.iss.is_some_and(|i| i != s.issuer)
    {
        return Err(Fault(401, "INVALID_LOGIN"));
    }
    let Some(code) = q.code else {
        return Ok(Redirect::to("/?cancelled").into_response());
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
    let keys: JwkSet = s
        .http
        .get(&s.jwks)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let jwk = keys
        .find(header.kid.as_deref().ok_or_else(bad)?)
        .ok_or_else(bad)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| bad())?;
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[&pending.client]);
    validation.set_issuer(&[&s.issuer]);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims = decode::<Value>(token, &key, &validation)
        .map_err(|_| bad())?
        .claims;
    let subject = claims["sub"]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 512)
        .ok_or_else(bad)?
        .to_owned();
    let issued = claims["iat"].as_u64().ok_or_else(bad)?;
    let exp = claims["exp"].as_u64().ok_or_else(bad)?;
    if claims["nonce"] != pending.nonce
        || issued > now() + 30
        || issued + 300 < now()
        || exp <= now()
        || ((claims.get("azp").is_some() || claims["aud"].as_array().is_some_and(|v| v.len() != 1))
            && claims["azp"] != pending.client)
    {
        return Err(bad());
    }
    let session = Session {
        subject,
        expires: exp.min(now() + 3600),
        auth_time: claims["auth_time"].as_u64().unwrap_or(0),
    };
    let check = s.rpc(&session, "me", Value::Null).await?;
    if !check.status().is_success() {
        return Err(Fault(403, "NOT_AUTHORIZED"));
    }
    let sid = secret();
    let mut r = Redirect::to("/").into_response();
    s.set(
        &mut r,
        "session",
        &sid,
        session.expires.saturating_sub(now()),
    );
    s.set(&mut r, "pending", "", 0);
    let mut sessions = s.sessions.lock().unwrap();
    sessions.retain(|_, p| p.expires > now());
    if sessions.len() >= 10000 {
        return Err(Fault(429, "BUSY"));
    }
    if let Ok(prev) = cookie(&h, &s.name("session")) {
        sessions.remove(&digest(prev.as_bytes()));
    }
    sessions.insert(digest(sid.as_bytes()), session);
    Ok(r)
}
async fn logout(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    s.source(&h)?;
    if let Ok(sid) = cookie(&h, &s.name("session")) {
        s.sessions.lock().unwrap().remove(&digest(sid.as_bytes()));
    }
    if let Ok(id) = cookie(&h, &s.name("pending")) {
        s.pending.lock().unwrap().remove(&digest(id.as_bytes()));
    }
    let mut r = Json(json!({"signedOut":true})).into_response();
    s.set(&mut r, "session", "", 0);
    s.set(&mut r, "pending", "", 0);
    Ok(r)
}
async fn call(State(s): State<Shared>, h: HeaderMap, Json(v): Json<Value>) -> Res<Response> {
    s.source(&h)?;
    let id = digest(cookie(&h, &s.name("session"))?.as_bytes());
    let actor = {
        let lock = s.sessions.lock().unwrap();
        let current = lock
            .get(&id)
            .filter(|a| a.expires > now())
            .ok_or(Fault(401, "SIGNED_OUT"))?;
        Session {
            subject: current.subject.clone(),
            expires: current.expires,
            auth_time: current.auth_time,
        }
    };
    let cmd = v["command"].as_str().ok_or(Fault(400, "INVALID_COMMAND"))?;
    s.rpc(&actor, cmd, v["data"].clone()).await
}
