use super::*;
use reqwest::{
    header::{HeaderName, HeaderValue},
    Client, RequestBuilder, Response,
};
use std::collections::HashSet;

pub(super) fn validate_distinct_https_services(s: &Services, issuer: &str) -> Res<()> {
    let mut seen = HashSet::new();
    for o in [&s.platform_origin, &s.auth_origin, &s.git_origin] {
        let u = Url::parse(o).map_err(|_| INVALID)?;
        let host = u
            .domain()
            .ok_or(INVALID)?
            .strip_suffix('.')
            .unwrap_or(u.domain().unwrap());
        if u.scheme() != "https"
            || u.origin().ascii_serialization() != *o
            || !host.contains('.')
            || host.ends_with('.')
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.contains("..")
            || !seen.insert(host.to_owned())
        {
            return Err(INVALID);
        }
    }
    let u = Url::parse(issuer).map_err(|_| INVALID)?;
    if !issuer.ends_with('/')
        || issuer != u.as_str()
        || u.origin().ascii_serialization() != s.auth_origin
        || u.query().is_some()
        || u.fragment().is_some()
        || u.password().is_some()
        || !u.username().is_empty()
    {
        return Err(INVALID);
    }
    Ok(())
}
pub(super) fn route(origin: &str, path: &str) -> Res<Url> {
    let raw = path.split('?').next().ok_or(DENY)?;
    require(
        raw.starts_with('/')
            && !raw.contains("//")
            && !raw.contains('%')
            && !raw.contains(';')
            && !path.contains(['#', '\\'])
            && !path.chars().any(|c| c.is_control() || c.is_whitespace()),
    )?;
    let url = Url::parse(&format!("{origin}{path}")).map_err(|_| DENY)?;
    require(
        url.path() == raw
            && url.scheme() == "https"
            && url.origin().ascii_serialization() == origin,
    )?;
    Ok(url)
}
pub(super) fn valid_custom(h: &Header) -> Res<()> {
    let name = h.0.to_ascii_lowercase();
    require(
        // Restrict the editor to extension names with unambiguous separators.
        // In particular, proxies may normalize underscores into hyphens.
        name.starts_with("x-")
            && name
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
            && !matches!(
                name.split('-').nth(1).unwrap_or_default(),
                "daydream"
                    | "internal"
                    | "forwarded"
                    | "http"
                    | "original"
                    | "rewrite"
                    | "real"
                    | "proxy"
                    | "method"
                    | "sec"
                    | "host"
                    | "origin"
                    | "referer"
                    | "cookie"
                    | "authorization"
                    | "csrf"
                    | "xsrf"
                    | "accel"
                    | "envoy"
                    | "remote"
                    | "client"
                    | "cluster"
                    | "override"
                    | "requested"
                    | "scheme"
                    | "url"
                    | "reproxy"
                    | "websocket"
                    | "connection"
                    | "transfer"
                    | "upgrade"
                    | "session"
                    | "auth"
                    | "passkey"
                    | "forward"
                    | "forwardfor"
                    | "redirect"
                    | "ssl"
                    | "tls"
                    | "content"
                    | "cache"
                    | "trace"
                    | "request"
                    | "sendfile"
            )
            && h.0.len() <= 80
            && h.1.trim().len() >= 1
            && h.1.len() <= 768
            && HeaderName::try_from(&name).is_ok()
            && HeaderValue::try_from(&h.1).is_ok(),
    )
}
pub(super) struct Clients {
    pub platform: Client,
    pub git: Client,
    pub auth: Client,
}
impl Clients {
    pub fn new() -> Res<Self> {
        let create = || {
            Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(45))
                .build()
                .map_err(|_| NET)
        };
        Ok(Self {
            platform: create()?,
            git: create()?,
            auth: create()?,
        })
    }
}
pub(super) async fn bytes(mut r: Response, max: usize) -> Res<Vec<u8>> {
    require(!r.status().is_redirection() && r.content_length().unwrap_or(0) <= max as u64)?;
    let mut v = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| NET)? {
        require(chunk.len() <= max - v.len())?;
        v.extend_from_slice(&chunk)
    }
    Ok(v)
}
pub(super) async fn json_response(req: RequestBuilder) -> Res<Value> {
    let r = req.send().await.map_err(|_| NET)?;
    if r.status() == 401 {
        return Err("UNAUTHORIZED");
    }
    require(r.status().is_success())?;
    let b = bytes(r, 1024 * 1024).await?;
    if b.is_empty() {
        return Ok(Value::Null);
    }
    let mut value: Value = serde_json::from_slice(&b).map_err(|_| NET)?;
    if value["ok"] == true {
        Ok(value["data"].take())
    } else {
        Ok(value)
    }
}
#[derive(Clone)]
pub(super) struct Api {
    pub client: Client,
    pub profile: Profile,
    pub header: Option<Header>,
    pub session: Option<Session>,
    stop: tokio::sync::watch::Receiver<bool>,
}
impl Api {
    pub(super) fn request(&self, method: &str, path: &str) -> Res<RequestBuilder> {
        // Invalidation takes the matching write lock before committing a
        // generation. Never attach a header through a stale API handle.
        let stopped = self.stop.borrow();
        if *stopped {
            return Err(CHANGED);
        }
        let url = route(&self.profile.services.platform_origin, path)?;
        let mut req = self
            .client
            .request(method.parse().map_err(|_| DENY)?, url)
            .header("X-Daydream-Client", "native-rust/2");
        if let Some(h) = &self.header {
            req = req.header(&h.0, &h.1);
        }
        if let Some(s) = &self.session {
            req = req.bearer_auth(&s.token)
        }
        Ok(req)
    }
    pub async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Res<Value> {
        let mut req = self.request(method, path)?;
        if let Some(body) = body {
            req = req.json(&body)
        }
        let mut stop = self.stop.clone();
        tokio::select! {biased; _ = stop.changed()=>Err(CHANGED), response=json_response(req)=>response}
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    expected_generation: u64,
    method: String,
    path: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    body_base64: Option<String>,
}
impl Request {
    pub fn validate(&self, origin: &str) -> Res<()> {
        let url = route(origin, &self.path)?;
        let p = url.path().to_ascii_lowercase();
        require(
            p.starts_with("/api/v1/")
                && !p.contains("git-credentials")
                && !p.contains("/native/")
                && !p.contains("/internal/")
                && (!p.starts_with("/api/v1/auth/")
                    || p == "/api/v1/auth/me" && self.method == "GET")
                && matches!(
                    self.method.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH"
                ),
        )?;
        let mut seen = HashSet::new();
        for (k, v) in &self.headers {
            let name = k.to_ascii_lowercase();
            require(
                matches!(
                    name.as_str(),
                    "accept"
                        | "content-type"
                        | "x-daydream-caller-scope"
                        | "x-daydream-sandbox-gen"
                ) && seen.insert(name)
                    && HeaderValue::try_from(v).is_ok(),
            )?;
        }
        Ok(())
    }
}
fn clean(v: &Value, secrets: &[&str]) -> bool {
    match v {
        Value::Object(m) => m.iter().all(|(k, x)| {
            let key = k.to_ascii_lowercase().replace(['-', '_'], "");
            ![
                "token",
                "password",
                "secret",
                "cookie",
                "authorization",
                "verifier",
                "privatekey",
                "credential",
                "sessionid",
                "apikey",
            ]
            .iter()
            .any(|s| key.contains(s))
                && !secrets.iter().any(|s| k.eq_ignore_ascii_case(s))
                && clean(x, secrets)
        }),
        Value::Array(a) => a.iter().all(|x| clean(x, secrets)),
        Value::String(s) => {
            !secrets.iter().any(|secret| s.contains(secret))
                && !s.to_ascii_lowercase().starts_with("bearer ")
        }
        _ => true,
    }
}
impl Host {
    pub(super) fn api(&self, g: u64) -> Res<Api> {
        let s = self.at(g)?;
        let profile = s.active()?.clone();
        let header = self.header(&profile, "platform")?;
        Ok(Api {
            profile,
            client: self.net.platform.clone(),
            header,
            session: s.session.clone(),
            stop: s.stop.subscribe(),
        })
    }
    pub(super) async fn proxy(&self, g: u64, input: Request) -> Res<Value> {
        require(input.expected_generation == g)?;
        let api = self.api(g)?;
        input.validate(&api.profile.services.platform_origin)?;
        let Some(session) = &api.session else {
            return Ok(
                json!({"status":401,"headers":{"content-type":"application/json"},"bodyBase64":STANDARD.encode(br#"{"ok":false,"error":{"code":"UNAUTHORIZED","message":"Sign in required"}}"#)}),
            );
        };
        let mut req = api.request(&input.method, &input.path)?;
        for (k, v) in input.headers {
            req = req.header(k, v);
        }
        if let Some(body) = input.body_base64 {
            req = req.body(STANDARD.decode(body).map_err(|_| DENY)?)
        }
        let mut stop = self.at(g)?.stop.subscribe();
        let r = tokio::select! {biased; _ = stop.changed()=>return Err(CHANGED),r=req.send()=>r.map_err(|_|NET)?};
        let status = r.status().as_u16();
        if status == 401 {
            self.revoke(g, "revoked")?;
            return Err(CHANGED);
        }
        let mut headers = HashMap::new();
        for k in ["content-type", "x-daydream-file"] {
            if let Some(v) = r.headers().get(k) {
                headers.insert(k, v.to_str().map_err(|_| DENY)?.to_owned());
            }
        }
        let mut body = bytes(r, 26 * 1024 * 1024).await?;
        let mut secrets = vec![session.token.as_str()];
        if let Some(h) = &api.header {
            secrets.extend([h.0.as_str(), h.1.as_str()])
        }
        if headers
            .get("content-type")
            .is_some_and(|t| t.starts_with("application/json"))
        {
            let v: Value = serde_json::from_slice(&body).map_err(|_| DENY)?;
            require(clean(&v, &secrets))?;
            body = serde_json::to_vec(&v).map_err(|_| DENY)?;
        } else {
            require(headers.contains_key("x-daydream-file"))?;
        }
        for secret in secrets {
            require(
                !secret.is_empty()
                    && !body.windows(secret.len()).any(|s| s == secret.as_bytes())
                    && !headers.values().any(|v| v.contains(secret)),
            )?;
        }
        Ok(json!({"status":status,"headers":headers,"bodyBase64":STANDARD.encode(body)}))
    }
}
