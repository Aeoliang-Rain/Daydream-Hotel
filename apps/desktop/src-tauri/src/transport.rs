use super::*;
use reqwest::{
    header::{HeaderName, HeaderValue},
    Client, RequestBuilder, Response,
};
use std::collections::HashSet;

pub(super) fn base_url(origin: &str) -> Res<Url> {
    require(!origin.chars().any(char::is_control))?;
    let u = Url::parse(origin).map_err(|_| DENY)?;
    require(
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && !u.cannot_be_a_base(),
    )?;
    require(
        u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none(),
    )?;
    Ok(u)
}
pub(super) fn same_base(a: &str, b: &str) -> Res<bool> {
    let (a, b) = (base_url(a)?, base_url(b)?);
    Ok(a.origin().ascii_serialization() == b.origin().ascii_serialization()
        && a.path().trim_end_matches('/') == b.path().trim_end_matches('/'))
}
pub(super) fn clean_http_url(raw: &str) -> Res<Url> {
    require(
        !raw.is_empty()
            && !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
    )?;
    let (_, rest) = raw.split_once("://").ok_or(DENY)?;
    let authority = rest.split('/').next().unwrap_or("");
    require(!authority.is_empty() && !authority.contains('@'))?;
    let u = Url::parse(raw).map_err(|_| DENY)?;
    require(
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none(),
    )?;
    Ok(u)
}
pub(super) fn validate_distinct_https_services(s: &Services, issuer: &str) -> Res<()> {
    base_url(&s.auth_origin).map_err(|_| INVALID)?;
    base_url(&s.platform_origin).map_err(|_| INVALID)?;
    base_url(&s.git_origin).map_err(|_| INVALID)?;
    base_url(issuer).map_err(|_| INVALID)?;
    Ok(())
}
pub(super) fn route(origin: &str, path: &str) -> Res<Url> {
    let base = base_url(origin)?;
    require(
        !path.is_empty()
            && !path.contains(['#', '\\'])
            && !path
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
    )?;
    let (raw, query) = match path.split_once('?') {
        Some((raw, query)) => (raw, Some(query)),
        None => (path, None),
    };
    require(
        raw.starts_with('/')
            && !raw.contains("//")
            && !raw.chars().any(|c| matches!(c, '%' | ';'))
            && raw.split('/').all(|part| part != "." && part != ".."),
    )?;
    let prefix = base.path().trim_end_matches('/');
    let joined = if prefix.is_empty() {
        raw.to_owned()
    } else {
        format!("{prefix}{raw}")
    };
    let mut text = format!("{}{}", base.origin().ascii_serialization(), joined);
    if let Some(query) = query {
        text.push('?');
        text.push_str(query);
    }
    let url = Url::parse(&text).map_err(|_| DENY)?;
    require(
        url.scheme() == base.scheme()
            && url.host_str() == base.host_str()
            && url.port_or_known_default() == base.port_or_known_default()
            && url.username().is_empty()
            && url.password().is_none()
            && url.origin().ascii_serialization() == base.origin().ascii_serialization()
            && url.path() == joined
            && url.fragment().is_none(),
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
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .pool_max_idle_per_host(0)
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
        route(origin, &self.path)?;
        let p = self
            .path
            .split('?')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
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

#[cfg(test)]
mod checks {
    use super::*;
    use std::collections::HashSet;

    fn profile(origin: &str, issuer: &str) -> Profile {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let bytes = key.verifying_key().to_bytes();
        parse(json!({
            "instanceId":"one",
            "displayName":"One",
            "services":{
                "platformOrigin":origin,
                "gitOrigin":origin,
                "authOrigin":origin
            },
            "oidcIssuerUrl":issuer,
            "catalogRootPublicKeys":[{
                "kid":"one",
                "publicKeyBase64":STANDARD.encode(bytes),
                "sha256Fingerprint":format!("{:x}",Sha256::digest(bytes))
            }]
        }))
        .unwrap()
    }

    #[test]
    fn shared_http_services_with_prefixes_validate() {
        for (origin, issuer) in [
            (
                "http://127.0.0.1:8080/hotel/",
                "http://127.0.0.1:8080/hotel/auth/v1/",
            ),
            ("http://127.0.0.1:3000", "http://127.0.0.1:3000/auth/"),
            (
                "https://[::1]:9443/gateway",
                "https://[::1]:9443/gateway/oidc/",
            ),
            ("http://localhost:8080/base", "http://localhost:8080/base/auth/"),
            ("http://hotel-box:8080/base", "http://hotel-box:8080/base/auth/"),
            (
                "https://hotel.example.test/gateway",
                "https://identity.example.test/realms/main",
            ),
            (
                "http://127.0.0.1:8080/gateway",
                "http://127.0.0.1:8080/other-issuer",
            ),
        ] {
            let p = profile(origin, issuer);
            p.validate().unwrap();
            let s = Services {
                platform_origin: origin.into(),
                git_origin: origin.into(),
                auth_origin: origin.into(),
            };
            validate_distinct_https_services(&s, issuer).unwrap();
        }
        let mut bad = Services {
            platform_origin: "ftp://host/base".into(),
            git_origin: "http://host/base".into(),
            auth_origin: "http://host/base".into(),
        };
        assert!(validate_distinct_https_services(&bad, "http://host/base/auth/").is_err());
        bad.platform_origin = "http://user:pass@host/base".into();
        assert!(validate_distinct_https_services(&bad, "http://host/base/auth/").is_err());
        bad.platform_origin = "http://host/base/../other".into();
        assert!(validate_distinct_https_services(&bad, "http://host/base/auth/").is_ok());
        bad.platform_origin = "http://host/base".into();
        assert!(validate_distinct_https_services(&bad, "http://host/base/auth").is_ok());
        assert!(validate_distinct_https_services(&bad, "http://host/other/auth/").is_ok());
        assert!(validate_distinct_https_services(&bad, "http://other/auth/").is_ok());
        assert!(validate_distinct_https_services(&bad, "ftp://host/auth/").is_err());
        assert!(validate_distinct_https_services(&bad, "http://user@host/auth/").is_err());
    }

    #[test]
    fn custom_service_prefixes_and_independent_issuer_validate() {
        let origin = "http://127.0.0.1:8080/服务 前缀/%E6%B5%8B;v1/";
        let issuer = "https://id.example.test/realms/独立 issuer/%2F;v2";
        let p = profile(origin, issuer);
        p.validate().unwrap();
        let s = Services {
            platform_origin: origin.into(),
            git_origin: origin.into(),
            auth_origin: origin.into(),
        };
        validate_distinct_https_services(&s, issuer).unwrap();
        assert_eq!(
            base_url(origin).unwrap().path(),
            "/%E6%9C%8D%E5%8A%A1%20%E5%89%8D%E7%BC%80/%E6%B5%8B;v1/"
        );
        let routed = route(origin, "/api/v1/auth/me?x=1").unwrap();
        assert_eq!(
            routed.as_str(),
            "http://127.0.0.1:8080/%E6%9C%8D%E5%8A%A1%20%E5%89%8D%E7%BC%80/%E6%B5%8B;v1/api/v1/auth/me?x=1"
        );
        assert_eq!(
            route("http://127.0.0.1:8080/a%2Fb/c%20d;x/", "/api")
                .unwrap()
                .path(),
            "/a%2Fb/c%20d;x/api"
        );
        assert_eq!(
            base_url("http://127.0.0.1:8080/a%2Fb/c%20d/../e;f")
                .unwrap()
                .path(),
            "/a%2Fb/e;f"
        );
        assert!(
            same_base(
                origin,
                "http://127.0.0.1:8080/%E6%9C%8D%E5%8A%A1%20%E5%89%8D%E7%BC%80/%E6%B5%8B;v1"
            )
            .unwrap()
        );
    }

    #[test]
    fn route_keeps_prefix_and_host_boundary() {
        for origin in [
            "http://127.0.0.1:8080/hotel",
            "http://127.0.0.1:8080/hotel/",
        ] {
            let u = route(origin, "/api/v1/auth/me?x=1").unwrap();
            assert_eq!(
                u.as_str(),
                "http://127.0.0.1:8080/hotel/api/v1/auth/me?x=1"
            );
            let g = route(origin, "/alice/app.git/info/refs?service=git-upload-pack").unwrap();
            assert_eq!(g.path(), "/hotel/alice/app.git/info/refs");
            assert_eq!(g.query(), Some("service=git-upload-pack"));
            assert_eq!(g.host_str(), Some("127.0.0.1"));
            assert_eq!(g.port(), Some(8080));
            assert_eq!(route(origin, "/").unwrap().path(), "/hotel/");
        }
        assert_eq!(
            route("https://app.example.test/", "/api/v1/auth/me")
                .unwrap()
                .as_str(),
            "https://app.example.test/api/v1/auth/me"
        );
        for path in [
            "//evil.test/x",
            "/../evil",
            "/a/../b",
            "/a/./b",
            "/%2e%2e/evil",
            "/a\\b",
            "/a;b",
            "/a#b",
            "/a b",
            "relative",
            "",
        ] {
            assert!(
                route("http://127.0.0.1:8080/hotel", path).is_err(),
                "{path}"
            );
        }
        for bad in [
            "ftp://host/base",
            "file:///tmp/x",
            "http://user@host/base",
            "http://host/base?x=1",
            "http://host/base#x",
        ] {
            assert!(route(bad, "/api").is_err(), "{bad}");
        }
        assert_eq!(
            route("http://host//base", "/api").unwrap().path(),
            "//base/api"
        );
        assert_eq!(
            route("http://host/base/../x", "/api").unwrap().path(),
            "/x/api"
        );
    }

    #[test]
    fn roles_have_distinct_vault_keys_on_shared_origin() {
        let origin = "http://127.0.0.1:8080/hotel/";
        let p = profile(origin, "http://127.0.0.1:8080/hotel/auth/v1/");
        let mut keys = HashSet::new();
        for service in ["platform", "git", "auth", "session"] {
            assert!(keys.insert(p.key(service)), "{service}");
        }
        let mut other = p.clone();
        other.instance_id = "two".into();
        assert_ne!(p.key("platform"), other.key("platform"));
        other = p.clone();
        other.services.git_origin = "http://127.0.0.1:8080/git/".into();
        assert_ne!(p.key("git"), other.key("git"));
    }

    #[test]
    fn proxy_paths_validate_against_application_prefix() {
        let origin = "http://127.0.0.1:8080/hotel/";
        let req = |path: &str| {
            parse::<Request>(json!({
                "expectedGeneration":7,
                "method":"GET",
                "path":path,
                "headers":{"accept":"x"}
            }))
            .unwrap()
            .validate(origin)
        };
        assert!(req("/api/v1/auth/me").is_ok());
        for bad in [
            "/api/v1/auth/native/session",
            "/api/v1/forgejo/repos/42/git-credentials",
            "/api/v1/foo/../auth/native/session",
            "/api/v1/%61uth/native/session",
            "//other",
            "/api/v1/a\\b",
        ] {
            assert!(req(bad).is_err(), "{bad}");
        }
        let r = parse::<Request>(json!({
            "expectedGeneration":7,
            "method":"GET",
            "path":"/api/v1/auth/me",
            "headers":{"cookie":"x"}
        }))
        .unwrap();
        assert!(r.validate(origin).is_err());
    }

    #[test]
    fn git_response_origins_match_exact_base() {
        assert!(
            same_base(
                "http://127.0.0.1:8080/hotel/",
                "http://127.0.0.1:8080/hotel"
            )
            .unwrap()
        );
        assert!(same_base("https://[::1]:9443/a/", "https://[::1]:9443/a").unwrap());
        assert!(
            !same_base(
                "http://127.0.0.1:8080/hotel",
                "http://127.0.0.1:8080/hotel2"
            )
            .unwrap()
        );
        assert!(
            !same_base(
                "http://127.0.0.1:8080/hotel",
                "http://127.0.0.1:8080"
            )
            .unwrap()
        );
        assert!(
            !same_base(
                "http://127.0.0.1:8080/hotel",
                "http://127.0.0.1:8081/hotel"
            )
            .unwrap()
        );
        assert!(
            !same_base(
                "http://127.0.0.1:8080/hotel",
                "https://127.0.0.1:8080/hotel"
            )
            .unwrap()
        );
        assert!(clean_http_url("http://user:pass@host/x").is_err());
        assert!(clean_http_url("http://host/x?token=1").is_err());
        assert!(clean_http_url("http://host/x#frag").is_err());
        assert!(clean_http_url("http://host/x").is_ok());
    }
}
