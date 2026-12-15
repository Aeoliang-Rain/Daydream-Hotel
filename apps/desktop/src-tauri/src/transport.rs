use super::*;
use reqwest::{
    header::{HeaderName, HeaderValue},
    Client, RequestBuilder, Response,
};
use std::collections::HashSet;

pub(crate) const PROTOCOL_VIOLATION: &str = "PROTOCOL_VIOLATION";
pub(crate) const REQUEST_FORBIDDEN: &str = "REQUEST_FORBIDDEN";
pub(crate) const TIMEOUT: &str = "TIMEOUT";
pub(crate) const PAYLOAD_TOO_LARGE: &str = "PAYLOAD_TOO_LARGE";

const FORBIDDEN_HEADER_NAMES: &[&str] = &[
    "host",
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "content-type",
    "content-length",
    "content-encoding",
    "accept-encoding",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "upgrade",
    "keep-alive",
    "te",
    "trailer",
    "expect",
    "origin",
    "referer",
    "forwarded",
    "via",
    "x-real-ip",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
    "x-catalog-service",
];
const FORBIDDEN_HEADER_PREFIXES: &[&str] = &[
    "sec-websocket-",
    "sec-fetch-",
    "x-daydream-",
    "x-internal-",
    "x-forwarded-",
    "x-webauth-",
    "x-forgejo-",
];
const MAX_CUSTOM_HEADERS: usize = 64;
const MAX_CUSTOM_HEADER_NAME: usize = 128;
const MAX_CUSTOM_HEADER_VALUE: usize = 2048;
const MAX_CUSTOM_HEADER_TOTAL: usize = 16 * 1024;
const MAX_MERGED_HEADERS: usize = 128;
const MAX_MERGED_TOTAL: usize = 32 * 1024;

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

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

pub(super) fn valid_custom_headers(headers: &[CustomHeader]) -> Res<Vec<CustomHeader>> {
    require(headers.len() <= MAX_CUSTOM_HEADERS)?;
    let mut seen = HashSet::new();
    let mut total = 0usize;
    let mut normalized = Vec::with_capacity(headers.len());
    for header in headers {
        let name = header.name.trim();
        let value = header.value.trim();
        require(!name.is_empty() && !value.is_empty())?;
        require(name.len() <= MAX_CUSTOM_HEADER_NAME && value.len() <= MAX_CUSTOM_HEADER_VALUE)?;
        // Visible ASCII plus horizontal tab is the exact shared character set.
        let valid_char = |c: char| c == '\t' || matches!(c, '\x20'..='\x7e');
        require(
            header.name.chars().all(valid_char)
                && header.value.chars().all(valid_char)
                && name.chars().all(valid_char)
                && value.chars().all(valid_char),
        )?;
        let lower = name.to_ascii_lowercase();
        require(
            !FORBIDDEN_HEADER_NAMES.contains(&lower.as_str())
                && !FORBIDDEN_HEADER_PREFIXES
                    .iter()
                    .any(|prefix| lower.starts_with(prefix)),
        )?;
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| DENY)?;
        HeaderValue::from_str(value).map_err(|_| DENY)?;
        require(seen.insert(lower))?;
        total = total
            .checked_add(name.len() + value.len())
            .ok_or(DENY)?;
        require(total <= MAX_CUSTOM_HEADER_TOTAL)?;
        normalized.push(CustomHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(normalized)
}

// Merges manual and server-discovered headers for one service. Manual headers
// win over same-name discovered headers (case-insensitive) without being
// treated as a duplicate; each group is validated independently first. The
// merged result is bounded by 128 entries / 32 KiB and fails closed instead of
// truncating.
pub(super) fn merge_custom_headers(
    manual: &[CustomHeader],
    discovered: &[CustomHeader],
) -> Res<Vec<CustomHeader>> {
    let manual = valid_custom_headers(manual)?;
    let discovered = valid_custom_headers(discovered)?;
    let mut seen = HashSet::new();
    let mut merged = Vec::with_capacity(manual.len() + discovered.len());
    for header in manual {
        seen.insert(header.name.to_ascii_lowercase());
        merged.push(header);
    }
    for header in discovered {
        if seen.insert(header.name.to_ascii_lowercase()) {
            merged.push(header);
        }
    }
    require(merged.len() <= MAX_MERGED_HEADERS)?;
    let mut total = 0usize;
    for header in &merged {
        total = total
            .checked_add(header.name.len() + header.value.len())
            .ok_or(DENY)?;
        require(total <= MAX_MERGED_TOTAL)?;
    }
    Ok(merged)
}

// Maps a non-success HTTP status to a recoverable client error code. 3xx stays
// a permanent protocol violation, 401 is handled by the caller as an auth
// invalidation, and unknown 4xx are treated as forbidden requests.
pub(super) fn status_error_code(status: u16) -> &'static str {
    match status {
        300..=399 => PROTOCOL_VIOLATION,
        400 | 422 => "VALIDATION_FAILED",
        401 => "AUTH_REQUIRED",
        403 => REQUEST_FORBIDDEN,
        404 => "RESOURCE_NOT_FOUND",
        408 | 504 => TIMEOUT,
        409 => "CONFLICT_VERSION",
        413 => PAYLOAD_TOO_LARGE,
        429 => "RATE_LIMITED",
        500..=599 => NET,
        _ => REQUEST_FORBIDDEN,
    }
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
    if r.status().is_redirection() {
        return Err(PROTOCOL_VIOLATION);
    }
    if r.content_length().is_some_and(|len| len > max as u64) {
        return Err(PAYLOAD_TOO_LARGE);
    }
    let mut v = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|err| if err.is_timeout() { TIMEOUT } else { NET })?
    {
        if chunk.len() > max.saturating_sub(v.len()) {
            return Err(PAYLOAD_TOO_LARGE);
        }
        v.extend_from_slice(&chunk)
    }
    Ok(v)
}
pub(super) async fn json_response(req: RequestBuilder) -> Res<Value> {
    let r = req
        .send()
        .await
        .map_err(|err| if err.is_timeout() { TIMEOUT } else { NET })?;
    if r.status() == 401 {
        return Err("AUTH_REQUIRED");
    }
    if !r.status().is_success() {
        let status=r.status().as_u16();
        if matches!(status, 400 | 403 | 409 | 422 | 503) {
            if let Ok(body)=bytes(r,16384).await {
                if let Ok(value)=serde_json::from_slice::<Value>(&body) {
                    match value["error"]["code"].as_str() {
                        Some("REPO_ALREADY_EXISTS")=>return Err("REPO_ALREADY_EXISTS"),
                        Some("REPO_SETUP_PENDING")=>return Err("REPO_SETUP_PENDING"),
                        Some("FORGE_UNAVAILABLE")=>return Err("FORGE_UNAVAILABLE"),
                        Some("INVITE_INVALID")=>return Err("INVITE_INVALID"),
                        Some("DUPLICATE_ENTRY")=>return Err("DUPLICATE_ENTRY"),
                        Some("VALIDATION_FAILED")=>return Err("VALIDATION_FAILED"),
                        Some("FORBIDDEN_ROLE") if status==403 => return Err("FORBIDDEN_ROLE"),
                        Some("INVITE_TARGET_MISMATCH")=>return Err("INVITE_TARGET_MISMATCH"),
                        _=>{}
                    }
                }
            }
        }
        return Err(status_error_code(status));
    }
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
    pub custom_headers: Vec<CustomHeader>,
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
        for header in &self.custom_headers {
            req = req.header(header.name.as_str(), header.value.as_str());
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
fn valid_media_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn valid_media_declare(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("orig=") else {
        return false;
    };
    let Some((orig, thumb)) = rest.split_once(";thumb=") else {
        return false;
    };
    !orig.is_empty()
        && orig.len() <= 8
        && orig.bytes().all(|b| b.is_ascii_digit())
        && !thumb.is_empty()
        && thumb.len() <= 5
        && thumb.bytes().all(|b| b.is_ascii_digit())
}
impl Request {
    pub fn validate(&self, origin: &str) -> Res<()> {
        route(origin, &self.path).map_err(|_| REQUEST_FORBIDDEN)?;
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
        )
        .map_err(|_| REQUEST_FORBIDDEN)?;
        let media_upload = self.method == "POST" && p == "/api/v1/chat/media/upload";
        let mut seen = HashSet::new();
        for (k, v) in &self.headers {
            let name = k.to_ascii_lowercase();
            let allowed = matches!(
                name.as_str(),
                "accept"
                    | "content-type"
                    | "x-daydream-caller-scope"
                    | "x-daydream-sandbox-gen"
            ) || (media_upload
                && match name.as_str() {
                    "x-daydream-idempotency-key" => valid_media_idempotency_key(v),
                    "x-daydream-media-declare" => valid_media_declare(v),
                    _ => false,
                });
            if !allowed || !seen.insert(name) || HeaderValue::try_from(v).is_err() {
                return Err(REQUEST_FORBIDDEN);
            }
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
fn scan_token_body(body: &[u8], secrets: &[&str]) -> Res<()> {
    for secret in secrets {
        if secret.is_empty()
            || body
                .windows(secret.len())
                .any(|window| window == secret.as_bytes())
        {
            return Err(PROTOCOL_VIOLATION);
        }
    }
    Ok(())
}
fn allowed_file_mime(primary_mime: &str) -> bool {
    matches!(
        primary_mime,
        "image/webp"
            | "image/jpeg"
            | "image/gif"
            | "image/png"
            | "text/plain"
            | "application/pdf"
            | "application/json"
    )
}
fn catalog_manifest_limit(path: &str) -> Option<usize> {
    if path == "/api/v1/catalog" {
        return Some(256 * 1024);
    }
    let rest = path.strip_prefix("/api/v1/catalog/packages/")?;
    let mut parts = rest.split('/');
    let uuid = parts.next()?;
    let digest = parts.next()?;
    (parts.next().is_none() && is_lower_uuid(uuid) && is_lower_hex(digest, 64))
        .then_some(64 * 1024)
}
fn catalog_asset_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/catalog/packages/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 4
        && is_lower_uuid(parts[0])
        && is_lower_hex(parts[1], 64)
        && parts[2] == "assets"
        && is_lower_hex(parts[3], 64)
}
fn chat_media_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/chat/media/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let id = parts.next().unwrap_or("");
    let kind = parts.next().unwrap_or("");
    parts.next().is_none()
        && is_lower_uuid(id)
        && matches!(kind, "original" | "thumbnail")
}
fn file_uuid(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/api/v1/files/")?;
    (!rest.contains('/') && is_lower_uuid(rest)).then_some(rest)
}
impl Host {
    pub(super) fn api(&self, g: u64) -> Res<Api> {
        let s = self.at(g)?;
        let profile = s.active()?.clone();
        let custom_headers = s.effective_headers(
            &profile,
            "platform",
            &profile.services.platform_origin,
        )?;
        Ok(Api {
            profile,
            client: self.net.platform.clone(),
            custom_headers,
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
        for (k, v) in &input.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(body) = &input.body_base64 {
            req = req.body(STANDARD.decode(body).map_err(|_| PROTOCOL_VIOLATION)?)
        }
        let mut stop = self.at(g)?.stop.subscribe();
        let r = tokio::select! {
            biased;
            _ = stop.changed() => return Err(CHANGED),
            r = req.send() => r.map_err(|err| if err.is_timeout() { TIMEOUT } else { NET })?,
        };
        let status = r.status().as_u16();
        if status == 401 {
            self.revoke(g, "revoked")?;
            return Err("AUTH_REQUIRED");
        }
        if r.status().is_redirection() {
            return Err(PROTOCOL_VIOLATION);
        }
        for value in r.headers().values() {
            value.to_str().map_err(|_| PROTOCOL_VIOLATION)?;
        }
        let mut headers = HashMap::new();
        for k in ["content-type", "x-daydream-file"] {
            if let Some(v) = r.headers().get(k) {
                headers.insert(k, v.to_str().map_err(|_| PROTOCOL_VIOLATION)?.to_owned());
            }
        }
        let mut body = bytes(r, 26 * 1024 * 1024).await?;
        let secrets = [session.token.as_str()];
        for secret in secrets {
            if secret.is_empty() || headers.values().any(|v| v.contains(secret)) {
                return Err(PROTOCOL_VIOLATION);
            }
        }
        let primary_mime = headers
            .get("content-type")
            .map(|ct| {
                ct.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let get_path = (input.method == "GET" && !input.path.contains('?'))
            .then_some(input.path.as_str());
        let mut preserve_raw = false;
        if status == 204 {
            if get_path != Some("/api/v1/catalog") || !body.is_empty() {
                return Err(PROTOCOL_VIOLATION);
            }
            preserve_raw = true;
        } else if status == 200 {
            if let Some(path) = get_path {
                if let Some(limit) = catalog_manifest_limit(path) {
                    if primary_mime != "application/json" {
                        return Err(PROTOCOL_VIOLATION);
                    }
                    if body.len() > limit {
                        return Err(PAYLOAD_TOO_LARGE);
                    }
                    std::str::from_utf8(&body).map_err(|_| PROTOCOL_VIOLATION)?;
                    let v: Value =
                        serde_json::from_slice(&body).map_err(|_| PROTOCOL_VIOLATION)?;
                    if !clean(&v, &secrets) {
                        return Err(PROTOCOL_VIOLATION);
                    }
                    scan_token_body(&body, &secrets)?;
                    preserve_raw = true;
                } else if catalog_asset_path(path) || chat_media_path(path) {
                    if primary_mime != "application/octet-stream" {
                        return Err(PROTOCOL_VIOLATION);
                    }
                    scan_token_body(&body, &secrets)?;
                    preserve_raw = true;
                } else if let Some(id) = file_uuid(path) {
                    if headers.get("x-daydream-file").map(String::as_str) != Some(id)
                        || !allowed_file_mime(&primary_mime)
                    {
                        return Err(PROTOCOL_VIOLATION);
                    }
                    scan_token_body(&body, &secrets)?;
                    preserve_raw = true;
                }
            }
        }
        if !preserve_raw {
            if primary_mime == "application/json" {
                let v: Value =
                    serde_json::from_slice(&body).map_err(|_| PROTOCOL_VIOLATION)?;
                if !clean(&v, &secrets) {
                    return Err(PROTOCOL_VIOLATION);
                }
                body = serde_json::to_vec(&v).map_err(|_| PROTOCOL_VIOLATION)?;
                scan_token_body(&body, &secrets)?;
            } else {
                if !(200..300).contains(&status) {
                    return Err(status_error_code(status));
                }
                if !headers
                    .get("x-daydream-file")
                    .is_some_and(|value| !value.is_empty())
                    || !allowed_file_mime(&primary_mime)
                {
                    return Err(PROTOCOL_VIOLATION);
                }
                scan_token_body(&body, &secrets)?;
            }
        }
        Ok(json!({"status":status,"headers":headers,"bodyBase64":STANDARD.encode(&body)}))
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::HashSet;

    fn profile(origin: &str, issuer: &str) -> Profile {
        let key = SigningKey::from_bytes(&[9; 32]);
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
    fn header(name: &str, value: &str) -> CustomHeader {
        CustomHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn shared_custom_header_fixture_vectors() {
        let fixture = include_str!(
            "../../../../packages/contracts/fixtures/custom-header-vectors.json"
        );
        let document: Value = serde_json::from_str(fixture).unwrap();
        let cases = document["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let input = header(
                case["name"].as_str().unwrap(),
                case["value"].as_str().unwrap(),
            );
            let valid = case["valid"].as_bool().unwrap();
            let result = valid_custom_headers(&[input]);
            assert_eq!(result.is_ok(), valid, "{case}");
            if let Some(expected) = case.get("expected") {
                let normalized = result.unwrap();
                assert_eq!(normalized.len(), 1);
                assert_eq!(normalized[0].name, expected["name"].as_str().unwrap());
                assert_eq!(normalized[0].value, expected["value"].as_str().unwrap());
            }
        }
    }

    #[test]
    fn status_codes_map_to_stable_errors() {
        for (status, expected) in [
            (300, PROTOCOL_VIOLATION),
            (399, PROTOCOL_VIOLATION),
            (400, "VALIDATION_FAILED"),
            (401, "AUTH_REQUIRED"),
            (403, REQUEST_FORBIDDEN),
            (404, "RESOURCE_NOT_FOUND"),
            (408, TIMEOUT),
            (409, "CONFLICT_VERSION"),
            (413, PAYLOAD_TOO_LARGE),
            (418, REQUEST_FORBIDDEN),
            (422, "VALIDATION_FAILED"),
            (429, "RATE_LIMITED"),
            (500, NET),
            (504, TIMEOUT),
            (599, NET),
            (600, REQUEST_FORBIDDEN),
        ] {
            assert_eq!(status_error_code(status), expected, "status {status}");
        }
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
            (
                "https://example.test/gateway",
                "https://identity.example.test/realms/main",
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
            assert_eq!(req(bad), Err(REQUEST_FORBIDDEN), "{bad}");
        }
        let r = parse::<Request>(json!({
            "expectedGeneration":7,
            "method":"GET",
            "path":"/api/v1/auth/me",
            "headers":{"cookie":"x"}
        }))
        .unwrap();
        assert_eq!(r.validate(origin), Err(REQUEST_FORBIDDEN));
    }

    #[test]
    fn custom_header_validation_blacklist_limits_and_duplicates() {
        for name in [
            "Host",
            "Cookie",
            "Set-Cookie",
            "Authorization",
            "Proxy-Authorization",
            "Content-Type",
            "Content-Length",
            "Content-Encoding",
            "Accept-Encoding",
            "Transfer-Encoding",
            "Connection",
            "Proxy-Connection",
            "Upgrade",
            "Keep-Alive",
            "TE",
            "Trailer",
            "Expect",
            "Origin",
            "Referer",
            "Forwarded",
            "Via",
            "X-Real-IP",
            "X-HTTP-Method-Override",
            "X-Method-Override",
            "X-Original-URL",
            "X-Rewrite-URL",
            "Sec-WebSocket-Key",
            "Sec-Fetch-Mode",
            "X-Daydream-Client",
            "X-Internal-Auth",
            "X-Forwarded-Host",
        ] {
            assert!(valid_custom_headers(&[header(name, "v")]).is_err(), "{name}");
        }
        for name in [
            "X-Gateway-Route",
            "CF-Access-Client-Id",
            "Authorization-Extra",
            "User-Agent",
            "x-api-key",
        ] {
            let normalized = valid_custom_headers(&[header(name, " value ")]).unwrap();
            assert_eq!(normalized[0].name, name);
            assert_eq!(normalized[0].value, "value");
        }
        for bad in [
            header("X-Test", ""),
            header("", "v"),
            header("X-Test", "a\r\nb"),
            header("X-Test", "a\u{0000}b"),
            header("X Test", "v"),
        ] {
            assert!(valid_custom_headers(&[bad]).is_err());
        }
        assert!(valid_custom_headers(&[header("X-Test", &"v".repeat(2048))]).is_ok());
        assert!(valid_custom_headers(&[header("X-Test", &"v".repeat(2049))]).is_err());
        assert!(valid_custom_headers(&[header(&"x".repeat(128), "v")]).is_ok());
        assert!(valid_custom_headers(&[header(&"x".repeat(129), "v")]).is_err());
        let mut many = Vec::new();
        for i in 0..64 {
            many.push(header(&format!("X-H{i}"), "v"));
        }
        assert!(valid_custom_headers(&many).is_ok());
        many.push(header("X-H64", "v"));
        assert!(valid_custom_headers(&many).is_err());
        let mut total = Vec::new();
        for i in 0..9 {
            total.push(header(&format!("X-Big-{i}"), &"v".repeat(2048)));
        }
        assert!(valid_custom_headers(&total).is_err());
        assert!(valid_custom_headers(&[header("X-Dup", "1"), header("x-dup", "2")]).is_err());
    }

    #[test]
    fn media_headers_are_limited_to_exact_upload() {
        let origin = "http://127.0.0.1:8080/hotel/";
        let validate = |method: &str, path: &str, headers: Value| {
            parse::<Request>(json!({
                "expectedGeneration":7,
                "method":method,
                "path":path,
                "headers":headers
            }))
            .unwrap()
            .validate(origin)
        };
        let valid_headers = json!({
            "content-type":"application/octet-stream",
            "x-daydream-idempotency-key":"abc_DEF-123",
            "x-daydream-media-declare":"orig=12345678;thumb=12345"
        });
        assert!(validate("POST", "/api/v1/chat/media/upload", valid_headers.clone()).is_ok());
        for bad in [
            json!({"x-daydream-idempotency-key":""}),
            json!({"x-daydream-idempotency-key":"a".repeat(101)}),
            json!({"x-daydream-idempotency-key":"bad value"}),
            json!({"x-daydream-media-declare":"orig=123456789;thumb=1"}),
            json!({"x-daydream-media-declare":"orig=123;thumb=123456"}),
            json!({"x-daydream-media-declare":"orig=123;thumb=1;x=1"}),
            json!({"x-daydream-media-declare":"orig=;thumb=0"}),
        ] {
            assert_eq!(
                validate("POST", "/api/v1/chat/media/upload", bad),
                Err(REQUEST_FORBIDDEN)
            );
        }
        assert_eq!(
            validate(
                "GET",
                "/api/v1/chat/media/upload",
                json!({"x-daydream-idempotency-key":"ok"})
            ),
            Err(REQUEST_FORBIDDEN)
        );
        assert_eq!(
            validate(
                "POST",
                "/api/v1/chat/messages",
                json!({"x-daydream-idempotency-key":"ok"})
            ),
            Err(REQUEST_FORBIDDEN)
        );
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
