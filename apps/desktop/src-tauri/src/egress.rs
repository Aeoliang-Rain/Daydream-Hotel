use super::*;
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    Client, Method, RequestBuilder,
};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_REQUEST_BYTES: usize = 1_048_576;
const MAX_RESPONSE_BYTES: usize = 8_388_608;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 15_000;
const MAX_CONCURRENCY: usize = 4;
const MAX_GLOBAL_CONCURRENCY: usize = 16;
const MAX_TRACKED_SLOTS: usize = 64;
const MAX_REDIRECTS: usize = 3;

const REQUEST_HEADER_ALLOWLIST: [&str; 6] = [
    "accept",
    "accept-language",
    "content-type",
    "authorization",
    "if-none-match",
    "if-modified-since",
];

const RESPONSE_HEADER_ALLOWLIST: [&str; 6] = [
    "content-type",
    "content-length",
    "etag",
    "last-modified",
    "cache-control",
    "retry-after",
];

const FORBIDDEN_X_HEADER_SEGMENTS: [&str; 28] = [
    "daydream",
    "internal",
    "forwarded",
    "http",
    "original",
    "rewrite",
    "real",
    "proxy",
    "method",
    "sec",
    "host",
    "origin",
    "referer",
    "cookie",
    "authorization",
    "csrf",
    "xsrf",
    "accel",
    "envoy",
    "remote",
    "client",
    "cluster",
    "override",
    "gateway",
    "cf",
    "amzn",
    "google",
    "azure",
];

const RESERVED_LOCAL_SUFFIXES: [&str; 9] = [
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".intranet",
    ".corp",
    ".localdomain",
    ".invalid",
];

const EGRESS_METHODS: [&str; 6] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EgressErrorCode {
    Blocked,
    NotDeclared,
    RedirectBlocked,
    Timeout,
    ResponseTooLarge,
    UpstreamError,
    RateLimited,
}

impl EgressErrorCode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "NET_BLOCKED",
            Self::NotDeclared => "NET_NOT_DECLARED",
            Self::RedirectBlocked => "NET_REDIRECT_BLOCKED",
            Self::Timeout => "NET_TIMEOUT",
            Self::ResponseTooLarge => "NET_RESPONSE_TOO_LARGE",
            Self::UpstreamError => "NET_UPSTREAM_ERROR",
            Self::RateLimited => "RATE_LIMITED",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EgressError {
    pub(crate) code: EgressErrorCode,
    pub(crate) message: String,
}

impl EgressError {
    pub(crate) fn new(code: EgressErrorCode, message: impl Into<String>) -> Self {
        let message: String = message.into().chars().take(240).collect();
        Self { code, message }
    }

    pub(crate) fn envelope(&self) -> Value {
        json!({
            "ok": false,
            "code": self.code.as_str(),
            "message": self.message,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeclaredEndpoint {
    #[allow(dead_code)]
    pub(crate) id: String,
    pub(crate) origin: String,
    pub(crate) paths: Vec<String>,
    pub(crate) methods: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EgressRequestInput {
    pub(crate) expected_generation: u64,
    pub(crate) app_slug: String,
    #[serde(default)]
    pub(crate) app_key: Option<String>,
    pub(crate) url: String,
    pub(crate) method: String,
    #[serde(default)]
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body_base64: Option<String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) endpoints: Vec<DeclaredEndpoint>,
}

pub(crate) struct EgressPermit {
    _app: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

pub(crate) struct EgressLimiter {
    global: Arc<Semaphore>,
    slots: std::sync::Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl EgressLimiter {
    pub(crate) fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(MAX_GLOBAL_CONCURRENCY)),
            slots: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn try_acquire(&self, app_key: &str) -> Result<EgressPermit, EgressError> {
        let global_permit = self.global.clone().try_acquire_owned().map_err(|_| {
            EgressError::new(
                EgressErrorCode::RateLimited,
                "too many concurrent egress requests across host",
            )
        })?;
        let semaphore = {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slots.len() >= MAX_TRACKED_SLOTS && !slots.contains_key(app_key) {
                slots.retain(|_, sem| {
                    Arc::strong_count(sem) > 1 || sem.available_permits() < MAX_CONCURRENCY
                });
            }
            slots
                .entry(app_key.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_CONCURRENCY)))
                .clone()
        };
        let app_permit = semaphore.try_acquire_owned().map_err(|_| {
            EgressError::new(
                EgressErrorCode::RateLimited,
                "too many concurrent egress requests for this app",
            )
        })?;
        Ok(EgressPermit {
            _app: app_permit,
            _global: global_permit,
        })
    }
}

fn public_ipv4(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    let [a, b, c, _] = ip.octets();
    let blocked = a == 0
        || a == 10
        || (a == 100 && (b & 0xc0) == 64)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xf0) == 16)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a & 0xf0) == 224
        || (a & 0xf0) == 240;
    if blocked {
        None
    } else {
        Some(ip)
    }
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    let blocked = (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0)
        || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010)
        || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020)
        || segs[0] == 0x2002;
    !blocked
}

pub(crate) fn is_public_ip(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => public_ipv4(v4).map(IpAddr::V4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return public_ipv4(mapped).map(IpAddr::V4);
            }
            if is_public_ipv6(v6) {
                Some(IpAddr::V6(v6))
            } else {
                None
            }
        }
    }
}

fn has_control_or_space(value: &str) -> bool {
    value
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
}

fn has_traversal_sequence(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.contains("..")
        || path.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || has_control_or_space(path)
}

fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
        })
}

fn normalize_header_name(name: &str) -> Option<String> {
    is_header_token(name).then(|| name.to_ascii_lowercase())
}

fn is_safe_x_header(lower: &str) -> bool {
    let mut parts = lower.split('-');
    if parts.next() != Some("x") {
        return false;
    }
    let Some(second) = parts.next() else {
        return false;
    };
    if second.is_empty()
        || !second
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || FORBIDDEN_X_HEADER_SEGMENTS.contains(&second)
    {
        return false;
    }
    parts.all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

pub(crate) fn is_allowed_egress_request_header(name: &str) -> bool {
    let Some(lower) = normalize_header_name(name) else {
        return false;
    };
    REQUEST_HEADER_ALLOWLIST.contains(&lower.as_str()) || is_safe_x_header(&lower)
}

pub(crate) fn is_allowed_egress_response_header(name: &str) -> bool {
    let Some(lower) = normalize_header_name(name) else {
        return false;
    };
    if lower == "set-cookie" {
        return false;
    }
    RESPONSE_HEADER_ALLOWLIST.contains(&lower.as_str()) || is_safe_x_header(&lower)
}

fn validate_header_value(value: &str) -> Result<(), EgressError> {
    let blocked = |message: &str| EgressError::new(EgressErrorCode::Blocked, message);
    if value.len() > 8192 || value.chars().any(char::is_control) {
        return Err(blocked("invalid request header value"));
    }
    HeaderValue::try_from(value).map_err(|_| blocked("invalid request header value"))?;
    Ok(())
}

pub(crate) fn normalize_request_headers(
    headers: &HashMap<String, String>,
) -> Result<HashMap<String, String>, EgressError> {
    let blocked = |message: &str| EgressError::new(EgressErrorCode::Blocked, message);
    let mut normalized = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        let lower =
            normalize_header_name(name).ok_or_else(|| blocked("invalid request header name"))?;
        if !is_allowed_egress_request_header(&lower) {
            return Err(blocked("request header is not allowed"));
        }
        validate_header_value(value)?;
        if normalized.contains_key(&lower) {
            return Err(blocked("duplicate request header"));
        }
        normalized.insert(lower, value.clone());
    }
    Ok(normalized)
}

pub(crate) fn filter_response_headers(headers: &HeaderMap) -> HashMap<String, String> {
    let mut filtered: HashMap<String, String> = HashMap::new();
    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if !is_allowed_egress_response_header(&lower) {
            continue;
        }
        let Ok(text) = value.to_str() else {
            continue;
        };
        let captured: String = text.chars().take(2048).collect();
        if let Some(existing) = filtered.get_mut(&lower) {
            if existing.len() + captured.len() + 2 <= 8192 {
                existing.push_str(", ");
                existing.push_str(&captured);
            }
        } else {
            filtered.insert(lower, captured);
        }
    }
    filtered
}

fn decode_body(body_base64: Option<&str>) -> Result<Option<Vec<u8>>, EgressError> {
    let blocked = |message: &str| EgressError::new(EgressErrorCode::Blocked, message);
    let Some(encoded) = body_base64 else {
        return Ok(None);
    };
    if encoded.len() > (MAX_REQUEST_BYTES / 3 + 1) * 4 {
        return Err(blocked("request body exceeds limit"));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| blocked("invalid request body encoding"))?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(blocked("request body exceeds limit"));
    }
    Ok(Some(bytes))
}

fn is_reserved_host(host: &str) -> bool {
    host == "localhost"
        || RESERVED_LOCAL_SUFFIXES
            .iter()
            .any(|suffix| host.ends_with(*suffix) || host == suffix.trim_start_matches('.'))
}

fn is_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let Some(rest) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn validate_egress_origin(
    raw: &str,
    forbidden: &HashSet<String>,
) -> Result<String, EgressError> {
    let blocked = |message: &str| EgressError::new(EgressErrorCode::Blocked, message);
    if raw.len() < 9
        || raw.len() > 261
        || has_control_or_space(raw)
        || raw.contains('@')
        || raw.contains('*')
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(blocked("invalid egress origin"));
    }
    let Some(authority) = raw.strip_prefix("https://") else {
        return Err(blocked("only https origins are allowed"));
    };
    if authority.is_empty()
        || authority.contains(':')
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('*')
    {
        return Err(blocked("invalid egress origin authority"));
    }
    let parsed = Url::parse(raw).map_err(|_| blocked("invalid egress origin"))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(blocked("unsafe egress origin"));
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.to_ascii_lowercase(),
        _ => return Err(blocked("IP literal hosts are not allowed")),
    };
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return Err(blocked("invalid egress host"));
    }
    if is_reserved_host(&host) {
        return Err(blocked("reserved host is not allowed"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(blocked("single-label hosts are not allowed"));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
            })
            || !label
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            || !label
                .as_bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(blocked("invalid egress host label"));
        }
    }
    let Some(final_label) = labels.last() else {
        return Err(blocked("invalid egress host"));
    };
    if final_label.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(blocked("numeric hosts are not allowed"));
    }
    if labels.iter().all(|label| is_numeric_label(label)) {
        return Err(blocked("numeric hosts are not allowed"));
    }
    let canonical_origin = format!("https://{host}");
    if raw != canonical_origin.as_str() {
        return Err(blocked("non-canonical egress origin"));
    }
    if forbidden.contains(&canonical_origin) {
        return Err(blocked("origin is blocked by the active instance profile"));
    }
    Ok(canonical_origin)
}

fn matches_declared_path(pathname: &str, declared: &str) -> bool {
    if declared.is_empty()
        || declared.len() > 256
        || !declared.starts_with('/')
        || has_traversal_sequence(declared)
        || declared.contains(['?', '#'])
    {
        return false;
    }
    if declared == "/" {
        return pathname.starts_with('/');
    }
    if pathname == declared {
        return true;
    }
    if declared.ends_with('/') {
        pathname.starts_with(declared)
    } else {
        pathname
            .strip_prefix(declared)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn is_allowed_method(method: &str) -> bool {
    EGRESS_METHODS.contains(&method)
}

#[derive(Clone, Debug)]
pub(crate) struct ValidatedTarget {
    pub(crate) url: Url,
    pub(crate) origin: String,
    pub(crate) host: String,
}

#[derive(Clone, Debug)]
pub(crate) struct EgressRequestState {
    pub(crate) target: ValidatedTarget,
    pub(crate) method: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Option<Vec<u8>>,
}

pub(crate) fn validate_egress_url(
    raw: &str,
    method: &str,
    endpoints: &[DeclaredEndpoint],
    forbidden: &HashSet<String>,
) -> Result<ValidatedTarget, EgressError> {
    let blocked = |message: &str| EgressError::new(EgressErrorCode::Blocked, message);
    if raw.len() < 10
        || raw.len() > 8192
        || has_control_or_space(raw)
        || raw.contains('\\')
        || raw.contains('#')
    {
        return Err(blocked("invalid egress URL"));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(blocked("only https URLs are allowed"));
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains(':')
        || authority.contains('[')
        || authority.contains(']')
        || authority.contains('*')
    {
        return Err(blocked("invalid egress URL authority"));
    }
    let origin = validate_egress_origin(&format!("https://{authority}"), forbidden)?;
    let url = Url::parse(raw).map_err(|_| blocked("invalid egress URL"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return Err(blocked("unsafe egress URL components"));
    }
    if url.origin().ascii_serialization() != origin {
        return Err(blocked("invalid egress origin"));
    }
    let remainder = &rest[authority_end..];
    let raw_path = remainder
        .split_once('?')
        .map_or(remainder, |(path, _)| path);
    if !raw_path.is_empty() && !raw_path.starts_with('/') {
        return Err(blocked("invalid egress path"));
    }
    if has_traversal_sequence(raw_path) {
        return Err(blocked("egress path contains forbidden sequence"));
    }
    let upper_method = method.to_ascii_uppercase();
    if !is_allowed_method(&upper_method) {
        return Err(blocked("unsupported egress method"));
    }
    let pathname = url.path();
    if !endpoints.iter().any(|endpoint| {
        endpoint.origin == origin
            && endpoint
                .methods
                .iter()
                .any(|declared| declared.eq_ignore_ascii_case(&upper_method))
            && endpoint
                .paths
                .iter()
                .any(|declared| matches_declared_path(pathname, declared))
    }) {
        return Err(EgressError::new(
            EgressErrorCode::NotDeclared,
            "endpoint is not declared for this app",
        ));
    }
    Ok(ValidatedTarget {
        url,
        origin,
        host: authority.to_owned(),
    })
}

fn location_raw_path(location: &str) -> &str {
    let rest = if let Some(index) = location.find("://") {
        let after = &location[index + 3..];
        match after.find(['/', '?', '#']) {
            Some(position) if after.as_bytes().get(position) == Some(&b'/') => &after[position..],
            _ => "",
        }
    } else {
        location
    };
    match rest.find(['?', '#']) {
        Some(position) => &rest[..position],
        None => rest,
    }
}

fn remove_header(headers: &mut HashMap<String, String>, name: &str) {
    let keys: Vec<String> = headers
        .keys()
        .filter(|key| key.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for key in keys {
        headers.remove(&key);
    }
}

pub(crate) fn plan_redirect(
    current: &EgressRequestState,
    status: u16,
    location: &str,
    endpoints: &[DeclaredEndpoint],
    forbidden: &HashSet<String>,
) -> Result<EgressRequestState, EgressError> {
    let redirect_error = |message: &str| EgressError::new(EgressErrorCode::RedirectBlocked, message);
    let location = location.trim();
    if location.is_empty()
        || location.len() > 4096
        || has_control_or_space(location)
        || location.contains('\\')
    {
        return Err(redirect_error("invalid redirect location"));
    }
    let raw_path = location_raw_path(location);
    if has_traversal_sequence(raw_path) {
        return Err(redirect_error("redirect path traversal blocked"));
    }
    if location.contains("://") && !location.starts_with("https://") {
        return Err(redirect_error("redirect scheme is not permitted"));
    }
    if location.starts_with("https://")
        || location.starts_with("http://")
        || location.starts_with("//")
    {
        let after_scheme = location
            .strip_prefix("https://")
            .or_else(|| location.strip_prefix("http://"))
            .or_else(|| location.strip_prefix("//"))
            .unwrap_or(location);
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if authority.is_empty()
            || authority.contains([':', '@', '[', ']', '*'])
            || authority.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(redirect_error("redirect authority is not canonical"));
        }
    }
    let next_url = current
        .target
        .url
        .join(location)
        .map_err(|_| redirect_error("invalid redirect location"))?;
    let mut method = current.method.clone();
    let mut headers = current.headers.clone();
    let mut body = current.body.clone();
    if status == 303 {
        method = "GET".to_owned();
        body = None;
        remove_header(&mut headers, "content-type");
        remove_header(&mut headers, "content-length");
    }
    let next_target = validate_egress_url(next_url.as_str(), &method, endpoints, forbidden)
        .map_err(|_| redirect_error("redirect target is not permitted"))?;
    if next_target.origin != current.target.origin {
        remove_header(&mut headers, "authorization");
    }
    Ok(EgressRequestState {
        target: next_target,
        method,
        headers,
        body,
    })
}

pub(crate) fn forbidden_origins(profile: &Profile) -> HashSet<String> {
    let mut origins = HashSet::new();
    for raw in [
        &profile.services.platform_origin,
        &profile.services.git_origin,
        &profile.services.auth_origin,
        &profile.oidc_issuer_url,
    ] {
        if let Ok(url) = Url::parse(raw) {
            if matches!(url.scheme(), "http" | "https") {
                let origin = url.origin().ascii_serialization().to_ascii_lowercase();
                if origin != "null" && !origin.is_empty() {
                    origins.insert(origin);
                }
            }
        }
    }
    origins
}

async fn resolve_public_ip(host: &str, redirect_phase: bool) -> Result<IpAddr, EgressError> {
    let code = if redirect_phase {
        EgressErrorCode::RedirectBlocked
    } else {
        EgressErrorCode::Blocked
    };
    let resolved = tokio::net::lookup_host((host, 443))
        .await
        .map_err(|_| EgressError::new(code, "DNS resolution failed"))?;
    let mut pinned: Option<IpAddr> = None;
    for socket in resolved {
        let Some(ip) = is_public_ip(socket.ip()) else {
            return Err(EgressError::new(code, "resolved address is not public"));
        };
        if pinned.is_none() {
            pinned = Some(ip);
        }
    }
    pinned.ok_or_else(|| EgressError::new(code, "no addresses resolved"))
}

fn map_reqwest_error(error: reqwest::Error) -> EgressError {
    if error.is_timeout() {
        EgressError::new(EgressErrorCode::Timeout, "upstream request timed out")
    } else {
        EgressError::new(EgressErrorCode::UpstreamError, "upstream request failed")
    }
}

fn build_client(host: &str, ip: IpAddr, timeout: Duration) -> Result<Client, EgressError> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(0)
        .use_rustls_tls()
        .resolve(host, SocketAddr::new(ip, 443))
        .timeout(timeout)
        .build()
        .map_err(|_| {
            EgressError::new(
                EgressErrorCode::UpstreamError,
                "HTTP client initialization failed",
            )
        })
}

fn build_request(
    client: &Client,
    state: &EgressRequestState,
) -> Result<RequestBuilder, EgressError> {
    let method = Method::from_bytes(state.method.as_bytes()).map_err(|_| {
        EgressError::new(EgressErrorCode::Blocked, "unsupported egress method")
    })?;
    let mut builder = client.request(method, state.target.url.clone());
    for (name, value) in &state.headers {
        let header_name = HeaderName::try_from(name.as_str()).map_err(|_| {
            EgressError::new(EgressErrorCode::Blocked, "invalid request header")
        })?;
        let header_value = HeaderValue::try_from(value.as_str()).map_err(|_| {
            EgressError::new(EgressErrorCode::Blocked, "invalid request header value")
        })?;
        builder = builder.header(header_name, header_value);
    }
    if let Some(body) = &state.body {
        builder = builder.body(body.clone());
    }
    Ok(builder)
}

enum Failure {
    Changed,
    Denied(EgressError),
}

impl Host {
    pub(super) async fn miniapp_egress(&self, g: u64, input: EgressRequestInput) -> Res<Value> {
        if input.expected_generation != g {
            return Err(DENY);
        }
        match run_egress(self, g, input).await {
            Ok(value) => Ok(value),
            Err(Failure::Changed) => Err(CHANGED),
            Err(Failure::Denied(error)) => Ok(error.envelope()),
        }
    }
}

fn remaining_timeout(deadline: tokio::time::Instant) -> Result<Duration, EgressError> {
    match deadline.checked_duration_since(tokio::time::Instant::now()) {
        Some(remaining) if !remaining.is_zero() => Ok(remaining),
        _ => Err(EgressError::new(
            EgressErrorCode::Timeout,
            "upstream request timed out",
        )),
    }
}

fn resolve_egress_app_key(app_slug: &str, app_key: Option<&str>) -> Result<String, EgressError> {
    let key = match app_key {
        Some(explicit) => explicit.to_owned(),
        None if app_slug.starts_with("sbx-") => format!("sandbox:{app_slug}"),
        None => format!("slug:{app_slug}"),
    };
    crate::permissions::validate_app_key(&key)
        .map_err(|_| EgressError::new(EgressErrorCode::Blocked, "invalid egress app key"))?;
    Ok(key)
}

fn parse_ledger_endpoints(snapshot: &Value) -> Result<Vec<DeclaredEndpoint>, EgressError> {
    let raw = snapshot
        .get("endpoints")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            EgressError::new(
                EgressErrorCode::Blocked,
                "authorized egress endpoints missing from native ledger",
            )
        })?;
    let mut endpoints = Vec::with_capacity(raw.len());
    for item in raw {
        let endpoint: DeclaredEndpoint = serde_json::from_value(item.clone()).map_err(|_| {
            EgressError::new(
                EgressErrorCode::Blocked,
                "authorized egress endpoints in native ledger are invalid",
            )
        })?;
        endpoints.push(endpoint);
    }
    if endpoints.is_empty() {
        return Err(EgressError::new(
            EgressErrorCode::Blocked,
            "authorized egress endpoints missing from native ledger",
        ));
    }
    Ok(endpoints)
}

pub(crate) fn validate_endpoints_against_ledger(
    requested: &[DeclaredEndpoint],
    authorized: &[DeclaredEndpoint],
    forbidden: &HashSet<String>,
) -> Result<(), EgressError> {
    if requested.is_empty() {
        return Err(EgressError::new(
            EgressErrorCode::NotDeclared,
            "no egress endpoints declared",
        ));
    }
    for endpoint in requested {
        let canonical_origin = validate_egress_origin(&endpoint.origin, forbidden)?;
        if endpoint.paths.is_empty() || endpoint.methods.is_empty() {
            return Err(EgressError::new(
                EgressErrorCode::NotDeclared,
                "endpoint declaration is incomplete",
            ));
        }
        for method in &endpoint.methods {
            let upper = method.to_ascii_uppercase();
            if !is_allowed_method(&upper) {
                return Err(EgressError::new(
                    EgressErrorCode::Blocked,
                    "unsupported egress method",
                ));
            }
            for path in &endpoint.paths {
                if path.is_empty()
                    || path.len() > 256
                    || !path.starts_with('/')
                    || has_traversal_sequence(path)
                    || path.contains(['?', '#'])
                {
                    return Err(EgressError::new(
                        EgressErrorCode::Blocked,
                        "invalid declared egress path",
                    ));
                }
                let covered = authorized.iter().any(|allowed| {
                    allowed.origin == canonical_origin
                        && allowed
                            .methods
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(&upper))
                        && allowed
                            .paths
                            .iter()
                            .any(|allowed_path| matches_declared_path(path, allowed_path))
                });
                if !covered {
                    return Err(EgressError::new(
                        EgressErrorCode::NotDeclared,
                        "endpoint is not authorized in native permission ledger",
                    ));
                }
            }
        }
    }
    Ok(())
}

async fn run_egress(
    host: &Host,
    g: u64,
    input: EgressRequestInput,
) -> Result<Value, Failure> {
    if input.app_slug.is_empty()
        || input.app_slug.len() > 64
        || !input
            .app_slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(Failure::Denied(EgressError::new(
            EgressErrorCode::Blocked,
            "invalid app slug",
        )));
    }
    let app_key = resolve_egress_app_key(&input.app_slug, input.app_key.as_deref())
        .map_err(Failure::Denied)?;
    let (profile, instance_id, user_id, mut stop) = {
        let state = host.at(g).map_err(|_| Failure::Changed)?;
        let profile = state.active().cloned().map_err(|_| {
            Failure::Denied(EgressError::new(
                EgressErrorCode::Blocked,
                "instance profile unavailable",
            ))
        })?;
        let (instance_id, user_id) = state.authenticated_identity(g).map_err(|code| {
            if code == CHANGED {
                Failure::Changed
            } else {
                Failure::Denied(EgressError::new(
                    EgressErrorCode::Blocked,
                    "authentication required for egress",
                ))
            }
        })?;
        let stop = state.stop.subscribe();
        (profile, instance_id, user_id, stop)
    };
    let forbidden = forbidden_origins(&profile);
    let ledger_snapshot = host
        .authorized_egress_snapshot(&instance_id, &user_id, &app_key)
        .map_err(|_| {
            Failure::Denied(EgressError::new(
                EgressErrorCode::Blocked,
                "native permission ledger unavailable",
            ))
        })?
        .ok_or_else(|| {
            Failure::Denied(EgressError::new(
                EgressErrorCode::Blocked,
                "net.egress permission is not granted in native ledger",
            ))
        })?;
    let authorized_endpoints = parse_ledger_endpoints(&ledger_snapshot).map_err(Failure::Denied)?;
    validate_endpoints_against_ledger(&input.endpoints, &authorized_endpoints, &forbidden)
        .map_err(Failure::Denied)?;
    let _permit = host.egress.try_acquire(&app_key).map_err(Failure::Denied)?;
    if *stop.borrow() {
        return Err(Failure::Changed);
    }
    let method = input.method.to_ascii_uppercase();
    let target = validate_egress_url(&input.url, &method, &input.endpoints, &forbidden)
        .map_err(Failure::Denied)?;
    let _ = validate_egress_url(
        target.url.as_str(),
        &method,
        &authorized_endpoints,
        &forbidden,
    )
    .map_err(Failure::Denied)?;
    let headers = normalize_request_headers(&input.headers).map_err(Failure::Denied)?;
    let body = decode_body(input.body_base64.as_deref()).map_err(Failure::Denied)?;
    let timeout_ms = input
        .timeout_ms
        .unwrap_or(MAX_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    let timeout = Duration::from_millis(timeout_ms);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut state = EgressRequestState {
        target,
        method,
        headers,
        body,
    };
    let mut redirects = 0usize;
    loop {
        if *stop.borrow() {
            return Err(Failure::Changed);
        }
        let _ = remaining_timeout(deadline).map_err(Failure::Denied)?;
        let pinned = tokio::select! {
            biased;
            _ = stop.changed() => return Err(Failure::Changed),
            outcome = tokio::time::timeout_at(deadline, resolve_public_ip(&state.target.host, redirects > 0)) => match outcome {
                Err(_) => return Err(Failure::Denied(EgressError::new(EgressErrorCode::Timeout, "DNS resolution timed out"))),
                Ok(Err(error)) => return Err(Failure::Denied(error)),
                Ok(Ok(ip)) => ip,
            }
        };
        let remaining = remaining_timeout(deadline).map_err(Failure::Denied)?;
        let client =
            build_client(&state.target.host, pinned, remaining).map_err(Failure::Denied)?;
        let request = build_request(&client, &state).map_err(Failure::Denied)?;
        let mut response = tokio::select! {
            biased;
            _ = stop.changed() => return Err(Failure::Changed),
            outcome = tokio::time::timeout_at(deadline, request.send()) => match outcome {
                Err(_) => return Err(Failure::Denied(EgressError::new(EgressErrorCode::Timeout, "upstream request timed out"))),
                Ok(Err(error)) => return Err(Failure::Denied(map_reqwest_error(error))),
                Ok(Ok(response)) => response,
            }
        };
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects >= MAX_REDIRECTS {
                return Err(Failure::Denied(EgressError::new(
                    EgressErrorCode::RedirectBlocked,
                    "too many redirects",
                )));
            }
            let location = match response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
            {
                Some(value) if !value.trim().is_empty() => value.to_owned(),
                _ => {
                    return Err(Failure::Denied(EgressError::new(
                        EgressErrorCode::RedirectBlocked,
                        "redirect is missing a location",
                    )))
                }
            };
            drop(response);
            let next_state =
                plan_redirect(&state, status, &location, &input.endpoints, &forbidden)
                    .map_err(Failure::Denied)?;
            let _ = validate_egress_url(
                next_state.target.url.as_str(),
                &next_state.method,
                &authorized_endpoints,
                &forbidden,
            )
            .map_err(|_| {
                Failure::Denied(EgressError::new(
                    EgressErrorCode::RedirectBlocked,
                    "redirect target is not authorized in native permission ledger",
                ))
            })?;
            state = next_state;
            redirects += 1;
            continue;
        }
        let response_headers = filter_response_headers(response.headers());
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            let next = tokio::select! {
                biased;
                _ = stop.changed() => return Err(Failure::Changed),
                outcome = tokio::time::timeout_at(deadline, response.chunk()) => match outcome {
                    Err(_) => return Err(Failure::Denied(EgressError::new(EgressErrorCode::Timeout, "upstream response timed out"))),
                    Ok(Err(error)) => return Err(Failure::Denied(map_reqwest_error(error))),
                    Ok(Ok(chunk)) => chunk,
                }
            };
            let Some(chunk) = next else {
                break;
            };
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(Failure::Denied(EgressError::new(
                    EgressErrorCode::ResponseTooLarge,
                    "upstream response exceeds the size limit",
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        return Ok(json!({
            "ok": true,
            "status": status,
            "headers": response_headers,
            "bodyBase64": STANDARD.encode(&bytes),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(id: &str, origin: &str, paths: &[&str], methods: &[&str]) -> DeclaredEndpoint {
        DeclaredEndpoint {
            id: id.to_owned(),
            origin: origin.to_owned(),
            paths: paths.iter().map(|value| (*value).to_owned()).collect(),
            methods: methods.iter().map(|value| (*value).to_owned()).collect(),
        }
    }

    fn forbidden() -> HashSet<String> {
        [
            "https://app.example.test",
            "https://git.example.test",
            "https://auth.example.test",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn ipv4_private_and_reserved_ranges_are_blocked() {
        let blocked = [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ];
        for raw in blocked {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert_eq!(is_public_ip(ip), None, "{raw}");
        }
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "203.0.112.1",
            "223.255.255.255",
        ];
        for raw in allowed {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert_eq!(is_public_ip(ip), Some(ip), "{raw}");
        }
    }

    #[test]
    fn ipv6_positive_allowlist_and_mapped_addresses() {
        let blocked = [
            "::",
            "::1",
            "::ffff:0:0:0",
            "64:ff9b::1",
            "64:ff9b:1::1",
            "100::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:1f::1",
            "2001:20::1",
            "2001:2f::1",
            "2002::1",
            "2002:7f00:1::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for raw in blocked {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert_eq!(is_public_ip(ip), None, "{raw}");
        }
        let allowed = [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001:81b::200e",
            "2404:6800:4003:c02::64",
        ];
        for raw in allowed {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert_eq!(is_public_ip(ip), Some(ip), "{raw}");
        }
        assert_eq!(
            is_public_ip("::ffff:93.184.216.34".parse().unwrap()),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
        assert_eq!(
            is_public_ip("::ffff:8.8.8.8".parse().unwrap()),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        for raw in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:0.0.0.0",
            "::ffff:255.255.255.255",
        ] {
            let ip = raw.parse::<IpAddr>().unwrap();
            assert_eq!(is_public_ip(ip), None, "{raw}");
        }
    }

    #[test]
    fn url_validation_enforces_https_port_hosts_and_profile_origins() {
        let endpoints = vec![
            endpoint("api", "https://api.vendor.test", &["/v1"], &["GET", "POST"]),
            endpoint("cdn", "https://cdn.vendor.test", &["/v1"], &["GET", "POST"]),
        ];
        let blocked_hosts = forbidden();
        let target = validate_egress_url(
            "https://api.vendor.test/v1/items?q=1",
            "get",
            &endpoints,
            &blocked_hosts,
        )
        .unwrap();
        assert_eq!(target.origin, "https://api.vendor.test");
        assert_eq!(target.host, "api.vendor.test");
        assert_eq!(target.url.as_str(), "https://api.vendor.test/v1/items?q=1");

        for raw in [
            "http://api.vendor.test/v1",
            "ftp://api.vendor.test/v1",
            "https://api.vendor.test:443/v1",
            "https://api.vendor.test:8443/v1",
            "https://api.vendor.test/v1#fragment",
            "https://api.vendor.test/v1/../secret",
            "https://api.vendor.test/v1/%2e%2e/secret",
            "https://api.vendor.test/v1/%2E/secret",
            "https://api.vendor.test/v1%2fsecret",
            "https://api.vendor.test/v1%2Fsecret",
            "https://api.vendor.test/v1\\secret",
            "https://user:pass@api.vendor.test/v1",
            "https://api.vendor.test/v1\n",
            "https://api.vendor.test/v1 ",
            "https://127.0.0.1/v1",
            "https://[::1]/v1",
            "https://2130706433/v1",
            "https://0x7f000001/v1",
            "https://0x7f.0x0.0x0.0x1/v1",
            "https://127.1/v1",
            "https://localhost/v1",
            "https://singlelabel/v1",
            "https://*.vendor.test/v1",
            "https://api.localhost/v1",
            "https://api.local/v1",
            "https://api.internal/v1",
            "https://api.lan/v1",
            "https://api.home.arpa/v1",
            "https://api.intranet/v1",
            "https://api.corp/v1",
            "https://api.localdomain/v1",
            "https://api.invalid/v1",
            "https://app.example.test/v1",
            "https://git.example.test/v1",
            "https://auth.example.test/v1",
            "https://API.vendor.test/v1",
        ] {
            let error = validate_egress_url(raw, "GET", &endpoints, &blocked_hosts).unwrap_err();
            assert_eq!(error.code, EgressErrorCode::Blocked, "{raw}");
        }
        for (raw, method) in [
            ("https://undeclared.vendor.test/v1", "GET"),
            ("https://api.vendor.test/v2/items", "GET"),
            ("https://api.vendor.test/v10", "GET"),
            ("https://api.vendor.test/v1", "DELETE"),
            ("https://api.vendor.test/v1", "TRACE"),
        ] {
            let error =
                validate_egress_url(raw, method, &endpoints, &blocked_hosts).unwrap_err();
            let expected = if method == "TRACE" {
                EgressErrorCode::Blocked
            } else {
                EgressErrorCode::NotDeclared
            };
            assert_eq!(error.code, expected, "{method} {raw}");
        }
        let target = validate_egress_url(
            "https://api.vendor.test/v1?x=%2e",
            "POST",
            &endpoints,
            &blocked_hosts,
        )
        .unwrap();
        assert_eq!(target.url.path(), "/v1");
    }

    #[test]
    fn profile_origins_parse_to_forbidden_set() {
        let profile = Profile {
            instance_id: "one".into(),
            display_name: "One".into(),
            services: Services {
                platform_origin: "https://app.example.test/base".into(),
                git_origin: "https://git.example.test/".into(),
                auth_origin: "https://auth.example.test/auth".into(),
            },
            oidc_issuer_url: "https://sso.example.test/realms/main".into(),
            catalog_root_public_keys: vec![],
            ..Profile::default()
        };
        let origins = forbidden_origins(&profile);
        for expected in [
            "https://app.example.test",
            "https://git.example.test",
            "https://auth.example.test",
            "https://sso.example.test",
        ] {
            assert!(origins.contains(expected), "{expected}");
        }
        assert_eq!(origins.len(), 4);
    }

    #[test]
    fn header_allowlists_and_set_cookie_filtering() {
        for name in [
            "accept",
            "Accept-Language",
            "content-type",
            "authorization",
            "If-None-Match",
            "if-modified-since",
            "x-request-id",
            "x-custom-header",
        ] {
            assert!(is_allowed_egress_request_header(name), "{name}");
        }
        for name in [
            "cookie",
            "host",
            "origin",
            "referer",
            "sec-fetch-mode",
            "content-length",
            "x-daydream-client",
            "x-internal-token",
            "x-forwarded-for",
            "x-http-method-override",
            "bad name",
            "",
            "x-",
            "x_a",
        ] {
            assert!(!is_allowed_egress_request_header(name), "{name}");
        }
        for name in [
            "content-type",
            "content-length",
            "etag",
            "last-modified",
            "cache-control",
            "retry-after",
            "x-trace-id",
        ] {
            assert!(is_allowed_egress_response_header(name), "{name}");
        }
        for name in [
            "set-cookie",
            "Set-Cookie",
            "cookie",
            "connection",
            "transfer-encoding",
            "x-daydream-secret",
        ] {
            assert!(!is_allowed_egress_response_header(name), "{name}");
        }

        let mut headers = HashMap::new();
        headers.insert("Accept".to_owned(), "application/json".to_owned());
        headers.insert("Authorization".to_owned(), "Bearer guest-token".to_owned());
        headers.insert("X-Request-Id".to_owned(), "abc".to_owned());
        let normalized = normalize_request_headers(&headers).unwrap();
        assert!(normalized.contains_key("accept"));
        assert!(normalized.contains_key("authorization"));
        assert!(normalized.contains_key("x-request-id"));

        for (name, value) in [
            ("cookie", "session=1"),
            ("x-daydream-client", "native"),
            ("content-length", "10"),
            ("accept", "bad\r\nvalue"),
        ] {
            let mut bad = HashMap::new();
            bad.insert(name.to_owned(), value.to_owned());
            let error = normalize_request_headers(&bad).unwrap_err();
            assert_eq!(error.code, EgressErrorCode::Blocked, "{name}");
        }

        let mut response_headers = HeaderMap::new();
        response_headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        response_headers.insert(
            HeaderName::from_static("etag"),
            HeaderValue::from_static("\"v1\""),
        );
        response_headers.insert(
            HeaderName::from_static("x-request-id"),
            HeaderValue::from_static("req-1"),
        );
        response_headers.insert(
            HeaderName::from_static("x-daydream-internal"),
            HeaderValue::from_static("secret"),
        );
        response_headers.insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("close"),
        );
        response_headers.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("a=1; HttpOnly"),
        );
        response_headers.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("b=2; Secure"),
        );
        let filtered = filter_response_headers(&response_headers);
        assert_eq!(
            filtered.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(filtered.get("etag").map(String::as_str), Some("\"v1\""));
        assert_eq!(
            filtered.get("x-request-id").map(String::as_str),
            Some("req-1")
        );
        assert!(!filtered.contains_key("set-cookie"));
        assert!(!filtered.contains_key("x-daydream-internal"));
        assert!(!filtered.contains_key("connection"));
    }

    fn redirect_state(
        endpoints: &[DeclaredEndpoint],
        blocked_hosts: &HashSet<String>,
        headers: HashMap<String, String>,
    ) -> EgressRequestState {
        let target = validate_egress_url(
            "https://api.vendor.test/v1/start",
            "POST",
            endpoints,
            blocked_hosts,
        )
        .unwrap();
        EgressRequestState {
            target,
            method: "POST".to_owned(),
            headers,
            body: Some(vec![1, 2, 3]),
        }
    }

    #[test]
    fn redirects_strip_authorization_across_origins_only() {
        let endpoints = vec![
            endpoint("api", "https://api.vendor.test", &["/v1", "/v2"], &["GET", "POST"]),
            endpoint("cdn", "https://cdn.vendor.test", &["/v1"], &["GET", "POST"]),
        ];
        let blocked_hosts = forbidden();
        let mut headers = HashMap::new();
        headers.insert("accept".to_owned(), "application/json".to_owned());
        headers.insert("authorization".to_owned(), "Bearer guest-token".to_owned());
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        let state = redirect_state(&endpoints, &blocked_hosts, headers);

        let same_origin =
            plan_redirect(&state, 307, "/v1/next", &endpoints, &blocked_hosts).unwrap();
        assert_eq!(
            same_origin.target.url.as_str(),
            "https://api.vendor.test/v1/next"
        );
        assert_eq!(same_origin.method, "POST");
        assert_eq!(same_origin.body, Some(vec![1, 2, 3]));
        assert_eq!(
            same_origin.headers.get("authorization").map(String::as_str),
            Some("Bearer guest-token")
        );

        let cross_origin = plan_redirect(
            &state,
            307,
            "https://cdn.vendor.test/v1/asset",
            &endpoints,
            &blocked_hosts,
        )
        .unwrap();
        assert_eq!(cross_origin.target.origin, "https://cdn.vendor.test");
        assert_eq!(cross_origin.method, "POST");
        assert_eq!(cross_origin.body, Some(vec![1, 2, 3]));
        assert!(!cross_origin.headers.contains_key("authorization"));
        assert!(cross_origin.headers.contains_key("content-type"));
        assert!(cross_origin.headers.contains_key("accept"));

        for location in [
            "https://undeclared.vendor.test/v1/asset",
            "https://app.example.test/v1/asset",
            "https://api.vendor.test:443/v1/next",
            "/v1/../secret",
            "https://api.vendor.test/v1/%2e%2e/secret",
            "",
        ] {
            let error =
                plan_redirect(&state, 302, location, &endpoints, &blocked_hosts).unwrap_err();
            assert_eq!(error.code, EgressErrorCode::RedirectBlocked, "{location}");
        }
    }

    #[test]
    fn redirect_303_switches_to_get_and_drops_body_and_content_headers() {
        let endpoints = vec![endpoint(
            "api",
            "https://api.vendor.test",
            &["/v1", "/v2"],
            &["GET", "POST"],
        )];
        let blocked_hosts = forbidden();
        let mut headers = HashMap::new();
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
        headers.insert("Content-Length".to_owned(), "3".to_owned());
        headers.insert("Authorization".to_owned(), "Bearer guest-token".to_owned());
        headers.insert("accept".to_owned(), "application/json".to_owned());
        let state = redirect_state(&endpoints, &blocked_hosts, headers);

        let next = plan_redirect(&state, 303, "/v2/result", &endpoints, &blocked_hosts).unwrap();
        assert_eq!(next.method, "GET");
        assert_eq!(next.body, None);
        assert_eq!(next.target.url.as_str(), "https://api.vendor.test/v2/result");
        assert!(!next.headers.contains_key("Content-Type"));
        assert!(!next.headers.contains_key("Content-Length"));
        assert!(!next.headers.contains_key("content-type"));
        assert!(!next.headers.contains_key("content-length"));
        assert_eq!(
            next.headers.get("Authorization").map(String::as_str),
            Some("Bearer guest-token")
        );

        let cross_headers = {
            let mut value = HashMap::new();
            value.insert("Authorization".to_owned(), "Bearer guest-token".to_owned());
            value.insert("Content-Type".to_owned(), "text/plain".to_owned());
            value
        };
        let cross_state = redirect_state(&endpoints, &blocked_hosts, cross_headers);
        let same = plan_redirect(&cross_state, 303, "/v2/result", &endpoints, &blocked_hosts).unwrap();
        assert_eq!(same.method, "GET");
        assert!(same.headers.contains_key("Authorization"));
        let blocked_method = plan_redirect(
            &cross_state,
            303,
            "https://cdn.vendor.test/v1/asset",
            &endpoints,
            &blocked_hosts,
        );
        assert_eq!(
            blocked_method.unwrap_err().code,
            EgressErrorCode::RedirectBlocked
        );
    }

    #[test]
    fn concurrency_limit_allows_four_per_app() {
        let limiter = EgressLimiter::new();
        let mut permits = Vec::new();
        for _ in 0..4 {
            permits.push(limiter.try_acquire("slug:app").unwrap());
        }
        let error = limiter.try_acquire("slug:app").err().unwrap();
        assert_eq!(error.code, EgressErrorCode::RateLimited);
        let other = limiter.try_acquire("slug:other").unwrap();
        permits.pop();
        assert!(limiter.try_acquire("slug:app").is_ok());
        drop(other);
    }

    #[test]
    fn global_concurrency_limit_caps_total_inflight_across_apps() {
        let limiter = EgressLimiter::new();
        let mut permits = Vec::new();
        for idx in 0..MAX_GLOBAL_CONCURRENCY {
            let key = format!("slug:app-{idx}");
            permits.push(limiter.try_acquire(&key).unwrap());
        }
        let error = limiter.try_acquire("slug:overflow").err().unwrap();
        assert_eq!(error.code, EgressErrorCode::RateLimited);
        permits.pop();
        assert!(limiter.try_acquire("slug:overflow").is_ok());
    }

    #[test]
    fn remaining_timeout_fails_once_outer_deadline_expires() {
        let expired = tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(tokio::time::Instant::now);
        let err = remaining_timeout(expired).unwrap_err();
        assert_eq!(err.code, EgressErrorCode::Timeout);

        let future = tokio::time::Instant::now() + Duration::from_millis(500);
        let rem = remaining_timeout(future).unwrap();
        assert!(rem > Duration::ZERO && rem <= Duration::from_millis(500));
    }

    #[test]
    fn ledger_endpoint_validation_blocks_forged_or_broadened_endpoints() {
        let authorized = vec![endpoint(
            "api",
            "https://api.vendor.test",
            &["/v1"],
            &["GET", "POST"],
        )];
        let blocked_hosts = forbidden();

        // Exact match and narrower subpath/method subsets are allowed.
        assert!(validate_endpoints_against_ledger(&authorized, &authorized, &blocked_hosts).is_ok());
        let narrowed = vec![endpoint(
            "api",
            "https://api.vendor.test",
            &["/v1/items"],
            &["GET"],
        )];
        assert!(validate_endpoints_against_ledger(&narrowed, &authorized, &blocked_hosts).is_ok());

        // Broadened origin, method, or path must be rejected.
        let forged_origin = vec![endpoint("evil", "https://evil.vendor.test", &["/v1"], &["GET"])];
        assert_eq!(
            validate_endpoints_against_ledger(&forged_origin, &authorized, &blocked_hosts)
                .unwrap_err()
                .code,
            EgressErrorCode::NotDeclared
        );
        let broadened_method = vec![endpoint(
            "api",
            "https://api.vendor.test",
            &["/v1"],
            &["GET", "DELETE"],
        )];
        assert_eq!(
            validate_endpoints_against_ledger(&broadened_method, &authorized, &blocked_hosts)
                .unwrap_err()
                .code,
            EgressErrorCode::NotDeclared
        );
        let broadened_path = vec![endpoint("api", "https://api.vendor.test", &["/"], &["GET"])];
        assert_eq!(
            validate_endpoints_against_ledger(&broadened_path, &authorized, &blocked_hosts)
                .unwrap_err()
                .code,
            EgressErrorCode::NotDeclared
        );
        assert_eq!(
            validate_endpoints_against_ledger(&[], &authorized, &blocked_hosts)
                .unwrap_err()
                .code,
            EgressErrorCode::NotDeclared
        );
    }

    struct EgressTestOs {
        dir: PathBuf,
        written: Mutex<HashMap<String, String>>,
    }

    impl Drop for EgressTestOs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Platform for EgressTestOs {
        fn path(&self) -> PathBuf {
            self.dir.clone()
        }
        fn read(&self, key: &str) -> Res<Option<String>> {
            Ok(self.written.lock().unwrap().get(key).cloned())
        }
        fn write(&self, key: &str, value: Option<&str>) -> Res<()> {
            if let Some(value) = value {
                self.written
                    .lock()
                    .unwrap()
                    .insert(key.to_owned(), value.to_owned());
            } else {
                self.written.lock().unwrap().remove(key);
            }
            Ok(())
        }
        fn confirm(&self, _message: &str) -> bool {
            false
        }
        fn launch(&self, _url: &str, _on_exit: Arc<tokio::sync::Notify>) -> Res<()> {
            Err(DENY)
        }
        fn repo(
            &self,
            _g: u64,
            _profile: &Profile,
            _url: &str,
            _headers: Vec<CustomHeader>,
            _ticket: Option<&str>,
        ) -> Res<()> {
            Ok(())
        }
        fn post(&self, _packet: Value, _generation: u64) {}
    }

    #[tokio::test]
    async fn miniapp_egress_rejects_ungranted_and_mismatched_native_ledger_entries() {
        let os = Arc::new(EgressTestOs {
            dir: std::env::temp_dir().join(random().unwrap()),
            written: Mutex::new(HashMap::new()),
        });
        let host = Host::new(os).unwrap();
        let profile: Profile = parse(json!({
            "instanceId": "one",
            "displayName": "One",
            "services": {
                "platformOrigin": "https://app.example.test",
                "gitOrigin": "https://git.example.test",
                "authOrigin": "https://auth.example.test"
            },
            "oidcIssuerUrl": "https://sso.example.test/",
            "catalogRootPublicKeys": []
        }))
        .unwrap();
        host.update(1, profile, "profile_updated").unwrap();
        {
            let mut state = host.lock();
            state.generation = 7;
            state.issued = true;
            state.session = Some(Session {
                user: "member".into(),
                epoch: "0".into(),
                token: "test-canary".into(),
            });
        }

        let input: EgressRequestInput = serde_json::from_value(json!({
            "expectedGeneration": 7,
            "appSlug": "demo-app",
            "url": "https://api.vendor.test/v1/items",
            "method": "GET",
            "endpoints": [{
                "id": "api",
                "origin": "https://api.vendor.test",
                "paths": ["/v1"],
                "methods": ["GET"]
            }]
        }))
        .unwrap();

        // Without a native ledger grant, egress is blocked.
        let denied = host.miniapp_egress(7, input.clone()).await.unwrap();
        assert_eq!(denied["ok"], false);
        assert_eq!(denied["code"], "NET_BLOCKED");

        // Grant a narrower policy in the native ledger, then attempt a forged endpoint.
        host.set_device_permission(
            7,
            serde_json::from_value(json!({
                "expectedGeneration": 7,
                "appKey": "slug:demo-app",
                "permission": "net.egress",
                "state": "granted",
                "policySnapshot": {
                    "endpoints": [{
                        "id": "other",
                        "origin": "https://other.vendor.test",
                        "paths": ["/v1"],
                        "methods": ["GET"]
                    }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let mismatched = host.miniapp_egress(7, input).await.unwrap();
        assert_eq!(mismatched["ok"], false);
        assert_eq!(mismatched["code"], "NET_NOT_DECLARED");
    }
}
