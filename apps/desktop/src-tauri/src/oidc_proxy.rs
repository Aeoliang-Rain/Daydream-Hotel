use super::*;
use crate::transport::TIMEOUT;
use reqwest::{
    header::HeaderValue,
    Method, Response,
};
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch, Semaphore},
    task::JoinHandle,
};
use zeroize::Zeroize;

const CALLBACK_PATH: &str = "/oauth/callback";
const COOKIE_NAME: &str = "dh_auth_session";
const COOKIE_AGE: u64 = 300;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_BODY_OIDC: usize = 1024 * 1024;
const MAX_BODY_REPOSITORY: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_OIDC: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_REPOSITORY: usize = 64 * 1024 * 1024;
const MAX_HEADER_VALUE: usize = 4096;
const MAX_CONNECTIONS: usize = 8;
const MAX_REQUESTS: usize = 256;
const MAX_COOKIES: usize = 32;
const MAX_COOKIE_BYTES: usize = 8192;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(20);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProxyMode {
    Oidc,
    Repository,
}

#[derive(Clone, Debug)]
pub struct ExcludedBase {
    pub prefix: String,
}

pub struct Config {
    pub redirect_uri: String,
    pub start_target: String,
    pub auth_origin: String,
    pub public_origin: String,
    pub public_origins: Vec<String>,
    pub state: String,
    pub issuer: String,
    pub instance_id: String,
    pub client: reqwest::Client,
    pub mode: ProxyMode,
    pub custom_headers: Vec<CustomHeader>,
    pub excluded_bases: Vec<ExcludedBase>,
    pub window_ticket: Option<String>,
    pub forgejo_login_path: Option<String>,
}

pub struct Handle {
    entry_url: String,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    inner: Arc<Inner>,
}

impl Handle {
    pub fn entry_url(&self) -> &str {
        &self.entry_url
    }

    pub fn stop(&self) {
        self.shutdown.send_replace(true);
    }

    pub async fn shutdown(mut self) {
        self.stop();
        let _ = (&mut self.task).await;
    }

    pub async fn download_bytes(&self, target_path_and_query: &str) -> Res<Vec<u8>> {
        self.inner.download_bytes(target_path_and_query).await
    }

    pub async fn preflight_forgejo(&self) -> Res<()> {
        self.inner.preflight_forgejo().await
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.entry_url.zeroize();
    }
}

struct LocalSession {
    token: String,
    expires: Instant,
}

impl Drop for LocalSession {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Default)]
struct CookieJar {
    list: Vec<Cookie>,
}

struct Cookie {
    origin: String,
    name: String,
    value: String,
    path: String,
    expires: Option<Instant>,
}

impl Drop for Cookie {
    fn drop(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

impl CookieJar {
    fn clear(&mut self) {
        self.list.clear();
    }

    fn header_for(&mut self, origin: &str, path: &str, at: Instant) -> Res<Option<String>> {
        self.list.retain(|c| c.expires.is_none_or(|e| e > at));
        let mut out = String::new();
        let mut count = 0;
        for c in &self.list {
            if c.origin != origin || !path_matches(path, &c.path) {
                continue;
            }
            count += 1;
            require(count <= MAX_COOKIES)?;
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(&c.name);
            out.push('=');
            out.push_str(&c.value);
            if out.len() > MAX_COOKIE_BYTES {
                out.zeroize();
                return Err(DENY);
            }
        }
        Ok((!out.is_empty()).then_some(out))
    }

    fn update(
        &mut self,
        origin: &str,
        request_path: &str,
        headers: &[HeaderValue],
        at: Instant,
    ) -> Res<usize> {
        require(headers.len() <= MAX_COOKIES)?;
        let request_url = transport::base_url(origin)?;
        let secure_request = request_url.scheme() == "https";
        let request_host = request_url
            .host_str()
            .ok_or(DENY)?
            .to_ascii_lowercase();
        let mut accepted = 0usize;
        for raw in headers {
            let s = raw.to_str().map_err(|_| DENY)?;
            require(
                s.len() <= MAX_HEADER_VALUE
                    && !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
            )?;
            let mut parts = s.split(';');
            let pair = parts.next().ok_or(DENY)?.trim();
            let (name, value) = pair.split_once('=').ok_or(DENY)?;
            let name = name.trim();
            let value = value.trim();
            require(valid_cookie_name(name) && valid_cookie_value(value))?;
            let mut path = default_cookie_path(request_path);
            let mut max_age = None;
            let mut expires_at = None;
            let mut secure = false;
            let mut invalid = false;
            for attr in parts {
                let attr = attr.trim();
                if attr.is_empty() {
                    continue;
                }
                let (key, val) = match attr.split_once('=') {
                    Some((k, v)) => (k.trim(), Some(v.trim())),
                    None => (attr, None),
                };
                if key.eq_ignore_ascii_case("path") {
                    if let Some(v) = val {
                        if v.starts_with('/')
                            && v.len() <= 256
                            && !v
                                .chars()
                                .any(|c| c.is_control() || c == ';' || c.is_whitespace())
                        {
                            path = v.to_owned();
                        }
                    }
                } else if key.eq_ignore_ascii_case("max-age") {
                    if let Some(v) = val {
                        if let Ok(n) = v.parse::<i64>() {
                            max_age = Some(n);
                        }
                    }
                } else if key.eq_ignore_ascii_case("expires") {
                    if let Some(v) = val {
                        expires_at = http_date(v);
                    }
                } else if key.eq_ignore_ascii_case("domain") {
                    if let Some(v) = val {
                        let candidate = v.trim().trim_start_matches('.').to_ascii_lowercase();
                        let valid = !candidate.is_empty()
                            && candidate.len() <= 253
                            && !candidate.starts_with('.')
                            && !candidate.ends_with('.')
                            && candidate
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
                        if !valid || !domain_matches(&request_host, &candidate) {
                            invalid = true;
                        }
                    }
                } else if key.eq_ignore_ascii_case("secure") {
                    require(val.is_none())?;
                    secure = true;
                } else if key.eq_ignore_ascii_case("httponly") {
                    require(val.is_none())?;
                } else if key.eq_ignore_ascii_case("samesite") {
                    let Some(v) = val else {
                        invalid = true;
                        continue;
                    };
                    if v.eq_ignore_ascii_case("none") {
                        if !secure_request {
                            invalid = true;
                        }
                    } else if !v.eq_ignore_ascii_case("lax")
                        && !v.eq_ignore_ascii_case("strict")
                    {
                        invalid = true;
                    }
                }
            }
            if invalid || (secure && !secure_request) {
                continue;
            }
            let expires = match (max_age, expires_at) {
                (Some(n), _) if n <= 0 => Some(at),
                (Some(n), _) => Some(at + Duration::from_secs((n as u64).min(3600))),
                (None, Some(unix)) => {
                    if unix <= now() {
                        Some(at)
                    } else {
                        Some(at + Duration::from_secs(3600))
                    }
                }
                (None, None) => None,
            };
            self.list
                .retain(|c| {
                    !(c.origin.as_str() == origin
                        && c.name.as_str() == name
                        && c.path.as_str() == path.as_str())
                });
            if expires.is_some_and(|e| e <= at) {
                continue;
            }
            require(self.list.len() < MAX_COOKIES)?;
            self.list.push(Cookie {
                origin: origin.to_owned(),
                name: name.to_owned(),
                value: value.to_owned(),
                path,
                expires,
            });
            accepted += 1;
        }
        Ok(accepted)
    }
}

fn domain_matches(request_host: &str, domain: &str) -> bool {
    if request_host.parse::<std::net::IpAddr>().is_ok() {
        return request_host == domain;
    }
    request_host == domain
        || (request_host.len() > domain.len()
            && request_host.ends_with(domain)
            && request_host.as_bytes()[request_host.len() - domain.len() - 1] == b'.')
}

fn time_now() -> Instant {
    Instant::now()
}

fn valid_cookie_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

fn valid_cookie_value(s: &str) -> bool {
    s.len() <= 4096
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b';' && b != b',')
}

fn path_matches(request: &str, cookie: &str) -> bool {
    if request == cookie {
        return true;
    }
    request.starts_with(cookie)
        && (cookie.ends_with('/') || request.as_bytes().get(cookie.len()) == Some(&b'/'))
}

fn default_cookie_path(request: &str) -> String {
    let p = request.split('?').next().unwrap_or("/");
    if !p.starts_with('/') {
        return "/".into();
    }
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].to_owned(),
    }
}

fn http_date(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || !parts[5].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day = parts[1].parse::<u8>().ok()?;
    let month = match parts[2] {
        "Jan" => time::Month::January,
        "Feb" => time::Month::February,
        "Mar" => time::Month::March,
        "Apr" => time::Month::April,
        "May" => time::Month::May,
        "Jun" => time::Month::June,
        "Jul" => time::Month::July,
        "Aug" => time::Month::August,
        "Sep" => time::Month::September,
        "Oct" => time::Month::October,
        "Nov" => time::Month::November,
        "Dec" => time::Month::December,
        _ => return None,
    };
    let year = parts[3].parse::<i32>().ok()?;
    let mut hms = parts[4].split(':');
    let hour = hms.next()?.parse::<u8>().ok()?;
    let minute = hms.next()?.parse::<u8>().ok()?;
    let second = hms.next()?.parse::<u8>().ok()?;
    if hms.next().is_some() {
        return None;
    }
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
}

struct Inner {
    config: Config,
    addr: String,
    local_origin: String,
    bootstrap: String,
    consumed: AtomicBool,
    requests: AtomicUsize,
    session: Mutex<Option<LocalSession>>,
    jar: Mutex<CookieJar>,
    reply: Mutex<Option<oneshot::Sender<Res<String>>>>,
    shutdown: watch::Sender<bool>,
    rewrite: Vec<Vec<u8>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.bootstrap.zeroize();
        if let Some(ticket) = self.config.window_ticket.as_mut() {
            ticket.zeroize();
        }
        for header in &mut self.config.custom_headers {
            header.value.zeroize();
        }
        if let Ok(mut session) = self.session.lock() {
            let _ = session.take();
        }
        if let Ok(mut jar) = self.jar.lock() {
            jar.clear();
        }
    }
}

impl Inner {
    async fn download_bytes(&self, target: &str) -> Res<Vec<u8>> {
        require(self.config.mode == ProxyMode::Repository)?;
        require(
            !target.is_empty()
                && target.starts_with('/')
                && !target.contains(['#', '\\'])
                && !target
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
        )?;
        let upstream = transport::route(&self.config.auth_origin, target)?;
        require(!excluded_hit(&self.config.excluded_bases, upstream.path()))?;
        let active = match self.session.lock() {
            Ok(mut session) => match session.as_mut() {
                Some(current) if time_now() < current.expires => {
                    current.expires = time_now() + Duration::from_secs(COOKIE_AGE);
                    true
                }
                _ => false,
            },
            Err(_) => false,
        };
        require(active)?;
        let origin = upstream.origin().ascii_serialization();
        let cookie = match self.jar.lock() {
            Ok(mut jar) => jar.header_for(&origin, upstream.path(), time_now()),
            Err(_) => Err(DENY),
        }?;
        let mut req = self
            .config
            .client
            .get(upstream.clone())
            .timeout(Duration::from_secs(120))
            .header("accept-encoding", "identity");
        for header in &self.config.custom_headers {
            req = req.header(header.name.as_str(), header.value.as_str());
        }
        if let Some(cookie) = cookie {
            req = req.header("cookie", cookie.as_str());
        }
        let response = req
            .send()
            .await
            .map_err(|err| if err.is_timeout() { TIMEOUT } else { NET })?;
        let status = response.status();
        require(status.is_success() && !status.is_redirection())?;
        let set_cookies: Vec<HeaderValue> = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .cloned()
            .collect();
        let body = read_upstream(response, MAX_RESPONSE_REPOSITORY).await?;
        if let Ok(mut jar) = self.jar.lock() {
            if jar
                .update(&origin, upstream.path(), &set_cookies, time_now())
                .is_err()
            {
                jar.clear();
                return Err(DENY);
            }
        }
        Ok(body)
    }

    async fn preflight_forgejo(&self) -> Res<()> {
        let result = self.preflight_forgejo_inner().await;
        if result.is_err() {
            if let Ok(mut jar) = self.jar.lock() {
                jar.clear();
            }
        }
        result
    }

    async fn preflight_forgejo_inner(&self) -> Res<()> {
        const FAILED: &str = "FORGE_AUTOLOGIN_FAILED";
        require(self.config.mode == ProxyMode::Repository).map_err(|_| FAILED)?;
        let login_path = self
            .config
            .forgejo_login_path
            .as_deref()
            .ok_or(FAILED)?;
        let ticket = self.config.window_ticket.as_deref().ok_or(FAILED)?;
        let login_url = transport::route(&self.config.auth_origin, login_path).map_err(|_| FAILED)?;
        let origin = login_url.origin().ascii_serialization();
        require(origin == canonical_origin(&self.config.auth_origin).map_err(|_| FAILED)?)
            .map_err(|_| FAILED)?;
        // `Config.client` is created with redirects disabled (Policy::none) by
        // every producer, so redirect responses reach the checks below instead
        // of being followed by reqwest.
        let mut request = self
            .config
            .client
            .get(login_url.clone())
            .header("accept-encoding", "identity")
            .header("X-Forgejo-Login-Ticket", ticket)
            .timeout(UPSTREAM_TIMEOUT);
        for header in &self.config.custom_headers {
            request = request.header(header.name.as_str(), header.value.as_str());
        }
        let response = request.send().await.map_err(|_| FAILED)?;
        let status = response.status();
        require(status.is_redirection()).map_err(|_| FAILED)?;
        let headers = response.headers().clone();
        let set_cookies: Vec<HeaderValue> = headers
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .cloned()
            .collect();
        require(!set_cookies.is_empty()).map_err(|_| FAILED)?;
        {
            let mut jar = self.jar.lock().map_err(|_| FAILED)?;
            let accepted = jar
                .update(&origin, login_path, &set_cookies, time_now())
                .map_err(|_| FAILED)?;
            require(accepted > 0).map_err(|_| FAILED)?;
        }
        let verify_url = transport::route(&self.config.auth_origin, "/user/settings")
            .map_err(|_| FAILED)?;
        let cookie = {
            let mut jar = self.jar.lock().map_err(|_| FAILED)?;
            jar.header_for(&origin, verify_url.path(), time_now())
                .map_err(|_| FAILED)?
        }
        .ok_or(FAILED)?;
        // Same as above: never follow redirects when reading the session
        // identity from the configured origin.
        let mut verify = self
            .config
            .client
            .get(verify_url)
            .header("accept-encoding", "identity")
            .header("cookie", cookie.as_str())
            .timeout(UPSTREAM_TIMEOUT);
        for header in &self.config.custom_headers {
            verify = verify.header(header.name.as_str(), header.value.as_str());
        }
        let response = verify.send().await.map_err(|_| FAILED)?;
        require(response.status() == 200).map_err(|_| FAILED)?;
        let content_type = response_header(response.headers(), "content-type")
            .map_err(|_| FAILED)?;
        require(
            content_type
                .as_deref()
                .is_some_and(|value| value.to_ascii_lowercase().contains("text/html")),
        )
        .map_err(|_| FAILED)?;
        let body = read_upstream(response, 512 * 1024)
            .await
            .map_err(|_| FAILED)?;
        let text = String::from_utf8_lossy(&body);
        require(
            !text.contains("name=\"user_name\"") && !text.contains("name=\"password\""),
        )
        .map_err(|_| FAILED)?;
        Ok(())
    }
}

pub(super) async fn start(
    listener: TcpListener,
    mut config: Config,
) -> Res<(Handle, oneshot::Receiver<Res<String>>)> {
    let normalized_headers = transport::valid_custom_headers(&config.custom_headers)?;
    config.custom_headers = normalized_headers;
    if config.window_ticket.is_some() || config.forgejo_login_path.is_some() {
        require(config.mode == ProxyMode::Repository)?;
        require(config.window_ticket.as_deref().is_some_and(|ticket| {
            !ticket.is_empty()
                && ticket.len() <= 4096
                && !ticket.chars().any(char::is_control)
        }))?;
        let path = config
            .forgejo_login_path
            .as_deref()
            .ok_or(DENY)?;
        require(
            path == "/_daydream/forgejo/login",
        )?;
    }
    if config.mode == ProxyMode::Repository {
        for base in &config.excluded_bases {
            require(
                !base.prefix.is_empty()
                    && base.prefix.starts_with('/')
                    && !base.prefix.contains(['?', '#', '\\'])
                    && !base
                        .prefix
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace()),
            )?;
        }
    }
    let local = listener.local_addr().map_err(|_| NET)?;
    require(local.ip().is_loopback() && local.port() >= 1024)?;
    let addr = local.to_string();
    let local_origin = format!("http://{addr}");
    let bootstrap = random()?;
    let entry_url = format!("{local_origin}/{bootstrap}");
    let (tx, rx) = oneshot::channel();
    let (shutdown, _) = watch::channel(false);
    let rewrite = build_origins(&config.public_origins);
    let inner = Arc::new(Inner {
        config,
        addr,
        local_origin,
        bootstrap,
        consumed: AtomicBool::new(false),
        requests: AtomicUsize::new(0),
        session: Mutex::new(None),
        jar: Mutex::new(CookieJar::default()),
        reply: Mutex::new(Some(tx)),
        shutdown: shutdown.clone(),
        rewrite,
    });
    let handle_inner = inner.clone();
    let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let task_inner = inner;
    let task = tokio::spawn(async move {
        let mut stop = task_inner.shutdown.subscribe();
        loop {
            if *stop.borrow() {
                break;
            }
            let accepted = tokio::select! {
                biased;
                _ = wait_stop(&mut stop) => break,
                r = listener.accept() => r,
            };
            let (stream, peer) = match accepted {
                Ok(v) => v,
                Err(_) => break,
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            if task_inner.config.mode == ProxyMode::Oidc
                && task_inner.requests.fetch_add(1, Ordering::SeqCst) >= MAX_REQUESTS
            {
                task_inner.shutdown.send_replace(true);
                break;
            }
            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let inner = task_inner.clone();
            let mut cancelled = inner.shutdown.subscribe();
            tokio::spawn(async move {
                let run = handle_connection(stream, inner.clone());
                let outcome = tokio::select! {
                    biased;
                    _ = wait_stop(&mut cancelled) => return,
                    r = tokio::time::timeout(CONNECTION_TIMEOUT, run) => match r {
                        Ok(v) => v,
                        Err(_) => return,
                    },
                };
                drop(permit);
                if matches!(outcome, Outcome::Finish) {
                    inner.shutdown.send_replace(true);
                }
            });
        }
    });
    let handle = Handle {
        entry_url,
        shutdown: shutdown.clone(),
        task,
        inner: handle_inner,
    };
    Ok((handle, rx))
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[derive(PartialEq, Eq)]
enum Outcome {
    Continue,
    Finish,
}

struct Request {
    method: String,
    target: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct ResponseMsg {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ResponseMsg {
    fn new(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }
}

fn page(status: u16, title: &str, message: &str) -> ResponseMsg {
    let body = format!(
        r##"<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title><style>body{{margin:0;display:grid;min-height:100dvh;place-items:center;background:radial-gradient(ellipse at 20% 90%,#806eb4,transparent 58%),linear-gradient(#11183f,#4555a1);color:#f4efff;font:16px system-ui}}main{{max-width:80vw;text-align:center;padding:2rem 3rem;border-radius:32px;box-shadow:0 18px 80px #12163766;border:1px solid #ffe5b955;background:#23275099}}b{{animation:drift 2.5s ease-in-out infinite}}@keyframes drift{{50%{{transform:translateY(-6px);text-shadow:0 0 25px #ffdcaa}}}}@media(prefers-reduced-motion:reduce){{b{{animation:none}}}}b{{display:block;font-size:3rem;color:#ffebb0}}small{{letter-spacing:.18em;color:#ceb9f6}}</style></head><body><main><b>☾</b><small>DAYDREAM HOTEL</small><h1>{title}</h1><p>{message}</p></main></body></html>"##
    );
    ResponseMsg::new(
        status,
        vec![
            ("Content-Type".into(), "text/html; charset=utf-8".into()),
            ("Cache-Control".into(), "no-store".into()),
            ("Referrer-Policy".into(), "no-referrer".into()),
            (
                "Content-Security-Policy".into(),
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
                    .into(),
            ),
            ("X-Content-Type-Options".into(), "nosniff".into()),
        ],
        body.into_bytes(),
    )
}

fn completion_page() -> ResponseMsg {
    page(200, "正在登录", "正在建立会话，请稍候。")
}

fn error_page(status: u16) -> ResponseMsg {
    let (title, message) = match status {
        400 => ("请求无效", "请求参数无效，请返回应用重试。"),
        403 => ("访问被拒绝", "请求被拒绝或本地会话已失效，请返回应用重试。"),
        405 => ("请求方法不允许", "当前操作不被允许，请返回应用重试。"),
        413 => ("请求内容过大", "请求内容超出允许的大小限制。"),
        431 => ("请求头过大", "请求头超出允许的大小限制。"),
        500 => ("本地代理错误", "本地代理暂时无法处理该请求，请稍后重试。"),
        502 => ("上游服务不可用", "上游服务暂时不可用或返回了不受信任的响应。"),
        _ => ("操作未能完成", "请求无法完成，请返回应用重试。"),
    };
    page(status, title, message)
}

async fn handle_connection(mut stream: TcpStream, inner: Arc<Inner>) -> Outcome {
    let request = match read_request(&mut stream, inner.config.mode).await {
        Ok(request) => request,
        Err(status) => {
            let _ = write_response(&mut stream, error_page(status)).await;
            return Outcome::Continue;
        }
    };
    if request.headers.get("host").map(String::as_str) != Some(inner.addr.as_str()) {
        let _ = write_response(&mut stream, error_page(403)).await;
        return Outcome::Continue;
    }
    let is_entry = request
        .path
        .strip_prefix('/')
        .is_some_and(|token| eq(token, inner.bootstrap.as_str()));
    if is_entry {
        if request.method != "GET" || request.query.is_some() {
            let status = if request.method != "GET" { 405 } else { 403 };
            let _ = write_response(&mut stream, error_page(status)).await;
            return Outcome::Continue;
        }
        if inner
            .consumed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            let _ = write_response(&mut stream, error_page(403)).await;
            return Outcome::Continue;
        }
        let token = match random() {
            Ok(v) => v,
            Err(_) => {
                let _ = write_response(&mut stream, error_page(500)).await;
                return Outcome::Continue;
            }
        };
        let saved = match inner.session.lock() {
            Ok(mut session) => {
                *session = Some(LocalSession {
                    token: token.clone(),
                    expires: time_now() + Duration::from_secs(COOKIE_AGE),
                });
                true
            }
            Err(_) => false,
        };
        if !saved {
            let _ = write_response(&mut stream, error_page(500)).await;
            return Outcome::Continue;
        }
        let location = format!("{}{}", inner.local_origin, inner.config.start_target);
        let cookie = format!(
            "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={COOKIE_AGE}"
        );
        let response = ResponseMsg::new(
            303,
            vec![
                ("Location".into(), location),
                ("Set-Cookie".into(), cookie),
                ("Cache-Control".into(), "no-store".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
                (
                    "Content-Security-Policy".into(),
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'".into(),
                ),
            ],
            Vec::new(),
        );
        let _ = write_response(&mut stream, response).await;
        return Outcome::Continue;
    }
    let authenticated = match inner.session.lock() {
        Ok(session) => match session.as_ref() {
            Some(session) if time_now() < session.expires => {
                valid_local_cookie(&request.headers, &session.token)
            }
            _ => false,
        },
        Err(_) => false,
    };
    if !authenticated {
        let _ = write_response(&mut stream, error_page(403)).await;
        return Outcome::Continue;
    }
    if inner.config.mode == ProxyMode::Repository {
        let refreshed = match inner.session.lock() {
            Ok(mut session) => {
                if let Some(current) = session.as_mut() {
                    current.expires = time_now() + Duration::from_secs(COOKIE_AGE);
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        if !refreshed {
            let _ = write_response(&mut stream, error_page(403)).await;
            return Outcome::Continue;
        }
    }
    if inner.config.mode == ProxyMode::Oidc && request.path == CALLBACK_PATH {
        if request.method != "GET" {
            let _ = write_response(&mut stream, error_page(405)).await;
            return Outcome::Continue;
        }
        let valid_target = inner.config.redirect_uri
            == format!("{}{}", inner.local_origin, CALLBACK_PATH);
        let query = request.query.as_deref();
        let valid = valid_target
            && query.is_some_and(|q| {
                inspect_callback(
                    q,
                    &inner.config.state,
                    &inner.config.issuer,
                    &inner.config.instance_id,
                )
            });
        if !valid {
            let denied = query.is_some_and(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .any(|(key, value)| key == "error" && value == "access_denied")
            });
            let sender = inner.reply.lock().ok().and_then(|mut r| r.take());
            let response = if denied { page(200, "正在返回", "白日梦酒店") } else { error_page(400) };
            let _ = write_response(&mut stream, response).await;
            if let Some(sender) = sender {
                let _ = sender.send(Err(if denied {
                    "LOGIN_CANCELLED"
                } else {
                    "AUTH_FAILED"
                }));
            }
            return Outcome::Finish;
        }
        let callback_url = format!("{}{}", inner.local_origin, request.target);
        let sender = inner.reply.lock().ok().and_then(|mut r| r.take());
        let Some(sender) = sender else {
            let _ = write_response(&mut stream, error_page(403)).await;
            return Outcome::Finish;
        };
        // Completion of the browser navigation may close the child window.
        // Publish the validated callback before that can signal cancellation.
        let _ = sender.send(Ok(callback_url));
        // The listener shuts down as soon as the receiver wakes. Finish only
        // this static response independently of the listener's cancellation.
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                CONNECTION_TIMEOUT,
                write_response(&mut stream, completion_page()),
            )
            .await;
        });
        return Outcome::Finish;
    }
    match proxy_request(&inner, request).await {
        Ok(response) => {
            let _ = write_response(&mut stream, response).await;
        }
        Err(status) => {
            let _ = write_response(&mut stream, error_page(status)).await;
        }
    }
    Outcome::Continue
}

fn valid_local_cookie(headers: &HashMap<String, String>, expected: &str) -> bool {
    let Some(raw) = headers.get("cookie") else {
        return false;
    };
    let mut found = false;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            if name.trim() == COOKIE_NAME {
                if !eq(value.trim(), expected) {
                    return false;
                }
                found = true;
            }
        }
    }
    found
}

fn inspect_callback(query: &str, expected_state: &str, issuer: &str, instance_id: &str) -> bool {
    let mut map: HashMap<String, String> = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if map.insert(k.into_owned(), v.into_owned()).is_some() {
            return false;
        }
    }
    !map.contains_key("error")
        && map
            .get("state")
            .is_some_and(|value| eq(value, expected_state))
        && map.get("code").is_some_and(|value| !value.is_empty())
        && map
            .get("iss")
            .is_none_or(|value| value.as_str() == issuer)
        && map
            .get("instanceId")
            .is_none_or(|value| value.as_str() == instance_id)
}

async fn read_request(stream: &mut TcpStream, mode: ProxyMode) -> Result<Request, u16> {
    let mut buf = Vec::new();
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADERS {
            return Err(431);
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    if header_end > MAX_HEADERS {
        return Err(431);
    }
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| 400u16)?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(400u16)?;
    let mut parts = first.split(' ');
    let method = parts.next().ok_or(400u16)?;
    let target = parts.next().ok_or(400u16)?;
    let version = parts.next().ok_or(400u16)?;
    if parts.next().is_some() || version != "HTTP/1.1" {
        return Err(400);
    }
    let canon = match (mode, method) {
        (_, "GET") => "GET",
        (ProxyMode::Oidc, "POST") => "POST",
        (ProxyMode::Repository, "POST") => "POST",
        (ProxyMode::Repository, "HEAD") => "HEAD",
        (ProxyMode::Repository, "PUT") => "PUT",
        (ProxyMode::Repository, "PATCH") => "PATCH",
        (ProxyMode::Repository, "DELETE") => "DELETE",
        _ => return Err(405),
    };
    if !target.starts_with('/')
        || target.len() > 8192
        || target.contains(['#', '\\'])
        || target
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(400);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, q)) => (path, Some(q.to_owned())),
        None => (target, None),
    };
    if !path.starts_with('/') {
        return Err(400);
    }
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n' || b == 0x7f)
        {
            return Err(400);
        }
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(400);
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if !value.is_ascii() {
            return Err(400);
        }
        if name == "cookie" {
            if let Some(existing) = headers.get_mut("cookie") {
                existing.push_str("; ");
                existing.push_str(value);
            } else {
                headers.insert(name, value.to_owned());
            }
        } else if headers.insert(name, value.to_owned()).is_some() {
            return Err(400);
        }
    }
    let mut rest = buf[header_end + 4..].to_vec();
    let max_body = match mode {
        ProxyMode::Oidc => MAX_BODY_OIDC,
        ProxyMode::Repository => MAX_BODY_REPOSITORY,
    };
    let allow_body = match mode {
        ProxyMode::Oidc => canon == "POST",
        ProxyMode::Repository => matches!(canon, "POST" | "PUT" | "PATCH" | "DELETE"),
    };
    let body = if allow_body {
        if headers.contains_key("transfer-encoding") {
            return Err(400);
        }
        let n = match headers.get("content-length") {
            Some(raw_len) => {
                if raw_len.is_empty() || !raw_len.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(400);
                }
                let n = raw_len.parse::<usize>().map_err(|_| 400u16)?;
                if n > max_body {
                    return Err(413);
                }
                n
            }
            None if mode == ProxyMode::Oidc => return Err(411),
            None => 0,
        };
        if rest.len() > n {
            return Err(400);
        }
        while rest.len() < n {
            let need = n - rest.len();
            let mut tmp = [0u8; 4096];
            let take = need.min(tmp.len());
            let read = stream
                .read(&mut tmp[..take])
                .await
                .map_err(|_| 400u16)?;
            if read == 0 {
                return Err(400);
            }
            rest.extend_from_slice(&tmp[..read]);
        }
        rest
    } else {
        if headers.contains_key("transfer-encoding")
            || headers
                .get("content-length")
                .is_some_and(|v| v != "0")
            || !rest.is_empty()
        {
            return Err(400);
        }
        Vec::new()
    };
    Ok(Request {
        method: canon.into(),
        target: target.into(),
        path: path.into(),
        query,
        headers,
        body,
    })
}

fn excluded_hit(bases: &[ExcludedBase], path: &str) -> bool {
    let path = path.trim_end_matches('/');
    bases.iter().any(|base| {
        let prefix = base.prefix.trim_end_matches('/');
        if prefix.is_empty() {
            return false;
        }
        path == prefix || path.starts_with(&format!("{prefix}/"))
    })
}

async fn proxy_request(inner: &Arc<Inner>, mut request: Request) -> Result<ResponseMsg, u16> {
    let upstream =
        transport::route(&inner.config.auth_origin, &request.target).map_err(|_| 403u16)?;
    if inner.config.mode == ProxyMode::Repository
        && excluded_hit(&inner.config.excluded_bases, upstream.path())
    {
        return Err(403);
    }
    let mut forward: Vec<(String, String)> = Vec::new();
    for name in [
        "accept",
        "accept-language",
        "user-agent",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
        "x-csrf-token",
        "x-csrf-token-login",
        "x-csrf-token-session",
        "x-csrf-token-auth",
        "x-xsrf-token",
        "x-requested-with",
        "if-none-match",
        "if-modified-since",
        "range",
    ] {
        if let Some(value) = request.headers.get(name) {
            if value.len() > MAX_HEADER_VALUE || !valid_header_value(value) {
                return Err(400);
            }
            forward.push((name.into(), value.clone()));
        }
    }
    if let Some(value) = request.headers.get("content-type") {
        if value.len() > 512 || !valid_header_value(value) {
            return Err(400);
        }
        forward.push(("content-type".into(), value.clone()));
    }
    if let Some(origin) = request.headers.get("origin") {
        if !origin.eq_ignore_ascii_case(inner.local_origin.as_str()) {
            return Err(403);
        }
        forward.push(("origin".into(), inner.config.public_origin.clone()));
    }
    if let Some(referer) = request.headers.get("referer") {
        let Some(suffix) = referer.strip_prefix(inner.local_origin.as_str()) else {
            return Err(403);
        };
        if !(suffix.is_empty() || suffix.starts_with('/')) {
            return Err(403);
        }
        let value = format!("{}{}", inner.config.public_origin, suffix);
        if value.len() > MAX_HEADER_VALUE || !valid_header_value(&value) {
            return Err(400);
        }
        forward.push(("referer".into(), value));
    }
    let upstream_cookie = match inner.jar.lock() {
        Ok(mut jar) => jar.header_for(
            &upstream.origin().ascii_serialization(),
            upstream.path(),
            time_now(),
        ),
        Err(_) => Err(DENY),
    }
    .map_err(|_| 502u16)?;
    let method = Method::from_bytes(request.method.as_bytes()).map_err(|_| 400u16)?;
    let send_body = match inner.config.mode {
        ProxyMode::Oidc => request.method == "POST",
        ProxyMode::Repository => {
            matches!(request.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        }
    };
    let mut req = inner
        .config
        .client
        .request(method, upstream.clone())
        .timeout(UPSTREAM_TIMEOUT)
        .header("accept-encoding", "identity");
    for header in &inner.config.custom_headers {
        req = req.header(header.name.as_str(), header.value.as_str());
    }
    for (name, value) in forward {
        req = req.header(name.as_str(), value.as_str());
    }
    if let Some(cookie) = upstream_cookie {
        req = req.header("cookie", cookie.as_str());
    }
    if send_body {
        req = req.body(std::mem::take(&mut request.body));
    }
    let response = req.send().await.map_err(|_| 502u16)?;
    let status = response.status();
    if status.is_informational() {
        return Err(502);
    }
    let headers = response.headers().clone();
    if let Some(encoding) = response_header(&headers, "content-encoding").map_err(|_| 502u16)? {
        if !encoding.eq_ignore_ascii_case("identity") && !encoding.eq_ignore_ascii_case("none") {
            return Err(502);
        }
    }
    let content_type = response_header(&headers, "content-type").map_err(|_| 502u16)?;
    let textual = text_content(content_type.as_deref());
    let content_language = response_header(&headers, "content-language").map_err(|_| 502u16)?;
    let csp = response_header(&headers, "content-security-policy").map_err(|_| 502u16)?;
    let frame = response_header(&headers, "x-frame-options").map_err(|_| 502u16)?;
    let ctype_options = response_header_nosniff(&headers).map_err(|_| 502u16)?;
    let referrer = response_header(&headers, "referrer-policy").map_err(|_| 502u16)?;
    let permissions = response_header(&headers, "permissions-policy").map_err(|_| 502u16)?;
    let mut csrf_headers: Vec<(&str, String)> = Vec::new();
    for (lower, name) in [
        ("x-csrf-token", "X-CSRF-Token"),
        ("x-csrf-token-login", "X-CSRF-Token-Login"),
        ("x-csrf-token-session", "X-CSRF-Token-Session"),
        ("x-csrf-token-auth", "X-CSRF-Token-Auth"),
        ("x-xsrf-token", "X-XSRF-Token"),
    ] {
        if let Some(v) = response_header(&headers, lower).map_err(|_| 502u16)? {
            csrf_headers.push((name, v));
        }
    }
    let location = response_header(&headers, "location").map_err(|_| 502u16)?;
    let set_cookies: Vec<HeaderValue> = headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    let max_response = match inner.config.mode {
        ProxyMode::Oidc => MAX_RESPONSE_OIDC,
        ProxyMode::Repository => MAX_RESPONSE_REPOSITORY,
    };
    let body = read_upstream(response, max_response)
        .await
        .map_err(|_| 502u16)?;
    match inner.jar.lock() {
        Ok(mut jar) => {
            if jar
                .update(
                    &upstream.origin().ascii_serialization(),
                    upstream.path(),
                    &set_cookies,
                    time_now(),
                )
                .is_err()
            {
                jar.clear();
                return Err(502);
            }
        }
        Err(_) => return Err(502),
    };
    let location = match location {
        Some(raw) => Some(rewrite_location(inner, &upstream, &raw).map_err(|_| 502u16)?),
        None => None,
    };
    let mut out_headers: Vec<(String, String)> = Vec::new();
    if let Some(v) = content_type {
        out_headers.push(("Content-Type".into(), v));
    }
    if let Some(v) = content_language {
        out_headers.push(("Content-Language".into(), v));
    }
    if let Some(v) = csp {
        let rewritten = rewrite_csp(&v, &inner.local_origin, &inner.rewrite);
        if !rewritten.is_empty() {
            out_headers.push(("Content-Security-Policy".into(), rewritten));
        }
    }
    if let Some(v) = frame {
        out_headers.push(("X-Frame-Options".into(), v));
    }
    out_headers.push((
        "X-Content-Type-Options".into(),
        ctype_options.unwrap_or_else(|| "nosniff".into()),
    ));
    out_headers.push((
        "Referrer-Policy".into(),
        referrer.unwrap_or_else(|| "no-referrer".into()),
    ));
    if let Some(v) = permissions {
        out_headers.push(("Permissions-Policy".into(), v));
    }
    for (name, v) in csrf_headers {
        out_headers.push((name.into(), v));
    }
    if let Some(v) = location {
        out_headers.push(("Location".into(), v));
    }
    out_headers.push(("Cache-Control".into(), "no-store".into()));
    let mut body = body;
    if textual {
        body = rewrite_origins(body, inner.local_origin.as_bytes(), &inner.rewrite);
    }
    Ok(ResponseMsg::new(status.as_u16(), out_headers, body))
}

fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn response_header(
    headers: &reqwest::header::HeaderMap,
    name: &str,
) -> Res<Option<String>> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    require(values.next().is_none())?;
    let value = value.to_str().map_err(|_| DENY)?;
    require(value.len() <= MAX_HEADER_VALUE && !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))?;
    Ok(Some(value.to_owned()))
}

fn response_header_nosniff(headers: &reqwest::header::HeaderMap) -> Res<Option<String>> {
    let values: Vec<&HeaderValue> = headers
        .get_all("x-content-type-options")
        .iter()
        .collect();
    if values.is_empty() {
        return Ok(None);
    }
    for value in values {
        let text = value.to_str().map_err(|_| DENY)?;
        require(
            text.len() <= MAX_HEADER_VALUE
                && !text.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
        )?;
        for part in text.split(',') {
            let part = part.trim();
            require(!part.is_empty() && part.eq_ignore_ascii_case("nosniff"))?;
        }
    }
    Ok(Some("nosniff".to_owned()))
}

async fn read_upstream(mut response: Response, max: usize) -> Res<Vec<u8>> {
    require(response.content_length().unwrap_or(0) <= max as u64)?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| NET)? {
        require(chunk.len() <= max - body.len())?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn text_content(content_type: Option<&str>) -> bool {
    let Some(content_type) = content_type else {
        return false;
    };
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || base == "application/json"
        || base.ends_with("+json")
        || base == "application/xml"
        || base.ends_with("+xml")
        || base.contains("javascript")
}

fn url_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':' | b'@' | b'%' | b'+')
}

fn replace_bytes(data: &[u8], from: &[u8], to: &[u8], boundary: bool) -> Vec<u8> {
    if from.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    let mut last = 0;
    while i + from.len() <= data.len() {
        if &data[i..i + from.len()] == from
            && (!boundary
                || i + from.len() == data.len()
                || !url_continue(data[i + from.len()]))
        {
            out.extend_from_slice(&data[last..i]);
            out.extend_from_slice(to);
            i += from.len();
            last = i;
        } else {
            i += 1;
        }
    }
    out.extend_from_slice(&data[last..]);
    out
}

fn rewrite_origins(mut data: Vec<u8>, local_origin: &[u8], origins: &[Vec<u8>]) -> Vec<u8> {
    for from in origins {
        if from.as_slice() == local_origin {
            continue;
        }
        data = replace_bytes(&data, from, local_origin, true);
    }
    data
}

fn build_origins(origins: &[String]) -> Vec<Vec<u8>> {
    let mut set = std::collections::HashSet::new();
    for origin in origins {
        let origin = origin.trim_end_matches('/');
        if origin.is_empty() {
            continue;
        }
        let mut variants = vec![origin.to_owned()];
        if let Some(rest) = origin.strip_prefix("https://") {
            if !rest.contains(':') {
                variants.push(format!("https://{rest}:443"));
            }
        } else if let Some(rest) = origin.strip_prefix("http://") {
            if !rest.contains(':') {
                variants.push(format!("http://{rest}:80"));
            }
        }
        for variant in variants {
            set.insert(variant.clone());
            if variant.contains('/') {
                set.insert(variant.replace('/', "\\/"));
            }
        }
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()));
    out.into_iter().map(String::into_bytes).collect()
}

fn path_query(url: &Url) -> Res<String> {
    require(url.username().is_empty() && url.password().is_none())?;
    let path = url.path();
    require(path.starts_with('/'))?;
    let mut target = path.to_owned();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    Ok(target)
}

fn rewrite_location(inner: &Arc<Inner>, upstream: &Url, raw: &str) -> Res<String> {
    let resolved = upstream.join(raw).map_err(|_| DENY)?;
    let origin = resolved.origin().ascii_serialization();
    let target = path_query(&resolved)?;
    if origin == inner.local_origin {
        if inner.config.mode == ProxyMode::Oidc && resolved.path() == CALLBACK_PATH {
            require(resolved.fragment().is_none())?;
            return Ok(format!("{}{}", inner.local_origin, target));
        }
        transport::route(&inner.config.auth_origin, &target)?;
        let mut out = format!("{}{}", inner.local_origin, target);
        if let Some(fragment) = resolved.fragment() {
            out.push('#');
            out.push_str(fragment);
        }
        return Ok(out);
    }
    require(
        inner
            .config
            .public_origins
            .iter()
            .any(|allowed| allowed == &origin),
    )?;
    if inner.config.mode == ProxyMode::Oidc && resolved.path() == CALLBACK_PATH {
        require(resolved.fragment().is_none())?;
        return Ok(format!("{}{}", inner.local_origin, target));
    }
    transport::route(&inner.config.auth_origin, &target)?;
    let mut out = format!("{}{}", inner.local_origin, target);
    if let Some(fragment) = resolved.fragment() {
        out.push('#');
        out.push_str(fragment);
    }
    Ok(out)
}

fn rewrite_csp(value: &str, local_origin: &str, origins: &[Vec<u8>]) -> String {
    let rewritten = rewrite_origins(value.as_bytes().to_vec(), local_origin.as_bytes(), origins);
    let Ok(text) = String::from_utf8(rewritten) else {
        return String::new();
    };
    let filtered: Vec<&str> = text
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.eq_ignore_ascii_case("upgrade-insecure-requests"))
        .collect();
    filtered.join("; ")
}

async fn write_response(
    stream: &mut TcpStream,
    response: ResponseMsg,
) -> std::io::Result<()> {
    let reason = reqwest::StatusCode::from_u16(response.status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Response");
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, reason);
    for (name, value) in &response.headers {
        if name.contains(['\r', '\n', ':'])
            || value.contains(['\r', '\n'])
            || !valid_header_value(value)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid header",
            ));
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    ));
    stream.write_all(head.as_bytes()).await?;
    if !response.body.is_empty() {
        stream.write_all(&response.body).await?;
    }
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_jar_filters_by_origin_path_and_expiry() {
        let mut jar = CookieJar { list: Vec::new() };
        let origin = "https://app.example.test";
        let now = Instant::now();
        assert_eq!(
            jar.update(
                origin,
                "/user/login",
                &[
                    HeaderValue::from_static("forge=abc; Path=/; HttpOnly; Secure; SameSite=Lax"),
                    HeaderValue::from_static("scoped=1; Path=/user"),
                    HeaderValue::from_static("short=1; Path=/; Max-Age=2"),
                ],
                now,
            )
            .unwrap(),
            3
        );
        assert_eq!(
            jar.header_for(origin, "/", now).unwrap().as_deref(),
            Some("forge=abc; short=1")
        );
        assert_eq!(
            jar.header_for(origin, "/user/settings", now)
                .unwrap()
                .as_deref(),
            Some("forge=abc; scoped=1; short=1")
        );
        assert_eq!(
            jar.header_for(origin, "/other", now).unwrap().as_deref(),
            Some("forge=abc; short=1")
        );
        assert!(jar
            .header_for("https://other.example.test", "/", now)
            .unwrap()
            .is_none());
        assert!(jar
            .header_for("https://app.example.test:8443", "/", now)
            .unwrap()
            .is_none());
        assert_eq!(
            jar.header_for(origin, "/", now + Duration::from_secs(2))
                .unwrap()
                .as_deref(),
            Some("forge=abc")
        );
        assert_eq!(
            jar.update(
                origin,
                "/",
                &[HeaderValue::from_static("forge=gone; Path=/; Max-Age=0")],
                now + Duration::from_secs(2),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            jar.header_for(origin, "/user/settings", now + Duration::from_secs(2))
                .unwrap()
                .as_deref(),
            Some("scoped=1")
        );
        assert!(jar
            .update(
                origin,
                "/",
                &[HeaderValue::from_static("not-a-cookie")],
                now,
            )
            .is_err());
    }

    #[test]
    fn cookie_jar_enforces_secure_and_same_site_rules() {
        let mut jar = CookieJar { list: Vec::new() };
        let origin = "http://127.0.0.1:3000";
        let now = Instant::now();
        assert_eq!(
            jar.update(
                origin,
                "/user/login",
                &[
                    HeaderValue::from_static("secure=1; Secure"),
                    HeaderValue::from_static("none=1; SameSite=None"),
                    HeaderValue::from_static("lax=1; SameSite=Lax"),
                    HeaderValue::from_static("lax2=2"),
                ],
                now,
            )
            .unwrap(),
            2
        );
        assert_eq!(
            jar.header_for(origin, "/user/settings", now)
                .unwrap()
                .as_deref(),
            Some("lax=1; lax2=2")
        );
        assert_eq!(
            jar.header_for(origin, "/other", now).unwrap().as_deref(),
            None
        );
        // Secure and SameSite=None cookies offered over plain HTTP must be
        // rejected, and the remaining cookies must stay bound to this exact
        // scheme/host/port origin.
        assert!(jar
            .header_for("https://127.0.0.1:3000", "/user/settings", now)
            .unwrap()
            .is_none());
        assert!(jar
            .header_for("http://127.0.0.1:3001", "/user/settings", now)
            .unwrap()
            .is_none());
        jar.clear();
        assert!(jar.header_for(origin, "/", now).unwrap().is_none());
    }
}
