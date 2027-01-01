//! A view is an in-process capability for one isolated interaction. The
//! ordinary renderer has no route to this module and never supplies a URL.
#![cfg_attr(not(any(windows, target_os = "android")), allow(dead_code))]
use super::*;
use axum::{
    body::Bytes,
    http::{Method, Request, Response as Reply},
};
use std::sync::{Mutex as StdMutex, Weak};
use tokio::{runtime::Handle, sync::watch, time::Instant};
use zeroize::Zeroizing;

const LOGIN_COOKIE: &str = "__Host-ddh-identity";
const AUTHORIZE: &str = "/auth/v1/oidc/authorize";
const LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Login,
    Privacy,
    Community,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Cancelled,
    Completing,
}

struct Context {
    local: Weak<Local>,
    port: u16,
    url: Url,
    kind: Kind,
    generation: u64,
    until: Instant,
    runtime: Handle,
    state: watch::Sender<State>,
    cookie: StdMutex<Option<HeaderValue>>,
}

#[derive(Clone)]
pub(crate) struct View(Arc<Context>);

// The connection owns this part. A stale view or a delayed callback cannot
// extend its lifetime or obtain the next account's request credentials.
pub(super) struct Window {
    view: View,
    pub(super) streams: interaction::Window,
    budget: StdMutex<(Instant, usize)>,
}

impl Window {
    pub(super) fn new(s: &Shared, url: Url, kind: Kind, generation: u64, until: Instant) -> Self {
        Self::build(Arc::downgrade(s), s.port, url, kind, generation, until)
    }

    fn build(
        local: Weak<Local>,
        port: u16,
        url: Url,
        kind: Kind,
        generation: u64,
        until: Instant,
    ) -> Self {
        let view = View(Arc::new(Context {
            local,
            port,
            url,
            kind,
            generation,
            until,
            runtime: Handle::current(),
            state: watch::channel(State::Open).0,
            cookie: StdMutex::new(None),
        }));
        Self {
            view,
            streams: interaction::Window::with_limit(match kind {
                Kind::Privacy => 6,
                Kind::Login => 8,
                Kind::Community => 16,
            }),
            budget: StdMutex::new((Instant::now(), 0)),
        }
    }

    #[cfg(test)]
    pub(super) fn fixture(url: &Url, kind: Kind) -> Self {
        Self::build(
            Weak::new(),
            43210,
            url.clone(),
            kind,
            1,
            Instant::now() + Duration::from_secs(120),
        )
    }

    pub(super) fn view(&self) -> View {
        self.view.clone()
    }
    pub(super) fn owns(&self, v: &View) -> bool {
        Arc::ptr_eq(&self.view.0, &v.0)
    }

    pub(super) fn lease(&self, v: &View) -> Option<interaction::Lease> {
        if !self.owns(v) || !v.active() {
            return None;
        }
        let now = Instant::now();
        let left = v.0.until.checked_duration_since(now)?;
        let mut budget = self.budget.lock().ok()?;
        if now.duration_since(budget.0) >= Duration::from_secs(60) {
            *budget = (now, 0);
        }
        let max = match v.kind() {
            Kind::Login => 480,
            Kind::Privacy => 120,
            Kind::Community => 1800,
        };
        if budget.1 >= max {
            return None;
        }
        budget.1 += 1;
        self.streams.acquire(left)
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.view.close();
    }
}

pub(super) fn open(view: View) -> Result<(), ()> {
    if !view.active() {
        return Err(());
    }
    #[cfg(windows)]
    {
        trusted_view::open(view)
    }
    #[cfg(target_os = "android")]
    {
        android::open(view)
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        Err(())
    }
}

impl View {
    pub(crate) fn url(&self) -> &Url {
        &self.0.url
    }
    pub(crate) fn kind(&self) -> Kind {
        self.0.kind
    }
    pub(crate) fn runtime(&self) -> &Handle {
        &self.0.runtime
    }
    pub(crate) fn attempt(&self) -> u64 {
        self.0.generation
    }
    pub(crate) fn active(&self) -> bool {
        *self.0.state.borrow() == State::Open && Instant::now() < self.0.until
    }
    pub(crate) fn completing(&self) -> bool {
        *self.0.state.borrow() == State::Completing
    }
    pub(crate) fn close(&self) {
        self.stop(State::Cancelled);
    }
    pub(super) fn complete(&self) -> bool {
        self.active() && self.stop(State::Completing)
    }

    fn stop(&self, next: State) -> bool {
        let changed = self.0.state.send_if_modified(|state| {
            if *state != State::Open {
                return false;
            }
            *state = next;
            true
        });
        if changed && let Ok(mut jar) = self.0.cookie.lock() {
            jar.take();
        }
        changed
    }

    pub(crate) async fn closed(&self) {
        let mut events = self.0.state.subscribe();
        if self.active() {
            tokio::select! {
                _ = events.changed() => {},
                _ = tokio::time::sleep_until(self.0.until) => self.close(),
            }
        }
    }

    fn callback(&self, url: &Url) -> bool {
        self.kind() == Kind::Login
            && url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port() == Some(self.0.port)
            && url.path() == "/client/callback"
            && url
                .query()
                .is_some_and(|q| !q.is_empty() && q.len() <= 8192)
    }

    pub(crate) fn allows(&self, url: &Url) -> bool {
        if !self.active()
            || url.username() != ""
            || url.password().is_some()
            || url.as_str().len() > 16384
            || url.fragment().is_some() && self.kind() != Kind::Community
        {
            return false;
        }
        if self.callback(url) {
            return true;
        }
        if url.scheme() != "https" || url.origin() != self.url().origin() {
            return false;
        }
        match self.kind() {
            Kind::Login => url == self.url() || login_path(url),
            Kind::Privacy => {
                url == self.url()
                    || url.query().is_none()
                        && matches!(
                            url.path(),
                            "/_ddh/privacy-assets/hotel.woff2" | "/_ddh/privacy-assets/logo.svg"
                        )
            }
            #[cfg(windows)]
            Kind::Community => community::local_path(url),
            #[cfg(not(windows))]
            Kind::Community => false,
        }
    }

    pub(super) fn connection<'a>(
        &self,
        guard: &'a Option<Connection>,
    ) -> Result<&'a Connection, ()> {
        guard
            .as_ref()
            .filter(|c| self.active() && c.session_gen == self.attempt() && !c.disconnected)
            .ok_or(())
    }

    fn prepare(&self, c: &Connection) -> Result<(reqwest::RequestBuilder, interaction::Lease), ()> {
        match self.kind() {
            Kind::Login => {
                let pending = c
                    .pending
                    .as_ref()
                    .filter(|p| {
                        p.login.internal
                            && !p.receiving
                            && p.login.valid(c)
                            && p.expires > Instant::now()
                    })
                    .ok_or(())?;
                let lease = pending
                    .window
                    .as_ref()
                    .and_then(|w| w.lease(self))
                    .ok_or(())?;
                let proof = pending.proof.clone().ok_or(())?;
                let req = c
                    .http
                    .post(format!("{}/client/identity", c.entry))
                    .header(header::ORIGIN, &c.entry)
                    .header("x-daydream", "4")
                    .header("x-hotel-interaction", proof)
                    .header(
                        header::COOKIE,
                        combine(&c.routing, &pending.credential).map_err(|_| ())?,
                    );
                Ok((req, lease))
            }
            Kind::Privacy => c.privacy.as_ref().ok_or(())?.prepare(c, self),
            #[cfg(windows)]
            Kind::Community => community::prepare(c, self, false),
            #[cfg(not(windows))]
            Kind::Community => Err(()),
        }
    }

    pub(crate) async fn request(
        &self,
        request: Request<Zeroizing<Vec<u8>>>,
    ) -> Result<Reply<Bytes>, ()> {
        let (parts, body) = request.into_parts();
        let raw = parts.uri.to_string();
        let url = Url::parse(&raw).map_err(|_| ())?;
        if raw != url.as_str() || !self.allows(&url) || url.fragment().is_some() {
            return Err(());
        }
        let site = self.0.local.upgrade().ok_or(())?;
        if self.callback(&url) {
            if parts.method != Method::GET || !body.is_empty() || forbidden(&parts.headers) {
                return Err(());
            }
            let query = url.query().ok_or(())?.to_owned();
            let view = self.clone();
            // Closing the UI must not cancel delivery of an already accepted callback.
            self.runtime()
                .spawn(async move {
                    receive_callback(
                        site,
                        Some(query),
                        Some(view),
                        choices::begin_staged_confirmation,
                    )
                    .await
                })
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            return Reply::builder()
                .status(200)
                .header(header::CACHE_CONTROL, "no-store")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; frame-ancestors 'none'",
                )
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Bytes::new())
                .map_err(|_| ());
        }
        let path = parts.uri.path_and_query().ok_or(())?.as_str();
        let headers = self.headers(&url, &parts.method, &parts.headers, body.len())?;
        let (req, lease) = {
            let guard = site.connection.lock().await;
            self.prepare(self.connection(&guard)?)?
        };
        // The owner of the exact HTTP payload zeroizes it as soon as the network
        // stack releases its last reference. Do not retry a submitted form.
        let packet =
            interaction::encode_request(parts.method.as_str(), path, &headers, &body).ok_or(())?;
        drop(body);
        let request = req
            .header(header::CONTENT_TYPE, interaction::MEDIA)
            .body(Bytes::from_owner(Zeroizing::new(packet)));
        let max = match self.kind() {
            Kind::Login => 4 * LIMIT,
            Kind::Privacy => 2 * LIMIT,
            Kind::Community => 64 * LIMIT,
        };
        let timeout = match self.kind() {
            Kind::Community => 120,
            _ => 30,
        };
        let transfer = lease.run(fetch(request.timeout(Duration::from_secs(timeout)), max));
        let result = tokio::select! {
            biased;
            _ = self.closed() => return Err(()),
            reply = transfer => reply.ok_or(())?,
        };
        let response = match result.and_then(|reply| self.response(&url, reply)) {
            Ok(reply) if self.active() => reply,
            _ => {
                self.close();
                return Err(());
            }
        };
        Ok(response)
    }

    fn headers(
        &self,
        url: &Url,
        method: &Method,
        fields: &HeaderMap,
        size: usize,
    ) -> Result<HeaderMap, ()> {
        let writing = !matches!(*method, Method::GET | Method::HEAD);
        if forbidden(fields) || !writing && size != 0 {
            return Err(());
        }
        let mut selected = HeaderMap::new();
        let origin = self.url().origin().ascii_serialization();
        if (writing || fields.contains_key(header::ORIGIN))
            && !fields
                .get(header::ORIGIN)
                .is_some_and(|v| v.as_bytes() == origin.as_bytes())
        {
            return Err(());
        }
        for (k, v) in fields {
            let name = k.as_str();
            let keep = matches!(name, "accept" | "origin" | "content-type")
                || match self.kind() {
                    Kind::Login => name == "x-hotel-identity",
                    Kind::Privacy => false,
                    #[cfg(windows)]
                    Kind::Community => community::request_header(name),
                    #[cfg(not(windows))]
                    Kind::Community => false,
                };
            if !keep {
                continue;
            }
            if selected.contains_key(k) || v.as_bytes().len() > 8192 {
                return Err(());
            }
            selected.insert(k.clone(), v.clone());
        }
        let ty = selected
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        match self.kind() {
            Kind::Login => {
                if !matches!(*method, Method::GET | Method::POST) || size > LIMIT {
                    return Err(());
                }
                if writing {
                    let path = url.path();
                    if url.query().is_some()
                        || !login_action(path)
                        || path == "/auth/v1/pow" && size != 0
                        || path != "/auth/v1/pow" && ty != Some("application/json")
                        || path != "/auth/v1/hotel/account" && size > 16384
                    {
                        return Err(());
                    }
                } else if login_action(url.path())
                    && !matches!(
                        url.path(),
                        AUTHORIZE | "/auth/v1/hotel/registration" | "/auth/v1/hotel/federation"
                    )
                {
                    return Err(());
                }
                if (writing
                    || matches!(
                        url.path(),
                        "/auth/v1/hotel/registration" | "/auth/v1/hotel/federation"
                    ))
                    && !selected.get("x-hotel-identity").is_some_and(|v| v == "1")
                {
                    return Err(());
                }
                let guard = self.0.cookie.lock().map_err(|_| ())?;
                if url == self.url() {
                    if guard.is_some() {
                        return Err(());
                    }
                } else {
                    selected.insert(header::COOKIE, guard.clone().ok_or(())?);
                }
            }
            Kind::Privacy => {
                if !matches!(*method, Method::GET | Method::POST)
                    || size > 4096
                    || writing
                        && (url != self.url() || ty != Some("application/x-www-form-urlencoded"))
                {
                    return Err(());
                }
            }
            Kind::Community => {
                if size > 16 * LIMIT
                    || !matches!(
                        *method,
                        Method::GET
                            | Method::HEAD
                            | Method::POST
                            | Method::PUT
                            | Method::PATCH
                            | Method::DELETE
                    )
                {
                    return Err(());
                }
                if let Some(referer) = selected.get(header::REFERER) {
                    let referer = Url::parse(referer.to_str().map_err(|_| ())?).map_err(|_| ())?;
                    if !self.allows(&referer) {
                        return Err(());
                    }
                }
            }
        }
        Ok(selected)
    }

    fn response(&self, url: &Url, mut reply: Reply<Bytes>) -> Result<Reply<Bytes>, ()> {
        let status = reply.status();
        if status.is_informational()
            || status.is_redirection()
                && !matches!(status.as_u16(), 301 | 302 | 303 | 304 | 307 | 308)
        {
            return Err(());
        }
        let fields = reply.headers_mut();
        let launch = self.kind() == Kind::Login && url == self.url();
        if fields.contains_key(header::SET_COOKIE) {
            let count = fields.get_all(header::SET_COOKIE).iter().count();
            let raw = fields.remove(header::SET_COOKIE).ok_or(())?;
            if self.kind() != Kind::Login || count != 1 {
                return Err(());
            }
            let cookie = identity_cookie(&raw)?;
            if cookie.is_some() != launch || launch && status != StatusCode::SEE_OTHER {
                return Err(());
            }
            let mut jar = self.0.cookie.lock().map_err(|_| ())?;
            if !self.active() || launch && jar.is_some() {
                return Err(());
            }
            *jar = cookie;
        } else if launch && status.is_success() || launch && status.is_redirection() {
            return Err(());
        }
        if let Some(value) = fields.get(header::LOCATION) {
            let to = url.join(value.to_str().map_err(|_| ())?).map_err(|_| ())?;
            if !self.allows(&to)
                || launch && to.path() != AUTHORIZE
                || !status.is_redirection() && self.kind() != Kind::Community
                || matches!(status.as_u16(), 307 | 308) && self.kind() != Kind::Community
            {
                return Err(());
            }
        } else if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
            return Err(());
        }
        for (k, _) in fields.iter() {
            if fields.get_all(k).iter().count() != 1 || !self.response_header(k.as_str()) {
                return Err(());
            }
        }
        fields.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        fields.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        fields.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        Ok(reply)
    }

    fn response_header(&self, name: &str) -> bool {
        if matches!(
            name,
            "content-type"
                | "cache-control"
                | "x-content-type-options"
                | "referrer-policy"
                | "content-security-policy"
                | "cross-origin-opener-policy"
                | "cross-origin-resource-policy"
                | "x-frame-options"
        ) {
            return true;
        }
        match self.kind() {
            Kind::Login => matches!(
                name,
                "location" | "permissions-policy" | "content-disposition"
            ),
            Kind::Privacy => false,
            Kind::Community => matches!(
                name,
                "location"
                    | "permissions-policy"
                    | "content-language"
                    | "content-disposition"
                    | "content-encoding"
                    | "content-range"
                    | "etag"
                    | "last-modified"
                    | "accept-ranges"
                    | "x-csrf-token"
                    | "x-csrf"
                    | "retry-after"
            ),
        }
    }

    #[cfg(windows)]
    pub(crate) async fn socket(
        &self,
        url: &Url,
        headers: &HeaderMap,
    ) -> Result<
        (
            tokio_tungstenite::WebSocketStream<reqwest::Upgraded>,
            Option<String>,
        ),
        (),
    > {
        let site = self.0.local.upgrade().ok_or(())?;
        if self.kind() != Kind::Community || !self.active() {
            return Err(());
        }
        community::socket(&site, self, url, headers).await
    }
}

fn forbidden(fields: &HeaderMap) -> bool {
    fields.keys().any(|k| {
        let key = k.as_str();
        matches!(
            key,
            "cookie"
                | "authorization"
                | "proxy-authorization"
                | "upgrade"
                | "transfer-encoding"
                | "x-daydream"
                | "x-native-session"
                | "x-loopback-port"
        ) || key.starts_with("x-forwarded")
            || key.starts_with("x-identity-")
            || key.starts_with("sec-daydream-")
            || key.starts_with("x-daydream-")
            || key.starts_with("x-hotel-") && key != "x-hotel-identity"
    })
}

fn login_action(path: &str) -> bool {
    matches!(
        path,
        AUTHORIZE
            | "/auth/v1/pow"
            | "/auth/v1/hotel/registration"
            | "/auth/v1/hotel/reset"
            | "/auth/v1/hotel/confirm"
            | "/auth/v1/hotel/password"
            | "/auth/v1/hotel/recovery"
            | "/auth/v1/hotel/revoke-mail"
            | "/auth/v1/hotel/terms"
            | "/auth/v1/hotel/factor"
            | "/auth/v1/hotel/account"
            | "/auth/v1/hotel/federation"
    )
}

fn login_path(url: &Url) -> bool {
    let path = url.path();
    if path == AUTHORIZE {
        return true;
    }
    url.query().is_none()
        && (login_action(path)
            || matches!(
                path.strip_prefix("/auth/v1/hotel/"),
                Some(
                    "day.svg"
                        | "night.svg"
                        | "access.js"
                        | "catalog.js"
                        | "connections.js"
                        | "access.css"
                        | "cloud.svg"
                        | "hotel.woff2"
                        | "proof.js"
                        | "spow-wasm_bg.js"
                        | "spow-wasm_bg.wasm"
                )
            ))
}

fn identity_cookie(raw: &HeaderValue) -> Result<Option<HeaderValue>, ()> {
    let mut fields = raw.to_str().map_err(|_| ())?.split(';').map(str::trim);
    let pair = fields.next().ok_or(())?;
    let (name, value) = pair.split_once('=').ok_or(())?;
    if name != LOGIN_COOKIE {
        return Err(());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut lifetime = None;
    for attr in fields {
        let (key, val) = attr.split_once('=').unwrap_or((attr, ""));
        let key = key.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return Err(());
        }
        match key.as_str() {
            "path" if val == "/" => {}
            "secure" | "httponly" if val.is_empty() => {}
            "samesite" if val.eq_ignore_ascii_case("lax") => {}
            "max-age" => lifetime = Some(val.parse::<u64>().map_err(|_| ())?),
            _ => return Err(()),
        }
    }
    if !["path", "secure", "httponly", "samesite"]
        .iter()
        .all(|k| seen.contains(*k))
    {
        return Err(());
    }
    if lifetime == Some(0) && value.is_empty() {
        return Ok(None);
    }
    if !lifetime.is_some_and(|v| v > 0) || !opaque_token(value) {
        return Err(());
    }
    sensitive_header(pair).map(Some).ok_or(())
}

async fn fetch(request: reqwest::RequestBuilder, max: usize) -> Result<Reply<Bytes>, ()> {
    let mut res = request.send().await.map_err(|_| ())?;
    let limit = max + 64 * 1024;
    if res.status() != StatusCode::OK
        || res.headers().get_all(header::CONTENT_TYPE).iter().count() != 1
        || !res
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == interaction::MEDIA)
        || res.headers().contains_key(header::CONTENT_ENCODING)
        || res.content_length().is_some_and(|n| n > limit as u64)
    {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        res.content_length().unwrap_or(0) as usize
    ));
    while let Some(next) = res.chunk().await.map_err(|_| ())? {
        if next.len() > limit - bytes.len() {
            return Err(());
        }
        bytes.extend_from_slice(&next);
    }
    interaction::decode_response(Bytes::from_owner(bytes))
        .filter(|r| r.body().len() <= max)
        .ok_or(())
}
