//! Keep a route and its proxy in the account, never in Site.http. The public
//! hop gets only an unguessable one-use reference and the intended routing
//! metadata. The gateway executes the actual bound request on arrival, using
//! its private client. No browser-supplied address, method or RPC is replayed.
use super::*;
use axum::http::HeaderName;
use tokio::sync::oneshot;

const ENTRY: Fault = Fault(403, "CONNECTION_ENTRY");
const PROXY: Fault = Fault(403, "CONNECTION_PROXY");
const HEADERS: Fault = Fault(403, "CONNECTION_HEADERS");
const COOKIES: Fault = Fault(403, "CONNECTION_COOKIES");
const PRODUCT: Fault = Fault(403, "CONNECTION_PRODUCT");
const ROUTE: Fault = Fault(409, "CONNECTION_EXPIRED");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Channel {
    #[default]
    Automatic,
    Public,
    Loopback(u16),
}

impl Channel {
    fn parse(origin: &str, entry: &str, public: &str, port: &str) -> Result<Self, &'static str> {
        match (public, port) {
            ("", "") => Ok(Self::Automatic),
            ("1", "") if origin.starts_with("https://") && entry.starts_with("https://") => {
                Ok(Self::Public)
            }
            ("1", "") => Err("WEB_CHANNEL_PUBLIC requires HTTPS for the site and hotel entry"),
            ("1", _) => Err("WEB_CHANNEL_PUBLIC and WEB_CHANNEL_LOOPBACK_PORT are exclusive"),
            ("", port) if entry == origin && origin.starts_with("https://") => port
                .parse::<u16>()
                .ok()
                .filter(|v| *v != 0)
                .map(Self::Loopback)
                .ok_or("invalid WEB_CHANNEL_LOOPBACK_PORT"),
            ("", _) => Err("loopback requires a matching public HTTPS hotel entry"),
            _ => Err("invalid WEB_CHANNEL_PUBLIC"),
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub(super) entry: String,
    #[serde(default)]
    proxies: Vec<String>,
    #[serde(default)]
    headers: Vec<String>,
    #[serde(default)]
    cookies: Vec<String>,
    #[serde(skip)]
    channel: Channel,
    #[serde(skip)]
    ca: Vec<reqwest::Certificate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::client) struct Draft {
    entry: String,
    proxy: String,
    #[serde(deserialize_with = "unique_headers")]
    headers: BTreeMap<String, String>,
}

fn unique_headers<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    use serde::de::{Error, MapAccess, Visitor};
    struct Headers;
    impl<'de> Visitor<'de> for Headers {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with unique case-insensitive header names")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((k, v)) = map.next_entry::<String, String>()? {
                if out.insert(k.to_ascii_lowercase(), v).is_some() || out.len() > 33 {
                    return Err(A::Error::custom("ambiguous routing headers"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Headers)
}

pub(super) fn exact_origin(value: &str) -> Res<String> {
    let url = web_url(value).map_err(|_| ENTRY)?;
    let origin = url.origin().ascii_serialization();
    if url.path() != "/" || (value != origin && value != format!("{origin}/")) {
        return Err(ENTRY);
    }
    Ok(origin)
}

fn allowed_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    (3..=64).contains(&n.len())
        && n.starts_with("x-")
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (n == "x-hotel-product" || ![
            "x-forwarded", "x-daydream", "x-identity", "x-hotel", "x-native",
            "x-loopback", "x-real-ip", "x-original", "x-rewrite", "x-csrf",
            "x-http-method", "x-proxy", "x-client", "x-auth", "x-api-key",
        ].iter().any(|prefix| n.starts_with(prefix)))
}

fn allowed_cookie(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !["__host-", "__secure-", "ddh-", "rauthy", "session", "auth", "token", "csrf"]
            .iter().any(|prefix| lower.starts_with(prefix))
}

fn proxy_url(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else { return false };
    (url.scheme() == "https" || url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))
        && url.host_str().is_some()
        && url.path() == "/"
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && value.len() <= 512
        && !value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
}

impl Policy {
    pub(super) fn read(origin: &str, enabled: bool) -> Self {
        let mut policy = if enabled
            && let Ok(raw) = env::var("WEB_CONNECTION_POLICY")
            && !raw.trim().is_empty()
        {
            serde_json::from_str::<Self>(&raw).expect("invalid WEB_CONNECTION_POLICY")
        } else {
            Self {
                entry: origin.into(),
                proxies: vec![],
                headers: vec![],
                cookies: vec![],
                channel: Channel::Automatic,
                ca: vec![],
            }
        };
        policy.entry = exact_origin(&policy.entry).expect("invalid web entry");
        if enabled {
            let public = env::var_os("WEB_CHANNEL_PUBLIC").unwrap_or_default();
            let port = env::var_os("WEB_CHANNEL_LOOPBACK_PORT").unwrap_or_default();
            policy.channel = Channel::parse(
                origin,
                &policy.entry,
                public.to_str().expect("invalid WEB_CHANNEL_PUBLIC"),
                port.to_str().expect("invalid WEB_CHANNEL_LOOPBACK_PORT"),
            )
            .unwrap_or_else(|reason| panic!("{reason}"));
            if let Ok(path) = env::var("WEB_CHANNEL_CA")
                && !path.is_empty()
            {
                let ca = std::fs::read(path).expect("cannot read WEB_CHANNEL_CA");
                policy.ca =
                    reqwest::Certificate::from_pem_bundle(&ca).expect("invalid WEB_CHANNEL_CA");
                assert!(!policy.ca.is_empty(), "empty WEB_CHANNEL_CA");
            }
        }
        for name in &mut policy.headers {
            name.make_ascii_lowercase();
        }
        let unique = |items: &[String]| {
            items.len() <= 32 && items.iter().collect::<BTreeSet<_>>().len() == items.len()
        };
        assert!(
            unique(&policy.proxies)
                && unique(&policy.headers)
                && unique(&policy.cookies)
                && policy.proxies.iter().all(|p| proxy_url(p))
                && policy.headers.iter().all(|h| allowed_header(h))
                && policy.cookies.iter().all(|c| allowed_cookie(c)),
            "unsafe WEB_CONNECTION_POLICY"
        );
        policy
    }
    fn cookies(&self, raw: &str) -> Res<()> {
        let mut seen = BTreeSet::new();
        for pair in raw.split(';') {
            let (name, value) = pair.trim().split_once('=').ok_or(COOKIES)?;
            if !allowed_cookie(name) || !self.cookies.iter().any(|n| n == name)
                || !seen.insert(name)
                || value.is_empty() || value.len() > 1024
                || value.bytes().any(|c| !matches!(c, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
            {
                return Err(COOKIES);
            }
        }
        Ok(())
    }
    fn validate(&self, draft: &Draft, product: &str) -> Res<HeaderMap> {
        if exact_origin(&draft.entry)? != self.entry { return Err(ENTRY); }
        if !draft.proxy.is_empty() && !self.proxies.contains(&draft.proxy) { return Err(PROXY); }
        let mut headers = HeaderMap::new();
        let mut bytes = 0;
        for (name, value) in &draft.headers {
            bytes += name.len() + value.len();
            if bytes > 8192 || value.is_empty() || value.trim() != value
                || value.bytes().any(|b| !(0x20..=0x7e).contains(&b))
            {
                return Err(HEADERS);
            }
            if name == "cookie" {
                self.cookies(value)?;
            } else if !allowed_header(name) || !self.headers.contains(name) || value.len() > 2048 {
                return Err(HEADERS);
            } else if name == "x-hotel-product" && value != product {
                return Err(PRODUCT);
            }
            let mut v = HeaderValue::from_str(value).map_err(|_| HEADERS)?;
            v.set_sensitive(true);
            if headers.insert(HeaderName::from_bytes(name.as_bytes()).map_err(|_| HEADERS)?, v).is_some() {
                return Err(HEADERS);
            }
        }
        Ok(headers)
    }
    fn connection(&self, draft: Draft, s: &Site) -> Res<Arc<Route>> {
        let mut headers = self.validate(&draft, s.product)?;
        // An external HTTPS gateway must also approve a plain, same-origin
        // account. The absence of optional routing fields is not a bypass.
        let configured = !headers.is_empty()
            || !draft.proxy.is_empty()
            || self.entry != s.origin
            || self.channel != Channel::Automatic
            || !self.ca.is_empty();
        let channel = if configured {
            headers.insert(
                "x-hotel-product",
                HeaderValue::from_str(s.product).map_err(|_| PRODUCT)?,
            );
            let mut url = web_url(&self.entry).map_err(|_| ENTRY)?;
            url.set_path(&format!("{}client/channel", s.web_prefix));
            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .no_proxy()
                .timeout(Duration::from_secs(30));
            for certificate in &self.ca {
                builder = builder.add_root_certificate(certificate.clone());
            }
            if !draft.proxy.is_empty() {
                // A chosen proxy must see the public address, never a private listener.
                builder = builder.proxy(reqwest::Proxy::all(&draft.proxy).map_err(|_| PROXY)?);
            } else if let Channel::Loopback(port) = self.channel {
                // Retain the public host for TLS and the original Host for edge checks.
                let host = url.host_str().ok_or(ENTRY)?.to_string();
                if host.parse::<std::net::IpAddr>().is_ok() && host != "127.0.0.1" {
                    return Err(ENTRY);
                }
                let authority = self.entry.strip_prefix("https://").ok_or(ENTRY)?;
                headers.insert(header::HOST, HeaderValue::from_str(authority).map_err(|_| ENTRY)?);
                url.set_port(Some(port)).map_err(|_| ENTRY)?;
                builder = builder.http1_only().resolve(&host, ([127,0,0,1],port).into());
            }
            Some((builder.default_headers(headers).build().map_err(|_| PROXY)?, url))
        } else { None };
        Ok(Arc::new(Route { id: secret(), channel }))
    }
}

pub(in crate::client) struct Route {
    pub(in crate::client) id: String,
    channel: Option<(reqwest::Client,url::Url)>,
}

pub(super) struct Candidate {
    pub(super) expires: u64,
    browser: Option<String>,
    route: Arc<Route>,
}

pub(super) struct Call {
    pub(super) expires: u64,
    request: reqwest::RequestBuilder,
    reply: oneshot::Sender<Res<reqwest::Response>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::client) struct Reference { reference: String }

// Possession of the opaque reference can only deliver its own request to this
// process, once. Return no data, headers or upstream status to the middle hop.
pub(in crate::client) async fn channel(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Reference>,
) -> Res<StatusCode> {
    ensure_web(&s)?;
    if h.contains_key(header::ORIGIN) || v.reference.len() != 43 {
        return Err(ROUTE);
    }
    let call = s.web.calls.lock().unwrap().remove(&digest(v.reference.as_bytes()))
        .filter(|v| v.expires > now()).ok_or(ROUTE)?;
    if call.reply.is_closed() { return Err(ROUTE); }
    let _ = call.reply.send(call.request.send().await.map_err(Into::into));
    Ok(StatusCode::NO_CONTENT)
}

struct Waiting<'a> { site: &'a Site, key: String }
impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.site.web.calls.lock().unwrap().remove(&self.key);
    }
}

pub(in crate::client) async fn execute(
    s: &Site,
    route: Option<&Arc<Route>>,
    request: reqwest::RequestBuilder,
) -> Res<reqwest::Response> {
    let Some((http, url)) = route.and_then(|route| route.channel.as_ref()) else {
        return Ok(request.send().await?);
    };
    let reference = secret();
    let waiting = Waiting { site: s, key: digest(reference.as_bytes()) };
    let (reply, mut receive) = oneshot::channel();
    {
        let mut calls = s.web.calls.lock().unwrap();
        if calls.len() >= 256 { return Err(LIMIT); }
        calls.insert(waiting.key.clone(), Call { expires: now() + 20, request, reply });
    }
    let res = http.post(url.clone())
        .json(&json!({"reference":reference})).send().await?;
    if res.status() != StatusCode::NO_CONTENT {
        return Err(Fault(502, "CONNECTION_ROUTE"));
    }
    // Neither a fabricated 204 nor a misrouted response can satisfy this check.
    receive.try_recv().map_err(|_| Fault(502, "CONNECTION_ROUTE"))?
}

impl Gateway {
    pub(in crate::client) fn retire_candidate(&self, route: &Arc<Route>) {
        self.candidates.lock().unwrap().retain(|_, c| !Arc::ptr_eq(&c.route, route));
    }

    pub(in crate::client) fn select(
        &self,
        s: &Site,
        h: &HeaderMap,
        expected: Option<&str>,
        browser: &Option<String>,
    ) -> Res<Arc<Route>> {
        let Some(id) = expected else {
            if h.contains_key("x-daydream-route") { return Err(ROUTE); }
            return self.policy.connection(Draft {
                entry: self.policy.entry.clone(), proxy: String::new(), headers: BTreeMap::new(),
            }, s);
        };
        if h.get_all("x-daydream-route").iter().count() > 1 { return Err(ROUTE); }
        if h.contains_key("x-daydream-route") { check(h, "x-daydream-route", id)?; }
        let value = cookie(h, &s.name("route")).map_err(|_| ROUTE)?;
        let candidates = self.candidates.lock().unwrap();
        let c = candidates.get(&digest(value.as_bytes()))
            .filter(|c| c.expires > now() && &c.browser == browser && ct_eq_str(id, &c.route.id))
            .ok_or(ROUTE)?;
        Ok(c.route.clone())
    }
}

pub(in crate::client) async fn connect(
    State(s): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    h: HeaderMap,
    Json(draft): Json<Draft>,
) -> Res<Response> {
    ensure_web(&s)?;
    s.source(&h)?;
    if !s.login_rate.allow(client_ip(peer.map(|p| p.0), &h)) { return Err(LIMIT); }
    let browser = browser_id(&s, &h)?;
    let route = s.web.policy.connection(draft, &s)?;
    let (modes, revision, _, legal) = policy_for(&s, Some(&route)).await?;
    if modes.is_empty() { return Err(Fault(403, "AUTH_METHOD_DISABLED")); }
    let expires = now() + 600;
    let raw = secret();
    let mut candidates = s.web.candidates.lock().unwrap();
    candidates.retain(|_, c| c.expires > now());
    if let Ok(old) = cookie(&h, &s.name("route")) {
        candidates.remove(&digest(old.as_bytes()));
    }
    if candidates.len() >= 1024 { return Err(LIMIT); }
    let mut r = Json(json!({
        "instance":s.instance, "product":s.product, "route":route.id,
        "modes":modes, "loginRevision":revision, "legal":legal,
        "expires":expires,
    })).into_response();
    s.set(&mut r, "route", &raw, 600);
    candidates.insert(digest(raw.as_bytes()), Candidate { expires, browser, route });
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            entry: "https://hotel.example.test".into(),
            proxies: vec!["http://127.0.0.1:38080".into()],
            headers: vec!["x-hotel-product".into(), "x-route".into()],
            cookies: vec!["ddh_route".into(), "Pool".into()],
            channel: Channel::Automatic,
            ca: vec![],
        }
    }
    fn draft(headers: Value) -> Draft {
        serde_json::from_value(json!({
            "entry":"https://hotel.example.test/", "proxy":"", "headers":headers,
        }))
        .unwrap()
    }

    #[test]
    fn public_channels_require_https_and_exclude_loopback() {
        let origin = "https://traveler.example.test";
        let remote = "https://edge.example.test";
        let local = "http://127.0.0.1:8080";
        assert_eq!(
            Channel::parse(origin, origin, "", ""),
            Ok(Channel::Automatic)
        );
        assert_eq!(Channel::parse(origin, origin, "1", ""), Ok(Channel::Public));
        assert_eq!(Channel::parse(origin, remote, "1", ""), Ok(Channel::Public));
        assert_eq!(
            Channel::parse(origin, origin, "", "8443"),
            Ok(Channel::Loopback(8443))
        );
        for (entry, public, port) in [
            (origin, "true", ""),
            (origin, "0", ""),
            (origin, "1", "8443"),
            (local, "1", ""),
            (remote, "", "8443"),
            (origin, "", "0"),
        ] {
            assert!(Channel::parse(origin, entry, public, port).is_err());
        }
        assert!(Channel::parse(local, origin, "1", "").is_err());
        let mut p = policy();
        p.channel = Channel::Public;
        let described = serde_json::to_value(&p).unwrap();
        assert_eq!(described.as_object().unwrap().len(), 4);
        assert!(described.get("channel").is_none());
    }

    #[test]
    fn draft_matches_the_admin_policy_and_the_current_product_only() {
        let p = policy();
        let mut a = draft(json!({
            "X-Hotel-Product":"traveler", "X-Route":"A", "Cookie":"Pool=one; ddh_route=hotel",
        }));
        a.proxy = p.proxies[0].clone();
        let selected = p.validate(&a, "traveler").unwrap();
        assert_eq!(selected["x-route"], "A");
        assert!(selected["cookie"].is_sensitive());
        assert!(p.validate(&a, "studio").is_err());
        let b = draft(json!({"X-Route":"B"}));
        assert!(p.validate(&b, "traveler").unwrap().get("cookie").is_none());
        assert_eq!(selected["x-route"], "A");
        a.proxy.push('/');
        assert!(p.validate(&a, "traveler").is_err());
        a.entry = "https://other.example.test".into();
        a.proxy.clear();
        assert!(p.validate(&a, "traveler").is_err());
        assert!(p.validate(&draft(json!({"cookie":"pool=one"})), "traveler").is_err());
        assert!(p.validate(&draft(json!({"cookie":"Pool=one; Pool=two"})), "traveler").is_err());
        assert!(p.validate(&draft(json!({"X-Daydream-Context":"x"})), "traveler").is_err());
        assert!(!allowed_header("X-Hotel-Key") && !allowed_cookie("__Host-session"));
        assert!(!proxy_url("http://name:password@proxy.example.test"));
    }

    #[test]
    fn connection_draft_is_strict_json() {
        for data in [
            r#"{"entry":"https://example.test","proxy":"","headers":{"X-A":"a","x-a":"b"}}"#,
            r#"{"entry":"https://example.test","proxy":"","headers":{},"browserProxy":"x"}"#,
            r#"{"entry":"https://example.test","proxy":false,"headers":{}}"#,
        ] {
            assert!(serde_json::from_str::<Draft>(data).is_err());
        }
    }
}
