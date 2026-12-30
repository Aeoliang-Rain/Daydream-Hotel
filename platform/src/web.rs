//! The product service has two different jobs. In browser mode this is a
//! credential-holding cloud gateway only. In compatibility mode it also hosts
//! the restricted runtime. Only a server-issued account may select a route.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[path = "web/route.rs"]
mod route;
#[path = "web/confirm.rs"]
mod confirm;
#[path = "web/access.rs"]
mod access;
#[path = "web/windows.rs"]
pub(super) mod windows;
#[allow(dead_code)]
#[path = "../host/src/login_policy.rs"]
mod policy;

pub(super) use access::{Access, check_access, device_answer};
pub(super) use confirm::{cancel, confirm, confirmation, inactive, permissions, revoke, session_cookie, stage};
pub(super) use route::{Route, channel, connect, execute};

const ISOLATED: &str = "sec-daydream-isolated";
const ISOLATION_REQUIRED: Fault = Fault(403, "ISOLATED_LOGIN_REQUIRED");
const EXPIRED: Fault = Fault(401, "LOGIN_EXPIRED");
const CHANGED: Fault = Fault(409, "ACCOUNT_CHANGED");
const LIMIT: Fault = Fault(429, "BUSY");

pub(super) struct Gateway {
    architecture: String,
    site: String,
    isolated: bool,
    policy: route::Policy,
    hotels: Vec<Hotel>,
    available: BTreeSet<String>,
    candidates: Mutex<HashMap<String, route::Candidate>>,
    calls: Mutex<HashMap<String, route::Call>>,
    stages: Mutex<HashMap<String, Arc<confirm::Stage>>>,
    attempts: Mutex<HashMap<String, u64>>,
    edits: Mutex<HashMap<String, confirm::Edit>>,
}

impl Gateway {
    pub(super) fn configure(
        web: bool,
        product: &str,
        origin: &str,
        prefix: &str,
        auth_origin: &str,
        instance: Uuid,
    ) -> Self {
        let architecture = env::var("WEB_RUNTIME").unwrap_or_else(|_| "compatibility".into());
        let site = env::var("WEB_SITE").unwrap_or_else(|_| "hotel".into());
        let isolated = web && auth_origin == origin;
        if web {
            assert!(matches!(architecture.as_str(), "browser" | "compatibility"), "invalid WEB_RUNTIME");
            assert!(matches!(site.as_str(), "hotel" | "universal"), "invalid WEB_SITE");
            assert!(
                !isolated || (
                    origin.starts_with("https://")
                    && prefix == format!("/{product}/")
                    && env::var("WEB_ISOLATED_EXTENSION").as_deref() == Ok("firefox-container")
                ),
                "same-origin web requires an isolated Firefox container and a product prefix"
            );
            // A different port by itself does not isolate authentication cookies.
            assert!(
                isolated || web_url(origin).unwrap().host() != web_url(auth_origin).unwrap().host(),
                "use separate web and identity hosts or the isolated extension"
            );
        }
        let policy = route::Policy::read(origin, web);
        let hotels = if web {
            let directory = env::var("WEB_HOTELS").unwrap_or_default();
            let entries = if directory.trim().is_empty() { vec![] } else {
                serde_json::from_str::<Vec<Hotel>>(&directory).expect("invalid WEB_HOTELS")
            };
            hotels(&site, instance, origin, prefix, &policy.entry, entries)
                .expect("invalid hotel admission list")
        } else { vec![] };
        let available = if web {
            access::available(product, &architecture, &site)
        } else { BTreeSet::new() };
        Self {
            architecture, site, isolated, policy, available, hotels,
            candidates: Mutex::default(),
            calls: Mutex::default(),
            stages: Mutex::default(),
            attempts: Mutex::default(),
            edits: Mutex::default(),
        }
    }
    pub(super) fn browser(&self) -> bool { self.architecture == "browser" }
    pub(super) fn describe(&self, payload: &mut Value) {
        payload["architecture"] = json!(self.architecture);
        payload["site"] = json!(self.site);
        payload["connection"] = json!(self.policy);
        payload["hotels"] = json!(self.hotels);
        payload["webCapabilities"] = json!(self.available);
        payload["webIsolation"] = json!(if self.isolated { "firefox-container" } else { "separate-origin" });
    }
    pub(super) fn prune(&self, at: u64) {
        self.candidates.lock().unwrap().retain(|_, c| c.expires > at);
        self.calls.lock().unwrap().retain(|_, c| c.expires > at);
        self.edits.lock().unwrap().retain(|_, c| c.expires > at);
        self.attempts.lock().unwrap().retain(|_, expires| *expires > at);
        self.stages.lock().unwrap().retain(|_, c| c.expires > at);
    }
    pub(super) fn isolated(&self) -> bool { self.isolated }
    pub(super) fn begin(&self, handle: &str) -> Res<()> {
        let mut attempts = self.attempts.lock().unwrap();
        attempts.retain(|_, deadline| *deadline > now());
        if attempts.len() >= 1024 { return Err(LIMIT); }
        attempts.insert(digest(handle.as_bytes()), now()+300);
        Ok(())
    }
}

pub(super) fn verify_isolation(h: &HeaderMap, isolation: Option<&str>) -> Res<()> {
    if let Some(expected) = isolation {
        if h.get_all(ISOLATED).iter().count() != 1
            || !h.get(ISOLATED).is_some_and(|value| {
                value.as_bytes().len() == 43 && ct_eq_str(&digest(value.as_bytes()), expected)
            })
        {
            return Err(ISOLATION_REQUIRED);
        }
    }
    Ok(())
}

fn ensure_web(s: &Site) -> Res<()> {
    if s.client.is_empty() { return Err(Fault(403, "WEB_DISABLED")); }
    Ok(())
}

fn browser_id(s: &Shared, h: &HeaderMap) -> Res<Option<String>> {
    let Ok(raw) = cookie(h, &s.name("session")) else { return Ok(None) };
    let id = digest(raw.as_bytes());
    let mut sessions = s.sessions.lock().unwrap();
    if let Some(b) = sessions.get_mut(&id) {
        b.restore_web(s,h);
        if b.expire() {
            if !b.web || b.active.is_some() { return Err(CHANGED); }
            return Ok(Some(id));
        }
    }
    Ok(None)
}

pub(super) async fn policy_for(
    s: &Site,
    route: Option<&Arc<Route>>,
) -> Res<(Vec<String>, i64, Option<hotel::enrollment::Policy>, Value)> {
    if let Some(route) = route {
        let request = s.http.get(format!("{}/ready", s.upstream));
        let body = execute(s, Some(route), request).await?
            .error_for_status()?.json::<Value>().await?;
        return policy_from_ready(s, body);
    }
    login_policy(s).await
}

/// Universal sites are directories of independent product services. An
/// invitation cannot add an authority. Neither switching hotels nor serving
/// this public list delegates credentials between product services.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Hotel {
    instance: Uuid,
    name: String,
    entry: String,
    site: String,
}

fn hotels(
    kind: &str, id: Uuid, origin: &str, prefix: &str, entry: &str, mut list: Vec<Hotel>,
) -> Res<Vec<Hotel>> {
    const ADMISSION_DENIED: Fault = Fault(403, "HOTEL_NOT_ADMITTED");
    if kind == "hotel" && !list.is_empty() { return Err(ADMISSION_DENIED); }
    let current = format!("{origin}{prefix}");
    if !list.iter().any(|row| row.instance == id) {
        list.insert(0,Hotel {
            instance:id, name:entry.to_owned(), entry:entry.to_owned(), site:current.clone(),
        });
    }
    if list.len() > 64 { return Err(ADMISSION_DENIED); }
    let mut instances = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    for hotel in &mut list {
        let active = hotel.instance == id;
        let target = web_url(&hotel.site)?;
        hotel.entry = route::exact_origin(&hotel.entry)?;
        // Cookies are scoped to hosts, not to ports or paths. Different hotel
        // services must never share an authentication or business cookie jar.
        if !instances.insert(hotel.instance) || !destinations.insert(hotel.entry.clone())
            || !hosts.insert(target.host_str().ok_or(ADMISSION_DENIED)?.to_owned())
            || hotel.instance.is_nil()
            || !valid_web_prefix(target.path()) || hotel.site != target.as_str()
            || hotel.name.trim().is_empty() || hotel.name.chars().count() > 255
            || hotel.name.chars().any(|c| c.is_control())
            || (active && (hotel.entry != entry || hotel.site != current))
            || (!active && (target.scheme() != "https" || !hotel.entry.starts_with("https://")))
        { return Err(ADMISSION_DENIED); }
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_operator_can_extend_the_universal_directory() {
        let id = Uuid::new_v4();
        let host = "https://one.example.test";
        let current = "https://hotel.example.test";
        let other = |site:&str| Hotel {
            instance:Uuid::new_v4(), name:"第二家酒店".to_string(),
            entry:"https://hotel-two.example.test".into(), site:site.into(),
        };
        let approved = "https://two.example.test/traveler/";
        assert!(hotels("hotel",id,host,"/",current,vec![other(approved)]).is_err());
        let known = hotels("universal",id,host,"/",current,vec![other(approved)]).unwrap();
        assert_eq!(known.len(),2);
        assert_eq!(known[0].instance,id);
        for bad in [
            "https://one.example.test:9443/other/", "https://two.example.test/?redirect=other",
            "https://two.example.test/no-trailing-slash", "https://two.example.test/#credentials",
        ] {
            assert!(hotels("universal",id,host,"/",current,vec![other(bad)]).is_err());
        }
    }
}
