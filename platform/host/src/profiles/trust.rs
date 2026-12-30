//! Only the explicitly chosen entry receives the account's HTTP headers.
//! Changes to an issuer or another service never rewrite that HTTP client.
use super::*;
use crate::native_services::{Policy, Service};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const SERVICES: [Service; 4] = [
    Service::Business, Service::Identity, Service::Delivery, Service::Repository,
];

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Identity {
    issuer: String,
    client: String,
    tunnel: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Target {
    origin: String,
    revision: u64,
    identity: Option<Identity>,
}

impl Target {
    fn describe(&self) -> String {
        let mut label = format!("{}（信任版本 {}）", self.origin, self.revision);
        if let Some(id) = &self.identity {
            label.push_str(&format!("\n签发者 {}\n客户端 {}\n内置认证 {}",
                id.issuer, id.client, if id.tunnel { "独立 TLS 通道" } else { "不可用" }));
        }
        label
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Lease {
    trusted: Target,
    offered: Target,
    issued: u64,
    until: u64,
    revoked: bool,
}

impl Lease {
    fn valid(&self, at: u64) -> bool {
        !self.revoked && self.issued <= at && at < self.until
            && self.until.saturating_sub(self.issued) <= 86400
    }
    fn problem(&self, at: u64) -> Option<&'static str> {
        if self.revoked {
            Some("SERVICE_REVOKED")
        } else if !self.valid(at) {
            Some("SERVICE_EXPIRED")
        } else if self.trusted != self.offered {
            Some("CONNECTION_REVIEW_REQUIRED")
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Snapshot(BTreeMap<Service, Lease>);

impl Snapshot {
    fn create(entry: &str, policy: Policy, identity: Option<(String, Identity)>, at: u64) -> Self {
        let mut map = BTreeMap::new();
        for service in SERVICES {
            let rule = policy.service(service);
            let mut target = Target {
                origin: entry.to_owned(), revision: rule.trust_revision, identity: None,
            };
            if service == Service::Identity && let Some((origin, id)) = &identity {
                target.origin = origin.clone();
                target.identity = Some(id.clone());
            }
            map.insert(service, Lease {
                trusted: target.clone(), offered: target, issued: at,
                until: at.saturating_add(rule.ttl_seconds), revoked: rule.revoked,
            });
        }
        Self(map)
    }

    pub(crate) fn read(info: &Value, entry: &str) -> Outcome<Self> {
        if info["publicOrigin"] != entry {
            // This install never follows a relocation or transfers existing
            // routing secrets. Use a fresh manual connection for a new entry.
            return Err(fail(StatusCode::CONFLICT, "ENTRY_CHANGED"));
        }
        let policy: Policy = serde_json::from_value(info["nativeServices"].clone())
            .map_err(|_| upstream())?;
        if !policy.valid() || json!(policy) != info["nativeServices"] {
            return Err(upstream());
        }
        let origin = address(info["approvalOrigin"].as_str().ok_or_else(upstream)?)?;
        let issuer = info["nativeIssuer"].as_str().ok_or_else(upstream)?;
        let u = Url::parse(issuer).map_err(|_| upstream())?;
        let client = info["nativeClient"].as_str().ok_or_else(upstream)?;
        if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some()
            || u.query().is_some() || u.fragment().is_some() || u.host_str().is_none()
            || issuer.len() > 512 || u.as_str() != issuer || client.is_empty() || client.len() > 256
            || !client.bytes().all(|v| v.is_ascii_graphic())
        {
            return Err(upstream());
        }
        let tunnel = match info["nativeIdentityTransport"].as_str() {
            Some("direct") => false,
            Some("tunnel") => true,
            _ => return Err(upstream()),
        };
        let identity = Identity { issuer: issuer.into(), client: client.into(), tunnel };
        Ok(Self::create(entry, policy, Some((origin, identity)), now()))
    }

    pub(super) fn reconcile(&mut self, previous: &Self) {
        for (service, lease) in &mut self.0 {
            if let Some(old) = previous.0.get(service) {
                // Changing TTL, legal text, login options or other routine
                // fields cannot silently approve a different trust target.
                lease.trusted = old.trusted.clone();
            }
        }
    }

    fn problem(&self, service: Service, at: u64) -> Option<&'static str> {
        for which in [Service::Business, service] {
            let Some(lease) = self.0.get(&which) else { return Some("SERVICE_EXPIRED") };
            if let Some(reason) = lease.problem(at) { return Some(reason); }
        }
        None
    }

    pub(crate) fn require(&self, service: Service) -> Outcome<()> {
        match self.problem(service, now()) {
            Some(reason) => Err(fail(StatusCode::SERVICE_UNAVAILABLE, reason)),
            None => Ok(()),
        }
    }

    pub(crate) fn authority(&self) -> Outcome<String> {
        self.require(Service::Identity)?;
        let lease = self.0.get(&Service::Identity).ok_or_else(upstream)?;
        Ok(lease.trusted.origin.clone())
    }

    fn due(&self) -> bool {
        let at = now();
        self.0.len() != SERVICES.len() || self.0.values().any(|lease| {
            at < lease.issued || at >= lease.until
                || at - lease.issued >= (lease.until - lease.issued) / 2
        })
    }

    fn invalidate(&mut self) {
        for lease in self.0.values_mut() { lease.revoked = true; }
    }

    pub(super) fn problems(&self) -> Value {
        let at = now();
        let issues: Vec<_> = SERVICES.iter().filter_map(|&service| {
            let lease = self.0.get(&service)?;
            let reason = lease.problem(at)?;
            Some(json!({"service":service,"reason":reason}))
        }).collect();
        json!(issues)
    }
}

#[derive(Clone)]
pub(crate) struct Services {
    state: Arc<std::sync::RwLock<Snapshot>>,
    probe: Arc<tokio::sync::Mutex<()>>,
}

impl Services {
    pub(crate) fn initial(entry: &str) -> Self {
        // The user selected this entry; discovery must succeed before this
        // temporary connection can be installed or paired with a profile.
        Self {
            state: Arc::new(std::sync::RwLock::new(
                Snapshot::create(entry, Policy::default(), None, now()),
            )),
            probe: Default::default(),
        }
    }
    #[cfg(test)]
    pub(crate) fn test_identity(&self, origin: &str) {
        let mut current = self.state.write().unwrap();
        let lease = current.0.get_mut(&Service::Identity).unwrap();
        lease.trusted.origin = origin.to_owned();
        lease.offered = lease.trusted.clone();
    }
    pub(crate) fn snapshot(&self) -> Snapshot {
        self.state.read().unwrap().clone()
    }
    pub(crate) fn install(&self, next: Snapshot) {
        *self.state.write().unwrap() = next;
    }
    pub(crate) fn require(&self, service: Service) -> Outcome<()> {
        self.state.read().unwrap().require(service)
    }
    pub(crate) fn authority(&self) -> Outcome<String> {
        self.state.read().unwrap().authority()
    }

    pub(super) async fn review(&self, service: Service, product: &str, user: &str) {
        let Some(lease) = self.snapshot().0.remove(&service) else { return };
        if lease.problem(now()) != Some("CONNECTION_REVIEW_REQUIRED") { return; }
        let title = match service {
            Service::Business => "业务服务",
            Service::Identity => "身份与授权服务",
            Service::Delivery => "消息与更新服务",
            Service::Repository => "代码协作服务",
        };
        let summary = format!(
            "{} · 账号 {}\n{}的连接设置已经改变。\n\n上次确认\n{}\n\n酒店当前提供\n{}\n\n请向酒店管理员核对。确认后仅此账号信任新设置。取消会暂停这项服务及依赖它的操作。",
            choices::product_label(product), user, title,
            lease.trusted.describe(), lease.offered.describe(),
        );
        let began = Instant::now();
        let accepted = tokio::task::spawn_blocking(move || prompt(&summary)).await.unwrap_or(false);
        if accepted && began.elapsed() < Duration::from_secs(120) {
            let mut current = self.state.write().unwrap();
            if let Some(latest) = current.0.get_mut(&service)
                && latest == &lease && latest.valid(now())
            {
                latest.trusted = latest.offered.clone();
            }
        }
    }
}

#[cfg(windows)]
fn prompt(message: &str) -> bool {
    use windows::{
        Win32::UI::WindowsAndMessaging::{IDOK, MB_DEFBUTTON2, MB_ICONWARNING, MB_OKCANCEL, MessageBoxW},
        core::{HSTRING, w},
    };
    // The Rust backend owns the text, the account and both displayed targets.
    // SAFETY: MessageBoxW borrows the UTF-16 buffers only during this call.
    unsafe {
        MessageBoxW(None, &HSTRING::from(message), w!("白日梦酒店 · 核对连接变更"),
            MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) == IDOK
    }
}

#[cfg(target_os = "android")]
fn prompt(message: &str) -> bool {
    crate::android::review_connection(message)
}

pub(crate) fn advertised_modes(info: &Value) -> Outcome<Vec<String>> {
    let modes = info["nativeModes"].as_array().ok_or_else(upstream)?;
    let mut selected = Vec::new();
    for mode in modes {
        let name = mode.as_str().ok_or_else(upstream)?;
        if !matches!(name, "internal" | "external") || selected.iter().any(|m| m == name) {
            return Err(upstream());
        }
        if name == "internal" && info["nativeIdentityTransport"] != "tunnel" {
            return Err(fail(StatusCode::CONFLICT, "IDENTITY_TRANSPORT_UNAVAILABLE"));
        }
        selected.push(name.to_owned());
    }
    Ok(selected)
}

/// True only after fresh, valid discovery. A recoverable outage neither
/// renews existing leases nor confirms a target change from a stale probe.
pub(crate) async fn refresh(
    s: &Shared,
    caller: Option<&HeaderMap>,
    force: bool,
) -> Outcome<bool> {
    let (services, generation, instance, entry, http, user) = {
        let lock = s.connection.lock().await;
        if let Some(h) = caller { check(s, h)?; }
        let c = lock.as_ref().ok_or_else(signed_out)?;
        if let Some(h) = caller && c.binding.owner.is_some() { c.binding.verify(h)?; }
        if caller.is_none() && c.session.is_none() { return Ok(false); }
        (c.binding.services.clone(), c.session_gen, c.instance.clone(),
            c.entry.clone(), c.http.clone(), c.binding.owner.clone()
                .or_else(|| c.binding.expected.as_ref().map(|p| p.user.clone())))
    };
    let _single = services.probe.lock().await;
    let previous = services.snapshot();
    let should_probe = force || previous.due();
    if should_probe {
        // No hotel session, visit, privacy or Git credential on discovery.
        // The sealed, manually chosen proxy and routing fields stay in http.
        let response = http.get(format!("{entry}/client/info"))
            .timeout(Duration::from_secs(5)).send().await;
        let discovered = match response {
            Ok(reply) if reply.status().is_success() => {
                parse(reply).await.and_then(|info| {
                    if info["product"] != s.product || info["native"] != true
                        || info["instance"] != instance
                    {
                        return Err(changed());
                    }
                    let mut snapshot = Snapshot::read(&info, &entry)?;
                    snapshot.reconcile(&previous);
                    let modes = advertised_modes(&info)?;
                    Ok(Some((snapshot, modes, info)))
                })
            }
            // A transient discovery outage never extends an existing lease.
            Ok(r) if r.status().is_server_error() || r.status() == StatusCode::TOO_MANY_REQUESTS => Ok(None),
            Err(e) if e.is_timeout() || e.is_connect() => Ok(None),
            _ => Err(upstream()),
        };
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().filter(|c| c.session_gen == generation).ok_or_else(changed)?;
        match discovered {
            Ok(Some((snapshot, modes, info))) => {
                services.install(snapshot);
                c.tunnel = info["nativeIdentityTransport"] == "tunnel";
                c.modes = modes;
                c.legal = info["legal"].clone();
            }
            Ok(None) => {
                pause(c);
                return Ok(false);
            }
            Err(error) => {
                let mut rejected = previous;
                rejected.invalidate();
                services.install(rejected);
                pause(c);
                save(&s.product, &c.binding).await?;
                return Err(error);
            }
        }
        pause(c);
        if services.snapshot() != previous {
            save(&s.product, &c.binding).await?;
        }
    }
    if let Some(h) = caller && let Some(user) = user {
        for service in SERVICES {
            {
                let lock = s.connection.lock().await;
                check(s, h)?;
                if !lock.as_ref().is_some_and(|c| c.session_gen == generation) {
                    return Err(changed());
                }
            }
            services.review(service, &s.product, &user).await;
        }
        let lock = s.connection.lock().await;
        check(s, h)?;
        let c = lock.as_ref().filter(|c| c.session_gen == generation).ok_or_else(changed)?;
        save(&s.product, &c.binding).await?;
    }
    Ok(should_probe)
}

fn pause(c: &mut Connection) {
    if c.binding.services.require(Service::Identity).is_err() {
        if let Some(session) = c.privacy.as_mut() { session.clear_active(); }
    }
    #[cfg(windows)]
    if c.binding.services.require(Service::Repository).is_err() {
        c.binding.community = None;
    }
    if c.binding.services.require(Service::Business).is_err() {
        c.network.withdraw(None);
        c.sync_keys.discard_all();
    }
}

async fn save(product: &str, binding: &Binding) -> Outcome<()> {
    if binding.owner.is_none() || !binding.policy.remember { return Ok(()); }
    let Some(p) = &binding.expected else { return Ok(()) };
    let (id, session, user) = (p.id.clone(), p.session.clone(), p.user.clone());
    let current = binding.services.snapshot();
    store(product, true, move |book| {
        let row = book.profiles.iter_mut().find(|row| {
            row.id == id && row.session == session && row.user == user
        }).ok_or_else(changed)?;
        row.services = current;
        Ok(())
    }).await
}

pub(crate) fn watch(s: &Shared) {
    let weak = Arc::downgrade(s);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(12)).await;
            let Some(site) = weak.upgrade() else { return };
            let _ = refresh(&site, None, false).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: &str = "https://entry.example.test";
    fn config(origin: &str) -> Value {
        json!({
            "publicOrigin": ENTRY, "approvalOrigin": origin,
            "nativeIssuer": format!("{origin}/auth/v1/"), "nativeClient": "test",
            "nativeIdentityTransport": "tunnel", "nativeServices": Policy::default(),
            "nativeModes": ["external","internal"]
        })
    }
    #[test]
    fn changed_identity_pauses_only_that_service_and_only_for_its_account() {
        let old = Snapshot::read(&config("https://former.example.test"), ENTRY).unwrap();
        let mut new = Snapshot::read(&config("https://current.example.test"), ENTRY).unwrap();
        new.reconcile(&old);
        assert_eq!(new.require(Service::Identity).unwrap_err().1.0["error"], "CONNECTION_REVIEW_REQUIRED");
        assert!(new.authority().is_err());
        for independent in [Service::Business, Service::Delivery, Service::Repository] {
            new.require(independent).unwrap();
        }
        assert_eq!(old.authority().unwrap(), "https://former.example.test");
        let row = new.0.get_mut(&Service::Identity).unwrap();
        row.trusted = row.offered.clone();
        assert_eq!(new.authority().unwrap(), "https://current.example.test");
    }
    #[test]
    fn ordinary_refresh_retains_manual_route_and_rejects_relocation() {
        let mut info = config("https://id.example.test");
        let first = Snapshot::read(&info, ENTRY).unwrap();
        info["nativeServices"]["delivery"]["ttlSeconds"] = json!(60);
        info["nativeServices"]["repository"]["revoked"] = json!(true);
        let mut fresh = Snapshot::read(&info, ENTRY).unwrap();
        fresh.reconcile(&first);
        fresh.require(Service::Identity).unwrap();
        fresh.require(Service::Delivery).unwrap();
        assert_eq!(fresh.require(Service::Repository).unwrap_err().1.0["error"], "SERVICE_REVOKED");
        assert_eq!(fresh.problem(Service::Delivery, now()+61), Some("SERVICE_EXPIRED"));
        assert_eq!(fresh.problem(Service::Identity, now()+61), None);
        assert_eq!(fresh.problem(Service::Delivery, 0), Some("SERVICE_EXPIRED"));
        info["publicOrigin"] = json!("https://unconfirmed.example.test");
        assert!(Snapshot::read(&info, ENTRY).is_err());
        assert!(Snapshot::read(&config("http://id.example.test"), ENTRY).is_err());
    }
    #[test]
    fn changing_a_trust_revision_pauses_dependent_services_until_review() {
        let mut info = config("https://id.example.test");
        let first = Snapshot::read(&info, ENTRY).unwrap();
        info["nativeServices"]["business"]["trustRevision"] = json!(2);
        let mut refreshed = Snapshot::read(&info, ENTRY).unwrap();
        refreshed.reconcile(&first);
        assert!(SERVICES.iter().all(|&service| refreshed.require(service).is_err()));
        info["nativeServices"]["business"]["trustRevision"] = json!(1);
        info["nativeClient"] = json!("different-client");
        let mut changed = Snapshot::read(&info, ENTRY).unwrap();
        changed.reconcile(&first);
        assert!(changed.require(Service::Identity).is_err());
        assert!(changed.require(Service::Business).is_ok());
    }
}
