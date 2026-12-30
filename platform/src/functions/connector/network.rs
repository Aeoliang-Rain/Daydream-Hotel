//! Only the deployment operator controls transport addresses and trust roots.
//! An approved URL never authorizes a redirect, caller header or second origin.
use super::*;
use reqwest::{Client, header};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Service {
    id: String,
    endpoint: String,
    address: Ipv4Addr,
    #[serde(default)]
    relay_ca: Option<String>,
    max_cost: i64,
    #[serde(default)]
    whitelist: bool,
    #[serde(default)]
    outbound_send: bool,
}
pub(super) struct Route {
    client: Client,
    endpoint: String,
    pub(super) binding: String,
    pub(super) whitelist: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn stat_file(name: &str) -> Res<FileStamp> {
    let path = PathBuf::from(std::env::var_os(name).ok_or(UNAVAILABLE)?);
    let meta = std::fs::symlink_metadata(&path).map_err(|_| UNAVAILABLE)?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return Err(UNAVAILABLE);
    }
    #[cfg(unix)]
    let (ino, ctime, ctime_nsec) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ino(), meta.ctime(), meta.ctime_nsec())
    };
    Ok(FileStamp {
        path,
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        ino,
        #[cfg(unix)]
        ctime,
        #[cfg(unix)]
        ctime_nsec,
    })
}

fn read_checked(path: &Path) -> Res<Vec<u8>> {
    std::fs::read(path).map_err(|_| UNAVAILABLE)
}

fn key() -> Res<Arc<aead::LessSafeKey>> {
    static CACHE: OnceLock<Mutex<Option<(FileStamp, Arc<aead::LessSafeKey>)>>> = OnceLock::new();
    let stamp = stat_file("FUNCTION_MASTER_FILE")?;
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((cached_stamp, cached_key)) = guard.as_ref()
        && *cached_stamp == stamp
    {
        return Ok(cached_key.clone());
    }
    let mut bytes = read_checked(&stamp.path)?;
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &bytes).map_err(|_| UNAVAILABLE);
    bytes.fill(0);
    let loaded = Arc::new(aead::LessSafeKey::new(unbound?));
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((stamp, loaded.clone()));
    }
    Ok(loaded)
}

fn services() -> Res<Arc<Vec<Service>>> {
    static CACHE: OnceLock<Mutex<Option<(FileStamp, Arc<Vec<Service>>)>>> = OnceLock::new();
    let stamp = stat_file("FUNCTION_CONNECTORS_FILE")?;
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((cached_stamp, cached_services)) = guard.as_ref()
        && *cached_stamp == stamp
    {
        return Ok(cached_services.clone());
    }
    let raw = read_checked(&stamp.path)?;
    let parsed: Vec<Service> = serde_json::from_slice(&raw).map_err(|_| UNAVAILABLE)?;
    let loaded = Arc::new(parsed);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((stamp, loaded.clone()));
    }
    Ok(loaded)
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct ClientKey {
    host: String,
    port: u16,
    address: Ipv4Addr,
    relay_ca: Option<String>,
}

const MAX_CACHED_CLIENTS: usize = 64;

fn shared_client(
    host: &str,
    port: u16,
    address: Ipv4Addr,
    relay_ca: Option<&str>,
) -> Res<Client> {
    static CLIENTS: OnceLock<Mutex<HashMap<ClientKey, Client>>> = OnceLock::new();
    let key = ClientKey {
        host: host.to_owned(),
        port,
        address,
        relay_ca: relay_ca.map(str::to_owned),
    };
    let map = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock()
        && let Some(client) = guard.get(&key)
    {
        return Ok(client.clone());
    }
    let mut cfg = Client::builder()
        .https_only(true)
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(4))
        .resolve(host, SocketAddr::new(address.into(), port))
        .http1_only();
    if let Some(ca) = relay_ca {
        // An explicit loopback TLS relay requires its own CA and exact DNS
        // name. Only the deployment configuration can provision this route.
        if address != Ipv4Addr::LOCALHOST {
            return Err(DENIED);
        }
        let root = reqwest::Certificate::from_pem(ca.as_bytes()).map_err(|_| UNAVAILABLE)?;
        cfg = cfg
            .tls_built_in_root_certs(false)
            .add_root_certificate(root);
    } else if !public(address) {
        return Err(DENIED);
    }
    let built = cfg.build().map_err(|_| UNAVAILABLE)?;
    if let Ok(mut guard) = map.lock() {
        if guard.len() >= MAX_CACHED_CLIENTS {
            guard.clear();
        }
        guard.insert(key, built.clone());
    }
    Ok(built)
}
pub(super) fn seal(text: &str, context: &str) -> Res<Vec<u8>> {
    if !(16..=4096).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BAD);
    }
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| UNAVAILABLE)?;
    let mut payload = text.as_bytes().to_vec();
    key()?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(context.as_bytes()),
            &mut payload,
        )
        .map_err(|_| UNAVAILABLE)?;
    Ok([nonce.as_slice(), &payload].concat())
}
fn bearer(mut sealed: Vec<u8>, context: &str) -> Res<header::HeaderValue> {
    if sealed.len() < 28 {
        return Err(UNAVAILABLE);
    }
    let (nonce, body) = sealed.split_at_mut(12);
    let secret = key()?
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| UNAVAILABLE)?,
            aead::Aad::from(context.as_bytes()),
            body,
        )
        .map_err(|_| UNAVAILABLE)?;
    let mut bytes = [b"Bearer ".as_slice(), secret].concat();
    let header = header::HeaderValue::from_bytes(&bytes).map_err(|_| UNAVAILABLE);
    sealed.fill(0);
    bytes.fill(0);
    let mut header = header?;
    header.set_sensitive(true);
    Ok(header)
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a > 0
        && a < 224
        && !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            (a, b, c),
            (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
        )
}

fn service_for<'a>(spec: &Spec, services: &'a [Service]) -> Res<&'a Service> {
    let mut found = services.iter().filter(|s| s.id == spec.service);
    let service = found.next().ok_or(DENIED)?;
    // The operator must explicitly opt in a zero-cost, fixed endpoint.
    // A dream cannot reclassify an existing paid service by declaring zero.
    if found.next().is_some()
        || service.endpoint != spec.target
        || spec.ceiling > service.max_cost
        || service.outbound_send != spec.outbound()
        || (service.outbound_send && (!service.whitelist || service.max_cost != 0))
        || services.iter().any(|s| {
            s.endpoint == service.endpoint && s.outbound_send != service.outbound_send
        })
    {
        return Err(DENIED);
    }
    Ok(service)
}

pub(super) fn route(spec: &Spec) -> Res<Route> {
    let services = services()?;
    let service = service_for(spec, &services)?;
    let url = endpoint(&service.endpoint)?;
    let host = url.domain().ok_or(DENIED)?;
    let port = url.port_or_known_default().ok_or(DENIED)?;
    let client = shared_client(host, port, service.address, service.relay_ca.as_deref())?;
    let binding = digest(
        json!([
            spec.service,
            service.endpoint,
            service.address,
            service.relay_ca
        ])
        .to_string()
        .as_bytes(),
    );
    Ok(Route {
        binding,
        client,
        endpoint: service.endpoint.clone(),
        whitelist: service.whitelist,
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: Uuid,
    state: String,
    cost: i64,
}
impl Route {
    pub(super) fn prepare(
        &self,
        id: Uuid,
        ceiling: i64,
        secret: Vec<u8>,
        context: &str,
        input: Option<&Value>,
    ) -> Res<reqwest::Request> {
        let header = bearer(secret, context)?;
        let call = if let Some(data) = input {
            self.client
                .post(&self.endpoint)
                .json(&json!({"id":id,"ceiling":ceiling,"input":data}))
        } else {
            // GET of the same URL is a lookup by opaque hotel-issued key.
            // A missing or ambiguous result is never a reason to repeat POST.
            self.client.get(&self.endpoint)
        };
        call.header(header::AUTHORIZATION, header)
            .header("Idempotency-Key", id.to_string())
            .build()
            .map_err(|_| UNAVAILABLE)
    }

    pub(super) fn prepare_outbound(&self, id: Uuid, input: &Value) -> Res<reqwest::Request> {
        self.client
            .post(&self.endpoint)
            .header("Idempotency-Key", id.to_string())
            .json(&json!({"id":id,"input":input}))
            .build()
            .map_err(|_| UNAVAILABLE)
    }

    pub(super) async fn send_outbound(&self, id: Uuid, request: reqwest::Request) -> Res<bool> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OutboundReceipt {
            id: Uuid,
            accepted: bool,
        }
        const UNKNOWN: Fault = Fault(503, "OUTBOUND_RESULT_UNKNOWN");
        let bytes = self.response(request).await.map_err(|_| UNKNOWN)?;
        let r: OutboundReceipt = serde_json::from_slice(&bytes).map_err(|_| UNKNOWN)?;
        if r.id != id {
            return Err(UNKNOWN);
        }
        Ok(r.accepted)
    }

    async fn response(&self, request: reqwest::Request) -> Res<Vec<u8>> {
        let mut response = self.client.execute(request).await.map_err(|_| PENDING)?;
        if !response.status().is_success() || response.content_length().is_some_and(|n| n > 1024) {
            return Err(PENDING);
        }
        let mut out = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| PENDING)? {
            if out.len() + chunk.len() > 1024 {
                return Err(PENDING);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub(super) async fn send(
        &self,
        id: Uuid,
        ceiling: i64,
        request: reqwest::Request,
    ) -> Res<(String, i64)> {
        let out = self.response(request).await?;
        let r: Receipt = serde_json::from_slice(&out).map_err(|_| PENDING)?;
        if r.id != id
            || !matches!(r.state.as_str(), "charged" | "declined")
            || !(0..=ceiling).contains(&r.cost)
            || (r.state == "declined" && r.cost != 0)
        {
            return Err(PENDING);
        }
        Ok((r.state, r.cost))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_dispatch_needs_a_separate_explicit_operator_route() {
        let mut spec = Spec {
            service: "send".into(),
            target: "https://send.example.test/messages".into(),
            method: "POST".into(),
            purpose: "Deliver a message".into(),
            categories: vec!["message".into()],
            payers: vec![],
            estimated: 10,
            ceiling: 0,
        };
        let mut service: Service = serde_json::from_value(json!({
            "id":"send", "endpoint":spec.target, "address":"1.1.1.1",
            "maxCost":0, "whitelist":true
        })).unwrap();
        assert!(service_for(&spec, std::slice::from_ref(&service)).is_err());
        service.outbound_send = true;
        assert!(service_for(&spec, std::slice::from_ref(&service)).is_ok());
        assert!(service_for(&spec, &[service.clone(), service.clone()]).is_err());
        let mut other = service.clone();
        other.id = "paid".into();
        other.outbound_send = false;
        assert!(service_for(&spec, &[service.clone(), other]).is_err());
        service.whitelist = false;
        assert!(service_for(&spec, std::slice::from_ref(&service)).is_err());
        service.whitelist = true;
        service.max_cost = 5;
        assert!(service_for(&spec, std::slice::from_ref(&service)).is_err());
        spec.payers.push("creator".into());
        spec.ceiling = 5;
        assert!(service_for(&spec, std::slice::from_ref(&service)).is_err());
        service.outbound_send = false;
        assert!(service_for(&spec, &[service]).is_ok());
    }

    #[test]
    fn shared_client_reuses_entries_and_blocks_private_addresses() {
        assert!(!public(Ipv4Addr::LOCALHOST));
        assert!(!public(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!public(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!public(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(public(Ipv4Addr::new(1, 1, 1, 1)));

        assert!(shared_client("api.example.test", 443, Ipv4Addr::new(10, 0, 0, 1), None).is_err());
        assert!(
            shared_client(
                "api.example.test",
                443,
                Ipv4Addr::new(1, 1, 1, 1),
                Some("not-a-pem")
            )
            .is_err()
        );
        assert!(shared_client("api.example.test", 443, Ipv4Addr::new(1, 1, 1, 1), None).is_ok());
        // Second lookup with identical key hits the cache cleanly.
        assert!(shared_client("api.example.test", 443, Ipv4Addr::new(1, 1, 1, 1), None).is_ok());
    }
}
