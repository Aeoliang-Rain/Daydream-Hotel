//! Per-login connections. The gate makes authenticated hotel requests.
//! Only the approved route, never the gate, is passed into transport.
use super::*;
use std::{
    collections::BTreeMap,
    sync::{
        Mutex as StdMutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::sync::watch;
use uuid::Uuid;
mod consent;
mod environment;
#[path = "../../../src/network/target.rs"]
mod target;
mod transport;
use transport::Transport;

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "NETWORK_INVALID_INPUT";
const DENY: &str = "NETWORK_DENIED";
const CLOSED: &str = "NETWORK_CLOSED";
const FAILED: &str = "NETWORK_FAILED";
const LIMIT: &str = "NETWORK_MESSAGE_LIMIT";

#[derive(Default)]
pub(super) struct Sessions {
    state: Arc<Pool>,
}
#[derive(Default)]
struct Pool {
    closed: AtomicBool,
    active: StdMutex<BTreeMap<Uuid, Arc<Slot>>>,
    grants: consent::Grants,
}
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct NetworkPerms {
    pub(super) lan_and_localhost: bool,
    pub(super) plaintext: bool,
    pub(super) outbound: bool,
}
impl NetworkPerms {
    pub(super) fn from_choices(choices: &crate::choices::Choices) -> Self {
        use crate::login_policy::LoginPermission;
        Self {
            lan_and_localhost: choices.allows_local_permission(LoginPermission::LanAndLocalhost),
            plaintext: choices.allows_local_permission(LoginPermission::PlaintextNetwork),
            outbound: choices.allows_local_permission(LoginPermission::OutboundNetwork),
        }
    }
    pub(super) fn allows(self, perm: crate::login_policy::LoginPermission) -> bool {
        use crate::login_policy::LoginPermission;
        match perm {
            LoginPermission::LanAndLocalhost => self.lan_and_localhost,
            LoginPermission::PlaintextNetwork => self.plaintext,
            LoginPermission::OutboundNetwork => self.outbound,
            _ => false,
        }
    }
}
struct Slot {
    gate: Gate,
    grant: Option<consent::Grant>,
    link: environment::Link,
    released: AtomicBool,
    stop: watch::Sender<bool>,
    stream: Mutex<Option<Transport>>,
    touched: StdMutex<Instant>,
    required: StdMutex<Vec<crate::login_policy::LoginPermission>>,
}
struct Gate {
    #[cfg(any(windows, target_os = "android"))]
    services: profiles::trust::Services,
    endpoint: String,
    cookie: HeaderValue,
    http: crate::AccountHttp,
    probe: Value,
}
impl Gate {
    fn new(c: &Connection, scope: &Value) -> Result<Self> {
        let mut probe = json!({});
        for field in [
            "dream",
            "version",
            "sdk",
            "protocolVersion",
            "manifestVersion",
            "hostSdkVersion",
            "digest",
            "epoch",
            "source",
            "service",
            "provider",
        ] {
            match scope.get(field) {
                Some(v) if v.is_number() || v.as_str().is_some_and(|s| s.len() <= 160) => {
                    probe[field] = v.clone()
                }
                _ => return Err(INVALID),
            }
        }
        // This random identifier binds the two steps without forwarding
        // the native module's authorization ticket to the hotel.
        probe["networkRun"] = json!(c.network.state.grants.network_run(scope)?.to_string());
        probe["requestTag"] = json!(Uuid::new_v4().to_string());
        let cookie = combine(&c.routing, c.session.as_deref().ok_or(CLOSED)?).map_err(|_| DENY)?;
        Ok(Self {
            #[cfg(any(windows, target_os = "android"))]
            services: c.binding.services.clone(),
            endpoint: c.entry.clone(),
            cookie,
            http: c.http.clone(),
            probe,
        })
    }
    async fn ask(&self, op: &str, bytes: usize) -> Result<Value> {
        #[cfg(any(windows, target_os = "android"))]
        self.services.require(Service::Business).map_err(|_| DENY)?;
        let mut body = self.probe.clone();
        if !matches!(op, "acquire" | "claim") {
            body.as_object_mut().ok_or(INVALID)?.remove("requestTag");
        }
        body["op"] = json!(op);
        body["bytes"] = json!(bytes);
        let command = if op == "release" {
            "releaseNetwork"
        } else {
            "network"
        };
        let answer = self
            .http
            .post(format!("{}/client/rpc", self.endpoint))
            .header(header::COOKIE, self.cookie.clone())
            .header("origin", &self.endpoint)
            .header("x-daydream", "4")
            .json(&json!({"command":command,"data":body}))
            .timeout(Duration::from_secs(4))
            .send()
            .await
            .map_err(|_| DENY)?;
        let status = answer.status();
        let v = parse(answer).await.map_err(|_| DENY)?;
        if !status.is_success() {
            return Err(match v["error"].as_str() {
                Some("NETWORK_TRAFFIC_LIMIT") => "NETWORK_TRAFFIC_LIMIT",
                Some("NETWORK_CONNECTION_LIMIT") => "NETWORK_CONNECTION_LIMIT",
                Some("NETWORK_ADDRESS_REQUIRED") => "NETWORK_ADDRESS_REQUIRED",
                Some("NETWORK_LEASE_EXPIRED") => "NETWORK_LEASE_EXPIRED",
                _ => DENY,
            });
        }
        Ok(v)
    }
}
impl Sessions {
    pub(super) fn end_run(&self, data: &Value) {
        if matches!(data["method"].as_str(), Some("release" | "detach"))
            && let Some(dream) = data["dream"].as_str().and_then(|s| s.parse::<Uuid>().ok())
        {
            self.withdraw(Some(dream));
        }
    }
    pub(super) fn withdraw(&self, dream: Option<Uuid>) {
        self.state.grants.revoke(dream);
        self.state.active.lock().unwrap().retain(|_, slot| {
            let target = slot.gate.probe["dream"]
                .as_str()
                .and_then(|s| s.parse::<Uuid>().ok());
            if dream.is_some() && target != dream {
                return true;
            }
            slot.stop.send_replace(true);
            false
        });
    }
    pub(super) fn withdraw_presets(&self) {
        self.withdraw_matching(|_| true);
    }
    pub(super) fn withdraw_permission(&self, perm: crate::login_policy::LoginPermission) {
        self.withdraw_matching(|p| p == perm);
    }
    fn withdraw_matching(&self, matches: impl Fn(crate::login_policy::LoginPermission) -> bool) {
        self.state.grants.invalidate_pending();
        self.state.active.lock().unwrap().retain(|_, slot| {
            let uses = slot.required.lock().unwrap().iter().copied().any(&matches);
            if !uses {
                return true;
            }
            slot.stop.send_replace(true);
            false
        });
    }
}
#[test]
fn legal_withdraw_stops_the_matching_streams() {
    let sessions = Sessions::default();
    let open = |name| {
        let slot = Slot::new(Gate {
            #[cfg(any(windows, target_os = "android"))]
            services: profiles::trust::Services::initial("https://example.invalid"),
            endpoint: "https://example.invalid".into(),
            cookie: HeaderValue::from_static("test"),
            http: crate::AccountHttp::fixture("https://example.invalid"),
            probe: json!({"dream":name}),
        });
        sessions
            .state
            .active
            .lock()
            .unwrap()
            .insert(Uuid::new_v4(), slot.clone());
        slot
    };
    let one = Uuid::new_v4();
    let (first, other) = (
        open(one.to_string().to_uppercase()),
        open(Uuid::new_v4().to_string()),
    );
    sessions.withdraw(Some(one));
    assert!(*first.stop.borrow() && !*other.stop.borrow());
    sessions.withdraw(None);
    assert!(*other.stop.borrow());
    assert!(sessions.state.active.lock().unwrap().is_empty());
}
impl Drop for Sessions {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::SeqCst);
        for slot in self.state.active.lock().unwrap().values() {
            slot.stop.send_replace(true);
        }
    }
}
impl Slot {
    #[cfg(test)]
    fn new(gate: Gate) -> Arc<Self> {
        Self::bind(gate, None, environment::Link::testing())
    }
    fn bind(gate: Gate, grant: Option<consent::Grant>, link: environment::Link) -> Arc<Self> {
        let (stop, _) = watch::channel(false);
        // Register preset dependencies before a concurrent revocation can
        // observe this slot, including the time spent awaiting claim.
        let required = grant.as_ref().map(|g| g.preset.clone()).unwrap_or_default();
        Arc::new(Self {
            gate,
            grant,
            link,
            released: AtomicBool::new(false),
            stop,
            stream: Mutex::new(None),
            touched: StdMutex::new(Instant::now()),
            required: StdMutex::new(required),
        })
    }
    async fn release(&self) {
        if !self.released.swap(true, Ordering::SeqCst) {
            let _ = self.gate.ask("release", 0).await;
        }
    }
    async fn monitor(self: Arc<Self>, pool: Weak<Pool>, id: Uuid) {
        let mut stop = self.stop.subscribe();
        loop {
            if *stop.borrow() || self.touched.lock().unwrap().elapsed() > Duration::from_secs(60) {
                break;
            }
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                _ = self.link.invalidated() => break,
                response = async {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    self.gate.ask("pulse", 0).await
                } => if response.is_err() { break; },
            }
        }
        self.stop.send_replace(true);
        if let Some(p) = pool.upgrade() {
            p.active.lock().unwrap().remove(&id);
        }
        self.stream.lock().await.take();
        self.release().await;
    }
    async fn io(
        self: &Arc<Self>,
        op: &str,
        data: &Value,
        port: u16,
        owner: &Arc<Pool>,
        id: Uuid,
        perms: NetworkPerms,
    ) -> Result<Value> {
        self.link.check()?;
        let mut closed = self.stop.subscribe();
        if *closed.borrow() {
            return Err(CLOSED);
        }
        *self.touched.lock().unwrap() = Instant::now();
        let command = async {
            let mut guard = self.stream.lock().await;
            let text = match data.get("text") {
                None => String::new(),
                Some(v) => v
                    .as_str()
                    .filter(|x| x.len() <= 16384)
                    .ok_or(LIMIT)?
                    .to_owned(),
            };
            if op == "open" {
                let route = self.gate.ask("claim", text.len()).await?;
                self.link.check()?;
                if self
                    .grant
                    .as_ref()
                    .is_some_and(|g| route["approval"] != g.scope)
                {
                    return Err(DENY);
                }
                let reqs = transport::required_permissions(&route)?;
                let explicit = self.grant.as_ref().is_some_and(|g| g.explicit);
                let allows = |p| explicit || perms.allows(p);
                if reqs.iter().any(|&perm| !allows(perm)) {
                    return Err("LOCAL_PERMISSION_DENIED");
                }
                if !explicit && self.grant.is_some() && reqs != *self.required.lock().unwrap() {
                    return Err(DENY);
                }
                if *self.stop.borrow() {
                    return Err(CLOSED);
                }
                // Start the watchdog only once the single-use grant has
                // been consumed. Failed duplicate claims cannot close it.
                tokio::spawn(self.clone().monitor(Arc::downgrade(owner), id));
                let wire = tokio::time::timeout(
                    Duration::from_secs(10),
                    Transport::open_authorized(
                        &route,
                        text,
                        port,
                        &self.gate.endpoint,
                        &self.link,
                        allows,
                    ),
                )
                .await
                .map_err(|_| FAILED)??;
                self.gate.ask("pulse", 0).await?;
                self.link.check()?;
                *guard = Some(wire);
                return Ok(json!({"opened":true,"protocol":route["protocol"]}));
            }
            {
                let reqs = self.required.lock().unwrap();
                if reqs.iter().any(|&p| !perms.allows(p)) {
                    return Err("LOCAL_PERMISSION_DENIED");
                }
            }
            let wire = guard.as_mut().ok_or(CLOSED)?;
            match op {
                "write" => {
                    let finish = match data.get("finish") {
                        None => false,
                        Some(value) => value.as_bool().ok_or(INVALID)?,
                    };
                    wire.check_write(finish)?;
                    self.gate.ask("pulse", text.len()).await?;
                    self.link.check()?;
                    if *self.stop.borrow() {
                        return Err(CLOSED);
                    }
                    tokio::time::timeout(Duration::from_secs(8), wire.write(text, finish))
                        .await
                        .map_err(|_| FAILED)??;
                    Ok(json!({"written":true}))
                }
                "read" if data["validateOnly"] == true => {
                    self.gate.ask("pulse", 0).await?;
                    self.link.check()?;
                    Ok(json!({"validated":true}))
                }
                "read" => {
                    let (result, size) =
                        match tokio::time::timeout(Duration::from_secs(6), wire.read()).await {
                            Ok(result) => result?,
                            Err(_) => (json!({"pending":true}), 0),
                        };
                    // Incoming bytes stay behind the gate until revalidated.
                    self.gate.ask("pulse", size).await?;
                    self.link.check()?;
                    Ok(result)
                }
                _ => Err(INVALID),
            }
        };
        tokio::select! {
            biased;
            _ = closed.changed() => Err(CLOSED),
            _ = self.link.invalidated() => Err(environment::CHANGED),
            answer = command => answer,
        }
    }
}
struct Opening<'a> {
    pool: &'a Pool,
    id: Uuid,
    slot: Arc<Slot>,
    armed: bool,
}
impl Drop for Opening<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.pool.active.lock().unwrap().remove(&self.id);
        let slot = self.slot.clone();
        slot.stop.send_replace(true);
        tokio::spawn(async move {
            slot.release().await;
        });
    }
}
pub(super) async fn dispatch(
    host: &Shared,
    headers: &HeaderMap,
    data: &Value,
) -> Outcome<Response> {
    let op = data["operation"].as_str().ok_or_else(bad)?;
    let fail_closed = || fail(StatusCode::CONFLICT, CLOSED);
    let (state, pending, initial) = {
        let lock = host.connection.lock().await;
        check(host, headers)?;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        #[cfg(any(windows, target_os = "android"))]
        c.binding.verify(headers)?;
        if c.disconnected || c.session.is_none() {
            return Err(upstream());
        }
        let gate = if op == "open" {
            if !consent::run_matches(c, data) {
                return Err(fail_closed());
            }
            Some(Gate::new(c, data).map_err(|e| fail(StatusCode::FORBIDDEN, e))?)
        } else {
            None
        };
        (
            c.network.state.clone(),
            gate,
            NetworkPerms::from_choices(&c.choices),
        )
    };
    // Own the reservation even before registration. Cancellation while
    // waiting for the login lock, or a concurrent withdrawal that removes
    // the map entry first, must still release the one acquired lease.
    let mut opening = if let Some(mut gate) = pending {
        let grant = consent::prepare(host, headers, data, &state, &mut gate, initial).await?;
        let link = grant.link.clone();
        Some(Opening {
            pool: &state,
            id: Uuid::new_v4(),
            slot: Slot::bind(gate, Some(grant), link),
            armed: true,
        })
    } else {
        None
    };
    let (slot, id, perms) = {
        let lock = host.connection.lock().await;
        check(host, headers)?;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        #[cfg(any(windows, target_os = "android"))]
        c.binding.verify(headers)?;
        if c.disconnected || c.session.is_none() || !Arc::ptr_eq(&state, &c.network.state) {
            return Err(signed_out());
        }
        let mut live = state.active.lock().unwrap();
        let (id, slot) = if let Some(candidate) = &opening {
            let grant = candidate.slot.grant.as_ref().ok_or_else(bad)?;
            if live.len() >= 16 {
                return Err(fail(
                    StatusCode::TOO_MANY_REQUESTS,
                    "NETWORK_CONNECTION_LIMIT",
                ));
            }
            if !consent::run_matches(c, data)
                || !state.grants.current(grant)
                || grant.link.check().is_err()
            {
                return Err(fail_closed());
            }
            live.insert(candidate.id, candidate.slot.clone());
            (candidate.id, candidate.slot.clone())
        } else {
            let id = data["channel"]
                .as_str()
                .and_then(|x| x.parse().ok())
                .ok_or_else(bad)?;
            let slot = live.get(&id).cloned().ok_or_else(fail_closed)?;
            if op != "close"
                && (slot.grant.as_ref().is_none_or(|g| !g.matches(data))
                    || slot.gate.probe["dream"] != data["dream"]
                    || !consent::run_matches(c, data))
            {
                return Err(fail_closed());
            }
            (id, slot)
        };
        (slot, id, NetworkPerms::from_choices(&c.choices))
    };
    if op == "close" {
        slot.stop.send_replace(true);
        return Ok(Json(json!({"closed":true})).into_response());
    }
    let answer = slot.io(op, data, host.port, &state, id, perms).await;
    if state.closed.load(Ordering::SeqCst) {
        return Err(signed_out());
    }
    check(host, headers)?;
    if answer.is_ok() && *slot.stop.borrow() {
        return Err(fail_closed());
    }
    let value = match answer {
        Ok(v) if op == "open" => {
            slot.link
                .check()
                .map_err(|e| fail(StatusCode::CONFLICT, e))?;
            opening.as_mut().ok_or_else(bad)?.armed = false;
            json!({"channel":id.to_string(),"protocol":v["protocol"]})
        }
        Ok(v) => {
            slot.link
                .check()
                .map_err(|e| fail(StatusCode::CONFLICT, e))?;
            if v["done"] == true {
                slot.stop.send_replace(true);
            }
            v
        }
        Err(e) => {
            slot.stop.send_replace(true);
            let status = if e == "LOCAL_PERMISSION_DENIED" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::CONFLICT
            };
            return Err(fail(status, e));
        }
    };
    Ok(Json(value).into_response())
}

#[cfg(test)]
mod tests;
