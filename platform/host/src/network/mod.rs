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
}
#[derive(Clone, Copy, Debug)]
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
    stop: watch::Sender<bool>,
    stream: Mutex<Option<Transport>>,
    touched: StdMutex<Instant>,
    required: StdMutex<Vec<crate::login_policy::LoginPermission>>,
}
struct Gate {
    endpoint: String,
    cookie: HeaderValue,
    http: reqwest::Client,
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
            "lease",
        ] {
            match scope.get(field) {
                Some(v) if v.is_number() || v.as_str().is_some_and(|s| s.len() <= 160) => {
                    probe[field] = v.clone()
                }
                _ => return Err(INVALID),
            }
        }
        let cookie = combine(&c.routing, c.session.as_deref().ok_or(CLOSED)?).map_err(|_| DENY)?;
        Ok(Self {
            endpoint: c.entry.clone(),
            cookie,
            http: c.http.clone(),
            probe,
        })
    }
    async fn ask(&self, op: &str, bytes: usize) -> Result<Value> {
        let mut body = self.probe.clone();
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
                _ => DENY,
            });
        }
        Ok(v)
    }
}
impl Sessions {
    pub(super) fn withdraw(&self, dream: Option<Uuid>) {
        self.state.active.lock().unwrap().retain(|_, slot| {
            let target = slot.gate.probe["dream"].as_str().and_then(|s| s.parse::<Uuid>().ok());
            if dream.is_some() && target != dream {
                return true;
            }
            slot.stop.send_replace(true);
            false
        });
    }
    pub(super) fn withdraw_permission(&self, perm: crate::login_policy::LoginPermission) {
        self.state.active.lock().unwrap().retain(|_, slot| {
            let uses = slot.required.lock().unwrap().contains(&perm);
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
            endpoint: "https://example.invalid".into(),
            cookie: HeaderValue::from_static("test"),
            http: reqwest::Client::new(),
            probe: json!({"dream":name}),
        });
        sessions.state.active.lock().unwrap().insert(Uuid::new_v4(), slot.clone());
        slot
    };
    let one = Uuid::new_v4();
    let (first, other) = (open(one.to_string().to_uppercase()), open(Uuid::new_v4().to_string()));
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
    fn new(gate: Gate) -> Arc<Self> {
        let (stop, _) = watch::channel(false);
        Arc::new(Self {
            gate,
            stop,
            stream: Mutex::new(None),
            touched: StdMutex::new(Instant::now()),
            required: StdMutex::new(Vec::new()),
        })
    }
    async fn monitor(self: Arc<Self>, pool: Weak<Pool>, id: Uuid) {
        let mut stop = self.stop.subscribe();
        loop {
            if *stop.borrow() || self.touched.lock().unwrap().elapsed() > Duration::from_secs(60) {
                break;
            }
            tokio::select! {
                _=stop.changed()=>break,
                _=tokio::time::sleep(Duration::from_millis(1500))=>()
            }
            if self.gate.ask("pulse", 0).await.is_err() {
                break;
            }
        }
        self.stop.send_replace(true);
        if let Some(p) = pool.upgrade() {
            p.active.lock().unwrap().remove(&id);
        }
        self.stream.lock().await.take();
        let _ = self.gate.ask("release", 0).await;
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
                let reqs = transport::required_permissions(&route)?;
                for &perm in &reqs {
                    if !perms.allows(perm) {
                        let _ = self.gate.ask("release", 0).await;
                        return Err("LOCAL_PERMISSION_DENIED");
                    }
                }
                *self.required.lock().unwrap() = reqs;
                // Start the watchdog only once the single-use grant has
                // been consumed. Failed duplicate claims cannot close it.
                tokio::spawn(self.clone().monitor(Arc::downgrade(owner), id));
                let wire = tokio::time::timeout(
                    Duration::from_secs(10),
                    Transport::open_authorized(&route, text, port, &self.gate.endpoint, |p| {
                        perms.allows(p)
                    }),
                )
                .await
                .map_err(|_| FAILED)??;
                self.gate.ask("pulse", 0).await?;
                *guard = Some(wire);
                return Ok(json!({"opened":true}));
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
                    self.gate.ask("pulse", text.len()).await?;
                    tokio::time::timeout(
                        Duration::from_secs(8),
                        wire.write(text, data["finish"] == true),
                    )
                    .await
                    .map_err(|_| FAILED)??;
                    Ok(json!({"written":true}))
                }
                "read" => {
                    let (result, size) =
                        match tokio::time::timeout(Duration::from_secs(6), wire.read()).await {
                            Ok(result) => result?,
                            Err(_) => (json!({"pending":true}), 0),
                        };
                    // Incoming bytes stay behind the gate until revalidated.
                    self.gate.ask("pulse", size).await?;
                    Ok(result)
                }
                _ => Err(INVALID),
            }
        };
        tokio::select! {biased; _=closed.changed()=>Err(CLOSED), answer=command=>answer}
    }
}
struct Opening<'a> {
    pool: &'a Pool,
    id: Uuid,
    armed: bool,
}
impl Drop for Opening<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Some(slot) = self.pool.active.lock().unwrap().remove(&self.id)
        {
            slot.stop.send_replace(true);
        }
    }
}
pub(super) async fn dispatch(
    host: &Shared,
    headers: &HeaderMap,
    data: &Value,
) -> Outcome<Response> {
    let op = data["operation"].as_str().ok_or_else(bad)?;
    let (state, slot, id, perms) = {
        let lock = host.connection.lock().await;
        check(host, headers)?;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        #[cfg(any(windows, target_os = "android"))]
        c.binding.verify(headers)?;
        if c.disconnected || c.session.is_none() {
            return Err(upstream());
        }
        let perms = NetworkPerms::from_choices(&c.choices);
        let state = c.network.state.clone();
        let (id, slot) = {
            let mut live = state.active.lock().unwrap();
            if op == "open" {
                if live.len() >= 16 {
                    return Err(fail(
                        StatusCode::TOO_MANY_REQUESTS,
                        "NETWORK_CONNECTION_LIMIT",
                    ));
                }
                let gate =
                    Gate::new(c, &data["scope"]).map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
                let id = Uuid::new_v4();
                let slot = Slot::new(gate);
                live.insert(id, slot.clone());
                (id, slot)
            } else {
                let id = data["channel"]
                    .as_str()
                    .and_then(|x| x.parse().ok())
                    .ok_or_else(bad)?;
                let slot = live
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| fail(StatusCode::CONFLICT, CLOSED))?;
                (id, slot)
            }
        };
        (state, slot, id, perms)
    };
    if op == "close" {
        slot.stop.send_replace(true);
        return Ok(Json(json!({"closed":true})).into_response());
    }
    let mut opening = Opening {
        pool: &state,
        id,
        armed: op == "open",
    };
    let answer = slot.io(op, data, host.port, &state, id, perms).await;
    if state.closed.load(Ordering::SeqCst) {
        return Err(signed_out());
    }
    check(host, headers)?;
    let value = match answer {
        Ok(_) if op == "open" => {
            opening.armed = false;
            json!({"channel":id.to_string()})
        }
        Ok(v) => {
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
