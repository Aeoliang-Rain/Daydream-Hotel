//! Only the authenticated Rust client backend owns these sessions. Guest
//! code receives JSON values, never a handle to the account or a native API.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimitsBuilder};

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "INVALID_MODULE";
const DENIED: &str = "OPERATION_DENIED";

// Revoking a prerequisite ends the current execution, including any outstanding
// module ticket. This must match native cache invalidation and apply to Web too.
pub(crate) fn closes_run(cap: &Value) -> bool {
    matches!(
        cap.as_str(),
        Some("open" | "localCompute" | "localState" | "mediaPlayback")
    )
}
const CLOSED: &str = "SESSION_CLOSED";
const LIMIT: &str = "COMPUTE_LIMIT";
const FUEL: u64 = 2_000_000;
// Restart and close bear a client-only session handle. It does not
// participate in hotel authorization or travel to the cloud.
pub(crate) fn remote_data(cmd: &str, data: &Value) -> Value {
    let mut result = data.clone();
    if let Some(fields) = result.as_object_mut() {
        if cmd == "open" {
            fields.remove("restart");
        } else if cmd == "close" {
            fields.remove("session");
        }
    }
    result
}
fn key() -> String {
    Uuid::new_v4().to_string()
}
fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn canonical_dream(raw: &str) -> Result<String> {
    Ok(Uuid::parse_str(raw).map_err(|_| INVALID)?.to_string())
}
fn canonical_dream_opt(v: &Value) -> Option<String> {
    v.as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(|u| u.to_string())
}
const IDLE_TTL: Duration = Duration::from_secs(900);

pub(crate) struct Budget {
    capacity: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    admission: Arc<Semaphore>,
}
impl Default for Budget {
    fn default() -> Self {
        Self::new(24, 4, 8)
    }
}
impl Budget {
    pub(crate) fn new(capacity: usize, slots: usize, admission: usize) -> Self {
        Self {
            capacity: Arc::new(Semaphore::new(capacity)),
            slots: Arc::new(Semaphore::new(slots)),
            admission: Arc::new(Semaphore::new(admission)),
        }
    }
    pub(crate) fn try_capacity(&self) -> Result<OwnedSemaphorePermit> {
        self.capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| "SESSION_LIMIT")
    }
    pub(crate) async fn slot(&self) -> Result<OwnedSemaphorePermit> {
        let _waiting = self.admission.try_acquire().map_err(|_| "BUSY")?;
        tokio::time::timeout(Duration::from_millis(250), self.slots.clone().acquire_owned())
            .await
            .map_err(|_| "BUSY")?
            .map_err(|_| "BUSY")
    }
}
#[allow(dead_code)]
async fn slot() -> Result<OwnedSemaphorePermit> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    // Keep execution bounded while absorbing simultaneous foreground starts.
    // Bound queued work too. Cancellation releases the admission immediately.
    static ADMISSION: OnceLock<Semaphore> = OnceLock::new();
    let _waiting = ADMISSION
        .get_or_init(|| Semaphore::new(8))
        .try_acquire()
        .map_err(|_| "BUSY")?;
    let slots = SLOTS.get_or_init(|| Arc::new(Semaphore::new(4))).clone();
    tokio::time::timeout(Duration::from_millis(250), slots.acquire_owned())
        .await
        .map_err(|_| "BUSY")?
        .map_err(|_| "BUSY")
}
pub(crate) struct Machine {
    engine: Engine,
    module: Module,
    bytes: usize,
}
impl Machine {
    pub(crate) fn compile(wasm: &[u8], mib: u64) -> Result<Self> {
        if !wasm.starts_with(b"\0asm\x01\0\0\0")
            || wasm.len() > 384 * 1024
            || !(1..=16).contains(&mib)
        {
            return Err(INVALID);
        }
        // Validation on the signing path must never execute guest code.
        for part in wasmparser::Parser::new(0).parse_all(wasm) {
            if matches!(
                part.map_err(|_| INVALID)?,
                wasmparser::Payload::StartSection { .. }
            ) {
                return Err("START_DENIED");
            }
        }
        let mut config = Config::default();
        config
            .consume_fuel(true)
            .set_max_recursion_depth(256)
            .wasm_multi_memory(false);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm).map_err(|_| INVALID)?;
        if module.imports().next().is_some() {
            return Err("IMPORT_DENIED");
        }
        let machine = Self {
            engine,
            module,
            bytes: mib as usize * 1024 * 1024,
        };
        machine.run(None)?;
        Ok(machine)
    }
    // Never reuse a linear memory after a trap or a failed validation.
    // Commit explicit state only after the output passes the contract.
    pub(crate) fn run(&self, call: Option<&Value>) -> Result<(Value, u64)> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.bytes)
            .table_elements(4096)
            .instances(1)
            .memories(1)
            .tables(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|s| s);
        store.set_fuel(FUEL).map_err(|_| LIMIT)?;
        let guest = Linker::new(&self.engine)
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|_| INVALID)?;
        let memory = guest.get_memory(&store, "memory").ok_or(INVALID)?;
        let input = guest
            .get_typed_func::<u32, u32>(&store, "ddh_input")
            .map_err(|_| INVALID)?;
        let run = guest
            .get_typed_func::<(), u64>(&store, "ddh_invoke")
            .map_err(|_| INVALID)?;
        let Some(call) = call else {
            return Ok((Value::Null, 0));
        };
        let buf = serde_json::to_vec(call).map_err(|_| INVALID)?;
        if buf.len() > 131072 {
            return Err("INPUT_LIMIT");
        }
        let addr = input
            .call(&mut store, buf.len() as u32)
            .map_err(|_| LIMIT)?;
        memory
            .write(&mut store, addr as usize, &buf)
            .map_err(|_| INVALID)?;
        let packed = run.call(&mut store, ()).map_err(|_| LIMIT)?;
        let len = packed as u32 as usize;
        if !(1..=65536).contains(&len) {
            return Err("RESULT_LIMIT");
        }
        let mut output = vec![0; len];
        memory
            .read(&store, (packed >> 32) as usize, &mut output)
            .map_err(|_| INVALID)?;
        let value = serde_json::from_slice(&output).map_err(|_| "INVALID_OUTPUT")?;
        Ok((value, FUEL - store.get_fuel().map_err(|_| LIMIT)?))
    }
}

pub(crate) fn matches(schema: &Value, data: &Value) -> bool {
    let (Some(spec), Some(args)) = (schema.as_object(), data.as_object()) else {
        return false;
    };
    args.len() == spec.len()
        && spec.iter().all(|(name, ty)| {
            let Some(v) = args.get(name) else {
                return false;
            };
            match ty.as_str() {
                Some("string") => v.is_string(),
                Some("integer") => v
                    .as_i64()
                    .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991),
                Some("boolean") => v.is_boolean(),
                Some("number") => v.is_number(),
                Some("strings") => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
                _ => false,
            }
        })
}
fn includes(list: &Value, name: &str) -> bool {
    list.as_array().is_some_and(|a| a.iter().any(|v| v == name))
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or("INVALID_INPUT")
}
// An implementation is scoped to one signed-in profile by the native host.
// Never derive the storage namespace from identifiers supplied by guest code.
pub(crate) trait Journal: Send + Sync {
    fn validate_package(&self, _program:&Value)->Result<()> {Ok(())}
    fn read(&self, key: &str) -> Result<(u64, Value)>;
    fn commit(&self, key: &str, previous: u64, value: &Value) -> Result<()>;
    // Durable implementations repeat the check after staging, just before
    // publishing. In-memory implementations commit in this same critical section.
    fn commit_checked(
        &self,
        key: &str,
        previous: u64,
        value: &Value,
        valid: &dyn Fn() -> bool,
    ) -> Result<()> {
        if !valid() {
            return Err(DENIED);
        }
        self.commit(key, previous, value)
    }
    fn read_file(&self, _key: &str) -> Result<(Value, Vec<u8>)> {
        Err("LOCAL_STORAGE_UNAVAILABLE")
    }
    fn replace_file(
        &self,
        _key: &str,
        _previous: Option<&str>,
        _next: Option<(&Value, &[u8])>,
    ) -> Result<()> {
        Err("LOCAL_STORAGE_UNAVAILABLE")
    }
}
#[path = "temporary_journal.rs"]
#[allow(dead_code)]
mod temporary_journal;
#[path = "device_grants.rs"]
mod device_grants;
#[path = "local_attachments.rs"]
mod local_attachments;
#[path = "vault_rules.rs"]
#[allow(dead_code)] // The hotel and installed host each use different parts.
pub(crate) mod vault_rules;
#[path = "local_objects.rs"]
mod local_objects;
pub(crate) use local_objects::available as has_local_objects;
// The registry owns the lifetime, including all outstanding clones queued
// behind the per-dream lock. Replacing or removing a slot retires the old run.
type Live = Arc<std::sync::atomic::AtomicBool>;
struct RunSlot {
    run: Arc<Mutex<Running>>,
    live: Live,
    session: String,
    digest: String,
    epoch: i64,
}
impl RunSlot {
    fn can_replace(&self, restart: &Value) -> bool {
        restart["session"] == self.session
            && restart["digest"] == self.digest
            && restart["epoch"] == self.epoch
    }
}
impl std::ops::Deref for RunSlot {
    type Target = Arc<Mutex<Running>>;
    fn deref(&self) -> &Self::Target {
        &self.run
    }
}
impl Drop for RunSlot {
    fn drop(&mut self) {
        self.live.store(false, std::sync::atomic::Ordering::Release);
    }
}
type Registry = Arc<Mutex<BTreeMap<String, RunSlot>>>;
#[derive(Clone, Default)]
pub(crate) struct Sessions(Registry, Option<Arc<dyn Journal>>, Arc<Mutex<delegated::Peers>>);
struct LocalModule {
    machine: Machine,
    state: Value,
    revision: u64,
}
struct Running {
    live: Live,
    _capacity: Option<OwnedSemaphorePermit>,
    modules: BTreeMap<String, LocalModule>,
    tasks: computation::Tasks,
    business: business::Business,
    device_grants: device_grants::Grants,
    choices: BTreeSet<String>,
    objects: Option<Arc<dyn Journal>>,
    transfer: Option<local_attachments::Transfer>,
    journal: Option<(String, Arc<dyn Journal>)>,
    completed: BTreeSet<Uuid>,
    session: String,
    owner: String,
    channel: String,
    vault_policy: Value,
    protected: Option<Value>,
    running: bool,
    package: Value,
    host_sdk: String,
    hash: String,
    epoch: i64,
    selected: String,
    #[cfg(windows)]
    window_detached: bool,
    checked: Instant,
    last_active: Instant,
    rates: BTreeMap<String, (Instant, u64)>,
    history: VecDeque<(Uuid, String, Value)>,
}
impl Running {
    #[allow(dead_code)]
    fn create(meta: Value, body: &Value, storage: Option<Arc<dyn Journal>>) -> Result<Self> {
        Self::create_with_budget(meta, body, storage, &Budget::default())
    }
    fn create_with_budget(
        meta: Value,
        body: &Value,
        storage: Option<Arc<dyn Journal>>,
        budget: &Budget,
    ) -> Result<Self> {
        if let Some(store)=storage.as_ref(){store.validate_package(&meta)?;}
        let objects = if has_local_objects(&meta) {
            Some(storage.clone().ok_or("LOCAL_STORAGE_UNAVAILABLE")?)
        } else {
            None
        };
        module_calls::validate(&meta)?;
        let business = business::Business::compile(&meta)?;
        let mut modules = BTreeMap::new();
        let mut has_js_local = false;
        let has_wasm_local = meta["layers"]
            .as_object()
            .ok_or(INVALID)?
            .values()
            .any(|v| v["role"] == "local" && v["kind"] == "wasm");
        let capacity = if has_wasm_local {
            Some(budget.try_capacity()?)
        } else {
            None
        };
        for (id, layer) in meta["layers"]
            .as_object()
            .ok_or(INVALID)?
            .iter()
            .filter(|(_, v)| v["role"] == "local")
        {
            if layer["kind"] == "js" {
                let code = URL_SAFE_NO_PAD
                    .decode(text(layer, "body")?)
                    .map_err(|_| INVALID)?;
                if layer["sha256"] != digest(&code) {
                    return Err("INVALID_PACKAGE");
                }
                has_js_local = true;
                continue;
            }
            if layer["kind"] != "wasm" {
                return Err("UNSUPPORTED_MODULE");
            }
            let code = URL_SAFE_NO_PAD
                .decode(text(layer, "body")?)
                .map_err(|_| INVALID)?;
            if layer["sha256"] != digest(&code) {
                return Err("INVALID_PACKAGE");
            }
            if modules.len() >= 10 {
                return Err("SESSION_LIMIT");
            }
            let machine = Machine::compile(
                &code,
                meta["requirements"]["memoryMiB"].as_u64().ok_or(INVALID)?,
            )?;
            modules.insert(id.clone(), LocalModule { machine, state: json!({}), revision: 0 });
        }
        // A display-only package still has a single owner, regardless of which
        // host surface is showing it. It never acquires a compute permit.
        let has_view = meta["layers"].as_object().is_some_and(|layers| {
            layers.values().any(|layer| layer["role"] == "frontend")
        });
        if (modules.is_empty() && !has_js_local && objects.is_none() && !has_view)
            || (meta["requirements"]["localState"].is_string() && modules.len() != 1)
        {
            return Err(INVALID);
        }
        let hash = text(body, "digest")?.to_owned();
        let epoch = body["epoch"].as_i64().ok_or(INVALID)?;
        let mut protected = None;
        let (journal, revision, state) =
            if let Some(resource) = meta["requirements"]["localState"].as_str() {
                let app = Uuid::parse_str(text(body, "dream")?).map_err(|_| INVALID)?;
                let backing = storage.ok_or("LOCAL_STORAGE_UNAVAILABLE")?;
                let declared = meta["resources"]
                    .as_array()
                    .and_then(|rows| {
                        rows.iter().find(|r| {
                            r["id"] == resource
                                && r["location"] == "local"
                                && r["kind"] == "database"
                                && r["access"] == "owner"
                                && r["encrypted"] == false
                        })
                    })
                    .ok_or(DENIED)?;
                let namespace = if declared["classification"] == "private" {
                    if !declared["privacy"]["contents"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty() && a.len() <= 16)
                        || !declared["privacy"]["purpose"].is_string()
                        || !declared["privacy"]["revision"].is_u64()
                    {
                        return Err(DENIED);
                    }
                    protected = Some(declared.clone());
                    "private-db-v1"
                } else if declared["classification"] == "ordinary" {
                    "local-db-v1"
                } else {
                    return Err(DENIED);
                };
                let key = digest(
                    json!([namespace, app.to_string(), resource])
                        .to_string()
                        .as_bytes(),
                );
                // Never open a private database during initialization or attachment.
                let (revision, state) = if protected.is_some() {
                    (0, json!({}))
                } else {
                    backing.read(&key)?
                };
                if !state.is_object() || revision > 9_007_199_254_740_990 {
                    return Err("INVALID_LOCAL_DATA");
                }
                (Some((key, backing)), revision, state)
            } else {
                (None, 0, json!({}))
            };
        if journal.is_some() {
            let module = modules.values_mut().next().ok_or(INVALID)?;
            module.state = state;
            module.revision = revision;
        }
        Ok(Self {
            live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            _capacity: capacity,
            vault_policy: body["vaultPolicy"].clone(),
            modules,
            objects,
            transfer: None,
            tasks: computation::Tasks::new(&body["computeLimits"]),
            business,
            choices: BTreeSet::new(),
            device_grants: device_grants::Grants::default(),
            completed: BTreeSet::new(),
            session: key(),
            owner: key(),
            channel: key(),
            host_sdk: text(body, "hostSdkVersion")?.to_string(),
            package: meta,
            hash,
            epoch,
            selected: String::new(),
            #[cfg(windows)]
            window_detached: false,
            journal,
            protected,
            running: false,
            checked: Instant::now(),
            last_active: Instant::now(),
            rates: BTreeMap::new(),
            history: VecDeque::new(),
        })
    }
    fn permitted(&self, a: &Value) -> bool {
        let f = &self.package["layers"][&self.selected];
        let Some(layer) = a["layer"].as_str() else { return false };
        self.modules.contains_key(layer)
            && f["role"] == "frontend"
            && includes(&a["audience"], "ui")
            && f["requires"][layer].is_u64()
            && f["requires"][layer] == self.package["layers"][layer]["interface"]
            && a["name"].as_str().is_some_and(|n| includes(&f["allow"], n))
            && matches!(
                (
                    a["permission"].as_str(),
                    a["sideEffect"].as_str(),
                    a["risk"].as_str()
                ),
                (Some("compute"), Some("none" | "write"), Some("low"))
                    | (Some("media.control"), Some("device"), Some("low"))
            )
    }
    fn actions(&self) -> impl Iterator<Item = &Value> {
        self.package["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| self.permitted(a))
    }
    fn is_live(&self) -> bool {
        self.live.load(std::sync::atomic::Ordering::Acquire)
    }
    fn identity(&self, v: &Value) -> Result<()> {
        if !self.is_live() {
            return Err(CLOSED);
        }
        if v["digest"] != self.hash || v["epoch"] != self.epoch || v["session"] != self.session {
            return Err(CLOSED);
        }
        Ok(())
    }
    fn check(&self, v: &Value) -> Result<()> {
        self.identity(v)?;
        if v["method"] != "detach" && self.checked.elapsed() > Duration::from_secs(90) {
            return Err("RECHECK_REQUIRED");
        }
        Ok(())
    }
    fn request(&self, v: &Value) -> Result<Option<Value>> {
        if v["method"] == "resource" {
            return self.disclosure_for_object(v);
        }
        let Some(resource) = &self.protected else {
            return Ok(None);
        };
        if v["method"] != "invoke" {
            return Ok(None);
        }
        self.identity(v)?;
        if v["channel"] != self.channel || self.selected.is_empty() {
            return Err(DENIED);
        }
        let action = self
            .actions()
            .find(|a| a["name"] == v["name"] && a["version"] == v["version"])
            .ok_or(DENIED)?;
        let id = Uuid::parse_str(text(v, "request")?).map_err(|_| DENIED)?;
        if !matches(&action["input"], &v["input"]) {
            return Err(DENIED);
        }
        // A byte-identical replay uses the existing result, never another DB read.
        if self.completed.contains(&id) {
            return Ok(None);
        }
        // Validate a real, state-free module decision before requesting any
        // private bytes or displaying a consent dialog for this action.
        let local = text(action, "layer")?;
        let decision = self.execute_business(local, &json!({
            "phase":"openState","source":self.selected,"resource":resource["id"],
            "action":{"name":action["name"],"version":action["version"],"input":v["input"]}
        }))?;
        if decision != json!({"stateRead":resource["id"]}) {
            return Err(DENIED);
        }
        if self.running {
            return Ok(None);
        }
        let ui = &self.package["layers"][&self.selected];
        let module = &self.package["layers"][local];
        Ok(Some(json!({
            "resource":resource,"dream":v["dream"],"epoch":self.epoch,"digest":self.hash,
            "frontend":self.selected,"local":local,"interfaceLabel":ui["label"],
            "frontendDigest":ui["sha256"],"localDigest":module["sha256"],
            "channel":self.channel,"session":self.session,"request":id.to_string()
        })))
    }
    fn handle(&mut self, v: &Value, permit: Option<(Value, bool)>) -> Result<Value> {
        self.check(v)?;
        self.last_active = Instant::now();
        match text(v, "method")? {
            "attach" if v["owner"] == self.owner => {
                let id = text(v, "frontend")?;
                if self.package["layers"][id]["role"] != "frontend" {
                    return Err(DENIED);
                }
                self.channel = key();
                self.selected = id.into();
                self.choices.clear();
                self.device_grants.clear();
                self.transfer = None;
                self.tasks.clear_surface();
                self.business.clear();
                self.running = false;
                self.completed.clear();
                self.history.clear();
                let revision = if self.modules.len() == 1 {
                    self.modules.values().next().map_or(0, |m| m.revision)
                } else { 0 };
                Ok(json!({"channel":self.channel,"revision":revision,"actions":self.actions().collect::<Vec<_>>() }))
            }
            "detach" if v["channel"] == self.channel => {
                self.channel = key();
                self.selected.clear();
                self.choices.clear();
                self.device_grants.clear();
                self.transfer = None;
                self.tasks.clear_surface();
                self.business.clear();
                self.running = false;
                self.completed.clear();
                self.history.clear();
                Ok(json!({}))
            }
            "dispatch" if v["channel"] == self.channel && !self.selected.is_empty() => self.dispatch_business(v),
            "present" | "cancel" if v["channel"] == self.channel && !self.selected.is_empty() => self.present_business(v),
            "compute" if v["channel"] == self.channel && !self.selected.is_empty() => self.compute(v),
            "resource" => self.access_object(v, permit),
            "invoke" if v["channel"] == self.channel && !self.selected.is_empty() => {
                if let Some(scope) = self.request(v)? {
                    let (approved, running) = permit.ok_or("LOCAL_PRIVACY_REQUIRED")?;
                    if approved != scope {
                        return Err(DENIED);
                    }
                    self.running = running;
                }
                let result = self.invoke(v);
                if self.protected.is_some() {
                    for m in self.modules.values_mut() { m.state = json!({}); }
                }
                result
            }
            _ => Err(DENIED),
        }
    }
    fn invoke(&mut self, v: &Value) -> Result<Value> {
        let name = text(v, "name")?;
        let a = self
            .actions()
            .find(|a| a["name"] == name && a["version"] == v["version"])
            .cloned()
            .ok_or(DENIED)?;
        self.execute(v, &a, &|| true)
    }
    fn execute(&mut self, v: &Value, a: &Value, caller_valid: &dyn Fn() -> bool) -> Result<Value> {
        let live = self.live.clone();
        let valid = || live.load(std::sync::atomic::Ordering::Acquire) && caller_valid();
        let name = text(a, "name")?;
        if !valid() {
            return Err(DENIED);
        }
        if !matches(&a["input"], &v["input"]) {
            return Err("INVALID_INPUT");
        }
        let id = Uuid::parse_str(text(v, "request")?).map_err(|_| "INVALID_INPUT")?;
        let wire = serde_json::to_vec(&json!([name, v["version"], v["input"]]))
            .map_err(|_| "INVALID_INPUT")?;
        if wire.len() > 16384 {
            return Err("INPUT_LIMIT");
        }
        let fp = digest(&wire);
        if let Some((_, old, answer)) = self.history.iter().find(|(k, _, _)| *k == id) {
            if old != &fp || a["idempotent"] != true {
                return Err("REPLAY");
            }
            let mut cached = answer.clone();
            cached.as_object_mut().ok_or(INVALID)?.remove("media");
            cached["replayed"] = json!(true);
            return Ok(cached);
        }
        // Discarding a large response must not authorize a second execution.
        // Bound the retained identifiers as well as the cached responses.
        if self.completed.contains(&id) {
            return Err("REPLAY");
        }
        if self.completed.len() >= 8192 {
            return Err("REATTACH_REQUIRED");
        }
        let start = Instant::now();
        self.charge(a,start)?;
        if a["permission"]=="compute" {
            self.tasks.expire();
            self.check_step(&v["input"],false)?;
        }
        let id_layer = text(a, "layer")?;
        let m = self.modules.get_mut(id_layer).ok_or(DENIED)?;
        // A manual and an authorized tool action may use different live
        // sessions of the same account. Read the latest published revision
        // and let commit_checked reject any concurrent change before writing.
        if let Some((key, store)) = self.journal.as_ref() {
            if !valid() { return Err(DENIED); }
            let (revision, state) = store.read(key)?;
            if !valid() { return Err(DENIED); }
            if !state.is_object() || revision > 9_007_199_254_740_990 {
                return Err("INVALID_LOCAL_DATA");
            }
            m.revision = revision;
            m.state = state;
        }
        let (result,used)=m.machine.run(Some(&json!({"name":name,"version":v["version"],"input":v["input"],"state":m.state,"revision":m.revision})))?;
        let revision = m.revision;
        if a["permission"]=="compute" { self.check_result(&result,start)?; }
        if start.elapsed() > Duration::from_millis(a["timeoutMs"].as_u64().ok_or(INVALID)?) {
            return Err("EXECUTION_TIMEOUT");
        }
        if let Some(err) = result["error"].as_str() {
            if !includes(&a["errors"], err) {
                return Err("INVALID_OUTPUT");
            }
            return Ok(json!({"error":err,"revision":revision}));
        }
        if !matches(&a["output"], &result["value"])
            || (a["sideEffect"] == "none" && result.get("state").is_some())
        {
            return Err("INVALID_OUTPUT");
        }
        let mut out = json!({"value":result["value"],"fuel":used});
        if let Some(effect) = result.get("media") {
            if a["permission"] != "media.control"
                || !matches!(effect.as_str(), Some("play" | "pause"))
            {
                return Err(DENIED);
            }
            out["media"] = effect.clone();
        }
        // The machine has no host imports. Output is still speculative until
        // the caller's current lease allows committing the effect.
        if !valid() {
            return Err(DENIED);
        }
        if let Some(next) = result.get("state") {
            if !next.is_object() || serde_json::to_vec(next).map_err(|_| INVALID)?.len() > 32768 {
                return Err("STATE_LIMIT");
            }
            if let Some((key, journal)) = &self.journal {
                journal.commit_checked(key, revision, next, &valid)?;
            }
            let m = self.modules.get_mut(id_layer).ok_or(DENIED)?;
            m.state = next.clone();
            m.revision += 1;
            out["revision"] = json!(m.revision);
        } else {
            out["revision"] = json!(revision);
        }
        if self.history.len() >= 32 {
            self.history.pop_front();
        }
        self.completed.insert(id);
        self.history.push_back((id, fp, out.clone()));
        Ok(out)
    }
}

impl Sessions {
    #[allow(dead_code)]
    pub(crate) fn with_budget(budget: Arc<Budget>) -> Self {
        Self(
            Default::default(),
            None,
            Arc::new(Mutex::new(delegated::Peers::with_budget(budget))),
        )
    }
    pub(super) fn budget(&self) -> Result<Arc<Budget>> {
        self.2.lock().map(|p| p.budget.clone()).map_err(|_| CLOSED)
    }
    #[allow(dead_code)]
    pub(crate) fn prune_idle(&self, ttl: Duration) {
        let mut stale = Vec::new();
        if let Ok(mut sessions) = self.0.lock() {
            sessions.retain(|id, run| {
                let keep = run
                    .try_lock()
                    .map_or(true, |active| active.last_active.elapsed() < ttl);
                if !keep {
                    stale.push(id.clone());
                }
                keep
            });
        }
        if !stale.is_empty()
            && let Ok(mut broker) = self.2.lock()
        {
            for id in stale {
                broker.close(&id);
            }
        }
    }
    #[cfg(any(windows, target_os = "android"))]
    #[allow(dead_code)] // The Web service shares this file but never binds a native vault.
    pub(crate) fn bind(&mut self, storage: Arc<dyn Journal>) {
        self.1 = Some(storage);
    }
    // Destroy every frontend capability on window exit, even when the
    // renderer crashed. Backends can only be reclaimed after a verified open.
    #[cfg(windows)]
    #[allow(dead_code)]
    pub(crate) fn end_window(&self) {
        if let Ok(mut p)=self.2.lock(){p.clear_all();}
        if let Ok(sessions)=self.0.lock(){
            for run in sessions.values(){
                if let Ok(mut active)=run.lock(){
                    active.channel=key();
                    active.owner=key();
                    active.selected.clear();
                    active.window_detached = true;
                    active.choices.clear();
                    active.device_grants.clear();
                    active.transfer = None;
                    active.tasks.clear_surface();
                    active.business.clear();
                    active.running=false;
                    active.completed.clear();
                    active.history.clear();
                }
            }
        }
    }
    #[cfg(windows)]
    #[allow(dead_code)]
    pub(crate) fn resume_playing(&self, request:&Value, response:&mut Value)->bool{
        let Some(id)=canonical_dream_opt(&request["dream"]) else {return false};
        let Some(run) = self
            .0
            .lock()
            .ok()
            .and_then(|s| s.get(&id).map(|r| r.run.clone()))
        else {
            return false;
        };
        let Ok(mut active)=run.lock() else {return false};
        if !active.is_live() || !active.window_detached || !active.selected.is_empty() ||
           request["digest"]!=active.hash ||
           request["hostSdkVersion"]!=active.host_sdk || response["epoch"]!=active.epoch ||
           response["result"]!=active.package { return false }
        active.window_detached = false;
        active.tasks.sync(&response["computeLimits"]);
        let now = Instant::now();
        active.checked = now;
        active.last_active = now;
        response["local"]=json!({"session":active.session,"owner":active.owner});
        drop(active);
        if let Ok(mut broker)=self.2.lock(){broker.opened(request,response);}
        true
    }
    // Device refusals share their HTTP status with revocation of local
    // compute. Return a clean, session-derived base check to disambiguate.
    #[allow(dead_code)]
    pub(crate) fn revoke_device_probe(&self, request: &Value) -> Option<Value> {
        let id = canonical_dream_opt(&request["dream"])?;
        let run = self.0.lock().ok()?.get(&id).map(|r| r.run.clone())?;
        let mut run = run.lock().ok()?;
        if request["digest"] != run.hash || request["epoch"] != run.epoch
            || request["validationOnly"] != true || run.selected.is_empty()
        {
            return None;
        }
        let selected=run.selected.clone();
        run.device_grants.retire(request,&selected)?;
        if let Some(probe)=request.get("captureProbe") {
            if !matches!(probe["device"].as_str(), Some("microphone" | "camera" | "screen")) { return None; }
            run.tasks.revoke_capture(probe);
        }
        Some(json!({
            "dream":id,"digest":run.hash,"epoch":run.epoch,"version":run.package["version"],
            "sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":run.host_sdk,
            "validationOnly":true
        }))
    }
    pub(crate) fn forget(&self, dream: &Value) {
        let Some(id) = canonical_dream_opt(dream)
            .or_else(|| dream.as_str().map(str::to_owned))
        else {
            return;
        };
        if let Ok(mut sessions) = self.0.lock() {
            sessions.remove(&id);
            if let Ok(mut broker) = self.2.lock() {
                broker.close(&id);
            }
        }
    }
    /// Reject duplicate launches before forwarding operations that could
    /// update hotel activity or change local offline state. Installation is
    /// separate from opening a window. accepted() rechecks after any await.
    pub(crate) fn preflight(&self, cmd: &str, request: &Value) -> Result<()> {
        if !matches!(cmd, "open" | "close") || (cmd == "open" && request["download"] == true) {
            return Ok(());
        }
        let id = canonical_dream_opt(&request["dream"]).ok_or(INVALID)?;
        if cmd == "open" {
            self.prune_idle(IDLE_TTL);
            // The native host bypasses preflight for active background work.
            // Once the renderer has gone and the task has ended there is no
            // window left to focus. A mere frontend detach never sets this bit.
            #[cfg(windows)]
            if request.get("restart").is_none() {
                let mut sessions = self.0.lock().map_err(|_| CLOSED)?;
                if sessions.get(&id).is_some_and(|slot| {
                    slot.try_lock().is_ok_and(|run| run.window_detached)
                }) {
                    sessions.remove(&id);
                    self.2.lock().map_err(|_| CLOSED)?.close(&id);
                }
            }
        }
        let sessions = self.0.lock().map_err(|_| CLOSED)?;
        if let Some(slot) = sessions.get(&id) {
            if cmd == "open" && !slot.can_replace(&request["restart"]) {
                return Err("ALREADY_RUNNING");
            }
            if cmd == "close" && request["session"] != slot.session {
                return Err(CLOSED);
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    #[allow(dead_code)] // Only the native Windows host owns a view in this shared module.
    pub(crate) fn owns_view(&self, request: &Value) -> bool {
        let Some(id) = canonical_dream_opt(&request["dream"]) else { return false };
        self.0.lock().is_ok_and(|sessions| {
            sessions.get(&id).is_none_or(|slot| {
                if let Some(restart) = request.get("restart") {
                    slot.can_replace(restart)
                } else {
                    request["session"] == slot.session
                }
            })
        })
    }
    // A delayed failure of an old probe or a refused *new* package must
    // never retire a different release already running under the same UUID.
    pub(crate) fn forget_checked(&self, request: &Value) {
        let Some(id) = canonical_dream_opt(&request["dream"]) else { return };
        if let Ok(mut sessions) = self.0.lock()
            && sessions.get(&id).is_some_and(|slot| {
                request["digest"] == slot.digest
                    && request.get("epoch").is_none_or(|epoch| *epoch == slot.epoch)
            })
        {
            sessions.remove(&id);
            if let Ok(mut peers) = self.2.lock() {
                peers.close(&id);
            }
        }
    }
    /// Closing the viewer always ends its local authority, even when the
    /// hotel is unreachable. Never release a replacement on a late reply.
    pub(crate) fn close_view(&self, request: &Value) -> Result<()> {
        let id = canonical_dream_opt(&request["dream"]).ok_or(INVALID)?;
        let mut sessions = self.0.lock().map_err(|_| CLOSED)?;
        if sessions.get(&id).is_some_and(|slot| request["session"] != slot.session) {
            return Err(CLOSED);
        }
        sessions.remove(&id);
        self.2.lock().map_err(|_| CLOSED)?.close(&id);
        Ok(())
    }

    pub(crate) async fn accepted(
        &self,
        cmd: &str,
        request: &Value,
        response: &mut Value,
    ) -> Result<()> {
        if cmd == "legalWithdraw" {
            if let Some(dream) = request.get("dream") {
                let app = Uuid::parse_str(dream.as_str().ok_or(INVALID)?).map_err(|_| INVALID)?;
                self.forget(&json!(app.to_string()));
            } else {
                let mut sessions = self.0.lock().map_err(|_| CLOSED)?;
                sessions.clear();
                self.2.lock().map_err(|_| CLOSED)?.clear_all();
            }
            return Ok(());
        }
        let Some(raw_id) = request["dream"].as_str() else {
            return Ok(());
        };
        if cmd == "revoke" {
            let app = canonical_dream(raw_id)?;
            let run = self.0.lock().map_err(|_| CLOSED)?.get(&app).map(|r|r.run.clone());
            if let Some(run) = run { run.lock().map_err(|_|CLOSED)?.business.clear(); }
        }
        if cmd == "revoke" && closes_run(&request["cap"]) {
            let dream = Uuid::parse_str(raw_id).map_err(|_| INVALID)?;
            self.forget(&json!(dream.to_string()));
            return Ok(());
        }
        let id = canonical_dream(raw_id)?;
        if cmd == "close" {
            return self.close_view(request);
        }
        if cmd == "check" {
            let run = self
                .0
                .lock()
                .map_err(|_| CLOSED)?
                .get(&id)
                .map(|r| r.run.clone());
            let Some(run) = run else {
                return Ok(());
            };
            let epoch_changed = {
                let mut active = run.lock().map_err(|_| CLOSED)?;
                if let Some(probe) = request.get("captureProbe")
                    && response["result"]["allowed"] != true
                {
                    active.tasks.revoke_capture(probe);
                    return Err(DENIED);
                }
                if request["digest"] == active.hash {
                    if response["epoch"] != active.epoch {
                        true
                    } else {
                        active.vault_policy = response["vaultPolicy"].clone();
                        active.tasks.sync(&response["computeLimits"]);
                        let now = Instant::now();
                        active.checked = now;
                        active.last_active = now;
                        false
                    }
                } else {
                    false
                }
            };
            if epoch_changed {
                let mut sessions = self.0.lock().map_err(|_| CLOSED)?;
                if sessions.get(&id).is_some_and(|cur| Arc::ptr_eq(cur, &run)) {
                    sessions.remove(&id);
                    self.2.lock().map_err(|_| CLOSED)?.close(&id);
                }
                return Err("DATA_GENERATION_CHANGED");
            }
            return Ok(());
        }
        if cmd != "open" || request["download"] == true {
            return Ok(());
        }
        self.prune_idle(IDLE_TTL);
        // Reject a duplicate without even compiling the requested package.
        // A forced-update rejection may already have retired the prior run.
        // Any live run may only be replaced by its own explicit restart.
        let prior = {
            let sessions = self.0.lock().map_err(|_| CLOSED)?;
            match sessions.get(&id) {
                None => None,
                Some(slot) if slot.can_replace(&request["restart"]) => Some(slot.run.clone()),
                Some(_) => return Err("ALREADY_RUNNING"),
            }
        };
        let meta = &response["result"];
        let mut context = request.clone();
        context["dream"] = json!(id);
        context["epoch"] = response["epoch"].clone();
        context["computeLimits"] = response["computeLimits"].clone();
        context["vaultPolicy"] = response["vaultPolicy"].clone();
        let budget = self.budget()?;
        let permit = budget.slot().await?;
        let package = meta.clone();
        let storage = self.1.clone();
        let run = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Running::create_with_budget(package, &context, storage, &budget)
        })
        .await
        .map_err(|_| INVALID)??;
        let mut sessions = self.0.lock().map_err(|_| CLOSED)?;
        // Compilation and verification yield. Compare owners again before
        // publishing so a late response cannot steal another host's run.
        match (prior, sessions.get(&id)) {
            (None, None) => {}
            (Some(previous), Some(slot)) if Arc::ptr_eq(&previous, &slot.run) => {}
            (_, Some(_)) => return Err("ALREADY_RUNNING"),
            _ => return Err(CLOSED),
        }
        if sessions.len() >= 8 && !sessions.contains_key(&id) {
            return Err("SESSION_LIMIT");
        }
        response["local"] = json!({"session":run.session,"owner":run.owner});
        let slot = RunSlot {
            live: run.live.clone(),
            session: run.session.clone(),
            digest: run.hash.clone(),
            epoch: run.epoch,
            run: Arc::new(Mutex::new(run)),
        };
        computation::collect_idle(Arc::downgrade(&slot.run));
        let mut broker = self.2.lock().map_err(|_| CLOSED)?;
        if sessions.insert(id.clone(), slot).is_some() {
            broker.close(&id);
        }
        broker.opened(request, response);
        Ok(())
    }
    // Derive the online policy probe from the installed artifact. Never
    // forward local arguments, action names, channel IDs or selections.
    pub(crate) fn probe(&self, v: &Value) -> Result<Option<Value>> {
        if matches!(v["method"].as_str(), Some("release" | "detach" | "cancel" | "present")) {
            return Ok(None);
        }
        let id = canonical_dream(text(v, "dream")?)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&id)
            .map(|r| r.run.clone())
            .ok_or(CLOSED)?;
        let run = run.lock().map_err(|_| CLOSED)?;
        run.identity(v)?;
        match v["method"].as_str() {
            Some("attach") if v["owner"] == run.owner => {}
            Some("invoke" | "resource" | "compute" | "dispatch" | "present" | "cancel")
                if v["channel"] == run.channel && !run.selected.is_empty() => {}
            _ => return Err(DENIED),
        }
        let mut probe=json!({"dream":id,"digest":run.hash,"version":run.package["version"],
            "sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":run.host_sdk});
        if v["method"]=="compute" && let Some(scope)=run.capture_scope(v)? {
            probe["epoch"]=json!(run.epoch);
            probe["validationOnly"]=json!(true);
            probe["captureProbe"]=scope;
        }
        Ok(Some(probe))
    }
    #[allow(dead_code)]
    pub(crate) fn disclosure(&self, v: &Value) -> Result<Option<Value>> {
        let id = canonical_dream(text(v, "dream")?)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&id)
            .map(|r| r.run.clone())
            .ok_or(CLOSED)?;
        run.lock().map_err(|_| CLOSED)?.request(v)
    }
    #[allow(dead_code)]
    pub(crate) async fn call(&self, v: Value) -> Result<Value> {
        self.call_approved(v, None).await
    }
    pub(crate) async fn call_approved(
        &self,
        v: Value,
        permit: Option<(Value, bool)>,
    ) -> Result<Value> {
        self.call_verified(v,permit,None).await
    }
    pub(crate) async fn call_verified(
        &self, v:Value, permit:Option<(Value,bool)>, verification: Option<vault_rules::Proof>,
    )->Result<Value>{
        let id = canonical_dream(text(&v, "dream")?)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&id)
            .map(|r| r.run.clone())
            .ok_or(CLOSED)?;
        if v["method"] == "release" {
            // Never wait for a busy machine while holding the global registry.
            let active = run.lock().map_err(|_| CLOSED)?;
            if v["owner"] != active.owner || v["session"] != active.session {
                return Err(DENIED);
            }
            drop(active);
            let mut sessions = self.0.lock().map_err(|_| CLOSED)?;
            if !sessions
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, &run))
            {
                return Err(CLOSED);
            }
            sessions.remove(&id);
            self.2.lock().map_err(|_| CLOSED)?.close(&id);
            return Ok(json!({}));
        }
        let capacity = self.budget()?.slot().await?;
        let registry = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = capacity;
            let answer = {
                let mut running=run.lock().map_err(|_|CLOSED)?;
                match (running.vault_scope(&v)?,verification.as_ref()) {
                    (None,None)=>{},
                    (Some(expected),Some(proof)) if proof.accepts(&expected)=>{},
                    _=>return Err("VAULT_LOCKED"),
                }
                let result=running.handle(&v,permit)?;
                if verification.as_ref().is_some_and(|proof|!(proof.valid)()){
                    return Err("VAULT_LOCKED");
                }
                result
            };
            if v["method"] == "resource"
                && let Some(ticket) = answer["transfer"].as_str()
            {
                local_attachments::expire(&run, ticket);
            }
            if !registry
                .0
                .lock()
                .map_err(|_| CLOSED)?
                .get(&id)
                .is_some_and(|r| Arc::ptr_eq(r, &run))
            {
                return Err(CLOSED);
            }
            Ok(answer)
        })
        .await
        .map_err(|_| INVALID)?
    }
}

#[path = "business.rs"]
pub(crate) mod business;
#[path = "module_calls.rs"]
pub(crate) mod module_calls;
#[path = "computation.rs"]
mod computation;
#[path = "delegated.rs"]
#[allow(dead_code)] // Also compiled by the Web service without native connectors.
mod delegated;
#[cfg(test)]
mod module_tests {
    use super::*;
    #[tokio::test]
    async fn legal_withdraw_stops_only_the_affected_runs() {
        let runs = Sessions::default();
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let (one, two) = (key(), key());
        for app in [&one, &two] {
            let ctx = json!({"dream":app,"digest":"demo","epoch":1,"hostSdkVersion":"0.6.0"});
            let mut reply = json!({"result":radio,"epoch":1});
            runs.accepted("open", &ctx, &mut reply).await.unwrap();
        }
        let mut reply = json!({});
        assert!(runs.accepted("legalWithdraw", &json!({"dream":null}), &mut reply).await.is_err());
        assert_eq!(runs.0.lock().unwrap().len(), 2);
        runs.accepted("legalWithdraw", &json!({"dream":one.to_uppercase()}), &mut reply)
            .await.unwrap();
        assert!(!runs.0.lock().unwrap().contains_key(&one));
        assert!(runs.0.lock().unwrap().contains_key(&two));
        runs.accepted("legalWithdraw", &json!({}), &mut reply).await.unwrap();
        assert!(runs.0.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn change_surface_keep_one_running_session() {
        let runs = Sessions::default();
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let mut reply = json!({"result":radio,"epoch":1});
        let mut ctx = json!({"dream":key(),"digest":"demo","epoch":1,"hostSdkVersion":"0.6.0"});
        runs.accepted("open", &ctx, &mut reply).await.unwrap();
        ctx["session"] = reply["local"]["session"].clone();
        ctx["owner"] = reply["local"]["owner"].clone();
        ctx["method"] = json!("attach");
        ctx["frontend"] = json!("regular");
        let first = runs.call(ctx.clone()).await.unwrap();
        assert_eq!(first["actions"].as_array().unwrap().len(), 3);
        let mut v = ctx.clone();
        v["method"] = json!("invoke");
        v["channel"] = first["channel"].clone();
        v["name"] = json!("music.play");
        v["input"] = json!({});
        v["version"] = json!(1);
        v["request"] = json!(key());
        let probe = runs.probe(&v).unwrap().unwrap();
        assert_eq!(probe.as_object().unwrap().len(), 7);
        for item in [
            "session", "channel", "name", "input", "request", "owner", "state",
        ] {
            assert!(probe.get(item).is_none())
        }
        let played = runs.call(v.clone()).await.unwrap();
        assert_eq!(played["value"], json!({"playing":true,"plays":1}));
        let mut duplicate = json!({"result":radio,"epoch":1});
        assert_eq!(runs.accepted("open", &ctx, &mut duplicate).await, Err("ALREADY_RUNNING"));
        assert!(duplicate.get("local").is_none());
        // Reusing the very same channel and request must still hit the
        // existing task's result, not dispatch again after another open.
        assert_eq!(played["media"], "play");
        assert!(played["fuel"].as_u64().unwrap() > 0);
        assert!(runs.call(v.clone()).await.unwrap().get("media").is_none());
        v["name"] = json!("music.pause");
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), "REPLAY");
        v["name"] = json!("music.export");
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), DENIED);
        ctx["frontend"] = json!("large");
        let next = runs.call(ctx.clone()).await.unwrap();
        assert_ne!(next["channel"], first["channel"]);
        v["request"] = json!(key());
        v["name"] = json!("music.status");
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), DENIED);
        v["channel"] = next["channel"].clone();
        assert_eq!(
            runs.call(v.clone()).await.unwrap()["value"],
            played["value"]
        );
        let first_status = v.clone();
        for _ in 0..32 {
            v["request"] = json!(key());
            runs.call(v.clone()).await.unwrap();
        }
        assert_eq!(runs.call(first_status).await.unwrap_err(), "REPLAY");
        let active = runs.0.lock().unwrap()[v["dream"].as_str().unwrap()]
            .run
            .clone();
        active.lock().unwrap().checked = Instant::now() - Duration::from_secs(100);
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), "RECHECK_REQUIRED");
        let probe = runs.probe(&v).unwrap().unwrap();
        runs.accepted("check", &probe, &mut json!({"epoch":1}))
            .await
            .unwrap();
        assert!(runs.call(v.clone()).await.is_ok());
        v["input"] = json!({"role":"ai"});
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), "INVALID_INPUT");
        v["input"] = json!({});
        assert_eq!(
            Sessions::default().call(v.clone()).await.unwrap_err(),
            CLOSED
        );
        runs.forget(&ctx["dream"]);
        assert_eq!(runs.call(v).await.unwrap_err(), CLOSED);
    }
    #[tokio::test]
    async fn concurrent_opens_and_restarts_use_a_single_session_per_account() {
        let runs = Sessions::default();
        let ctx = json!({"dream":key(), "digest":"a", "hostSdkVersion":"0.6.0"});
        let reply = || json!({"epoch":1,"result":{
            "sdk":5, "layers":{"main":{"role":"frontend","kind":"js","requires":{}}},
            "resources":[], "actions":[], "requirements":{"memoryMiB":1}
        }});
        let (mut a, mut b) = (reply(), reply());
        let (one, two) = tokio::join!(
            runs.accepted("open", &ctx, &mut a),
            runs.accepted("open", &ctx, &mut b)
        );
        assert!(matches!((one, two),
            (Ok(()), Err("ALREADY_RUNNING")) | (Err("ALREADY_RUNNING"), Ok(()))));
        let owner = if one.is_ok() { a } else { b };
        let mut other = reply();
        Sessions::default().accepted("open", &ctx, &mut other).await.unwrap();
        assert_ne!(owner["local"]["session"], other["local"]["session"]);
        assert_eq!(runs.preflight("open", &ctx), Err("ALREADY_RUNNING"));
        let mut download = ctx.clone();
        download["download"] = json!(true);
        runs.preflight("open", &download).unwrap();
        let mut install = reply();
        runs.accepted("open", &download, &mut install).await.unwrap();
        assert!(install.get("local").is_none());
        let mut next = ctx.clone();
        next["digest"] = json!("b");
        let mut out = reply();
        assert_eq!(runs.accepted("open", &next, &mut out).await, Err("ALREADY_RUNNING"));
        next["restart"] = json!({"session":other["local"]["session"], "digest":"a", "epoch":1});
        assert_eq!(runs.accepted("open", &next, &mut out).await, Err("ALREADY_RUNNING"));
        next["restart"]["session"] = owner["local"]["session"].clone();
        runs.preflight("open", &next).unwrap();
        assert!(remote_data("open", &next).get("restart").is_none());
        assert_eq!(remote_data("open", &next)["digest"], "b");
        runs.accepted("open", &next, &mut out).await.unwrap();
        assert_ne!(owner["local"]["session"], out["local"]["session"]);
        assert_eq!(runs.accepted("open", &next, &mut reply()).await, Err("ALREADY_RUNNING"));
        let late = json!({"dream":ctx["dream"],"session":owner["local"]["session"]});
        assert_eq!(runs.preflight("close", &late), Err(CLOSED));
        assert_eq!(runs.close_view(&ctx), Err(CLOSED));
        assert_eq!(runs.preflight("close", &ctx), Err(CLOSED));
        assert!(remote_data("close", &late).get("session").is_none());
        assert_eq!(runs.accepted("close", &late, &mut json!({})).await, Err(CLOSED));
        runs.forget_checked(&ctx);
        assert_eq!(runs.0.lock().unwrap().len(), 1);
        runs.forget_checked(&next);
        assert!(runs.0.lock().unwrap().is_empty());
        // Offline closure needs no upstream response and leaves no stale lock.
        runs.accepted("open", &ctx, &mut out).await.unwrap();
        runs.close_view(&json!({"dream":ctx["dream"],"session":out["local"]["session"]})).unwrap();
        runs.preflight("open", &ctx).unwrap();
    }
    #[test]
    fn no_ambient_imports_or_oversized_module() {
        assert!(Machine::compile(b"\0asm\x01\0\0\0", 8).is_err());
        let start =
            b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x08\x01\0\x0a\x04\x01\x02\0\x0b";
        assert_eq!(Machine::compile(start, 8).err(), Some("START_DENIED"));
        let import = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x02\x07\x01\x01m\x01f\0\0";
        assert_eq!(Machine::compile(import, 8).err(), Some("IMPORT_DENIED"));
        let module = include_bytes!("fixtures/programs/radio/local/radio.wasm");
        assert!(Machine::compile(module, 17).is_err());
        assert!(Machine::compile(module, 1).is_err());
    }
    #[tokio::test]
    async fn non_canonical_dream_uuid_is_canonicalized_and_evicted_on_revoke() {
        let runs = Sessions::default();
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let lower = key();
        let upper = lower.to_uppercase();
        let mut reply = json!({"result":radio,"epoch":1});
        let ctx = json!({"dream":upper,"digest":"demo","epoch":1,"hostSdkVersion":"0.6.0"});
        runs.accepted("open", &ctx, &mut reply).await.unwrap();
        assert!(runs.0.lock().unwrap().contains_key(&lower));
        assert!(!runs.0.lock().unwrap().contains_key(&upper));
        let mut rev = json!({});
        runs.accepted("revoke", &json!({"dream":lower,"cap":"open"}), &mut rev)
            .await
            .unwrap();
        assert!(runs.0.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn per_tenant_budget_isolates_capacity_and_js_local_does_not_hold_wasm_permit() {
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let budget_a = Arc::new(Budget::new(1, 2, 4));
        let budget_b = Arc::new(Budget::new(1, 2, 4));
        let tenant_a = Sessions::with_budget(budget_a.clone());
        let tenant_b = Sessions::with_budget(budget_b);
        let ctx1 = json!({"dream":key(),"digest":"a1","epoch":1,"hostSdkVersion":"0.6.0"});
        tenant_a
            .accepted("open", &ctx1, &mut json!({"result":radio,"epoch":1}))
            .await
            .unwrap();
        // Tenant A's 2nd WASM dream hits its own budget cap...
        let ctx2 = json!({"dream":key(),"digest":"a2","epoch":1,"hostSdkVersion":"0.6.0"});
        assert_eq!(
            tenant_a
                .accepted("open", &ctx2, &mut json!({"result":radio,"epoch":1}))
                .await
                .unwrap_err(),
            "SESSION_LIMIT"
        );
        // ...while Tenant B is completely unaffected.
        let ctx_b = json!({"dream":key(),"digest":"b1","epoch":1,"hostSdkVersion":"0.6.0"});
        tenant_b
            .accepted("open", &ctx_b, &mut json!({"result":radio,"epoch":1}))
            .await
            .unwrap();
        // JS-only local layer does not consume a WASM capacity permit even when budget_a has 0 left.
        let js_body = br#"var Dream = Hotel.local({"routes":[{"display":"all","input":{},"intent":"sample.limits","operation":"env.getLimits"}]});"#;
        let js_pkg = json!({
            "sdk": 5,
            "layers": {
                "ui": {"role":"frontend","kind":"js","interface":1,"requires":{"bridge":1},"allow":[]},
                "bridge": {"role":"local","kind":"js","interface":1,"body":URL_SAFE_NO_PAD.encode(js_body),"sha256":digest(js_body)}
            },
            "actions": [],
            "resources": [],
            "requirements": {"memoryMiB": 4}
        });
        let ctx_js = json!({"dream":key(),"digest":"js1","epoch":1,"hostSdkVersion":"0.6.0"});
        tenant_a
            .accepted("open", &ctx_js, &mut json!({"result":js_pkg,"epoch":1}))
            .await
            .unwrap();
        // Idle pruning reclaims stale WASM permits.
        {
            let map = tenant_a.0.lock().unwrap();
            for run in map.values() {
                run.lock().unwrap().last_active = Instant::now() - Duration::from_secs(1000);
            }
        }
        tenant_a.prune_idle(IDLE_TTL);
        assert!(tenant_a.0.lock().unwrap().is_empty());
        assert_eq!(budget_a.capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn shared_reaper_handles_multiple_dreams_and_stops_when_all_close() {
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        // Part 1: verify a single shared reaper tracks multiple dreams and exits cleanly
        // when all registered dreams drop.
        let mut live = Vec::new();
        for _ in 0..4 {
            let ctx = json!({"dream":key(),"digest":"demo","epoch":1,"hostSdkVersion":"0.6.0"});
            let run = Arc::new(Mutex::new(
                Running::create(radio.clone(), &ctx, None).unwrap(),
            ));
            computation::collect_idle_with_interval(
                Arc::downgrade(&run),
                Duration::from_millis(15),
            );
            live.push(run);
        }
        assert_eq!(computation::current_runtime_reaper_stats(), (true, 4));
        drop(live);
        for _ in 0..20 {
            if computation::current_runtime_reaper_stats() == (false, 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(computation::current_runtime_reaper_stats(), (false, 0));

        // Part 2: verify Sessions::accepted("open", ...) uses the shared reaper and prunes
        // forgotten runs on subsequent opens without accumulating dead handles.
        let runs = Sessions::default();
        let mut ids = Vec::new();
        for _ in 0..4 {
            let app = key();
            let ctx = json!({"dream":app,"digest":"demo","epoch":1,"hostSdkVersion":"0.6.0"});
            runs.accepted("open", &ctx, &mut json!({"result":radio,"epoch":1}))
                .await
                .unwrap();
            ids.push(app);
        }
        assert_eq!(computation::current_runtime_reaper_stats(), (true, 4));
        for app in ids {
            runs.forget(&json!(app));
        }
        let next = key();
        let ctx = json!({"dream":next,"digest":"demo","epoch":1,"hostSdkVersion":"0.6.0"});
        runs.accepted("open", &ctx, &mut json!({"result":radio,"epoch":1}))
            .await
            .unwrap();
        assert_eq!(computation::current_runtime_reaper_stats(), (true, 1));
    }
}
