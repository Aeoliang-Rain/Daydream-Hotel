//! Cooperative device computations. A task owns explicit serialized state,
//! never guest linear memory, a journal, a device grant or an OS file handle.
//! At most one unacknowledged result can be held per stream.
use super::*;
const UNKNOWN: &str = "TASK_CLOSED";
const BAD: &str = "INVALID_INPUT";
const BUFFER: &str = "COMPUTE_BUFFER";
const MAX_STEPS: u64 = 8192;

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Bounds {
    slots: usize,
    memory: u64,
    buffer: usize,
    time: u64,
    idle: Duration,
    input: usize,
    output: usize,
}
impl Bounds {
    fn parse(v: &Value) -> Self {
        let cap = |key: &str, high| {
            if v.is_null() {
                high
            } else {
                v[key].as_u64().unwrap_or(0).min(high)
            }
        };
        Self {
            slots: cap("computeSlots", 8) as usize,
            memory: cap("computeMemoryMiB", 16),
            buffer: cap("computeBuffer", 262144) as usize,
            time: cap("computeTimeMs", 30000),
            idle: Duration::from_millis(cap("computeIdleMs", 300000)),
            input: cap("computeInput", 16384) as usize,
            output: cap("computeOutput", 65536) as usize,
        }
    }
    fn report(self) -> Value {
        json!({"slots":self.slots,"memoryMiB":self.memory,"bufferBytes":self.buffer,
            "timeMs":self.time,"idleMs":self.idle.as_millis() as u64,"inputBytes":self.input,
            "outputBytes":self.output,"fuel":FUEL,"stepLimit":MAX_STEPS})
    }
}
struct Task {
    hosted: bool,
    challenge: Option<module_calls::Challenge>,
    module: String,
    processor: Value,
    mode: String,
    touched: Instant,
    state: Vec<u8>,
    pending: Vec<u8>,
    version: u64,
    steps: u64,
    used: u64,
    runtime: Duration,
    paused: bool,
}
impl Task {
    fn size(&self) -> usize {
        self.state.len() + self.pending.len() + self.challenge.as_ref().map_or(0, |c| c.bytes)
    }
    fn view(&self, id: &str) -> Value {
        json!({"id":id,"module":self.module,"mode":self.mode,"steps":self.steps,"revision":self.version,
            "fuelUsed":self.used,"elapsedMicros":self.runtime.as_micros() as u64,
            "paused":self.paused,"ready":!self.pending.is_empty(),"bytes":self.size()})
    }
}
pub(super) struct Tasks {
    limits: Bounds,
    work: BTreeMap<String, Task>,
}
impl Tasks {
    pub(super) fn new(v: &Value) -> Self {
        Self {
            limits: Bounds::parse(v),
            work: BTreeMap::new(),
        }
    }
    pub(super) fn approved_service(&self,id:&str)->bool {
        self.work.get(id).is_some_and(|task|task.touched.elapsed()<self.limits.idle && task.challenge.as_ref().is_some_and(|c|c.approved))
    }
    pub(super) fn clear_surface(&mut self) {
        self.work.retain(|_, task| task.hosted);
    }
    pub(super) fn clear(&mut self) {
        self.work.clear()
    }
    // The hotel may deny one input device while the underlying local module
    // remains authorized. Retire all matching foreground/background processors.
    pub(super) fn revoke_capture(&mut self, probe: &Value) {
        self.work.retain(|_, t| {
            t.processor.is_null()
                || t.processor["source"] != probe["source"]
                || t.processor["device"] != probe["device"]
        });
    }
    pub(super) fn expire(&mut self) {
        self.work
            .retain(|_, t| t.touched.elapsed() < self.limits.idle)
    }
    pub(super) fn sync(&mut self, v: &Value) {
        let next = Bounds::parse(v);
        if next != self.limits {
            self.clear();
            self.limits = next;
        }
        self.expire()
    }
    fn size(&self) -> usize {
        self.work.values().map(Task::size).sum()
    }
}
fn length(value: &Value) -> Result<usize> {
    Ok(serde_json::to_vec(value).map_err(|_| BAD)?.len())
}
impl Running {
    // The same counters cover stateless invocations, task steps and delegated
    // calls. Creating or pausing a task does not reset the action budget.
    pub(super) fn charge(&mut self, a: &Value, start: Instant) -> Result<()> {
        for (k, max) in [
            ("", 180),
            (
                text(a, "name")?,
                a["maxCalls"].as_u64().ok_or(INVALID)?.min(180),
            ),
        ] {
            let rate = self.rates.entry(k.into()).or_insert((start, 0));
            if rate.0.elapsed() >= Duration::from_secs(60) {
                *rate = (start, 0)
            }
            if rate.1 >= max {
                return Err("RATE_LIMIT");
            }
            rate.1 += 1;
        }
        Ok(())
    }
    fn enough(&self) -> bool {
        let b = self.tasks.limits;
        b.slots > 0
            && b.time > 0
            && !self.modules.is_empty()
            && self.package["requirements"]["memoryMiB"]
                .as_u64()
                .is_some_and(|m| m <= b.memory)
    }
    pub(super) fn check_step(&self, input: &Value, task: bool) -> Result<()> {
        if !self.enough() || (!task && self.tasks.work.len() >= self.tasks.limits.slots) {
            return Err(LIMIT);
        }
        if length(input)? > self.tasks.limits.input {
            return Err("INPUT_LIMIT");
        }
        Ok(())
    }
    pub(super) fn check_result(&self, output: &Value, start: Instant) -> Result<()> {
        let b = self.tasks.limits;
        if start.elapsed() > Duration::from_millis(b.time) {
            return Err("EXECUTION_TIMEOUT");
        }
        if length(output)? > b.output {
            return Err("RESULT_LIMIT");
        }
        Ok(())
    }
    pub(super) fn capture_scope(&self, v: &Value) -> Result<Option<Value>> {
        let Some(processing) = v.get("processing") else {
            return Ok(None);
        };
        let device = text(processing, "device")?;
        let background = processing["background"].as_bool().ok_or(DENIED)?;
        let declaration = self.package["capture"]
            .as_array()
            .ok_or(DENIED)?
            .iter()
            .find(|d| {
                d["device"] == device
                    && d["layer"] == self.selected
                    && (!background || d["background"] == true)
            })
            .ok_or(DENIED)?;
        let name = text(&declaration["processor"], "action")?;
        let module = text(&declaration["processor"], "layer")?;
        if !self.actions().any(|a| {
            a["layer"] == module
                && a["name"] == name
                && a["permission"] == "compute"
                && a["version"] == 1
        }) {
            return Err(DENIED);
        }
        match text(v, "operation")? {
            "compute.load" if v["input"]["mode"] == "session" => {}
            "compute.step"
                if v["input"]["name"] == name
                    && v["input"]["version"] == 1
                    && v["input"]["input"]["sequence"] == v["input"]["step"] => {}
            _ => return Err(DENIED),
        }
        Ok(Some(
            json!({"source":self.selected,"processor":module,"device":device,"background":background}),
        ))
    }
    pub(super) fn compute(&mut self, v: &Value) -> Result<Value> {
        let processor = self.capture_scope(v)?.unwrap_or(Value::Null);
        let op = text(v, "operation")?;
        let input = &v["input"];
        let b = self.tasks.limits;
        if !input.is_object() || length(input)? > 18432 {
            return Err(BAD);
        }
        self.tasks.expire();
        let modules = self
            .actions()
            .filter(|a| a["permission"] == "compute")
            .filter_map(|a| a["layer"].as_str())
            .collect::<BTreeSet<_>>();
        let single = modules.first().copied().filter(|_| modules.len() == 1);
        if op == "compute.status" && input.get("id").is_none() {
            let visible = modules
                .iter()
                .map(|id| json!({"module":id,"digest":self.package["layers"][*id]["sha256"],"services":module_calls::declarations(&self.package,id,&self.selected)}))
                .collect::<Vec<_>>();
            return Ok(json!({"limits":b.report(),"active":self.tasks.work.len(),
                "bytes":self.tasks.size(),"available":self.enough() && !modules.is_empty() && self.journal.is_none(),
                "modules":visible,"module":single,"digest":single.map(|id| &self.package["layers"][id]["sha256"])}));
        }
        if self.journal.is_some() || !self.enough() {
            return Err(LIMIT);
        }
        if op == "compute.load" {
            let mode = text(input, "mode")?;
            if !matches!(mode, "session" | "stream") {
                return Err(BAD);
            }
            if self.tasks.work.len() >= b.slots || b.buffer < 2 + self.tasks.size() {
                return Err(LIMIT);
            }
            // Media sessions resolve the receiver from the verified package.
            // Ordinary sessions must name a layer when more than one is visible.
            let module = if !processor.is_null() {
                if input.get("module").is_some() {
                    return Err(DENIED);
                }
                text(&processor, "processor")?
            } else if input.get("module").is_some() {
                text(input, "module")?
            } else {
                single.ok_or(DENIED)?
            };
            if !modules.contains(module) {
                return Err(DENIED);
            }
            let id = key();
            let task = Task {
                hosted: false,
                challenge: None,
                module: module.to_owned(),
                processor,
                mode: mode.to_owned(),
                touched: Instant::now(),
                state: b"{}".to_vec(),
                pending: vec![],
                version: 0,
                steps: 0,
                used: 0,
                runtime: Duration::ZERO,
                paused: false,
            };
            let result = task.view(&id);
            self.tasks.work.insert(id, task);
            return Ok(result);
        }
        if op == "compute.run" {
            return self.step(input, None, None);
        }
        let id = text(input, "id")?;
        if self.tasks.work.get(id).is_some_and(|t| t.hosted) {
            return Err(UNKNOWN);
        }
        if op == "compute.cancel" || op == "compute.release" {
            self.tasks.work.remove(id).ok_or(UNKNOWN)?;
            self.business.cancel_task(id);
            return Ok(json!({"closed":true}));
        }
        if self.tasks.work.get(id).ok_or(UNKNOWN)?.processor != processor {
            return Err(DENIED);
        }
        if op == "compute.authorize" {
            let task = self.tasks.work.get_mut(id).ok_or(UNKNOWN)?;
            let c = task.challenge.as_mut().ok_or(DENIED)?;
            if c.approved || input["ticket"] != c.ticket {
                return Err(DENIED);
            }
            c.approved = true;
            c.ticket = key();
            task.touched = Instant::now();
            let module = task.module.clone();
            let response_ticket = c.ticket.clone();
            let call = c.call.clone();
            let dream_call = self.register_service(module,id,call)?;
            return Ok(json!({"ticket":response_ticket,"dreamCall":dream_call}));
        }
        if op == "compute.reply" {
            let challenge = self.tasks.work.get(id).ok_or(UNKNOWN)?.challenge.as_ref().ok_or(DENIED)?;
            if !challenge.approved || input["ticket"] != challenge.ticket {
                return Err(DENIED);
            }
            // Verify the active business ticket before consuming the challenge.
            // Failed service replies also end this single-use authorization.
            let checked = input.get("response").ok_or(BAD).and_then(|answer| {
                self.check_room_service(id, &challenge.call, answer)?;
                Ok(answer)
            });
            let pending = self.tasks.work.get_mut(id).ok_or(UNKNOWN)?.challenge.take().ok_or(DENIED)?;
            self.business.cancel_task(id);
            return self.step(&pending.command, Some(id), Some(checked?));
        }
        if self
            .tasks
            .work
            .get(id)
            .is_some_and(|t| t.challenge.is_some())
            && op != "compute.status"
        {
            return Err("ACCESS_PENDING");
        }
        if op == "compute.step" {
            return self.step(input, Some(id), None);
        }
        let t = self.tasks.work.get_mut(id).ok_or(UNKNOWN)?;
        match op {
            "compute.status" => return Ok(t.view(id)),
            "compute.pause" => t.paused = true,
            "compute.resume" => t.paused = false,
            "compute.read" => {
                if t.paused {
                    return Err("TASK_PAUSED");
                }
                if t.mode != "stream" || t.pending.is_empty() {
                    return Err("NOT_READY");
                }
                if input["step"] != t.steps {
                    return Err("STEP_CONFLICT");
                }
                let result = serde_json::from_slice(&t.pending).map_err(|_| INVALID)?;
                t.pending = Vec::new();
                t.touched = Instant::now();
                return Ok(result);
            }
            _ => return Err(DENIED),
        }
        t.touched = Instant::now();
        Ok(t.view(id))
    }
    fn step(
        &mut self,
        command: &Value,
        id: Option<&str>,
        response: Option<&Value>,
    ) -> Result<Value> {
        let a = self
            .actions()
            .find(|a| {
                a["name"] == command["name"]
                    && a["version"] == command["version"]
                    && a["permission"] == "compute"
            })
            .cloned()
            .ok_or(DENIED)?;
        let input = &command["input"];
        if !matches(&a["input"], input) {
            return Err(BAD);
        }
        self.check_step(input, id.is_some())?;
        let slots = &self.tasks.work;
        let (state, version) = if let Some(id) = id {
            let task = slots.get(id).ok_or(UNKNOWN)?;
            if a["layer"] != task.module {
                return Err(DENIED);
            }
            if task.paused {
                return Err("TASK_PAUSED");
            }
            if task.steps >= MAX_STEPS {
                return Err(LIMIT);
            }
            if !task.pending.is_empty() {
                return Err("BACKPRESSURE");
            }
            if command["step"] != task.steps {
                return Err("STEP_CONFLICT");
            }
            (
                serde_json::from_slice(&task.state).map_err(|_| INVALID)?,
                task.version,
            )
        } else {
            (json!({}), 0)
        };
        let mut invocation = json!({
            "name":a["name"],"version":a["version"],"input":input,"state":state,"revision":version
        });
        if let Some(answer) = response {
            if length(answer)? + length(input)? > self.tasks.limits.input {
                return Err("INPUT_LIMIT");
            }
            invocation["serviceResult"] = answer.clone();
        }
        let start = Instant::now();
        self.charge(&a, start)?;
        let layer = text(&a, "layer")?;
        let (out, fuel) = self
            .modules
            .get(layer)
            .ok_or(DENIED)?
            .machine
            .run(Some(&invocation))?;
        self.check_result(&out, start)?;
        if start.elapsed() > Duration::from_millis(a["timeoutMs"].as_u64().ok_or(INVALID)?) {
            return Err("EXECUTION_TIMEOUT");
        }
        if let Some(request) = out.get("service") {
            let task_id = id.ok_or(DENIED)?;
            if response.is_some() || out.as_object().is_none_or(|o| o.len() != 1) {
                return Err(DENIED);
            }
            let (challenge, prompt) =
                module_calls::offer(&self.package, &self.selected, layer, command, request)?;
            if self.tasks.size() + challenge.bytes > self.tasks.limits.buffer {
                return Err(LIMIT);
            }
            let task = self.tasks.work.get_mut(task_id).ok_or(UNKNOWN)?;
            if !task.processor.is_null() {
                return Err(DENIED);
            }
            task.challenge = Some(challenge);
            task.touched = Instant::now();
            task.used += fuel;
            task.runtime += start.elapsed();
            return Ok(prompt);
        }
        if let Some(err) = out["error"].as_str() {
            if !includes(&a["errors"], err) {
                return Err("INVALID_OUTPUT");
            }
            return Ok(json!({"error":err}));
        }
        if !matches(&a["output"], &out["value"]) || out.get("media").is_some() {
            return Err("INVALID_OUTPUT");
        }
        let next = out.get("state");
        if next.is_some_and(|s| !s.is_object() || a["sideEffect"] == "none") {
            return Err("INVALID_OUTPUT");
        }
        let answer =
            json!({"value":out["value"],"fuel":fuel,"revision":version+u64::from(next.is_some())});
        let Some(id) = id else { return Ok(answer) };
        let total = self.tasks.size();
        let task = self.tasks.work.get_mut(id).ok_or(UNKNOWN)?;
        let state = next
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| INVALID)?;
        let state_size = state.as_ref().map_or(task.state.len(), Vec::len);
        let pending = if task.mode == "stream" {
            serde_json::to_vec(&answer).map_err(|_| INVALID)?
        } else {
            vec![]
        };
        if state_size > 32768
            || total - task.size() + state_size + pending.len() > self.tasks.limits.buffer
        {
            return Err(BUFFER);
        }
        if let Some(data) = state {
            task.state = data;
            task.version += 1
        }
        task.pending = pending;
        task.steps += 1;
        task.used += fuel;
        task.runtime += start.elapsed();
        task.touched = Instant::now();
        if task.mode == "stream" {
            Ok(task.view(id))
        } else {
            Ok(json!({"task":task.view(id),"result":answer}))
        }
    }
}

// Membership in the registry is also the running flag. Registration and
// retirement use one critical section; no task lock is taken under it.
struct RuntimeReaper {
    entries: Vec<std::sync::Weak<Mutex<Running>>>,
    owner: Arc<()>,
}

type ReaperMap = std::collections::HashMap<tokio::runtime::Id, RuntimeReaper>;

fn reaper_registry() -> &'static Mutex<ReaperMap> {
    static REAPERS: OnceLock<Mutex<ReaperMap>> = OnceLock::new();
    REAPERS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

struct ReaperGuard {
    runtime_id: tokio::runtime::Id,
    owner: Arc<()>,
}

impl ReaperGuard {
    fn register(lease: std::sync::Weak<Mutex<Running>>) -> Option<Self> {
        if lease.strong_count() == 0 {
            return None;
        }
        let runtime_id = tokio::runtime::Handle::current().id();
        let mut map = reaper_registry().lock().ok()?;
        if let Some(state) = map.get_mut(&runtime_id) {
            state
                .entries
                .retain(|item| item.strong_count() > 0 && !item.ptr_eq(&lease));
            state.entries.push(lease);
            return None;
        }
        let owner = Arc::new(());
        map.insert(
            runtime_id,
            RuntimeReaper {
                owner: owner.clone(),
                entries: vec![lease],
            },
        );
        Some(Self { runtime_id, owner })
    }

    fn live(&self) -> Option<Vec<Arc<Mutex<Running>>>> {
        let mut map = reaper_registry().lock().ok()?;
        let state = map.get_mut(&self.runtime_id)?;
        if !Arc::ptr_eq(&self.owner, &state.owner) {
            return None;
        }
        let mut live = Vec::with_capacity(state.entries.len());
        state.entries.retain(|entry| {
            if let Some(run) = entry.upgrade() {
                live.push(run);
                true
            } else {
                false
            }
        });
        if live.is_empty() {
            map.remove(&self.runtime_id);
            return None;
        }
        Some(live)
    }
}

impl Drop for ReaperGuard {
    fn drop(&mut self) {
        // Runtime shutdown may drop an unpolled task. Never remove a newer
        // registration installed since our last empty sweep.
        if let Ok(mut map) = reaper_registry().lock()
            && map
                .get(&self.runtime_id)
                .is_some_and(|state| Arc::ptr_eq(&self.owner, &state.owner))
        {
            map.remove(&self.runtime_id);
        }
    }
}

pub(super) fn collect_idle_with_interval(lease: std::sync::Weak<Mutex<Running>>, interval: Duration) {
    let Some(guard) = ReaperGuard::register(lease) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let Some(live) = guard.live() else { break };
            for run in live {
                if let Ok(mut active) = run.try_lock() {
                    active.tasks.expire();
                }
            }
        }
    });
}

/// Registers a running dream with the per-runtime shared idle-task reaper.
/// Only one background Tokio task runs per Tokio runtime regardless of open dream count.
pub(super) fn collect_idle(lease: std::sync::Weak<Mutex<Running>>) {
    collect_idle_with_interval(lease, Duration::from_secs(1));
}

#[cfg(test)]
pub(super) fn current_runtime_reaper_stats() -> (bool, usize) {
    let runtime_id = tokio::runtime::Handle::current().id();
    reaper_registry()
        .lock()
        .ok()
        .and_then(|map| {
            map.get(&runtime_id)
                .map(|state| (true, state.entries.len()))
        })
        .unwrap_or((false, 0))
}

#[cfg(windows)]
#[allow(dead_code)] // The Web backend shares computation.rs but has no tray.
#[path = "hosted_work.rs"]
mod hosted_work;

#[cfg(test)]
mod tests {
    use super::*;
    fn limits(slots: u64) -> Value {
        json!({"computeSlots":slots,"computeMemoryMiB":8,"computeBuffer":12000,
            "computeInput":2048,"computeOutput":2048,"computeIdleMs":1200,"computeTimeMs":1000})
    }
    async fn attach() -> (Sessions, Value) {
        let runs = Sessions::default();
        let mut notes: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/notes/dream.json")).unwrap();
        notes["requirements"]
            .as_object_mut()
            .unwrap()
            .remove("localState");
        notes["resources"] = json!([]);
        let mut reply = json!({"result":notes,"epoch":3,"computeLimits":limits(2)});
        let mut ctx = json!({"dream":key(),"digest":"verified","epoch":3,"hostSdkVersion":"0.5.1"});
        runs.accepted("open", &ctx, &mut reply).await.unwrap();
        ctx["session"] = reply["local"]["session"].clone();
        ctx["owner"] = reply["local"]["owner"].clone();
        ctx["method"] = json!("attach");
        ctx["frontend"] = json!("main");
        let first = runs.call(ctx.clone()).await.unwrap();
        ctx["channel"] = first["channel"].clone();
        ctx["method"] = json!("compute");
        (runs, ctx)
    }
    async fn call(runs: &Sessions, ctx: &Value, op: &str, args: Value) -> Result<Value> {
        let mut body = ctx.clone();
        body["operation"] = json!(format!("compute.{op}"));
        body["input"] = args;
        let probe = runs.probe(&body)?.unwrap();
        assert!(probe.get("input").is_none() && probe.get("operation").is_none());
        runs.call(body).await
    }
    #[tokio::test]
    async fn registering_during_reaper_exit_preserves_exactly_one_successor() {
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let create = || {
            let ctx = json!({"dream":key(),"digest":"demo","epoch":1,"hostSdkVersion":"0.5.1"});
            Arc::new(Mutex::new(
                Running::create(radio.clone(), &ctx, None).unwrap(),
            ))
        };
        let first = create();
        let guard = ReaperGuard::register(Arc::downgrade(&first)).unwrap();
        let second = create();
        drop(first);
        // Registration wins the race with the final sweep.
        assert!(ReaperGuard::register(Arc::downgrade(&second)).is_none());
        assert_eq!(guard.live().unwrap().len(), 1);
        drop(second);
        assert!(guard.live().is_none());
        // The empty sweep wins. A new owner registers before the old task drops.
        let next = create();
        let successor = ReaperGuard::register(Arc::downgrade(&next)).unwrap();
        drop(guard);
        assert!(ReaperGuard::register(Arc::downgrade(&next)).is_none());
        assert_eq!(current_runtime_reaper_stats(), (true, 1));
        assert!(Arc::ptr_eq(&successor.live().unwrap()[0], &next));
        drop(next);
        assert!(successor.live().is_none());
        assert_eq!(current_runtime_reaper_stats(), (false, 0));
    }

    #[tokio::test]
    async fn signed_service_reply_is_consumed_once_by_the_requesting_module() {
        let r = Sessions::default();
        let program: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/compass/dream.json")).unwrap();
        let mut reply = json!({"result":program,"epoch":1,"computeLimits":limits(2)});
        let mut c = json!({"dream":key(),"digest":"signed","epoch":1,"hostSdkVersion":"0.5.1"});
        r.accepted("open", &c, &mut reply).await.unwrap();
        c["session"] = reply["local"]["session"].clone();
        c["owner"] = reply["local"]["owner"].clone();
        c["method"] = json!("attach");
        c["frontend"] = json!("main");
        c["channel"] = r.call(c.clone()).await.unwrap()["channel"].clone();
        c["method"] = json!("compute");
        let task = call(&r, &c, "load", json!({"mode":"session"}))
            .await
            .unwrap();
        let id = &task["id"];
        let req = json!({"id":id,"step":0,"name":"check.capacity","version":1,"input":{}});
        let prompt = call(&r, &c, "step", req.clone()).await.unwrap();
        let grant = &prompt["access"];
        assert_eq!(grant["call"]["name"], "env.getLimits");
        assert_eq!(grant["module"], "compass");
        assert!(prompt.get("result").is_none());
        let status = call(&r, &c, "status", json!({"id":id})).await.unwrap();
        assert_eq!(status["steps"], 0);
        assert!(
            !status
                .to_string()
                .contains(grant["ticket"].as_str().unwrap())
        );
        assert_eq!(call(&r, &c, "step", req).await, Err("ACCESS_PENDING"));
        let start = json!({"id":id,"ticket":grant["ticket"]});
        assert_eq!(call(&r, &c, "reply", start.clone()).await, Err(DENIED));
        let ok = call(&r, &c, "authorize", start.clone()).await.unwrap();
        assert_ne!(ok["ticket"], start["ticket"]);
        assert_eq!(call(&r, &c, "authorize", start).await, Err(DENIED));
        let finish = json!({"id":id,"ticket":ok["ticket"],"response":{"computeSlots":2,"unrelated":"sensitive"}});
        let end = call(&r, &c, "reply", finish.clone()).await.unwrap();
        assert_eq!(end["result"]["value"]["message"], "可用计算槽位上限为 2");
        assert!(!end.to_string().contains("sensitive"));
        assert_eq!(call(&r, &c, "reply", finish).await, Err(DENIED));
        let next = json!({"id":id,"step":1,"name":"check.weather","version":1,"input":{}});
        let ask = call(&r, &c, "step", next).await.unwrap();
        assert_eq!(ask["access"]["declaration"]["scope"], "weather");
        call(&r, &c, "cancel", json!({"id":id})).await.unwrap();
        assert_eq!(
            call(
                &r,
                &c,
                "authorize",
                json!({"id":id,"ticket":ask["access"]["ticket"]})
            )
            .await,
            Err(UNKNOWN)
        );
    }

    #[tokio::test]
    async fn two_modules_isolate_state_and_bind_shared_quota_to_the_active_package() {
        let runs = Sessions::default();
        let mut notes: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/notes/dream.json")).unwrap();
        let pulse: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/pulse/dream.json")).unwrap();
        notes["layers"]["meter"] = pulse["layers"]["meter"].clone();
        notes["layers"]["main"]["requires"]["meter"] = json!(1);
        notes["layers"]["main"]["allow"]
            .as_array_mut()
            .unwrap()
            .push(json!("meter.packet"));
        notes["actions"]
            .as_array_mut()
            .unwrap()
            .push(pulse["actions"][0].clone());
        notes["capture"] = pulse["capture"].clone();
        // A legacy single database cannot silently become common state.
        assert!(Running::create(notes.clone(), &json!({}), None).is_err());
        notes["requirements"]
            .as_object_mut()
            .unwrap()
            .remove("localState");
        notes["resources"] = json!([]);
        let mut reply = json!({"result":notes,"epoch":3,"computeLimits":limits(2)});
        let mut ctx = json!({"dream":key(),"digest":"verified","epoch":3,"hostSdkVersion":"0.5.1"});
        runs.accepted("open", &ctx, &mut reply).await.unwrap();
        ctx["session"] = reply["local"]["session"].clone();
        ctx["owner"] = reply["local"]["owner"].clone();
        ctx["method"] = json!("attach");
        ctx["frontend"] = json!("main");
        ctx["channel"] = runs.call(ctx.clone()).await.unwrap()["channel"].clone();
        ctx["method"] = json!("compute");
        let status = call(&runs, &ctx, "status", json!({})).await.unwrap();
        assert!(status["module"].is_null());
        assert_eq!(status["modules"].as_array().unwrap().len(), 2);
        for bad in [
            json!({"mode":"session"}),
            json!({"mode":"session","module":"main"}),
        ] {
            assert_eq!(call(&runs, &ctx, "load", bad).await, Err(DENIED));
        }
        let mut q = ctx.clone();
        q["method"] = json!("invoke");
        q["version"] = json!(1);
        q["request"] = json!(key());
        q["name"] = json!("notes.append");
        q["input"] = json!({"text":"isolated"});
        assert_eq!(runs.call(q.clone()).await.unwrap()["revision"], 1);
        let packet = json!({"sequence":0,"mime":"audio/webm","bytesBase64":"AQID"});
        q["name"] = json!("meter.packet");
        q["input"] = packet.clone();
        q["request"] = json!(key());
        assert_eq!(runs.call(q.clone()).await.unwrap()["revision"], 1);
        q["request"] = json!(key());
        q["name"] = json!("notes.list");
        q["input"] = json!({});
        assert_eq!(
            runs.call(q).await.unwrap()["value"]["lines"],
            json!(["isolated"])
        );
        let first = call(
            &runs,
            &ctx,
            "load",
            json!({"mode":"stream","module":"notebook"}),
        )
        .await
        .unwrap();
        let mut capture = ctx.clone();
        capture["processing"] = json!({"device":"microphone","background":false});
        assert_eq!(
            call(
                &runs,
                &capture,
                "load",
                json!({"mode":"session","module":"notebook"})
            )
            .await,
            Err(DENIED)
        );
        let second = call(&runs, &capture, "load", json!({"mode":"session"}))
            .await
            .unwrap();
        assert_eq!(second["module"], "meter");
        let mut step =
            json!({"step":0,"id":first["id"],"version":1,"name":"meter.packet","input":packet});
        assert_eq!(call(&runs, &ctx, "step", step.clone()).await, Err(DENIED));
        assert_eq!(
            call(&runs, &capture, "step", step.clone()).await,
            Err(DENIED)
        );
        step["id"] = second["id"].clone();
        assert_eq!(call(&runs, &ctx, "step", step.clone()).await, Err(DENIED));
        assert_eq!(
            call(&runs, &capture, "step", step).await.unwrap()["result"]["value"]["size"],
            3
        );
        assert_eq!(
            call(
                &runs,
                &ctx,
                "load",
                json!({"mode":"session","module":"meter"})
            )
            .await,
            Err(LIMIT)
        );
    }

    #[tokio::test]
    async fn independent_tasks_stream_pressure_pause_and_release() {
        let (r, c) = attach().await;
        let list = json!({"name":"notes.list","version":1,"input":{}});
        let mut append = json!({"name":"notes.append","version":1,"input":{"text":"only here"}});
        let status = call(&r, &c, "status", json!({})).await.unwrap();
        assert_eq!(status["limits"]["slots"], 2);
        assert_eq!(
            call(&r, &c, "run", append.clone()).await.unwrap()["value"]["lines"],
            json!(["only here"])
        );
        assert_eq!(
            call(&r, &c, "run", list.clone()).await.unwrap()["value"]["lines"],
            json!([])
        );
        let stream = call(&r, &c, "load", json!({"mode":"stream"}))
            .await
            .unwrap();
        let id = &stream["id"];
        let session = call(&r, &c, "load", json!({"mode":"session"}))
            .await
            .unwrap();
        assert_ne!(id, &session["id"]);
        assert_eq!(
            call(&r, &c, "load", json!({"mode":"session"})).await,
            Err(LIMIT)
        );
        append["id"] = id.clone();
        append["step"] = json!(0);
        let sent = call(&r, &c, "step", append.clone()).await.unwrap();
        assert_eq!(sent["ready"], true);
        assert!(sent.get("value").is_none());
        assert_eq!(
            call(&r, &c, "step", append.clone()).await,
            Err("BACKPRESSURE")
        );
        call(&r, &c, "pause", json!({"id":id})).await.unwrap();
        let read = json!({"id":id,"step":1});
        assert_eq!(call(&r, &c, "read", read.clone()).await, Err("TASK_PAUSED"));
        call(&r, &c, "resume", json!({"id":id})).await.unwrap();
        assert_eq!(
            call(&r, &c, "read", read.clone()).await.unwrap()["value"]["lines"],
            json!(["only here"])
        );
        assert_eq!(call(&r, &c, "read", read).await, Err("NOT_READY"));
        assert_eq!(call(&r, &c, "step", append).await, Err("STEP_CONFLICT"));
        let mut query = list;
        query["id"] = session["id"].clone();
        query["step"] = json!(0);
        assert_eq!(
            call(&r, &c, "step", query).await.unwrap()["result"]["value"]["lines"],
            json!([])
        );
        let (other, account) = attach().await;
        assert_eq!(
            call(&other, &account, "status", json!({"id":id})).await,
            Err(UNKNOWN)
        );
        call(&r, &c, "cancel", json!({"id":id})).await.unwrap();
        assert_eq!(call(&r, &c, "status", json!({"id":id})).await, Err(UNKNOWN));
        call(&r, &c, "release", json!({"id":session["id"]}))
            .await
            .unwrap();
        assert_eq!(call(&r, &c, "status", json!({})).await.unwrap()["bytes"], 0);
    }
    #[tokio::test]
    async fn revoking_a_prerequisite_ends_active_tasks_but_not_other_apps() {
        for cap in ["localCompute", "localState", "mediaPlayback", "open"] {
            let (runs, ctx) = attach().await;
            let job = call(&runs, &ctx, "load", json!({"mode":"session"})).await.unwrap();
            let mut response = json!({"saved":true});
            runs.accepted("revoke", &json!({"dream":key(),"cap":cap}), &mut response)
                .await.unwrap();
            runs.accepted("revoke", &json!({"dream":ctx["dream"],"cap":"fileUpload"}), &mut response)
                .await.unwrap();
            let status = json!({"id":job["id"]});
            assert!(call(&runs, &ctx, "status", status.clone()).await.is_ok());
            let dream = ctx["dream"].as_str().unwrap().to_uppercase();
            runs.accepted("revoke", &json!({"dream":dream,"cap":cap}), &mut response)
                .await.unwrap();
            assert!(call(&runs, &ctx, "status", status).await.is_err());
            assert!(call(&runs, &ctx, "load", json!({"mode":"session"})).await.is_err());
        }
    }

    #[tokio::test]
    async fn stale_policy_timeout_boundaries_and_attachment() {
        let (r, c) = attach().await;
        let stream = call(&r, &c, "load", json!({"mode":"stream"}))
            .await
            .unwrap();
        let mut body = json!({"id":stream["id"],"step":0,"name":"notes.append","version":1,"input":{"text":"x".repeat(2200)}});
        assert_eq!(call(&r, &c, "step", body.clone()).await, Err("INPUT_LIMIT"));
        body["input"] = json!({"text":"test"});
        body["name"] = json!("admin");
        assert_eq!(call(&r, &c, "step", body.clone()).await, Err(DENIED));
        let mut policy = json!({"epoch":3,"computeLimits":limits(0)});
        r.accepted("check", &c, &mut policy).await.unwrap();
        assert_eq!(
            call(&r, &c, "load", json!({"mode":"session"})).await,
            Err(LIMIT)
        );
        policy["computeLimits"] = limits(2);
        policy["computeLimits"]["computeBuffer"] = json!(10);
        r.accepted("check", &c, &mut policy).await.unwrap();
        assert_eq!(
            call(&r, &c, "status", json!({"id":stream["id"]})).await,
            Err(UNKNOWN)
        );
        let t = call(&r, &c, "load", json!({"mode":"session"}))
            .await
            .unwrap();
        body["id"] = t["id"].clone();
        body["name"] = json!("notes.append");
        assert_eq!(call(&r, &c, "step", body).await, Err(BUFFER));
        assert_eq!(
            call(&r, &c, "status", json!({"id":t["id"]})).await.unwrap()["steps"],
            0
        );
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert_eq!(
            call(&r, &c, "status", json!({"id":t["id"]})).await,
            Err(UNKNOWN)
        );
        let mut detach = c.clone();
        detach["method"] = json!("detach");
        r.call(detach).await.unwrap();
        assert_eq!(call(&r, &c, "status", json!({})).await, Err(DENIED));
    }
}

#[cfg(test)]
mod processor_integration {
    use super::*;

    #[tokio::test]
    async fn processor_packets_require_session_declaration_and_lease() {
        let runs = Sessions::default();
        let program: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/pulse/dream.json")).unwrap();
        let mut response = json!({"result":program,"epoch":7});
        let mut request =
            json!({"dream":key(),"digest":"pulse-package","epoch":7,"hostSdkVersion":"0.5.1"});
        runs.accepted("open", &request, &mut response)
            .await
            .unwrap();
        request["method"] = json!("attach");
        request["frontend"] = json!("main");
        request["owner"] = response["local"]["owner"].clone();
        request["session"] = response["local"]["session"].clone();
        request["channel"] = runs.call(request.clone()).await.unwrap()["channel"].clone();
        request["method"] = json!("compute");
        request["operation"] = json!("compute.load");
        request["input"] = json!({"mode":"session"});
        request["processing"] = json!({"device":"camera","background":false});
        assert_eq!(runs.probe(&request), Err(DENIED));
        request["processing"] = json!({"device":"microphone","background":true});
        assert_eq!(runs.probe(&request), Err(DENIED));
        request["processing"]["background"] = json!(false);
        let probe = runs.probe(&request).unwrap().unwrap();
        assert_eq!(
            probe["captureProbe"],
            json!({"source":"main","processor":"meter","device":"microphone","background":false})
        );
        let mut checked = json!({"epoch":7,"result":{"allowed":true}});
        runs.accepted("check", &probe, &mut checked).await.unwrap();
        let mut ordinary = request.clone();
        ordinary.as_object_mut().unwrap().remove("processing");
        let sibling = runs.call(ordinary.clone()).await.unwrap();
        ordinary["operation"] = json!("compute.status");
        ordinary["input"] = json!({"id":sibling["id"]});
        let original = request.clone();
        let task = runs.call(request.clone()).await.unwrap();
        request["operation"] = json!("compute.step");
        request["input"] = json!({"id":task["id"],"step":0,"name":"meter.packet","version":1,
            "input":{"bytesBase64":"YWJj","sequence":0,"mime":"audio/webm"}});
        assert_eq!(runs.probe(&request).unwrap().unwrap(), probe);
        let mut unscoped = request.clone();
        unscoped.as_object_mut().unwrap().remove("processing");
        assert_eq!(runs.call(unscoped).await, Err(DENIED));
        let measured = runs.call(request.clone()).await.unwrap();
        assert_eq!(
            measured["result"]["value"],
            json!({"packets":1,"size":3,"total":3})
        );
        assert!(!measured.to_string().contains("YWJj"));
        request["input"]["step"] = json!(1);
        request["input"]["input"]["sequence"] = json!(1);
        let mut refused = json!({"epoch":7,"result":{"allowed":false}});
        assert_eq!(
            runs.accepted("check", &probe, &mut refused).await,
            Err(DENIED)
        );
        assert_eq!(runs.call(request.clone()).await, Err(UNKNOWN));
        assert_eq!(
            runs.call(ordinary.clone()).await.unwrap()["id"],
            sibling["id"]
        );
        runs.accepted("check", &probe, &mut checked).await.unwrap();
        assert_eq!(runs.call(request.clone()).await, Err(UNKNOWN));
        let fresh = runs.call(original).await.unwrap();
        assert_ne!(fresh["id"], task["id"]);
        assert_eq!(runs.call(ordinary).await.unwrap()["id"], sibling["id"]);
        request["digest"] = json!("replacement");
        assert_eq!(runs.probe(&request), Err(CLOSED));
    }
}
