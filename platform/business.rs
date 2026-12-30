//! The authenticated client owns the execution context. A frontend submits
//! business intent, never an SDK command to forward. JS is the SDK's single
//! declarative constructor. A WASM module runs in the same fuel-limited VM
//! used for computations. Only these two evaluators can create a transaction.
use super::*;
#[path = "business_commands.rs"]
mod commands;
#[path = "business_mls.rs"]
mod mls;
#[path = "business_room.rs"]
mod room;
#[allow(unused_imports)]
pub(crate) use commands::protected;
#[cfg(test)]
#[path = "business_tests.rs"]
mod tests;

const BAD_POLICY: &str = "INVALID_LOCAL_POLICY";
const TTL: Duration = Duration::from_secs(90);
const MAX_ACTIVE: usize = 16;
const MAX_BODY: usize = 65536;
const MAX_INPUT: usize = 32768;

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.split('.').all(|part| {
            !matches!(part, "constructor" | "prototype")
                && part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}
fn valid_intent(p: &Value, v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        identifier(s)
            && !(s.contains('.')
                && matches!(
                    s.split('.').next(),
                    Some(
                        "app"
                            | "background"
                            | "capture"
                            | "clipboard"
                            | "compute"
                            | "content"
                            | "dream"
                            | "env"
                            | "location"
                            | "members"
                            | "net"
                            | "notifications"
                            | "records"
                            | "secure"
                    )
                ))
            && !p["actions"]
                .as_array()
                .is_some_and(|a| a.iter().any(|a| a["name"] == s))
    })
}
fn size(v: &Value) -> Result<usize> {
    Ok(serde_json::to_vec(v).map_err(|_| INVALID)?.len())
}
fn validate_template(v: &Value, depth: u8) -> bool {
    if depth > 12 {
        return false;
    }
    match v {
        Value::Null | Value::Bool(_) => true,
        Value::String(s) => s.encode_utf16().count() <= 2048,
        Value::Number(n) => n
            .as_i64()
            .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991),
        Value::Array(a) => a.len() <= 64 && a.iter().all(|x| validate_template(x, depth + 1)),
        Value::Object(o) if o.contains_key("$") => {
            o.len() == 1 && v["$"].as_str().is_some_and(|k| identifier(k))
        }
        Value::Object(o) => {
            o.len() <= 64
                && o.iter()
                    .all(|(k, x)| identifier(k) && validate_template(x, depth + 1))
        }
    }
}
fn expand(v: &Value, input: &Value, remaining: &mut usize) -> Result<Value> {
    if let Some(field) = v.get("$") {
        let k = field.as_str().ok_or(BAD_POLICY)?;
        let arg = input.get(k).ok_or("INVALID_INPUT")?;
        *remaining = remaining.checked_sub(size(arg)?).ok_or("INPUT_LIMIT")?;
        return Ok(arg.clone());
    }
    match v {
        Value::Array(a) => Ok(Value::Array(
            a.iter()
                .map(|x| expand(x, input, remaining))
                .collect::<Result<_>>()?,
        )),
        Value::Object(o) => Ok(Value::Object(
            o.iter()
                .map(|(k, x)| Ok((k.clone(), expand(x, input, remaining)?)))
                .collect::<Result<_>>()?,
        )),
        _ => Ok(v.clone()),
    }
}
fn valid_display(display: &Value) -> bool {
    display == "all"
        || display.as_array().is_some_and(|a| {
            let mut seen = BTreeSet::new();
            a.len() <= 32
                && a.iter()
                    .all(|s| s.as_str().is_some_and(|s| identifier(s) && seen.insert(s)))
        })
}
fn valid_js_route(p: &Value, r: &Value) -> bool {
    let Some(display) = r.get("display") else {
        return false;
    };
    let Some(op) = r["operation"].as_str() else {
        return false;
    };
    let args = &r["input"];
    let keys = [
        "intent",
        "operation",
        "source",
        "version",
        "input",
        "display",
    ];
    valid_intent(p, &r["intent"])
        && identifier(op)
        && r.as_object()
            .is_some_and(|o| o.keys().all(|s| keys.contains(&s.as_str())))
        && r.get("source")
            .is_none_or(|n| n.as_str().is_some_and(identifier))
        && r.get("version").is_none_or(|n| {
            n.as_u64()
                .is_some_and(|x| (1..=u32::MAX as u64).contains(&x))
        })
        && args.is_object()
        && validate_template(args, 0)
        && valid_display(display)
        && match op {
            "records.request" => {
                args["resource"].as_str().is_some_and(identifier)
                    && p["resources"].as_array().is_some_and(|a| {
                        a.iter()
                            .any(|v| v["id"] == args["resource"] && v["access"] == "owner")
                    })
                    && operation_name(&args["operation"]).is_some_and(identifier)
            }
            "clipboard.upload" => {
                args["resource"].as_str().is_some_and(identifier)
                    && matches!(args["format"].as_str(), Some("image" | "file"))
            }
            "capture.start" | "capture.process" | "capture.status" => {
                args["device"].as_str().is_some_and(identifier)
            }
            "net.request" | "net.open" | "net.status" => {
                args["service"].as_str().is_some_and(identifier)
            }
            "notifications.status" | "notifications.send" | "notifications.schedule" => {
                args["category"].as_str().is_some_and(identifier)
            }
            _ => true,
        }
}
fn operation_name(op: &Value) -> Option<&str> {
    if op.get("kind").is_some() && op.get("command").is_some() {
        return None;
    }
    op.get("kind").or_else(|| op.get("command"))?.as_str()
}
pub(crate) fn policy(p: &Value, id: &str, layer: &Value) -> Result<Vec<Value>> {
    if layer["role"] != "local"
        || layer["kind"] != "js"
        || layer["interface"] != 1
        || layer.get("intents").is_some()
        || layer["services"].as_array().is_some_and(|v| !v.is_empty())
        || p["actions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|a| a["layer"] == id))
    {
        return Err(BAD_POLICY);
    }
    let code = URL_SAFE_NO_PAD
        .decode(text(layer, "body")?)
        .map_err(|_| BAD_POLICY)?;
    if code.len() > MAX_BODY || layer["sha256"] != digest(&code) {
        return Err(BAD_POLICY);
    }
    let source = std::str::from_utf8(&code).map_err(|_| BAD_POLICY)?;
    let (begin, end) = include_str!("sdk/bin/local-policy.js.in")
        .trim()
        .split_once("__POLICY__")
        .ok_or(BAD_POLICY)?;
    let data = source
        .strip_prefix(begin)
        .and_then(|s| s.strip_suffix(end))
        .ok_or(BAD_POLICY)?;
    let body: Value = serde_json::from_str(data).map_err(|_| BAD_POLICY)?;
    let routes = body["routes"].as_array().ok_or(BAD_POLICY)?;
    let mut seen = BTreeSet::new();
    if body.as_object().is_none_or(|o| o.len() != 1)
        || body.to_string() != data
        || routes.is_empty()
        || routes.len() > 64
        || !routes.iter().all(|r| {
            valid_js_route(p, r) && seen.insert((r["source"].as_str(), r["intent"].as_str()))
        })
    {
        return Err(BAD_POLICY);
    }
    Ok(routes.clone())
}
fn valid_wasm_route(p: &Value, r: &Value) -> bool {
    r.as_object().is_some_and(|o|o.len()==5)
        && valid_intent(p,&r["intent"]) && r["operation"].as_str().is_some_and(identifier)
        && r["source"].as_str().is_some_and(identifier)
        && r["scope"].as_str().is_some_and(|s|s.is_empty()||identifier(s))
        && r["purpose"].as_str().is_some_and(|s|s==s.trim() && (4..=160).contains(&s.chars().count())
            && !s.chars().any(|c|c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')))
}
#[derive(Default)]
pub(super) struct Business {
    network_run: Option<String>,
    entries: BTreeMap<(String, String), (String, Value)>,
    active: BTreeMap<String, Transaction>,
    rooms: room::Registry,
}
struct Transaction {
    created: Instant,
    module: String,
    module_digest: String,
    source: String,
    channel: String,
    intent: Value,
    call: Value,
    display: Option<Value>,
    steps: BTreeMap<String, String>,
    mls: mls::Authority,
    room: room::Authority,
    task: Option<String>,
}
impl Business {
    pub(super) fn compile(p: &Value) -> Result<Self> {
        let layers = p["layers"].as_object().ok_or(INVALID)?;
        let mut out = Self::default();
        for (module, layer) in layers {
            if layer["role"] != "local" {
                if layer.get("intents").is_some() {
                    return Err(BAD_POLICY);
                }
                continue;
            }
            let routes = if layer["kind"] == "js" {
                policy(p, module, layer)?
            } else if let Some(rows) = layer.get("intents") {
                let rows = rows.as_array().ok_or(BAD_POLICY)?;
                if rows.len() > 64 || !rows.iter().all(|r| valid_wasm_route(p, r)) {
                    return Err(BAD_POLICY);
                }
                rows.clone()
            } else {
                continue;
            };
            for route in routes {
                let mut found = false;
                for (source, front) in layers {
                    if front["role"] != "frontend"
                        || !front["requires"][module].is_u64()
                        || front["requires"][module] != layer["interface"]
                        || route.get("source").is_some_and(|f| f != source)
                    {
                        continue;
                    }
                    let key = (source.clone(), text(&route, "intent")?.to_string());
                    if out.entries.len() >= 640
                        || out
                            .entries
                            .insert(key, (module.clone(), route.clone()))
                            .is_some()
                    {
                        return Err(BAD_POLICY);
                    }
                    found = true;
                }
                if !found {
                    return Err(BAD_POLICY);
                }
            }
        }
        Ok(out)
    }
    pub(super) fn clear(&mut self) {
        self.active.clear();
        self.rooms = room::Registry::default();
        self.network_run = None;
    }
    pub(super) fn cancel_task(&mut self, id: &str) {
        self.active.retain(|_, t| t.task.as_deref() != Some(id));
    }
    fn prune(&mut self) {
        self.active.retain(|_, t| t.created.elapsed() < TTL)
    }
}
#[allow(dead_code)]
pub(crate) fn validate(p: &Value) -> Result<()> {
    Business::compile(p).map(|_| ())
}

fn room_id(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        Uuid::parse_str(s).is_ok_and(|id| !id.is_nil() && id.to_string() == s)
    })
}
pub(super) fn secure_allowed(flags:&Value,name:&str,args:&Value)->bool {
    let has=|s:&str|includes(flags,s);
    let read=has("read");
    let send=has("send");
    let members=has("members");
    let media=has("media");
    match name {
        "mls.device"|"mls.summary"|"mls.ensureKeyPackages"|"mls.exportSnapshotKey"=>read||send,
        "mls.fetch"|"mls.decrypt"|"mls.syncCommits"|"mls.syncWelcomes"|
        "history.status"|"messages.read"|"messages.list"=>read,
        "history.requestRecovery"=>read && args.as_object().is_some_and(|o|o.is_empty()),
        "mls.post"|"mls.createGroup"|"mls.selfUpdate"|"mls.encrypt"|
        "messages.send"|"messages.retry"|"messages.retract"=>send,
        "messages.pending" => send && args.as_object().is_some_and(|o| o.len() == 1)
            && room_id(&args["ref"]),
        "messages.discard" => send && args.as_object().is_some_and(|o| o.len() == 2)
            && room_id(&args["ref"]) && room_id(&args["id"]),
        "mls.shareHistory"=>read&&send&&members,
        "mls.addMember"|"mls.removeMember"=>send&&members,
        "devices.status"|"devices.requestVerification"|"sessions.close"|"sessions.watch"=>read||send||media||members,
        "sessions.open"=>match args["access"].as_str(){Some("read")=>read,Some("send")=>send,_=>false},
        "members.self"|"members.invite"|"members.remove"=>members,
        "attachments.open"|"attachments.prepare"=>media,
        _=>false,
    }
}
fn declared(p: &Value, source: &str, module: &str, call: &Value) -> bool {
    let front = &p["layers"][source];
    let local = &p["layers"][module];
    let Some(op) = call["name"].as_str() else {
        return false;
    };
    let args = &call["input"];
    if !args.is_object()
        || call.as_object().is_none_or(|o| o.len() != 3)
        || front["role"] != "frontend"
        || local["role"] != "local"
        || !front["requires"][module].is_u64()
        || front["requires"][module] != local["interface"]
    {
        return false;
    }
    let any = |list: &str, f: &dyn Fn(&Value) -> bool| {
        p[list].as_array().is_some_and(|a| a.iter().any(f))
    };
    if let Some(a) = p["actions"].as_array().and_then(|a| {
        a.iter()
            .find(|a| a["name"] == op && a["version"] == call["version"])
    }) {
        let Some(id) = a["layer"].as_str() else {
            return false;
        };
        let target = &p["layers"][id];
        return target["role"] == "cloud"
            && local["requires"][id].is_u64()
            && local["requires"][id] == target["interface"]
            && includes(&front["allow"], op)
            && includes(&a["audience"], "ui")
            && matches(&a["input"], args);
    }
    if call["version"] != 1 {
        return false;
    }
    match op {
        "capture.status" | "capture.process" | "capture.start" => any("capture", &|r| {
            r["layer"] == source
                && r["device"] == args["device"]
                && (args["background"] != true || r["background"] == true)
                && (op != "capture.process" || r["processor"]["layer"] == module)
        }),
        "capture.stop" => any("capture", &|r| r["layer"] == source),
        "clipboard.read" | "clipboard.write" | "clipboard.status" | "clipboard.release" => {
            any("clipboard", &|r| r["layer"] == source)
        }
        "clipboard.upload" => {
            any("clipboard", &|r| {
                r["layer"] == source
                    && args["format"]
                        .as_str()
                        .is_some_and(|f| includes(&r["read"], f))
            }) && any("resources", &|r| {
                r["id"] == args["resource"]
                    && r["kind"] == "folder"
                    && r["location"] == "cloud"
                    && r["access"] == "owner"
                    && r["encrypted"] == false
            })
        }
        "location.once" | "location.watch" | "location.status" | "location.stop" => {
            any("location", &|r| r["layer"] == source)
        }
        "members.me" | "env.getLimits" | "content.request" => true,
        "members.list" | "members.pick" => any("members", &|r| r["layer"] == source),
        "dream.discover" | "dream.file" | "dream.invoke" => {
            front["imports"].as_array().is_some_and(|a| !a.is_empty())
        }
        "records.request" => {
            operation_name(&args["operation"]).is_some_and(identifier)
                && any("resources", &|r| {
                    r["access"] == "owner" && r["id"] == args["resource"]
                })
        }
        "net.request" | "net.status" | "net.read" | "net.write" | "net.close" => {
            any("connections", &|r| {
                includes(&r["layers"], source) && args.get("service").is_none_or(|v| v == &r["id"])
            })
        }
        "notifications.status"
        | "notifications.send"
        | "notifications.schedule"
        | "notifications.cancel"
        | "notifications.listScheduled" => any("notifications", &|r| {
            includes(&r["layers"], source) && args.get("category").is_none_or(|v| v == &r["id"])
        }),
        "background.start"
        | "background.stop"
        | "background.lifecycle"
        | "background.status"
        | "background.limits" => any("background", &|r| {
            r["source"] == source
                && r["module"] == module
                && args.get("module").is_none_or(|v| v == module)
        }),
        op if op.starts_with("secure.") => {
            secure_allowed(&local["secure"],&op["secure.".len()..],args)
        }
        _ => false,
    }
}
fn scope_for<'a>(op: &str, input: &'a Value) -> &'a str {
    let field = match op.split('.').next() {
        Some("records") => "resource",
        Some("capture") => "device",
        Some("net") => "service",
        Some("notifications") => "category",
        Some("clipboard") => "format",
        Some("location") => "mode",
        Some("background") => "module",
        _ => return "",
    };
    input[field].as_str().unwrap_or("")
}
impl Running {
    pub(super) fn execute_business(&self, module: &str, payload: &Value) -> Result<Value> {
        let start = Instant::now();
        self.check_step(payload, false)?;
        let (reply, _) = self
            .modules
            .get(module)
            .ok_or(DENIED)?
            .machine
            .run(Some(payload))?;
        self.check_result(&reply, start)?;
        if !self.is_live() {
            return Err(CLOSED);
        }
        Ok(reply)
    }
    fn register_business(
        &mut self,
        module: String,
        intent: Value,
        call: Value,
        display: Option<Value>,
        task: Option<String>,
    ) -> Result<String> {
        self.business.prune();
        if self.business.active.len() >= MAX_ACTIVE {
            return Err("BUSY");
        }
        if !self.is_live()
            || self.selected.is_empty()
            || size(&call)? > MAX_BODY
            || !declared(&self.package, &self.selected, &module, &call)
        {
            return Err("MODULE_UNDECLARED");
        }
        let ticket = key();
        let module_digest = text(&self.package["layers"][&module], "sha256")?.to_owned();
        self.business.active.insert(
            ticket.clone(),
            Transaction {
                created: Instant::now(),
                module,
                module_digest,
                source: self.selected.clone(),
                channel: self.channel.clone(),
                intent,
                call,
                display,
                steps: BTreeMap::new(),
                mls: mls::Authority::default(),
                room: room::Authority::default(),
                task,
            },
        );
        Ok(ticket)
    }
    pub(super) fn register_service(
        &mut self,
        module: String,
        task: &str,
        call: Value,
    ) -> Result<String> {
        self.register_business(module, Value::Null, call, None, Some(task.to_owned()))
    }
    pub(super) fn dispatch_business(&mut self, v: &Value) -> Result<Value> {
        let id = Uuid::parse_str(text(v, "request")?).map_err(|_| "INVALID_INPUT")?;
        if self.completed.len() >= 8192 {
            return Err("REATTACH_REQUIRED");
        }
        if !self.completed.insert(id) {
            return Err("REPLAY");
        }
        let intent = &v["intent"];
        if intent["version"] != 1
            || !intent["input"].is_object()
            || intent.as_object().is_none_or(|v| v.len() != 3)
            || size(intent)? > MAX_INPUT
        {
            return Err("INVALID_INPUT");
        }
        let name = text(intent, "name")?;
        let (module, route) = self
            .business
            .entries
            .get(&(self.selected.clone(), name.to_string()))
            .cloned()
            .ok_or("LOCAL_BACKEND_REQUIRED")?;
        self.charge(&json!({"name":name,"maxCalls":180}), Instant::now())?;
        let op = text(&route, "operation")?;
        let continuous = matches!(op, "location.watch" | "capture.start");
        let mut events = None;
        let call = if let Some(input) = route.get("input") {
            if continuous {
                events = Some(route["display"].clone());
            }
            let mut remaining = MAX_BODY;
            let args = expand(input, &intent["input"], &mut remaining)?;
            json!({"name":op,"version":route.get("version").and_then(Value::as_u64).unwrap_or(1),"input":args})
        } else {
            let result = self.execute_business(
                &module,
                &json!({"phase":"dispatch","source":self.selected,"intent":intent}),
            )?;
            let call = &result["call"];
            if continuous {
                let projection = result
                    .get("events")
                    .filter(|v| valid_display(v))
                    .ok_or(DENIED)?;
                events = Some(projection.clone());
            }
            if result
                .as_object()
                .is_none_or(|o| o.len() != 1 + usize::from(continuous))
                || call["name"] != op
                || route["scope"] != scope_for(op, &call["input"])
            {
                return Err(DENIED);
            }
            call.clone()
        };
        let ticket = self.register_business(
            module.clone(),
            intent.clone(),
            call.clone(),
            route.get("display").cloned(),
            None,
        )?;
        let mut issued = json!({"module":module,"ticket":ticket,"call":call});
        if let Some(events) = events {
            issued["events"] = events;
        }
        Ok(issued)
    }
    fn verify(&self, t: &Transaction) -> Result<()> {
        if !self.is_live()
            || self.selected != t.source
            || self.channel != t.channel
            || self.checked.elapsed() >= TTL
            || t.created.elapsed() >= TTL
            || self.package["layers"][&t.module]["sha256"] != t.module_digest
            || t.task
                .as_deref()
                .is_some_and(|id| !self.tasks.approved_service(id))
            || !declared(&self.package, &t.source, &t.module, &t.call)
        {
            return Err(CLOSED);
        }
        Ok(())
    }
    pub(super) fn check_room_service(&self, id: &str, call: &Value, value: &Value) -> Result<()> {
        if !call["name"].as_str().is_some_and(|name| name.starts_with("secure.")) {
            return Ok(());
        }
        let mut services = self.business.active.values().filter(|t| t.task.as_deref() == Some(id));
        let t = services.next().ok_or(DENIED)?;
        if services.next().is_some() || t.call != *call {
            return Err(DENIED);
        }
        self.verify(t)?;
        t.room.presentation(&self.business.rooms, &t.module, call, value)
    }
    pub(super) fn present_business(&mut self, v: &Value) -> Result<Value> {
        let t = self
            .business
            .active
            .remove(text(v, "ticket")?)
            .ok_or(DENIED)?;
        self.verify(&t)?;
        if t.task.is_some() {
            return Err(DENIED);
        }
        if v["method"] == "cancel" {
            return Ok(json!({"cancelled":true}));
        }
        let value = v.get("value").ok_or("INVALID_OUTPUT")?;
        if size(value)? > MAX_BODY {
            return Err("RESULT_LIMIT");
        }
        t.room.presentation(&self.business.rooms, &t.module, &t.call, value)?;
        let result=match t.display {
            Some(Value::String(mode)) if mode=="all"=>json!({"value":value}),
            Some(display)=>{
                let mut out=json!({});
                for (field,data) in value.as_object().ok_or("INVALID_OUTPUT")?{
                    if field=="error" || includes(&display,field){out[field]=data.clone()}
                }
                json!({"value":out})
            },
            None=>self.execute_business(&t.module,&json!({"phase":"present","source":t.source,"intent":t.intent,"call":t.call,"value":value}))?,
        };
        if result
            .as_object()
            .is_none_or(|o| o.len() != 1 || !o.contains_key("value"))
        {
            return Err("INVALID_OUTPUT");
        }
        Ok(result)
    }
}

/// Host tests use the real interpreter, attachment and transaction table.
/// Nothing in a production build can issue a ticket from an HTTP argument.
#[cfg(test)]
pub(crate) async fn test_business(
    runs: &Sessions,
    identity: &Value,
    operation: &str,
    input: Value,
) -> Result<Value> {
    let mut v = identity.clone();
    if v.get("hostSdkVersion").is_none() {
        v["hostSdkVersion"] = json!("0.5.1")
    }
    if v.get("version").is_none() {
        v["version"] = json!("0.1.0")
    }
    let policy = json!({"routes":[{"intent":"sample.business","operation":operation,"input":input,"display":"all"}]});
    let code = include_str!("sdk/bin/local-policy.js.in")
        .trim()
        .replace("__POLICY__", &policy.to_string());
    let sha = digest(code.as_bytes());
    let mut pkg = json!({"sdk":5,"version":v["version"],"actions":[],"requirements":{},
        "layers":{"main":{"role":"frontend","kind":"js","requires":{"bridge":1}},
            "bridge":{"role":"local","kind":"js","interface":1,"requires":{},
                "body":URL_SAFE_NO_PAD.encode(code),"sha256":sha}},
        "capture":[{"layer":"main","device":input["device"],"background":true}],
        "location":[{"layer":"main","modes":["once","watch"]}],
        "clipboard":[{"layer":"main","read":["text","rich"],"write":["text","rich"]}],
        "notifications":[{"layers":["main"],"id":"timer"},{"layers":["main"],"id":"bills"}],
        "resources":[]});
    if operation == "records.request" {
        pkg["resources"] = json!([{"id":input["resource"],"access":"owner","location":"cloud","kind":"database","encrypted":false}]);
    }
    let mut reply = json!({"epoch":v["epoch"],"result":pkg});
    runs.accepted("open", &v, &mut reply).await?;
    v["session"] = reply["local"]["session"].clone();
    v["owner"] = reply["local"]["owner"].clone();
    v["method"] = json!("attach");
    v["frontend"] = json!("main");
    v["channel"] = runs.call(v.clone()).await?["channel"].clone();
    v["method"] = json!("dispatch");
    v["intent"] = json!({"name":"sample.business","version":1,"input":{}});
    v["request"] = json!(key());
    let mut out = runs.call(v.clone()).await?;
    out["session"] = v["session"].clone();
    out["channel"] = v["channel"].clone();
    out["moduleDigest"] = json!(sha);
    Ok(out)
}
