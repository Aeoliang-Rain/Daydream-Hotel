//! Runtime grants for a single authenticated native connection. The transport
//! credential is returned once to the requesting tool. The account UI gets a
//! public pairing code and must separately authorize every scope.
use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use uuid::Uuid;

mod ledger;
mod review;
pub(super) mod login;
#[cfg(windows)]
pub(crate) mod media;
#[cfg(windows)]
pub(crate) mod background;
mod microphone;
mod object;
#[cfg(windows)]
pub(super) mod studio;
type Fault = (StatusCode, Json<Value>);
fn denied() -> Fault {
    fail(StatusCode::FORBIDDEN, "AUTOMATION_DENIED")
}
fn stale() -> Fault {
    fail(StatusCode::CONFLICT, "AUTOMATION_EXPIRED")
}
fn busy() -> Fault {
    fail(StatusCode::TOO_MANY_REQUESTS, "AUTOMATION_LIMIT")
}
fn id() -> String {
    Uuid::new_v4().to_string()
}
fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn hash(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
}
fn text<'a>(v: &'a Value, name: &str) -> Outcome<&'a str> {
    v[name]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .ok_or_else(bad)
}
fn uuid(v: &Value, field: &str) -> Outcome<String> {
    text(v, field)?
        .parse::<Uuid>()
        .map(|v| v.to_string())
        .map_err(|_| bad())
}

#[derive(Default)]
pub(super) struct Hub {
    #[cfg(test)]
    test_confirmation: Option<Arc<AtomicBool>>,
    #[cfg(windows)]
    pub(crate) deck: media::Deck,
    #[cfg(windows)]
    pub(crate) jobs: background::Jobs,
    login: login::Login,
    tools: BTreeMap<String, Tool>,
    store: Option<ledger::Store>,
    ledger_io: Arc<tokio::sync::Mutex<()>>,
    storage_error: bool,
    receipts: VecDeque<ledger::Receipt>,
    pending_reads: BTreeMap<String, object::Pending>,
    session_reads: std::collections::BTreeSet<String>,
    views: VecDeque<Task>,
    history: VecDeque<Value>,
    last_pair: Option<Instant>,
    views_paused: bool,
    detached: bool,
    view_generation: Arc<()>,
}
impl Hub {
    #[cfg(windows)]
    pub(super) fn jobs_keys(&self) -> Vec<String> {
        self.jobs.keys()
    }
}
struct Tool {
    key: String,
    label: String,
    until: Instant,
    grant: Option<Grant>,
}
#[derive(Clone, serde::Deserialize, serde::Serialize)]
struct Scope {
    binding: Value,
    actions: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    object: Option<Value>,
    views: Vec<String>,
}
struct Grant {
    scope: Scope,
    live: Arc<AtomicBool>,
    paused: bool,
    frequency: usize,
    times: VecDeque<Instant>,
    once: bool,
    expires: Option<u64>,
    seen: BTreeMap<String, String>,
    inflight: Option<String>,
}
impl Drop for Grant {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
    }
}
struct Task {
    request: String,
    grant: String,
    id: String,
    job: Value,
    expires: Instant,
    leased: bool,
    tx: oneshot::Sender<Value>,
}
struct Action {
    key: String,
    name: String,
    args: Value,
    request: String,
    caller: String,
    account: String,
    scope: Scope,
    lease: Arc<AtomicBool>,
    view_generation: Arc<()>,
    until: Instant,
}
impl Action {
    fn using_choice(&self, c: &Connection) -> bool {
        if c.automation.proof(&self.key).is_none() {
            return false;
        }
        match self.name.as_str() {
            "object" if self.args["cloud"] == true => c.visit.is_some(),
            "object" => c.choices.allows_private(),
            microphone::KIND => c
                .choices
                .allows_local_permission(crate::login_policy::LoginPermission::ForegroundMicrophone),
            _ => false,
        }
    }
}
fn capability(kind: &str) -> Outcome<&'static str> {
    Ok(match kind {
        "open" => "automationOpen",
        "read" | "object" => "automationRead",
        "control" | microphone::KIND => "automationControl",
        "visual" => "automationVisual",
        "point" => "automationPoint",
        "invoke" => "automationAction",
        _ => return Err(denied()),
    })
}
impl Hub {
    fn expire(&mut self) {
        let now = Instant::now();
        let wall = seconds();
        self.tools.retain(|_, t| {
            now < t.until
                && t.grant
                    .as_ref()
                    .and_then(|g| g.expires)
                    .is_none_or(|when| wall < when)
        });
        self.pending_reads
            .retain(|k, p| p.until > now && !p.start.is_closed() && self.tools.contains_key(k));
        self.session_reads.retain(|k| self.tools.contains_key(k));
        self.views
            .retain(|v| v.expires > now && !v.tx.is_closed() && self.tools.contains_key(&v.grant));
    }
    fn pair(&mut self, v: &Value) -> Outcome<Value> {
        self.expire();
        let label = text(v, "caller")?.trim();
        if label.is_empty()
            || label.len() > 56
            || !label
                .chars()
                .all(|c| c.is_alphanumeric() || " ._-".contains(c))
        {
            return Err(bad());
        }
        if self.tools.len() >= 24
            || self.tools.values().filter(|t| t.grant.is_none()).count() >= 4
            || self
                .last_pair
                .is_some_and(|p| p.elapsed() < Duration::from_secs(2))
        {
            return Err(busy());
        }
        self.last_pair = Some(Instant::now());
        let mut nonce = [0u8; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| upstream())?;
        let secret = format!("dhr1_{}", URL_SAFE_NO_PAD.encode(nonce));
        let code = id();
        self.tools.insert(
            code.clone(),
            Tool {
                key: hash(secret.as_bytes()),
                label: label.to_owned(),
                until: Instant::now() + Duration::from_secs(180),
                grant: None,
            },
        );
        Ok(json!({"credential":secret,"pairing":code,"expiresIn":180}))
    }
    fn identity(&mut self, h: &HeaderMap) -> Outcome<String> {
        self.expire();
        let key = ledger::verifier(h)?;
        self.tools
            .iter()
            .find(|(_, t)| bool::from(key.as_bytes().ct_eq(t.key.as_bytes())))
            .map(|(k, _)| k.clone())
            .ok_or_else(denied)
    }
    fn log(&mut self, grant: &str, operation: &str, state: &str) {
        if self.history.len() >= 100 {
            self.history.pop_front();
        }
        self.history
            .push_back(json!({"at":seconds(),"grant":grant,"operation":operation,"state":state}));
    }
    fn status(&mut self) -> Value {
        self.expire();
        let tools:Vec<_>=self.tools.iter().map(|(k,t)|{
            let mut out=json!({"id":k,"caller":t.label,"expiresIn":t.until.saturating_duration_since(Instant::now()).as_secs()});
            if let Some(g)=&t.grant{
                let used=g.times.iter().filter(|a|a.elapsed().as_secs()<60).count();
                out["approval"]=json!({"dream":g.scope.binding["dream"],"digest":g.scope.binding["digest"],"paused":g.paused,
                    "once":g.once,"persistent":g.expires.is_some(),"perMinute":g.frequency,"remaining":g.frequency.saturating_sub(used),
                    "views":g.scope.views,"actions":g.scope.actions.keys().collect::<Vec<_>>(),"active":g.inflight});
            }
            if let Some(obj)=t.grant.as_ref().and_then(|g|g.scope.object.as_ref()){
                out["approval"]["object"]=obj["selection"].clone();
                if let Some(p)=self.pending_reads.get(k){out["pendingRead"]=json!(p.id)}
            }
            if self.proof(k).is_some(){out["selectedAtLogin"]=json!(true)}
            out
        }).collect();
        json!({"tools":tools,"history":self.history,"viewsPaused":self.views_paused,"persistent":self.store.is_some()&&!self.storage_error,"storageError":self.storage_error})
    }
    #[cfg(windows)]
    pub(super) fn start_views(&mut self) {
        self.detached = false;
    }
    #[cfg(windows)]
    pub(super) fn end_views(&mut self) {
        self.detached = true;
        self.deck.hide();
        let paused = self.views_paused;
        self.set_views_paused(true);
        self.views_paused = paused;
    }
    fn set_views_paused(&mut self, paused: bool) -> Value {
        if paused {
            self.views.clear();
            self.view_generation = Arc::new(());
        }
        self.views_paused = paused;
        json!({"ok":true})
    }
    fn view_valid(&self, a: &Action) -> bool {
        matches!(a.name.as_str(), "invoke" | "object")
            || (!self.views_paused && Arc::ptr_eq(&self.view_generation, &a.view_generation))
    }
    pub(super) fn withdraw(&mut self, app: &str) -> Outcome<()> {
        self.expire();
        let keys: Vec<_> = self.tools.iter().filter_map(|(key, tool)| {
            let grant = tool.grant.as_ref()?;
            (grant.scope.binding["dream"] == app).then(|| key.clone())
        }).collect();
        let mut result = Ok(());
        for key in keys {
            result = result.and(self.restrict(&key, "revoke").map(drop));
        }
        result
    }
    fn restrict_in_memory(&mut self, key: &str, operation: &str) -> Outcome<(Value, Option<Arc<tokio::sync::Mutex<()>>>)> {
        self.expire();
        let persistent = self.durable(key);
        if operation == "revoke" {
            self.tools.remove(key).ok_or_else(stale)?;
        } else {
            let g = self
                .tools
                .get_mut(key)
                .and_then(|t| t.grant.as_mut())
                .ok_or_else(denied)?;
            if !matches!(operation, "pause" | "cancel" | "resume") {
                return Err(bad());
            }
            if operation == "resume" && !g.paused {
                return Err(bad());
            }
            g.live.store(false, Ordering::Release);
            g.paused = operation == "pause" || (operation == "cancel" && g.paused);
            g.live = Arc::new(AtomicBool::new(!g.paused));
            if g.once
                && let Some(request) = g.inflight.clone()
            {
                self.remember(key, &request, "unknown");
                self.tools.remove(key);
            }
        }
        self.pending_reads.remove(key);
        self.session_reads.remove(key);
        self.views.retain(|v| v.grant != key);
        let io = persistent.then(|| self.ledger_io.clone());
        self.log(key, operation, "ok");
        Ok((json!({"ok":true}), io))
    }
    fn restrict(&mut self, key: &str, operation: &str) -> Outcome<Value> {
        let (out, io) = self.restrict_in_memory(key, operation)?;
        if io.is_some() {
            self.sync()?;
        }
        Ok(out)
    }
}

/// Verify locally generated package metadata against the authenticated hotel.
/// The editor and tool cannot choose the policy capability or an upstream URL.
fn probe(
    c: &Connection,
    binding: &Value,
    cap: &str,
    name: Option<&Value>,
) -> Outcome<reqwest::RequestBuilder> {
    if c.disconnected {
        return Err(denied());
    }
    let cookie = c.session.as_ref().ok_or_else(signed_out)?;
    let mut q = binding.clone();
    q["validationOnly"] = json!(true);
    if !cap.is_empty() {
        q["delegationProbe"] = json!({"cap":cap});
        if let Some(a) = name {
            q["delegationProbe"]["name"] = a["name"].clone();
            q["delegationProbe"]["version"] = a["version"].clone();
        }
    }
    probe_request(c, cookie, &q)
}
async fn verify_at_hotel(request: reqwest::RequestBuilder, cap: &str) -> Outcome<Value> {
    let r = request
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|_| upstream())?;
    if !r.status().is_success() {
        return Err(denied());
    }
    let json = parse(r).await?;
    if !matches!(json["state"].as_str(), Some("CURRENT" | "UPDATE_AVAILABLE"))
        || (!cap.is_empty() && (json["result"]["cap"] != cap || json["result"]["allowed"] != true))
        || !json["epoch"].is_i64()
    {
        return Err(denied());
    }
    Ok(json)
}
fn controls<'a>(
    s: &Local,
    h: &HeaderMap,
    c: &'a mut Option<Connection>,
) -> Outcome<&'a mut Connection> {
    check(s, h)?;
    let c = c
        .as_mut()
        .filter(|v| v.session.is_some() && s.product == "traveler")
        .ok_or_else(signed_out)?;
    c.binding.verify(h)?;
    c.automation.expire();
    Ok(c)
}
fn account(c: &Connection) -> Outcome<&str> {
    c.binding.owner.as_deref().ok_or_else(signed_out)
}
fn manifest(d: &Value) -> Outcome<Value> {
    Ok(
        json!({"dream":uuid(d,"dream")?,"digest":text(d,"digest")?,"version":text(d,"version")?,
        "sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":"0.5.1"}),
    )
}
fn safe_contract(action: &Value) -> bool {
    ["input", "output"].into_iter().all(|field| {
        action[field].as_object().is_some_and(|spec| {
            spec.len() <= 16
                && spec.keys().all(|name| {
                    let key = name.to_ascii_lowercase().replace(['-', '_'], "");
                    ![
                        "token",
                        "password",
                        "credential",
                        "secret",
                        "authorization",
                        "passphrase",
                        "privatekey",
                        "session",
                        "cookie",
                        "apikey",
                    ]
                    .iter()
                    .any(|s| key.contains(s))
                })
        })
    })
}
fn permitted_actions(c: &Connection, binding: &Value) -> Vec<Value> {
    c.runs
        .exposed(binding["dream"].as_str().unwrap_or_default(), "ai")
        .ok()
        .filter(|row| {
            row["digest"] == binding["digest"]
                && row["epoch"] == binding["epoch"]
                && row["version"] == binding["version"]
        })
        .and_then(|row| {
            row["actions"]
                .as_array()
                .map(|a| a.iter().filter(|a| safe_contract(a)).cloned().collect())
        })
        .unwrap_or_default()
}
fn action_map(c: &Connection, binding: &Value, items: &Value) -> Outcome<BTreeMap<String, Value>> {
    let current = permitted_actions(c, binding);
    let mut result = BTreeMap::new();
    for item in items.as_array().filter(|v| v.len() <= 16).ok_or_else(bad)? {
        let name = text(item, "name")?;
        let action = current
            .iter()
            .find(|v| v["name"] == name && v["version"] == item["version"])
            .ok_or_else(denied)?;
        // A concrete input must be authorized. There is no wildcard for
        // contacts, file identifiers, operation arguments or object selectors.
        if !device_runtime::matches(&action["input"], &item["input"])
            || item["input"].to_string().len() > 4096
            || result.contains_key(name)
        {
            return Err(bad());
        }
        let mut value = action.clone();
        value["boundInput"] = item["input"].clone();
        result.insert(name.to_owned(), value);
    }
    Ok(result)
}
fn view_list(v: &Value) -> Outcome<Vec<String>> {
    let mut scopes = vec![];
    for row in v.as_array().filter(|v| v.len() <= 6).ok_or_else(bad)? {
        let item = row.as_str().ok_or_else(bad)?;
        capability(item)?;
        if matches!(item, "invoke" | "object") || scopes.iter().any(|k| k == item) {
            return Err(bad());
        }
        scopes.push(item.to_owned());
    }
    for (action, prerequisite) in [("control", "read"), ("point", "visual")] {
        if scopes.iter().any(|k| k == action) && !scopes.iter().any(|k| k == prerequisite) {
            return Err(bad());
        }
    }
    Ok(scopes)
}
async fn allow(s: &Shared, h: &HeaderMap, d: &Value, inspect: bool) -> Outcome<Value> {
    let mut binding = manifest(d)?;
    let (context, check) = {
        let mut lock = s.connection.lock().await;
        let c = controls(s, h, &mut lock)?;
        (c.binding.generation.clone(), probe(c, &binding, "", None)?)
    };
    let response = verify_at_hotel(check, "").await?;
    binding["epoch"] = response["epoch"].clone();
    let (scope, checks, review) = {
        let mut lock = s.connection.lock().await;
        let c = controls(s, h, &mut lock)?;
        if c.binding.generation != context {
            return Err(stale());
        }
        if inspect {
            return Ok(
                json!({"epoch":binding["epoch"],"actions":permitted_actions(c,&binding),"resources":object::sources(c,&binding)["resources"],"microphone":microphone::source(c,&binding)["purpose"]}),
            );
        }
        if d["epoch"] != binding["epoch"] {
            return Err(stale());
        }
        let views = view_list(&d["views"])?;
        let actions = action_map(c, &binding, &d["actions"])?;
        let object = object::scope(c, &binding, d)?;
        if object.is_some()
            && (!views.is_empty() || !actions.is_empty() || d["duration"] == "persistent")
        {
            return Err(denied());
        }
        if object.is_none() && views.is_empty() && actions.is_empty() {
            return Err(bad());
        }
        let mut checks = vec![];
        if object.is_some() {
            checks.push((
                "automationRead",
                probe(c, &binding, "automationRead", None)?,
            ));
        }
        for v in &views {
            let cap = capability(v)?;
            checks.push((cap, probe(c, &binding, cap, None)?));
        }
        for action in actions.values() {
            checks.push((
                "automationAction",
                probe(c, &binding, "automationAction", Some(action))?,
            ));
        }
        let scope = Scope { object, binding, actions, views };
        let review = review::proposal(c, d, &scope)?;
        (scope, checks, review)
    };
    review.confirm().await?;
    for (cap, request) in checks {
        if verify_at_hotel(request, cap).await?["epoch"] != scope.binding["epoch"] {
            return Err(stale());
        }
    }
    let (out, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = controls(s, h, &mut lock)?;
        if c.binding.generation != context {
            return Err(stale());
        }
        if review::proposal(c, d, &scope)? != review {
            return Err(stale());
        }
        let (out, persistent_key_io) = c.automation.approve_in_memory(d, scope)?;
        (
            out,
            persistent_key_io.map(|(k, io)| (c.session_gen, k, io)),
        )
    };
    if let Some((session_gen, key, io)) = sync_plan
        && let Err(e) = ledger::sync_ledger(s, session_gen, io).await
    {
        let mut lock = s.connection.lock().await;
        if let Some(c) = lock.as_mut().filter(|c| c.session_gen == session_gen) {
            c.automation.tools.remove(&key);
        }
        return Err(e);
    }
    Ok(out)
}
impl Hub {
    fn approve_in_memory(
        &mut self,
        d: &Value,
        scope: Scope,
    ) -> Outcome<(Value, Option<(String, Arc<tokio::sync::Mutex<()>>)>)> {
        self.expire();
        let key = uuid(d, "id")?;
        if scope.views.iter().any(|v| v == microphone::KIND)
            && (d["duration"] != "once"
                || scope.views.len() != 1
                || !scope.actions.is_empty()
                || scope.object.is_some())
        {
            return Err(denied());
        }
        let persistent = d["duration"] == "persistent";
        if persistent
            && (self.store.is_none()
                || self.storage_error
                || self.tools.keys().filter(|k| self.durable(k)).count() >= 2)
        {
            return Err(fail(StatusCode::CONFLICT, "PERSISTENT_GRANT_UNAVAILABLE"));
        }
        let t = self
            .tools
            .get_mut(&key)
            .filter(|t| t.grant.is_none())
            .ok_or_else(stale)?;
        let frequency = d["perMinute"]
            .as_u64()
            .filter(|n| (1..=60).contains(n))
            .ok_or_else(bad)? as usize;
        let (once, life) = match d["duration"].as_str() {
            Some("once") => (true, 600),
            Some("timed") => (
                false,
                d["seconds"]
                    .as_u64()
                    .filter(|s| (1..=86400).contains(s))
                    .ok_or_else(bad)?,
            ),
            Some("session" | "persistent") => (false, 365 * 86400),
            _ => return Err(bad()),
        };
        if (once
            && scope
                .views
                .iter()
                .any(|k| matches!(k.as_str(), "point" | "control")))
            || (!once && scope.actions.values().any(|a| a["sideEffect"] == "write"))
        {
            return Err(denied());
        }
        t.until = Instant::now() + Duration::from_secs(life);
        t.grant = Some(Grant {
            scope,
            live: Arc::new(AtomicBool::new(true)),
            paused: false,
            frequency,
            times: VecDeque::new(),
            once,
            expires: persistent.then(|| seconds() + life),
            seen: BTreeMap::new(),
            inflight: None,
        });
        let sync_io = persistent.then(|| (key.clone(), self.ledger_io.clone()));
        self.log(&key, "authorize", "ok");
        Ok((json!({"ok":true}), sync_io))
    }
    #[cfg(test)]
    fn approve(&mut self, d: &Value, scope: Scope) -> Outcome<Value> {
        let (out, sync_io) = self.approve_in_memory(d, scope)?;
        if let Some((key, _)) = sync_io
            && let Err(e) = self.sync()
        {
            self.tools.remove(&key);
            return Err(e);
        }
        Ok(out)
    }
    fn grant(&self, key: &str) -> Outcome<(&Tool, &Grant)> {
        let t = self
            .tools
            .get(key)
            .filter(|x| x.until > Instant::now())
            .ok_or_else(denied)?;
        let g = t
            .grant
            .as_ref()
            .filter(|g| !g.paused && g.live.load(Ordering::Acquire))
            .ok_or_else(denied)?;
        Ok((t, g))
    }
    fn prepare_in_memory(
        &mut self,
        key: &str,
        d: &Value,
        user: String,
    ) -> Outcome<(Action, Option<Arc<tokio::sync::Mutex<()>>>)> {
        let request = uuid(d, "request")?;
        let t = self
            .tools
            .get_mut(key)
            .filter(|t| t.until > Instant::now())
            .ok_or_else(denied)?;
        let g = t.grant.as_mut().filter(|g| !g.paused).ok_or_else(denied)?;
        let name = text(d, "kind")?.to_owned();
        let args = d["input"].clone();
        if !args.is_object()
            || args.to_string().len() > 16384
            || d["dream"] != g.scope.binding["dream"]
        {
            return Err(denied());
        }
        if name == "object" {
            let grant = g.scope.object.as_ref().ok_or_else(denied)?;
            if grant["selection"] != args {
                return Err(denied());
            }
        } else if name == "invoke" {
            let allowed = g.scope.actions.get(text(d, "name")?).ok_or_else(denied)?;
            if d["version"] != allowed["version"] || args != allowed["boundInput"] {
                return Err(denied());
            }
        } else if !g.scope.views.contains(&name) || (name == microphone::KIND && args != json!({}))
        {
            return Err(denied());
        }
        if !matches!(name.as_str(), "invoke" | "object") && self.detached {
            return Err(fail(StatusCode::CONFLICT, "FOREGROUND_REQUIRED"));
        }
        if !matches!(name.as_str(), "invoke" | "object") && self.views_paused {
            return Err(fail(StatusCode::FORBIDDEN, "AUTOMATION_VIEWS_PAUSED"));
        }
        if g.inflight.is_some() {
            return Err(busy());
        }
        if g.seen.contains_key(&request) {
            return Err(fail(StatusCode::CONFLICT, "REQUEST_ALREADY_USED"));
        }
        g.times.retain(|t| t.elapsed() < Duration::from_secs(60));
        if g.times.len() >= g.frequency
            || g.seen.len() >= if g.expires.is_some() { 4096 } else { 8192 }
        {
            return Err(busy());
        }
        g.times.push_back(Instant::now());
        g.seen.insert(request.clone(), "pending".into());
        g.inflight = Some(request.clone());
        let action = Action {
            key: key.into(),
            name,
            args,
            request,
            caller: t.label.clone(),
            account: user,
            scope: g.scope.clone(),
            lease: g.live.clone(),
            view_generation: self.view_generation.clone(),
            until: t.until.min(
                Instant::now()
                    + Duration::from_secs(if g.scope.object.is_some() { 120 } else { 30 }),
            ),
        };
        let io = self.durable(key).then(|| self.ledger_io.clone());
        Ok((action, io))
    }
    #[cfg(test)]
    fn prepare(&mut self, key: &str, d: &Value, user: String) -> Outcome<Action> {
        let (action, io) = self.prepare_in_memory(key, d, user)?;
        if io.is_some()
            && let Err(e) = self.sync()
        {
            if let Some(g) = self.tools.get_mut(key).and_then(|t| t.grant.as_mut()) {
                g.inflight = None;
                g.seen.insert(action.request.clone(), "interrupted".into());
            }
            return Err(e);
        }
        Ok(action)
    }
    fn finish_in_memory(
        &mut self,
        a: &Action,
        success: bool,
    ) -> Outcome<(bool, Option<Arc<tokio::sync::Mutex<()>>>)> {
        self.pending_reads.remove(&a.key);
        let valid =
            self.view_valid(a) && a.until > Instant::now() && a.lease.load(Ordering::Acquire);
        let t = self.tools.get_mut(&a.key).ok_or_else(stale)?;
        let grant = t
            .grant
            .as_mut()
            .filter(|g| g.inflight.as_ref() == Some(&a.request))
            .ok_or_else(stale)?;
        grant.inflight = None;
        let status = if valid && success {
            "completed"
        } else if !valid || Instant::now() >= a.until {
            "unknown"
        } else {
            "interrupted"
        };
        grant.seen.insert(a.request.clone(), status.to_owned());
        let io = if grant.once {
            self.remember(&a.key, &a.request, status);
            self.tools.remove(&a.key);
            None
        } else if self.durable(&a.key) {
            Some(self.ledger_io.clone())
        } else {
            None
        };
        self.log(&a.key, &a.name, status);
        Ok((valid, io))
    }
    #[cfg(test)]
    fn finish(&mut self, a: &Action, success: bool) -> Outcome<()> {
        let (valid, io) = self.finish_in_memory(a, success)?;
        if io.is_some() {
            self.sync()?;
        }
        valid.then_some(()).ok_or_else(stale)
    }
}

impl Hub {
    fn views(&mut self, d: &Value) -> Outcome<Value> {
        self.expire();
        let op = text(d, "op")?;
        if op == "takeView" {
            if let Some(task) = self.views.iter_mut().find(|item| !item.leased) {
                task.leased = true;
                return Ok(json!({"task":task.job}));
            }
            return Ok(json!({}));
        }
        let task = uuid(d, "id")?;
        let i = self
            .views
            .iter()
            .position(|v| v.id == task && v.leased)
            .ok_or_else(stale)?;
        let (_, g) = self.grant(&self.views[i].grant)?;
        if g.inflight.as_ref() != Some(&self.views[i].request) {
            return Err(stale());
        }
        if op == "validateView" {
            return Ok(json!({"valid":true}));
        }
        let out = &d["value"];
        if self.views[i].job["kind"] == microphone::KIND
            && d["status"] == "ok"
            && !microphone::result(out)
        {
            return Err(bad());
        }
        if d["status"] == "ok" && (!out.is_object() || out.to_string().len() > 524288) {
            return Err(bad());
        }
        let v = self.views.remove(i).ok_or_else(stale)?;
        v.tx.send(if d["status"] == "ok" {
            out.clone()
        } else {
            Value::Null
        })
        .map_err(|_| stale())?;
        Ok(json!({"ok":true}))
    }
}
pub(super) async fn console(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    let op = text(&d, "op")?;
    if op == "requestGrant" || op == "inspect" {
        return allow(&s, &h, &d, op == "inspect").await.map(Json);
    }
    let review = {
        let mut lock = s.connection.lock().await;
        let c = controls(&s, &h, &mut lock)?;
        review::change(c, &d)?
    };
    if let Some(review) = &review {
        review.confirm().await?;
    }
    // The user may have left the tool waiting on an approval dialog. Check
    // the hotel again immediately before an action and when releasing output.
    if op == "validateView" || (op == "answerView" && d["status"] == "ok") {
        let task = uuid(&d, "id")?;
        let (call, cap, epoch, microphone) = {
            let mut lock = s.connection.lock().await;
            let c = controls(&s, &h, &mut lock)?;
            let item = c
                .automation
                .views
                .iter()
                .find(|v| v.id == task && v.leased)
                .ok_or_else(stale)?;
            let (_, g) = c.automation.grant(&item.grant)?;
            let cap = capability(text(&item.job, "kind")?)?;
            (
                probe(c, &g.scope.binding, cap, None)?,
                cap,
                g.scope.binding["epoch"].clone(),
                (item.job["kind"] == microphone::KIND)
                    .then(|| microphone::inspect(c, &g.scope.binding, &item.grant))
                    .transpose()?,
            )
        };
        let response = verify_at_hotel(call, cap).await;
        if !matches!(response,Ok(ref v) if v["epoch"]==epoch)
            || !microphone::allowed(microphone, &epoch).await
        {
            if let Some(c) = s.connection.lock().await.as_mut() {
                c.automation.views.retain(|v| v.id != task);
            }
            return Err(denied());
        }
    }
    let (out, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = controls(&s, &h, &mut lock)?;
        if review.is_some() && review::change(c, &d)? != review {
            return Err(stale());
        }
        if (op == "validateView" || (op == "answerView" && d["status"] == "ok"))
            && !microphone::valid(c, &uuid(&d, "id")?)
        {
            return Err(stale());
        }
        match op {
            "list" => (c.automation.status(), None),
            "changeObject" => (c.automation.change_object(&uuid(&d, "id")?)?, None),
            "reviewObject" => {
                let key = uuid(&d, "id")?;
                let pending = c.automation.pending_reads.get(&key).ok_or_else(stale)?;
                if d["pendingRead"] != pending.id || d.as_object().is_none_or(|m| m.len() != 3) {
                    return Err(stale());
                }
                let action = c.automation.pending_reads.remove(&key).ok_or_else(stale)?;
                action.start.send(()).map_err(|_| stale())?;
                (json!({"opened":true}), None)
            }
            "pauseViews" | "resumeViews" => {
                let result = c.automation.set_views_paused(op == "pauseViews");
                let io = c
                    .automation
                    .tools
                    .keys()
                    .any(|k| c.automation.durable(k))
                    .then(|| (c.session_gen, c.automation.ledger_io.clone()));
                (result, io)
            }
            "revoke" | "pause" | "resume" | "cancel" => {
                let (result, io) = c.automation.restrict_in_memory(&uuid(&d, "id")?, op)?;
                (result, io.map(|io| (c.session_gen, io)))
            }
            "takeView" | "validateView" | "answerView" => (c.automation.views(&d)?, None),
            _ => return Err(bad()),
        }
    };
    if let Some((session_gen, io)) = sync_plan {
        ledger::sync_ledger(&s, session_gen, io).await?;
    }
    Ok(Json(out))
}
fn trusted_transport(s: &Local, h: &HeaderMap) -> Outcome<()> {
    tool_transport(s, h, "traveler")
}
fn tool_transport(s: &Local, h: &HeaderMap, product: &str) -> Outcome<()> {
    if s.product != product
        || h.get(header::HOST).and_then(|v| v.to_str().ok())
            != Some(&format!("127.0.0.1:{}", s.port))
        || h.get_all(header::AUTHORIZATION).iter().count() > 1
        || h.keys().any(|k| {
            k.as_str().starts_with("sec-fetch")
                || k.as_str().starts_with("x-")
                || matches!(
                    k.as_str(),
                    "cookie"
                        | "origin"
                        | "referer"
                        | "forwarded"
                        | "proxy-authorization"
                        | "upgrade"
                )
        })
    {
        return Err(denied());
    }
    Ok(())
}
async fn remote_checks(
    epoch: &Value,
    calls: Vec<(&'static str, reqwest::RequestBuilder)>,
) -> Outcome<()> {
    for (cap, request) in calls {
        if &verify_at_hotel(request, cap).await?["epoch"] != epoch {
            return Err(stale());
        }
    }
    Ok(())
}
async fn discover(s: &Shared, key: &str) -> Outcome<Value> {
    let (lease, epoch, checks, out) = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        let (t, g) = c.automation.grant(key)?;
        let scope = &g.scope;
        let mut checks = vec![];
        let mut actions = vec![];
        let current = permitted_actions(c, &scope.binding);
        for a in scope.actions.values() {
            if !current
                .iter()
                .any(|v| v["name"] == a["name"] && v["version"] == a["version"])
            {
                return Err(stale());
            }
            checks.push((
                "automationAction",
                probe(c, &scope.binding, "automationAction", Some(a))?,
            ));
            actions.push(json!({"name":a["name"],"version":a["version"],"input":a["boundInput"],"schema":a["input"],"permission":a["permission"],"output":a["output"],"sideEffect":a["sideEffect"]}));
        }
        if let Some(item) = &scope.object {
            if object::sources(c, &scope.binding)["session"] != item["session"] {
                return Err(stale());
            }
            checks.push((
                "automationRead",
                probe(c, &scope.binding, "automationRead", None)?,
            ));
        }
        for kind in &scope.views {
            let cap = capability(kind)?;
            checks.push((cap, probe(c, &scope.binding, cap, None)?));
        }
        (
            g.live.clone(),
            scope.binding["epoch"].clone(),
            checks,
            json!({"dream":scope.binding["dream"],"actions":actions,"object":scope.object.as_ref().map(|o|&o["selection"]),"views":scope.views,"viewsPaused":c.automation.views_paused,"foreground":!c.automation.detached,"perMinute":g.frequency,"once":g.once,"expiresIn":t.until.saturating_duration_since(Instant::now()).as_secs()}),
        )
    };
    remote_checks(&epoch, checks).await?;
    let lock = s.connection.lock().await;
    let (_, g) = lock
        .as_ref()
        .ok_or_else(signed_out)?
        .automation
        .grant(key)?;
    if !Arc::ptr_eq(&lease, &g.live) {
        return Err(stale());
    }
    Ok(out)
}
async fn dispatch(s: &Shared, a: &Action, d: &Value) -> Outcome<Value> {
    if a.name == "object" {
        return object::read(s, a).await;
    }
    let cap = capability(&a.name)?;
    let intent = if a.name == "invoke" {
        Some(a.scope.actions.get(text(d, "name")?).ok_or_else(denied)?)
    } else {
        None
    };
    let (request, mic) = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        (
            probe(c, &a.scope.binding, cap, intent)?,
            (a.name == microphone::KIND)
                .then(|| microphone::inspect(c, &a.scope.binding, &a.key))
                .transpose()?,
        )
    };
    if !microphone::allowed(mic, &a.scope.binding["epoch"]).await {
        return Err(denied());
    }
    let mut verified = verify_at_hotel(request, cap).await?;
    if verified["epoch"] != a.scope.binding["epoch"] {
        return Err(stale());
    }
    let mut lock = s.connection.lock().await;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    let (_, grant) = c.automation.grant(&a.key)?;
    if !c.automation.view_valid(a)
        || !Arc::ptr_eq(&grant.live, &a.lease)
        || a.until <= Instant::now()
        || account(c)? != a.account
    {
        return Err(stale());
    }
    let app = text(&a.scope.binding, "dream")?.to_owned();
    if let Some(spec) = intent {
        c.runs
            .accepted("check", &a.scope.binding, &mut verified)
            .await
            .map_err(|_| stale())?;
        let current = c.runs.exposed(&app, "ai").map_err(|_| stale())?;
        let mut expected = spec.clone();
        expected.as_object_mut().ok_or_else(denied)?.remove("boundInput");
        if !current["actions"].as_array().is_some_and(|a| a.contains(&expected)) {
            return Err(stale());
        }
        let final_check = probe(c, &a.scope.binding, cap, Some(spec))?;
        let runs = c.runs.clone();
        let mut call = a.scope.binding.clone();
        call["session"] = current["session"].clone();
        call["version"] = spec["version"].clone();
        call["name"] = spec["name"].clone();
        call["input"] = a.args.clone();
        let (lease, until) = (a.lease.clone(), a.until);
        drop(lock);
        let result = runs
            .perform(app.clone(), "ai", call, move || {
                lease.load(Ordering::Acquire) && Instant::now() < until
            })
            .await
            .map_err(|code| fail(StatusCode::FORBIDDEN, code))?;
        if !a.lease.load(Ordering::Acquire) || Instant::now() >= a.until
            || verify_at_hotel(final_check, cap).await?["epoch"] != a.scope.binding["epoch"]
        {
            return Err(stale());
        }
        if let Some(err) = result["error"].as_str() {
            return Ok(json!({"error":err}));
        }
        #[cfg(windows)]
        if result["media"] == "pause" {
            let mut guard = s.connection.lock().await;
            if let Some(c) = guard.as_mut() {
                c.automation.deck.invalidate(&app, &current["session"]);
            }
        }
        return Ok(result["value"].clone());
    }
    let (tx, rx) = oneshot::channel();
    let view_id = id();
    let input = microphone::task(c, a)?;
    c.automation.views.push_back(Task {
        grant:a.key.clone(),id:view_id.clone(),request:a.request.clone(),leased:false,expires:a.until,tx,
        job:json!({"id":view_id,"grant":a.key,"caller":a.caller,"account":a.account,
            "kind":a.name,"input":input,"dream":app,"digest":a.scope.binding["digest"],"epoch":a.scope.binding["epoch"],
            "expires":seconds()+a.until.saturating_duration_since(Instant::now()).as_secs()})
    });
    drop(lock);
    let answer = tokio::time::timeout_at(a.until.into(), rx)
        .await
        .map_err(|_| stale())?
        .map_err(|_| stale())?;
    if !answer.is_object() {
        return Err(denied());
    }
    Ok(answer)
}
async fn transact(s: Shared, a: Action, d: Value, visited: bool) -> Outcome<Json<Value>> {
    let response = dispatch(&s, &a, &d).await;
    let (response, valid, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        // Serialize the last permission check with the response commit. A revoke
        // between the read and this point must also discard a completed result.
        let response = if visited && !a.using_choice(c) {
            Err(stale())
        } else {
            response
        };
        let (valid, io) = c.automation.finish_in_memory(&a, response.is_ok())?;
        (response, valid, io.map(|io| (c.session_gen, io)))
    };
    if let Some((session_gen, io)) = sync_plan {
        ledger::sync_ledger(&s, session_gen, io).await?;
    }
    if !valid {
        return Err(stale());
    }
    response.map(|v| Json(json!({"value":v})))
}
pub(super) async fn client(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    trusted_transport(&s, &h)?;
    if d.to_string().len() > 20000 || !d.is_object() {
        return Err(bad());
    }
    let mut lock = s.connection.lock().await;
    let c = lock
        .as_mut()
        .filter(|v| !v.disconnected)
        .ok_or_else(denied)?;
    let op = text(&d, "op")?;
    if c.session.is_none() {
        if op == "pair" && c.pending.is_none() && !h.contains_key(header::AUTHORIZATION) {
            return c.automation.wait_pair(&d).map(Json);
        }
        return Err(denied());
    }
    let user = account(c)?.to_owned();
    if op == "pair" && !h.contains_key(header::AUTHORIZATION) {
        return c.automation.pair(&d).map(Json);
    }
    if op == "status" {
        return c.automation.receipt(&h, &uuid(&d, "request")?).map(Json);
    }
    let key = c.automation.identity(&h)?;
    let session_gen = c.session_gen;
    match op {
        "discover" => {
            drop(lock);
            discover(&s, &key).await.map(Json)
        }
        "invoke" => {
            let (action, sync_io) = c.automation.prepare_in_memory(&key, &d, user)?;
            let visited = action.using_choice(c);
            drop(lock);
            if let Some(io) = sync_io
                && let Err(e) = ledger::sync_ledger(&s, session_gen, io).await
            {
                let mut lock = s.connection.lock().await;
                if let Some(c) = lock.as_mut().filter(|c| c.session_gen == session_gen)
                    && let Some(g) = c.automation.tools.get_mut(&key).and_then(|t| t.grant.as_mut())
                {
                    g.inflight = None;
                    g.seen.insert(action.request.clone(), "interrupted".into());
                }
                return Err(e);
            }
            // A dropped HTTP response must not allow duplicate execution or
            // leave a grant marked in flight indefinitely.
            tokio::spawn(transact(s, action, d, visited))
                .await
                .map_err(|_| stale())?
        }
        "cancel" | "revoke" => {
            let (out, sync_io) = c.automation.restrict_in_memory(&key, op)?;
            drop(lock);
            if let Some(io) = sync_io {
                ledger::sync_ledger(&s, session_gen, io).await?;
            }
            Ok(Json(out))
        }
        _ => Err(denied()),
    }
}

#[test]
fn legal_withdraw_revokes_only_the_affected_tool() {
    let mut hub = Hub::default();
    let mut pair = |app: &str| {
        hub.last_pair = None;
        let result = hub.pair(&json!({"caller":"test"})).unwrap();
        let key = result["pairing"].as_str().unwrap().to_owned();
        let scope = Scope {
            binding: json!({"dream":app}),
            object: None,
            actions: BTreeMap::new(),
            views: vec!["read".into()],
        };
        hub.approve(&json!({"id":key,"duration":"session","perMinute":2}), scope).unwrap();
        hub.session_reads.insert(key.clone());
        let live = hub.grant(&key).unwrap().1.live.clone();
        (key, live)
    };
    let app = id();
    let (first, revoked) = pair(&app);
    let (other, kept) = pair(&id());
    hub.withdraw(&app).unwrap();
    assert!(!revoked.load(Ordering::Acquire) && kept.load(Ordering::Acquire));
    assert!(hub.grant(&first).is_err() && hub.grant(&other).is_ok());
    assert!(!hub.session_reads.contains(&first) && hub.session_reads.contains(&other));
}
#[cfg(test)]
mod tests;
