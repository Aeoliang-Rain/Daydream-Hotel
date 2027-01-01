//! Host-only dispatch. No local channel, owner token, guest arguments or
//! cached responses can confer agency. The owner supplies a verified lease.
use super::*;

impl Running {
    fn delegated(&self, audience: &str) -> impl Iterator<Item = &Value> {
        self.package["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(move |a| {
                a["layer"].as_str().is_some_and(|id| self.modules.contains_key(id))
                    && self.protected.is_none()
                    // Only ordinary declared data may back delegated actions.
                    // Peer calls can read a computed result, never write it.
                    && (self.journal.is_none()
                        || (a["permission"] == "compute"
                            && (audience == "ai" || a["sideEffect"] == "none")))
                    && a["risk"] == "low"
                    && matches!(audience, "ai" | "dream")
                    && includes(&a["audience"], audience)
                    && matches!(
                        (a["permission"].as_str(), a["sideEffect"].as_str()),
                        (Some("compute"), Some("none" | "write"))
                            | (Some("media.control"), Some("device"))
                    )
            })
    }
}
impl Sessions {
    pub(crate) fn exposed(&self, app: &str, audience: &str) -> Result<Value> {
        let app = canonical_dream(app)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&app)
            .map(|r| r.run.clone())
            .ok_or(CLOSED)?;
        let r = run.lock().map_err(|_| CLOSED)?;
        if !r.is_live() {
            return Err(CLOSED);
        }
        let actions: Vec<_> = r.delegated(audience).cloned().map(|mut action| {
            if audience == "ai" && r.journal.is_some() {
                // The binding shown in the independent review is supplied
                // by the verified local runtime, never the tool or its page.
                action["localState"] = r.package["requirements"]["localState"].clone();
            }
            action
        }).collect();
        Ok(
            json!({"dream":app,"session":r.session,"digest":r.hash,"version":r.package["version"],
          "epoch":r.epoch,"sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":r.host_sdk,
          "actions":actions}),
        )
    }
    // The request UUID used by the machine is chosen by the broker. Each
    // external principal has a separate replay ledger, independent of the UI.
    pub(crate) async fn perform(
        &self,
        app: String,
        audience: &'static str,
        mut call: Value,
        valid: impl Fn() -> bool + Send + 'static,
    ) -> Result<Value> {
        let app = canonical_dream(&app)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&app)
            .map(|r| r.run.clone())
            .ok_or(CLOSED)?;
        let permit = self.budget()?.slot().await?;
        let runs = self.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = permit;
            // Drop the global session registry lock before locking this dream
            // or executing WASM so unrelated dreams never stall on each other.
            let answer = {
                let mut r = run.lock().map_err(|_| CLOSED)?;
                r.check(&call)?;
                r.last_active = Instant::now();
                let action = r
                    .delegated(audience)
                    .find(|a| a["name"] == call["name"] && a["version"] == call["version"])
                    .cloned()
                    .ok_or(DENIED)?;
                call["request"] = json!(key());
                r.execute(&call, &action, &valid)?
            };
            if !valid() || !runs
                .0
                .lock()
                .map_err(|_| CLOSED)?
                .get(&app)
                .is_some_and(|current| Arc::ptr_eq(current, &run))
            {
                return Err(CLOSED);
            }
            Ok(answer)
        })
        .await
        .map_err(|_| INVALID)?
    }
}

// Grants are owned by a single authenticated client session. A new session,
// release, generation or caller launch invalidates every derived handle.
use std::sync::atomic::{AtomicBool, Ordering};
const EXPIRED: &str = "DELEGATION_EXPIRED";
const CHAIN: &str = "DELEGATION_CHAIN_DENIED";

#[derive(Default)]
pub(super) struct Peers {
    pub(super) budget: Arc<Budget>,
    callers: BTreeMap<String, Value>,
    readers: BTreeMap<String, Value>,
    grants: BTreeMap<String, PeerGrant>,
    files: BTreeMap<String, PeerFile>,
    routes: BTreeMap<String, Route>,
    calls: VecDeque<(Instant, String, String)>,
}
impl Peers {
    pub(super) fn with_budget(budget: Arc<Budget>) -> Self {
        Self {
            budget,
            ..Self::default()
        }
    }
    pub(super) fn clear_all(&mut self) {
        self.callers.clear();
        self.readers.clear();
        self.grants.clear();
        self.files.clear();
        self.routes.clear();
        self.calls.clear();
    }
}
struct PeerGrant {
    target: Value,
    spec: Value,
    until: Instant,
    preferred: bool,
    live: Arc<AtomicBool>,
}
impl Drop for PeerGrant {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
    }
}
struct PeerFile {
    grant: String,
    until: Instant,
    encoded: String,
}
struct Route {
    grant: String,
    until: Instant,
}
fn binding(v: &Value) -> Result<Value> {
    if ["chain", "origin", "depth", "delegationProbe"]
        .iter().any(|k| v.get(k).is_some())
    {
        return Err(CHAIN);
    }
    if v.get("sdk").is_some_and(|p| p != 5)
        || v.get("protocolVersion").is_some_and(|p| p != 5)
        || v.get("manifestVersion").is_some_and(|p| p != 1)
    {
        return Err(DENIED);
    }
    let dream = Uuid::parse_str(text(v, "dream")?).map_err(|_| DENIED)?;
    Ok(
        json!({"dream":dream.to_string(),"digest":text(v,"digest")?,"version":text(v,"version")?,
    "epoch":v["epoch"].as_i64().ok_or(DENIED)?,"manifestVersion":1,"protocolVersion":5,
    "sdk":5,"hostSdkVersion":text(v,"hostSdkVersion")?}),
    )
}
impl Peers {
    pub(super) fn close(&mut self, dream: &str) {
        let key = Uuid::parse_str(dream)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| dream.to_owned());
        self.callers.remove(&key);
        self.readers.remove(&key);
        self.grants.retain(|_, g| {
            g.target["delegationProbe"]["from"]["dream"] != key && g.target["dream"] != key
        });
        self.prune();
    }
    pub(super) fn opened(&mut self, request: &Value, body: &Value) {
        let Some(app) = canonical_dream_opt(&request["dream"]) else {
            return;
        };
        let mut v = request.clone();
        v["epoch"] = body["epoch"].clone();
        if let Ok(actor) = binding(&v)
            && body["result"]["sdk"] == 5
        {
            if self.callers.get(&app).is_some_and(|old| old != &actor) {
                self.close(&app);
            }
            self.readers.entry(app.clone()).or_insert_with(|| {
                let resources:Vec<_>=body["result"]["resources"].as_array().into_iter().flatten()
                    .filter(|r|r["location"]=="cloud" && r["access"]=="owner"
                        && r["kind"]=="database" && r["encrypted"]==false && r["schema"]["kv"]==true
                        && matches!(r["classification"].as_str(),Some("private"|"ordinary")))
                    .collect();
                let package=&body["result"];
                let microphone=package["capture"].as_array().into_iter().flatten().find(|r|
                    r["layer"]==package["defaultFrontend"] && r["device"]=="microphone"
                ).map(|r|json!({"source":r["layer"],"purpose":r["purpose"]}));
                json!({"session":key(),"resources":resources,"microphone":microphone})
            });
            self.callers.insert(app, actor);
        }
    }
    #[allow(dead_code)]
    pub(super) fn cloud_sources(&self, target:&Value) -> Option<Value> {
        let app = canonical_dream_opt(&target["dream"])?;
        if self.callers.get(&app)? != &binding(target).ok()? {return None}
        self.readers.get(&app).cloned()
    }
    fn prune(&mut self) {
        let now = Instant::now();
        self.grants.retain(|_, g| g.until > now);
        self.files
            .retain(|_, f| f.until > now && self.grants.contains_key(&f.grant));
        self.routes
            .retain(|_, r| r.until > now && self.grants.contains_key(&r.grant));
        self.calls.retain(|(at, _, _)| at.elapsed().as_secs() < 60);
    }
    fn actor(&self, d: &Value) -> Result<Value> {
        if d.get("chain").is_some() || d.get("origin").is_some() || d.get("depth").is_some() {
            return Err(CHAIN);
        }
        let mut v = binding(&d["from"])?;
        if self.callers.get(text(&v, "dream")?) != Some(&v) {
            return Err(EXPIRED);
        }
        v["layer"] = json!(text(&d["from"], "layer")?);
        Ok(v)
    }
    fn check(&mut self, d: &Value) -> Result<Option<Value>> {
        self.prune();
        let op = text(d, "op")?;
        if matches!(op, "list" | "revoke" | "choices") {
            return Ok(None);
        }
        let from = self.actor(d)?;
        if matches!(op, "inspect" | "approve") {
            let mut to = binding(&d["to"])?;
            if to["dream"] == from["dream"] || to["epoch"] != from["epoch"] {
                return Err(CHAIN);
            }
            to["validationOnly"] = json!(true);
            to["delegationProbe"] = json!({"origin":from["dream"],"depth":1,"from":from,
       "cap":"dreamInvoke","name":text(d,"name")?,"version":d["version"].as_u64().ok_or(DENIED)?});
            return Ok(Some(to));
        }
        let g = self.grants.get(text(d, "id")?).ok_or(EXPIRED)?;
        if g.target["delegationProbe"]["from"] != from {
            return Err(DENIED);
        }
        Ok(Some(g.target.clone()))
    }
    fn manage(&mut self, d: &Value) -> Result<Value> {
        if d["op"] == "revoke" {
            self.grants.remove(text(d, "id")?).ok_or(EXPIRED)?;
            self.prune();
            return Ok(json!({"ok":true}));
        }
        if d["op"] == "choices" {
            let from = self.actor(d)?;
            return Ok(json!({"ids":self.grants.iter().filter(|(_,g)|{
       g.target["delegationProbe"]["from"]==from &&
       (d.get("target").is_none()||d["target"]==g.target["dream"]) &&
       (d.get("name").is_none()||d["name"]==g.spec["name"])
     }).map(|(k,_)|k).collect::<Vec<_>>() }));
        }
        if d["op"] != "list" {
            return Err(DENIED);
        }
        let rows: Vec<_> = self
            .grants
            .iter()
            .map(|(k, g)| {
                json!({"id":k,"source":g.target["delegationProbe"]["from"]["dream"],
    "layer":g.target["delegationProbe"]["from"]["layer"],"target":g.target["dream"],"spec":g.spec,"preferred":g.preferred,
    "seconds":g.until.saturating_duration_since(Instant::now()).as_secs()})
            })
            .collect();
        Ok(json!({"grants":rows}))
    }
}
impl Sessions {
    pub(crate) fn peer_probe(&self, d: &Value) -> Result<Option<Value>> {
        self.2.lock().map_err(|_| CLOSED)?.check(d)
    }
    pub(crate) async fn peer_call(
        &self,
        d: &Value,
        probe: Option<Value>,
        response: Value,
    ) -> Result<Value> {
        let start = Instant::now();
        let (app, mut args, until, live, target) = {
            let mut p = self.2.lock().map_err(|_| CLOSED)?;
            if p.check(d)? != probe {
                return Err(EXPIRED);
            }
            let Some(target) = probe else {
                return p.manage(d);
            };
            let proof = &response["result"];
            let spec = &proof["spec"];
            if !matches!(
                response["state"].as_str(),
                Some("CURRENT" | "UPDATE_AVAILABLE")
            ) || response["epoch"] != target["epoch"]
                || proof["cap"] != "dreamInvoke"
                || proof["allowed"] != true
                || !spec.is_object()
                || spec["name"] != target["delegationProbe"]["name"]
                || spec["version"] != target["delegationProbe"]["version"]
            {
                return Err(DENIED);
            }
            let from = &target["delegationProbe"]["from"];
            let op = text(d, "op")?;
            if op == "inspect" {
                return Ok(spec.clone());
            }
            if op == "approve" {
                if d["spec"] != *spec {
                    return Err(EXPIRED);
                }
                let validity = d["seconds"]
                    .as_u64()
                    .filter(|n| (1..=3600).contains(n))
                    .ok_or(DENIED)?;
                let preferred = d["preferred"] == true;
                p.grants.retain(|_, g| g.target != target);
                if p.grants.len() >= 32 {
                    return Err(LIMIT);
                }
                if preferred {
                    for g in p.grants.values_mut() {
                        if g.target["delegationProbe"]["from"] == *from
                            && g.spec["name"] == spec["name"]
                        {
                            g.preferred = false;
                        }
                    }
                }
                let id = key();
                p.grants.insert(
                    id.clone(),
                    PeerGrant {
                        target,
                        spec: spec.clone(),
                        until: start + Duration::from_secs(validity),
                        preferred,
                        live: Arc::new(AtomicBool::new(true)),
                    },
                );
                return Ok(json!({"id":id}));
            }
            let id = text(d, "id")?;
            let g = p.grants.get(id).ok_or(EXPIRED)?;
            if g.spec != *spec {
                return Err(EXPIRED);
            }
            if op == "prefer" {
                // A default changes selection only. No new grant, renewal,
                // broader schema, or effect on other signed frontends.
                for (key, other) in &mut p.grants {
                    if other.target["delegationProbe"]["from"] == *from
                        && other.spec["name"] == spec["name"]
                    {
                        other.preferred = key == id && d["preferred"] == true;
                    }
                }
                return Ok(json!({"ok":true}));
            }
            if op == "discover" {
                return Ok(
                    json!({"id":id,"target":target["dream"],"preferred":g.preferred,"spec":spec,"digest":target["digest"],"epoch":target["epoch"]}),
                );
            }
            let caller = text(from, "dream")?.to_owned();
            let app = text(&target, "dream")?.to_owned();
            let seconds = Duration::from_secs(30);
            let live = g.live.clone();
            let until = g.until.min(start + seconds);
            if op == "finish" {
                let ticket = text(d, "ticket")?;
                if p.routes.get(ticket).ok_or(EXPIRED)?.grant != id {
                    return Err(DENIED);
                }
                p.routes.remove(ticket);
                if !matches(&spec["output"], &d["value"]) || d["value"].to_string().len() > 16384 {
                    return Err(DENIED);
                }
                return Ok(json!({"value":d["value"]}));
            }
            if op == "file" {
                if spec["input"]["file"] != "string"
                    || spec["kind"] != "invoke"
                    || p.files.len() >= 16
                {
                    return Err(DENIED);
                }
                let encoded = text(d, "encoded")?;
                let size = proof["maxFile"].as_u64().ok_or(LIMIT)?.min(8192);
                let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| DENIED)?;
                if bytes.is_empty() || bytes.len() as u64 > size {
                    return Err("FILE_LIMIT");
                }
                let sec = d["seconds"]
                    .as_u64()
                    .filter(|n| (1..=30).contains(n))
                    .ok_or(DENIED)?;
                let handle = key();
                p.files.insert(
                    handle.clone(),
                    PeerFile {
                        grant: id.into(),
                        until: until.min(start + Duration::from_secs(sec)),
                        encoded: encoded.into(),
                    },
                );
                return Ok(json!({"handle":handle}));
            }
            if op != "invoke" && op != "prepare" {
                return Err(DENIED);
            }
            let rate = proof["rate"].as_u64().ok_or(DENIED)?;
            if p.calls
                .iter()
                .filter(|(_, a, b)| a == &caller || b == &app)
                .count() as u64
                >= rate
            {
                return Err("RATE_LIMIT");
            }
            let mut args = d["input"].clone();
            if let Some(handle) = d.get("file") {
                let handle = handle.as_str().ok_or(DENIED)?;
                if p.files.get(handle).ok_or(EXPIRED)?.grant != id
                    || !args.is_object()
                    || args.get("file").is_some()
                {
                    return Err(DENIED);
                }
                let file = p.files.get(handle).ok_or(EXPIRED)?;
                let limit = proof["maxFile"].as_u64().ok_or(LIMIT)?.min(8192);
                if file.encoded.len() as u64 * 3 / 4 > limit {
                    return Err("FILE_LIMIT");
                }
                args["file"] = json!(file.encoded);
                if op == "invoke" {
                    p.files.remove(handle);
                }
            } else if spec["input"].get("file").is_some() {
                return Err("FILE_HANDLE_REQUIRED");
            }
            if !matches(&spec["input"], &args) || args.to_string().len() > 16384 {
                return Err("INVALID_INPUT");
            }
            if op == "prepare" {
                let running = p.callers.get(&app).is_some_and(|t| {
                    t["digest"] == target["digest"] && t["epoch"] == target["epoch"]
                });
                return Ok(json!({"running":running}));
            }
            p.calls.push_back((start, caller, app.clone()));
            if spec["kind"] == "route" {
                if p.routes.len() >= 16 {
                    return Err(LIMIT);
                }
                let ticket = key();
                p.routes.insert(
                    ticket.clone(),
                    Route {
                        grant: id.into(),
                        until,
                    },
                );
                return Ok(
                    json!({"ticket":ticket,"dream":app,"digest":target["digest"],"epoch":target["epoch"],"spec":spec}),
                );
            }
            if spec["kind"] != "invoke" {
                return Err(DENIED);
            }
            (app, args, until, live, target)
        };
        let mut call = self.exposed(&app, "dream")?;
        if call["epoch"] != target["epoch"] || call["digest"] != target["digest"] {
            return Err(EXPIRED);
        }
        call["name"] = target["delegationProbe"]["name"].clone();
        call["version"] = target["delegationProbe"]["version"].clone();
        call["input"] = args.take();
        let lease = live.clone();
        let valid = move || Instant::now() < until && lease.load(Ordering::Acquire);
        let reply = self.perform(app, "dream", call, valid).await?;
        if Instant::now() >= until || !live.load(Ordering::Acquire) {
            return Err(EXPIRED);
        }
        if let Some(error) = reply.get("error") {
            return Ok(json!({"error":error}));
        }
        Ok(json!({"value":reply["value"]}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn releasing_and_reopening_retires_old_runs_and_broker_bindings() {
        let runs = Sessions::default();
        let dream = key();
        let context = json!({"dream":dream,"digest":"bound","version":"1","hostSdkVersion":"0.6.0","epoch":3});
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let mut result = json!({"result":radio,"epoch":3});
        runs.accepted("open", &context, &mut result).await.unwrap();
        let old = runs.0.lock().unwrap()[&dream].run.clone();
        let session = result["local"]["session"].clone();
        let release = json!({"dream":dream,"session":session,"owner":result["local"]["owner"],"method":"release"});
        runs.call(release.clone()).await.unwrap();
        assert!(!old.lock().unwrap().is_live());
        let work = json!({"dream":dream,"session":session,"digest":"bound","epoch":3,
            "name":"music.pause","version":1,"input":{}});
        assert_eq!(old.lock().unwrap().check(&work), Err(CLOSED));
        assert_eq!(
            runs.perform(dream.clone(), "ai", work.clone(), || true)
                .await,
            Err(CLOSED)
        );
        assert!(!runs.2.lock().unwrap().callers.contains_key(&dream));
        assert_eq!(runs.exposed(&dream, "ai").unwrap_err(), CLOSED);
        runs.accepted("open", &context, &mut result).await.unwrap();
        assert!(runs.call(release).await.is_err());
        assert_eq!(
            runs.perform(dream.clone(), "ai", work, || true).await,
            Err(CLOSED)
        );
        assert_ne!(runs.exposed(&dream, "ai").unwrap()["session"], session);
        let replaced = runs.0.lock().unwrap()[&dream].run.clone();
        assert_eq!(runs.accepted("open", &context, &mut result).await, Err("ALREADY_RUNNING"));
        assert!(replaced.lock().unwrap().is_live());
        let mut restart = context.clone();
        restart["restart"] = json!({"session":result["local"]["session"],"digest":"bound","epoch":3});
        runs.accepted("open", &restart, &mut result).await.unwrap();
        assert!(!replaced.lock().unwrap().is_live());
        let mut changed = json!({"epoch":4});
        assert_eq!(
            runs.accepted("check", &context, &mut changed)
                .await
                .unwrap_err(),
            "DATA_GENERATION_CHANGED"
        );
        assert!(!runs.2.lock().unwrap().callers.contains_key(&dream));
    }

    #[tokio::test]
    async fn version_switch_discards_late_reply_without_stalling_other_runs() {
        async fn open_radio(runs: &Sessions, id: &str, version: &str, restart: Option<Value>) -> Value {
            let mut radio: Value =
                serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
            radio["version"] = json!(version);
            let hash = digest(radio.to_string().as_bytes());
            let mut ctx = json!({"dream":id,"digest":hash,"version":version,"epoch":3,"hostSdkVersion":"0.6.0"});
            let mut result = json!({"result":radio,"epoch":3});
            if let Some(binding) = restart {
                assert_eq!(runs.accepted("open", &ctx, &mut result).await, Err("ALREADY_RUNNING"));
                ctx["restart"] = binding;
            }
            runs.preflight("open", &ctx).unwrap();
            runs.accepted("open", &ctx, &mut result).await.unwrap();
            assert_eq!(runs.exposed(id, "ai").unwrap()["version"], version);
            json!({"dream":id,"session":result["local"]["session"],"digest":hash,"epoch":3,
                "name":"music.pause","version":1,"input":{}})
        }

        let runs = Sessions::default();
        let (dream, other) = (key(), key());
        let old = open_radio(&runs, &dream, "0.1.0", None).await;
        let other_work = open_radio(&runs, &other, "0.1.0", None).await;
        let old_session = old["session"].clone();
        let restart = json!({"session":old_session,"digest":old["digest"],"epoch":old["epoch"]});
        let (ready, mut prepared) = tokio::sync::mpsc::channel(1);
        let (resume, wait) = std::sync::mpsc::channel();
        let (worker, id) = (runs.clone(), dream.clone());
        const WAIT: Duration = Duration::from_secs(10);
        let pending = tokio::spawn(async move {
            let entered = std::cell::Cell::new(false);
            let released = std::cell::OnceCell::new();
            worker
                .perform(id, "ai", old, move || {
                    // Allow admission. Pause at execute's post-Wasm check with the reply ready.
                    if !entered.replace(true) {
                        return true;
                    }
                    // Execution and the broker both recheck the lease. Only
                    // pause once, even if another check runs before return.
                    *released.get_or_init(|| {
                        ready.try_send(()).unwrap();
                        wait.recv_timeout(WAIT).is_ok()
                    })
                })
                .await
        });
        tokio::time::timeout(WAIT, async move {
            prepared
                .recv()
                .await
                .expect("old reply must reach the final check");
            let current = open_radio(&runs, &dream, "0.1.1", Some(restart)).await;
            assert_ne!(current["session"], old_session);
            for (id, request) in [(dream, current), (other, other_work)] {
                let reply = runs.perform(id, "ai", request, || true).await.unwrap();
                assert_eq!(reply["media"], "pause");
            }
            resume.send(()).unwrap();
            assert_eq!(pending.await.unwrap(), Err(CLOSED));
        })
        .await
        .expect("version switch and both live runs must make progress");
    }

    #[tokio::test]
    async fn separate_audiences_bind_live_actor_and_stop_on_revocation() {
        let runs = Sessions::default();
        let id = key();
        let context = json!({"dream":id,"digest":"bound","hostSdkVersion":"0.6.0","epoch":3});
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let mut result = json!({"result":radio,"epoch":3});
        runs.accepted("open", &context, &mut result).await.unwrap();
        let actor = runs.exposed(&id, "ai").unwrap();
        assert!(
            actor["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["name"] == "music.pause")
        );
        assert!(
            !actor["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["name"] == "music.play")
        );
        let actions = runs.exposed(&id, "dream").unwrap()["actions"].clone();
        assert_eq!(actions.as_array().unwrap().len(), 1);
        assert_eq!(actions[0]["name"], "music.status");
        let mut request = json!({"dream":id,"digest":"bound","epoch":3,"session":actor["session"],"version":1,"name":"music.pause","input":{}});
        assert_eq!(
            runs.perform(id.clone(), "ai", request.clone(), || false)
                .await
                .unwrap_err(),
            DENIED
        );
        assert_eq!(
            runs.perform(id.clone(), "dream", request.clone(), || true)
                .await
                .unwrap_err(),
            DENIED
        );
        assert_eq!(
            runs.perform(id.clone(), "ai", request.clone(), || true)
                .await
                .unwrap()["media"],
            "pause"
        );
        request["name"] = json!("music.play");
        assert_eq!(
            runs.perform(id.clone(), "ai", request.clone(), || true)
                .await
                .unwrap_err(),
            DENIED
        );
        runs.forget(&json!(id));
        assert_eq!(
            runs.perform(id, "ai", request, || true).await.unwrap_err(),
            CLOSED
        );
    }
    #[tokio::test]
    async fn peer_ticket_file_lifetime_and_single_hop() {
        let runs = Sessions::for_site(true,Arc::new(Budget::default()));
        let source = json!({"dream":key(),"digest":"app","epoch":3,"version":"0.1.0","layer":"main","hostSdkVersion":"0.6.0"});
        let target = json!({"dream":key(),"digest":"report","epoch":3,"version":"0.1.0","hostSdkVersion":"0.6.0"});
        let sg: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/conductor/dream.json")).unwrap();
        let rpt: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/report/dream.json")).unwrap();
        runs.accepted("open", &source, &mut json!({"result":sg,"epoch":3}))
            .await
            .unwrap();
        runs.accepted("open", &target, &mut json!({"result":rpt,"epoch":3}))
            .await
            .unwrap();
        let route = json!({"name":"report.show","version":1,"kind":"route","input":{"topic":"string"},"output":{"page":"string"}});
        let file = json!({"name":"report.inspect","version":1,"kind":"invoke","input":{"file":"string"},"output":{"bytes":"integer"}});
        async fn checked(r: &Sessions, q: Value, s: &Value) -> Result<Value> {
            let probe = r.peer_probe(&q)?;
            let response = json!({"state":"CURRENT","epoch":3,"result":{"spec":s,"allowed":true,"cap":"dreamInvoke","rate":5,"maxFile":128}});
            r.peer_call(&q, probe, response).await
        }
        let grant = |s: &Value| json!({"op":"approve","from":source,"to":target,"name":s["name"],"version":1,"seconds":120,"spec":s});
        let mut chain = grant(&route);
        chain["origin"] = json!(key());
        assert_eq!(runs.peer_probe(&chain).unwrap_err(), CHAIN);
        for side in ["from", "to"] {
            for field in ["origin", "chain", "depth", "delegationProbe"] {
                let mut nested = grant(&route);
                nested[side][field] = json!([key()]);
                assert_eq!(runs.peer_probe(&nested).unwrap_err(), CHAIN);
            }
            let mut mismatch = grant(&route);
            mismatch[side]["protocolVersion"] = json!(4);
            assert_eq!(runs.peer_probe(&mismatch).unwrap_err(), DENIED);
        }
        let mut cycle = grant(&route);
        cycle["to"] = source.clone();
        assert_eq!(runs.peer_probe(&cycle).unwrap_err(), CHAIN);
        let id = checked(&runs, grant(&route), &route).await.unwrap()["id"].clone();
        let file_id = checked(&runs, grant(&file), &file).await.unwrap()["id"].clone();
        let invoke = json!({"op":"invoke","id":id,"from":source,"input":{"topic":"month"}});
        assert_eq!(
            checked(&runs, invoke.clone(), &file).await.unwrap_err(),
            DENIED
        );
        let ticket = checked(&runs, invoke.clone(), &route).await.unwrap()["ticket"].clone();
        let finish =
            json!({"op":"finish","from":source,"id":id,"ticket":ticket,"value":{"page":"summary"}});
        assert_eq!(
            checked(&runs, finish.clone(), &route).await.unwrap()["value"]["page"],
            "summary"
        );
        assert_eq!(checked(&runs, finish, &route).await.unwrap_err(), EXPIRED);
        let create = json!({"op":"file","from":source,"id":file_id,"encoded":"YWJj","seconds":20});
        let mut transfer =
            json!({"op":"invoke","from":source,"id":file_id,"input":{"file":"YWJj"}});
        assert_eq!(
            checked(&runs, transfer.clone(), &file).await.unwrap_err(),
            "FILE_HANDLE_REQUIRED"
        );
        transfer["input"] = json!({});
        transfer["file"] = checked(&runs, create.clone(), &file).await.unwrap()["handle"].clone();
        let key = transfer["file"].as_str().unwrap().to_owned();
        let mut wrong = invoke.clone();
        wrong["file"] = transfer["file"].clone();
        assert_eq!(checked(&runs, wrong, &route).await.unwrap_err(), DENIED);
        runs.2.lock().unwrap().files.get_mut(&key).unwrap().until = Instant::now();
        assert_eq!(
            checked(&runs, transfer.clone(), &file).await.unwrap_err(),
            EXPIRED
        );
        transfer["file"] = checked(&runs, create.clone(), &file).await.unwrap()["handle"].clone();
        assert_eq!(
            checked(&runs, transfer.clone(), &file).await.unwrap()["value"]["bytes"],
            3
        );
        assert_eq!(
            checked(&runs, transfer.clone(), &file).await.unwrap_err(),
            EXPIRED
        );
        let pending = runs.peer_probe(&create).unwrap();
        checked(&runs, json!({"op":"revoke","id":file_id}), &file)
            .await
            .unwrap();
        assert_eq!(
            runs.peer_call(&create, pending, Value::Null)
                .await
                .unwrap_err(),
            EXPIRED
        );
        assert_eq!(runs.peer_probe(&transfer).unwrap_err(), EXPIRED);
        runs.forget(&source["dream"]);
        assert_eq!(runs.peer_probe(&invoke).unwrap_err(), EXPIRED);
    }

    #[tokio::test]
    async fn perform_drops_global_registry_mutex_before_locking_dream_or_running_wasm() {
        let runs = Sessions::default();
        let radio: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/radio/dream.json")).unwrap();
        let dream_a = key();
        let dream_b = key();
        for app in [&dream_a, &dream_b] {
            let ctx = json!({"dream":app,"digest":"bound","hostSdkVersion":"0.6.0","epoch":3});
            runs.accepted("open", &ctx, &mut json!({"result":radio,"epoch":3}))
                .await
                .unwrap();
        }
        let actor_a = runs.exposed(&dream_a, "ai").unwrap();
        let actor_b = runs.exposed(&dream_b, "ai").unwrap();
        // Hold dream_a's per-dream mutex to simulate a long-running WASM execution on dream_a.
        let run_a = runs.0.lock().unwrap().get(&dream_a).unwrap().run.clone();
        let lock_a = run_a.lock().unwrap();
        let req_a = json!({"dream":dream_a,"digest":"bound","epoch":3,"session":actor_a["session"],"version":1,"name":"music.pause","input":{}});
        let runs_a = runs.clone();
        let task_a = tokio::spawn(async move {
            runs_a.perform(dream_a, "ai", req_a, || true).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        // While dream_a's perform() is waiting/running on dream_a, dream_b MUST remain
        // completely unblocked for both exposed() and perform().
        assert!(runs.exposed(&dream_b, "ai").is_ok());
        let req_b = json!({"dream":dream_b,"digest":"bound","epoch":3,"session":actor_b["session"],"version":1,"name":"music.pause","input":{}});
        let res_b = tokio::time::timeout(
            Duration::from_secs(2),
            runs.perform(dream_b, "ai", req_b, || true),
        )
        .await
        .expect("dream_b must not block on dream_a")
        .unwrap();
        assert_eq!(res_b["media"], "pause");
        drop(lock_a);
        let res_a = task_a.await.unwrap().unwrap();
        assert_eq!(res_a["media"], "pause");
    }
}
