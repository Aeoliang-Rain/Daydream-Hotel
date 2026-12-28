//! Window-independent jobs are ordinary Wasm sessions with a private task
//! handle. They share the module, fuel, slots, rate and memory limits, never
//! the frontend channel or its file, privacy, device or service grants.
use super::*;
impl Sessions {
    fn hosted_run(&self, app: &str) -> Result<Arc<Mutex<Running>>> {
        self.0
            .lock()
            .map_err(|_| CLOSED)?
            .get(app)
            .map(|slot| slot.run.clone())
            .ok_or(CLOSED)
    }
    pub(crate) fn detach_hosted(&self, app: &str) {
        if let Ok(mut peers) = self.2.lock() {
            peers.close(app);
        }
        if let Ok(run) = self.hosted_run(app)
            && let Ok(mut active) = run.lock()
        {
            active.owner = key();
            active.channel = key();
            active.selected.clear();
            active.transfer = None;
            active.choices.clear();
            active.tasks.clear_surface();
            active.completed.clear();
            active.history.clear();
            active.running = false;
        }
    }
    pub(crate) fn host_session(&self, v: &Value) -> Result<String> {
        let run = self.hosted_run(text(v, "dream")?)?;
        let mut running = run.lock().map_err(|_| CLOSED)?;
        running.check(v)?;
        let target = &v["target"];
        let source = text(target, "source")?;
        if running.selected.is_empty()
            || source != running.selected
            || v["channel"] != running.channel
            || running.package["version"] != v["version"]
            || running.host_sdk != v["hostSdkVersion"]
            || !running.package["background"].as_array().is_some_and(|all| {
                all.iter().any(|spec| {
                    ["source", "module", "action", "version", "mode"]
                        .iter()
                        .all(|k| spec[*k] == target[*k])
                })
            })
            || !running.actions().any(|a| {
                a["name"] == target["action"]
                    && a["layer"] == target["module"]
                    && a["version"] == target["version"]
                    && a["permission"] == "compute"
                    && matches(&a["input"], &v["input"])
            })
            || !v["input"].is_object()
            || length(&v["input"])? > 16384
        {
            return Err(DENIED);
        }
        let response=running.compute(&json!({"operation":"compute.load","input":{"module":target["module"],"mode":"session"}}))?;
        let id = text(&response, "id")?;
        running.tasks.work.get_mut(id).ok_or(UNKNOWN)?.hosted = true;
        running.last_active = Instant::now();
        Ok(id.to_owned())
    }
    pub(crate) fn host_readable(&self, v: &Value, source: &str) -> bool {
        let Ok(app) = text(v, "dream") else {
            return false;
        };
        let Ok(run) = self.hosted_run(app) else {
            return false;
        };
        let Ok(current) = run.lock() else {
            return false;
        };
        current.check(v).is_ok() && current.channel == v["channel"] && current.selected == source
    }
    pub(crate) fn host_cancel(&self, app: &str, id: &str) {
        if let Ok(run) = self.hosted_run(app)
            && let Ok(mut active) = run.lock()
            && active.tasks.work.get(id).is_some_and(|x| x.hosted)
        {
            active.tasks.work.remove(id);
        }
    }
    pub(crate) async fn host_tick(
        &self,
        v: Value,
        id: String,
        step: u64,
        limits: Value,
    ) -> Result<Value> {
        if !limits.is_object() {
            return Err(DENIED);
        }
        let run = self.hosted_run(text(&v, "dream")?)?;
        let capacity = slot().await?;
        tokio::task::spawn_blocking(move || {
      let _admission=capacity;
      let mut active=run.lock().map_err(|_|CLOSED)?;
      active.identity(&v)?;
      active.tasks.sync(&limits);
      if !active.tasks.work.get(&id).is_some_and(|item|item.hosted){return Err(UNKNOWN)}
      let target=&v["target"];
      let source=text(target,"source")?.to_owned();
      // Only select the verified action while this lock is held. No channel
      // is issued and a service reply is never executed on the job's behalf.
      let current=std::mem::replace(&mut active.selected,source);
      let result=active.step(&json!({"name":target["action"],"version":target["version"],"step":step,"input":v["input"]}),Some(&id),None);
      active.selected=current;
      let result=result?;
      if result.get("access").is_some() || !result["result"].is_object(){return Err(DENIED)}
      // A completed pulse counts as activity. It cannot renew the foreground
      // authorization check or grant a new channel.
      if !active.is_live() { return Err(CLOSED) }
      active.last_active = Instant::now();
      Ok(result["result"].clone())
    }).await.map_err(|_|CLOSED)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn limits() -> Value {
        json!({"computeSlots":2,"computeMemoryMiB":8,"computeBuffer":12000,"computeTimeMs":1000,"computeIdleMs":300000,"computeInput":2048,"computeOutput":2048})
    }
    async fn setup() -> (Sessions, Value, Value) {
        let runs = Sessions::default();
        let mut notes: Value =
            serde_json::from_slice(include_bytes!("examples/notes/dream.json")).unwrap();
        notes["requirements"]
            .as_object_mut()
            .unwrap()
            .remove("localState");
        notes["resources"] = json!([]);
        let mut target = json!({"source":"main","module":"notebook","action":"notes.list","version":1,"mode":"limited"});
        target["purpose"] = json!("Count entries");
        notes["background"] = json!([target]);
        target.as_object_mut().unwrap().remove("purpose");
        let mut opened = json!({"result":notes,"epoch":3,"computeLimits":limits()});
        let mut data = json!({"dream":key(),"digest":"verified","epoch":3,"hostSdkVersion":"0.5.1","version":notes["version"],"target":target,"input":{}});
        runs.accepted("open", &data, &mut opened).await.unwrap();
        data["session"] = opened["local"]["session"].clone();
        data["owner"] = opened["local"]["owner"].clone();
        data["method"] = json!("attach");
        data["frontend"] = json!("main");
        data["channel"] = runs.call(data.clone()).await.unwrap()["channel"].clone();
        (runs, data, opened)
    }
    #[tokio::test]
    async fn hosted_wasm_survives_close_without_reusing_frontend_channel_or_grants() {
        let (runs, mut data, mut opened) = setup().await;
        let mut wrong = data.clone();
        wrong["target"]["action"] = json!("notes.append");
        assert_eq!(runs.host_session(&wrong), Err(DENIED));
        let id = runs.host_session(&data).unwrap();
        assert!(runs.host_readable(&data, "main"));
        assert!(!runs.host_readable(&data, "malicious"));
        let first = runs
            .host_tick(data.clone(), id.clone(), 0, limits())
            .await
            .unwrap();
        assert_eq!(first["value"]["lines"], json!([]));
        let mut ordinary = data.clone();
        ordinary["method"] = json!("compute");
        ordinary["operation"] = json!("compute.cancel");
        ordinary["input"] = json!({"id":id});
        assert_eq!(runs.call(ordinary).await, Err(UNKNOWN));
        let app = data["dream"].as_str().unwrap().to_owned();
        runs.detach_hosted(&app);
        runs.end_window();
        assert!(!runs.host_readable(&data, "main"));
        assert!(runs.host_session(&data).is_err());
        assert_eq!(
            runs.host_tick(data.clone(), id.clone(), 1, limits())
                .await
                .unwrap()["value"]["lines"],
            json!([])
        );
        assert!(runs.resume_playing(&data, &mut opened));
        assert_eq!(data["session"], opened["local"]["session"]);
        data["owner"] = opened["local"]["owner"].clone();
        data["channel"] = runs.call(data.clone()).await.unwrap()["channel"].clone();
        assert!(runs.host_readable(&data, "main"));
        assert_eq!(
            runs.host_tick(data.clone(), id.clone(), 2, limits())
                .await
                .unwrap()["value"]["lines"],
            json!([])
        );
        runs.host_cancel(&app, &id);
        assert_eq!(runs.host_tick(data, id, 3, limits()).await, Err(UNKNOWN));
    }
    #[tokio::test]
    async fn verified_pulses_refresh_idle_time_without_renewing_foreground_authority() {
        let (runs, data, _) = setup().await;
        let app = data["dream"].as_str().unwrap();
        let id = runs.host_session(&data).unwrap();
        let run = runs.hosted_run(app).unwrap();
        let stale = Instant::now() - IDLE_TTL - Duration::from_secs(1);
        {
            let mut active = run.lock().unwrap();
            active.checked = stale;
            active.last_active = stale;
        }
        runs.host_tick(data.clone(), id.clone(), 0, limits())
            .await
            .unwrap();
        runs.prune_idle(IDLE_TTL);
        assert!(runs.hosted_run(app).is_ok());
        assert_eq!(run.lock().unwrap().checked, stale);
        assert!(!runs.host_readable(&data, "main"));
        run.lock().unwrap().last_active = stale;
        let mut expired = data.clone();
        expired["epoch"] = json!(42);
        assert_eq!(
            runs.host_tick(expired, id.clone(), 1, limits()).await,
            Err(CLOSED)
        );
        runs.prune_idle(IDLE_TTL);
        assert_eq!(runs.host_tick(data, id, 1, limits()).await, Err(CLOSED));
    }

    #[tokio::test]
    async fn tightened_limits_and_withdrawal_drop_the_hosted_instance() {
        let (runs, data, _) = setup().await;
        let id = runs.host_session(&data).unwrap();
        runs.end_window();
        let mut revoked = limits();
        revoked["computeSlots"] = json!(0);
        assert!(
            runs.host_tick(data.clone(), id.clone(), 0, revoked)
                .await
                .is_err()
        );
        assert!(
            runs.host_tick(data.clone(), id.clone(), 0, limits())
                .await
                .is_err()
        );
        let (other, account, _) = setup().await;
        let other_id = other.host_session(&account).unwrap();
        assert_eq!(other.host_tick(data, id, 0, limits()).await, Err(CLOSED));
        other.forget(&account["dream"]);
        assert_eq!(
            other.host_tick(account, other_id, 0, limits()).await,
            Err(CLOSED)
        );
    }
}
