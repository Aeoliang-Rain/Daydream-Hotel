//! Windows-only scheduler. The hotel receives signed context, the authorized
//! operation and byte counts, never the operation's input or output. There is
//! no disk queue, automatic retry or headless credential renewal.
use super::*;
use std::sync::Weak;
#[derive(Default)]
pub(crate) struct Jobs(BTreeMap<String, Job>);
struct Job {
    id: String,
    local: String,
    request: Value,
    closed: bool,
    step: u64,
    value: Value,
}
impl Jobs {
    pub(crate) fn close_view(&mut self, app: &str, closed: bool) {
        if let Some(task) = self.0.get_mut(app) {
            task.closed = closed
        }
    }
    pub(crate) fn contains(&self, app: &str) -> bool {
        self.0.contains_key(app)
    }
    pub(crate) fn keys(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
    pub(crate) fn stop(&mut self, runs: &device_runtime::Sessions, app: &str) {
        if let Some(task) = self.0.remove(app) {
            runs.host_cancel(app, &task.local)
        }
    }
}
pub(crate) fn retire(
    hub: &mut Hub,
    runs: &device_runtime::Sessions,
    surfaces: Option<&mut shortcut::Surfaces>,
    app: &str,
) {
    let closed = hub.jobs.0.get(app).is_some_and(|task| task.closed);
    hub.jobs.stop(runs, app);
    if closed && !hub.deck.contains(app) {
        runs.forget(&json!(app));
        if let Some(s) = surfaces
            && let Ok(key) = app.parse()
        {
            s.close(key);
        }
    }
}
fn stopped() -> Fault {
    fail(StatusCode::CONFLICT, "BACKGROUND_STOPPED")
}
fn allowed(c: &Connection) -> bool {
    !c.disconnected
        && c.session.is_some()
        && c.binding.owner.is_some()
        && c.binding.policy.background
        && c.choices
            .allows_local_permission(crate::login_policy::LoginPermission::BackgroundRun)
}
fn query(c: &Connection, cmd: &str, data: &Value) -> Outcome<reqwest::RequestBuilder> {
    c.binding.services.require(crate::Service::Business)?;
    let cookie = c.session.as_ref().ok_or_else(signed_out)?;
    Ok(c.http
        .post(format!("{}/client/rpc", c.entry))
        .timeout(Duration::from_secs(6))
        .header(header::COOKIE, combine(&c.routing, cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&json!({"command":cmd,"data":data})))
}
fn probe_job(
    c: &Connection,
    task: &Job,
    op: &str,
    bytes: usize,
) -> Outcome<reqwest::RequestBuilder> {
    if !allowed(c) {
        return Err(stopped());
    }
    let mut data = manifest(&task.request)?;
    data["epoch"] = task.request["epoch"].clone();
    let mut probe = task.request["target"].clone();
    probe["id"] = json!(task.id);
    probe["op"] = json!(op);
    probe["step"] = json!(task.step);
    probe["bytes"] = json!(bytes);
    data["backgroundProbe"] = probe;
    query(c, "backgroundRun", &data)
}
fn job<'a>(c: &'a Connection, app: &str, id: &str) -> Outcome<&'a Job> {
    c.automation
        .jobs
        .0
        .get(app)
        .filter(|x| x.id == id)
        .ok_or_else(stopped)
}
async fn pulse(s: &Local, app: &str, id: &str) -> Outcome<Duration> {
    let (check, run, data, local, step) = {
        let guard = s.connection.lock().await;
        let c = guard.as_ref().ok_or_else(stopped)?;
        let task = job(c, app, id)?;
        let bytes = serde_json::to_vec(&task.request["input"])
            .map_err(|_| bad())?
            .len();
        (
            probe_job(c, task, "step", bytes)?,
            c.runs.clone(),
            task.request.clone(),
            task.local.clone(),
            task.step,
        )
    };
    let checked = verify_at_hotel(check, "").await?;
    if checked["epoch"] != data["epoch"] {
        return Err(stopped());
    }
    {
        let guard = s.connection.lock().await;
        let c = guard.as_ref().filter(|c| allowed(c)).ok_or_else(stopped)?;
        job(c, app, id)?;
    }
    let result = run
        .host_tick(data.clone(), local, step, checked["computeLimits"].clone())
        .await
        .map_err(|_| stopped())?;
    let finish = {
        let guard = s.connection.lock().await;
        let c = guard.as_ref().ok_or_else(stopped)?;
        let bytes = serde_json::to_vec(&result).map_err(|_| bad())?.len();
        probe_job(c, job(c, app, id)?, "finish", bytes)?
    };
    let settled = verify_at_hotel(finish, "").await?;
    if settled["epoch"] != data["epoch"] {
        return Err(stopped());
    }
    let mut guard = s.connection.lock().await;
    let c = guard.as_mut().filter(|c| allowed(c)).ok_or_else(stopped)?;
    let task = c
        .automation
        .jobs
        .0
        .get_mut(app)
        .filter(|x| x.id == id)
        .ok_or_else(stopped)?;
    let interval = |v: &Value| {
        v["result"]["intervalMs"]
            .as_u64()
            .filter(|i| (1000..=60000).contains(i))
            .ok_or_else(stopped)
    };
    let wait = Duration::from_millis(interval(&settled)?.max(interval(&checked)?));
    task.step += 1;
    task.value = result;
    Ok(wait)
}
async fn monitor(local: Weak<Local>, app: String, id: String) {
    loop {
        let Some(s) = local.upgrade() else { return };
        let Ok(delay) = pulse(&s, &app, &id).await else {
            let release = {
                let mut guard = s.connection.lock().await;
                let Some(c) = guard.as_mut() else { return };
                if job(c, &app, &id).is_err() {
                    return;
                }
                retire(&mut c.automation, &c.runs, c.surfaces.as_mut(), &app);
                if c.disconnected {
                    return;
                }
                query(
                    c,
                    "backgroundSettings",
                    &json!({"op":"stop","dream":app,"id":id}),
                )
            };
            if let Ok(request) = release {
                let _ = request.send().await;
            }
            return;
        };
        drop(s);
        tokio::time::sleep(delay).await;
    }
}
pub(crate) async fn manage(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    let mut guard = s.connection.lock().await;
    let c = controls(&s, &h, &mut guard)?;
    if c.automation.detached {
        return Err(stopped());
    }
    let op = text(&v, "op")?;
    if op == "list" {
        return Ok(Json(
            json!({"ids":c.automation.jobs.0.values().map(|j|&j.id).collect::<Vec<_>>()}),
        ));
    }
    if op == "available" {
        return Ok(Json(json!({"keep":allowed(c)})));
    }
    let app = uuid(&v, "dream")?;
    let id = uuid(&v, "id")?;
    if op == "stop" {
        job(c, &app, &id)?;
        retire(&mut c.automation, &c.runs, c.surfaces.as_mut(), &app);
        return Ok(Json(json!({"stopped":true})));
    }
    if !allowed(c) {
        return Err(stopped());
    }
    if op == "status" {
        let task = job(c, &app, &id)?;
        if task.request["session"] != v["session"] {
            return Err(stopped());
        }
        c.runs
            .host_status(&v, &task.request["target"])
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
        return Ok(Json(
            json!({"phase":"running","steps":task.step,"value":task.value}),
        ));
    }
    if op != "start" || c.automation.jobs.contains(&app) {
        return Err(stopped());
    }
    let mut task = manifest(&v)?;
    let target = &v["target"];
    task["target"] = json!({"source":target["source"],"module":target["module"],"mode":target["mode"],"action":target["action"],"version":target["version"]});
    for key in ["epoch", "session", "channel", "input"] {
        task[key] = v[key].clone()
    }
    let ticket = v["dreamCall"].as_str()
        .ok_or_else(|| fail(StatusCode::FORBIDDEN, "LOCAL_BACKEND_REQUIRED"))?;
    let local = c
        .runs
        .host_session(&task, &id, ticket)
        .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
    c.automation.jobs.0.insert(
        app.clone(),
        Job {
            id: id.clone(),
            local,
            request: task,
            closed: false,
            step: 0,
            value: Value::Null,
        },
    );
    tokio::spawn(monitor(Arc::downgrade(&s), app, id));
    Ok(Json(json!({"started":true})))
}
#[cfg(test)]
mod tests;
