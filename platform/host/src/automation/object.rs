//! Object grants are independent of screen access. Never hand an automation
//! client a frontend channel, vault path, prompt URL or an approval API.
use super::*;
mod cloud;

pub(super) struct Pending {
    pub id: String,
    pub until: Instant,
    pub start: oneshot::Sender<()>,
}
pub(super) fn sources(c: &Connection, binding: &Value) -> Value {
    c.runs.object_sources(binding).unwrap_or(Value::Null)
}

pub(super) fn scope(c: &Connection, binding: &Value, d: &Value) -> Outcome<Option<Value>> {
    let Some(req) = d.get("object") else {
        return Ok(None);
    };
    let req_map = req.as_object().ok_or_else(bad)?;
    let cloud = req["cloud"] == true;
    if cloud {
        let key = text(req, "object")?;
        if key.len() > 96 || key.starts_with('@') || key.chars().any(char::is_control) {
            return Err(bad());
        }
    } else {
        let id = uuid(req, "object")?;
        if id == Uuid::nil().to_string() || req["object"] != id {
            return Err(bad());
        }
    }
    let extra = match text(req, "mode")? {
        "get" | "preview" => false,
        "search" if !text(req, "query")?.trim().is_empty() => true,
        "changed"
            if cloud
                && text(req, "revision")?.len() == 64
                && text(req, "revision")?
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
        {
            true
        }
        "changed" if !cloud && req["revision"] == uuid(req, "revision")? => true,
        _ => return Err(bad()),
    };
    if req_map.len() != 3 + usize::from(extra) + usize::from(cloud) {
        return Err(bad());
    }
    let data = sources(c, binding);
    let resource = data["resources"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|v| v["id"] == req["resource"] && (v["location"] == "cloud") == cloud)
        })
        .ok_or_else(denied)?;
    // Do not assert object existence or consult a search index before approval.
    Ok(Some(
        json!({"session":data["session"],"resource":resource,"selection":req,"nonce":id()}),
    ))
}

fn output(input: &Value, row: &Value) -> Outcome<Value> {
    let text_value = || row["value"].as_str().ok_or_else(denied);
    match text(input, "mode")? {
        "get" => Ok(row.clone()),
        "preview" => Ok(json!({"preview":text_value()?.chars().take(80).collect::<String>()})),
        "search" => Ok(json!({"matched":text_value()?.contains(text(input,"query")?)})),
        "changed" => Ok(json!({"changed":row["revision"]!=input["revision"]})),
        _ => Err(denied()),
    }
}
fn valid(c: &Connection, a: &Action) -> Outcome<()> {
    let (_, g) = c.automation.grant(&a.key)?;
    if a.until <= Instant::now()
        || !Arc::ptr_eq(&g.live, &a.lease)
        || !a.lease.load(Ordering::Acquire)
        || g.inflight.as_ref() != Some(&a.request)
        || account(c)? != a.account
        || c.disconnected
    {
        return Err(stale());
    }
    let source = sources(c, &a.scope.binding);
    let grant = a.scope.object.as_ref().ok_or_else(denied)?;
    if source["session"] != grant["session"]
        || !source["resources"]
            .as_array()
            .is_some_and(|r| r.contains(&grant["resource"]))
    {
        return Err(stale());
    }
    Ok(())
}

async fn already_allowed_blocking(store: profiles::offline::Vault, scope: Value) -> Outcome<bool> {
    tokio::task::spawn_blocking(move || store.already_allowed(&scope))
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())
}

async fn remember_read_blocking(store: profiles::offline::Vault, scope: Value) -> Outcome<()> {
    tokio::task::spawn_blocking(move || store.remember_read(&scope))
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())
}

pub(super) async fn read(s: &Shared, a: &Action) -> Outcome<Value> {
    let grant = a.scope.object.as_ref().ok_or_else(denied)?;
    if grant["resource"]["location"] == "cloud" {
        return cloud::read(s, a, grant).await;
    }
    let target = &a.scope.binding;
    let scope = json!({
        "dream":target["dream"],"digest":target["digest"],"epoch":target["epoch"],
        "session":grant["session"],"object":a.args["object"],"resource":grant["resource"],
        "frontend":"经配对的自动化工具","interfaceLabel":format!("{}（名称由工具自报，配对号 {}）",a.caller,a.key),
        "frontendDigest":hash(a.key.as_bytes()),"local":"酒店内置存储服务","localDigest":"daydream-owner-objects/1",
        "mode":a.args["mode"]
    });
    let private = grant["resource"]["classification"] == "private";
    let (store, automatic, needs_remember_check) = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(stale)?;
        valid(c, a)?;
        let store = c.binding.vault().ok_or_else(stale)?;
        // Only the exact connection displayed at sign-in may use the
        // session's local choice. A post-login pairing never inherits it.
        let automatic =
            private && c.automation.proof(&a.key).is_some() && c.choices.allows_private();
        let needs_remember_check = private && !c.automation.session_reads.contains(&a.key);
        (store, automatic, needs_remember_check)
    };
    let remembered = if needs_remember_check {
        already_allowed_blocking(store.clone(), scope.clone()).await?
    } else {
        false
    };
    let ask = if private && !automatic && !remembered {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(stale)?;
        valid(c, a)?;
        if !c.automation.session_reads.contains(&a.key) {
            let (tx, rx) = oneshot::channel();
            c.automation.pending_reads.insert(
                a.key.clone(),
                Pending {
                    id: id(),
                    until: a.until,
                    start: tx,
                },
            );
            Some(rx)
        } else {
            None
        }
    } else {
        None
    };
    let decision = if let Some(request) = ask {
        tokio::time::timeout_at(a.until.into(), request)
            .await
            .map_err(|_| stale())?
            .map_err(|_| stale())?;
        {
            let lock = s.connection.lock().await;
            valid(lock.as_ref().ok_or_else(stale)?, a)?;
        }
        // Only the isolated native dialog may supply this decision.
        profiles::offline::confirm(store.clone(), scope.clone()).await?
    } else {
        0
    };
    // There may have been a long wait for the account holder. After the
    // trusted prompt, re-evaluate both hotel policy and the local lease.
    let check = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(stale)?;
        valid(c, a)?;
        probe(c, target, "automationRead", None)?
    };
    let mut verified = verify_at_hotel(check, "automationRead").await?;
    if verified["epoch"] != target["epoch"] {
        return Err(stale());
    }
    if remembered && !already_allowed_blocking(store.clone(), scope.clone()).await? {
        return Err(stale());
    }
    if decision == 3 {
        remember_read_blocking(store.clone(), scope.clone()).await?;
    }
    let runs = {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(stale)?;
        valid(c, a)?;
        if automatic && !c.choices.allows_private() {
            return Err(stale());
        }
        c.runs
            .accepted("check", target, &mut verified)
            .await
            .map_err(|_| stale())?;
        if decision == 2 {
            c.automation.session_reads.insert(a.key.clone());
        }
        c.runs.clone()
    };
    let (lease, until) = (a.lease.clone(), a.until);
    let row = runs
        .object_result(scope.clone(), move || {
            lease.load(Ordering::Acquire) && Instant::now() < until
        })
        .await
        .map_err(|_| denied())?;
    if (remembered || decision == 3)
        && !already_allowed_blocking(store.clone(), scope.clone()).await?
    {
        return Err(stale());
    }
    {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(stale)?;
        valid(c, a)?;
        if automatic && !c.choices.allows_private() {
            return Err(stale());
        }
    }
    output(&a.args, &row)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn derived_results_are_minimal_and_not_implicit_full_reads() {
        let secret = "敏".repeat(82);
        let rev = id();
        let row = json!({"value":secret,"revision":rev});
        let read = |q: Value| output(&q, &row).unwrap();
        assert_eq!(
            read(json!({"mode":"preview"})),
            json!({"preview":"敏".repeat(80)})
        );
        assert_eq!(
            read(json!({"mode":"changed","revision":rev})),
            json!({"changed":false})
        );
        assert_eq!(
            read(json!({"mode":"search","query":"敏"})),
            json!({"matched":true})
        );
        assert!(
            output(
                &json!({"mode":"preview"}),
                &json!({"value":{"file":secret}})
            )
            .is_err()
        );
        assert!(output(&json!({"mode":"other"}), &row).is_err());
    }
}
