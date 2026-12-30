//! A discovery request uses the same authenticated policy checks as invocation.
//! Never accept client-selected privilege chains or application credentials.
use super::*;

pub(super) async fn peer(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    target: Uuid,
    epoch: i64,
    manifest: &Value,
    probe: &Value,
) -> Res<Value> {
    let from = &probe["from"];
    let source = id(from, "dream")?;
    if source == target
        || probe.get("chain").is_some()
        || probe.get("delegationProbe").is_some()
        || probe["depth"] != 1
        || probe["origin"] != from["dream"]
        || from["epoch"] != epoch
        || from["sdk"] != 5
        || from["protocolVersion"] != 5
        || from["manifestVersion"] != 1
        || from.get("depth").is_some()
        || from.get("delegationProbe").is_some()
        || from.get("origin").is_some()
        || from.get("chain").is_some()
    {
        return Err(Fault(403, "DELEGATION_CHAIN_DENIED"));
    }
    // Re-enter only with a canonical non-delegating package verification.
    let binding = json!({"data":{"validationOnly":true,"dream":source,"digest":from["digest"],
    "sdk":5,"version":from["version"],"hostSdkVersion":from["hostSdkVersion"],
    "protocolVersion":5,"manifestVersion":1}});
    let check = Box::pin(run(s, t, uid, "check", &binding)).await?;
    if check["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    control::allowed(t, uid, Some(source), "dreamInvoke").await?;
    let layer = field(from, "layer", 64)?;
    let name = field(probe, "name", 64)?;
    let inbound = field(from, "digest", 64)?;
    let row=t.query_one("SELECT manifest->'layers'->$3::text->'imports' FROM edition WHERE dream_id=$1 AND digest=$2",&[&source,&inbound,&layer]).await?;
    if !row
        .get::<_, Option<Value>>(0)
        .and_then(|x| x.as_array().cloned())
        .is_some_and(|items| items.iter().any(|item| item == name))
    {
        return Err(Fault(403, "UNDECLARED_IMPORT"));
    }
    let spec = manifest["actions"]
        .as_array()
        .and_then(|actions| {
            actions
                .iter()
                .find(|a| a["name"] == name && a["version"] == probe["version"])
        })
        .ok_or(Fault(403, "UNDECLARED_OPERATION"))?;
    let module = field(spec, "layer", 64)?;
    let kind = match (
        spec["permission"].as_str(),
        manifest["layers"][module]["role"].as_str(),
    ) {
        (Some("compute"), Some("local")) => "invoke",
        (Some("navigate"), Some("frontend")) if manifest["defaultFrontend"] == module => "route",
        _ => return Err(Fault(403, "DELEGATION_DENIED")),
    };
    if spec["risk"] != "low"
        || spec["sideEffect"] != "none"
        || !spec["audience"].as_array().is_some_and(|v|v.iter().any(|s|s=="dream"))
        || (kind=="invoke" && manifest["layers"][module]["kind"]!="wasm")
        || (kind=="invoke" && manifest["requirements"]["localState"].as_str().is_some_and(|state|
            !manifest["resources"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==state
                && r["classification"]=="ordinary" && r["access"]=="owner"
                && r["location"]=="local" && r["encrypted"]==false))))
    {
        return Err(Fault(403, "DELEGATION_DENIED"));
    }
    if spec["input"].get("file").is_some() {
        if spec["input"]["file"] != "string" || kind != "invoke" {
            return Err(Fault(403, "DELEGATION_DENIED"));
        }
        control::allowed(t, uid, Some(target), "fileRead").await?;
        if probe["webUpload"] == true {
            control::allowed(t, uid, Some(target), "fileUpload").await?;
        }
    }
    let mut rate = spec["maxCalls"].as_u64().unwrap_or(0).min(60);
    let mut limit = 8192;
    for app in [source, target] {
        let budget = control::runtime(t, uid, app).await?;
        if let Some(n) = budget.functions_per_minute {
            rate = rate.min(n.max(0) as u64);
        }
        if let Some(n) = budget.upload_bytes {
            limit = limit.min(n.max(0));
        }
    }
    Ok(
        json!({"allowed":true,"cap":"dreamInvoke","rate":rate,"maxFile":limit,
    "spec":{"name":name,"version":spec["version"],"permission":spec["permission"],"kind":kind,
    "input":spec["input"],"output":spec["output"],"timeoutMs":spec["timeoutMs"],"layer":module}}),
    )
}

// Persist only a coarse, authenticated event following transaction rollback.
// Claimed peer identities, target IDs, names, reasons and inputs in the body
// are not authoritative and must not enter the audit trail.
pub(super) fn refusal(command: &str, data: &Value, reason: &Fault) -> bool {
    match (command, reason) {
        ("records" | "check", Fault(403, "DELEGATION_CHAIN_DENIED"))
        | ("records", Fault(403, "RECORD_DENIED")) => true,
        (
            "check",
            Fault(403, "DELEGATION_DENIED" | "UNDECLARED_IMPORT" | "UNDECLARED_OPERATION"),
        ) => data["delegationProbe"]["cap"] == "dreamInvoke",
        _ => false,
    }
}

pub(super) async fn log_refusal(db: &Object, uid: Uuid, command: &str, reason: &Fault) -> Res<()> {
    // A partial unique index keeps the first event for this actor, command
    // and fixed error code each UTC day, even under concurrent refusal.
    db.execute(
        "INSERT INTO event_log(actor,action,detail)
         SELECT id,'boundaryDenied',$2 FROM traveler WHERE id=$1 ON CONFLICT DO NOTHING",
        &[&uid, &json!({"command":command,"reason":reason.1})],
    )
    .await?;
    Ok(())
}
