//! Protocol 5 hotel operations. The runtime, not the frontend, supplies the
//! actor, approved function body, current generation, calendar and balance.
use crate::{Fault, Res, control, device_runtime, digest, history, records};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;

mod connector;
mod engine;
pub(crate) mod own;
pub(crate) use connector::{directory, manage, settle};
pub(crate) use engine::execute as execute_merge;
#[cfg(test)]
mod tests;

const BAD: Fault = Fault(400, "INVALID_FUNCTION");
const DENIED: Fault = Fault(403, "FUNCTION_DENIED");
const LIMIT: Fault = Fault(429, "FUNCTION_RATE_LIMIT");

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "operation", rename_all = "camelCase")]
enum Operation {
    Daily { resource: String, amount: i64 },
    Compute {},
    ReadOwn { resource: String, key: String },
    Merge(records::Merge),
    Connector(Box<connector::Spec>),
}

fn operation(m: &Value, a: &Value) -> Res<Operation> {
    let code = &m["layers"][a["layer"].as_str().ok_or(BAD)?];
    if code["role"] != "cloud"
        || code["kind"] != "wasm"
        || m["requirements"]["memoryMiB"]
            .as_u64()
            .is_none_or(|n| !(1..=16).contains(&n))
        || a["idempotent"] != true
    {
        return Err(BAD);
    }
    let op: Operation = serde_json::from_value(a["cloud"].clone()).map_err(|_| BAD)?;
    match &op {
        Operation::Compute {} if a["sideEffect"] == "none" => {}
        Operation::Merge(spec) => {
            let db = find_db(m, &spec.resource)?;
            reject_password_wrapped(db)?;
            spec.validate(db, a)?;
        }
        Operation::ReadOwn { resource, key }
            if a["sideEffect"] == "none" && a["input"] == json!({})
                && a["risk"] != "low" && a["audience"] == json!(["ui"]) =>
        {
            let db = find_db(m, resource)?;
            reject_password_wrapped(db)?;
            if db["kind"] != "database" || db["access"] != "owner"
                || db["location"] != "cloud" || db["encrypted"] != false
                || db["schema"]["kv"] != true || key.is_empty() || key.len() > 96
                || key.starts_with('@') || key.chars().any(char::is_control)
            {
                return Err(BAD);
            }
        }
        Operation::Connector(spec) => spec.validate(a)?,
        Operation::Daily { resource, amount }
            if (1..=1_000_000).contains(amount)
                && a["sideEffect"] == "write"
                && a["risk"] != "low"
                && a["input"] == json!({})
                && a["output"]
                    == json!({"day":"string","balance":"integer","amount":"integer","awarded":"boolean"}) =>
        {
            let db = find_db(m, resource)?;
            reject_password_wrapped(db)?;
            if db["kind"] != "database"
                || db["access"] != "function"
                || db["location"] != "cloud"
                || db["classification"] != "ordinary"
                || db["encrypted"] != false
                || db["schema"]["kv"] != true
            {
                return Err(BAD);
            }
        }
        _ => return Err(BAD),
    }
    Ok(op)
}

fn reject_password_wrapped(db: &Value) -> Res<()> {
    if db["encryption"] == "server_password_wrapped" {
        return Err(Fault(403, "PASSWORD_WRAPPED_UNREADABLE"));
    }
    Ok(())
}

fn find_db<'a>(m: &'a Value, key: &str) -> Res<&'a Value> {
    m["resources"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["id"] == key))
        .ok_or(BAD)
}

pub(crate) fn validate(m: &Value) -> Res<()> {
    for a in m["actions"].as_array().ok_or(BAD)? {
        if a.get("cloud").is_some() {
            operation(m, a)?;
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    revision: i64,
    enabled: bool,
    network: String,
    per_minute: i32,
}
async fn settings(t: &Transaction<'_>) -> Res<Policy> {
    let row = t
        .query_one(
            "SELECT revision,enabled,network,per_minute FROM function_policy FOR SHARE",
            &[],
        )
        .await?;
    Ok(Policy {
        revision: row.get(0),
        enabled: row.get(1),
        network: row.get(2),
        per_minute: row.get(3),
    })
}

pub(crate) async fn policy(t: &Transaction<'_>, uid: Uuid, cmd: &str, data: &Value) -> Res<Value> {
    let mut p = settings(t).await?;
    if cmd == "functionPolicy" {
        return Ok(json!(p));
    }
    if data["revision"] != p.revision {
        return Err(Fault(409, "FUNCTION_POLICY_CHANGED"));
    }
    if data.as_object().is_none_or(|o| {
        o.keys()
            .any(|k| !matches!(k.as_str(), "enabled" | "network" | "perMinute" | "revision"))
    }) {
        return Err(BAD);
    }
    p.enabled = data["enabled"].as_bool().ok_or(BAD)?;
    if let Some(network) = data.get("network") {
        let value = network.as_str().ok_or(BAD)?;
        if !matches!(value, "off" | "whitelist" | "declared" | "approval") {
            return Err(BAD);
        }
        p.network = value.to_owned();
    }
    if !p.enabled {
        p.network = "off".to_owned();
    }
    t.execute("DELETE FROM connector_consent", &[]).await?;
    if let Some(n) = data.get("perMinute") {
        p.per_minute = n.as_i64().filter(|n| (0..=600).contains(n)).ok_or(BAD)? as i32;
    }
    p.revision += 1;
    t.execute(
        "UPDATE function_policy SET revision=$1,enabled=$2,network=$3,per_minute=$4",
        &[&p.revision, &p.enabled, &p.network, &p.per_minute],
    )
    .await?;
    if !p.enabled {
        t.execute("DELETE FROM function_grant", &[]).await?;
    }
    let info = json!(p);
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'setFunctionPolicy',$2)",
        &[&uid, &info],
    )
    .await?;
    Ok(info)
}

fn declared<'a>(m: &'a Value, cmd: &str, data: &Value) -> Res<&'a Value> {
    for key in data.as_object().ok_or(BAD)?.keys() {
        match key.as_str() {
            "digest" | "dream" | "epoch" | "version" | "hostSdkVersion" | "manifestVersion"
            | "sdk" | "protocolVersion" | "source" | "name" | "actionVersion" => {}
            "allow" if cmd == "allowFunction" => {}
            "request" | "input" if cmd == "callFunction" => {}
            "payer" | "request" | "input" if matches!(cmd, "callFunction" | "allowFunction") => {}
            _ => return Err(BAD),
        }
    }
    let source = data["source"].as_str().ok_or(BAD)?;
    let frontend = &m["layers"][source];
    let name = data["name"].as_str().ok_or(BAD)?;
    let a = m["actions"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["name"] == name))
        .ok_or(DENIED)?;
    let key = a["layer"].as_str().ok_or(DENIED)?;
    let target_iface = &m["layers"][key]["interface"];
    let reachable = frontend["requires"][key] == *target_iface
        || frontend["requires"].as_object().is_some_and(|req| {
            req.iter().any(|(mid, iface)| {
                let local = &m["layers"][mid];
                local["role"] == "local"
                    && local["interface"] == *iface
                    && local["requires"][key] == *target_iface
            })
        });
    if frontend["role"] != "frontend"
        || !reachable
        || frontend["allow"]
            .as_array()
            .is_none_or(|v| !v.iter().any(|n| n == name))
        || a["audience"]
            .as_array()
            .is_none_or(|v| !v.iter().any(|n| n == "ui"))
        || a["version"] != data["actionVersion"]
        || !a["cloud"].is_object()
    {
        return Err(DENIED);
    }
    if a["cloud"]["operation"] != "connector"
        && (data.get("payer").is_some()
            || (cmd == "allowFunction"
                && (data.get("input").is_some() || data.get("request").is_some())))
    {
        return Err(BAD);
    }
    Ok(a)
}

async fn meter(t: &Transaction<'_>, uid: Uuid, app: Uuid, operation: &str, limit: i32) -> Res<()> {
    let n:i32=t.query_one("INSERT INTO function_meter AS m VALUES ($1,$2,$3,floor(extract(epoch from clock_timestamp())/60)::bigint,1)
    ON CONFLICT(actor,dream,operation) DO UPDATE SET minute=excluded.minute,units=CASE WHEN m.minute=excluded.minute THEN m.units+1 ELSE 1 END RETURNING units",
    &[&uid,&app,&operation]).await?.get(0);
    if n > limit {
        return Err(LIMIT);
    }
    if operation.is_empty() {
        control::enforce(t, uid, app, control::Unit::Function).await?;
    }
    Ok(())
}

pub(crate) async fn run(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    m: &Value,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    let (instance, uid, app, epoch) = scope;
    if data["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    let a = declared(m, cmd, data)?;
    let op = operation(m, a)?;
    let package = data["digest"].as_str().ok_or(BAD)?;
    let source = data["source"].as_str().ok_or(BAD)?;
    let name = a["name"].as_str().ok_or(BAD)?;
    let version = a["version"].as_i64().ok_or(BAD)?;
    let member: Uuid = t
        .query_opt(
            "SELECT member FROM app_member WHERE dream=$1 AND account=$2 FOR SHARE",
            &[&app, &uid],
        )
        .await?
        .ok_or(DENIED)?
        .get(0);
    let p = settings(t).await?;
    let key: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
        &[&uid, &app, &package, &source, &name, &version];
    if cmd == "allowFunction" && data["allow"] == false {
        t.execute(
            "DELETE FROM connector_consent WHERE actor=$1 AND dream=$2 AND package=$3",
            &[&uid, &app, &package],
        )
        .await?;
        t.execute("DELETE FROM function_grant WHERE actor=$1 AND dream=$2 AND package=$3 AND frontend=$4 AND operation=$5 AND version=$6",key).await?;
        audit(t,uid,"allowFunction",json!({"dream":app,"package":package,"source":source,"name":name,"version":version,"allow":false})).await?;
        return Ok(json!({"enabled":p.enabled,"allowed":false}));
    }
    if !p.enabled {
        return if cmd == "functionAccess" {
            Ok(json!({"enabled":false,"allowed":false,"reason":"FUNCTION_DISABLED"}))
        } else {
            Err(Fault(403, "FUNCTION_DISABLED"))
        };
    }
    control::allowed(t, uid, Some(app), "cloudCompute").await?;
    if let Operation::Connector(ref spec) = op {
        return connector::invoke(
            t,
            (instance, uid, app, epoch, member),
            (m, a, spec),
            cmd,
            data,
            &p,
        )
        .await;
    }
    if let Operation::ReadOwn { .. } = &op {
        control::allowed(t, uid, Some(app), "read").await?;
        t.query_opt("SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap='read' FOR SHARE",
            &[&uid,&app,&package]).await?.ok_or(DENIED)?;
        if cmd == "callFunction" {
            return Err(Fault(403, "PRIVACY_REQUIRED"));
        }
    }
    if let Operation::Merge(_) = &op {
        // Never inherit approval to call a function as a grant to read or
        // modify the database. Both explicit program grants are required.
        for cap in ["read", "write"] {
            control::allowed(t, uid, Some(app), cap).await?;
            t.query_opt(
                "SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=$4 FOR SHARE",
                &[&uid,&app,&package,&cap],
            ).await?.ok_or(DENIED)?;
        }
    }
    if let Operation::Daily { ref resource, .. } = op {
        control::allowed(t, uid, Some(app), "read").await?;
        control::allowed(t, uid, Some(app), "write").await?;
        records::function_contract(t, app, find_db(m, resource)?).await?;
    }
    if cmd == "allowFunction" {
        if data["allow"] != true {
            return Err(BAD);
        }
        t.execute(
            "INSERT INTO function_grant VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
            key,
        )
        .await?;
        audit(t,uid,"allowFunction",json!({"dream":app,"package":package,"source":source,"name":name,"version":version,"allow":true})).await?;
        return Ok(json!({"enabled":true,"allowed":true}));
    }
    let allowed=t.query_opt("SELECT 1 FROM function_grant WHERE actor=$1 AND dream=$2 AND package=$3 AND frontend=$4 AND operation=$5 AND version=$6 FOR SHARE",key).await?.is_some();
    if cmd == "functionAccess" {
        return Ok(json!({"enabled":true,"allowed":allowed}));
    }
    if !allowed {
        return Err(Fault(403, "FUNCTION_CONSENT_REQUIRED"));
    }
    if cmd != "callFunction"
        || !device_runtime::matches(&a["input"], &data["input"])
        || data["input"].to_string().len() > 16384
    {
        return Err(BAD);
    }
    let request = crate::hotel::id(data, "request")?;
    let fingerprint = digest(
        json!([
            instance,
            app,
            member,
            epoch,
            source,
            name,
            version,
            package,
            data["input"]
        ])
        .to_string()
        .as_bytes(),
    );
    if let Some(row)=t.query_opt("SELECT fingerprint,result FROM function_receipt WHERE actor=$1 AND dream=$2 AND request=$3",&[&uid,&app,&request]).await? {
        if row.get::<_,String>(0)!=fingerprint{return Err(Fault(409,"IDEMPOTENCY_CONFLICT"));}
        let mut out:Value=row.get(1);out["replay"]=json!(true);
        return Ok(out);
    }
    if t.query_opt(
        "SELECT 1 FROM connector_charge WHERE actor=$1 AND dream=$2 AND request=$3",
        &[&uid, &app, &request],
    )
    .await?
    .is_some()
    {
        return Err(Fault(409, "IDEMPOTENCY_CONFLICT"));
    }
    meter(t, uid, app, "", p.per_minute).await?;
    meter(t, uid, app, name, a["maxCalls"].as_i64().ok_or(BAD)? as i32).await?;
    let day: String = t
        .query_one(
            "SELECT to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD')",
            &[],
        )
        .await?
        .get(0);
    let identity = json!({"instance":instance,"dream":app,"member":member,"name":name,"version":version,"source":source,"request":request,"day":day,"digest":package,"epoch":epoch,"module":m["layers"][a["layer"].as_str().ok_or(BAD)?]["sha256"]});
    let mut envelope = json!({"identity":identity,"input":data["input"]});
    let mut pending = None;
    if let Operation::Daily { resource, amount } = &op {
        let key = format!(
            "@record/function/{}",
            digest(json!([app, resource, name]).to_string().as_bytes())
        );
        let previous = history::apply(t, uid, app, "read", &json!({"key":key})).await?;
        let balance = if previous["value"].is_null() {
            0
        } else {
            previous["value"]["balance"]
                .as_i64()
                .filter(|b| *b >= 0)
                .ok_or(Fault(503, "INVALID_LEDGER"))?
        };
        // Reserve in this transaction. A trap, bad result, quota failure or
        // disconnect before commit rolls back the reservation and the meter.
        let fresh=t.execute("INSERT INTO function_award VALUES($1,$2,$3,$4,$5::text::date,$6,$7) ON CONFLICT DO NOTHING",&[&instance,&app,&uid,&name,&day,&amount,&request]).await?==1;
        envelope["state"] = json!({"claimed":!fresh,"balance":balance});
        envelope["configuration"] = json!({"amount":amount});
        let delta = if fresh { *amount } else { 0 };
        let expected = json!({"balance":balance.checked_add(delta).ok_or(BAD)?,"awarded":fresh,"amount":delta,"day":day});
        pending = Some((key, previous["revision"].clone(), expected));
    }
    let (value, fuel) = if let Operation::Merge(spec) = &op {
        spec.apply(t, (uid, app, epoch), m, a, envelope).await?
    } else {
        engine::execute(m, a, envelope).await?
    };
    if let Some((key, revision, expected)) = pending {
        if value != expected {
            return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
        }
        if expected["awarded"] == true {
            history::apply(t,uid,app,"write",&json!({"key":key,"revision":revision,"request":Uuid::new_v4(),"value":{"balance":value["balance"]}})).await?;
        }
    }
    let out = json!({"name":name,"version":version,"request":request,"replay":false,"value":value});
    t.execute("INSERT INTO function_receipt(actor,dream,request,fingerprint,result) VALUES($1,$2,$3,$4,$5)",&[&uid,&app,&request,&fingerprint,&out]).await?;
    audit(t,uid,"callFunction",json!({"dream":app,"package":package,"name":name,"version":version,"source":source,"request":request,"fuel":fuel,"network":"off"})).await?;
    Ok(out)
}

// Resolve only active declarations with effective grants. A pending paid
// confirmation is never advertised as a general capability.
pub(crate) async fn authorized(
    t: &Transaction<'_>,
    instance: Uuid,
    trusted: Option<&[u8]>,
    uid: Uuid,
    app: Uuid,
) -> Res<Vec<Value>> {
    let p = settings(t).await?;
    if !p.enabled || p.per_minute == 0 {
        return Ok(Vec::new());
    }
    let rows=t.query("SELECT g.package,g.frontend,g.operation,g.version FROM function_grant g
        JOIN dream d ON d.id=g.dream AND d.current_digest=g.package
        JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
        WHERE g.actor=$1 AND g.dream=$2 AND NOT e.revoked AND e.sdk=5 AND (e.until_time IS NULL OR e.until_time>clock_timestamp())
        ORDER BY g.operation,g.frontend FOR SHARE OF d,e,g",&[&uid,&app]).await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let package: String = rows[0].get(0);
    let m = crate::builder::verify(t, trusted, instance, app, &package).await?;
    for cap in crate::program::features(&m) {
        if !permitted(t,uid,app,cap).await? || t.query_opt("SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=$4 FOR SHARE",&[&uid,&app,&package,&cap]).await?.is_none(){return Ok(Vec::new());}
    }
    let access = permitted(t, uid, app, "read").await? && permitted(t, uid, app, "write").await?;
    let mut functions = Vec::new();
    for row in rows {
        let source: String = row.get(1);
        let name: String = row.get(2);
        let version: i64 = row.get(3);
        let input = json!({"name":name,"source":source,"actionVersion":version});
        let a = declared(&m, "functionAccess", &input)?;
        match operation(&m, a)? {
            Operation::Daily { .. } | Operation::Merge(_) if !access => continue,
            Operation::ReadOwn { .. } if !permitted(t,uid,app,"read").await? => continue,
            Operation::Connector(_) => continue,
            _ => functions
                .push(json!({"name":name,"version":version,"source":source,"package":package})),
        }
    }
    Ok(functions)
}

async fn permitted(t: &Transaction<'_>, uid: Uuid, app: Uuid, cap: &str) -> Res<bool> {
    match control::allowed(t, uid, Some(app), cap).await {
        Ok(()) => Ok(true),
        Err(Fault(403, _)) => Ok(false),
        Err(e) => Err(e),
    }
}

async fn audit(t: &Transaction<'_>, actor: Uuid, cmd: &str, detail: Value) -> Res<()> {
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
        &[&actor, &cmd, &detail],
    )
    .await?;
    Ok(())
}
