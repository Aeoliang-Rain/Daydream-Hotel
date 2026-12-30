//! Protocol 5 hotel operations. The runtime, not the frontend, supplies the
//! actor, approved function body, current generation, calendar and balance.
use crate::{Fault, Res, control, device_runtime, digest, history, records};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use deadpool_postgres::Transaction;
use uuid::Uuid;

mod connector;
mod engine;
pub(crate) mod own;
pub(crate) use connector::{directory, manage};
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
    Record(records::FunctionRecord),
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
    if a["cloud"].get("elevate").is_some_and(|v| {
        v.as_array().is_none_or(|items| !items.iter().all(Value::is_string))
    }) {
        return Err(BAD);
    }
    let op: Operation = serde_json::from_value(a["cloud"].clone()).map_err(|_| BAD)?;
    match &op {
        Operation::Compute {} if a["sideEffect"] == "none" => {}
        Operation::Record(spec) => {
            let db = find_db(m, &spec.resource)?;
            reject_password_wrapped(db)?;
            spec.validate(db, a)?;
        }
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
    // This is a second, independent authorization check. The authenticated
    // local backend already tied the exact input to the issuing module.
    let reachable = frontend["requires"].as_object().is_some_and(|req| {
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
    let meter = if operation.is_empty() {
        Some(control::Meter::lock(t, uid, app, control::Unit::Function).await?)
    } else {
        None
    };
    let n:i32=t.query_one("INSERT INTO function_meter AS m VALUES ($1,$2,$3,floor(extract(epoch from clock_timestamp())/60)::bigint,1)
    ON CONFLICT(actor,dream,operation) DO UPDATE SET minute=excluded.minute,units=CASE WHEN m.minute=excluded.minute THEN m.units+1 ELSE 1 END RETURNING units",
    &[&uid,&app,&operation]).await?.get(0);
    if n > limit {
        return Err(LIMIT);
    }
    if let Some(meter) = meter {
        meter.check(t).await?;
    }
    Ok(())
}

pub(crate) enum CallPlan {
    ExecuteFunction(Box<PreparedFunction>),
    ExecuteReadOwn(Box<own::PreparedReadOwn>),
    ExecuteConnector(Box<connector::PreparedConnector>),
    ExecuteOutbound(Box<connector::outbound::Prepared>),
    SettlePending(Value),
}

enum PreparedKind {
    Compute,
    Daily {
        key: String,
        day: String,
        amount: i64,
        revision: Value,
        expected: Value,
    },
    Record(records::FunctionRecord),
    Merge {
        spec: records::Merge,
        prep: records::PreparedMerge,
    },
}

pub(crate) struct PreparedFunction {
    instance: Uuid,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    package: String,
    source: String,
    name: String,
    version: i64,
    request: Uuid,
    fingerprint: String,
    manifest: Value,
    action: Value,
    envelope: Value,
    kind: PreparedKind,
}

// Expose only this dream's role IDs, including group-derived roles. Never
// expose account IDs, hotel-level roles or a membership directory to a guest.
async fn business_roles(t: &Transaction<'_>, app: Uuid, actor: Uuid, member: Uuid) -> Res<Vec<Uuid>> {
    t.query_opt("SELECT FROM app_member WHERE dream=$1 AND account=$2 AND member=$3 FOR SHARE",
        &[&app,&actor,&member]).await?.ok_or(DENIED)?;
    // One canonical UUID occupies 39 bytes in a JSON array including
    // quotes and separator. Bound retrieval by the 128 KiB guest ABI and
    // reject oversized identities intact instead of dropping roles.
    const MAX_ROLES: i64 = 131_072 / 39;
    let rows = t.query(
        "WITH membership AS (SELECT roles,groups FROM sdk_membership WHERE dream=$1 AND person=$2)
         SELECT unnest(roles) AS role FROM membership UNION
         SELECT r.role_id FROM membership m JOIN sdk_group_role r ON r.dream=$1 AND r.group_id=ANY(m.groups)
         ORDER BY role LIMIT $3",
        &[&app,&member,&(MAX_ROLES+1)],
    ).await?;
    if rows.len() > MAX_ROLES as usize {
        return Err(Fault(413,"FUNCTION_IDENTITY_TOO_LARGE"));
    }
    Ok(rows.iter().map(|r| r.get(0)).collect())
}

pub(crate) async fn run(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    m: &Value,
    cmd: &str,
    data: &Value,
    plan: &mut Option<CallPlan>,
    login: (&Value, Option<&crate::visit::Ledger>),
) -> Res<Value> {
    let (auth, visits) = login;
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
        if let Operation::Connector(ref spec) = op {
            t.execute(
                "DELETE FROM connector_consent WHERE actor=$1 AND dream=$2 AND package=$3 AND scope=$4",
                &[&uid, &app, &package, &spec.hash(a)],
            ).await?;
        }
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
        if spec.outbound() {
            return connector::outbound::invoke(
                t, (instance, uid, app, epoch, member), (m, a, spec), (cmd, data), &p,
                (auth, visits.ok_or(DENIED)?), plan,
            ).await;
        }
        return match connector::invoke(
            t,
            (instance, uid, app, epoch, member),
            (m, a, spec),
            cmd,
            data,
            &p,
            auth,
        )
        .await?
        {
            connector::ConnectorStep::Done(v) => Ok(v),
            connector::ConnectorStep::Pending(v) => {
                *plan = Some(CallPlan::SettlePending(v));
                Ok(Value::Null)
            }
            connector::ConnectorStep::Execute(prep) => {
                *plan = Some(CallPlan::ExecuteConnector(prep));
                Ok(Value::Null)
            }
        };
    }
    if let Operation::ReadOwn { .. } = &op {
        control::allowed(t, uid, Some(app), "read").await?;
        t.query_opt("SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap='read' FOR SHARE",
            &[&uid,&app,&package]).await?.ok_or(DENIED)?;
        if cmd == "callFunction" {
            return Err(Fault(403, "PRIVACY_REQUIRED"));
        }
    }
    let roles = if matches!(&op, Operation::Merge(_) | Operation::Record(_)) {
        records::check_scope(t, app, package, a).await?;
        Some(business_roles(t, app, uid, member).await?)
    } else {
        None
    };
    if let Operation::Record(spec) = &op {
        let cap = spec.capability();
        control::allowed(t, uid, Some(app), cap).await?;
        t.query_opt(
            "SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=$4 FOR SHARE",
            &[&uid,&app,&package,&cap],
        ).await?.ok_or(DENIED)?;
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
            roles,
            data["input"]
        ])
        .to_string()
        .as_bytes(),
    );
    if let Some(row)=t.query_opt("SELECT fingerprint,result FROM function_receipt WHERE actor=$1 AND dream=$2 AND request=$3",&[&uid,&app,&request]).await? {
        if row.get::<_,String>(0)!=fingerprint{return Err(Fault(409,"IDEMPOTENCY_CONFLICT"));}
        if !matches!(&op, Operation::Record(spec) if spec.reading()) {
            let mut out:Value=row.get(1);out["replay"]=json!(true);
            return Ok(out);
        }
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
    // Commit metering in this short pre-execution transaction BEFORE running WASM
    // so traps, timeouts, or invalid guest outputs never erase rate limits.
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
    if let Some(roles) = roles {
        envelope["identity"]["roles"] = json!(roles);
    }
    let kind = match op {
        Operation::Record(spec) => {
            spec.prepare(t,(uid,app,epoch),m,&mut envelope).await?;
            PreparedKind::Record(spec)
        }
        Operation::Daily { resource, amount } => {
            let ledger_key = format!(
                "@record/function/{}",
                digest(json!([app, resource, name]).to_string().as_bytes())
            );
            let previous = history::apply(t, uid, app, "read", &json!({"key":ledger_key})).await?;
            let balance = if previous["value"].is_null() {
                0
            } else {
                previous["value"]["balance"]
                    .as_i64()
                    .filter(|b| *b >= 0)
                    .ok_or(Fault(503, "INVALID_LEDGER"))?
            };
            let already_claimed = t
                .query_opt(
                    "SELECT 1 FROM function_award WHERE instance=$1 AND dream=$2 AND actor=$3 AND operation=$4 AND business_day=$5::text::date",
                    &[&instance, &app, &uid, &name, &day],
                )
                .await?
                .is_some();
            let fresh = !already_claimed;
            envelope["state"] = json!({"claimed":already_claimed,"balance":balance});
            envelope["configuration"] = json!({"amount":amount});
            let delta = if fresh { amount } else { 0 };
            let expected = json!({"balance":balance.checked_add(delta).ok_or(BAD)?,"awarded":fresh,"amount":delta,"day":day});
            PreparedKind::Daily {
                key: ledger_key,
                day,
                amount,
                revision: previous["revision"].clone(),
                expected,
            }
        }
        Operation::Merge(spec) => {
            let prep = spec.prepare(t, (uid, app, epoch), m, envelope).await?;
            envelope = prep.envelope.clone();
            PreparedKind::Merge { spec, prep }
        }
        Operation::Compute {} => PreparedKind::Compute,
        Operation::ReadOwn { .. } | Operation::Connector(_) => return Err(DENIED),
    };
    *plan = Some(CallPlan::ExecuteFunction(Box::new(PreparedFunction {
        instance,
        uid,
        app,
        epoch,
        package: package.to_owned(),
        source: source.to_owned(),
        name: name.to_owned(),
        version,
        request,
        fingerprint,
        manifest: m.clone(),
        action: a.clone(),
        envelope,
        kind,
    })));
    Ok(Value::Null)
}

/// Re-verifies live edition validity, `open` grant, capability policies,
/// `program_grant`, and legal status/restrictions inside Phase-3 transactions
/// after out-of-transaction WASM execution (`SEC-15`).
pub(super) async fn recheck_phase3_authz(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    package: &str,
    manifest: &Value,
    run: Option<Uuid>,
) -> Res<()> {
    let pkg_stmt = t
        .prepare_cached(
            "SELECT e.revoked, e.until_time<=clock_timestamp(),
                    EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision AND b.status='verified' AND b.published),
                    EXISTS(SELECT 1 FROM grants_v2 g WHERE g.traveler_id=$3 AND g.dream_id=e.dream_id AND g.cap='open')
             FROM edition e JOIN dream d ON d.id=e.dream_id
             WHERE e.dream_id=$1 AND e.digest=$2 AND d.current_digest IS NOT NULL FOR SHARE OF d,e",
        )
        .await?;
    let row = t
        .query_opt(&pkg_stmt, &[&app, &package, &uid])
        .await?
        .ok_or(Fault(403, "UNKNOWN_PACKAGE"))?;
    if !row.get::<_, bool>(2) || row.get::<_, bool>(0) {
        return Err(Fault(410, "VERSION_REVOKED"));
    }
    if row.get::<_, Option<bool>>(1) == Some(true) {
        return Err(Fault(409, "UPDATE_REQUIRED"));
    }
    if !row.get::<_, bool>(3) {
        return Err(Fault(403, "DENIED"));
    }
    let feats = crate::program::features(manifest);
    let mut caps: Vec<&str> = Vec::with_capacity(feats.len() + 2);
    caps.push("open");
    caps.push("cloudCompute");
    for &c in &feats {
        if !caps.contains(&c) {
            caps.push(c);
        }
    }
    control::allowed_many(t, uid, Some(app), &caps).await?;
    crate::hotel::edition_grants::recheck(t,uid,app,package,&feats,run).await?;
    crate::hotel::recheck_execution_legal(t, uid, app, package).await
}

/// Shared Phase-3 transaction opener for all out-of-transaction WASM execution
/// paths (`callFunction`, `readOwn`, and paid connectors).
/// Acquires locks strictly in global lock order (`traveler FOR SHARE` ->
/// `control::lock(false)` -> `pg_advisory_xact_lock_shared(208001)`), verifies
/// `epoch`, `function_policy.enabled`, and live edition/grants/legal status.
#[allow(clippy::too_many_arguments)]
async fn begin_phase3_tx<'a>(
    db: &'a mut deadpool_postgres::Object,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    package: &str,
    manifest: &Value,
    disabled_fault: Fault,
    run:Option<Uuid>,
) -> Res<(Transaction<'a>, Policy)> {
    let t = db.transaction().await?;
    t.query_opt(
        "SELECT id FROM traveler WHERE id=$1 AND enabled FOR SHARE",
        &[&uid],
    )
    .await?
    .ok_or(DENIED)?;
    control::lock(&t, false).await?;
    t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
        .await?;
    let cur_epoch: i64 = t
        .query_one("SELECT epoch FROM hotel_instance", &[])
        .await?
        .get(0);
    if cur_epoch != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    let p = settings(&t).await?;
    if !p.enabled {
        return Err(disabled_fault);
    }
    recheck_phase3_authz(&t, uid, app, package, manifest, run).await?;
    Ok((t, p))
}

/// Phase 2 & 3 of `callFunction` and `readOwn`: executes WASM and any outbound
/// connector I/O completely outside any PostgreSQL connection, then finalizes
/// via a short CAS/audit transaction.
pub(crate) async fn complete_call(
    pool: &deadpool_postgres::Pool,
    scope: (Uuid, Uuid, Option<&[u8]>, Option<Uuid>),
    data: &Value,
    plan: CallPlan,
    login: (&crate::visit::Ledger, &Value),
) -> Res<Value> {
    match plan {
        CallPlan::ExecuteOutbound(prep) => {
            connector::outbound::complete(pool, *prep, scope.3, login).await
        }
        CallPlan::SettlePending(pending) => connector::settle(pool, scope, data, pending).await,
        CallPlan::ExecuteReadOwn(prep) => own::complete(pool, *prep,scope.3).await,
        CallPlan::ExecuteConnector(prep) => {
            connector::execute_and_settle(pool, scope.2, data, *prep,scope.3).await
        }
        CallPlan::ExecuteFunction(mut prep) => {
            for attempt in 0..8usize {
                let (raw_value, fuel) =
                    engine::execute(&prep.manifest, &prep.action, prep.envelope.clone()).await?;
                let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
                let (t, _) = begin_phase3_tx(
                    &mut db,
                    prep.uid,
                    prep.app,
                    prep.epoch,
                    &prep.package,
                    &prep.manifest,
                    Fault(403, "FUNCTION_DISABLED"),
                    scope.3,
                )
                .await?;
                let grant_ok = t
                    .query_opt(
                        "SELECT 1 FROM function_grant WHERE actor=$1 AND dream=$2 AND package=$3 AND frontend=$4 AND operation=$5 AND version=$6 FOR SHARE",
                        &[&prep.uid, &prep.app, &prep.package, &prep.source, &prep.name, &prep.version],
                    )
                    .await?
                    .is_some();
                if !grant_ok {
                    return Err(Fault(403, "FUNCTION_CONSENT_REQUIRED"));
                }
                let read_only = matches!(&prep.kind, PreparedKind::Record(spec) if spec.reading());
                if matches!(&prep.kind, PreparedKind::Record(_) | PreparedKind::Merge { .. }) {
                    let identity = &prep.envelope["identity"];
                    let member = crate::hotel::id(identity,"member")?;
                    if identity["roles"] != json!(business_roles(&t,prep.app,prep.uid,member).await?) {
                        return Err(Fault(403, "BUSINESS_IDENTITY_CHANGED"));
                    }
                    records::check_scope(&t,prep.app,&prep.package,&prep.action).await?;
                }
                let mut repeat_read = false;
                if let Some(row) = t
                    .query_opt(
                        "SELECT fingerprint,result FROM function_receipt WHERE actor=$1 AND dream=$2 AND request=$3",
                        &[&prep.uid, &prep.app, &prep.request],
                    )
                    .await?
                {
                    if row.get::<_, String>(0) != prep.fingerprint {
                        return Err(Fault(409, "IDEMPOTENCY_CONFLICT"));
                    }
                    if !read_only {
                        let mut out: Value = row.get(1);
                        out["replay"] = json!(true);
                        t.commit().await?;
                        return Ok(out);
                    }
                    repeat_read = true;
                }
                let final_value = match &mut prep.kind {
                    PreparedKind::Compute => raw_value,
                    PreparedKind::Record(spec) => spec.finalize(
                        &t,(prep.uid,prep.app,prep.epoch),&prep.manifest,&prep.envelope,raw_value,
                    ).await?,
                    PreparedKind::Daily {
                        key,
                        day,
                        amount,
                        revision,
                        expected,
                    } => {
                        if raw_value != *expected {
                            return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
                        }
                        if expected["awarded"] == true {
                            let inserted = t
                                .execute(
                                    "INSERT INTO function_award VALUES($1,$2,$3,$4,$5::text::date,$6,$7) ON CONFLICT DO NOTHING",
                                    &[&prep.instance, &prep.app, &prep.uid, &prep.name, &*day, &*amount, &prep.request],
                                )
                                .await?
                                == 1;
                            if !inserted {
                                if attempt + 1 < 8 {
                                    // A concurrent daily claim won while WASM ran outside DB;
                                    // refresh balance/claimed state and re-run outside DB tx.
                                    let previous = history::apply(
                                        &t,
                                        prep.uid,
                                        prep.app,
                                        "read",
                                        &json!({"key":&*key}),
                                    )
                                    .await?;
                                    let balance = if previous["value"].is_null() {
                                        0
                                    } else {
                                        previous["value"]["balance"]
                                            .as_i64()
                                            .filter(|b| *b >= 0)
                                            .ok_or(Fault(503, "INVALID_LEDGER"))?
                                    };
                                    prep.envelope["state"] =
                                        json!({"claimed":true,"balance":balance});
                                    *revision = previous["revision"].clone();
                                    *expected = json!({"balance":balance,"awarded":false,"amount":0,"day":&*day});
                                    drop(t);
                                    drop(db);
                                    continue;
                                }
                                return Err(Fault(409, "WRITE_CONFLICT"));
                            }
                            history::apply(
                                &t,
                                prep.uid,
                                prep.app,
                                "write",
                                &json!({"key":&*key,"revision":*revision,"request":Uuid::new_v4(),"value":{"balance":raw_value["balance"]}}),
                            )
                            .await?;
                        }
                        raw_value
                    }
                    PreparedKind::Merge { spec, prep: mp } => {
                        match spec
                            .finalize(
                                &t,
                                (prep.uid, prep.app, prep.epoch),
                                &prep.manifest,
                                mp,
                                raw_value,
                            )
                            .await
                        {
                            Ok(val) => val,
                            Err(Fault(409, "WRITE_CONFLICT")) if attempt + 1 < 8 => {
                                // Another concurrent merge committed while WASM ran outside DB;
                                // re-snapshot cleanly and retry outside any DB transaction.
                                let refreshed = spec
                                    .refresh(
                                        &t,
                                        (prep.uid, prep.app, prep.epoch),
                                        &prep.manifest,
                                        prep.envelope.clone(),
                                    )
                                    .await?;
                                prep.envelope = refreshed.envelope.clone();
                                *mp = refreshed;
                                drop(t);
                                drop(db);
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                };
                let out = json!({
                    "name":prep.name,"version":prep.version,"request":prep.request,
                    "replay":false,"value":final_value
                });
                // A repeated read re-evaluates the live scope and reruns the
                // business function. No read result survives in the receipt.
                if !repeat_read {
                    let receipt = if read_only { &Value::Null } else { &out };
                    t.execute(
                        "INSERT INTO function_receipt(actor,dream,request,fingerprint,result) VALUES($1,$2,$3,$4,$5)",
                        &[&prep.uid, &prep.app, &prep.request, &prep.fingerprint, receipt],
                    )
                    .await?;
                }
                audit(
                    &t,
                    prep.uid,
                    "callFunction",
                    json!({
                        "dream":prep.app,"package":prep.package,"name":prep.name,
                        "version":prep.version,"source":prep.source,"request":prep.request,
                        "fuel":fuel,"network":"off"
                    }),
                )
                .await?;
                t.commit().await?;
                return Ok(out);
            }
            Err(Fault(409, "WRITE_CONFLICT"))
        }
    }
}

// Resolve only active declarations with effective grants. A pending paid
// confirmation is never advertised as a general capability.
pub(crate) async fn authorized(
    t: &Transaction<'_>,
    instance: Uuid,
    trusted: Option<&[u8]>,
    uid: Uuid,
    app: Uuid,
    run:Option<Uuid>,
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
    let features=crate::program::features(&m);
    for &cap in &features {
        if !permitted(t,uid,app,cap).await? { return Ok(Vec::new()); }
    }
    match crate::hotel::edition_grants::recheck(t,uid,app,&package,&features,run).await {
        Ok(())=>{},
        Err(Fault(403,_))=>return Ok(Vec::new()),
        Err(other)=>return Err(other),
    }
    let access = permitted(t, uid, app, "read").await? && permitted(t, uid, app, "write").await?;
    let mut functions = Vec::new();
    for row in rows {
        let source: String = row.get(1);
        let name: String = row.get(2);
        let version: i64 = row.get(3);
        let input = json!({"name":name,"source":source,"actionVersion":version});
        let a = declared(&m, "functionAccess", &input)?;
        if let Err(e) = records::check_scope(t,app,&package,a).await {
            if e.0 == 403 { continue; }
            return Err(e);
        }
        match operation(&m, a)? {
            Operation::Record(spec) if !permitted(t,uid,app,spec.capability()).await? => continue,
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
