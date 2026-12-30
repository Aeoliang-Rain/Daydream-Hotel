//! Protocol 5 cloud databases. The hotel binds the package and principal
//! before dispatch. Every access is scoped to one signed database and epoch.
use crate::{Fault, Res, digest, history};
use deadpool_postgres::Transaction;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub(crate) mod attachment_access;
mod mutation;
pub(crate) use mutation::{FunctionRecord, Merge, PreparedMerge, check_scope};
mod read;
mod schema;
pub(crate) mod sync;
use schema::Schema;

const BAD: Fault = Fault(400, "INVALID_RECORD");
const DENY: Fault = Fault(403, "RECORD_DENIED");
const STALE: Fault = Fault(409, "RECORD_SCHEMA_CHANGED");
const INVALID_CURSOR: Fault = Fault(409, "SUBSCRIPTION_RESET");
const LIMIT: Fault = Fault(429, "RECORD_RATE_LIMIT");
const SIZE: Fault = Fault(413, "RECORD_TOO_LARGE");
const PAGE: usize = 32;

pub(crate) fn validate(value: &Value) -> Res<()> {
    Schema::parse(value).map(|_| ())
}

// Data shape and privacy classification may not be silently reinterpreted
// across compatible editions. Queries have a separate name/version lock.
fn contract(db: &Value) -> Res<(String, Schema)> {
    if db["encryption"] == "server_password_wrapped" {
        return Err(Fault(403, "PASSWORD_WRAPPED_UNREADABLE"));
    }
    if db["kind"] != "database" || db["location"] != "cloud" || db["encrypted"] != false {
        return Err(BAD);
    }
    match db["classification"].as_str() {
        Some("private") if db["privacy"].is_object() => {}
        Some("ordinary") if db["privacy"].is_null() => {}
        _ => return Err(BAD),
    }
    // Privacy adds an independent read prompt, never a second row policy.
    let schema = Schema::parse(&db["schema"])?;
    let mut shape = db["schema"].clone();
    shape.as_object_mut().ok_or(BAD)?.remove("queries");
    // An explicit default is equivalent to an omitted default. Hash the
    // resolved contract, never a request for a different permission.
    for (name, table) in &schema.tables {
        shape["tables"][name]["mode"] = json!(table.mode.name());
        shape["tables"][name]["permission"] = json!(table.permission);
    }
    let identity = json!([
        db["access"],
        db["classification"],
        db["privacy"]["revision"],
        shape
    ]);
    Ok((fingerprint(&identity), schema))
}
fn fingerprint(v: &Value) -> String {
    digest(v.to_string().as_bytes())
}

pub(crate) fn preview(m: &Value) -> Res<Value> {
    let mut out = json!({});
    for db in m["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r.get("schema").is_some())
    {
        let (_, schema) = contract(db)?;
        let key = db["id"].as_str().ok_or(BAD)?;
        out[key] = json!(
            schema
                .tables
                .iter()
                .map(|(name, table)| (name, table.description()))
                .collect::<BTreeMap<_, _>>()
        );
    }
    Ok(out)
}

pub(crate) async fn publish(t: &Transaction<'_>, app: Uuid, package: &str, m: &Value) -> Res<()> {
    let Some(resources) = m["resources"].as_array() else {
        return Ok(());
    };
    for db in resources.iter().filter(|db| db.get("schema").is_some()) {
        let name = db["id"].as_str().ok_or(BAD)?;
        let (shape, schema) = contract(db)?;
        let cfg = settings(t).await?;
        let mut modes = Vec::new();
        let mut tables = json!({});
        for (key, table) in &schema.tables {
            if !cfg.modes.iter().any(|m| m == table.mode.name()) {
                return Err(Fault(409, "TABLE_MODE_DISABLED"));
            }
            modes.push(table.mode.name().to_owned());
            tables[key] = table.description();
        }
        t.execute("INSERT INTO managed_contract(dream,resource,shape,modes,tables) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
           &[&app,&name,&shape,&modes,&tables]).await?;
        registered(t, app, name, &shape).await?;
        for (key, query) in &schema.queries {
            let hash = fingerprint(&db["schema"]["queries"][key]);
            let version = i64::from(query.version);
            let row=t.query_opt("INSERT INTO managed_query AS q VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (dream,resource,name,version) DO UPDATE SET fingerprint=excluded.fingerprint
                 WHERE q.fingerprint=excluded.fingerprint RETURNING version",
                 &[&app,&name,&key,&version,&hash]).await?;
            if row.is_none() {
                return Err(Fault(409, "QUERY_VERSION_REUSED"));
            }
        }
    }
    mutation::publish_scopes(t, app, package, m).await
}
pub(crate) async fn function_contract(t: &Transaction<'_>, app: Uuid, db: &Value) -> Res<()> {
    if db["access"] != "function" || db["classification"] != "ordinary" {
        return Err(DENY);
    }
    let (shape, _) = contract(db)?;
    registered(t, app, db["id"].as_str().ok_or(BAD)?, &shape).await
}

pub(crate) async fn advance_private(
    t: &Transaction<'_>,
    app: Uuid,
    db: &Value,
    old: Option<i64>,
) -> Res<()> {
    if !db["schema"].is_object() {
        return Ok(());
    }
    let mut previous = db.clone();
    if let Some(prior) = old {
        previous["privacy"]["revision"] = json!(prior);
    } else {
        previous["classification"] = json!("ordinary");
        previous["privacy"] = Value::Null;
    }
    let previous_shape = contract(&previous)?.0;
    let new_shape = contract(db)?.0;
    let name = db["id"].as_str().ok_or(BAD)?;
    t.execute(
        "UPDATE managed_contract SET shape=$3 WHERE dream=$1 AND resource=$2 AND shape=$4",
        &[&app, &name, &new_shape, &previous_shape],
    )
    .await?;
    Ok(())
}

async fn registered(t: &Transaction<'_>, app: Uuid, db: &str, shape: &str) -> Res<()> {
    t.query_opt(
        "SELECT 1 FROM managed_contract WHERE dream=$1 AND resource=$2 AND shape=$3 FOR SHARE",
        &[&app, &db, &shape],
    )
    .await?
    .ok_or(STALE)?;
    Ok(())
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    revision: i64,
    modes: Vec<String>,
    subscriptions: i32,
    interval_ms: i32,
    per_minute: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirm_affected: Option<i64>,
}
async fn settings(t: &Transaction<'_>) -> Res<Policy> {
    let r=t.query_one("SELECT revision,modes,subscriptions,interval_ms,per_minute FROM managed_policy FOR SHARE",&[]).await?;
    Ok(Policy {
        revision: r.get(0),
        modes: r.get(1),
        subscriptions: r.get(2),
        interval_ms: r.get(3),
        per_minute: r.get(4),
        confirm_affected: None,
    })
}
fn valid_modes(modes: &[String]) -> bool {
    modes.len() <= 3
        && modes
            .iter()
            .all(|s| matches!(s.as_str(), "strict" | "mixed" | "free"))
        && modes.iter().collect::<BTreeSet<_>>().len() == modes.len()
}

pub(crate) async fn policy(t: &Transaction<'_>, uid: Uuid, cmd: &str, d: &Value) -> Res<Value> {
    let mut current = settings(t).await?;
    if let Some(draft) = d.get("draft") {
        if cmd != "recordPolicy" || d.get("modes").is_some() {
            return Err(BAD);
        }
        d["private"].as_bool().ok_or(BAD)?;
        let shape = Schema::parse(draft)?;
        let mut tables = BTreeMap::new();
        for (name, table) in shape.tables {
            if !current.modes.iter().any(|m| m == table.mode.name()) {
                return Err(Fault(409, "TABLE_MODE_DISABLED"));
            }
            tables.insert(name, table.description());
        }
        // Validation is advisory. Only a signed release can create tables
        // and it must independently recheck the policy inside its transaction.
        return Ok(json!({"revision":current.revision,"tables":tables}));
    }
    let mut admin = false;
    if cmd == "setRecordPolicy" || d.get("modes").is_some() {
        t.query_opt(
            "SELECT 1 FROM traveler WHERE id=$1 AND enabled AND operator",
            &[&uid],
        )
        .await?
        .ok_or(DENY)?;
        admin = true;
    }
    if !admin {
        return Ok(json!(current));
    }
    let modes: Vec<String> = serde_json::from_value(d["modes"].clone()).map_err(|_| BAD)?;
    if !valid_modes(&modes) {
        return Err(BAD);
    }
    let affected: i64 = t
        .query_one(
            "SELECT count(*) FROM managed_contract WHERE NOT (modes <@ $1::text[])",
            &[&modes],
        )
        .await?
        .get(0);
    if cmd == "recordPolicy" {
        let offset = d
            .get("offset")
            .map_or(Some(0), Value::as_i64)
            .filter(|n| *n >= 0 && *n <= affected)
            .ok_or(BAD)?;
        let rows=t.query("SELECT dream,resource,modes,tables FROM managed_contract WHERE NOT (modes <@ $1::text[]) ORDER BY dream,resource LIMIT 100 OFFSET $2",&[&modes,&offset]).await?;
        let mut result = json!(current);
        result["affected"] = json!(affected);
        result["databases"]=json!(rows.iter().map(|r|json!({"dream":r.get::<_,Uuid>(0),"resource":r.get::<_,String>(1),"modes":r.get::<_,Vec<String>>(2),"tables":r.get::<_,Value>(3)})).collect::<Vec<_>>());
        return Ok(result);
    }
    let proposal: Policy = serde_json::from_value(d.clone()).map_err(|_| BAD)?;
    if proposal.revision != current.revision
        || (affected > 0 && proposal.confirm_affected != Some(affected))
    {
        return Err(Fault(409, "RECORD_POLICY_REVIEW"));
    }
    if !(0..=128).contains(&proposal.subscriptions)
        || !(250..=60000).contains(&proposal.interval_ms)
        || !(0..=100000).contains(&proposal.per_minute)
    {
        return Err(BAD);
    }
    current = proposal;
    current.revision += 1;
    current.confirm_affected = None;
    t.execute("UPDATE managed_policy SET revision=$1,modes=$2,subscriptions=$3,interval_ms=$4,per_minute=$5",
        &[&current.revision,&current.modes,&current.subscriptions,&current.interval_ms,&current.per_minute]).await?;
    sync::invalidate_disabled(t, &current.modes).await?;
    let result = json!(current);
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES ($1,'setRecordPolicy',$2)",
        &[&uid, &result],
    )
    .await?;
    Ok(result)
}

struct Context<'a> {
    app: Uuid,
    actor: Uuid,
    elevation: Option<mutation::Elevation>,
    db: &'a str,
    epoch: i64,
    schema: Schema,
    cfg: Policy,
    policy_revision: i64,
    session: String,
    subscription: String,
}
impl Context<'_> {
    fn table(&self, name: &str) -> Res<&schema::Table> {
        let table = self.schema.table(name)?;
        if !self.cfg.modes.iter().any(|k| k == table.mode.name()) {
            return Err(Fault(403, "TABLE_MODE_DISABLED"));
        }
        Ok(table)
    }
    async fn meter(&self, t: &Transaction<'_>, units: i32) -> Res<()> {
        crate::control::meter_records_limited(t, self.actor, self.app, units, self.cfg.per_minute).await
    }
}
fn revision(row: Uuid, change: i64) -> String {
    fingerprint(&json!([row, change]))
}

// Private resources require a hotel-issued, purpose-bound D07 decision.
// No renderer flag, function name or AI-supplied value can substitute for it.
fn direct_access(resource: &Value) -> Res<()> {
    if resource["access"] != "owner" {
        return Err(DENY);
    }
    if resource["classification"] != "ordinary" {
        return Err(Fault(403, "PRIVACY_REQUIRED"));
    }
    Ok(())
}

pub(crate) async fn run(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    m: &Value,
    data: &Value,
) -> Res<Value> {
    let db = data["resource"].as_str().ok_or(BAD)?;
    if m["resources"].as_array().is_some_and(|a| {
        a.iter()
            .any(|r| r["id"] == db && r["encryption"] == "server_password_wrapped")
    }) {
        return Err(Fault(403, "PASSWORD_WRAPPED_UNREADABLE"));
    }
    let resource = m["resources"]
        .as_array()
        .and_then(|a| a.iter().find(|r| r["id"] == db && r["schema"].is_object()))
        .ok_or(DENY)?;
    direct_access(resource)?;
    authorized(t, uid, app, epoch, m, data).await
}

// Private object reads reach this function only through the hotel gate.
pub(crate) async fn authorized(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    m: &Value,
    data: &Value,
) -> Res<Value> {
    let ctx = context(t, uid, app, epoch, m, data).await?;
    let op = &data["operation"];
    if op.to_string().len() > 128 * 1024 {
        return Err(SIZE);
    }
    let writing = op["kind"] == "commit";
    // Serialize mutations with snapshots in the same database. A restore
    // already holds the exclusive generation lock before any row is copied.
    ctx.lock(t, writing).await?;
    if writing {
        mutation::commit(t, &ctx, op).await
    } else {
        read::dispatch(t, &ctx, op).await
    }
}

async fn context<'a>(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    m: &Value,
    data: &'a Value,
) -> Res<Context<'a>> {
    if data["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    if m["sdk"] != 5 || data.get("sql").is_some() {
        return Err(BAD);
    }
    let db = data["resource"].as_str().ok_or(BAD)?;
    if m["resources"].as_array().is_some_and(|a| {
        a.iter()
            .any(|r| r["id"] == db && r["encryption"] == "server_password_wrapped")
    }) {
        return Err(Fault(403, "PASSWORD_WRAPPED_UNREADABLE"));
    }
    let resource = m["resources"]
        .as_array()
        .and_then(|a| a.iter().find(|r| r["id"] == db && r["schema"].is_object()))
        .ok_or(DENY)?;
    if resource["access"] != "owner" {
        return Err(DENY);
    }
    let (shape, schema) = contract(resource)?;
    registered(t, app, db, &shape).await?;
    let member: Uuid = t
        .query_opt(
            "SELECT member FROM app_member WHERE dream=$1 AND account=$2 FOR SHARE",
            &[&app, &uid],
        )
        .await?
        .ok_or(DENY)?
        .get(0);
    let policy_revision: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance FOR SHARE", &[])
        .await?
        .get(0);
    let mut cfg = settings(t).await?;
    let runtime = crate::control::runtime(t, uid, app).await?;
    cfg.subscriptions = cfg
        .subscriptions
        .min(runtime.subscriptions.unwrap_or(i32::MAX));
    cfg.per_minute = cfg
        .per_minute
        .min(runtime.records_per_minute.unwrap_or(i32::MAX));
    cfg.interval_ms = cfg.interval_ms.max(runtime.interval_ms.unwrap_or(0));
    Ok(Context {
        app,
        actor: uid,
        elevation: None,
        db,
        epoch,
        schema,
        policy_revision,
        cfg,
        session: fingerprint(&json!([app, db, member, data["digest"], epoch])),
        subscription: fingerprint(&json!([
            app,
            db,
            member,
            data["digest"],
            epoch,
            data["run"]
        ])),
    })
}
impl Context<'_> {
    async fn lock(&self, t: &Transaction<'_>, writing: bool) -> Res<()> {
        t.execute(
            if writing {
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 1105))"
            } else {
                "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 1105))"
            },
            &[&format!("{}/{}", self.app, self.db)],
        )
        .await?;
        Ok(())
    }
}
