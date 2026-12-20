use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Runtime {
    pub subscriptions: Option<i32>,
    pub interval_ms: Option<i32>,
    pub records_per_minute: Option<i32>,
    pub functions_per_minute: Option<i32>,
    pub upload_bytes: Option<i32>,
    pub location_interval_ms: Option<i32>,
    pub clipboard_bytes: Option<i32>,
    pub connections: Option<i32>,
    pub streams: Option<i32>,
    pub traffic: Option<i32>,
}
impl Runtime {
    fn validate(&self) -> Res<()> {
        for (n, low, high) in [
            (self.subscriptions, 0, 1_000_000),
            (self.interval_ms, 250, 60_000),
            (self.records_per_minute, 0, 10_000_000),
            (self.functions_per_minute, 0, 10_000_000),
            (self.upload_bytes, 0, 1_073_741_824),
            (self.location_interval_ms, 1000, 600_000),
            (self.clipboard_bytes, 0, 8_388_608),
            (self.connections, 0, 4096),
            (self.streams, 0, 4096),
            (self.traffic, 0, 1_073_741_824),
        ] {
            if n.is_some_and(|n| !(low..=high).contains(&n)) {
                return Err(BAD);
            }
        }
        Ok(())
    }
}
pub(super) async fn set(
    t: &Transaction<'_>,
    level: &str,
    who: Option<Uuid>,
    value: &Value,
) -> Res<Value> {
    if value.is_null() {
        t.execute(
            "DELETE FROM sdk_budget WHERE scope=$1 AND target IS NOT DISTINCT FROM $2",
            &[&level, &who],
        )
        .await?;
    } else {
        let b: Runtime = serde_json::from_value(value.clone()).map_err(|_| BAD)?;
        b.validate()?;
        t.execute("INSERT INTO sdk_budget(scope,target,subscriptions,interval_ms,records_per_minute,functions_per_minute,upload_bytes,connections,streams,traffic,clipboard_bytes,location_interval_ms)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(scope,target) DO UPDATE SET subscriptions=excluded.subscriptions,
            interval_ms=excluded.interval_ms,records_per_minute=excluded.records_per_minute,
            functions_per_minute=excluded.functions_per_minute,upload_bytes=excluded.upload_bytes,
            connections=excluded.connections,streams=excluded.streams,traffic=excluded.traffic,clipboard_bytes=excluded.clipboard_bytes,location_interval_ms=excluded.location_interval_ms",
            &[&level,&who,&b.subscriptions,&b.interval_ms,&b.records_per_minute,&b.functions_per_minute,&b.upload_bytes,&b.connections,&b.streams,&b.traffic,&b.clipboard_bytes,&b.location_interval_ms]).await?;
    }
    Ok(json!({"scope":level,"target":who,"runtime":value}))
}
pub(super) async fn read(t: &Transaction<'_>, scope: Option<Uuid>, result: &mut Value) -> Res<()> {
    result["budgets"]=list(t.query("SELECT jsonb_build_object('scope',scope,'target',target,'runtime',
         jsonb_build_object('subscriptions',subscriptions,'intervalMs',interval_ms,'recordsPerMinute',records_per_minute,
          'functionsPerMinute',functions_per_minute,'uploadBytes',upload_bytes,'connections',connections,'streams',streams,'traffic',traffic,'clipboardBytes',clipboard_bytes,'locationIntervalMs',location_interval_ms))
        FROM sdk_budget WHERE ($1::uuid IS NULL AND scope<>'member') OR
         (scope='member' AND EXISTS(SELECT 1 FROM app_member WHERE dream=$1 AND member=target))
        ORDER BY scope,target LIMIT 1000",&[&scope]).await?);
    Ok(())
}
const BUDGET:&str="SELECT DISTINCT ON(scope) scope,subscriptions,interval_ms,records_per_minute,functions_per_minute,upload_bytes,clipboard_bytes,location_interval_ms FROM sdk_budget
    WHERE(scope='person' AND (target IS NULL OR target=$1))
       OR(scope='dream' AND (target IS NULL OR target=$2))
       OR(scope='member' AND target=(SELECT member FROM app_member WHERE account=$1 AND dream=$2))
    ORDER BY scope,target NULLS LAST";

pub(crate) async fn runtime(t: &Transaction<'_>, user: Uuid, app: Uuid) -> Res<Runtime> {
    let mut b = Runtime::default();
    fn min(a: Option<i32>, b: Option<i32>) -> Option<i32> {
        a.into_iter().chain(b).min()
    }
    for r in t.query(BUDGET, &[&user, &app]).await? {
        b.subscriptions = min(b.subscriptions, r.get(1));
        b.interval_ms = b
            .interval_ms
            .into_iter()
            .chain(r.get::<_, Option<i32>>(2))
            .max();
        b.records_per_minute = min(b.records_per_minute, r.get(3));
        b.functions_per_minute = min(b.functions_per_minute, r.get(4));
        b.upload_bytes = min(b.upload_bytes, r.get(5));
        b.clipboard_bytes = min(b.clipboard_bytes, r.get(6));
        b.location_interval_ms = b
            .location_interval_ms
            .into_iter()
            .chain(r.get::<_, Option<i32>>(7))
            .max();
    }
    Ok(b)
}
pub(crate) async fn check_upload(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    bytes: i32,
) -> Res<()> {
    if runtime(t, user, app)
        .await?
        .upload_bytes
        .is_some_and(|n| bytes > n)
    {
        return Err(Fault(413, "UPLOAD_LIMIT_EXCEEDED"));
    }
    Ok(())
}
#[derive(Clone, Copy)]
pub(crate) enum Unit {
    Subscription,
    Record,
    Function,
}
pub(crate) async fn enforce(t: &Transaction<'_>, user: Uuid, app: Uuid, unit: Unit) -> Res<()> {
    let (index,sql,reason)=match unit{
        Unit::Subscription=>(1,"SELECT count(*) FROM managed_subscription WHERE ($3='dream' OR actor=$1) AND ($3='person' OR dream=$2)
          AND generation=(SELECT epoch FROM hotel_instance) AND touched>=clock_timestamp()-interval '5 minutes'","SUBSCRIPTION_LIMIT"),
        Unit::Record=>(3,"SELECT coalesce(sum(units),0) FROM managed_meter WHERE ($3='dream' OR actor=$1) AND ($3='person' OR dream=$2)
          AND minute=floor(extract(epoch from statement_timestamp())/60)::bigint","RECORD_RATE_LIMIT"),
        Unit::Function=>(4,"SELECT coalesce(sum(units),0) FROM function_meter WHERE operation='' AND ($3='dream' OR actor=$1) AND ($3='person' OR dream=$2)
          AND minute=floor(extract(epoch from statement_timestamp())/60)::bigint","FUNCTION_RATE_LIMIT"),
    };
    for row in t.query(BUDGET, &[&user, &app]).await? {
        let Some(cap) = row.get::<_, Option<i32>>(index) else {
            continue;
        };
        let scope: &str = row.get(0);
        // The hotel holds the actor row, so all windows of an account
        // serialize. Take an additional lock for a budget shared among
        // accounts. Recount after waiting, under READ COMMITTED.
        if scope == "dream" {
            t.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,670))",
                &[&app.to_string()],
            )
            .await?;
        }
        let used: i64 = t.query_one(sql, &[&user, &app, &scope]).await?.get(0);
        if used > i64::from(cap) {
            return Err(Fault(429, reason));
        }
    }
    Ok(())
}

// The exclusive policy lock excludes new chunks and final commits while
// outstanding reservations are rechecked. Physical chunks are then handled
// by the same expiry/reclamation code as an explicit user cancellation.
pub(super) async fn revoke(
    t: &Transaction<'_>,
    scope: Option<Uuid>,
    cmd: &str,
    d: &Value,
    audit: &Value,
) -> Res<Value> {
    if !matches!(
        cmd,
        "setSdkPolicy" | "setMembership" | "setQuota" | "decideAccess"
    ) {
        return Ok(json!({}));
    }
    let mut app = scope;
    let mut account = None;
    if cmd == "setQuota" {
        match d["scope"].as_str() {
            Some("dream") if !d["target"].is_null() => app = Some(id(d, "target")?),
            Some("person") if !d["target"].is_null() => account = Some(id(d, "target")?),
            Some("member") => {
                account = Some(
                    t.query_one(
                        "SELECT account FROM app_member WHERE dream=$1 AND member=$2",
                        &[&app, &id(d, "target")?],
                    )
                    .await?
                    .get(0),
                )
            }
            _ => (),
        }
    } else if cmd == "decideAccess" {
        if !d["cap"].as_str().is_some_and(|op| DREAM.contains(&op)) {
            return Ok(json!({}));
        }
        app = Some(id(d, "target")?);
    } else if d.get("forDream").is_some() && cmd == "setSdkPolicy" {
        app = Some(id(d, "forDream")?);
    }
    let mut subscriptions = 0;
    let mut uploads = 0;
    let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&account, &app];
    let changed = |key: &str| {
        cmd != "setSdkPolicy"
            || audit["caps"]
                .as_array()
                .is_some_and(|v| v.iter().any(|x| x == key))
    };
    if changed("read") || changed("open") {
        let rows=t.query("SELECT DISTINCT actor,dream FROM managed_subscription WHERE ($1::uuid IS NULL OR actor=$1)
            AND ($2::uuid IS NULL OR dream=$2)",params).await?;
        for row in rows {
            let user: Uuid = row.get(0);
            let dream: Uuid = row.get(1);
            if !on(t, user, dream, "open").await? || !on(t, user, dream, "read").await? {
                subscriptions += t
                    .execute(
                        "DELETE FROM managed_subscription WHERE actor=$1 AND dream=$2",
                        &[&user, &dream],
                    )
                    .await?;
            }
        }
    }
    if changed("fileUpload") || changed("open") {
        let rows=t.query("SELECT id,traveler_id,dream_id,bytes FROM attachment WHERE committed IS NULL AND NOT cancelled AND expires>now()
          AND epoch=(SELECT epoch FROM hotel_instance) AND ($1::uuid IS NULL OR traveler_id=$1) AND ($2::uuid IS NULL OR dream_id=$2)
          ORDER BY created DESC,id",params).await?;
        for row in rows {
            let file: Uuid = row.get(0);
            let user: Uuid = row.get(1);
            let dream: Uuid = row.get(2);
            let bytes: i32 = row.get(3);
            if !on(t, user, dream, "open").await?
                || !on(t, user, dream, "fileUpload").await?
                || runtime(t, user, dream)
                    .await?
                    .upload_bytes
                    .is_some_and(|n| bytes > n)
                || (cmd == "setQuota" && limits(t, user, dream, false).await?.exceeded)
            {
                uploads += t
                    .execute(
                        "UPDATE attachment SET cancelled=true WHERE id=$1 AND committed IS NULL",
                        &[&file],
                    )
                    .await?;
            }
        }
    }
    let connections = crate::network::invalidate(t, app, account).await?;
    Ok(
        json!({"cancelledUploads":uploads,"closedSubscriptions":subscriptions,"closedConnections":connections}),
    )
}
async fn on(t: &Transaction<'_>, user: Uuid, dream: Uuid, op: &str) -> Res<bool> {
    match allowed(t, user, Some(dream), op).await {
        Ok(()) => Ok(true),
        Err(Fault(403, _)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Aggregate only the effective ceiling and remaining allowance. Never send
/// identities, raw per-layer consumption or policy rules to a guest.
pub(super) async fn snapshot(t: &Transaction<'_>, user: Uuid, app: Uuid) -> Res<Value> {
    let sql=format!("WITH scoped AS ({BUDGET}), caps AS (
      SELECT * FROM scoped UNION ALL SELECT 'member',m.subscriptions,m.interval_ms,m.per_minute,
      CASE WHEN f.enabled THEN f.per_minute ELSE 0 END,1073741824,8388608,1000 FROM managed_policy m CROSS JOIN function_policy f
    ), budget AS (
      SELECT c.*,
        CASE WHEN subscriptions IS NOT NULL THEN subscriptions-(SELECT count(*) FROM managed_subscription
          WHERE (c.scope='dream' OR actor=$1) AND (c.scope='person' OR dream=$2)
          AND generation=(SELECT epoch FROM hotel_instance) AND touched>=statement_timestamp()-interval '5 minutes') END AS rem_subscriptions,
        CASE WHEN records_per_minute IS NOT NULL THEN records_per_minute-(SELECT coalesce(sum(units),0) FROM managed_meter
          WHERE (c.scope='dream' OR actor=$1) AND (c.scope='person' OR dream=$2)
          AND minute=floor(extract(epoch from statement_timestamp())/60)::bigint) END AS rem_records,
        CASE WHEN functions_per_minute IS NOT NULL THEN functions_per_minute-(SELECT coalesce(sum(units),0) FROM function_meter
          WHERE (c.scope='dream' OR actor=$1) AND (c.scope='person' OR dream=$2)
          AND operation='' AND minute=floor(extract(epoch from statement_timestamp())/60)::bigint) END AS rem_functions
      FROM caps c)
    SELECT jsonb_build_object(
      'subscriptions', min(subscriptions),'remainingSubscriptions',greatest(0,min(rem_subscriptions)),
      'recordsPerMinute',min(records_per_minute),'remainingRecordUnits',greatest(0,min(rem_records)),
      'functionsPerMinute',min(functions_per_minute),'remainingFunctions',greatest(0,min(rem_functions)),
      'intervalMs',max(interval_ms),'uploadBytes',min(upload_bytes),'clipboardBytes',min(clipboard_bytes),'locationIntervalMs',max(location_interval_ms)
    ) FROM budget");
    Ok(t.query_one(&sql, &[&user, &app]).await?.get(0))
}
