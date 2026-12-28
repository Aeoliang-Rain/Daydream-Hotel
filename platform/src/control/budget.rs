use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Runtime {
    pub subscriptions: Option<i32>,
    pub interval_ms: Option<i32>,
    pub background_seconds: Option<i32>,
    pub background_interval_ms: Option<i32>,
    pub compute_slots: Option<i32>,
    #[serde(rename = "computeMemoryMiB")]
    pub compute_memory_mib: Option<i32>,
    pub compute_buffer: Option<i32>,
    pub compute_time_ms: Option<i32>,
    pub compute_idle_ms: Option<i32>,
    pub compute_input: Option<i32>,
    pub compute_output: Option<i32>,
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
    pub(crate) fn background_available(&self) -> bool {
        self.background_seconds != Some(0)
            && self.compute_slots != Some(0)
            && self.compute_time_ms != Some(0)
            && self.compute_memory_mib != Some(0)
            && self.compute_idle_ms.unwrap_or(300000) > self.background_interval_ms.unwrap_or(2500)
    }
    fn validate(&self) -> Res<()> {
        for (n, low, high) in [
            (self.subscriptions, 0, 1_000_000),
            (self.interval_ms, 250, 60_000),
            (self.background_seconds, 0, 3600),
            (self.background_interval_ms, 1000, 60000),
            (self.compute_slots, 0, 8),
            (self.compute_memory_mib, 0, 16),
            (self.compute_buffer, 0, 262144),
            (self.compute_time_ms, 0, 30000),
            (self.compute_idle_ms, 1000, 300000),
            (self.compute_input, 0, 16384),
            (self.compute_output, 0, 65536),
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
        t.execute("INSERT INTO sdk_budget(scope,target,subscriptions,interval_ms,records_per_minute,functions_per_minute,upload_bytes,connections,streams,traffic,clipboard_bytes,location_interval_ms,compute_slots,compute_memory_mib,compute_buffer,compute_time_ms,compute_idle_ms,compute_input,compute_output,background_seconds,background_interval_ms)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21) ON CONFLICT(scope,target) DO UPDATE SET subscriptions=excluded.subscriptions,
            interval_ms=excluded.interval_ms,records_per_minute=excluded.records_per_minute,
            functions_per_minute=excluded.functions_per_minute,upload_bytes=excluded.upload_bytes,
            connections=excluded.connections,streams=excluded.streams,traffic=excluded.traffic,clipboard_bytes=excluded.clipboard_bytes,location_interval_ms=excluded.location_interval_ms,compute_slots=excluded.compute_slots,compute_memory_mib=excluded.compute_memory_mib,compute_buffer=excluded.compute_buffer,compute_time_ms=excluded.compute_time_ms,compute_idle_ms=excluded.compute_idle_ms,compute_input=excluded.compute_input,compute_output=excluded.compute_output,background_seconds=excluded.background_seconds,background_interval_ms=excluded.background_interval_ms",
            &[&level,&who,&b.subscriptions,&b.interval_ms,&b.records_per_minute,&b.functions_per_minute,&b.upload_bytes,&b.connections,&b.streams,&b.traffic,&b.clipboard_bytes,&b.location_interval_ms,&b.compute_slots,&b.compute_memory_mib,&b.compute_buffer,&b.compute_time_ms,&b.compute_idle_ms,&b.compute_input,&b.compute_output,&b.background_seconds,&b.background_interval_ms]).await?;
    }
    Ok(json!({"scope":level,"target":who,"runtime":value}))
}
pub(super) async fn read(t: &Transaction<'_>, scope: Option<Uuid>, result: &mut Value) -> Res<()> {
    result["budgets"]=list(t.query("SELECT jsonb_build_object('scope',scope,'target',target,'runtime',
         jsonb_build_object('subscriptions',subscriptions,'intervalMs',interval_ms,'recordsPerMinute',records_per_minute,
          'functionsPerMinute',functions_per_minute,'uploadBytes',upload_bytes,'connections',connections,'streams',streams,'traffic',traffic,'clipboardBytes',clipboard_bytes,'locationIntervalMs',location_interval_ms,'computeSlots',compute_slots,'computeMemoryMiB',compute_memory_mib,'computeBuffer',compute_buffer,'computeTimeMs',compute_time_ms,'computeIdleMs',compute_idle_ms,'computeInput',compute_input,'computeOutput',compute_output,'backgroundSeconds',background_seconds,'backgroundIntervalMs',background_interval_ms))
        FROM sdk_budget WHERE ($1::uuid IS NULL AND scope<>'member') OR
         (scope='member' AND EXISTS(SELECT 1 FROM app_member WHERE dream=$1 AND member=target))
        ORDER BY scope,target LIMIT 1000",&[&scope]).await?);
    Ok(())
}
const BUDGET:&str="SELECT DISTINCT ON(scope) scope,subscriptions,interval_ms,records_per_minute,functions_per_minute,upload_bytes,clipboard_bytes,location_interval_ms,compute_slots,compute_memory_mib,compute_buffer,compute_time_ms,compute_idle_ms,compute_input,compute_output,background_seconds,background_interval_ms FROM sdk_budget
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
        b.background_seconds = min(b.background_seconds, r.get(15));
        b.background_interval_ms = b
            .background_interval_ms
            .into_iter()
            .chain(r.get::<_, Option<i32>>(16))
            .max();
        b.compute_slots = min(b.compute_slots, r.get(8));
        b.compute_memory_mib = min(b.compute_memory_mib, r.get(9));
        b.compute_buffer = min(b.compute_buffer, r.get(10));
        b.compute_time_ms = min(b.compute_time_ms, r.get(11));
        b.compute_idle_ms = min(b.compute_idle_ms, r.get(12));
        b.compute_input = min(b.compute_input, r.get(13));
        b.compute_output = min(b.compute_output, r.get(14));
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

pub(crate) async fn compute_limits(t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<Value> {
    let b = runtime(t, uid, app).await?;
    Ok(json!({
        "computeSlots":b.compute_slots.unwrap_or(8),
        "computeMemoryMiB":b.compute_memory_mib.unwrap_or(16),
        "computeBuffer":b.compute_buffer.unwrap_or(262144),
        "computeTimeMs":b.compute_time_ms.unwrap_or(30000),
        "computeIdleMs":b.compute_idle_ms.unwrap_or(300000),
        "computeInput":b.compute_input.unwrap_or(16384),
        "computeOutput":b.compute_output.unwrap_or(65536),
    }))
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
    t: &deadpool_postgres::Transaction<'_>,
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
    // The policy write lock keeps the eligibility snapshot stable. Fetch bounded
    // batches from one cursor per relation instead of collecting all actors.
    const BATCH: i32 = 128;
    if changed("read") || changed("open") {
        let cursor = t.bind(
            "SELECT DISTINCT actor,dream FROM managed_subscription WHERE ($1::uuid IS NULL OR actor=$1)
              AND ($2::uuid IS NULL OR dream=$2)",
            params,
        ).await?;
        loop {
            let rows = t.query_portal(&cursor, BATCH).await?;
            let mut actors = Vec::new();
            let mut dreams = Vec::new();
            for row in &rows {
                let user: Uuid = row.get(0);
                let dream: Uuid = row.get(1);
                if !on(t, user, dream, &["open", "read"]).await? {
                    actors.push(user);
                    dreams.push(dream);
                }
            }
            if !actors.is_empty() {
                subscriptions += t.execute(
                    "DELETE FROM managed_subscription s USING unnest($1::uuid[],$2::uuid[]) p(actor,dream)
                     WHERE s.actor=p.actor AND s.dream=p.dream",
                    &[&actors, &dreams],
                ).await?;
            }
            if rows.len() < BATCH as usize {
                break;
            }
        }
    }
    if changed("fileUpload") || changed("open") {
        let cursor = t.bind(
            "SELECT id,traveler_id,dream_id,bytes FROM attachment WHERE committed IS NULL AND NOT cancelled AND expires>now()
              AND epoch=(SELECT epoch FROM hotel_instance) AND ($1::uuid IS NULL OR traveler_id=$1) AND ($2::uuid IS NULL OR dream_id=$2)
              ORDER BY created DESC,id",
            params,
        ).await?;
        loop {
            let rows = t.query_portal(&cursor, BATCH).await?;
            let mut budgets = std::collections::HashMap::new();
            for row in &rows {
                let file: Uuid = row.get(0);
                let user: Uuid = row.get(1);
                let dream: Uuid = row.get(2);
                let bytes: i32 = row.get(3);
                let (permitted, limit) = match budgets.entry((user, dream)) {
                    std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        let permitted = on(t, user, dream, &["open", "fileUpload"]).await?;
                        let limit = if permitted {
                            runtime(t, user, dream).await?.upload_bytes
                        } else {
                            None
                        };
                        *e.insert((permitted, limit))
                    }
                };
                // A quota reduction must account for each preceding cancellation.
                // Do not cache remaining bytes or reorder newer uploads.
                if !permitted
                    || limit.is_some_and(|n| bytes > n)
                    || (cmd == "setQuota" && limits(t, user, dream, false).await?.exceeded)
                {
                    uploads += t.execute(
                        "UPDATE attachment SET cancelled=true WHERE id=$1 AND committed IS NULL AND NOT cancelled",
                        &[&file],
                    ).await?;
                }
            }
            if rows.len() < BATCH as usize {
                break;
            }
        }
    }
    // An intervening revocation must survive a rapid policy re-enable.
    let mut background = 0;
    if changed("open")
        || changed("localCompute")
        || changed("backgroundTask")
        || changed("backgroundLong")
    {
        let cursor = t
            .bind(
                "SELECT id,actor,dream,mode FROM background_execution
              WHERE ($1::uuid IS NULL OR actor=$1) AND ($2::uuid IS NULL OR dream=$2)
              AND expires>clock_timestamp() AND (deadline IS NULL OR deadline>clock_timestamp())",
                params,
            )
            .await?;
        loop {
            let rows = t.query_portal(&cursor, BATCH).await?;
            let mut stopped = Vec::new();
            for row in &rows {
                let id: Uuid = row.get(0);
                let user: Uuid = row.get(1);
                let dream: Uuid = row.get(2);
                let long = row.get::<_, &str>(3) == "long";
                let cap = if long {
                    "backgroundLong"
                } else {
                    "backgroundTask"
                };
                let b = runtime(t, user, dream).await?;
                if !b.background_available()
                    || !on(t, user, dream, &["open", "localCompute", cap]).await?
                {
                    stopped.push(id);
                } else if !long && cmd == "setQuota" {
                    t.execute("UPDATE background_execution SET deadline=least(deadline,started+$2::int*interval '1 second') WHERE id=$1",&[&id,&b.background_seconds.unwrap_or(180)]).await?;
                }
            }
            if !stopped.is_empty() {
                background += t
                    .execute(
                        "DELETE FROM background_execution WHERE id=ANY($1)",
                        &[&stopped],
                    )
                    .await?;
            }
            if rows.len() < BATCH as usize {
                break;
            }
        }
    }
    let connections = crate::network::invalidate(t, app, account).await?;
    Ok(
        json!({"cancelledUploads":uploads,"closedSubscriptions":subscriptions,"closedConnections":connections,"stoppedBackground":background}),
    )
}
async fn on(
    t: &deadpool_postgres::Transaction<'_>,
    user: Uuid,
    dream: Uuid,
    ops: &[&str],
) -> Res<bool> {
    match allowed_many(t, user, Some(dream), ops).await {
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
      CASE WHEN f.enabled THEN f.per_minute ELSE 0 END,1073741824,8388608,1000,8,16,262144,30000,300000,16384,65536,NULL::int,NULL::int FROM managed_policy m CROSS JOIN function_policy f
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
      'intervalMs',max(interval_ms),'uploadBytes',min(upload_bytes),'clipboardBytes',min(clipboard_bytes),'locationIntervalMs',max(location_interval_ms),'computeSlots',min(compute_slots),'computeMemoryMiB',min(compute_memory_mib),'computeBuffer',min(compute_buffer),'computeTimeMs',min(compute_time_ms),'computeIdleMs',min(compute_idle_ms),'computeInput',min(compute_input),'computeOutput',min(compute_output),'backgroundSeconds',coalesce(min(background_seconds),180),'backgroundIntervalMs',coalesce(max(background_interval_ms),2500)
    ) FROM budget");
    Ok(t.query_one(&sql, &[&user, &app]).await?.get(0))
}
