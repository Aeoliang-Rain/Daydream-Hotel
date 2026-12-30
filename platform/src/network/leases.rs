use super::*;
const RATE: Fault = Fault(429, "NETWORK_TRAFFIC_LIMIT");
const SLOTS: Fault = Fault(429, "NETWORK_CONNECTION_LIMIT");
const EXPIRED: Fault = Fault(409, "NETWORK_LEASE_EXPIRED");

/// Return only effective values across the four quota scopes. The default
/// per member limits remain in force when an administrator chooses a larger cap.
pub(crate) async fn limits(t: &Transaction<'_>, user: Uuid, app: Uuid) -> Res<Value> {
    limits_at(t, user, app, None).await
}
async fn limits_at(t: &Transaction<'_>, user: Uuid, app: Uuid, minute: Option<i64>) -> Res<Value> {
    Ok(t.query_one("WITH configs AS (
       SELECT DISTINCT ON(scope) scope,connections,streams,traffic FROM sdk_budget
        WHERE scope='instance' OR (scope='person' AND (target IS NULL OR target=$1))
         OR(scope='dream' AND (target IS NULL OR target=$2))
         OR(scope='member' AND target=(SELECT member FROM app_member WHERE account=$1 AND dream=$2))
        ORDER BY scope,target NULLS LAST
      ), caps AS (
       SELECT * FROM configs UNION ALL SELECT 'member',8,4,4194304
      ), counters AS (
       SELECT c.*,n.total,n.long_lived,(SELECT coalesce(sum(bytes),0) FROM net_meter
          WHERE (c.scope IN ('dream','instance') OR actor=$1) AND (c.scope IN ('person','instance') OR dream=$2)
          AND minute=coalesce($3::bigint,floor(extract(epoch from statement_timestamp())/60)::bigint)) used
       FROM caps c CROSS JOIN LATERAL(
         SELECT count(*) total,count(*) FILTER(WHERE persistent) long_lived FROM net_lease
           WHERE (c.scope IN ('dream','instance') OR actor=$1) AND (c.scope IN ('person','instance') OR dream=$2)
           AND expires>statement_timestamp() AND generation=(SELECT epoch FROM hotel_instance)
       ) n
      )
      SELECT jsonb_build_object('connections',min(connections),'streams',min(streams),
      'traffic',min(traffic),'remainingConnections',min(connections-total),
      'remainingStreams',min(streams-long_lived),'remainingTraffic',min(traffic-used)) FROM counters",
      &[&user,&app,&minute]).await?.get(0))
}
pub(crate) async fn expose(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    report: &mut Value,
) -> Res<()> {
    let snapshot = limits(t, user, app).await?;
    for (k, v) in snapshot.as_object().ok_or(BAD)? {
        report[k] = json!(v.as_i64().ok_or(BAD)?.max(0));
    }
    Ok(())
}

pub(super) async fn run(
    t: &Transaction<'_>,
    ctx: &Context<'_>,
    v: &Value,
    route: Value,
) -> Res<Value> {
    let Context {
        user,
        app,
        epoch,
        service,
        ..
    } = ctx;
    let op = field(v, "op")?;
    let fingerprint = field(&route, "approval")?;
    let bytes = v["bytes"].as_i64().unwrap_or(0);
    if !(0..=65536).contains(&bytes) || v.get("bytes").is_some() && v["bytes"] != bytes {
        return Err(BAD);
    }
    if !matches!(op, "acquire" | "claim" | "pulse" | "deliver") {
        return Err(BAD);
    }
    // The traveler and dream locks cover individual counters. A shared
    // network allocation must also serialize across unrelated dreams.
    if t.query_opt(
        "SELECT 1 FROM sdk_budget WHERE scope='instance'
           AND (connections IS NOT NULL OR streams IS NOT NULL OR traffic IS NOT NULL)",
        &[],
    )
    .await?
    .is_some()
    {
        t.execute("SELECT pg_advisory_xact_lock(208080,3)", &[])
            .await?;
    }
    let persistent = service.protocol != "request";
    // The local backend issues one fresh tag for a net.request. A short
    // request may read several frames, all inside that same interaction.
    // Long-lived reads have their own tickets bound to the exposed channel.
    let tag = if matches!(op, "acquire" | "claim") || (op == "deliver" && !persistent) {
        Some(id(v, "requestTag")?)
    } else {
        if op == "deliver" && v.get("requestTag").is_some() {
            return Err(DENIED);
        }
        None
    };
    let (lease, channel) = if op == "acquire" {
        if v["approval"] != fingerprint || bytes != 0 {
            return Err(DENIED);
        }
        let caps: Vec<&str> = route["caps"]
            .as_array()
            .ok_or(BAD)?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let row=t.query_one("INSERT INTO net_lease(actor,dream,binding,persistent,expires,generation,service,provider,caps,actor_login,request_tag)
            VALUES($1,$2,$3,$4,clock_timestamp()+interval '15 seconds',$5,$6,$7,$8,$9,$10) RETURNING id,client_channel",
            &[user,app,&fingerprint,&persistent,epoch,&service.id,&ctx.provider,&caps,&ctx.login,&tag]).await?;
        (row.get::<_, Uuid>(0), Some(row.get::<_, Uuid>(1)))
    } else {
        let token = id(v, "lease")?;
        let channel = if op == "deliver" {
            Some(id(v, "channel")?)
        } else {
            None
        };
        if t.execute(
            "UPDATE net_lease SET started=true,expires=clock_timestamp()+interval '15 seconds'
           WHERE id=$1 AND actor=$2 AND dream=$3 AND binding=$4 AND generation=$5
             AND started=$6 AND expires>clock_timestamp()
             AND actor_login=$7 AND ($8::uuid IS NULL OR client_channel=$8)
             AND ($9::uuid IS NULL OR request_tag=$9)",
            &[
                &token,
                user,
                app,
                &fingerprint,
                epoch,
                &matches!(op, "pulse" | "deliver"),
                &ctx.login,
                &channel,
                &tag,
            ],
        )
        .await?
            != 1
        {
            return Err(EXPIRED);
        }
        (token, channel)
    };
    let minute = if bytes > 0 {
        Some(t.query_one("INSERT INTO net_meter AS m VALUES($1,$2,floor(extract(epoch from clock_timestamp())/60)::bigint,$3)
           ON CONFLICT(actor,dream) DO UPDATE SET minute=excluded.minute,bytes=CASE WHEN m.minute=excluded.minute THEN m.bytes+excluded.bytes ELSE excluded.bytes END RETURNING minute",
           &[user,app,&bytes]).await?.get(0))
    } else {
        None
    };
    let b = limits_at(t, *user, *app, minute).await?;
    if b["remainingConnections"].as_i64().ok_or(BAD)? < 0
        || persistent && b["remainingStreams"].as_i64().ok_or(BAD)? < 0
    {
        return Err(SLOTS);
    }
    if b["remainingTraffic"].as_i64().ok_or(BAD)? < 0
        || op == "acquire" && b["remainingTraffic"] == 0
    {
        return Err(RATE);
    }
    if op == "acquire" {
        t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,'networkConsent',$2)",&[
           user,&json!({"dream":app,"service":service.id,"protocol":service.protocol,"provider":ctx.provider,
              "zone":route["zone"],"cleartext":route["cleartext"],"scope":fingerprint})]).await?;
    }
    Ok(if op == "claim" {
        route
    } else if op == "acquire" {
        json!({"lease":lease,"channel":channel,"remaining":b["remainingTraffic"]})
    } else {
        json!({"lease":lease,"remaining":b["remainingTraffic"]})
    })
}

/// A rapid disable/enable must not revive a previously active transport.
pub(crate) async fn invalidate(
    t: &Transaction<'_>,
    scope: Option<Uuid>,
    account: Option<Uuid>,
) -> Res<u64> {
    let mut total = 0;
    let rows = t
        .query(
            "SELECT DISTINCT actor,dream,caps FROM net_lease WHERE expires>clock_timestamp()
      AND ($1::uuid IS NULL OR actor=$1) AND ($2::uuid IS NULL OR dream=$2)",
            &[&account, &scope],
        )
        .await?;
    for row in rows {
        let actor: Uuid = row.get(0);
        let app: Uuid = row.get(1);
        let caps: Vec<String> = row.get(2);
        let b = limits(t, actor, app).await?;
        let mut remove = ["remainingTraffic", "remainingConnections"]
            .iter()
            .any(|k| b[k].as_i64().is_some_and(|n| n < 0))
            || b["traffic"] == 0;
        let mut streams_only = b["remainingStreams"].as_i64().ok_or(BAD)? < 0;
        for op in &caps {
            match control::allowed(t, actor, Some(app), op).await {
                Err(Fault(403, _)) => remove = true,
                Err(e) => return Err(e),
                Ok(()) => (),
            }
        }
        if remove || streams_only {
            streams_only &= !remove;
            total+=t.execute("DELETE FROM net_lease WHERE actor=$1 AND dream=$2 AND caps=$3 AND (NOT $4 OR persistent)",&[&actor,&app,&caps,&streams_only]).await?;
        }
    }
    Ok(total)
}
