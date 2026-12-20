//! A grant belongs to exactly one foreground approval, login and signed
//! execution. No task arguments, output or device credentials reach the hotel.
use super::*;
use crate::hotel::id;
use serde::Deserialize;
use serde_json::Value;
use tokio_postgres::Transaction;
use uuid::Uuid;

const BAD: Fault = Fault(400, "INVALID_BACKGROUND");
const DENIED: Fault = Fault(403, "UNDECLARED_OPERATION");
const STALE: Fault = Fault(409, "BACKGROUND_STOPPED");
const CHANGED: Fault = Fault(409, "BACKGROUND_CHANGED");
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declaration {
    source: String,
    module: String,
    action: String,
    version: u32,
    purpose: String,
    mode: String,
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    let Some(list) = m.get("background") else {
        return Ok(());
    };
    let entries: Vec<Declaration> = serde_json::from_value(list.clone()).map_err(|_| BAD)?;
    if entries.len() > 16 || (!entries.is_empty() && m["requirements"]["localState"].is_string()) {
        return Err(BAD);
    }
    let mut seen = std::collections::BTreeSet::new();
    for item in entries {
        let f = &m["layers"][&item.source];
        let local = &m["layers"][&item.module];
        let allowed = f["allow"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == &item.action));
        let valid = m["actions"].as_array().is_some_and(|a| {
            a.iter().any(|x| {
                x["layer"] == item.module
                    && x["name"] == item.action
                    && x["version"] == item.version
                    && x["permission"] == "compute"
            })
        });
        if !seen.insert((
            item.source.clone(),
            item.action.clone(),
            item.version,
            item.mode.clone(),
        )) || !matches!(item.mode.as_str(), "limited" | "long")
            || item.purpose.trim().is_empty()
            || item.purpose.chars().count() > 120
            || item.purpose.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            || f["role"] != "frontend"
            || local["role"] != "local"
            || !allowed
            || !valid
            || local["services"]
                .as_array()
                .is_some_and(|list| list.iter().any(|s| s["action"] == item.action))
            || m["capture"]
                .as_array()
                .is_some_and(|list| list.iter().any(|c| c["processor"]["layer"] == item.module))
        {
            return Err(BAD);
        }
    }
    Ok(())
}

async fn lock(t: &Transaction<'_>, user: Uuid, app: Uuid) -> Res<(bool, Uuid)> {
    t.execute(
        "INSERT INTO background_choice(actor,dream) VALUES($1,$2) ON CONFLICT DO NOTHING",
        &[&user, &app],
    )
    .await?;
    let r = t
        .query_one(
            "SELECT blocked,revision FROM background_choice WHERE actor=$1 AND dream=$2 FOR UPDATE",
            &[&user, &app],
        )
        .await?;
    Ok((r.get(0), r.get(1)))
}
pub(crate) async fn manage(t: &Transaction<'_>, user: Uuid, v: &Value) -> Res<Value> {
    let op = v["op"].as_str().ok_or(BAD)?;
    if op == "list" {
        let rows=t.query("SELECT jsonb_build_object('dream',c.dream,'title',d.title,'blocked',c.blocked,'id',b.id,'module',b.module,'action',b.action,'mode',b.mode,'steps',b.steps,'seconds',floor(extract(epoch from (clock_timestamp()-b.started))),'until',extract(epoch from b.deadline),'bytes',b.bytes)
         FROM background_choice c JOIN dream d ON d.id=c.dream
         LEFT JOIN background_execution b ON b.dream=c.dream AND b.actor=c.actor
         AND b.expires>clock_timestamp() AND (b.deadline IS NULL OR b.deadline>clock_timestamp())
         AND b.epoch=(SELECT epoch FROM hotel_instance)
         WHERE c.actor=$1 AND (c.blocked OR b.id IS NOT NULL)
         ORDER BY d.title,c.dream",&[&user]).await?;
        return Ok(json!(
            rows.into_iter()
                .map(|r| r.get::<_, Value>(0))
                .collect::<Vec<_>>()
        ));
    }
    let app = id(v, "dream")?;
    if !matches!(op, "stop" | "block" | "unblock") {
        return Err(BAD);
    }
    if op == "block" {
        if t.query_opt(
            "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open' FOR SHARE",
            &[&user, &app],
        )
        .await?
        .is_none()
        {
            return Err(DENIED);
        }
        lock(t, user, app).await?;
    }
    if t.query_opt(
        "SELECT 1 FROM background_choice WHERE actor=$1 AND dream=$2 FOR UPDATE",
        &[&user, &app],
    )
    .await?
    .is_none()
    {
        return Err(STALE);
    }
    if op == "stop" {
        let k = id(v, "id")?;
        if t.execute(
            "DELETE FROM background_execution WHERE actor=$1 AND dream=$2 AND id=$3",
            &[&user, &app, &k],
        )
        .await?
            == 0
        {
            return Err(STALE);
        }
    } else {
        let block = op == "block";
        t.execute("UPDATE background_choice SET blocked=$3, revision=gen_random_uuid() WHERE actor=$1 AND dream=$2",&[&user,&app,&block]).await?;
        if block {
            t.execute(
                "DELETE FROM background_execution WHERE actor=$1 AND dream=$2",
                &[&user, &app],
            )
            .await?;
        }
    }
    Ok(json!({"ok":true}))
}
pub(crate) async fn check(
    t: &Transaction<'_>,
    (user, app, epoch): (Uuid, Uuid, i64),
    m: &Value,
    envelope: &Value,
) -> Res<Value> {
    let login = id(envelope, "pushSession")?;
    let d = &envelope["data"];
    let p = &d["backgroundProbe"];
    let op = p["op"].as_str().ok_or(BAD)?;
    let declaration = m["background"]
        .as_array()
        .and_then(|arr| {
            arr.iter().find(|item| {
                item["source"] == p["source"]
                    && item["module"] == p["module"]
                    && item["action"] == p["action"]
                    && item["version"] == p["version"]
                    && item["mode"] == p["mode"]
            })
        })
        .ok_or(DENIED)?;
    let mode = declaration["mode"].as_str().ok_or(BAD)?;
    let module = declaration["module"].as_str().ok_or(BAD)?;
    let action = declaration["action"].as_str().ok_or(BAD)?;
    let package = d["digest"].as_str().ok_or(BAD)?;
    let long = mode == "long";
    for cap in [
        "localCompute",
        if long {
            "backgroundLong"
        } else {
            "backgroundTask"
        },
    ] {
        control::allowed(t, user, Some(app), cap).await?;
    }
    let budget = control::runtime(t, user, app).await?;
    let interval = budget.background_interval_ms.unwrap_or(2500);
    let seconds = budget.background_seconds.unwrap_or(180);
    if !budget.background_available() {
        return Err(Fault(403, "BACKGROUND_LIMIT"));
    }
    // A capability query must not create a durable choice or affect transfer proofs.
    let mut result = json!({"intervalMs":interval,"seconds":if long{None}else{Some(seconds)}});
    if op == "limits" {
        if t.query_opt(
            "SELECT 1 FROM background_choice WHERE actor=$1 AND dream=$2 AND blocked",
            &[&user, &app],
        )
        .await?
        .is_some()
        {
            return Err(Fault(403, "BACKGROUND_BLOCKED"));
        }
        return Ok(result);
    }
    let (blocked, mut revision) = lock(t, user, app).await?;
    if blocked {
        return Err(Fault(403, "BACKGROUND_BLOCKED"));
    }
    if op == "review" {
        revision=t.query_one("UPDATE background_choice SET revision=gen_random_uuid(), pending_until=clock_timestamp()+interval '90 seconds' WHERE actor=$1 AND dream=$2 RETURNING revision",&[&user,&app]).await?.get(0);
    }
    let scope = digest(
        json!([user, app, login, epoch, package, declaration])
            .to_string()
            .as_bytes(),
    );
    if matches!(op, "review" | "start") {
        let policy: i64 = t
            .query_one("SELECT policy_revision FROM hotel_instance", &[])
            .await?
            .get(0);
        let review = digest(
            json!([&scope, revision, policy, interval, seconds])
                .to_string()
                .as_bytes(),
        );
        if op == "review" {
            result["review"] = json!(review);
            return Ok(result);
        }
        if p["review"] != review {
            return Err(CHANGED);
        }
    }
    let expiry = interval * 3 + 5000;
    if op == "start" {
        let pending = t
            .query_opt(
                "SELECT 1 FROM background_choice
                 WHERE actor=$1 AND dream=$2 AND pending_until > clock_timestamp()",
                &[&user, &app],
            )
            .await?;
        if pending.is_none() {
            return Err(CHANGED);
        }
        t.execute("DELETE FROM background_execution WHERE actor=$1 AND dream=$2 AND (expires<=clock_timestamp() OR deadline<=clock_timestamp() OR epoch<>$3)",&[&user,&app,&epoch]).await?;
        let row=t.query_opt("INSERT INTO background_execution(actor,dream,login,epoch,scope,mode,module,action,expires,deadline)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+$9::int*interval '1 millisecond',clock_timestamp()+$10::int*interval '1 second')
      ON CONFLICT DO NOTHING RETURNING id",&[&user,&app,&login,&epoch,&scope,&mode,&module,&action,&expiry,&(!long).then_some(seconds)]).await?.ok_or(Fault(409,"BACKGROUND_BUSY"))?;
        t.execute("UPDATE background_choice SET revision=gen_random_uuid(),pending_until=NULL WHERE actor=$1 AND dream=$2",&[&user,&app]).await?;
        result["id"] = json!(row.get::<_, Uuid>(0));
    } else if matches!(op, "step" | "finish") {
        let task = id(p, "id")?;
        let step = p["step"].as_i64().filter(|n| *n >= 0).ok_or(BAD)?;
        let consumed = p["bytes"]
            .as_i64()
            .filter(|n| (0..=524288).contains(n))
            .ok_or(BAD)?;
        let finish = op == "finish";
        let changed=t.execute("UPDATE background_execution SET
       expires=clock_timestamp()+$7::int*interval '1 millisecond',
       deadline=least(deadline,started+$8::int*interval '1 second'),
       steps=steps+CASE WHEN $9 THEN 1 ELSE 0 END, busy=NOT $9,
       bytes=bytes+$10,next_step=CASE WHEN $9 THEN next_step ELSE clock_timestamp()+$11::int*interval '1 millisecond' END
       WHERE actor=$1 AND dream=$2 AND id=$3 AND login=$4 AND scope=$5 AND steps=$6 AND busy=$9
       AND expires>clock_timestamp() AND (deadline IS NULL OR deadline>clock_timestamp())
       AND ($8::int IS NULL OR started+$8::int*interval '1 second'>clock_timestamp())
       AND ($9 OR next_step<=clock_timestamp())",
       &[&user,&app,&task,&login,&scope,&step,&expiry,&(!long).then_some(seconds),&finish,&consumed,&interval]).await?;
        if changed != 1 {
            return Err(STALE);
        }
    } else {
        return Err(BAD);
    }
    Ok(result)
}
