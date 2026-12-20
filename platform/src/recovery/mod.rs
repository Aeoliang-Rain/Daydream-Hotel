//! Recovery commands only run inside the hotel's authenticated transaction.
//! The delegate is scoped to this database, live environment and restore only.
//! Recheck owner, delegate identity and expiry on every use and at execution.
use super::*;
use serde_json::Value;
use tokio_postgres::Transaction;
use uuid::Uuid;
mod restore;
mod storage;
pub(crate) use restore::run;
pub(crate) use storage::{configure, purge, refresh, report, tick};
const DENIED: Fault = Fault(403, "DENIED");

fn list(rows: Vec<tokio_postgres::Row>) -> Value {
    Value::Array(rows.into_iter().map(|r| r.get(0)).collect())
}

async fn authorize(
    t: &Transaction<'_>,
    actor: Uuid,
    dream: Uuid,
    admin: bool,
) -> Res<Option<Uuid>> {
    let owner: Uuid = t
        .query_opt(
            "SELECT owner_id FROM dream WHERE id=$1 FOR SHARE",
            &[&dream],
        )
        .await?
        .ok_or(DENIED)?
        .get(0);
    if admin || owner == actor {
        return Ok(None);
    }
    let r=t.query_opt("SELECT issued FROM recovery_delegate WHERE dream=$1 AND actor=$2 AND grantor=$3 AND expires>clock_timestamp() FOR SHARE",
        &[&dream,&actor,&owner]).await?.ok_or(DENIED)?;
    Ok(Some(r.get(0)))
}

pub async fn delegate(t: &Transaction<'_>, actor: Uuid, cmd: &str, data: &Value) -> Res<Value> {
    if cmd == "recoverableDreams" {
        return Ok(list(
            t.query(
                "SELECT jsonb_build_object('dream',d.id,'title',d.title,'expires',a.expires)
            FROM recovery_delegate a JOIN dream d ON d.id=a.dream AND d.owner_id=a.grantor
            WHERE a.actor=$1 AND a.expires>clock_timestamp() ORDER BY d.title,d.id",
                &[&actor],
            )
            .await?,
        ));
    }
    let app = hotel::id(data, "dream")?;
    if t.query_opt(
        "SELECT 1 FROM dream WHERE id=$1 AND owner_id=$2 FOR SHARE",
        &[&app, &actor],
    )
    .await?
    .is_none()
    {
        return Err(DENIED);
    }
    if cmd == "setRecoveryDelegate" {
        let user = hotel::id(data, "maintainer")?;
        let hours = data["hours"]
            .as_i64()
            .filter(|n| (0..=8760).contains(n))
            .ok_or(Fault(400, "INVALID_EXPIRY"))?;
        if user == actor {
            return Err(DENIED);
        }
        if hours == 0 {
            t.execute(
                "DELETE FROM recovery_delegate WHERE dream=$1 AND actor=$2",
                &[&app, &user],
            )
            .await?;
        } else {
            if t.query_opt(
                "SELECT 1 FROM traveler WHERE id=$1 AND enabled AND creator FOR SHARE",
                &[&user],
            )
            .await?
            .is_none()
            {
                return Err(DENIED);
            }
            t.execute("INSERT INTO recovery_delegate(dream,actor,grantor,expires)
                VALUES($1,$2,$3,clock_timestamp()+$4::bigint*interval '1 hour')
                ON CONFLICT (dream,actor) DO UPDATE SET grantor=$3,issued=gen_random_uuid(),expires=excluded.expires",
                &[&app,&user,&actor,&hours]).await?;
        }
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES ($1,'setRecoveryDelegate',$2)",
            &[
                &actor,
                &json!({"dream":app,"maintainer":user,"hours":hours,"permission":"restore"}),
            ],
        )
        .await?;
    }
    Ok(list(
        t.query(
            "SELECT jsonb_build_object('actor',actor,'expires',expires) FROM recovery_delegate
        WHERE dream=$1 AND grantor=$2 AND expires>clock_timestamp() ORDER BY expires",
            &[&app, &actor],
        )
        .await?,
    ))
}

fn stamp(v: &Value, key: &str) -> Res<Option<i64>> {
    if v[key].is_null() {
        return Ok(None);
    }
    Ok(Some(
        v[key]
            .as_i64()
            .filter(|n| (0..=253402300799).contains(n))
            .ok_or(Fault(400, "INVALID_DATE"))?,
    ))
}

pub async fn points(t: &Transaction<'_>, actor: Uuid, operator: bool, v: &Value) -> Res<Value> {
    let app = if operator && v["dream"].is_null() {
        None
    } else {
        Some(hotel::id(v, "dream")?)
    };
    if let Some(id) = app {
        authorize(t, actor, id, operator).await?;
    }
    if !operator && !v["traveler"].is_null() {
        return Err(DENIED);
    }
    let user = if v["traveler"].is_null() {
        None
    } else {
        Some(hotel::id(v, "traveler")?)
    };
    let mut points = Vec::new();
    for r in t.query("SELECT p.id,c.captured::text,c.locked,c.slot IS NOT NULL,h.checked::text,
        coalesce(h.repaired,0),CASE WHEN c.id IS NULL THEN 'MISSING_DIRECTORY' ELSE h.problem END,
        floor(extract(epoch from c.captured))::bigint,g.point IS NOT NULL,
        CASE WHEN $1::uuid IS NOT NULL OR $2::uuid IS NOT NULL THEN
           (SELECT count(*) FROM (SELECT DISTINCT ON(traveler_id,dream_id,k) digest
              FROM journal WHERE change_id<=c.boundary AND ($1 IS NULL OR dream_id=$1)
                AND ($2 IS NULL OR traveler_id=$2) ORDER BY traveler_id,dream_id,k,change_id DESC) x WHERE digest IS NOT NULL)
        END
        FROM (SELECT id FROM checkpoint UNION SELECT point FROM checkpoint_seal UNION SELECT point FROM checkpoint_mirror) p
        LEFT JOIN checkpoint c ON p.id=c.id LEFT JOIN checkpoint_health h ON p.id=h.point
        LEFT JOIN recovery_guard g ON g.point=p.id
        WHERE ($3::bigint IS NULL OR c.captured>=to_timestamp($3::bigint))
        AND ($4::bigint IS NULL OR c.captured<to_timestamp($4::bigint))
        ORDER BY c.captured DESC NULLS FIRST,p.id LIMIT 500",
        &[&app,&user,&stamp(v,"from")?,&stamp(v,"to")?]).await? {
        let problem=r.get::<_,Option<&str>>(6);
        let at=r.get::<_,Option<i64>>(7);
        let mut entry=json!({"id":r.get::<_,Uuid>(0),"captured":r.get::<_,Option<&str>>(1),
            "tier":at.map(|n|history::bucket(n,now() as i64).0),
            "records":r.get::<_,Option<i64>>(9)});
        if operator {
            entry["automatic"]=json!(r.get::<_,bool>(3));
            entry["checked"]=json!(r.get::<_,Option<&str>>(4));
            entry["locked"]=json!(r.get::<_,Option<bool>>(2));
            entry["repaired"]=json!(r.get::<_,i64>(5));
            entry["problem"]=json!(problem);
            entry["guard"]=json!(r.get::<_,bool>(8));
        } else if problem.is_some() || entry["records"]==0 {continue}
        points.push(entry)
    }
    Ok(Value::Array(points))
}

pub(super) async fn compact(t: &Transaction<'_>) -> Res<()> {
    let changes = t.query(include_str!("compact.sql"), &[]).await?;
    if changes.is_empty() {
        return Ok(());
    }
    let hashes = changes
        .iter()
        .filter_map(|r| r.get::<_, Option<&str>>(0))
        .collect::<Vec<_>>();
    // Separate SQL command so deleted references are no longer visible.
    let r=t.query_one("WITH retired AS (DELETE FROM record_blob b WHERE b.digest=ANY($1)
         AND NOT EXISTS(SELECT FROM journal j WHERE j.digest=b.digest)
         AND NOT EXISTS(SELECT FROM recovery_profile p WHERE p.digest=b.digest)
         RETURNING octet_length(payload)+octet_length(replica) AS n)
       SELECT jsonb_build_object('versions',$2::bigint,'payloadBytes',coalesce(sum(n),0)) FROM retired",
       &[&hashes,&(changes.len() as i64)]).await?;
    t.execute(
        "INSERT INTO event_log(action,detail) VALUES ('compactVersions',$1)",
        &[&r.get::<_, Value>(0)],
    )
    .await?;
    Ok(())
}
