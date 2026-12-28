//! Reclaim only journal-unreachable file references. Physical deletion is a
//! separate, retryable step, never performed under the snapshot writer lock.
use super::*;
use crate::volume::Volume;
use serde_json::Value;
use std::collections::BTreeMap;
use tokio_postgres::Transaction;
use uuid::Uuid;
const STALE: Fault = Fault(409, "CLEANUP_REVIEW_REQUIRED");
const CORRUPT: Fault = Fault(503, "FILE_CORRUPT");

pub async fn generation(t: &Transaction<'_>, base: &str) -> Res<String> {
    let row = t
        .query_opt(
            "SELECT nonce FROM chunk_generation WHERE base_key=$1",
            &[&base],
        )
        .await?;
    Ok(match row {
        None => base.to_owned(),
        Some(r) => digest(format!("{base}/{}", r.get::<_, Uuid>(0)).as_bytes()),
    })
}

/// Persist the recovery record before releasing the database for an object write.
pub(super) async fn reserve_part(
    t: &Transaction<'_>,
    disk: &Volume,
    file: Uuid,
    part: i32,
    base: &str,
    hash: &str,
    bytes: i32,
) -> Res<String> {
    t.execute(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,4))",
        &[&base],
    )
    .await?;
    let object = generation(t, base).await?;
    let target = disk.target()?;
    let changed = t
        .execute(
            "INSERT INTO chunk_staging(file_id,part,base_key,object_key,hash,bytes,target,expires)
         VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp()+interval '2 minutes')
         ON CONFLICT(file_id,part) DO UPDATE SET expires=excluded.expires
         WHERE chunk_staging.object_key=excluded.object_key AND chunk_staging.hash=excluded.hash
           AND chunk_staging.target=excluded.target AND chunk_staging.bytes=excluded.bytes",
            &[&file, &part, &base, &object, &hash, &bytes, &target],
        )
        .await?;
    if changed != 1 {
        return Err(Fault(409, "IDEMPOTENCY_CONFLICT"));
    }
    Ok(object)
}

/// Reconcile a bounded set after a rejected, interrupted or abandoned upload.
/// Rotate the generation before queueing deletion so a retry cannot reuse it.
async fn expire_staging(t: &Transaction<'_>, target: &str) -> Res<()> {
    for row in t
        .query(
            "SELECT file_id,part,base_key,object_key,hash,bytes FROM chunk_staging
         WHERE target=$1 AND expires <= clock_timestamp() ORDER BY expires LIMIT 32",
            &[&target],
        )
        .await?
    {
        let base: &str = row.get(2);
        let key: &str = row.get(3);
        if !t
            .query_one(
                "SELECT pg_try_advisory_xact_lock(hashtextextended($1,4))",
                &[&base],
            )
            .await?
            .get::<_, bool>(0)
        {
            continue;
        }
        let removed = t
            .execute(
                "DELETE FROM chunk_staging WHERE file_id=$1 AND part=$2 AND object_key=$3
               AND target=$4 AND expires<=clock_timestamp()",
                &[&row.get::<_, Uuid>(0), &row.get::<_, i32>(1), &key, &target],
            )
            .await?;
        if removed == 0
            || t.query_opt(
                "SELECT 1 WHERE EXISTS(SELECT 1 FROM attachment_chunk WHERE object_key=$1)
                         OR EXISTS(SELECT 1 FROM chunk_staging WHERE object_key=$1)
                         OR EXISTS(SELECT 1 FROM quarantine WHERE old_object=$1)",
                &[&key],
            )
            .await?
            .is_some()
        {
            continue;
        }
        if generation(t, base).await? == key {
            t.execute(
                "INSERT INTO chunk_generation VALUES($1,gen_random_uuid())
                       ON CONFLICT(base_key) DO UPDATE SET nonce=excluded.nonce",
                &[&base],
            )
            .await?;
        }
        t.execute(
            "INSERT INTO chunk_retirement(object_key,hash,bytes,target,batch)
                   VALUES($1,$2,$3,$4,gen_random_uuid()) ON CONFLICT(object_key) DO NOTHING",
            &[&key, &row.get::<_, &str>(4), &row.get::<_, i32>(5), &target],
        )
        .await?;
    }
    Ok(())
}

const BATCH: &str = "
WITH candidates AS (
 SELECT p.id,c.part,c.object_key,c.hash,c.bytes,p.reason,a.traveler_id,a.dream_id
 FROM legal_attachment_protection p JOIN attachment a USING(id) JOIN attachment_chunk c ON c.file_id=a.id
 WHERE p.reason IN ('expired','unreferenced')
 AND ($1::text IS NULL OR p.reason=$1)
 AND NOT EXISTS(SELECT FROM encrypted_edition x WHERE x.file_id=a.id)
 ORDER BY p.reason,p.id,c.part LIMIT 128
)
SELECT *, (SELECT count(*) FROM attachment_chunk WHERE object_key=b.object_key)
FROM candidates b ORDER BY reason,id,part";

pub async fn plan(
    t: &Transaction<'_>,
    disk: &Volume,
    actor: Uuid,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    batch(t, disk, Some(actor), cmd, data, None).await
}

pub(super) async fn pressure(t: &Transaction<'_>, disk: &Volume, reason: &str) -> Res<Value> {
    batch(t, disk, None, "pressure", &Value::Null, Some(reason)).await
}

async fn batch(
    t: &Transaction<'_>,
    disk: &Volume,
    actor: Option<Uuid>,
    cmd: &str,
    data: &Value,
    reason: Option<&str>,
) -> Res<Value> {
    let target = disk.target()?;
    disk.status().await?;
    t.execute("SELECT pg_advisory_xact_lock(208001)", &[])
        .await?;
    if !seals::healthy(t).await? {
        return Err(Fault(409, "CHECKPOINT_REPAIR_REQUIRED"));
    }
    let rows = t.query(BATCH, &[&reason]).await?;
    let mut keys = BTreeMap::<String, (String, String, i32, i64)>::new();
    let mut h = Sha256::new();
    h.update(target.as_bytes());
    h.update(actor.unwrap_or_default().as_bytes());
    let mut expired = 0;
    for r in &rows {
        let file: Uuid = r.get(0);
        let part: i32 = r.get(1);
        let object: String = r.get(2);
        let hash: String = r.get(3);
        let size: i32 = r.get(4);
        let reason: &str = r.get(5);
        let base = files::key(r.get(6), r.get(7), &hash);
        let count: i64 = r.get(8);
        h.update(
            serde_json::to_vec(&(file, part, &object, &hash, size, reason, &base, count)).unwrap(),
        );
        if reason == "expired" {
            expired += 1
        }
        let v = keys
            .entry(object)
            .or_insert_with(|| (base.clone(), hash.clone(), size, count));
        if v.0 != base || v.1 != hash || v.2 != size || v.3 < 1 {
            return Err(CORRUPT);
        }
        v.3 -= 1;
    }
    let plan = format!("{:x}", h.finalize());
    let mut bytes = 0i64;
    let mut shared = 0;
    for (key, (base, _, size, left)) in &keys {
        if generation(t, base).await? != *key {
            return Err(CORRUPT);
        }
        if *left == 0 {
            bytes += i64::from(*size)
        } else {
            shared += 1
        }
    }
    let mut info = json!({"references":rows.len(),"expired":expired,"shared":shared,"estimated":bytes,"objects":keys.len()-shared});
    if cmd == "reviewCleanup" {
        let token = secret();
        t.execute("INSERT INTO removal_review VALUES($1,$2,$3,clock_timestamp()+interval '2 minutes')
          ON CONFLICT(actor) DO UPDATE SET token_hash=excluded.token_hash, plan_hash=excluded.plan_hash, expires=excluded.expires",
          &[&actor,&digest(token.as_bytes()),&plan]).await?;
        info["plan"] = json!(token);
        info["protected"]=json!(t.query("SELECT jsonb_build_object('file',p.id,'point',p.point,'captured',p.captured,'locked',p.locked,'bytes',p.bytes)
         FROM legal_attachment_protection p WHERE p.reason='protected' ORDER BY p.bytes DESC,p.id LIMIT 20",&[]).await?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>());
        return Ok(info);
    }
    if actor.is_some() {
        let token = data["confirm"]
            .as_str()
            .filter(|s| s.len() == 43)
            .ok_or(STALE)?;
        if rows.is_empty() || t.execute("DELETE FROM removal_review WHERE actor=$1 AND token_hash=$2 AND plan_hash=$3 AND expires>clock_timestamp()",&[&actor,&digest(token.as_bytes()),&plan]).await?!=1{return Err(STALE)}
    } else if rows.is_empty() {
        return Ok(info);
    }
    info["automatic"] = json!(actor.is_none());
    let batch = Uuid::new_v4();
    info["batch"] = json!(batch);
    for r in &rows {
        let file: Uuid = r.get(0);
        let part: i32 = r.get(1);
        if t.execute(
            "DELETE FROM attachment_chunk WHERE file_id=$1 AND part=$2",
            &[&file, &part],
        )
        .await?
            != 1
        {
            return Err(STALE);
        }
    }
    let ids = rows.iter().map(|r| r.get::<_, Uuid>(0)).collect::<Vec<_>>();
    t.execute(
        "UPDATE attachment a SET cancelled=true
         WHERE a.id=ANY($1) AND a.committed IS NULL AND NOT a.cancelled AND a.expires<=now()
           AND NOT EXISTS(SELECT 1 FROM attachment_chunk c WHERE c.file_id=a.id)",
        &[&ids],
    )
    .await?;
    let stripes=t.query("DELETE FROM repair_link l WHERE file_id=ANY($1) AND NOT EXISTS(SELECT 1 FROM attachment_chunk c WHERE c.file_id=l.file_id) RETURNING stripe",&[&ids]).await?
       .iter().map(|r|r.get::<_,String>(0)).collect::<Vec<_>>();
    t.execute("DELETE FROM repair_stripe s WHERE stripe=ANY($1) AND NOT EXISTS(SELECT 1 FROM repair_link l WHERE l.stripe=s.stripe)",&[&stripes]).await?;
    for (key, (base, hash, size, left)) in keys {
        if left != 0 {
            continue;
        }
        t.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,4))",
            &[&base],
        )
        .await?;
        if t.query_opt(
            "SELECT 1 FROM chunk_staging WHERE object_key=$1 LIMIT 1",
            &[&key],
        )
        .await?
        .is_some()
        {
            // The staging sweep owns the last reference and will rotate the key.
            continue;
        }
        if t.query_opt(
            "SELECT 1 FROM attachment_chunk WHERE object_key=$1 LIMIT 1",
            &[&key],
        )
        .await?
        .is_some()
        {
            return Err(STALE);
        }
        t.execute("INSERT INTO chunk_generation VALUES ($1,gen_random_uuid()) ON CONFLICT(base_key) DO UPDATE SET nonce=excluded.nonce",&[&base]).await?;
        t.execute("INSERT INTO chunk_retirement(object_key,hash,bytes,target,batch,actor) VALUES($1,$2,$3,$4,$5,$6)",&[&key,&hash,&size,&target,&batch,&actor]).await?;
    }
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'cleanStorage',$2)",
        &[&actor, &info],
    )
    .await?;
    Ok(info)
}

// SKIP LOCKED allows another worker to finish if a remote store is slow.
// Recheck the references even after commit. Keep failed or corrupt objects
// quarantined in the queue and never recycle the retired generation.
pub async fn drain(db: &mut deadpool_postgres::Object, disk: &Volume, limit: usize) -> Res<Value> {
    let target = disk.target()?;
    let sweep = db.transaction().await?;
    if sweep
        .query_one("SELECT pg_try_advisory_xact_lock(208040)", &[])
        .await?
        .get::<_, bool>(0)
    {
        expire_staging(&sweep, &target).await?;
    }
    sweep.commit().await?;
    let mut retired = 0i64;
    let mut failed = 0;
    let before = disk.status().await?.map(|p| p.0);
    for _ in 0..limit {
        let t = db.transaction().await?;
        // A consistent export owns the shared side until its last object is sealed.
        if !t
            .query_one("SELECT pg_try_advisory_xact_lock(208040)", &[])
            .await?
            .get::<_, bool>(0)
        {
            break;
        }
        let Some(r)=t.query_opt("SELECT object_key,hash,bytes,batch,actor,failures FROM chunk_retirement
            WHERE target=$1 AND retry<=clock_timestamp() ORDER BY retry,object_key LIMIT 1 FOR UPDATE SKIP LOCKED",&[&target]).await? else{break};
        if !seals::healthy(&t).await? {
            break;
        }
        let key: &str = r.get(0);
        let bytes: i32 = r.get(2);
        let batch: Uuid = r.get(3);
        let actor: Option<Uuid> = r.get(4);
        let mut entry = json!({"batch":batch,"bytes":bytes});
        let action;
        let res = if t
            .query_opt(
                "SELECT 1 FROM attachment_chunk WHERE object_key=$1 LIMIT 1",
                &[&key],
            )
            .await?
            .is_some()
        {
            Err(CORRUPT)
        } else {
            disk.retire(key, r.get(1)).await
        };
        match res {
            Ok(()) => {
                t.execute("DELETE FROM chunk_retirement WHERE object_key=$1", &[&key])
                    .await?;
                action = "removedChunk";
                retired += i64::from(bytes)
            }
            Err(Fault(_, code)) => {
                action = "removalDeferred";
                entry["problem"] = json!(code);
                t.execute("UPDATE chunk_retirement SET problem=$2,failures=failures+1,
                    retry=clock_timestamp() + CASE WHEN $2='FILE_CORRUPT' THEN interval '1 day'
                    ELSE interval '1 minute' * least(60,1+failures*failures::bigint) END WHERE object_key=$1",&[&key,&code]).await?;
                failed += 1
            }
        }
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
            &[&actor, &action, &entry],
        )
        .await?;
        t.commit().await?;
        if failed > 0 {
            break;
        }
    }
    let after = disk.status().await.ok().flatten().map(|p| p.0);
    Ok(
        json!({"removedBytes":retired,"failed":failed,"freeChange":before.zip(after).map(|(a,b)|b as i64-a as i64)}),
    )
}

pub async fn reserved(t: &Transaction<'_>) -> Res<u64> {
    let n:i64=t.query_one("SELECT coalesce(sum(greatest(0,a.bytes - coalesce(
      (SELECT sum(c.bytes) FROM attachment_chunk c WHERE c.file_id=a.id AND c.part>=0),0))),0)::bigint
      FROM attachment a WHERE a.committed IS NULL AND NOT a.cancelled AND a.expires>now()
      AND a.epoch=(SELECT epoch FROM hotel_instance)",&[]).await?.get(0);
    u64::try_from(n).map_err(|_| CORRUPT)
}

pub async fn status(t: &Transaction<'_>) -> Res<Value> {
    let result=t.query_one("SELECT jsonb_build_object(
   'reserved',$1::bigint,
   'redundancy',(SELECT coalesce(sum(octet_length(payload)),0) FROM repair_stripe),
   'quarantined',(SELECT count(*) FROM quarantine)+(SELECT count(*) FROM damaged_material),
   'pending',(SELECT coalesce(sum(bytes),0) FROM chunk_retirement),
   'problems',(SELECT count(*) FROM chunk_retirement WHERE failures>0),
   'recent',coalesce((SELECT jsonb_agg(detail||jsonb_build_object('action',action,'at',at,'actor',actor) ORDER BY n DESC)
    FROM (SELECT * FROM event_log WHERE action IN ('cleanStorage','removedChunk','removalDeferred') ORDER BY n DESC LIMIT 10) e),'[]'))",&[&(reserved(t).await? as i64)]).await?;
    Ok(result.get(0))
}
