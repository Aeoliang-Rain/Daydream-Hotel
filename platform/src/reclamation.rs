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
                "SELECT 1 FROM recovery_chunk_usage($1) WHERE refs>0 OR staged>0 OR quarantined",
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
WITH candidates AS MATERIALIZED (
 SELECT p.id,c.part,c.object_key,c.hash,c.bytes,p.reason,a.traveler_id,a.dream_id,
        a.kind,m.room
 FROM recovery_file_state p JOIN attachment a USING(id) JOIN attachment_chunk c ON c.file_id=a.id
 LEFT JOIN secure_media m ON m.file_id=a.id
 WHERE p.disposable AND ($1::text IS NULL OR p.reason=$1)
 ORDER BY p.reason,p.id,c.part LIMIT 128
)
SELECT b.*,u.refs,u.staged,u.quarantined
FROM candidates b CROSS JOIN LATERAL recovery_chunk_usage(b.object_key) u ORDER BY reason,id,part";

// A physical chunk can appear in several files or repeatedly in a single file.
// Every candidate reference is shown, but its bytes can be credited only once.
struct Chunk {
    base: String,
    hash: String,
    bytes: i32,
    owner: Uuid,
    dream: Uuid,
    left: i64,
    staged: i64,
    quarantined: bool,
    references: Vec<Value>,
}

impl Chunk {
    fn releasable(&self) -> bool {
        self.left == 0 && self.staged == 0 && !self.quarantined
    }
}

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
    let mut keys = BTreeMap::<String, Chunk>::new();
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
        let owner: Uuid = r.get(6);
        let dream: Uuid = r.get(7);
        let kind: &str = r.get(8);
        let room: Option<Uuid> = r.get(9);
        let count: i64 = r.get(10);
        let staged: i64 = r.get(11);
        let quarantined: bool = r.get(12);
        let base = files::key(owner, dream, &hash);
        let reference = json!({"file":file,"part":part,"kind":kind,"room":room,"reason":reason});
        h.update(
            serde_json::to_vec(&(
                &reference, &object, &hash, size, &base, count, staged, quarantined,
            ))
            .unwrap(),
        );
        if reason == "expired" {
            expired += 1
        }
        let v = keys.entry(object).or_insert_with(|| Chunk {
            base: base.clone(),
            hash: hash.clone(),
            bytes: size,
            owner,
            dream,
            left: count,
            staged,
            quarantined,
            references: vec![],
        });
        if v.base != base || v.hash != hash || v.bytes != size || v.left < 1 {
            return Err(CORRUPT);
        }
        v.left -= 1;
        v.references.push(reference);
    }
    let epoch: i64 = t.query_one("SELECT epoch FROM hotel_instance", &[]).await?.get(0);
    h.update(epoch.to_be_bytes());
    let plan = format!("{:x}", h.finalize());
    let mut candidates = Vec::new();
    let mut bytes = 0i64;
    let mut shared = 0;
    let mut staged = 0;
    let mut objects = 0;
    for (key, chunk) in &keys {
        if generation(t, &chunk.base).await? != *key {
            return Err(CORRUPT);
        }
        let released = if chunk.releasable() {
            objects += 1;
            bytes += i64::from(chunk.bytes);
            chunk.bytes
        } else {
            0
        };
        if chunk.left > 0 {
            shared += 1;
        }
        if chunk.staged > 0 {
            staged += 1;
        }
        if cmd == "reviewCleanup" {
            // Do not reveal the actual volume key, original name or content.
            candidates.push(json!({
                "id":digest(key.as_bytes()),"traveler":chunk.owner,"dream":chunk.dream,
                "bytes":chunk.bytes,"estimated":released,"shared":chunk.left,
                "staged":chunk.staged,"quarantined":chunk.quarantined,
                "references":chunk.references,
            }));
        }
    }
    let mut info = json!({"references":rows.len(),"expired":expired,"shared":shared,
        "staged":staged,"estimated":bytes,"objects":objects});
    if cmd == "reviewCleanup" {
        let token = secret();
        t.execute("INSERT INTO removal_review VALUES($1,$2,$3,clock_timestamp()+interval '2 minutes')
          ON CONFLICT(actor) DO UPDATE SET token_hash=excluded.token_hash, plan_hash=excluded.plan_hash, expires=excluded.expires",
          &[&actor,&digest(token.as_bytes()),&plan]).await?;
        info["plan"] = json!(token);
        info["candidates"] = Value::Array(candidates);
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
            "DELETE FROM attachment_chunk WHERE file_id=$1 AND part=$2 AND object_key=$3",
            &[&file, &part, &r.get::<_, &str>(2)],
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
    // Staging reservations can commit independently of the checkpoint
    // fence. Lock keys in deterministic order and recheck the *same* view,
    // including the keys whose bytes were not credited. Any change aborts
    // this transaction, including the reference deletions above.
    for (key, chunk) in keys {
        t.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,4))",
            &[&chunk.base],
        )
        .await?;
        let usage = t.query_one("SELECT * FROM recovery_chunk_usage($1)", &[&key]).await?;
        if usage.get::<_, i64>(0) != chunk.left
            || usage.get::<_, i64>(1) != chunk.staged
            || usage.get::<_, bool>(2) != chunk.quarantined
            || generation(t, &chunk.base).await? != key
        {
            return Err(STALE);
        }
        if !chunk.releasable() {
            continue;
        }
        t.execute("INSERT INTO chunk_generation VALUES ($1,gen_random_uuid()) ON CONFLICT(base_key) DO UPDATE SET nonce=excluded.nonce",&[&chunk.base]).await?;
        t.execute("INSERT INTO chunk_retirement(object_key,hash,bytes,target,batch,actor) VALUES($1,$2,$3,$4,$5,$6)",&[&key,&chunk.hash,&chunk.bytes,&target,&batch,&actor]).await?;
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
                "SELECT 1 FROM recovery_chunk_usage($1) WHERE refs>0 OR staged>0 OR quarantined",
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
