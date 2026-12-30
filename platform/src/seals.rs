//! Checkpoints bind a journal boundary to a digest of every visible version.
//! Each seal is independently verifiable, including its directory coordinates.
use super::*;
use futures_util::{TryStreamExt, pin_mut};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Transaction;
use uuid::Uuid;
use volume::Volume;
const CORRUPT: Fault = Fault(503, "POINT_CORRUPT");

#[derive(Serialize, Deserialize, PartialEq, Clone)]
struct Seal {
    id: Uuid,
    boundary: i64,
    slot: Option<i64>,
    captured: String,
    locked: bool,
    root: String,
    profiles: ProfileSeal,
}
async fn heal<'a>(
    t: &Transaction<'_>,
    h: &str,
    a: Option<&'a [u8]>,
    b: Option<&'a [u8]>,
) -> Res<(&'a [u8], u64)> {
    let a = a.ok_or(Fault(503, "BLOB_CORRUPT"))?;
    let b = b.ok_or(Fault(503, "BLOB_CORRUPT"))?;
    let mut repairs = 0;
    let good = match (digest(a) == h, digest(b) == h) {
        (true, true) => a,
        (false, false) => return Err(Fault(503, "BLOB_CORRUPT")),
        (primary, _) => {
            let (ok, bad) = if primary { (a, b) } else { (b, a) };
            t.execute(
                "INSERT INTO damaged_material(source,label,content) VALUES('record',$1,$2)",
                &[&h, &bad],
            )
            .await?;
            t.execute(
                "UPDATE record_blob SET payload=$2,replica=$2 WHERE digest=$1",
                &[&h, &ok],
            )
            .await?;
            repairs += 1;
            ok
        }
    };

    Ok((good, repairs))
}

#[derive(Serialize, Deserialize, PartialEq, Clone)]
struct ProfileSeal {
    through: i64,
    root: String,
}

async fn profiles(t: &Transaction<'_>, through: i64, verify: bool) -> Res<(ProfileSeal, u64)> {
    let mut sha = Sha256::new();
    sha.update(b"daydream/profiles/1");
    let rows=t.query_raw("WITH latest AS (SELECT DISTINCT ON (traveler) traveler,n,digest FROM recovery_profile
           WHERE n<=$1 ORDER BY traveler,n DESC)
        SELECT l.traveler,l.n,l.digest,CASE WHEN $2 THEN b.payload END,CASE WHEN $2 THEN b.replica END
        FROM latest l LEFT JOIN record_blob b USING(digest) ORDER BY traveler",[&through as &(dyn tokio_postgres::types::ToSql + Sync),&verify]).await?;
    pin_mut!(rows);
    let mut repairs = 0;
    while let Some(r) = rows.try_next().await? {
        let h: &str = r.get(2);
        sha.update(r.get::<_, Uuid>(0).as_bytes());
        sha.update(r.get::<_, i64>(1).to_be_bytes());
        sha.update(h.as_bytes());
        if verify {
            repairs += heal(t, h, r.get(3), r.get(4)).await?.1;
        }
    }
    Ok((
        ProfileSeal {
            through,
            root: format!("{:x}", sha.finalize()),
        },
        repairs,
    ))
}

fn hash(info: &Seal) -> String {
    digest(&serde_json::to_vec(info).unwrap())
}
fn parse(row: Option<(Value, String)>, point: Uuid) -> Option<Seal> {
    let (d, h) = row?;
    let info: Seal = serde_json::from_value(d).ok()?;
    (info.id == point
        && info.boundary >= 0
        && info.profiles.through >= 0
        && info.root.len() == 64
        && info.profiles.root.len() == 64
        && hash(&info) == h)
        .then_some(info)
}
async fn root(t: &Transaction<'_>, boundary: i64) -> Res<String> {
    let mut sha = Sha256::new();
    sha.update(b"daydream/journal/1");
    let rows = t
        .query_raw(
            "SELECT DISTINCT ON(traveler_id,dream_id,k COLLATE \"C\")
      traveler_id,dream_id,k,change_id,digest FROM journal WHERE change_id<=$1
      ORDER BY traveler_id,dream_id,k COLLATE \"C\",change_id DESC",
            [&boundary],
        )
        .await?;
    pin_mut!(rows);
    while let Some(r) = rows.try_next().await? {
        let k: &str = r.get(2);
        sha.update(r.get::<_, Uuid>(0).as_bytes());
        sha.update(r.get::<_, Uuid>(1).as_bytes());
        sha.update((k.len() as u64).to_be_bytes());
        sha.update(k.as_bytes());
        sha.update(r.get::<_, i64>(3).to_be_bytes());
        sha.update(r.get::<_, Option<&str>>(4).unwrap_or("-").as_bytes());
    }
    Ok(format!("{:x}", sha.finalize()))
}
async fn write(t: &Transaction<'_>, seal: &Seal) -> Res<()> {
    let doc = serde_json::to_value(seal).unwrap();
    let h = hash(seal);
    for sql in [
        "INSERT INTO checkpoint_seal VALUES($1,$2,$3) ON CONFLICT(point) DO UPDATE SET document=$2,checksum=$3",
        "INSERT INTO checkpoint_mirror VALUES($1,$2,$3) ON CONFLICT(point) DO UPDATE SET document=$2,checksum=$3",
    ] {
        t.execute(sql, &[&seal.id, &doc, &h]).await?;
    }
    Ok(())
}

const DIRECTORY:&str = "SELECT c.boundary,c.slot,to_char(c.captured AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),c.locked,
 s.document,s.checksum,m.document,m.checksum,p.id FROM
 (SELECT id FROM checkpoint UNION SELECT point FROM checkpoint_seal UNION SELECT point FROM checkpoint_mirror) p
 LEFT JOIN checkpoint c ON c.id=p.id LEFT JOIN checkpoint_seal s ON s.point=p.id LEFT JOIN checkpoint_mirror m ON m.point=p.id";

pub async fn create(t: &Transaction<'_>, id: Uuid) -> Res<()> {
    let r = t
        .query_one(&format!("{DIRECTORY} WHERE p.id=$1"), &[&id])
        .await?;
    let boundary = r.get(0);
    let current = t
        .query_one("SELECT coalesce(max(n),0) FROM recovery_profile", &[])
        .await?
        .get(0);
    let p = profiles(t, current, false).await?.0;
    write(
        t,
        &Seal {
            id,
            boundary,
            slot: r.get(1),
            captured: r.get(2),
            locked: r.get(3),
            root: root(t, boundary).await?,
            profiles: p,
        },
    )
    .await
}
fn copies(r: &tokio_postgres::Row) -> (Option<Seal>, Option<Seal>) {
    let id = r.get(8);
    let get = |i: usize| parse(r.get::<_, Option<Value>>(i).zip(r.get(i + 1)), id);
    (get(4), get(6))
}
fn matches(r: &tokio_postgres::Row, info: &Seal) -> bool {
    Some(info.boundary) == r.get(0)
        && info.slot == r.get::<_, Option<i64>>(1)
        && Some(info.captured.as_str()) == r.get(2)
        && Some(info.locked) == r.get(3)
}
// Listing must not infer a usable empty state from missing boundaries.
// Payload and root verification still run before preview and again on restore.
pub(super) async fn directory_valid(t: &Transaction<'_>, point: Uuid) -> Res<bool> {
    let Some(row) = t.query_opt(&format!("{DIRECTORY} WHERE p.id=$1"), &[&point]).await? else {
        return Ok(false);
    };
    let (a, b) = copies(&row);
    Ok(match (a, b) {
        (Some(a), Some(b)) => a == b && matches(&row, &a),
        (Some(seal), None) | (None, Some(seal)) => matches(&row, &seal),
        (None, None) => false,
    })
}

pub async fn healthy(t: &Transaction<'_>) -> Res<bool> {
    if t.query_opt(
        "SELECT 1 FROM checkpoint_health WHERE problem IS NOT NULL LIMIT 1",
        &[],
    )
    .await?
    .is_some()
    {
        return Ok(false);
    }
    for r in t.query(DIRECTORY, &[]).await? {
        let (a, b) = copies(&r);
        if a != b || a.is_none_or(|s| !matches(&r, &s)) {
            return Ok(false);
        }
    }
    Ok(true)
}
pub async fn validate(t: &Transaction<'_>, id: Uuid) -> Res<(i64, u64)> {
    let row = t
        .query_opt(&format!("{DIRECTORY} WHERE p.id=$1"), &[&id])
        .await?
        .ok_or(Fault(404, "POINT_MISSING"))?;
    let (a, b) = copies(&row);
    if a.is_some() && b.is_some() && a != b {
        return Err(CORRUPT);
    }
    let info = a.as_ref().or(b.as_ref()).ok_or(CORRUPT)?;
    if root(t, info.boundary).await? != info.root {
        return Err(CORRUPT);
    }
    let (actual, mut repairs) = profiles(t, info.profiles.through, true).await?;
    if info.profiles != actual {
        return Err(CORRUPT);
    }
    if a != b {
        let d = if a.is_none() { 4 } else { 6 };
        if let Some(v) = row.get::<_, Option<Value>>(d) {
            let raw = serde_json::to_vec(&(v, row.get::<_, String>(d + 1))).unwrap();
            t.execute(
                "INSERT INTO damaged_material(source,label,content) VALUES('seal',$1,$2)",
                &[&id.to_string(), &raw],
            )
            .await?;
        }
        write(t, info).await?;
        repairs += 1;
    }
    if !matches(&row, info) {
        t.execute("INSERT INTO checkpoint(id,boundary,captured,slot,locked) VALUES($1,$2,($3::text || '+00')::timestamptz,$4,$5)
          ON CONFLICT(id) DO UPDATE SET boundary=$2,captured=excluded.captured,slot=$4,locked=$5",
          &[&id,&info.boundary,&info.captured,&info.slot,&info.locked]).await?;
        repairs += 1;
    }
    Ok((info.boundary, repairs))
}

// Keyset batches bound the live payload even when a hotel has many travelers.
pub async fn inspect(
    t: &Transaction<'_>,
    disk: &Volume,
    id: Uuid,
    user: Option<Uuid>,
    dream: Option<Uuid>,
) -> Res<(i64, u64)> {
    let (cutoff, mut repairs) = validate(t, id).await?;
    let mut cursor = InspectionCursor::default();
    loop {
        let (finished, fixed) = cursor.advance(t, disk, cutoff, user, dream, false).await?;
        repairs += fixed;
        if finished {
            return Ok((cutoff, repairs));
        }
    }
}

#[derive(Default)]
pub(crate) struct InspectionCursor {
    last_user: Uuid,
    last_app: Uuid,
    last_key: String,
}

impl InspectionCursor {
    /// A preview can drop its transaction after this batch. A confirmed
    /// restore walks the same keys while retaining the exclusive boundary.
    pub(crate) async fn advance(
        &mut self,
        t: &Transaction<'_>,
        disk: &Volume,
        cutoff: i64,
        user: Option<Uuid>,
        dream: Option<Uuid>,
        yield_after_file: bool,
    ) -> Res<(bool, u64)> {
        let mut repairs = 0;
        let rows=t.query("WITH bound AS (
            SELECT DISTINCT ON(traveler_id,dream_id,k) change_id,traveler_id,dream_id,k,digest FROM journal WHERE change_id<=$1
            AND (traveler_id,dream_id,k)>($2,$3,$4)
            AND ($5::uuid IS NULL OR traveler_id=$5) AND ($6::uuid IS NULL OR dream_id=$6)
            ORDER BY traveler_id,dream_id,k,change_id DESC)
            SELECT j.change_id,j.traveler_id,j.dream_id,j.k,j.digest,b.payload,b.replica FROM bound j
            LEFT JOIN record_blob b USING(digest) WHERE j.digest IS NOT NULL
            ORDER BY j.traveler_id,j.dream_id,j.k LIMIT 64",&[&cutoff,&self.last_user,&self.last_app,&self.last_key,&user,&dream]).await?;
        for (index, row) in rows.iter().enumerate() {
            self.last_user = row.get(1);
            self.last_app = row.get(2);
            self.last_key = row.get(3);
            let h: &str = row.get(4);
            let (good, n) = heal(t, h, row.get(5), row.get(6)).await?;
            repairs += n;
            if self.last_key.starts_with("@file/") {
                repairs += files::check_restore(
                    t,
                    disk,
                    self.last_user,
                    self.last_app,
                    &self.last_key,
                    good,
                )
                .await?;
                // A single file may comprise several stripes. Release its
                // transaction before reading another complete attachment.
                if yield_after_file {
                    return Ok((index + 1 == rows.len() && rows.len() < 64, repairs));
                }
            }
        }
        Ok((rows.len() < 64, repairs))
    }
}

pub async fn verify(
    t: &Transaction<'_>,
    disk: &Volume,
    actor: Option<Uuid>,
    id: Uuid,
) -> Res<Value> {
    // Ordinary dream operations take the shared boundary lock as well.
    // Serialize scrubbers separately and lock only damaged keys for repair.
    t.execute("SELECT pg_advisory_xact_lock(208007)", &[])
        .await?;
    t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
        .await?;
    t.batch_execute("SAVEPOINT scrub").await?;
    let (problem, n) = match inspect(t, disk, id, None, None).await {
        Ok((_, n)) => (None, n as i64),
        Err(Fault(404, _)) => return Err(Fault(404, "POINT_MISSING")),
        Err(Fault(_, code)) => {
            t.batch_execute("ROLLBACK TO SAVEPOINT scrub").await?;
            (Some(code), 0)
        }
    };
    t.batch_execute("RELEASE SAVEPOINT scrub").await?;
    t.execute("INSERT INTO checkpoint_health(point,problem,repaired) VALUES($1,$2,$3)
      ON CONFLICT(point) DO UPDATE SET checked=clock_timestamp(), problem=$2,repaired=checkpoint_health.repaired+$3",&[&id,&problem,&n]).await?;
    let detail = json!({"point":id,"problem":problem,"repairs":n,"valid":problem.is_none()});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'verifyPoint',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(detail)
}

pub async fn lock_point(t: &Transaction<'_>, actor: Uuid, data: &Value) -> Res<Value> {
    t.execute("SELECT pg_advisory_xact_lock(208001)", &[])
        .await?;
    let point = hotel::id(data, "point")?;
    let wanted = data["locked"].as_bool().ok_or(Fault(400, "INVALID_LOCK"))?;
    validate(t, point).await?;
    let n = t
        .execute(
            "UPDATE checkpoint SET locked=$2 WHERE id=$1 AND locked<>$2 AND (slot IS NOT NULL OR $3 OR $2) AND NOT EXISTS(SELECT FROM recovery_guard WHERE point=$1)",
            &[&point, &wanted,&(data["releaseManual"]==true)],
        )
        .await?;
    if n != 1 {
        return Err(Fault(409, "POINT_LOCK_CONFLICT"));
    }
    let row = t
        .query_one(&format!("{DIRECTORY} WHERE p.id=$1"), &[&point])
        .await?;
    let mut info = copies(&row).0.ok_or(CORRUPT)?;
    info.locked = wanted;
    write(t, &info).await?;
    let detail = json!({"point":point,"locked":wanted});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'setPointLock',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(detail)
}

pub async fn status(t: &Transaction<'_>) -> Res<Value> {
    let hour = (now() / 3600) as i64;
    let r=t.query_one("WITH hours AS (SELECT generate_series(greatest($1::bigint-23,coalesce(min(slot),$1)), $1::bigint) AS h FROM checkpoint)
    SELECT jsonb_build_object(
      'gaps',coalesce((SELECT jsonb_agg(h*3600 ORDER BY h) FROM hours LEFT JOIN checkpoint ON slot=h WHERE slot IS NULL),'[]'),
      'latest',(SELECT max(c.captured) FROM checkpoint c JOIN checkpoint_health q ON c.id=q.point WHERE q.problem IS NULL),
      'locked',(SELECT count(*) FROM checkpoint WHERE locked),
      'pending',(SELECT count(*) FROM checkpoint c LEFT JOIN checkpoint_health q ON c.id=q.point WHERE q.point IS NULL),
      'failed',(SELECT count(*) FROM checkpoint_health WHERE problem IS NOT NULL),
      'metaBytes',pg_total_relation_size('checkpoint')+pg_total_relation_size('checkpoint_seal')+pg_total_relation_size('checkpoint_mirror'),
      'versionBytes',(SELECT coalesce(sum(octet_length(payload)),0) FROM record_blob),
      'replicaBytes',(SELECT coalesce(sum(octet_length(replica)),0) FROM record_blob)+(SELECT coalesce(sum(octet_length(payload)),0) FROM repair_stripe)
    )",&[&hour]).await?;
    let mut value: Value = r.get(0);
    value["directoryHealthy"] = json!(healthy(t).await?);
    let active_jobs: Vec<Value> = t
        .query(
            &format!("{JOB_SELECT} WHERE status IN ('queued','running') ORDER BY started ASC LIMIT 16"),
            &[],
        )
        .await?
        .into_iter()
        .map(|row| job_json(&row))
        .collect();
    value["activeVerifyJobs"] = json!(active_jobs);
    Ok(value)
}

pub async fn periodic(t: &Transaction<'_>, disk: &Volume) -> Res<()> {
    // Select at most one due point. Failed points get a chance to recover
    // without starving other points. Never prune an uninspected replacement.
    let row=t.query_opt("SELECT p.id FROM (SELECT id FROM checkpoint UNION SELECT point FROM checkpoint_seal UNION SELECT point FROM checkpoint_mirror) p
       LEFT JOIN checkpoint_health h ON h.point=p.id WHERE h.checked IS NULL OR ((h.problem IS NOT NULL OR NOT EXISTS (SELECT FROM checkpoint WHERE id=p.id)) AND h.checked<now()-interval '1 hour') OR h.checked < now()-interval '1 day'
       ORDER BY h.checked NULLS FIRST,p.id LIMIT 1",&[]).await?;
    if let Some(r) = row {
        verify(t, disk, None, r.get(0)).await?;
    }
    Ok(())
}

fn job_json(r: &tokio_postgres::Row) -> Value {
    let status: String = r.get(2);
    let problem: Option<String> = r.get(5);
    let done = matches!(status.as_str(), "completed" | "failed" | "cancelled");
    json!({
        "jobId": r.get::<_, Uuid>(0),
        "point": r.get::<_, Uuid>(1),
        "status": status,
        "pending": !done,
        "checked": r.get::<_, i64>(3),
        "repairs": r.get::<_, i64>(4),
        "problem": problem,
        "valid": status == "completed" && problem.is_none(),
        "started": r.get::<_, i64>(6),
        "updated": r.get::<_, i64>(7),
        "finished": r.get::<_, Option<i64>>(8),
    })
}

const JOB_SELECT: &str = "SELECT id, point, status, checked, repairs, problem,
  floor(extract(epoch from started))::bigint,
  floor(extract(epoch from updated))::bigint,
  floor(extract(epoch from finished))::bigint
  FROM verify_job";

/// Enqueues (or deduplicates an active) auditable background verification job for `point`.
/// Completes in milliseconds without scanning objects inside the HTTP transaction.
pub async fn start_verify_job(
    t: &Transaction<'_>,
    actor: Option<Uuid>,
    point: Uuid,
) -> Res<Value> {
    let exists = t
        .query_opt(&format!("{DIRECTORY} WHERE p.id=$1"), &[&point])
        .await?;
    if exists.is_none() {
        return Err(Fault(404, "POINT_MISSING"));
    }
    let inserted = t
        .query_opt(
            "INSERT INTO verify_job(point, actor, status) VALUES($1, $2, 'queued')
             ON CONFLICT (point) WHERE status IN ('queued','running') DO NOTHING
             RETURNING id, point, status, checked, repairs, problem,
               floor(extract(epoch from started))::bigint,
               floor(extract(epoch from updated))::bigint,
               floor(extract(epoch from finished))::bigint",
            &[&point, &actor],
        )
        .await?;
    if let Some(row) = inserted {
        let info = job_json(&row);
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,'verifyPointQueued',$2)",
            &[&actor, &info],
        )
        .await?;
        return Ok(info);
    }
    if let Some(active) = t
        .query_opt(
            &format!("{JOB_SELECT} WHERE point=$1 AND status IN ('queued','running') LIMIT 1"),
            &[&point],
        )
        .await?
    {
        return Ok(job_json(&active));
    }
    let latest = t
        .query_opt(
            &format!("{JOB_SELECT} WHERE point=$1 ORDER BY started DESC LIMIT 1"),
            &[&point],
        )
        .await?
        .ok_or(Fault(409, "CONFLICT"))?;
    Ok(job_json(&latest))
}

pub async fn job_status(t: &Transaction<'_>, job_id: Uuid) -> Res<Value> {
    let row = t
        .query_opt(&format!("{JOB_SELECT} WHERE id=$1"), &[&job_id])
        .await?
        .ok_or(Fault(404, "VERIFY_JOB_NOT_FOUND"))?;
    Ok(job_json(&row))
}

pub async fn cancel_job(t: &Transaction<'_>, actor: Uuid, job_id: Uuid) -> Res<Value> {
    let row = t
        .query_opt(
            "UPDATE verify_job
             SET status='cancelled', updated=clock_timestamp(), finished=clock_timestamp()
             WHERE id=$1 AND status IN ('queued','running')
             RETURNING id, point, status, checked, repairs, problem,
               floor(extract(epoch from started))::bigint,
               floor(extract(epoch from updated))::bigint,
               floor(extract(epoch from finished))::bigint",
            &[&job_id],
        )
        .await?;
    let info = match row {
        Some(r) => {
            let v = job_json(&r);
            t.execute(
                "INSERT INTO event_log(actor,action,detail) VALUES($1,'cancelVerifyPoint',$2)",
                &[&actor, &v],
            )
            .await?;
            v
        }
        None => job_status(t, job_id).await?,
    };
    Ok(info)
}

/// Non-blocking replacement for `periodic`: enqueues at most one due checkpoint
/// only when no verification job is currently active.
pub async fn enqueue_periodic_if_idle(t: &Transaction<'_>) -> Res<Option<Uuid>> {
    let busy = t
        .query_opt(
            "SELECT 1 FROM verify_job WHERE status IN ('queued','running') LIMIT 1",
            &[],
        )
        .await?
        .is_some();
    if busy {
        return Ok(None);
    }
    let row = t
        .query_opt(
            "SELECT p.id FROM (SELECT id FROM checkpoint UNION SELECT point FROM checkpoint_seal UNION SELECT point FROM checkpoint_mirror) p
             LEFT JOIN checkpoint_health h ON h.point=p.id
             WHERE h.checked IS NULL
                OR ((h.problem IS NOT NULL OR NOT EXISTS (SELECT FROM checkpoint WHERE id=p.id)) AND h.checked < now() - interval '1 hour')
                OR h.checked < now() - interval '1 day'
             ORDER BY h.checked NULLS FIRST, p.id LIMIT 1",
            &[],
        )
        .await?;
    if let Some(r) = row {
        let point: Uuid = r.get(0);
        let created = start_verify_job(t, None, point).await?;
        return Ok(created["jobId"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok()));
    }
    Ok(None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepResult {
    More,
    Done,
    Busy,
    Idle,
}

fn is_integrity_fault(code: &str) -> bool {
    matches!(
        code,
        "POINT_CORRUPT" | "BLOB_CORRUPT" | "FILE_CORRUPT" | "POINT_MISSING" | "CHUNK_MISSING"
    )
}

/// Take one batch. A hint affects only the order, never eligibility: cancelled
/// and completed jobs drop out, locked rows are skipped, and a stale hint
/// falls back to the oldest active job. Release the connection and shared
/// checkpoint fence between batches.
pub async fn step_verify_job(
    pool: &deadpool_postgres::Pool,
    disk: &Volume,
    hint: Option<Uuid>,
    batch_limit: i64,
) -> Res<StepResult> {
    let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
    let t = db.transaction().await?;
    let job_row = t
        .query_opt(
            "SELECT id, point, actor, status, cutoff, last_user, last_app, last_key, checked, repairs
             FROM verify_job WHERE status IN ('queued','running')
             ORDER BY (id=$1) DESC, started ASC LIMIT 1 FOR UPDATE SKIP LOCKED",
            &[&hint],
        )
        .await?;
    let Some(row) = job_row else {
        let active = t
            .query_opt(
                "SELECT 1 FROM verify_job WHERE status IN ('queued','running') LIMIT 1",
                &[],
            )
            .await?
            .is_some();
        t.commit().await?;
        return Ok(if active {
            StepResult::Busy
        } else {
            StepResult::Idle
        });
    };
    let job_id: Uuid = row.get(0);
    let point: Uuid = row.get(1);
    let actor: Option<Uuid> = row.get(2);
    let status: String = row.get(3);
    let cutoff: Option<i64> = row.get(4);
    let mut last_user: Uuid = row.get(5);
    let mut last_app: Uuid = row.get(6);
    let mut last_key: String = row.get(7);
    let mut checked: i64 = row.get(8);
    let mut repairs: i64 = row.get(9);

    t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
        .await?;

    // Phase 1: validate directory seals & root hash on the first step.
    let active_cutoff = if status == "queued" || cutoff.is_none() {
        t.batch_execute("SAVEPOINT scrub_init").await?;
        match validate(&t, point).await {
            Ok((c, r)) => {
                t.batch_execute("RELEASE SAVEPOINT scrub_init").await?;
                repairs += r as i64;
                t.execute(
                    "UPDATE verify_job SET status='running', cutoff=$2, repairs=$3, updated=clock_timestamp() WHERE id=$1",
                    &[&job_id, &c, &repairs],
                )
                .await?;
                c
            }
            Err(fault @ Fault(_, code)) => {
                if !is_integrity_fault(code) {
                    return Err(fault);
                }
                t.batch_execute("ROLLBACK TO SAVEPOINT scrub_init").await?;
                t.batch_execute("RELEASE SAVEPOINT scrub_init").await?;
                finish_job(&t, job_id, point, actor, Some(code), checked, repairs).await?;
                t.commit().await?;
                return Ok(StepResult::Done);
            }
        }
    } else {
        cutoff.unwrap()
    };

    // Phase 2: verify one bounded keyset batch of objects.
    let limit = batch_limit.clamp(1, 256);
    t.batch_execute("SAVEPOINT scrub_batch").await?;
    let batch_res: Res<usize> = async {
        let rows = t
            .query(
                "WITH bound AS (
                   SELECT DISTINCT ON(traveler_id,dream_id,k) change_id,traveler_id,dream_id,k,digest
                   FROM journal WHERE change_id<=$1 AND (traveler_id,dream_id,k)>($2,$3,$4)
                   ORDER BY traveler_id,dream_id,k,change_id DESC
                 )
                 SELECT j.change_id,j.traveler_id,j.dream_id,j.k,j.digest,b.payload,b.replica
                 FROM bound j LEFT JOIN record_blob b USING(digest)
                 WHERE j.digest IS NOT NULL
                 ORDER BY j.traveler_id,j.dream_id,j.k LIMIT $5",
                &[&active_cutoff, &last_user, &last_app, &last_key, &limit],
            )
            .await?;
        let count = rows.len();
        for r in &rows {
            last_user = r.get(1);
            last_app = r.get(2);
            last_key = r.get(3);
            let h: &str = r.get(4);
            let (good, n) = heal(&t, h, r.get(5), r.get(6)).await?;
            repairs += n as i64;
            checked += 1;
            if last_key.starts_with("@file/") {
                repairs +=
                    files::check_restore(&t, disk, last_user, last_app, &last_key, good).await?
                        as i64;
            }
        }
        Ok(count)
    }
    .await;

    let outcome = match batch_res {
        Ok(count) if (count as i64) < limit => {
            t.batch_execute("RELEASE SAVEPOINT scrub_batch").await?;
            finish_job(&t, job_id, point, actor, None, checked, repairs).await?;
            StepResult::Done
        }
        Ok(_) => {
            t.batch_execute("RELEASE SAVEPOINT scrub_batch").await?;
            t.execute(
                "UPDATE verify_job
                 SET last_user=$2, last_app=$3, last_key=$4, checked=$5, repairs=$6, updated=clock_timestamp()
                 WHERE id=$1",
                &[&job_id, &last_user, &last_app, &last_key, &checked, &repairs],
            )
            .await?;
            StepResult::More
        }
        Err(fault @ Fault(_, code)) => {
            if !is_integrity_fault(code) {
                return Err(fault);
            }
            t.batch_execute("ROLLBACK TO SAVEPOINT scrub_batch").await?;
            t.batch_execute("RELEASE SAVEPOINT scrub_batch").await?;
            finish_job(&t, job_id, point, actor, Some(code), checked, repairs).await?;
            StepResult::Done
        }
    };
    t.commit().await?;
    Ok(outcome)
}

async fn finish_job(
    t: &Transaction<'_>,
    job_id: Uuid,
    point: Uuid,
    actor: Option<Uuid>,
    problem: Option<&str>,
    checked: i64,
    repairs: i64,
) -> Res<()> {
    let status = if problem.is_none() { "completed" } else { "failed" };
    t.execute(
        "UPDATE verify_job
         SET status=$2, problem=$3, checked=$4, repairs=$5, updated=clock_timestamp(), finished=clock_timestamp()
         WHERE id=$1",
        &[&job_id, &status, &problem, &checked, &repairs],
    )
    .await?;
    t.execute(
        "INSERT INTO checkpoint_health(point,problem,repaired) VALUES($1,$2,$3)
         ON CONFLICT(point) DO UPDATE SET checked=clock_timestamp(), problem=$2, repaired=checkpoint_health.repaired+$3",
        &[&point, &problem, &repairs],
    )
    .await?;
    let detail = json!({
        "jobId": job_id,
        "point": point,
        "problem": problem,
        "repairs": repairs,
        "checked": checked,
        "valid": problem.is_none(),
    });
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'verifyPoint',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(())
}

/// Return the final result of short jobs in the first response. Give
/// slow jobs a head start, but reserve ample time inside the 12 s response
/// target for admission, transport and scheduling. Only the read may time out,
/// never an in-progress repair. An unfinished response retains the job ID.
pub async fn wait_for_job(
    pool: &deadpool_postgres::Pool,
    job_id: Uuid,
    initial: Value,
    started: tokio::time::Instant,
    hint: impl Fn(),
) -> Res<Value> {
    let deadline = started + std::time::Duration::from_secs(5);
    wait_for_status(initial, deadline, hint, || async {
        let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
        let t = db.transaction().await?;
        let st = job_status(&t, job_id).await?;
        t.commit().await?;
        Ok(st)
    })
    .await
}

async fn wait_for_status<F, R>(
    mut last: Value,
    deadline: tokio::time::Instant,
    hint: impl Fn(),
    mut read: F,
) -> Res<Value>
where
    F: FnMut() -> R,
    R: std::future::Future<Output = Res<Value>>,
{
    use std::time::Duration;
    use tokio::time::{Instant, sleep_until, timeout_at};
    let job_id = last["jobId"].clone();
    let mut checked = last["checked"].as_u64().unwrap_or_default();
    let mut delay = Duration::from_millis(20);
    while last["pending"] == true {
        let next = Instant::now() + delay;
        if next >= deadline {
            break;
        }
        sleep_until(next).await;
        if Instant::now() >= deadline {
            break;
        }
        let status = match timeout_at(deadline, read()).await {
            Ok(result) => result?,
            Err(_) => break,
        };
        // One best-effort hint per observed advance, after releasing the read
        // transaction. A full channel never causes retries at the same count.
        if status["pending"] == true
            && status["jobId"] == job_id
            && let Some(count) = status["checked"].as_u64()
            && count > checked
            && Instant::now() < deadline
        {
            checked = count;
            hint();
        }
        last = status;
        delay = (delay * 2).min(Duration::from_millis(250));
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_require_both_version_boundaries() {
        let point = Uuid::new_v4();
        let mut seal = Seal {
            id: point,
            boundary: 0,
            slot: Some(1),
            captured: "2000-01-01 00:00:00.000000".into(),
            locked: false,
            root: "0".repeat(64),
            profiles: ProfileSeal { through: 0, root: "1".repeat(64) },
        };
        let doc = serde_json::to_value(&seal).unwrap();
        assert!(parse(Some((doc.clone(), hash(&seal))), point).is_some());
        for key in ["profiles", "root", "boundary"] {
            let mut partial = doc.clone();
            partial.as_object_mut().unwrap().remove(key);
            let sum = digest(&serde_json::to_vec(&partial).unwrap());
            assert!(parse(Some((partial, sum)), point).is_none());
        }
        seal.profiles.through = -1;
        let doc = serde_json::to_value(&seal).unwrap();
        assert!(parse(Some((doc, hash(&seal))), point).is_none());
    }

    #[tokio::test]
    async fn verification_returns_committed_progress_or_the_actual_terminal_state() {
        use std::time::Duration;
        use tokio::time::Instant;
        let queued = json!({"jobId": "a", "pending": true, "checked": 0, "valid": false});
        let progress = json!({"jobId": "a", "pending": true, "checked": 64, "valid": false});
        for status in ["completed", "failed", "cancelled"] {
            let terminal = json!({
                "jobId": "a", "pending": false, "status": status, "checked": 128, "valid": status == "completed"
            });
            let mut updates = [progress.clone(), terminal.clone()].into_iter();
            let hints = std::cell::Cell::new(0);
            let actual = wait_for_status(
                queued.clone(),
                Instant::now() + Duration::from_secs(5),
                || hints.set(hints.get() + 1),
                || std::future::ready(Ok(updates.next().expect("no read after completion"))),
            )
            .await
            .unwrap();
            assert_eq!(actual, terminal);
            assert_eq!(hints.get(), 1);
        }
        // A stalled status read must not turn a pending job into a pass or failure.
        let actual = wait_for_status(
            progress.clone(),
            Instant::now() + Duration::from_millis(120),
            || panic!("hint on timeout"),
            || std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(actual, progress);
        let exhausted = wait_for_status(
            queued.clone(),
            Instant::now(),
            || panic!("hint after deadline"),
            || std::future::ready(Err(Fault(500, "READ_PAST_DEADLINE"))),
        )
        .await
        .unwrap();
        assert_eq!(exhausted, queued);
    }

    #[tokio::test]
    async fn verification_hints_only_for_new_pending_progress_on_the_same_job() {
        let state = |job, n, pending| json!({"jobId": job, "checked": n, "pending": pending});
        let initial = state("a", 64, true);
        let done = state("a", 256, false);
        let mut updates = [
            (0, initial.clone()),
            (0, state("b", 128, true)),
            (0, state("a", 128, true)),
            (1, state("a", 128, true)),
            (1, state("a", 192, true)),
            (2, done.clone()),
        ]
        .into_iter();
        let hints = std::cell::Cell::new(0);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(0).unwrap();
        let result = wait_for_status(
            initial,
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            || {
                hints.set(hints.get() + 1);
                let _ = tx.try_send(hints.get());
            },
            || {
                let (before, next) = updates.next().expect("read after completion");
                assert_eq!(hints.get(), before);
                if before == 1 && next["checked"] == 128 {
                    // The first hint hit a full queue. Free its slot before
                    // returning the same count and check that it is not retried.
                    assert_eq!(rx.try_recv().unwrap(), 0);
                }
                std::future::ready(Ok(next))
            },
        )
        .await
        .unwrap();
        assert_eq!(result, done);
        assert_eq!(hints.get(), 2);
        assert_eq!(rx.try_recv().unwrap(), 2);
    }

    #[test]
    fn integrity_fault_classifier_excludes_transient_db_and_volume_errors() {
        for code in [
            "POINT_CORRUPT",
            "BLOB_CORRUPT",
            "FILE_CORRUPT",
            "POINT_MISSING",
            "CHUNK_MISSING",
        ] {
            assert!(is_integrity_fault(code), "expected integrity fault: {code}");
        }
        for code in [
            "DATABASE_UNAVAILABLE",
            "CONFLICT",
            "UNAVAILABLE",
            "VOLUME_UNAVAILABLE",
            "STORAGE_FULL",
        ] {
            assert!(
                !is_integrity_fault(code),
                "expected transient error, not integrity fault: {code}"
            );
        }
        assert_ne!(StepResult::More, StepResult::Busy);
        assert_ne!(StepResult::Busy, StepResult::Done);
    }
}
