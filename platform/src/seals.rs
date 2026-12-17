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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profiles: Option<ProfileSeal>,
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
    (info.id == point && info.boundary >= 0 && info.root.len() == 64 && hash(&info) == h)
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
            profiles: Some(p),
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
    let mut repairs = 0;
    if let Some(p) = &info.profiles {
        let (actual, fixed) = profiles(t, p.through, true).await?;
        if p != &actual {
            return Err(CORRUPT);
        }
        repairs += fixed;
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
    let (mut last_user, mut last_app, mut last_key) = (Uuid::nil(), Uuid::nil(), String::new());
    loop {
        let rows=t.query("WITH bound AS (
            SELECT DISTINCT ON(traveler_id,dream_id,k) change_id,traveler_id,dream_id,k,digest FROM journal WHERE change_id<=$1
            AND (traveler_id,dream_id,k)>($2,$3,$4)
            AND ($5::uuid IS NULL OR traveler_id=$5) AND ($6::uuid IS NULL OR dream_id=$6)
            ORDER BY traveler_id,dream_id,k,change_id DESC)
            SELECT j.change_id,j.traveler_id,j.dream_id,j.k,j.digest,b.payload,b.replica FROM bound j
            LEFT JOIN record_blob b USING(digest) WHERE j.digest IS NOT NULL
            ORDER BY j.traveler_id,j.dream_id,j.k LIMIT 64",&[&cutoff,&last_user,&last_app,&last_key,&user,&dream]).await?;
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            last_user = row.get(1);
            last_app = row.get(2);
            last_key = row.get(3);
            let h: &str = row.get(4);
            let (good, n) = heal(t, h, row.get(5), row.get(6)).await?;
            repairs += n;
            let key: &str = row.get(3);
            if key.starts_with("@file/") {
                repairs += files::check_restore(t, disk, row.get(1), row.get(2), key, good).await?;
            }
        }
        if rows.len() < 64 {
            break;
        }
    }
    Ok((cutoff, repairs))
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
