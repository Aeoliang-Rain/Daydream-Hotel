use super::*;
use serde_json::Value;
use std::collections::HashSet;
use time::OffsetDateTime;
use tokio_postgres::Transaction;
use uuid::Uuid;
pub fn bucket(at: i64, now: i64) -> (i64, i64) {
    let age = (now - at).max(0);
    let day = at.div_euclid(86400);
    match age {
        0..=86400 => (0, at.div_euclid(3600)),
        86401..=259200 => (1, day),
        259201..=2592000 => (2, (day + 3).div_euclid(7)),
        2592001..=31536000 => (3, day.div_euclid(30)),
        _ => (
            4,
            OffsetDateTime::from_unix_timestamp(at).unwrap().year() as i64,
        ),
    }
}
pub async fn capture(t: &Transaction<'_>, auto: bool) -> Res<Option<Uuid>> {
    let slot = auto.then(|| (now() / 3600) as i64);
    if let Some(hour) = slot
        && t.query_opt("SELECT 1 FROM checkpoint WHERE slot=$1", &[&hour])
            .await?
            .is_some()
    {
        return Ok(None);
    }
    t.execute("SELECT pg_advisory_xact_lock(208001)", &[])
        .await?;
    if let Some(hour)=slot
        && t.query_opt("SELECT 1 FROM (SELECT document FROM checkpoint_seal UNION ALL SELECT document FROM checkpoint_mirror) s
          WHERE document->>'slot'=$1 LIMIT 1",&[&hour.to_string()]).await?.is_some(){
        return Ok(None)
    }
    let point=t.query_opt("INSERT INTO checkpoint(boundary,slot,locked) SELECT coalesce(max(change_id),0),$1,$2 FROM journal ON CONFLICT DO NOTHING RETURNING id",&[&slot,&(!auto)]).await?;
    if let Some(r) = &point {
        seals::create(t, r.get(0)).await?
    }
    if auto && point.is_some() && seals::healthy(t).await? {
        let rows=t.query("SELECT c.id,floor(extract(epoch from c.captured))::bigint,h.checked IS NOT NULL AND h.problem IS NULL FROM checkpoint c LEFT JOIN checkpoint_health h ON h.point=c.id WHERE NOT locked ORDER BY captured DESC,c.id",&[]).await?;
        let mut seen = HashSet::new();
        for r in rows {
            if !r.get::<_, bool>(2) {
                continue;
            }
            if !seen.insert(bucket(r.get(1), now() as i64)) {
                let id: Uuid = r.get(0);
                t.execute("DELETE FROM checkpoint_seal WHERE point=$1", &[&id])
                    .await?;
                t.execute("DELETE FROM checkpoint_mirror WHERE point=$1", &[&id])
                    .await?;
                t.execute("DELETE FROM checkpoint_health WHERE point=$1", &[&id])
                    .await?;
                t.execute(
                    "DELETE FROM checkpoint WHERE id=$1 AND NOT locked",
                    &[&r.get::<_, Uuid>(0)],
                )
                .await?;
            }
        }
    }
    Ok(point.map(|r| r.get(0)))
}
fn verified(hash: &str, a: Vec<u8>, b: Vec<u8>) -> Res<Vec<u8>> {
    if digest(&a) == hash {
        Ok(a)
    } else if digest(&b) == hash {
        Ok(b)
    } else {
        Err(Fault(503, "BLOB_CORRUPT"))
    }
}
pub async fn record(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    if data["key"]
        .as_str()
        .is_some_and(|k| k.starts_with("@sealed/") || k.starts_with("@record/"))
    {
        return Err(Fault(400, "INVALID_KEY"));
    }
    apply(t, user, app, cmd, data).await
}
pub(super) async fn sealed(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    k: &str,
    value: &Value,
) -> Res<Value> {
    if !k.starts_with("@sealed/") {
        return Err(Fault(400, "INVALID_KEY"));
    }
    let mut data = json!({"key":k,"value":value,"request":Uuid::new_v4(),"revision":0});
    if cmd == "delete" {
        let current = apply(t, user, app, "read", &data).await?;
        data["revision"] = current["revision"].clone();
    }
    apply(t, user, app, cmd, &data).await
}
pub(super) async fn apply(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    let k = data["key"]
        .as_str()
        .filter(|s| !s.is_empty() && !s.starts_with("@file/") && s.len() <= 128)
        .ok_or(Fault(400, "INVALID_KEY"))?;
    let read = cmd == "read";
    if !read {
        t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
            .await?;
        t.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
            &[&format!("{user}-{app}")],
        )
        .await?;
    }
    let latest=t.query_opt("SELECT j.change_id, j.digest, b.payload,b.replica FROM journal j LEFT JOIN record_blob b USING(digest) WHERE traveler_id=$1 AND dream_id=$2 AND k=$3 ORDER BY change_id DESC LIMIT 1",&[&user,&app,&k]).await?;
    let rev = latest.as_ref().map_or(0, |r| r.get::<_, i64>(0));
    if read {
        let mut value = Value::Null;
        if let Some(r) = latest
            && let Some(h) = r.get::<_, Option<String>>(1)
        {
            let b = verified(&h, r.get(2), r.get(3))?;
            value = serde_json::from_slice(&b).map_err(|_| Fault(503, "BLOB_CORRUPT"))?;
        }
        return Ok(json!({"value":value,"revision":rev}));
    }
    let request = super::hotel::id(data, "request")?;
    let b = serde_json::to_vec(&data["value"]).unwrap();
    if b.len() > 65536 {
        return Err(Fault(413, "RECORD_TOO_LARGE"));
    }
    let hash = (cmd == "write").then(|| digest(&b));
    if let Some(row)=t.query_opt("SELECT k,digest,change_id FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3",&[&user,&app,&request]).await?{
 if row.get::<_,String>(0)!=k || row.get::<_,Option<String>>(1)!=hash{return Err(Fault(409,"IDEMPOTENCY_CONFLICT"))}
 return Ok(json!({"revision":row.get::<_,i64>(2)}))
 }
    if data["revision"].as_i64() != Some(rev) {
        return Err(Fault(409, "WRITE_CONFLICT"));
    }
    if let Some(h) = &hash {
        let limit = control::limits(t, user, app, true).await?;
        if b.len() > limit.record as usize {
            return Err(Fault(413, "RECORD_TOO_LARGE"));
        }
        let prior = latest
            .as_ref()
            .and_then(|r| r.get::<_, Option<Vec<u8>>>(2))
            .map_or(0, |p| p.len());
        if limit
            .remaining
            .is_some_and(|free| b.len().saturating_sub(prior) as i64 > free)
        {
            return Err(Fault(409, "QUOTA_EXCEEDED"));
        }
        t.execute(
            "INSERT INTO record_blob VALUES($1,$2,$2) ON CONFLICT DO NOTHING",
            &[&h, &b],
        )
        .await?;
    }
    let n:i64=t.query_one("INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES($1,$2,$3,$4,$5) RETURNING change_id",&[&user,&app,&k,&hash,&request]).await?.get(0);
    if hash.is_none() {
        t.execute("INSERT INTO erase_barrier VALUES($1,$2,$3,$4) ON CONFLICT(traveler_id,dream_id,k) DO UPDATE SET through_id=excluded.through_id",&[&user,&app,&k,&n]).await?;
    }
    Ok(json!({"revision":n}))
}
pub async fn restore(
    volume: &volume::Volume,
    t: &Transaction<'_>,
    actor: Uuid,
    operator: bool,
    cmd: &str,
    v: &Value,
) -> Res<Value> {
    let point = super::hotel::id(v, "point")?;
    let (person, app) = match v["scope"].as_str() {
        Some("hotel") if operator => (None, None),
        Some("traveler") if operator => (Some(super::hotel::id(v, "traveler")?), None),
        Some("dream") => {
            let id = super::hotel::id(v, "dream")?;
            if !operator
                && t.query_opt(
                    "SELECT 1 FROM dream WHERE id=$1 AND owner_id=$2 FOR SHARE",
                    &[&id, &actor],
                )
                .await?
                .is_none()
            {
                return Err(Fault(403, "DENIED"));
            }
            (None, Some(id))
        }
        _ => return Err(Fault(403, "DENIED")),
    };
    t.execute("SELECT pg_advisory_xact_lock(208001)", &[])
        .await?;
    let (cutoff, _) = seals::inspect(t, volume, point, person, app).await?;
    let rows=t.query("WITH originals AS (SELECT DISTINCT ON (j.traveler_id,j.dream_id,j.k) j.traveler_id,j.dream_id,j.k,j.digest FROM journal j LEFT JOIN erase_barrier e USING(traveler_id,dream_id,k) WHERE j.change_id<=$1 AND j.change_id>coalesce(e.through_id,0) AND ($2::uuid IS NULL OR j.traveler_id=$2) AND ($3::uuid IS NULL OR j.dream_id=$3) ORDER BY j.traveler_id,j.dream_id,j.k,j.change_id DESC), current_records AS (SELECT DISTINCT ON (traveler_id,dream_id,k) * FROM journal WHERE ($2 IS NULL OR traveler_id=$2) AND ($3 IS NULL OR dream_id=$3) ORDER BY traveler_id,dream_id,k,change_id DESC) SELECT c.traveler_id,c.dream_id,c.k,o.digest,b.payload,b.replica,c.change_id FROM current_records c LEFT JOIN originals o USING(traveler_id,dream_id,k) LEFT JOIN record_blob b ON b.digest=o.digest WHERE o.digest IS DISTINCT FROM c.digest ORDER BY c.traveler_id,c.dream_id,c.k LIMIT 10001",&[&cutoff,&person,&app]).await?;
    if rows.len() > 10000 {
        return Err(Fault(413, "RESTORE_BATCH_LIMIT"));
    }
    let mut h = Sha256::new();
    h.update(point.as_bytes());
    h.update(actor.as_bytes());
    let epoch: i64 = t
        .query_one("SELECT epoch FROM hotel_instance FOR SHARE", &[])
        .await?
        .get(0);
    h.update(epoch.to_be_bytes());
    h.update([u8::from(operator)]);
    h.update(serde_json::to_vec(&(person, app)).unwrap());
    for r in &rows {
        h.update(r.get::<_, i64>(6).to_be_bytes());
        if let Some(d) = r.get::<_, Option<String>>(3) {
            verified(&d, r.get(4), r.get(5))?;
            h.update(d)
        }
    }
    let plan = format!("{:x}", h.finalize());
    if cmd == "inspect" {
        let token = secret();
        t.execute("INSERT INTO restore_review(actor,token_hash,plan_hash,expires)
        VALUES ($1,$2,$3,clock_timestamp()+interval '120 seconds')
        ON CONFLICT(actor) DO UPDATE SET token_hash=excluded.token_hash, plan_hash=excluded.plan_hash, expires=excluded.expires",
        &[&actor,&digest(token.as_bytes()),&plan]).await?;
        return Ok(json!({"changes":rows.len(),"plan":token,"expiresIn":120}));
    }
    if rows.is_empty() || v["confirmScope"] != v["scope"] {
        return Err(Fault(409, "REVIEW_REQUIRED"));
    }
    let token = v["confirm"]
        .as_str()
        .filter(|t| t.len() == 43)
        .ok_or(Fault(409, "REVIEW_REQUIRED"))?;
    let used = t
        .execute(
            "UPDATE restore_review SET expires=clock_timestamp() WHERE actor=$1 AND token_hash=$2
                AND plan_hash=$3 AND expires>clock_timestamp()",
            &[&actor, &digest(token.as_bytes()), &plan],
        )
        .await?;
    if used != 1 {
        return Err(Fault(409, "REVIEW_REQUIRED"));
    }
    let guard = capture(t, false).await?;
    for r in &rows {
        t.execute("INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES($1,$2,$3,$4,gen_random_uuid())",&[&r.get::<_,Uuid>(0),&r.get::<_,Uuid>(1),&r.get::<_,String>(2),&r.get::<_,Option<String>>(3)]).await?;
    }
    t.execute("UPDATE hotel_instance SET epoch=epoch+1", &[])
        .await?;
    let detail =
        json!({"count":rows.len(),"point":point,"guard":guard,"dream":app,"traveler":person});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'restore',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(detail)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        for (a, b) in [
            (0, 0),
            (86400, 0),
            (86401, 1),
            (259200, 1),
            (259201, 2),
            (2592000, 2),
            (2592001, 3),
            (31536000, 3),
            (31536001, 4),
        ] {
            assert_eq!(bucket(1800000000 - a, 1800000000).0, b);
        }
    }
    #[test]
    fn redundant() {
        let h = digest(b"good");
        assert_eq!(verified(&h, vec![], b"good".to_vec()).unwrap(), b"good");
        assert!(verified(&h, vec![], vec![]).is_err());
    }
}
