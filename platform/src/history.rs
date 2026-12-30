use super::*;
use serde_json::Value;
use std::collections::HashSet;
use time::OffsetDateTime;
use deadpool_postgres::Transaction;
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
pub async fn capture(t: &tokio_postgres::Transaction<'_>, auto: bool) -> Res<Option<Uuid>> {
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
        recovery::compact(t).await?;
        prune(t).await?;
    }
    Ok(point.map(|r| r.get(0)))
}
async fn prune(t: &tokio_postgres::Transaction<'_>) -> Res<()> {
    let mut deleted = Vec::new();
    let rows=t.query("SELECT c.id,floor(extract(epoch from c.captured))::bigint,coalesce(h.checked>clock_timestamp()-interval '24 hours' AND h.problem IS NULL,false) FROM checkpoint c LEFT JOIN checkpoint_health h ON h.point=c.id WHERE NOT locked AND NOT EXISTS(SELECT FROM recovery_guard g WHERE g.point=c.id) ORDER BY captured DESC,c.id",&[]).await?;
    // A large catalog may straddle a UTC boundary while being scanned.
    // Classify the entire batch against the same instant.
    let as_of = now() as i64;
    let mut seen = HashSet::new();
    for r in rows {
        if !r.get::<_, bool>(2) {
            continue;
        }
        if !seen.insert(bucket(r.get(1), as_of)) {
            let id: Uuid = r.get(0);
            deleted.push(id);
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

    if !deleted.is_empty() {
        t.execute(
            "INSERT INTO event_log(action,detail) VALUES('prunePoints',$1)",
            &[&json!({"deleted":deleted})],
        )
        .await?;
    }
    Ok(())
}
pub(super) fn verified(hash: &str, a: Vec<u8>, b: Vec<u8>) -> Res<Vec<u8>> {
    if digest(&a) == hash {
        Ok(a)
    } else if digest(&b) == hash {
        Ok(b)
    } else {
        Err(Fault(503, "BLOB_CORRUPT"))
    }
}
pub(super) async fn sealed(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    k: &str,
    value: &Value,
) -> Res<Value> {
    let id = k
        .strip_prefix("@sealed/")
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Fault(400, "INVALID_KEY"))?;
    if k != format!("@sealed/{id}")
        || (cmd == "write" && value != &json!({"delivery": id}))
        || !matches!(cmd, "write" | "read" | "delete")
    {
        return Err(Fault(400, "INVALID_KEY"));
    }
    let mut data = json!({"key":k,"value":value,"request":Uuid::new_v4(),"revision":0});
    if cmd == "delete" {
        let current = apply_inner(t, user, app, "read", &data, true).await?;
        data["revision"] = current["revision"].clone();
    }
    apply_inner(t, user, app, cmd, &data, true).await
}
pub(super) async fn apply(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    apply_inner(t, user, app, cmd, data, false).await
}
async fn apply_inner(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    data: &Value,
    delivery_reference: bool,
) -> Res<Value> {
    let k = data["key"]
        .as_str()
        .filter(|s| !s.is_empty() && !s.starts_with("@file/") && s.len() <= 128)
        .ok_or(Fault(400, "INVALID_KEY"))?;
    if !delivery_reference && k.starts_with("@sealed/") && !k.starts_with("@sealed/storage/") {
        return Err(Fault(400, "INVALID_KEY"));
    }
    let read = cmd == "read";
    if read {
        let stmt = t
            .prepare_cached(
                "SELECT j.change_id, j.digest, b.payload
                 FROM journal j LEFT JOIN record_blob b USING(digest)
                 WHERE traveler_id=$1 AND dream_id=$2 AND k=$3
                 ORDER BY change_id DESC LIMIT 1",
            )
            .await?;
        let latest = t.query_opt(&stmt, &[&user, &app, &k]).await?;
        let rev = latest.as_ref().map_or(0, |r| r.get::<_, i64>(0));
        let mut value = Value::Null;
        if let Some(r) = latest
            && let Some(h) = r.get::<_, Option<String>>(1)
        {
            let primary: Vec<u8> = r.get(2);
            let b = if digest(&primary) == h {
                primary
            } else {
                // Only fetch replica on primary hash mismatch to cut read bandwidth in half.
                let fallback: Vec<u8> = t
                    .query_opt("SELECT replica FROM record_blob WHERE digest=$1", &[&h])
                    .await?
                    .ok_or(Fault(503, "BLOB_CORRUPT"))?
                    .get(0);
                verified(&h, primary, fallback)?
            };
            value = serde_json::from_slice(&b).map_err(|_| Fault(503, "BLOB_CORRUPT"))?;
        }
        return Ok(json!({"value":value,"revision":rev}));
    }
    t.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
        &[&format!("{user}-{app}")],
    )
    .await?;
    let meta_stmt = t
        .prepare_cached(
            "SELECT j.change_id, octet_length(b.payload)
             FROM journal j LEFT JOIN record_blob b USING(digest)
             WHERE traveler_id=$1 AND dream_id=$2 AND k=$3
             ORDER BY change_id DESC LIMIT 1",
        )
        .await?;
    let latest = t.query_opt(&meta_stmt, &[&user, &app, &k]).await?;
    let rev = latest.as_ref().map_or(0, |r| r.get::<_, i64>(0));
    let request = super::hotel::id(data, "request")?;
    let b = serde_json::to_vec(&data["value"]).unwrap();
    if b.len() > 65536 {
        return Err(Fault(413, "RECORD_TOO_LARGE"));
    }
    let hash = (cmd == "write").then(|| digest(&b));
    let idem_stmt = t
        .prepare_cached(
            "SELECT k,digest,change_id FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3
             UNION ALL
             SELECT k,digest,change_id FROM recovery_receipt WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3",
        )
        .await?;
    if let Some(row) = t.query_opt(&idem_stmt, &[&user, &app, &request]).await? {
        if row.get::<_, String>(0) != k || row.get::<_, Option<String>>(1) != hash {
            return Err(Fault(409, "IDEMPOTENCY_CONFLICT"));
        }
        return Ok(json!({"revision":row.get::<_,i64>(2)}));
    }
    if data["revision"].as_i64() != Some(rev) {
        return Err(Fault(409, "WRITE_CONFLICT"));
    }
    if let Some(h) = &hash {
        // The authenticated MLS delivery already consumed the byte and record
        // budgets. This fixed-size rollback pointer cannot carry another body.
        if !delivery_reference {
            let limit = control::limits(t, user, app, true).await?;
            if b.len() > limit.record as usize {
                return Err(Fault(413, "RECORD_TOO_LARGE"));
            }
            let prior = latest
                .as_ref()
                .and_then(|r| r.get::<_, Option<i32>>(1))
                .map_or(0, |n| n.max(0) as usize);
            if limit
                .remaining
                .is_some_and(|free| b.len().saturating_sub(prior) as i64 > free)
            {
                return Err(Fault(409, "QUOTA_EXCEEDED"));
            }
        }
        let blob_stmt = t
            .prepare_cached("INSERT INTO record_blob VALUES($1,$2,$2) ON CONFLICT DO NOTHING")
            .await?;
        t.execute(&blob_stmt, &[&h, &b]).await?;
    }
    let ins_stmt = t
        .prepare_cached(
            "INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES($1,$2,$3,$4,$5) RETURNING change_id",
        )
        .await?;
    let n: i64 = t
        .query_one(&ins_stmt, &[&user, &app, &k, &hash, &request])
        .await?
        .get(0);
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
    recovery::run(volume, t, actor, operator, cmd, v).await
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
    fn fixed_utc_periods_and_leap_years() {
        fn unix(year: i32, month: time::Month, day: u8) -> i64 {
            time::Date::from_calendar_date(year, month, day)
                .unwrap()
                .midnight()
                .assume_utc()
                .unix_timestamp()
        }
        use time::Month::*;
        let monday = unix(2024, March, 4);
        let right = monday + 10 * 86400;
        assert_ne!(bucket(monday - 1, right), bucket(monday, right));
        assert_eq!(bucket(monday, right), bucket(monday + 6 * 86400, right));
        let feb29 = unix(2024, February, 29);
        assert_eq!(bucket(feb29, feb29 + 365 * 86400).0, 3);
        assert_eq!(bucket(feb29, feb29 + 365 * 86400 + 1), (4, 2024));
        let jan = unix(2025, January, 1);
        let far_future = unix(2030, January, 1);
        assert_eq!(bucket(jan - 1, far_future), (4, 2024));
        assert_eq!(bucket(jan, far_future), (4, 2025));
        let base = 600 * 30 * 86400;
        assert_ne!(
            bucket(base - 1, base + 50 * 86400),
            bucket(base, base + 50 * 86400)
        );
        assert_eq!(
            bucket(base + 1, base + 50 * 86400),
            bucket(base, base + 50 * 86400)
        );
    }
    #[test]
    fn redundant() {
        let h = digest(b"good");
        assert_eq!(verified(&h, vec![], b"good".to_vec()).unwrap(), b"good");
        assert!(verified(&h, vec![], vec![]).is_err());
    }
}
