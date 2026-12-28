use super::*;
use volume::Volume;

fn number(v: &Value, field: &str, fallback: i32) -> Res<i32> {
    if v[field].is_null() {
        return Ok(fallback);
    }
    v[field]
        .as_i64()
        .filter(|n| (0..=i32::MAX as i64).contains(n))
        .map(|n| n as i32)
        .ok_or(Fault(400, "INVALID_SIZE"))
}

pub(crate) async fn report(t: &Transaction<'_>, disk: &Volume, v: &Value) -> Res<Value> {
    // Skip files::report()'s redundant visible_attachment/attachment_chunk aggregations
    // since storage.sql overwrites files/logical/physical/thumbnails/groups immediately.
    let tables = if v["includeTables"] == false {
        Value::Null
    } else {
        files::table_sizes(t).await?
    };
    let (total, warning) = disk.capacity();
    let status_res = disk.status().await;
    let available = status_res.is_ok();
    let free = status_res.ok().flatten();
    let mut out = json!({
        "previewCache": files::cache_status().await,
        "reclamation": reclamation::status(t).await?,
        "backend": disk.kind(),
        "sampled": now(),
        "total": total,
        "warning": warning,
        "available": available,
        "free": free.map(|s| s.0),
        "reserve": free.map(|s| s.1),
        "tables": tables,
        "thresholds": thresholds(disk).unwrap_or(Value::Null),
    });
    let filter = |s| {
        if v[s].is_null() {
            Ok(None)
        } else {
            hotel::id(v, s).map(Some)
        }
    };
    let status = v["state"].as_str().unwrap_or("live");
    let relation = v["role"].as_str().unwrap_or("owner");
    if !matches!(
        status,
        "all" | "live" | "expired" | "unknown" | "upload" | "unreferenced" | "protected"
    ) || !matches!(relation, "owner" | "recipient" | "uploader" | "any")
    {
        return Err(Fault(400, "INVALID_FILTER"));
    }
    let min = number(v, "min", 0)?;
    let max = number(v, "max", i32::MAX)?;
    if min > max {
        return Err(Fault(400, "INVALID_SIZE"));
    }
    let report: Value = t
        .query_one(
            include_str!("storage.sql"),
            &[
                &filter("traveler")?,
                &filter("dream")?,
                &filter("room")?,
                &v["kind"].as_str(),
                &stamp(v, "from")?,
                &stamp(v, "to")?,
                &min,
                &max,
                &status,
                &relation,
            ],
        )
        .await?
        .get(0);
    for (key, value) in report
        .as_object()
        .ok_or(Fault(503, "STORAGE_UNAVAILABLE"))?
    {
        out[key] = value.clone();
    }
    let target = disk.target().ok();
    let mut metrics:Value=t.query_one("WITH live_digests AS (
        SELECT j.digest FROM live_record_size l
        JOIN LATERAL (
            SELECT digest FROM journal
            WHERE traveler_id=l.traveler_id AND dream_id=l.dream_id AND k=l.k
            ORDER BY change_id DESC LIMIT 1
        ) j ON j.digest IS NOT NULL
        UNION
        (SELECT DISTINCT ON (traveler) digest FROM recovery_profile ORDER BY traveler, n DESC)
    )
    SELECT jsonb_build_object(
        'current', (SELECT coalesce(sum(bytes),0) FROM billed_size),
        'historical',(SELECT coalesce(sum(octet_length(b.payload)),0) FROM record_blob b
           WHERE NOT EXISTS(SELECT 1 FROM live_digests d WHERE d.digest=b.digest)),
        'staged',(SELECT coalesce(sum(c.bytes),0) FROM attachment_chunk c JOIN attachment a ON a.id=c.file_id WHERE a.committed IS NULL),
        'audit',pg_total_relation_size('event_log'),
        'metadata',pg_total_relation_size('checkpoint')+pg_total_relation_size('checkpoint_seal')+
         pg_total_relation_size('checkpoint_mirror')+pg_total_relation_size('checkpoint_health')+
         pg_total_relation_size('recovery_profile')+pg_total_relation_size('recovery_receipt')+pg_total_relation_size('journal'),
        'source',pg_total_relation_size('build_source'),'packages',pg_total_relation_size('edition'),
        'recent',coalesce((SELECT jsonb_agg(jsonb_build_object('actor',actor,'at',at,'action',action,'detail',detail) ORDER BY n DESC)
           FROM (SELECT n,actor,at,action,detail FROM event_log WHERE action IN ('prunePoints','automaticCleanup','cleanupPaused',
             'storageRecovered','setStorageThresholds','cleanStorage','resumeCleanup','purgePreview','compactVersions','restore','verifyPoint','verifyPointQueued','cancelVerifyPoint','checkpoint',
             'setRecoveryDelegate','setPointLock','removedChunk','removalDeferred') ORDER BY n DESC LIMIT 30) a),'[]'),
        'pressure',(SELECT jsonb_build_object('phase',phase,'changed',changed,'pending',pending)
           FROM recovery_pressure WHERE destination=$1),
        'trend',coalesce((SELECT jsonb_agg(jsonb_build_object('at',sampled,'free',available,'reserved',in_flight,'logical',logical,
           'database',db_bytes,'pressure',pressure) ORDER BY sampled DESC) FROM
           (SELECT * FROM recovery_meter WHERE destination=$1 ORDER BY sampled DESC LIMIT 168) a),'[]'))",
         &[&target]).await?.get(0);
    // pg_database_size walks the whole database directory. Never repeat
    // that walk on every interactive filter change. The newest hourly
    // reading is already scoped to this volume and sorted newest first.
    // Older clients expect a number even before the first sample.
    let latest = &metrics["trend"][0];
    let (bytes, hour) = if let Some(size) = latest["database"].as_i64() {
        (Some(size), latest["at"].clone())
    } else if v["allowPendingDatabaseSize"] == true {
        (None, Value::Null)
    } else {
        let live: i64 = t
            .query_one("SELECT pg_database_size(current_database())", &[])
            .await?
            .get(0);
        (Some(live), Value::Null)
    };
    metrics["bytes"] = json!(bytes);
    metrics["databaseHour"] = hour;
    out["metrics"] = metrics;
    out["target"] = json!(
        target
            .as_deref()
            .map(|s| digest(s.as_bytes())[..12].to_owned())
    );
    if let (Some(free), Some(reserve)) = (out["free"].as_u64(), out["reserve"].as_u64()) {
        let before = out["reclamation"]["reserved"].as_u64().unwrap_or_default();
        let spent = before.saturating_add(reserve);
        out["writable"] = json!(free.saturating_sub(spent));
        out["shortfall"] = json!(spent.saturating_sub(free));
    }
    Ok(out)
}

pub(crate) async fn purge(
    t: &Transaction<'_>,
    disk: &Volume,
    actor: Uuid,
    cmd: &str,
) -> Res<Value> {
    let info = if cmd == "purgePreview" {
        files::purge_preview(false).await
    } else {
        let target = disk.target()?;
        let n = t
            .execute(
                "DELETE FROM recovery_pressure WHERE destination=$1 AND phase='paused'",
                &[&target],
            )
            .await?;
        json!({"resumed":n})
    };
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
        &[&actor, &cmd, &info],
    )
    .await?;
    Ok(info)
}

fn level(free: u64, reserve: u64, warning: u64, in_flight: u64) -> &'static str {
    let margin = free.saturating_sub(in_flight);
    if margin <= reserve {
        "critical"
    } else if margin <= warning {
        "warning"
    } else {
        "ready"
    }
}

pub(crate) async fn tick(t: &Transaction<'_>, disk: &Volume) -> Res<()> {
    let target = disk.target()?;
    let sample = disk.status().await?;
    let (total, warning) = disk.capacity();
    let pending = reclamation::reserved(t).await?;
    let (available, level) = match sample.zip(warning) {
        Some(((free, minimum), threshold)) => {
            (Some(free as i64), level(free, minimum, threshold, pending))
        }
        None => (None, "unknown"),
    };
    t.execute("INSERT INTO recovery_meter(destination,available,in_flight,capacity,logical,db_bytes,pressure)
       SELECT $1,$2,$3,$4,(SELECT coalesce(sum(bytes),0) FROM billed_size),pg_database_size(current_database()),$5
       WHERE NOT EXISTS(SELECT 1 FROM recovery_meter WHERE sampled=date_trunc('hour',now()))
       ON CONFLICT DO NOTHING",&[&target,&available,&(pending as i64),&total.map(|n|n as i64),&level]).await?;
    t.execute(
        "DELETE FROM recovery_meter WHERE sampled<now()-interval '90 days'",
        &[],
    )
    .await?;
    // Never infer pressure from bucket usage or an individual customer's quota.
    let Some(free) = available else { return Ok(()) };
    if !t
        .query_one("SELECT pg_try_advisory_xact_lock(208012)", &[])
        .await?
        .get::<_, bool>(0)
    {
        return Ok(());
    }
    let prior=t.query_opt("SELECT phase,free_before,pending FROM recovery_pressure WHERE destination=$1 FOR UPDATE",&[&target]).await?;
    let phase = prior.as_ref().map(|r| r.get::<_, &str>(0));
    if level == "ready" {
        if prior.is_some() {
            t.execute(
                "DELETE FROM recovery_pressure WHERE destination=$1",
                &[&target],
            )
            .await?;
            t.execute(
                "INSERT INTO event_log(action,detail) VALUES('storageRecovered',$1)",
                &[&json!({"available":free})],
            )
            .await?;
        }
        return Ok(());
    }
    if phase == Some("paused") {
        return Ok(());
    }
    if t.query_opt(
        "SELECT FROM chunk_retirement WHERE target=$1 LIMIT 1",
        &[&target],
    )
    .await?
    .is_some()
    {
        return Ok(());
    }
    let stalled = prior.as_ref().is_some_and(|r| {
        r.get::<_, Option<Uuid>>(2).is_some()
            && r.get::<_, Option<i64>>(1)
                .is_some_and(|start| start >= free)
    });
    // Never issue a new batch if the previous gain could not be verified.
    let (stage, info) = if stalled || !seals::healthy(t).await? {
        (
            "paused",
            json!({"problem":if stalled{"GAIN_UNVERIFIED"}else{"CHECKPOINT_REPAIR_REQUIRED"}}),
        )
    } else if prior.is_none() {
        ("warning", json!({"level":level,"inFlight":pending}))
    } else {
        if !t
            .query_one("SELECT pg_try_advisory_xact_lock(208001)", &[])
            .await?
            .get::<_, bool>(0)
        {
            return Ok(());
        }
        let expired = reclamation::pressure(t, disk, "expired").await?;
        if expired["references"] != 0 {
            ("expired", expired)
        } else if files::cache_status().await["bytes"] != 0 {
            ("cache", files::purge_preview(false).await)
        } else {
            let garbage = reclamation::pressure(t, disk, "unreferenced").await?;
            if garbage["references"] != 0 {
                ("unreferenced", garbage)
            } else {
                ("limited", json!({"level":level}))
            }
        }
    };
    let batch = info["batch"]
        .as_str()
        .and_then(|s| s.parse::<Uuid>().ok())
        .filter(|_| info["estimated"] != 0);
    if phase == Some("limited") && stage == "limited" {
        return Ok(());
    }
    t.execute("INSERT INTO recovery_pressure(destination,phase,free_before,pending) VALUES($1,$2,$3,$4)
       ON CONFLICT(destination) DO UPDATE SET phase=$2,free_before=$3,pending=$4,changed=clock_timestamp()",
      &[&target,&stage,&free,&batch]).await?;
    t.execute(
        "INSERT INTO event_log(action,detail) VALUES($1,$2)",
        &[
            &if stage == "paused" {
                "cleanupPaused"
            } else {
                "automaticCleanup"
            },
            &json!({"phase":stage,"before":free,"level":level,"batch":info}),
        ],
    )
    .await?;
    Ok(())
}

fn thresholds(disk: &Volume) -> Res<Value> {
    let target = disk.target()?;
    let s = disk.thresholds().ok_or(Fault(409, "VOLUME_NOT_LOCAL"))?;
    Ok(
        json!({"target":target,"revision":s.revision,"warning":s.warning,"reserve":s.reserve,"minimum":s.minimum}),
    )
}

pub(crate) async fn refresh(t: &Transaction<'_>, disk: &Volume) -> Res<()> {
    if disk.thresholds().is_some() &&
        let Some(r)=t.query_opt("SELECT revision,warning,reserve,minimum FROM recovery_thresholds WHERE destination=$1",&[&disk.target()?]).await?{
        disk.apply_thresholds(volume::Thresholds{revision:r.get(0),warning:r.get(1),reserve:r.get(2),minimum:r.get::<_,i64>(3) as u64});
    }
    Ok(())
}

pub(crate) async fn configure(
    t: &Transaction<'_>,
    disk: &Volume,
    actor: Uuid,
    v: &Value,
) -> Res<Value> {
    let stale = Fault(409, "STORAGE_POLICY_CHANGED");
    let bad = Fault(400, "INVALID_STORAGE_POLICY");
    let current = thresholds(disk)?;
    if v["target"] != current["target"] || v["revision"] != current["revision"] {
        return Err(stale);
    }
    let revision = v["revision"]
        .as_i64()
        .ok_or(Fault(409, "STORAGE_POLICY_CHANGED"))?;
    let warning = number(v, "warning", 0)?;
    let reserve = number(v, "reserve", -1)?;
    if !(1..=99).contains(&warning) || !(0..warning).contains(&reserve) {
        return Err(bad);
    }
    let minimum = v["minimum"]
        .as_i64()
        .filter(|n| (0..=9_007_199_254_740_991).contains(n))
        .ok_or(bad)?;
    let dest = disk.target()?;
    let n = if revision == 0 {
        t.execute(
            "INSERT INTO recovery_thresholds VALUES ($1,1,$2,$3,$4) ON CONFLICT DO NOTHING",
            &[&dest, &warning, &reserve, &minimum],
        )
        .await?
    } else {
        t.execute("UPDATE recovery_thresholds SET revision=revision+1,warning=$2,reserve=$3,minimum=$4 WHERE destination=$1 AND revision=$5",&[&dest,&warning,&reserve,&minimum,&revision]).await?
    };
    if n != 1 {
        return Err(stale);
    }
    let detail = json!({"target":dest,"warning":warning,"reserve":reserve,"minimum":minimum,"revision":revision+1});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'setStorageThresholds',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserve_and_pending_uploads() {
        assert_eq!(level(300, 150, 200, 99), "ready");
        assert_eq!(level(300, 150, 200, 100), "warning");
        assert_eq!(level(300, 150, 200, 150), "critical");
        assert_eq!(level(0, 150, 200, u64::MAX), "critical");
    }
}
