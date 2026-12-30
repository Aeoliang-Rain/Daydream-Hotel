//! Read-only monitoring for an authenticated client backend. An event is
//! only a wakeup. Resolve each package again using the business gate.
use super::*;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use tokio::sync::watch;

static WAKE: LazyLock<watch::Sender<(Uuid, Option<Uuid>)>> =
    LazyLock::new(|| watch::channel((Uuid::new_v4(), None)).0);

pub(super) fn changed(dream: Option<Uuid>) {
    WAKE.send_replace((Uuid::new_v4(), dream));
}

/// The operator hold only prevents republishing an edition. A restricted
/// edition remains usable until its actual cutoff, including for group work.
/// Writers take the same publication lock as the rest of the business path.
pub(super) async fn admit(
    s: &Hotel,
    t: &Transaction<'_>,
    app: Uuid,
    h: &str,
    data: &Value,
    pure_read: bool,
) -> Res<tokio_postgres::Row> {
    if !pure_read {
        t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
            .await?;
    }
    let pkg_sql = if pure_read {
        "SELECT e.version,e.sdk,e.revoked,e.until_time<=clock_timestamp(),d.current_digest, h.epoch,extract(epoch from e.until_time)::bigint, EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision AND b.status='verified' AND b.published),h.protocol_rules FROM dream d JOIN edition e ON d.id=e.dream_id CROSS JOIN hotel_instance h WHERE d.id=$1 AND e.digest=$2 AND d.current_digest IS NOT NULL"
    } else {
        "SELECT e.version,e.sdk,e.revoked,e.until_time<=clock_timestamp(),d.current_digest, h.epoch,extract(epoch from e.until_time)::bigint, EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision AND b.status='verified' AND b.published),h.protocol_rules FROM dream d JOIN edition e ON d.id=e.dream_id CROSS JOIN hotel_instance h WHERE d.id=$1 AND e.digest=$2 AND d.current_digest IS NOT NULL FOR SHARE OF d,e"
    };
    let pkg_stmt = t.prepare_cached(pkg_sql).await?;
    let row = t
        .query_opt(&pkg_stmt, &[&app, &h])
        .await?
        .ok_or(Fault(403, "UNKNOWN_PACKAGE"))?;
    if !row.get::<_, bool>(7) || row.get::<_, bool>(2) {
        return Err(Fault(410, "VERSION_REVOKED"));
    }
    let protocol: i32 = row.get(1);
    validate_binding(data, protocol, &row.get::<_, String>(0))?;
    if row.get::<_, Option<bool>>(3) == Some(true) {
        return Err(Fault(409, "UPDATE_REQUIRED"));
    }
    protocol_policy::check(s, row.get(8), protocol)?;
    Ok(row)
}

fn validate_binding(data: &Value, protocol: i32, version: &str) -> Res<()> {
    if ["hostSdkVersion", "protocolVersion", "manifestVersion"]
        .iter()
        .any(|&key| data.get(key).is_none())
    {
        return Err(Fault(400, "MISSING_RUNTIME_CONTEXT"));
    }
    if data["hostSdkVersion"].as_str()
        .is_none_or(|v| v.len() > 128 || semver::Version::parse(v).is_err())
    {
        return Err(Fault(400, "INVALID_SDK_VERSION"));
    }
    if protocol != PROTOCOL || data["protocolVersion"] != protocol {
        return Err(Fault(409, "PROTOCOL_INCOMPATIBLE"));
    }
    if data["manifestVersion"] != PROGRAM_MANIFEST {
        return Err(Fault(409, "MANIFEST_INCOMPATIBLE"));
    }
    if data["version"] != version || data["sdk"] != protocol {
        return Err(Fault(409, "SDK_INCOMPATIBLE"));
    }
    Ok(())
}

pub(super) async fn listen(s: &Hotel, subject: &str, envelope: &Value) -> Res<Value> {
    let data=&envelope["data"];
    const BAD: Fault = Fault(400, "INVALID_EDITION_WATCH");
    let bindings = data["bindings"]
        .as_array()
        .filter(|b| (1..=16).contains(&b.len()))
        .ok_or(BAD)?;
    if data.to_string().len() > 16_384 {
        return Err(BAD);
    }
    let mut seen = BTreeSet::new();
    for x in bindings {
        if !seen.insert(id(x, "dream")?) || !hash(field(x, "digest", 64)?) {
            return Err(BAD);
        }
    }
    let mut events = WAKE.subscribe();
    // Do not occupy a PostgreSQL connection or any account lock while
    // waiting. Ignore wakeups scoped to unrelated dreams; add 50-300ms
    // jitter on global policy changes to prevent thundering herds.
    let previous = data["cursor"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok());
    let (mut current, _) = *events.borrow_and_update();
    if previous == Some(current) {
        let delay = data["waitMs"].as_u64().unwrap_or(6000).clamp(100, 6000);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(delay);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            if tokio::time::timeout(remaining, events.changed())
                .await
                .is_err()
            {
                break;
            }
            let (next_cursor, scope) = *events.borrow_and_update();
            current = next_cursor;
            match scope {
                Some(changed_dream) if !seen.contains(&changed_dream) => continue,
                None => {
                    let jitter_ms = 50 + (u64::from(next_cursor.as_bytes()[0]) % 250);
                    tokio::time::sleep(std::time::Duration::from_millis(jitter_ms)).await;
                    break;
                }
                Some(_) => break,
            }
        }
    }
    let cursor = current;
    let mut connection = s.db().await?;
    let t = connection.transaction().await?;
    let uid: Uuid = t
        .query_opt(
            "SELECT id FROM traveler WHERE subject=$1 AND enabled",
            &[&subject],
        )
        .await?
        .ok_or(Fault(403, "NOT_MEMBER"))?
        .get(0);
    control::lock(&t, false).await?;
    legal::gate(&t,uid,false,envelope,"watchEditions").await?;
    let mut rows = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let app = id(binding, "dream")?;
        let digest = field(binding, "digest", 64)?;
        let reference = json!({"data":{"dream":app,"digest":digest,"version":binding["version"],
         "sdk":binding["sdk"],"hostSdkVersion":binding["hostSdkVersion"],
         "protocolVersion":binding["protocolVersion"],"manifestVersion":binding["manifestVersion"],
         "validationOnly":true}});
        let verified = run(s, &t, uid, "check", &reference).await;
        let state = match &verified {
            Ok(value) => value["state"].as_str().ok_or(BAD)?,
            Err(Fault(410, "VERSION_REVOKED")) => "VERSION_REVOKED",
            Err(Fault(409, "UPDATE_REQUIRED")) => "UPDATE_REQUIRED",
            Err(Fault(status, reason)) if *status < 500 => {
                rows.push(json!({"dream":app,"digest":digest,"state":"DENIED","reason":reason}));
                continue;
            }
            Err(e) => return Err(Fault(e.0, e.1)),
        };
        // Only return a target for verified bindings with an open grant.
        // Revocation never offers a grace interval or a restart token.
        if state == "VERSION_REVOKED" {
            rows.push(json!({"dream":app,"digest":digest,"state":state}));
            continue;
        }
        let record=t.query_opt("SELECT old.version, new.version, new.digest, extract(epoch from old.until_time)::bigint, h.epoch
          FROM dream d JOIN edition old ON old.dream_id=d.id
          JOIN edition new ON new.dream_id=d.id AND new.digest=d.current_digest CROSS JOIN hotel_instance h
          WHERE d.id=$1 AND old.digest=$2 AND old.sdk=$3 AND old.version=$4
          AND EXISTS (SELECT 1 FROM grants_v2 WHERE traveler_id=$5 AND dream_id=d.id AND cap='open')",
          &[&app,&digest,&binding["sdk"].as_i64().and_then(|v|i32::try_from(v).ok()).ok_or(BAD)?,&field(binding,"version",128)?,&uid]).await?;
        if let Some(r) = record {
            rows.push(json!({"dream":app,"digest":digest,"state":state,
                "version":r.get::<_,String>(0),"targetVersion":r.get::<_,String>(1),
                "target":r.get::<_,String>(2),"deadline":r.get::<_,Option<i64>>(3),"epoch":r.get::<_,i64>(4)}));
        } else {
            rows.push(json!({"dream":app,"digest":digest,"state":"DENIED","reason":"DENIED"}));
        }
    }
    t.commit().await?;
    Ok(json!({"cursor":cursor,"rows":rows,"now":now()}))
}

/// Paginate by immutable digest. Only show verified, once-published releases.
/// Recheck the live base during the mutation, even after an operator preview.
pub(super) async fn manage(
    t: &Transaction<'_>,
    actor: Uuid,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    let dream = id(data, "dream")?;
    let base = field(data, "base", 64)?;
    let stale = || Fault(409, "WRITE_CONFLICT");
    let sql = if cmd == "editionHistory" {
        "SELECT 1 FROM dream WHERE id=$1 AND current_digest=$2 FOR SHARE"
    } else {
        "SELECT 1 FROM dream WHERE id=$1 AND current_digest=$2 FOR UPDATE"
    };
    if !hash(base) || t.query_opt(sql, &[&dream, &base]).await?.is_none() {
        return Err(stale());
    }
    if cmd == "editionHistory" {
        let after = match data.get("after") {
            None => "",
            Some(Value::String(v)) if hash(v) => v,
            _ => return Err(Fault(400, "INVALID_FIELD")),
        };
        let mut rows=t.query("SELECT jsonb_build_object('digest',e.digest,'version',e.version,
            'revoked',e.revoked,'held',e.operator_hold,'deadline',extract(epoch from e.until_time)::bigint,
            'expired',coalesce(e.until_time<=clock_timestamp(),false))
            FROM edition e WHERE e.dream_id=$1 AND e.digest<>$2 AND e.digest>$3 AND EXISTS
            (SELECT 1 FROM build_job b WHERE b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             AND b.published AND b.status='verified') ORDER BY e.digest LIMIT 51",&[&dream,&base,&after]).await?;
        let more = rows.len() > 50;
        rows.truncate(50);
        return Ok(json!({"items":list(rows),"more":more}));
    }
    let digest = field(data, "digest", 64)?;
    if digest == base || !hash(digest) {
        return Err(Fault(400, "OLD_EDITION_REQUIRED"));
    }
    let policy = field(data, "policy", 16)?;
    let deadline = match policy {
        "revoke" | "force" => now() as i64,
        "deadline" => data["until"]
            .as_i64()
            .filter(|v| *v > now() as i64 && *v < 4102444800)
            .ok_or(Fault(400, "DEADLINE"))?,
        _ => return Err(Fault(400, "POLICY")),
    };
    // Two admins can tighten concurrently. A revoke may supersede any
    // earlier deadline, but even then never extend the prior cutoff.
    let revoked = policy == "revoke";
    let row=t.query_opt("UPDATE edition e SET revoked=$3,operator_hold=true,
       until_time=least(e.until_time,to_timestamp($4::bigint::double precision))
       WHERE e.dream_id=$1 AND e.digest=$2 AND NOT e.revoked
       AND ($3 OR e.until_time IS NULL OR e.until_time>to_timestamp($4::bigint::double precision))
       AND EXISTS (SELECT 1 FROM build_job b WHERE b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             AND b.published AND b.status='verified')
       RETURNING extract(epoch from until_time)::bigint",&[&dream,&digest,&revoked,&deadline]).await?.ok_or_else(stale)?;
    let detail = json!({"dream":dream,"base":base,"digest":digest,"policy":policy,"deadline":row.get::<_,i64>(0)});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'restrictEdition',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(detail)
}
