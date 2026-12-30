use super::*;
mod access;
mod budget;
mod delegation;
mod directory;
use crate::hotel::id;
use crate::policy::{Principal, Rule, Subject};
pub(crate) use budget::{Meter, Unit, check_upload, compute_limits, meter_records, meter_records_limited, runtime};
use serde_json::Value;
use tokio_postgres::Transaction;
use uuid::Uuid;
const DREAM: [&str; 58] = [
    "open",
    "cloudCompute",
    "localCompute",
    "mediaPlayback",
    "localState",
    "read",
    "write",
    "fileRead",
    "fileUpload",
    "fileDelete",
    "e2eeSend",
    "e2eeRead",
    "e2eeExport",
    "automationAction",
    "automationOpen",
    "automationRead",
    "automationControl",
    "automationVisual",
    "automationPoint",
    "dreamInvoke",
    "backgroundMedia",
    "backgroundTask",
    "backgroundLong",
    "netPublic",
    "netLan",
    "netLocal",
    "netPlain",
    "netRequest",
    "netStream",
    "netSse",
    "netSocket",
    "notifyInstant",
    "notifyScheduled",
    "notifyRemote",
    "memberDirectory",
    "memberSelect",
    "memberProfile",
    "clipboardRead",
    "clipboardWrite",
    "clipboardReadText",
    "clipboardReadRich",
    "clipboardReadImage",
    "clipboardReadFile",
    "clipboardWriteText",
    "clipboardWriteRich",
    "clipboardWriteImage",
    "clipboardWriteFile",
    "captureMicrophone",
    "captureCamera",
    "captureScreen",
    "captureBackgroundMicrophone",
    "captureBackgroundCamera",
    "captureBackgroundScreen",
    "locationOnce",
    "locationForeground",
    "locationBackground",
    "locationCoarse",
    "locationPrecise",
];
const OPS: [&str; 63] = [
    "cloudCompute",
    "localCompute",
    "mediaPlayback",
    "localState",
    "fileRead",
    "fileUpload",
    "fileDelete",
    "e2eeSend",
    "e2eeRead",
    "e2eeExport",
    "automationAction",
    "automationOpen",
    "automationRead",
    "automationControl",
    "automationVisual",
    "automationPoint",
    "dreamInvoke",
    "backgroundMedia",
    "backgroundTask",
    "backgroundLong",
    "netPublic",
    "netLan",
    "netLocal",
    "netPlain",
    "netRequest",
    "netStream",
    "netSse",
    "netSocket",
    "notifyInstant",
    "notifyScheduled",
    "notifyRemote",
    "memberDirectory",
    "memberSelect",
    "memberProfile",
    "clipboardRead",
    "clipboardWrite",
    "clipboardReadText",
    "clipboardReadRich",
    "clipboardReadImage",
    "clipboardReadFile",
    "clipboardWriteText",
    "clipboardWriteRich",
    "clipboardWriteImage",
    "clipboardWriteFile",
    "captureMicrophone",
    "captureCamera",
    "captureScreen",
    "captureBackgroundMicrophone",
    "captureBackgroundCamera",
    "captureBackgroundScreen",
    "locationOnce",
    "locationForeground",
    "locationBackground",
    "locationCoarse",
    "locationPrecise",
    "open",
    "read",
    "write",
    "favorites",
    "review",
    "create",
    "queue",
    "publish",
];
const BAD: Fault = Fault(400, "INVALID_POLICY");
const DENY: Fault = Fault(403, "DENIED");
fn text<'a>(v: &'a Value, name: &str) -> Res<&'a str> {
    v[name].as_str().ok_or(BAD)
}
fn list(rows: Vec<tokio_postgres::Row>) -> Value {
    Value::Array(rows.into_iter().map(|r| r.get(0)).collect())
}
async fn person(t: &Transaction<'_>, scope: Option<Uuid>, who: Uuid) -> Res<()> {
    let good = if let Some(a) = scope {
        t.query_opt(
            "SELECT 1 FROM app_member WHERE dream=$1 AND member=$2",
            &[&a, &who],
        )
        .await?
    } else {
        t.query_opt("SELECT 1 FROM traveler WHERE id=$1", &[&who])
            .await?
    };
    good.ok_or(DENY)?;
    Ok(())
}
async fn target(t: &Transaction<'_>, op: &str, who: Uuid) -> Res<()> {
    if DREAM.contains(&op) {
        t.query_opt("SELECT 1 FROM dream WHERE id=$1", &[&who])
            .await?
            .ok_or(DENY)?;
    } else {
        person(t, None, who).await?
    }
    Ok(())
}
pub async fn lock(t: &Transaction<'_>, exclusive: bool) -> Res<()> {
    t.execute(
        if exclusive {
            "SELECT pg_advisory_xact_lock(208002)"
        } else {
            "SELECT pg_advisory_xact_lock_shared(208002)"
        },
        &[],
    )
    .await?;
    Ok(())
}
/// Only the hotel can mint a generation. Callers first prove their signed
/// declaration and every applicable capability under the shared policy lock.
/// Unrelated policy writes do not interrupt a stream or invalidate a paste.
pub(crate) async fn device_revision(
    t: &Transaction<'_>,
    user: Uuid,
    dream: Uuid,
    caps: &[&str],
    ceiling: i32,
) -> Res<String> {
    let query = "SELECT revision FROM device_scope
      WHERE actor=$1 AND dream=$2 AND caps=$3 AND ceiling=$4";
    let values: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&user, &dream, &caps, &ceiling];
    if let Some(row) = t.query_opt(query, values).await? {
        return Ok(row.get::<_,i64>(0).to_string());
    }
    t.execute(
        "INSERT INTO device_scope(actor,dream,caps,ceiling) VALUES($1,$2,$3,$4)
         ON CONFLICT(actor,dream,caps) DO UPDATE SET revision=DEFAULT,ceiling=$4
         WHERE device_scope.ceiling<>$4", values,
    ).await?;
    Ok(t.query_one(query, values).await?.get::<_,i64>(0).to_string())
}
pub async fn manage(
    t: &deadpool_postgres::Transaction<'_>,
    uid: Uuid,
    admin: bool,
    studio: bool,
    cmd: &str,
    d: &Value,
) -> Res<Value> {
    let reading = cmd == "sdkPolicy";
    let mut management = delegation::Access::full();
    let scope = if admin {
        None
    } else if studio
        && !(d.get("dream").is_none()
            && (reading
                || cmd == "requestAccess"
                    && matches!(d["cap"].as_str(), Some("create" | "queue" | "publish"))))
    {
        let app = id(d, "dream")?;
        management = delegation::Access::load(t, app, uid, cmd, d.get("preview").is_some()).await?;
        Some(app)
    } else {
        None
    };
    if reading {
        let rev: i64 = t
            .query_one("SELECT policy_revision FROM hotel_instance", &[])
            .await?
            .get(0);
        if let Some(selection) = d.get("preview") {
            if !admin && scope.is_none() {
                return Err(DENY);
            }
            let mut view = access::preview(t, scope, selection).await?;
            management.check(t).await?;
            view["revision"] = json!(rev);
            return Ok(view);
        }
        let entries=list(t.query("SELECT jsonb_build_object('cap',cap,'mode',mode) FROM sdk_policy WHERE dream IS NULL ORDER BY cap",&[]).await?);
        let access=list(t.query("SELECT to_jsonb(a)-'actor' FROM sdk_access a WHERE $1 OR (target=$2 AND cap=ANY($3)) OR (target=$4 AND NOT cap=ANY($3)) ORDER BY changed DESC LIMIT 500",&[&admin,&scope,&&DREAM[..],&uid]).await?);
        let mut result =
            json!({"revision":rev,"modes":entries,"access":access,"operations":&OPS[..],"self":uid});
        if !admin && scope.is_none() {
            return Ok(result);
        }
        directory::read(t, scope, &mut result).await?;
        budget::read(t, scope, &mut result).await?;
        result["policies"]=list(t.query("SELECT to_jsonb(p)-'dream' FROM sdk_policy p WHERE dream IS NOT DISTINCT FROM $1 ORDER BY cap",&[&scope]).await?);
        result["memberships"]=list(t.query("SELECT to_jsonb(m)-'dream' FROM sdk_membership m WHERE dream IS NOT DISTINCT FROM $1 ORDER BY person LIMIT 500",&[&scope]).await?);
        result["quotas"]=list(t.query("SELECT to_jsonb(l) FROM record_limits l WHERE ($1 AND scope<>'member') OR (scope='member' AND EXISTS(SELECT 1 FROM app_member WHERE dream=$2 AND member=l.target)) ORDER BY (scope='instance') DESC,scope,target LIMIT 500",&[&admin,&scope]).await?);
        result["people"] = if let Some(a) = scope {
            list(t.query("SELECT jsonb_build_object('id',member,'used',(SELECT coalesce(sum(bytes),0) FROM billed_size WHERE traveler_id=account AND dream_id=$1),'reserved',(SELECT coalesce(sum(bytes),0) FROM attachment WHERE traveler_id=account AND dream_id=$1 AND committed IS NULL AND NOT cancelled AND expires>now() AND epoch=(SELECT epoch FROM hotel_instance))) FROM app_member WHERE dream=$1 ORDER BY member LIMIT 500",&[&a]).await?)
        } else {
            list(t.query("SELECT jsonb_build_object('id',id,'name',name,'used',(SELECT coalesce(sum(bytes),0) FROM billed_size WHERE traveler_id=u.id),'reserved',(SELECT coalesce(sum(bytes),0) FROM attachment WHERE traveler_id=u.id AND committed IS NULL AND NOT cancelled AND expires>now() AND epoch=(SELECT epoch FROM hotel_instance))) FROM traveler u ORDER BY name,id LIMIT 500",&[]).await?)
        };
        if admin {
            // Both counts come from the same snapshot. Reservations are a
            // subset of used, exactly as in the person and dream views.
            result["instanceUsage"] = t.query_one(
                "SELECT jsonb_build_object(
                    'used',(SELECT coalesce(sum(bytes),0) FROM billed_size),
                    'reserved',(SELECT coalesce(sum(bytes),0) FROM attachment
                      WHERE committed IS NULL AND NOT cancelled AND expires>now()
                        AND epoch=(SELECT epoch FROM hotel_instance)))",
                &[],
            ).await?.get(0);
            result["readers"]=list(t.query("SELECT jsonb_build_object('dream',d.id,'name',d.title,'version',e.version,'source',d.source,'digest',e.digest,'approved',x.package IS NOT NULL,'current',d.current_digest=e.digest)
              FROM dream d JOIN edition e ON d.id=e.dream_id LEFT JOIN secure_reader x ON x.dream=d.id AND x.package=e.digest
              WHERE (e.digest=d.current_digest AND NOT e.revoked) OR x.package IS NOT NULL ORDER BY x.changed DESC NULLS LAST,d.title,d.id,e.digest LIMIT 1000",&[]).await?);
            result["dreams"]=list(t.query("SELECT jsonb_build_object('id',id,'name',title,'used',(SELECT coalesce(sum(bytes),0) FROM billed_size WHERE dream_id=d.id),'reserved',(SELECT coalesce(sum(bytes),0) FROM attachment WHERE dream_id=d.id AND committed IS NULL AND NOT cancelled AND expires>now() AND epoch=(SELECT epoch FROM hotel_instance))) FROM dream d ORDER BY title,id LIMIT 500",&[]).await?)
        }
        management.project(&mut result);
        management.check(t).await?;
        return Ok(result);
    }
    let rev = d["revision"].as_i64().ok_or(BAD)?;
    let row=t.query_opt("UPDATE hotel_instance SET policy_revision=policy_revision+1 WHERE policy_revision=$1 RETURNING policy_revision",&[&rev]).await?.ok_or(Fault(409,"STALE_POLICY"))?;
    let revision: i64 = row.get(0);
    let op = d["cap"].as_str().unwrap_or("");
    let for_app = DREAM.contains(&op);
    if !OPS.contains(&op) && !matches!(cmd, "setQuota" | "setMembership") {
        return Err(BAD);
    }
    let audit = match cmd {
        "trustReader" if admin && op == "e2eeRead" => {
            let app = id(d, "target")?;
            let package = text(d, "digest")?;
            let trusted = d["trusted"].as_bool().ok_or(BAD)?;
            if trusted {
                if t.query_opt("SELECT 1 FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
                 WHERE d.id=$1 AND e.digest=$2 AND NOT e.revoked AND EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=e.dream_id AND b.digest=e.digest AND b.status='verified')
                 AND EXISTS(SELECT 1 FROM sdk_policy WHERE dream IS NULL AND cap='e2eeRead' AND mode<>'disabled') FOR SHARE OF d,e",&[&app,&package]).await?.is_none(){return Err(DENY)}
                t.execute("INSERT INTO secure_reader(dream,package,actor) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",&[&app,&package,&uid]).await?;
            } else {
                t.execute(
                    "DELETE FROM secure_reader WHERE dream=$1 AND package=$2",
                    &[&app, &package],
                )
                .await?;
            }
            json!({"dream":app,"package":package,"trusted":trusted})
        }
        "setSdkPolicy" if admin || (studio && for_app) => access::update(t, uid, scope, d).await?,
        "setMembership" if admin || studio => directory::set(t, scope, d).await?,
        "requestAccess" | "decideAccess" => {
            let mode = t
                .query_opt(
                    "SELECT mode FROM sdk_policy WHERE dream IS NULL AND cap=$1",
                    &[&op],
                )
                .await?
                .ok_or(BAD)?
                .get::<_, String>(0);
            let (who, status, reason) = if cmd == "requestAccess" {
                if mode != "approval"
                    || (for_app && !studio)
                    || (!studio && !matches!(op, "favorites" | "review"))
                    || (studio && matches!(op, "favorites" | "review"))
                    || admin
                {
                    return Err(DENY);
                }
                let who = if for_app { scope.ok_or(DENY)? } else { uid };
                let reason = text(d, "reason")?.trim();
                if reason.is_empty() || reason.len() > 512 || reason.contains('\0') {
                    return Err(BAD);
                }
                (who, "pending", reason)
            } else if admin {
                let who = id(d, "target")?;
                target(t, op, who).await?;
                let status = text(d, "status")?;
                if !matches!(
                    (mode.as_str(), status),
                    ("specified", "specified")
                        | ("approval", "approved" | "rejected")
                        | (_, "revoked")
                ) {
                    return Err(BAD);
                }
                (who, status, "")
            } else {
                return Err(DENY);
            };
            let old = t
                .query_opt(
                    "SELECT status,reason FROM sdk_access WHERE cap=$1 AND target=$2",
                    &[&op, &who],
                )
                .await?;
            let previous = old.as_ref().map(|r| r.get::<_, String>(0));
            match (status, previous.as_deref()) {
                ("pending", Some("pending" | "approved")) | ("revoked", None) => {
                    return Err(Fault(409, "ACCESS_STATE"));
                }
                ("approved" | "rejected", Some("pending")) => {}
                ("approved" | "rejected", _) => return Err(Fault(409, "ACCESS_STATE")),
                _ => {}
            }
            let reason = if reason.is_empty() {
                old.map(|r| r.get::<_, String>(1)).unwrap_or_default()
            } else {
                reason.to_owned()
            };
            if op == "e2eeRead" && matches!(status, "revoked" | "rejected") {
                t.execute("DELETE FROM secure_reader WHERE dream=$1", &[&who])
                    .await?;
            }
            t.execute("INSERT INTO sdk_access VALUES($1,$2,$3,$4,$5,now()) ON CONFLICT(cap,target) DO UPDATE SET status=excluded.status,reason=excluded.reason,actor=excluded.actor,changed=now()",&[&op,&who,&status,&reason,&uid]).await?;
            json!({"target":who,"status":status,"reason":reason})
        }
        "setQuota" if admin || studio => {
            let level = text(d, "scope")?;
            let who = match d.get("target") {
                Some(Value::Null) => None,
                _ => Some(id(d, "target")?),
            };
            match level {
                "instance" if admin && who.is_none() => (),
                "person" | "dream" if admin => {
                    if let Some(w) = who {
                        target(
                            t,
                            if level == "dream" {
                                "open"
                            } else {
                                "favorites"
                            },
                            w,
                        )
                        .await?
                    }
                }
                "member" if studio => person(t, scope, who.ok_or(BAD)?).await?,
                _ => return Err(DENY),
            }
            if let Some(runtime) = d.get("runtime") {
                budget::set(t, level, who, runtime).await?
            } else if d["inherit"] == true {
                t.execute(
                    "DELETE FROM record_limits WHERE scope=$1 AND target IS NOT DISTINCT FROM $2",
                    &[&level, &who],
                )
                .await?;
                json!({"scope":level,"target":who,"inherit":true})
            } else {
                let bytes = d["bytes"]
                    .as_i64()
                    .filter(|b| (0..=9_007_199_254_740_991).contains(b))
                    .ok_or(BAD)?;
                let item = d["item"]
                    .as_i64()
                    .filter(|b| (0..=65536).contains(b))
                    .ok_or(BAD)? as i32;
                t.execute("INSERT INTO record_limits VALUES($1,$2,$3,$4) ON CONFLICT(scope,target) DO UPDATE SET bytes=excluded.bytes,item=excluded.item",&[&level,&who,&bytes,&item]).await?;
                json!({"scope":level,"target":who,"bytes":bytes,"item":item})
            }
        }
        _ => return Err(DENY),
    };
    let stopped = budget::revoke(t, scope, cmd, d, &audit).await?;
    let detail =
        json!({"revision":revision,"dream":scope,"cap":op,"change":audit,"stopped":stopped});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
        &[&uid, &cmd, &detail],
    )
    .await?;
    management.check(t).await?;
    Ok(json!({"revision":revision,"stopped":stopped}))
}

pub async fn allowed(t: &Transaction<'_>, uid: Uuid, app: Option<Uuid>, op: &str) -> Res<()> {
    access::check(t, uid, app, op).await
}
pub async fn allowed_many(
    t: &deadpool_postgres::Transaction<'_>,
    uid: Uuid,
    app: Option<Uuid>,
    ops: &[&str],
) -> Res<()> {
    let verdicts = access::check_many(t, uid, app, ops).await?;
    for &op in ops {
        if let Some(reason) = verdicts.get(op).copied().flatten() {
            return Err(Fault(403, reason));
        }
    }
    Ok(())
}
pub async fn check_many_verdicts(
    t: &deadpool_postgres::Transaction<'_>,
    uid: Uuid,
    app: Option<Uuid>,
    ops: &[&str],
) -> Res<std::collections::HashMap<String, Option<&'static str>>> {
    access::check_many(t, uid, app, ops).await
}
pub struct Limit {
    pub exceeded: bool,
    pub record: i32,
    pub bytes: Option<i64>,
    pub remaining: Option<i64>,
}
pub async fn limits(
    t: &deadpool_postgres::Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    writing: bool,
) -> Res<Limit> {
    let stmt = t
        .prepare_cached(
            "SELECT DISTINCT ON (scope) scope,bytes,item FROM record_limits WHERE
 scope='instance' OR (scope='person' AND (target IS NULL OR target=$1)) OR (scope='dream' AND (target IS NULL OR target=$2)) OR (scope='member' AND target=(SELECT member FROM app_member WHERE account=$1 AND dream=$2))
 ORDER BY scope,target NULLS LAST",
        )
        .await?;
    let rows = t.query(&stmt, &[&uid, &app]).await?;
    let mut out = Limit {
        exceeded: false,
        record: 65536,
        bytes: None,
        remaining: None,
    };
    if rows.is_empty() {
        return Ok(out);
    }
    if writing {
        let applies = |scope: &str| rows.iter().any(|r| r.get::<_, &str>(0) == scope);
        // A delegated edit may bill a different owner from the actor.
        budget::lock_shared(t, uid, app, "storage", applies).await?;
    }
    let used_stmt = t
        .prepare_cached(
            "SELECT coalesce(sum(bytes),0) FROM billed_size WHERE ($3 IN ('instance','dream') OR traveler_id=$1) AND ($3 IN ('instance','person') OR dream_id=$2)",
        )
        .await?;
    for row in rows {
        let n: i64 = row.get(1);
        let level: String = row.get(0);
        let used: i64 = t
            .query_one(&used_stmt, &[&uid, &app, &level])
            .await?
            .get(0);
        out.exceeded |= used > n;
        let available = (n - used).max(0);
        out.bytes = Some(out.bytes.map_or(n, |x| x.min(n)));
        out.remaining = Some(out.remaining.map_or(available, |x| x.min(available)));
        out.record = out.record.min(row.get(2));
    }
    Ok(out)
}
pub(crate) async fn effective_limits(
    t: &deadpool_postgres::Transaction<'_>,
    uid: Uuid,
    app: Uuid,
) -> Res<Value> {
    let mut report = budget::snapshot(t, uid, app).await?;
    crate::network::expose(t, uid, app, &mut report).await?;
    let storage = limits(t, uid, app, false).await?;
    report["recordBytes"] = json!(storage.record);
    if let Some(limit) = storage.bytes {
        report["storageBytes"] = json!(limit);
        report["remainingBytes"] = json!(storage.remaining);
    }
    Ok(report)
}
pub async fn capabilities(
    t: &deadpool_postgres::Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    cloud: Option<(Uuid, Option<&[u8]>)>,
    login:Option<Uuid>,
) -> Res<Value> {
    let grants = t
        .query(
            "SELECT cap,NULL::uuid FROM current_dream_grant WHERE traveler_id=$1 AND dream_id=$2
             UNION ALL SELECT unnest(g.caps),g.run_id FROM program_run_grant g
             JOIN dream d ON d.id=g.dream_id AND d.current_digest=g.package
             JOIN edition e ON e.dream_id=d.id AND e.digest=g.package
             WHERE g.traveler_id=$1 AND g.dream_id=$2 AND g.login=$3
               AND NOT e.revoked AND NOT e.operator_hold AND g.active
               AND g.epoch=(SELECT epoch FROM hotel_instance) AND g.expires>clock_timestamp()",
            &[&uid, &app,&login],
        )
        .await?;
    let run=grants.iter().find_map(|row|row.get::<_,Option<Uuid>>(1));
    let verdicts = access::check_many(t, uid, Some(app), &DREAM).await?;
    let mut available = Vec::new();
    let mut denied = json!({});
    let mut functions = Vec::new();
    for cap in DREAM {
        match verdicts.get(cap).copied().flatten() {
            Some(reason) => denied[cap] = json!(reason),
            None if cap.starts_with("notify") => {
                if available.contains(&"open") && crate::push::configured(t,uid,app,cap).await? {
                    available.push(cap)
                } else {
                    denied[cap]=json!("CONSENT_REQUIRED")
                }
            }
            None if matches!(cap,"backgroundTask"|"backgroundLong") || cap.starts_with("clipboard") || cap.starts_with("location") || cap.starts_with("capture") => {
                denied[cap]=json!("FOREGROUND_GESTURE_REQUIRED")
            }
            None if cap.starts_with("net") => {
                denied[cap] = json!("NETWORK_TARGET_CONSENT_REQUIRED")
            }
            None if cap == "cloudCompute" => {
                if let Some((instance, trusted)) = cloud
                    && available.contains(&"open")
                {
                    functions =
                        crate::functions::authorized(t, instance, trusted, uid, app,run).await?;
                }
                if functions.is_empty() {
                    denied[cap] = json!("FUNCTION_CONSENT_REQUIRED");
                } else {
                    available.push(cap);
                }
            }
            None
                if (cap != "fileRead" && !grants.iter().any(|r| r.get::<_, String>(0) == cap))
                    || (cap != "open" && !available.contains(&"open")) =>
            {
                denied[cap] = json!("CONSENT_REQUIRED")
            }
            None => available.push(cap),
        }
    }
    let l = limits(t, uid, app, false).await?;
    let mut limits = json!({"recordBytes":l.record});
    if let Some(n) = l.bytes {
        limits["storageBytes"] = json!(n);
        limits["remainingBytes"] = json!(l.remaining)
    }
    let rev: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance", &[])
        .await?
        .get(0);
    let b = if available.contains(&"open") {
        let mut active = budget::snapshot(t, uid, app).await?;
        crate::network::expose(t, uid, app, &mut active).await?;
        active
    } else {
        json!({})
    };
    Ok(
        json!({"revision":rev,"available":available,"denied":denied,"limits":limits,"runtime":b,"functions":functions}),
    )
}
