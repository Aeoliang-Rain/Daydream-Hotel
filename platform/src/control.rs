use super::*;
use crate::hotel::id;
use crate::policy::{Principal, Rule, Subject};
use serde_json::Value;
use tokio_postgres::Transaction;
use uuid::Uuid;
const DREAM: [&str; 14] = [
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
    "e2eeView",
    "e2eeSend",
    "e2eeRead",
    "e2eeExport",
];
const OPS: [&str; 19] = [
    "cloudCompute",
    "localCompute",
    "mediaPlayback",
    "localState",
    "fileRead",
    "fileUpload",
    "fileDelete",
    "e2eeView",
    "e2eeSend",
    "e2eeRead",
    "e2eeExport",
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
async fn owns(t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<()> {
    if t.query_opt(
        "SELECT id FROM dream WHERE id=$1 AND owner_id=$2 FOR SHARE",
        &[&app, &uid],
    )
    .await?
    .is_none()
    {
        return Err(DENY);
    }
    Ok(())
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
pub async fn manage(
    t: &Transaction<'_>,
    uid: Uuid,
    admin: bool,
    studio: bool,
    cmd: &str,
    d: &Value,
) -> Res<Value> {
    let reading = cmd == "sdkPolicy";
    let scope = if admin {
        None
    } else if studio
        && !(d.get("dream").is_none()
            && (reading
                || cmd == "requestAccess"
                    && matches!(d["cap"].as_str(), Some("create" | "queue" | "publish"))))
    {
        let app = id(d, "dream")?;
        owns(t, uid, app).await?;
        Some(app)
    } else {
        None
    };
    if reading {
        let rev: i64 = t
            .query_one("SELECT policy_revision FROM hotel_instance", &[])
            .await?
            .get(0);
        let entries=list(t.query("SELECT jsonb_build_object('cap',cap,'mode',mode) FROM sdk_policy WHERE dream IS NULL ORDER BY cap",&[]).await?);
        let access=list(t.query("SELECT to_jsonb(a)-'actor' FROM sdk_access a WHERE $1 OR (target=$2 AND cap=ANY($3)) OR (target=$4 AND NOT cap=ANY($3)) ORDER BY changed DESC LIMIT 500",&[&admin,&scope,&&DREAM[..],&uid]).await?);
        let mut result =
            json!({"revision":rev,"modes":entries,"access":access,"operations":OPS,"self":uid});
        if !admin && scope.is_none() {
            return Ok(result);
        }
        result["policies"]=list(t.query("SELECT to_jsonb(p)-'dream' FROM sdk_policy p WHERE dream IS NOT DISTINCT FROM $1 ORDER BY cap",&[&scope]).await?);
        result["memberships"]=list(t.query("SELECT to_jsonb(m)-'dream' FROM sdk_membership m WHERE dream IS NOT DISTINCT FROM $1 ORDER BY person LIMIT 500",&[&scope]).await?);
        result["quotas"]=list(t.query("SELECT to_jsonb(l) FROM record_limits l WHERE ($1 AND scope<>'member') OR (scope='member' AND EXISTS(SELECT 1 FROM app_member WHERE dream=$2 AND member=l.target)) ORDER BY scope,target LIMIT 500",&[&admin,&scope]).await?);
        result["people"] = if let Some(a) = scope {
            list(t.query("SELECT jsonb_build_object('id',member,'used',(SELECT coalesce(sum(bytes),0) FROM billed_size WHERE traveler_id=account AND dream_id=$1)) FROM app_member WHERE dream=$1 ORDER BY member LIMIT 500",&[&a]).await?)
        } else {
            list(t.query("SELECT jsonb_build_object('id',id,'name',name,'used',(SELECT coalesce(sum(bytes),0) FROM billed_size WHERE traveler_id=u.id)) FROM traveler u ORDER BY name,id LIMIT 500",&[]).await?)
        };
        if admin {
            result["readers"]=list(t.query("SELECT jsonb_build_object('dream',d.id,'name',d.title,'version',e.version,'source',d.source,'digest',e.digest,'approved',x.package IS NOT NULL,'current',d.current_digest=e.digest)
              FROM dream d JOIN edition e ON d.id=e.dream_id LEFT JOIN secure_reader x ON x.dream=d.id AND x.package=e.digest
              WHERE (e.digest=d.current_digest AND NOT e.revoked) OR x.package IS NOT NULL ORDER BY x.changed DESC NULLS LAST,d.title,d.id,e.digest LIMIT 1000",&[]).await?);
            result["dreams"]=list(t.query("SELECT jsonb_build_object('id',id,'name',title,'used',(SELECT coalesce(sum(bytes),0) FROM billed_size WHERE dream_id=d.id)) FROM dream d ORDER BY title,id LIMIT 500",&[]).await?)
        }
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
        "setSdkPolicy" if admin || (studio && for_app) => {
            let mode = if admin { text(d, "mode")? } else { "open" };
            if !matches!(mode, "open" | "specified" | "disabled" | "approval") {
                return Err(BAD);
            }
            let rules: Vec<Rule> = serde_json::from_value(d["rules"].clone()).map_err(|_| BAD)?;
            if rules.len() > 128 {
                return Err(BAD);
            }
            for rule in &rules {
                if let Subject::Person(who) = rule.who {
                    person(t, scope, who).await?
                }
            }
            let rules = serde_json::to_value(rules).map_err(|_| BAD)?;
            if admin {
                let old = t
                    .query_opt(
                        "SELECT mode FROM sdk_policy WHERE dream IS NULL AND cap=$1",
                        &[&op],
                    )
                    .await?
                    .map(|row| row.get::<_, String>(0));
                if old.as_deref() != Some(mode) {
                    if op == "e2eeRead" {
                        t.execute("DELETE FROM secure_reader", &[]).await?;
                    }
                    t.execute("UPDATE sdk_access SET status='revoked',changed=now(),actor=$2 WHERE cap=$1 AND status IN ('approved','pending','specified')",&[&op,&uid]).await?;
                }
            }
            t.execute("INSERT INTO sdk_policy VALUES($1,$2,$3,$4) ON CONFLICT(dream,cap) DO UPDATE SET mode=excluded.mode,rules=excluded.rules",&[&scope,&op,&mode,&rules]).await?;
            json!({"mode":mode,"rules":rules})
        }
        "setMembership" if admin || studio => {
            let who = id(d, "person")?;
            person(t, scope, who).await?;
            let parse = |key: &str| -> Res<Vec<Uuid>> {
                let v: Vec<Uuid> = serde_json::from_value(d[key].clone()).map_err(|_| BAD)?;
                if v.len() > 128 {
                    return Err(BAD);
                }
                Ok(v)
            };
            let roles = parse("roles")?;
            let groups = parse("groups")?;
            t.execute("INSERT INTO sdk_membership VALUES($1,$2,$3,$4) ON CONFLICT(dream,person) DO UPDATE SET roles=excluded.roles,groups=excluded.groups",&[&scope,&who,&roles,&groups]).await?;
            json!({"person":who,"roles":roles,"groups":groups})
        }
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
            if d["inherit"] == true {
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
    let detail = json!({"revision":revision,"dream":scope,"cap":op,"change":audit});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
        &[&uid, &cmd, &detail],
    )
    .await?;
    Ok(json!({"revision":revision}))
}

pub async fn allowed(t: &Transaction<'_>, uid: Uuid, app: Option<Uuid>, op: &str) -> Res<()> {
    if !OPS.contains(&op) || app.is_some() != DREAM.contains(&op) {
        return Err(DENY);
    }
    let who = app.unwrap_or(uid);
    let rows=t.query("SELECT p.dream,p.mode,p.rules,m.roles,m.groups,a.status,am.member FROM sdk_policy p
 LEFT JOIN app_member am ON am.dream=p.dream AND am.account=$1
 LEFT JOIN sdk_membership m ON m.dream IS NOT DISTINCT FROM p.dream AND m.person=coalesce(am.member,$1)
 LEFT JOIN sdk_access a ON a.target=$2 AND p.cap=a.cap
 WHERE p.cap=$3 AND (p.dream IS NULL OR p.dream=$4) ORDER BY p.dream NULLS FIRST",&[&uid,&who,&op,&app]).await?;
    for r in rows {
        let personal = r.get::<_, Option<Uuid>>(0).is_some();
        if !personal {
            match (
                r.get::<_, String>(1).as_str(),
                r.get::<_, Option<String>>(5).as_deref(),
            ) {
                ("open", _) | ("approval", Some("approved")) | ("specified", Some("specified")) => {
                }
                ("approval", _) => return Err(Fault(403, "APPROVAL_REQUIRED")),
                _ => return Err(Fault(403, "CAPABILITY_DISABLED")),
            }
        }
        let id = if personal {
            r.get::<_, Option<Uuid>>(6).unwrap_or(Uuid::nil())
        } else {
            uid
        };
        let rules: Vec<Rule> = serde_json::from_value(r.get::<_, Value>(2)).map_err(|_| DENY)?;
        let roles = r.get::<_, Option<Vec<Uuid>>>(3).unwrap_or_default();
        let groups = r.get::<_, Option<Vec<Uuid>>>(4).unwrap_or_default();
        if !(Principal {
            id,
            roles: &roles,
            groups: &groups,
        })
        .allows(&rules, true)
        {
            return Err(Fault(403, "POLICY_DENIED"));
        }
    }
    Ok(())
}
pub struct Limit {
    pub exceeded: bool,
    pub record: i32,
    pub bytes: Option<i64>,
    pub remaining: Option<i64>,
}
pub async fn limits(t: &Transaction<'_>, uid: Uuid, app: Uuid, writing: bool) -> Res<Limit> {
    let rows=t.query("SELECT DISTINCT ON (scope) scope,bytes,item FROM record_limits WHERE
 (scope='person' AND (target IS NULL OR target=$1)) OR (scope='dream' AND (target IS NULL OR target=$2)) OR (scope='member' AND target=(SELECT member FROM app_member WHERE account=$1 AND dream=$2))
 ORDER BY scope,target NULLS LAST",&[&uid,&app]).await?;
    let mut out = Limit {
        exceeded: false,
        record: 65536,
        bytes: None,
        remaining: None,
    };
    if rows.is_empty() {
        return Ok(out);
    }
    // Every operation has already locked its traveler. Serialize across travelers for a shared dream budget.
    if writing && rows.iter().any(|r| r.get::<_, String>(0) == "dream") {
        t.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 3))",
            &[&app.to_string()],
        )
        .await?;
    }
    for row in rows {
        let n: i64 = row.get(1);
        let level: String = row.get(0);
        let used:i64=t.query_one("SELECT coalesce(sum(bytes),0) FROM billed_size WHERE ($3='dream' OR traveler_id=$1) AND ($3='person' OR dream_id=$2)",&[&uid,&app,&level]).await?.get(0);
        out.exceeded |= used > n;
        let available = (n - used).max(0);
        out.bytes = Some(out.bytes.map_or(n, |x| x.min(n)));
        out.remaining = Some(out.remaining.map_or(available, |x| x.min(available)));
        out.record = out.record.min(row.get(2));
    }
    Ok(out)
}
pub async fn capabilities(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    cloud: Option<(Uuid, Option<&[u8]>)>,
) -> Res<Value> {
    let grants = t
        .query(
            "SELECT cap FROM current_dream_grant WHERE traveler_id=$1 AND dream_id=$2",
            &[&uid, &app],
        )
        .await?;
    let mut available = Vec::new();
    let mut denied = json!({});
    let mut functions = Vec::new();
    for cap in DREAM {
        match allowed(t, uid, Some(app), cap).await {
            Err(Fault(403, reason)) => denied[cap] = json!(reason),
            Err(e) => return Err(e),
            Ok(()) if cap == "cloudCompute" => {
                if let Some((instance, trusted)) = cloud
                    && available.contains(&"open")
                {
                    functions = crate::functions::authorized(t, instance, trusted, uid, app).await?;
                }
                if functions.is_empty() {
                    denied[cap] = json!("FUNCTION_CONSENT_REQUIRED");
                } else {
                    available.push(cap);
                }
            }
            Ok(())
                if (cap != "fileRead" && !grants.iter().any(|r| r.get::<_, String>(0) == cap))
                    || (cap != "open" && !available.contains(&"open")) =>
            {
                denied[cap] = json!("CONSENT_REQUIRED")
            }
            Ok(()) => available.push(cap),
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
    Ok(json!({"revision":rev,"available":available,"denied":denied,"limits":limits,"functions":functions}))
}
