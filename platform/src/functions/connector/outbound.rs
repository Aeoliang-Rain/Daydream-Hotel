//! Non-billable external sends. Only a signed, separately allowed function
//! and an explicit zero-cost operator route can reach this transport.
use super::*;
use crate::{privacy::confirmation, visit::Ledger};

const CAP: &str = "outboundSend";
const CONSENT: Fault = Fault(403, "FUNCTION_CONSENT_REQUIRED");
const CONFLICT: Fault = Fault(409, "IDEMPOTENCY_CONFLICT");
const UNKNOWN: Fault = Fault(503, "OUTBOUND_RESULT_UNKNOWN");

pub(crate) struct Prepared {
    instance: Uuid,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    request: Uuid,
    member: Uuid,
    fingerprint: String,
    preselected: bool,
    manifest: Value,
    action: Value,
    envelope: Value,
}

struct Admission {
    route: network::Route,
    scope: String,
    fingerprint: String,
    granted: bool,
}

async fn action_grant(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    package: &str,
    source: &str,
    name: &str,
    version: i64,
) -> Res<Option<String>> {
    Ok(t.query_opt(
        "SELECT xmin::text FROM function_grant WHERE actor=$1 AND dream=$2 AND package=$3
         AND frontend=$4 AND operation=$5 AND version=$6 FOR SHARE",
        &[&uid, &app, &package, &source, &name, &version],
    )
    .await?
    .map(|r| r.get::<_, String>(0)))
}

// Bind the precise grant incarnation so withdrawing and granting again cannot
// revive an older one-off proposal. The receipt contains no payload or token.
async fn admit(
    t: &Transaction<'_>,
    actor: (Uuid, Uuid, Uuid, i64),
    spec: &Spec,
    a: &Value,
    data: &Value,
    p: &Policy,
) -> Res<Admission> {
    let (instance, uid, app, epoch) = actor;
    if !spec.outbound() || data.get("payer").is_some() {
        return Err(BAD);
    }
    let package = text(data, "digest")?;
    let source = text(data, "source")?;
    let name = text(a, "name")?;
    let version = a["version"].as_i64().ok_or(BAD)?;
    let scope = spec.hash(a);
    let (route, review) = permitted_route(t, p, app, spec, &scope).await?;
    let grant = action_grant(t, uid, app, package, source, name, version).await?;
    let policy: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance", &[])
        .await?
        .get(0);
    let fingerprint = digest(
        json!([
            CAP,
            instance,
            uid,
            app,
            epoch,
            package,
            source,
            scope,
            route.binding,
            review,
            p.revision,
            policy,
            grant,
            data["input"]
        ])
        .to_string()
        .as_bytes(),
    );
    Ok(Admission {
        route,
        scope,
        fingerprint,
        granted: grant.is_some(),
    })
}

fn preselected(ledger: &Ledger, uid: Uuid, auth: &Value) -> bool {
    auth["visit"].is_string()
        && auth["visit"] == auth["privacySession"]["operation"]
        && ledger.allows(auth, uid, "traveler", CAP, false)
}

fn replay(row: &tokio_postgres::Row, fingerprint: &str) -> Res<Value> {
    if row.get::<_, String>(0) != fingerprint {
        return Err(CONFLICT);
    }
    let receipt: Value = row.get(1);
    if receipt["outboundCancelled"] == true {
        return Err(CONSENT);
    }
    if receipt["outboundPending"] == true {
        return Err(UNKNOWN);
    }
    let mut result = receipt["reply"].clone();
    if !result.is_object() {
        return Err(CONFLICT);
    }
    result["replay"] = json!(true);
    Ok(result)
}

pub(in crate::functions) async fn invoke(
    t: &Transaction<'_>,
    actor: (Uuid, Uuid, Uuid, i64, Uuid),
    declaration: (&Value, &Value, &Spec),
    command: (&str, &Value),
    p: &Policy,
    login: (&Value, &Ledger),
    plan: &mut Option<CallPlan>,
) -> Res<Value> {
    let (instance, uid, app, epoch, member) = actor;
    let (manifest, a, spec) = declaration;
    let (cmd, data) = command;
    let (auth, ledger) = login;
    let package = text(data, "digest")?;
    let source = text(data, "source")?;
    let name = text(a, "name")?;
    let version = a["version"].as_i64().ok_or(BAD)?;
    ledger.require_permission(auth, uid, "traveler", CAP, true)?;
    let selected = preselected(ledger, uid, auth);
    if cmd == "functionAccess" {
        // The owner can still inspect and revoke a grant while the route is offline.
        let allowed = action_grant(t, uid, app, package, source, name, version)
            .await?
            .is_some();
        return Ok(json!({"enabled":true,"allowed":allowed,"connector":spec,
            "network":p.network,"outboundPreallowed":selected}));
    }
    let grant = admit(t, (instance, uid, app, epoch), spec, a, data, p).await?;
    if cmd == "allowFunction" && data.get("allow").is_some() {
        if data["allow"] != true
            || data.get("request").is_some()
            || data.get("input").is_some()
            || auth["command"] != "allowFunction"
        {
            return Err(BAD);
        }
        confirmation::operation(t, instance, uid, "traveler", auth).await?;
        // The ordinary cloud action and its fixed destination remain subject
        // to explicit grant and revocation even when the login allows sends.
        t.execute(
            "INSERT INTO function_grant VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
            &[&uid, &app, &package, &source, &name, &version],
        )
        .await?;
        audit(
            t,
            uid,
            "allowFunction",
            json!({"dream":app,"package":package,"source":source,
            "name":name,"version":version,"allow":true,"scope":grant.scope}),
        )
        .await?;
        return Ok(json!({"enabled":true,"allowed":true}));
    }
    if !grant.granted {
        return Err(CONSENT);
    }
    let request = id(data, "request")?;
    if request.is_nil()
        || !device_runtime::matches(&a["input"], &data["input"])
        || data["input"].to_string().len() > 4096
    {
        return Err(BAD);
    }
    confirmation::operation(t, instance, uid, "traveler", auth).await?;
    if let Some(row) = t.query_opt(
        "SELECT fingerprint,result FROM function_receipt WHERE actor=$1 AND dream=$2 AND request=$3",
        &[&uid, &app, &request],
    ).await? {
        return if cmd == "callFunction" { replay(&row, &grant.fingerprint) } else { Err(CONFLICT) };
    }
    if t.query_opt(
        "SELECT 1 FROM connector_charge WHERE actor=$1 AND dream=$2 AND request=$3",
        &[&uid, &app, &request],
    )
    .await?
    .is_some()
    {
        return Err(CONFLICT);
    }
    if !selected {
        let title: String = t
            .query_one("SELECT title FROM dream WHERE id=$1", &[&app])
            .await?
            .get(0);
        let detail = json!({"dream":app,"title":title,"package":package,"action":name,
            "version":version,"source":source,"spec":spec,"input":data["input"],
            "fingerprint":grant.fingerprint});
        if cmd == "allowFunction"
            && auth["command"] == "openCloudManage"
            && auth["confirmationKind"] == CAP
        {
            let pending =
                confirmation::propose(t, (instance, uid, "traveler"), auth, CAP, request, detail)
                    .await?;
            reserve_confirmation(
                t,
                (uid, app, package, request),
                (&grant.fingerprint, &grant.scope),
                auth,
                &pending,
            )
            .await?;
            return Ok(pending);
        }
        if cmd != "callFunction" {
            return Err(DENIED);
        }
        let prompt =
            confirmation::consume(t, (instance, uid, "traveler"), auth, CAP, request, detail)
                .await?;
        consume_confirmation(
            t,
            (uid, app, request),
            (&grant.fingerprint, &grant.scope),
            auth,
            prompt,
            Fault(403, "OUTBOUND_CONFIRMATION_REQUIRED"),
        )
        .await?;
    } else if cmd != "callFunction" {
        return Err(DENIED);
    }
    meter(t, uid, app, "", p.per_minute).await?;
    meter(t, uid, app, name, a["maxCalls"].as_i64().ok_or(BAD)? as i32).await?;
    let envelope = json!({
        "identity":{"dream":app,"instance":instance,"member":member,"name":name,
            "version":version,"request":request,"source":source,"digest":package,"epoch":epoch},
        "input":data["input"],
    });
    *plan = Some(CallPlan::ExecuteOutbound(Box::new(Prepared {
        instance,
        uid,
        app,
        epoch,
        request,
        member,
        fingerprint: grant.fingerprint,
        preselected: selected,
        manifest: manifest.clone(),
        action: a.clone(),
        envelope,
    })));
    Ok(Value::Null)
}

pub(in crate::functions) async fn complete(
    pool: &deadpool_postgres::Pool,
    prep: Prepared,
    run: Option<Uuid>,
    login: (&Ledger, &Value),
) -> Res<Value> {
    let (ledger, auth) = login;
    let data = &auth["data"];
    let Prepared {
        instance,
        uid,
        app,
        epoch,
        request,
        member,
        fingerprint,
        preselected: selected,
        manifest,
        action,
        envelope,
    } = prep;
    let (value, fuel) = engine::execute(&manifest, &action, envelope).await?;
    if value != json!({"accepted":true}) {
        return Err(DENIED);
    }
    let package = text(data, "digest")?;
    let dispatch = Uuid::new_v4();
    let (route, outbound, scope) = {
        let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
        let (t, p) =
            begin_phase3_tx(&mut db, uid, app, epoch, package, &manifest, BLOCKED, run).await?;
        confirmation::operation(&t, instance, uid, "traveler", auth).await?;
        t.query_opt(
            "SELECT 1 FROM app_member WHERE dream=$1 AND account=$2 AND member=$3 FOR SHARE",
            &[&app, &uid, &member],
        )
        .await?
        .ok_or(DENIED)?;
        let Operation::Connector(spec) = operation(&manifest, &action)? else {
            return Err(BAD);
        };
        let current = admit(&t, (instance, uid, app, epoch), &spec, &action, data, &p).await?;
        if !current.granted || current.fingerprint != fingerprint {
            return Err(CONSENT);
        }
        let scope = current.scope;
        if p.network == "approval" {
            t.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,611))",
                &[&format!("{app}/{scope}")],
            )
            .await?;
        }
        let outbound = current.route.prepare_outbound(dispatch, &data["input"])?;
        // This unique, durable claim is committed before any network I/O.
        // Retries, concurrent requests and ambiguous outcomes never POST twice.
        let claimed = t
            .execute(
                "INSERT INTO function_receipt(actor,dream,request,fingerprint,result)
             VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
                &[
                    &uid,
                    &app,
                    &request,
                    &fingerprint,
                    &json!({"outboundScope":scope,"outboundPending":true,"dispatch":dispatch}),
                ],
            )
            .await?;
        if claimed != 1 {
            let row = t.query_opt(
                "SELECT fingerprint,result FROM function_receipt WHERE actor=$1 AND dream=$2 AND request=$3",
                &[&uid, &app, &request],
            ).await?.ok_or(CONFLICT)?;
            return replay(&row, &fingerprint);
        }
        if p.network == "approval" {
            // Count this transaction's new claim as well. Every sender uses
            // the same per-dream, per-scope lock and counts pending receipts.
            t.query_opt(
                "SELECT 1 FROM connector_scope s WHERE s.dream=$1 AND s.scope=$2 AND s.cap>=
                 (SELECT count(*) FROM function_receipt r WHERE r.dream=s.dream
                  AND r.result ? 'outboundScope' AND r.result->>'outboundScope'=s.scope
                  AND r.created>=date_trunc('day',clock_timestamp(),'UTC'))",
                &[&app, &scope],
            )
            .await?
            .ok_or(LIMIT)?;
        }
        count_dispatch(&t, uid, app).await?;
        audit(
            &t,
            uid,
            "outboundSend",
            json!({"dream":app,"package":package,"request":request,
            "scope":scope,"preselected":selected,"fuel":fuel}),
        )
        .await?;
        if selected && !preselected(ledger, uid, auth) {
            return Err(CONSENT);
        }
        t.commit().await?;
        (current.route, outbound, scope)
    };
    // A revocation concurrent with commit still prevents the POST. Record
    // that definite cancellation separately from an ambiguous provider reply.
    let cancelled = selected && !preselected(ledger, uid, auth);
    let accepted = if cancelled {
        false
    } else {
        route.send_outbound(dispatch, outbound).await?
    };
    let reply = json!({"name":action["name"],"version":action["version"],"request":request,
        "value":{"accepted":accepted},"replay":false});
    let result = if cancelled {
        json!({"outboundCancelled":true})
    } else {
        json!({"outboundScope":scope,"reply":reply})
    };
    let mut db = pool.get().await.map_err(|_| UNKNOWN)?;
    let t = db.transaction().await?;
    t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
        .await?;
    let updated = t
        .execute(
            "UPDATE function_receipt SET result=$6 WHERE actor=$1 AND dream=$2 AND request=$3
         AND fingerprint=$4 AND result->>'dispatch'=$5 AND result->>'outboundPending'='true'
         AND EXISTS(SELECT FROM hotel_instance WHERE epoch=$7)",
            &[
                &uid,
                &app,
                &request,
                &fingerprint,
                &dispatch.to_string(),
                &result,
                &epoch,
            ],
        )
        .await?;
    if updated != 1 {
        return Err(UNKNOWN);
    }
    audit(
        &t,
        uid,
        "outboundResult",
        json!({"dream":app,"request":request,"accepted":accepted,"sent":!cancelled}),
    )
    .await?;
    t.commit().await?;
    if cancelled { Err(CONSENT) } else { Ok(reply) }
}
