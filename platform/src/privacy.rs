//! Cloud read decisions belong to the hotel and its isolated identity origin.
//! A program may start, poll or cancel an operation but never approve one.
use crate::{Fault, Res, control, digest, files, hotel::id, records, volume::Volume};
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use ring::hmac;
use serde_json::{Value, json};
use deadpool_postgres::Transaction;
use uuid::Uuid;

const BAD: Fault = Fault(400, "INVALID_PRIVACY_REQUEST");
const DENIED: Fault = Fault(403, "PRIVACY_REQUIRED");
const CHANGED: Fault = Fault(409, "PRIVACY_CONTEXT_CHANGED");
const EXPIRED: Fault = Fault(410, "PRIVACY_EXPIRED");
const SESSION: Fault = Fault(403, "PRIVACY_LOGIN_REQUIRED");
pub(crate) const ATTEST: &str = "x-hotel-interaction";
pub(crate) const GUARD: &str = "x-hotel-privacy";
pub(crate) const APPROVAL: &str = "x-hotel-approval";
pub(crate) const PROMPT: &str = "x-hotel-prompt";
pub(crate) const PRIVATE: &str = "x-hotel-privacy-signature";

pub(crate) fn sign(key: &hmac::Key, purpose: &str, v: &Value) -> String {
    URL_SAFE_NO_PAD.encode(
        hmac::sign(
            key,
            json!(["ddh-cloud-privacy-v1", purpose, v])
                .to_string()
                .as_bytes(),
        )
        .as_ref(),
    )
}
pub(crate) fn verify(key: &hmac::Key, purpose: &str, v: &Value, proof: &str) -> Res<()> {
    let tag = URL_SAFE_NO_PAD.decode(proof).map_err(|_| SESSION)?;
    hmac::verify(
        key,
        json!(["ddh-cloud-privacy-v1", purpose, v])
            .to_string()
            .as_bytes(),
        &tag,
    )
    .map_err(|_| SESSION)
}
pub(crate) fn cookie_name(operation: &str) -> String {
    format!("__Host-ddh-privacy-{}", &digest(operation.as_bytes())[..24])
}
fn text<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str().ok_or(BAD)
}
fn fingerprint(v: &Value) -> String {
    digest(v.to_string().as_bytes())
}
fn permanent_trust(
    web: bool,
    origin: &str,
    client: &str,
    local_digest: &str,
    reader: &str,
) -> String {
    fingerprint(&json!([web, origin, client, local_digest, reader]))
}

struct Session<'a> {
    operation: &'a str,
    client: &'a str,
    mode: &'a str,
    origin: &'a str,
    transport: &'a str,
    web: bool,
    expires: i64,
    revision: i64,
}
async fn session<'a>(t: &Transaction<'_>, instance: Uuid, auth: &'a Value) -> Res<Session<'a>> {
    session_for_product(t, instance, "traveler", auth).await
}
async fn session_for_product<'a>(
    t: &Transaction<'_>,
    instance: Uuid,
    product: &str,
    auth: &'a Value,
) -> Res<Session<'a>> {
    let key = crate::visit::configured().ok_or(SESSION)?;
    let v = &auth["privacySession"];
    let op = v["operation"].as_str().ok_or(SESSION)?;
    let proof = v["proof"].as_str().ok_or(SESSION)?;
    let client = v["client"].as_str().ok_or(SESSION)?;
    let web = v["web"].as_bool().ok_or(SESSION)?;
    let origin = v["origin"].as_str().ok_or(SESSION)?;
    let mode = v["mode"].as_str().ok_or(SESSION)?;
    let transport = v["transport"].as_str().ok_or(SESSION)?;
    let expires = v["expires"].as_i64().ok_or(SESSION)?;
    let issued = v["issued"].as_i64().ok_or(SESSION)?;
    let now = crate::now() as i64;
    if op.len() != 64
        || client.is_empty()
        || client.len() > 256
        || client.chars().any(char::is_control)
        || !op.bytes().all(|b| b.is_ascii_hexdigit())
        || issued > now + 5
        || now >= expires
        || expires > issued + 3600
        || !matches!(
            (mode, transport, web),
            ("external", "direct", _) | ("internal", "direct" | "tunnel", false)
        )
        || !origin.starts_with("https://")
        || crate::web_url(origin)?.origin().ascii_serialization() != origin
    {
        return Err(SESSION);
    }
    verify(
        &key,
        "login",
        &json!([instance, product, op, mode, origin, web, issued, client]),
        proof,
    )?;
    let revision:i64=t.query_opt("SELECT login_revision FROM hotel_instance WHERE id=$1 AND $2=ANY(login_modes) FOR SHARE",&[&instance,&mode]).await?.ok_or(SESSION)?.get(0);
    if v["revision"] != revision {
        return Err(SESSION);
    }
    Ok(Session {
        operation: op,
        client,
        mode,
        origin,
        transport,
        web,
        expires,
        revision,
    })
}

pub(crate) async fn establish(
    t: &Transaction<'_>,
    instance: Uuid,
    uid: Uuid,
    product: &str,
    auth: &Value,
) -> Res<()> {
    let current = session_for_product(t, instance, product, auth).await?;
    let issued = auth["privacySession"]["issued"].as_u64().ok_or(SESSION)?;
    if crate::now().abs_diff(issued) > 120 {
        return Err(SESSION);
    }
    let binding = fingerprint(&auth["privacySession"]);
    t.execute(
        "DELETE FROM cloud_login WHERE expires<=clock_timestamp()",
        &[],
    )
    .await?;
    t.query_opt("INSERT INTO cloud_login(operation,actor,bound,expires) VALUES($1,$2,$3,to_timestamp($4::bigint::double precision))
         ON CONFLICT DO NOTHING RETURNING operation",&[&current.operation,&uid,&binding,&current.expires]).await?.ok_or(SESSION)?;
    Ok(())
}
pub(crate) async fn rotate_all_sync_keys(
    t: &Transaction<'_>,
    master_key: Option<&[u8; 32]>,
    actor: Uuid,
    dream: Option<Uuid>,
) -> Res<()> {
    let rows = if let Some(app) = dream {
        t.query(
            "SELECT DISTINCT s.object_id
             FROM sync_object_key s
             JOIN cloud_object o ON o.object_id = s.object_id
             WHERE s.actor = $1 AND s.revoked_at IS NULL AND o.dream = $2
             ORDER BY s.object_id",
            &[&actor, &app],
        )
        .await?
    } else {
        t.query(
            "SELECT DISTINCT object_id
             FROM sync_object_key
             WHERE actor = $1 AND revoked_at IS NULL
             ORDER BY object_id",
            &[&actor],
        )
        .await?
    };
    for row in rows {
        let object_id: Uuid = row.get(0);
        if let Some(key) = master_key {
            crate::mls::rotate_sync_key(t, key, actor, object_id).await?;
        } else {
            t.execute(
                "UPDATE sync_object_key SET revoked_at=clock_timestamp()
                 WHERE actor=$1 AND object_id=$2 AND revoked_at IS NULL",
                &[&actor, &object_id],
            )
            .await?;
        }
    }
    Ok(())
}

pub(crate) async fn end(
    t: &Transaction<'_>,
    uid: Uuid,
    auth: &Value,
    master_key: Option<&[u8; 32]>,
) -> Res<Value> {
    if let Some(op) = auth["privacySession"]["operation"].as_str() {
        t.execute(
            "UPDATE cloud_login SET ended=true WHERE actor=$1 AND operation=$2",
            &[&uid, &op],
        )
        .await?;
        t.execute(
            "DELETE FROM cloud_run WHERE actor=$1 AND operation=$2",
            &[&uid, &op],
        )
        .await?;
        rotate_all_sync_keys(t, master_key, uid, None).await?;
    }
    Ok(json!({"closed":true}))
}

mod ordinary;
pub(crate) mod reviews;
pub(crate) async fn publish(
    t: &Transaction<'_>,
    app: Uuid,
    actor: Uuid,
    m: &Value,
    data: &Value,
) -> Res<()> {
    reviews::publish(t, app, actor, m, data).await?;
    let resources = m["resources"].as_array().ok_or(BAD)?;
    for resource in resources.iter().filter(|r| r["location"] == "cloud") {
        let name = text(resource, "id")?;
        let kind = text(resource, "kind")?;
        let encrypted = resource["encrypted"].as_bool().ok_or(BAD)?;
        let declaration = &resource["privacy"];
        let revision = declaration["revision"].as_i64().unwrap_or(0);
        let existing=t.query_opt("SELECT kind,encrypted,declaration,revision,object_id FROM cloud_object WHERE dream=$1 AND resource=$2 FOR UPDATE",&[&app,&name]).await?;
        if let Some(row) = existing {
            let old: Value = row.get(2);
            let prior: i64 = row.get(3);
            if row.get::<_, String>(0) != kind
                || row.get::<_, bool>(1) != encrypted
                || (prior > 0 && (old["purpose"] != declaration["purpose"] || revision < prior))
            {
                return Err(CHANGED);
            }
            if prior>0 && revision==prior && old!=*declaration &&
                t.query_opt("SELECT 1 FROM privacy_correction WHERE dream=$1 AND resource=$2 AND location='cloud' AND package=$3 AND old_declaration=$4 AND new_declaration=$5",
                    &[&app,&name,&text(data,"digest")?,&old,declaration]).await?.is_none() {
                return Err(CHANGED)
            }
            if revision != prior {
                let object: Uuid = row.get(4);
                t.execute(
                    "DELETE FROM cloud_preference WHERE object_id=$1",
                    &[&object],
                )
                .await?;
                t.execute(
                    "DELETE FROM cloud_run_preference WHERE object_id=$1",
                    &[&object],
                )
                .await?;
                t.execute("DELETE FROM cloud_prompt WHERE object_id=$1", &[&object])
                    .await?;
                records::advance_private(
                    t,
                    app,
                    resource,
                    if prior == 0 { None } else { Some(prior) },
                )
                .await?;
            }
            t.execute(
                "UPDATE cloud_object SET declaration=$3,revision=$4 WHERE dream=$1 AND resource=$2",
                &[&app, &name, &declaration, &revision],
            )
            .await?;
        } else {
            t.execute("INSERT INTO cloud_object(dream,resource,kind,encrypted,declaration,revision) VALUES($1,$2,$3,$4,$5,$6)",&[&app,&name,&kind,&encrypted,&declaration,&revision]).await?;
        }
    }
    Ok(())
}
/// Called with the dream locked, after recording the outgoing deadlines.
/// The incoming digest may have been active in the past. Its previous
/// per-run authority must never be revived by a rollback. Running compatible
/// editions retain their exact signed package, prompts and subscriptions.
pub(crate) async fn retire(
    t: &Transaction<'_>,
    app: Uuid,
    incoming: &str,
    manifest: &Value,
) -> Res<()> {
    t.execute(
        "DELETE FROM cloud_run r WHERE r.dream=$1 AND (
        r.package=$2 OR r.expires<=clock_timestamp() OR NOT EXISTS (
        SELECT 1 FROM edition e JOIN build_job b USING (dream_id,digest,revision)
        WHERE e.dream_id=r.dream AND e.digest=r.package AND b.published AND b.status='verified'
        AND NOT e.revoked AND (e.until_time IS NULL OR e.until_time>clock_timestamp())))",
        &[&app, &incoming],
    )
    .await?;
    let rows = t
        .query(
            "SELECT e.digest,jsonb_build_object('resources',e.manifest->'resources')
        FROM edition e JOIN (SELECT DISTINCT package FROM cloud_run WHERE dream=$1) r
        ON r.package=e.digest WHERE e.dream_id=$1",
            &[&app],
        )
        .await?;
    for row in rows {
        if !reviews::compatible(&row.get(1), manifest) {
            t.execute(
                "DELETE FROM cloud_run WHERE dream=$1 AND package=$2",
                &[&app, &row.get::<_, String>(0)],
            )
            .await?;
        }
    }
    Ok(())
}
pub(crate) async fn preferences(
    t: &Transaction<'_>,
    uid: Uuid,
    cmd: &str,
    data: &Value,
    master_key: Option<&[u8; 32]>,
) -> Res<Value> {
    if cmd == "forgetPrivacy" {
        let object = id(data, "object")?;
        t.execute(
            "DELETE FROM cloud_preference WHERE actor=$1 AND object_id=$2",
            &[&uid, &object],
        )
        .await?;
        t.execute("DELETE FROM cloud_run_preference p USING cloud_run r WHERE p.run=r.id AND r.actor=$1 AND p.object_id=$2",&[&uid,&object]).await?;
        t.execute("DELETE FROM cloud_prompt p USING cloud_run r WHERE p.run=r.id AND r.actor=$1 AND p.object_id=$2",&[&uid,&object]).await?;
        t.execute(
            "DELETE FROM managed_subscription WHERE actor=$1 AND private_object=$2",
            &[&uid, &object],
        )
        .await?;
        let key_version = if let Some(key) = master_key {
            let exists = t
                .query_opt(
                    "SELECT 1 FROM cloud_object WHERE object_id=$1 FOR SHARE",
                    &[&object],
                )
                .await?
                .is_some();
            if exists {
                Some(crate::mls::rotate_sync_key(t, key, uid, object).await?)
            } else {
                None
            }
        } else {
            t.execute(
                "UPDATE sync_object_key SET revoked_at=clock_timestamp()
                 WHERE actor=$1 AND object_id=$2 AND revoked_at IS NULL",
                &[&uid, &object],
            )
            .await?;
            None
        };
        return Ok(json!({
            "cleared": true,
            "discardSyncKey": true,
            "objectId": object.to_string(),
            "syncKeyVersion": key_version,
        }));
    }
    let rows=t.query("SELECT jsonb_build_object('object',o.object_id,'resource',o.resource,'dream',o.dream,'title',d.title,'declaration',o.declaration,'updated',p.updated,'package',p.package,'localDigest',p.local_digest)
        FROM cloud_preference p JOIN cloud_object o ON o.object_id=p.object_id JOIN dream d ON d.id=o.dream CROSS JOIN hotel_instance h
        WHERE p.actor=$1 AND p.epoch=h.epoch AND p.revision=o.revision ORDER BY updated DESC LIMIT 500",&[&uid]).await?;
    Ok(Value::Array(rows.into_iter().map(|r| r.get(0)).collect()))
}
/// Read-only status poll used by external browser fallback wait panels.
/// Never returns protected data contents or grants new permissions.
pub(crate) async fn check_prompt(
    t: &Transaction<'_>,
    uid: Uuid,
    data: &Value,
) -> Res<Value> {
    let prompt = id(data, "prompt")?;
    let row = t
        .query_opt(
            "SELECT p.choice, p.used, p.expires>clock_timestamp(), extract(epoch from p.expires)::bigint
             FROM cloud_prompt p JOIN cloud_run r ON r.id=p.run
             WHERE p.id=$1 AND r.actor=$2",
            &[&prompt, &uid],
        )
        .await?;
    let Some(row) = row else {
        return Ok(json!({"state":"expired"}));
    };
    let choice: Option<String> = row.get(0);
    let alive: bool = row.get(2);
    let expires: i64 = row.get(3);
    let state = match choice.as_deref() {
        Some("cancel") => "cancelled",
        Some("once" | "running" | "remember") => "approved",
        None if alive => "pending",
        _ => "expired",
    };
    Ok(json!({"state":state,"choice":choice,"expires":expires}))
}

pub(crate) async fn open_manage(
    t: &Transaction<'_>,
    instance: Uuid,
    uid: Uuid,
    product: &str,
    auth: &Value,
    visits: &crate::visit::Ledger,
) -> Res<Value> {
    let sess = session_for_product(t, instance, product, auth).await?;
    t.query_opt(
        "SELECT 1 FROM cloud_login WHERE operation=$1 AND actor=$2 AND bound=$3 AND expires>clock_timestamp() AND NOT ended FOR SHARE",
        &[&sess.operation, &uid, &fingerprint(&auth["privacySession"])],
    )
    .await?
    .ok_or(SESSION)?;
    t.execute(
        "DELETE FROM cloud_manage_prompt WHERE expires<=clock_timestamp()",
        &[],
    )
    .await?;
    let active_manage: i64 = t
        .query_one(
            "SELECT count(*) FROM cloud_manage_prompt
             WHERE actor=$1 AND operation=$2 AND action_taken IS NULL AND expires>clock_timestamp()",
            &[&uid, &sess.operation],
        )
        .await?
        .get(0);
    if active_manage >= 8 {
        return Err(Fault(429, "PRIVACY_LIMIT"));
    }
    let data = &auth["data"];
    let focus = match data["kind"].as_str() {
        Some("login") => "login",
        Some("privacy") => "privacy",
        _ => "all",
    };
    let target_object = data
        .get("object")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok());
    let status = visits.status(sess.operation, uid, product);
    let preset = status
        .as_ref()
        .and_then(|v| v["preset"].as_str())
        .unwrap_or("personal")
        .to_owned();
    let cloud_allowed = status
        .as_ref()
        .map(|v| v["cloudAllowed"].clone())
        .unwrap_or_else(|| json!([]));
    let prefs = if product == "traveler" {
        preferences(t, uid, "privacyPreferences", &Value::Null, None).await?
    } else {
        json!([])
    };
    let display = json!({
        "product": product,
        "client": sess.client,
        "preset": preset,
        "cloudAllowed": cloud_allowed,
        "expires": sess.expires,
        "focus": focus,
        "targetObject": target_object.map(|u| u.to_string()),
        "preferences": prefs,
    });
    let row = t
        .query_one(
            "INSERT INTO cloud_manage_prompt(actor,operation,product,mode,transport,focus,target_object,display,login_revision)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
             RETURNING id, extract(epoch from expires)::bigint",
            &[
                &uid,
                &sess.operation,
                &product,
                &sess.mode,
                &sess.transport,
                &focus,
                &target_object,
                &display,
                &sess.revision,
            ],
        )
        .await?;
    let prompt: Uuid = row.get(0);
    let expires: i64 = row.get(1);
    Ok(json!({
        "state": "pending",
        "id": prompt,
        "promptId": prompt,
        "expires": expires,
        "url": format!("{}/_ddh/manage/{prompt}", sess.origin),
        "mode": sess.mode,
        "transport": sess.transport,
        "fallbackPollSupported": true,
    }))
}

pub(crate) async fn check_manage(
    t: &Transaction<'_>,
    uid: Uuid,
    data: &Value,
) -> Res<Value> {
    let prompt = id(data, "prompt")?;
    let row = t
        .query_opt(
            "SELECT action_taken, expires>clock_timestamp(), extract(epoch from expires)::bigint
             FROM cloud_manage_prompt
             WHERE id=$1 AND actor=$2",
            &[&prompt, &uid],
        )
        .await?;
    let Some(row) = row else {
        return Ok(json!({"state":"expired"}));
    };
    let action_taken: Option<Value> = row.get(0);
    let alive: bool = row.get(1);
    let expires: i64 = row.get(2);
    if let Some(taken) = action_taken {
        let state = if taken["cancelled"] == true {
            "cancelled"
        } else {
            "completed"
        };
        let mut out = json!({
            "state": state,
            "expires": expires,
            "actionTaken": taken,
        });
        if taken["discardSyncKey"] == true {
            out["discardSyncKey"] = json!(true);
            if let Some(obj) = taken.get("objectId") {
                out["objectId"] = obj.clone();
            }
        }
        return Ok(out);
    }
    Ok(json!({
        "state": if alive { "pending" } else { "expired" },
        "expires": expires,
    }))
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    disk: &Volume,
    m: &Value,
    auth: &Value,
    login_allowed: bool,
    sync_key: Option<&[u8; 32]>,
    call_plan: &mut Option<crate::functions::CallPlan>,
    file_stage: &mut files::FileStage,
    pending_fetch: &mut Option<files::PendingFetch>,
) -> Res<Value> {
    let (instance, uid, app, epoch) = scope;
    let data = &auth["data"];
    let cmd = text(auth, "command")?;
    if data["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    let package = text(data, "digest")?;
    // hotel::run has locked and verified the exact package, its active
    // deadline, schema and privacy compatibility. A compatible earlier
    // edition can also lazily start its first cloud read after publication.
    let ordinary;
    let (session, expires, interactive) = if auth["ordinaryRestore"] == true {
        ordinary = ordinary::bind(t, scope, m, auth).await?;
        (ordinary.operation.as_str(), ordinary.expires, None)
    } else {
        let sess = session(t, instance, auth).await?;
        t.query_opt("SELECT 1 FROM cloud_login WHERE operation=$1 AND actor=$2 AND bound=$3 AND expires>clock_timestamp() AND NOT ended FOR SHARE",&[&sess.operation,&uid,&fingerprint(&auth["privacySession"])]).await?.ok_or(SESSION)?;
        (sess.operation, sess.expires, Some(sess))
    };
    // The login ledger validates the selected tool and its private proof. Bind the
    // run and every poll to one exact object and a native-only random nonce.
    let (reader, tool_label) = if let Some(tool) = data.get("pairedReader") {
        if interactive.as_ref().is_none_or(|s| s.web) || data.get("source").is_some() {
            return Err(DENIED);
        }
        let pair = id(tool, "pair")?;
        let nonce = id(tool, "nonce")?;
        let key = text(tool, "key")?;
        let name = text(tool, "name")?;
        let resource = text(tool, "resource")?;
        if pair.is_nil()
            || nonce.is_nil()
            || key.is_empty()
            || key.len() > 96
            || key.starts_with('@')
            || key.chars().any(char::is_control)
            || name.is_empty()
            || name.len() > 192
            || name.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            || !m["resources"].as_array().is_some_and(|r| {
                r.iter().any(|db| {
                    db["id"] == resource
                        && db["location"] == "cloud"
                        && db["access"] == "owner"
                        && db["kind"] == "database"
                        && db["encrypted"] == false
                        && db["schema"]["kv"] == true
                })
            })
            || (cmd == "privacyRead"
                && (data["resource"] != resource
                    || data["operation"] != json!({"kind":"kvGet","key":key})))
        {
            return Err(DENIED);
        }
        control::allowed(t, uid, Some(app), "automationRead").await?;
        (
            fingerprint(&json!([pair, nonce, name, resource, key])),
            Some(format!("自动化工具 {name}（自报名称）· 配对号 {pair}")),
        )
    } else {
        (String::new(), None)
    };
    let local_layer = m["layers"]
        .as_object()
        .and_then(|o| o.iter().find(|(_, l)| l["role"] == "local"));
    let local_digest = local_layer
        .and_then(|(_, l)| l["sha256"].as_str())
        .ok_or(Fault(400, "LOCAL_BACKEND_REQUIRED"))?;
    let login_allowed = interactive.is_some() && login_allowed && auth["visit"] == session;
    if cmd == "startPrivacyRun" {
        let source = if tool_label.is_some() {
            if let Some(existing)=t.query_opt("SELECT id FROM cloud_run WHERE actor=$1 AND dream=$2
              AND operation=$3 AND reader=$4 AND package=$5 AND epoch=$6 AND expires>clock_timestamp() FOR UPDATE",
              &[&uid,&app,&session,&reader,&package,&epoch]).await? {
                return Ok(json!({"run":existing.get::<_,Uuid>(0)}));
            }
            if t.query_one(
                "SELECT count(*) FROM cloud_run WHERE actor=$1 AND dream=$2
                AND operation=$3 AND reader<>'' AND expires>clock_timestamp()",
                &[&uid, &app, &session],
            )
            .await?
            .get::<_, i64>(0)
                >= 32
            {
                return Err(Fault(429, "PRIVACY_LIMIT"));
            }
            "@automation"
        } else {
            text(data, "source")?
        };
        if reader.is_empty() && m["layers"][source]["role"] != "frontend" {
            return Err(DENIED);
        }
        t.execute("DELETE FROM cloud_run WHERE expires<=clock_timestamp() OR (actor=$1 AND dream=$2 AND operation=$3 AND reader=$4)",&[&uid,&app,&session,&reader]).await?;
        let run: Uuid = t
            .query_opt(
                "INSERT INTO cloud_run(actor,dream,package,source,operation,epoch,expires,reader)
             SELECT $1,$2,$3,$4,$5,$6,to_timestamp($7::bigint::double precision),$8
             WHERE EXISTS(SELECT 1 FROM app_member WHERE dream=$2 AND account=$1) RETURNING id",
                &[
                    &uid,
                    &app,
                    &package,
                    &source,
                    &session,
                    &epoch,
                    &expires,
                    &reader,
                ],
            )
            .await?
            .ok_or(DENIED)?
            .get(0);
        if interactive.is_none() {
            return Ok(json!({"run":run,"resourceBound":true}));
        }
        return Ok(json!({"run":run}));
    }
    let run = id(data, "run")?;
    let source:String=t.query_opt("SELECT source FROM cloud_run WHERE id=$1 AND actor=$2 AND dream=$3 AND package=$4 AND operation=$5 AND epoch=$6 AND reader=$7 AND expires>clock_timestamp() FOR UPDATE",
        &[&run,&uid,&app,&package,&session,&epoch,&reader]).await?.ok_or(CHANGED)?.get(0);
    if cmd == "endPrivacyRun" {
        let run_objects: Vec<Uuid> = t
            .query(
                "SELECT object_id FROM cloud_run_preference WHERE run=$1",
                &[&run],
            )
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        t.execute("DELETE FROM cloud_run WHERE id=$1", &[&run])
            .await?;
        if login_allowed {
            rotate_all_sync_keys(t, sync_key, uid, Some(app)).await?;
        } else {
            for object_id in run_objects {
                if let Some(key) = sync_key {
                    crate::mls::rotate_sync_key(t, key, uid, object_id).await?;
                } else {
                    t.execute(
                        "UPDATE sync_object_key SET revoked_at=clock_timestamp()
                         WHERE actor=$1 AND object_id=$2 AND revoked_at IS NULL",
                        &[&uid, &object_id],
                    )
                    .await?;
                }
            }
        }
        return Ok(json!({"closed":true}));
    }
    if cmd == "cancelPrivacy" {
        let prompt = id(data, "prompt")?;
        t.execute(
            "DELETE FROM cloud_prompt WHERE id=$1 AND run=$2",
            &[&prompt, &run],
        )
        .await?;
        return Ok(json!({"cancelled":true}));
    }
    if cmd != "privacyRead" || data.get("allow").is_some() || data.get("choice").is_some() {
        return Err(BAD);
    }
    let request = id(data, "request")?;
    let resource = text(data, "resource")?;
    let db = m["resources"]
        .as_array()
        .and_then(|r| {
            r.iter()
                .find(|d| d["id"] == resource && d["location"] == "cloud" && d["access"] == "owner")
        })
        .ok_or(DENIED)?;
    let is_folder = db["kind"] == "folder";
    let op = &data["operation"];
    let encrypted = db["encrypted"] == true;
    let is_file_share = !encrypted && is_folder && op["command"] == "fileShare";
    let (read, cap) = if encrypted {
        crate::vault::access(is_folder, text(op, "command")?)?
    } else if is_folder {
        match op["command"].as_str() {
            Some("fileList" | "fileRead" | "filePolicy" | "fileShare") => (true, "fileRead"),
            Some("fileBegin" | "filePart" | "fileCommit" | "fileAbort") => (false, "fileUpload"),
            Some("fileDelete") => (false, "fileDelete"),
            _ => return Err(BAD),
        }
    } else {
        if db["schema"].is_null() {
            return Err(DENIED);
        }
        if op["kind"] == "commit" {
            (false, "write")
        } else {
            // Closing an owned cursor returns only a fixed acknowledgement.
            // It still requires current grants and the original run binding.
            (op["kind"] != "unsubscribe", "read")
        }
    };
    control::allowed(t, uid, Some(app), cap).await?;
    // A reminder cannot substitute for a missing business permission.
    if !is_folder && t.query_opt("SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=$4 FOR SHARE",&[&uid,&app,&package,&cap]).await?.is_none(){return Err(DENIED);}
    let object_row = t
        .query_opt(
            "SELECT object_id, revision FROM cloud_object WHERE dream=$1 AND resource=$2 AND declaration=$3 FOR SHARE",
            &[&app, &resource, &db["privacy"]],
        )
        .await?
        .ok_or(CHANGED)?;
    let object: Uuid = object_row.get(0);
    let object_revision: i64 = object_row.get(1);
    let is_paired_tool = tool_label.is_some();
    let own = if op["kind"] == "readOwn" {
        if is_folder || encrypted || is_paired_tool {
            return Err(DENIED);
        }
        Some(crate::functions::own::prepare(t,scope,m,&source,data).await?)
    } else {
        None
    };
    let mut sync_mode = if login_allowed { "running" } else { "once" };
    if (read && db["classification"] == "private" && !login_allowed)
        || (is_file_share && db["classification"] == "private")
    {
        let sess = interactive.as_ref().ok_or(SESSION)?;
        let tool;
        let frontend = if let Some(label) = tool_label {
            tool = json!({"label":label,"sha256":reader});
            &tool
        } else {
            &m["layers"][&source]
        };
        let trust = permanent_trust(sess.web, sess.origin, sess.client, local_digest, &reader);
        let revision = db["privacy"]["revision"].as_i64().ok_or(BAD)?;
        let permanent = if is_file_share {
            None
        } else {
            t.query_opt(
                "SELECT trust,package,local_digest FROM cloud_preference WHERE actor=$1 AND object_id=$2 AND epoch=$3 AND revision=$4 FOR SHARE",
                &[&uid, &object, &epoch, &revision],
            )
            .await?
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    r.get::<_, Option<String>>(1),
                    r.get::<_, Option<String>>(2),
                )
            })
        };
        let upgraded = permanent.as_ref().is_some_and(|(_, saved_pkg, saved_local)| {
            saved_pkg.as_deref() != Some(package) || saved_local.as_deref() != Some(local_digest)
        });
        let permanent_matches = !is_file_share
            && permanent.as_ref().is_some_and(|(saved_trust, saved_pkg, saved_local)| {
                saved_trust == &trust
                    && saved_pkg.as_deref() == Some(package)
                    && saved_local.as_deref() == Some(local_digest)
            });
        let run_remembered = !is_file_share
            && !permanent_matches
            && t.query_opt(
                "SELECT 1 FROM cloud_run_preference WHERE run=$1 AND object_id=$2 AND revision=$3",
                &[&run, &object, &revision],
            )
            .await?
            .is_some();
        if permanent_matches {
            sync_mode = "remember";
        } else if run_remembered {
            sync_mode = "running";
        }
        let remembered = !is_file_share && (permanent_matches || run_remembered);
        if !remembered {
            let chunks = is_folder
                && (op["command"] == "fileRead" || (encrypted && op["command"] == "vaultGet"))
                && op["variant"].as_str().unwrap_or("original") == "original";
            let mut canonical = op.clone();
            if chunks {
                canonical.as_object_mut().ok_or(BAD)?.remove("part");
            }
            let target = if chunks && encrypted && op["revision"].is_null() {
                crate::vault::read_head(t, uid, app, object, op).await?
            } else {
                None
            };
            let prompt_trust = fingerprint(&json!([trust, source, frontend["sha256"]]));
            let fingerprint =
                fingerprint(&json!([run, object, revision, prompt_trust, canonical, target]));
            let existing=t.query_opt("SELECT id,fingerprint,choice,used,expires>clock_timestamp(),extract(epoch from expires)::bigint,login_revision
                FROM cloud_prompt WHERE run=$1 AND request=$2 FOR UPDATE",&[&run,&request]).await?;
            let (prompt, expires, choice) = if let Some(row) = existing {
                let pending: Uuid = row.get(0);
                if row.get::<_, String>(1) != fingerprint
                    || row.get::<_, i64>(6) != sess.revision
                    || data.get("prompt").is_some() && id(data, "prompt")? != pending
                {
                    return Err(CHANGED);
                }
                if !row.get::<_, bool>(4) || row.get::<_, bool>(3) && !chunks {
                    return Err(EXPIRED);
                }
                (
                    pending,
                    row.get::<_, i64>(5),
                    row.get::<_, Option<String>>(2),
                )
            } else {
                if data.get("prompt").is_some() {
                    return Err(EXPIRED);
                }
                t.execute(
                    "DELETE FROM cloud_prompt WHERE expires<=clock_timestamp()",
                    &[],
                )
                .await?;
                let count: i64 = t
                    .query_one("SELECT count(*) FROM cloud_prompt WHERE run=$1", &[&run])
                    .await?
                    .get(0);
                if count >= 64 {
                    return Err(Fault(429, "PRIVACY_LIMIT"));
                }
                let title: String = t
                    .query_one("SELECT title FROM dream WHERE id=$1", &[&app])
                    .await?
                    .get(0);
                let sec = crate::program::resource_security(db);
                let mut display = json!({"title":title,"label":db["label"],"kind":db["kind"],"purpose":db["privacy"]["purpose"],"contents":db["privacy"]["contents"],
                   "client":format!("{} · {}",if sess.web{"酒店 Web 客户端后端"}else{"酒店原生客户端后端"},sess.client),
                   "frontend":frontend["label"].as_str().unwrap_or(&source),"source":source,"sha256":frontend["sha256"],"localDigest":local_digest,
                   "upgraded":upgraded,"trustChanged":permanent.is_some(),
                   "encryption":sec["encryption"],"cloudFunctionReadable":sec["cloudFunctionReadable"],"backupDecryptable":sec["backupDecryptable"],
                   "other":source!=m["defaultFrontend"],"clientVerified":false});
                if is_file_share {
                    let file_id = id(op, "id")?;
                    let file_name: Option<String> = t
                        .query_opt(
                            "SELECT a.name FROM visible_attachment a JOIN cloud_folder f ON f.file_id=a.id
                             WHERE a.id=$1 AND a.traveler_id=$2 AND a.dream_id=$3 AND f.object_id=$4",
                            &[&file_id, &uid, &app, &object],
                        )
                        .await?
                        .map(|r| r.get(0));
                    display["operation"] = json!("fileShare");
                    display["fileId"] = json!(file_id.to_string());
                    display["fileName"] = json!(file_name.unwrap_or_else(|| file_id.to_string()));
                    display["independent"] = op.get("independent").cloned().unwrap_or_else(|| json!([]));
                    display["linked"] = op.get("linked").cloned().unwrap_or(Value::Null);
                    display["ceiling"] = op.get("ceiling").cloned().unwrap_or_else(|| json!([]));
                    display["onlyOnce"] = json!(true);
                }
                if let Some(action) = &own {
                    display["frontend"] = json!(format!("{} · 酒店云函数 {}", frontend["label"].as_str().unwrap_or(&source), action.name));
                }
                let row=t.query_one("INSERT INTO cloud_prompt(run,request,object_id,fingerprint,mode,transport,display,revision,login_revision)
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,extract(epoch from expires)::bigint",
                    &[&run,&request,&object,&fingerprint,&sess.mode,&sess.transport,&display,&revision,&sess.revision]).await?;
                (row.get(0), row.get::<_, i64>(1), None)
            };
            match choice.as_deref() {
                None => {
                    return Ok(
                        json!({"state":"pending","id":prompt,"expires":expires,"url":format!("{}/_ddh/privacy/{prompt}",sess.origin),"mode":sess.mode,"transport":sess.transport}),
                    );
                }
                Some("once") => {
                    sync_mode = "once";
                }
                Some("running") if !is_file_share => {
                    sync_mode = "running";
                    t.execute("INSERT INTO cloud_run_preference VALUES($1,$2,$3) ON CONFLICT(run,object_id) DO UPDATE SET revision=excluded.revision",&[&run,&object,&revision]).await?;
                }
                Some("remember") if !is_file_share => {
                    sync_mode = "remember";
                    t.execute(
                        "INSERT INTO cloud_preference(actor,object_id,revision,trust,epoch,package,local_digest) VALUES($1,$2,$3,$4,$5,$6,$7)
                         ON CONFLICT(actor,object_id) DO UPDATE SET revision=excluded.revision,trust=excluded.trust,epoch=excluded.epoch,package=excluded.package,local_digest=excluded.local_digest,updated=now()",
                        &[&uid, &object, &revision, &trust, &epoch, &package, &local_digest],
                    )
                    .await?;
                }
                _ => return Err(Fault(403, "PRIVACY_CANCELLED")),
            }
            t.execute("UPDATE cloud_prompt SET used=true WHERE id=$1", &[&prompt])
                .await?;
        }
    }
    if let Some(action) = own {
        // Phase 1 of 3-phase readOwn: meter + snapshot value here,
        // commit `cloud_prompt.used=true` and metering BEFORE executing WASM.
        let binding = crate::functions::own::ReadOwnBinding {
            run_id: run,
            object_id: object,
            object_revision,
            login_operation: interactive.as_ref().map(|s| s.operation.to_owned()),
        };
        let prepared = action.stage(t, scope, m, data, binding).await?;
        *call_plan = Some(crate::functions::CallPlan::ExecuteReadOwn(Box::new(prepared)));
        return Ok(Value::Null);
    }
    let mut inner_fetch: Option<files::FetchPlan> = None;
    let result = if encrypted {
        crate::vault::run(
            t,
            disk,
            scope,
            object,
            db,
            op,
            file_stage,
            &mut inner_fetch,
        )
        .await?
    } else if is_folder && matches!(op["command"].as_str(),Some("fileRead" | "filePolicy" | "fileShare")) {
        records::attachment_access::run(t,(uid,app,epoch),m,data,object,&mut inner_fetch).await?
    } else if is_folder {
        files::folder(
            t,
            disk,
            (uid, app, epoch),
            object,
            db["encrypted"] == true,
            op,
            files::login(auth),
            file_stage,
            &mut inner_fetch,
        )
        .await?
    } else {
        // Scope private cursors here, after the reminder decision, so the
        // caller cannot probe an old private subscription while pending.
        let private = db["classification"] == "private";
        let poll = op["kind"] == "poll";
        if private && poll {
            t.query_opt("SELECT 1 FROM managed_subscription WHERE cursor_id=$1 AND private_run=$2 AND private_object=$3 AND actor=$4 AND dream=$5 FOR UPDATE",
                &[&id(op,"cursor")?, &run, &object, &uid, &app]).await?
                .ok_or(Fault(409,"SUBSCRIPTION_RESET"))?;
        }
        let result = records::authorized(t, uid, app, epoch, m, data).await?;
        if private && (poll || op["kind"] == "subscribe") {
            let count=t.execute("UPDATE managed_subscription SET private_run=$1,private_object=$2 WHERE cursor_id=$3 AND actor=$4 AND dream=$5 AND private_run IS NULL",
                &[&run,&object,&id(&result,"cursor")?,&uid,&app]).await?;
            if count != 1 {
                return Err(CHANGED);
            }
        }
        result
    };
    let security_meta = if db["encryption"] == "server_password_wrapped" {
        Some(crate::program::resource_security(db))
    } else {
        None
    };
    let sync_key_meta = if read
        && !is_file_share
        && db["classification"] == "private"
        && !is_paired_tool
        && sync_mode != "once"
        && interactive.as_ref().is_some_and(|s| !s.web)
        && let Some(master_key) = sync_key
    {
        let sk = crate::mls::active_sync_key(t, master_key, uid, object).await?;
        Some(json!({
            "objectId": object.to_string(),
            "localDigest": local_digest,
            "mode": sync_mode,
            "version": sk.key_version,
            "keyB64": STANDARD.encode(sk.as_bytes()),
        }))
    } else {
        None
    };
    if let Some(plan) = inner_fetch {
        *pending_fetch = Some(files::PendingFetch {
            plan,
            envelope: files::FetchEnvelope::Privacy {
                security: security_meta,
                sync_key: sync_key_meta,
            },
        });
        return Ok(Value::Null);
    }
    let mut out = json!({"state":"approved","value":result});
    if let Some(sec) = security_meta {
        out["security"] = sec;
    }
    if let Some(sk) = sync_key_meta {
        out["syncKey"] = sk;
    }
    Ok(out)
}

const SYNC_PULL_BUDGET: usize = 2 * 1024 * 1024;

pub(crate) struct SyncPullPlan {
    instance: Uuid,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    local_digest: String,
    objects: Vec<SyncObjectPlan>,
    next_cursor: Option<String>,
}

struct SyncObjectPlan {
    object_id: Uuid,
    resource: String,
    kind: String,
    key_version: u64,
    packets: Vec<Value>,
    pending_files: Vec<PendingSyncFile>,
    sync_key: Option<daydream_device::sync_cipher::SyncObjectKey>,
}

struct PendingSyncFile {
    file_id: Uuid,
    name: String,
    mime: String,
    bytes_len: usize,
    expected: String,
    file_epoch: i64,
    chunks: Vec<(String, String)>,
}

fn parse_sync_cursor(raw: Option<&str>) -> Res<Option<(usize, Uuid)>> {
    let Some(s) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let (idx, id_str) = s.split_once(':').ok_or(BAD)?;
    let res_idx: usize = idx.parse().map_err(|_| BAD)?;
    let last_id = Uuid::parse_str(id_str).map_err(|_| BAD)?;
    if last_id.to_string() != id_str {
        return Err(BAD);
    }
    Ok(Some((res_idx, last_id)))
}

fn encode_record_sync_payload(
    item_uuid: Uuid,
    collection: &str,
    alias: Option<&str>,
    payload: &[u8],
) -> Res<Vec<u8>> {
    let valid_raw = serde_json::from_slice::<serde::de::IgnoredAny>(payload).is_ok()
        && std::str::from_utf8(payload).is_ok();
    let mut out = Vec::with_capacity(payload.len() + 128);
    out.extend_from_slice(br#"{"kind":"record","id":"#);
    serde_json::to_writer(&mut out, &item_uuid).map_err(|_| Fault(500, "SYNC_ENCODE_FAILED"))?;
    out.extend_from_slice(br#","collection":"#);
    serde_json::to_writer(&mut out, collection).map_err(|_| Fault(500, "SYNC_ENCODE_FAILED"))?;
    out.extend_from_slice(br#","alias":"#);
    serde_json::to_writer(&mut out, &alias).map_err(|_| Fault(500, "SYNC_ENCODE_FAILED"))?;
    out.extend_from_slice(br#","value":"#);
    if valid_raw {
        out.extend_from_slice(payload);
    } else {
        out.extend_from_slice(b"null");
    }
    out.push(b'}');
    Ok(out)
}

/// Phase 1 of `syncPull`: validates policy (`read`/`fileRead`), collects DB records
/// and folder chunk metadata under a `<= 2 MiB` byte budget, so the caller can commit
/// and release the DB connection before performing bounded-concurrency disk reads.
pub(crate) async fn sync_pull_prepare(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    m: &Value,
    data: &Value,
    sync_key: Option<&[u8; 32]>,
    auth: &Value,
) -> Res<SyncPullPlan> {
    let (instance, uid, app, epoch) = scope;
    if data["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    // A silent pull carries ciphertext only. It never creates a login or grants
    // read access. Require the same live traveler session as an interactive run.
    let live = session(t, instance, auth).await?;
    if auth["visit"] != live.operation
        || auth["ordinaryRestore"] == true
        || data.get("pairedReader").is_some()
        || data.get("delegation").is_some()
    {
        return Err(SESSION);
    }
    t.query_opt(
        "SELECT 1 FROM cloud_login WHERE operation=$1 AND actor=$2 AND bound=$3
                 AND expires>clock_timestamp() AND NOT ended FOR SHARE",
        &[&live.operation, &uid, &fingerprint(&auth["privacySession"])],
    )
    .await?
    .ok_or(SESSION)?;
    let package = text(data, "digest")?;
    let master_key = sync_key.ok_or(Fault(409, "SYNC_KEY_UNAVAILABLE"))?;
    let local_digest = m["layers"]
        .as_object()
        .and_then(|o| o.iter().find(|(_, l)| l["role"] == "local"))
        .and_then(|(_, l)| l["sha256"].as_str())
        .ok_or(Fault(400, "LOCAL_BACKEND_REQUIRED"))?
        .to_owned();
    let filter_resource = data.get("resource").and_then(Value::as_str);
    let cursor = parse_sync_cursor(data.get("cursor").and_then(Value::as_str))?;
    let resources = m["resources"].as_array().ok_or(BAD)?;

    let mut objects = Vec::new();
    let mut used_bytes = 0usize;
    let mut emitted_items = 0usize;
    let mut next_cursor = None;

    for (res_idx, db) in resources.iter().enumerate() {
        if let Some((start_idx, _)) = cursor
            && res_idx < start_idx
        {
            continue;
        }
        if db["location"] != "cloud"
            || db["access"] != "owner"
            || db["classification"] != "private"
            || db["encrypted"] == true
            || db["encryption"] == "server_password_wrapped"
        {
            continue;
        }
        let Some(res_id) = db["id"].as_str() else {
            continue;
        };
        if let Some(target) = filter_resource
            && target != res_id
        {
            continue;
        }
        let Some(kind) = db["kind"].as_str() else {
            continue;
        };
        if !matches!(kind, "database" | "folder") {
            continue;
        }
        let cap = if kind == "folder" { "fileRead" } else { "read" };
        control::allowed(t, uid, Some(app), cap).await?;
        let granted = if kind == "folder" {
            t.query_opt(
                "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2
                         AND cap='fileRead' FOR SHARE",
                &[&uid, &app],
            )
            .await?
        } else {
            t.query_opt(
                "SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2
                         AND package=$3 AND cap='read' FOR SHARE",
                &[&uid, &app, &package],
            )
            .await?
        };
        if granted.is_none() {
            if filter_resource.is_some() {
                return Err(DENIED);
            }
            continue;
        }

        let Some(obj_row) = t
            .query_opt(
                "SELECT object_id FROM cloud_object WHERE dream=$1 AND resource=$2 AND declaration=$3",
                &[&app, &res_id, &db["privacy"]],
            )
            .await?
        else {
            continue;
        };
        let object_id: Uuid = obj_row.get(0);
        let sk = crate::mls::active_sync_key(t, master_key, uid, object_id).await?;
        let after_id = cursor
            .filter(|(idx, _)| *idx == res_idx)
            .map(|(_, id)| id);

        if kind == "database" {
            let rows = t
                .query(
                    "SELECT m.id, m.collection, m.alias, j.change_id, b.payload
                     FROM managed_item m
                     JOIN LATERAL (
                         SELECT change_id, digest FROM journal
                         WHERE traveler_id=$1 AND dream_id=$2 AND k=m.ledger
                         ORDER BY change_id DESC LIMIT 1
                     ) j ON true
                     JOIN record_blob b ON b.digest=j.digest
                     WHERE m.dream=$2 AND m.resource=$3 AND m.owner=$1
                       AND ($4::uuid IS NULL OR m.id > $4)
                     ORDER BY m.id LIMIT 129",
                    &[&uid, &app, &res_id, &after_id],
                )
                .await?;
            let mut packets = Vec::new();
            let mut last_emitted = after_id;
            let mut truncated = false;
            for r in rows {
                let item_uuid: Uuid = r.get(0);
                let collection: String = r.get(1);
                let alias: Option<String> = r.get(2);
                let change_id: i64 = r.get(3);
                let payload: Vec<u8> = r.get(4);
                let item_id = if collection.is_empty() {
                    alias.clone().unwrap_or_else(|| item_uuid.to_string())
                } else {
                    format!("{collection}/{item_uuid}")
                };
                let clear = encode_record_sync_payload(
                    item_uuid,
                    &collection,
                    alias.as_deref(),
                    &payload,
                )?;
                if clear.len() > 768 * 1024 {
                    continue;
                }
                let est_bytes = clear.len().div_ceil(3) * 4 + 384;
                if emitted_items > 0 && used_bytes + est_bytes > SYNC_PULL_BUDGET {
                    truncated = true;
                    break;
                }
                if packets.len() >= 128 {
                    truncated = true;
                    break;
                }
                let pkt = sk
                    .seal_item(
                        daydream_device::sync_cipher::SyncItemScope {
                            instance_id: instance.to_string(),
                            user_id: uid.to_string(),
                            dream_id: app.to_string(),
                            object_id: object_id.to_string(),
                            key_version: sk.key_version,
                            item_id,
                            revision: u64::try_from(change_id.max(1)).unwrap_or(1),
                        },
                        &clear,
                    )
                    .map_err(|_| Fault(500, "SYNC_SEAL_FAILED"))?;
                used_bytes += est_bytes;
                emitted_items += 1;
                last_emitted = Some(item_uuid);
                packets.push(json!(pkt));
            }
            objects.push(SyncObjectPlan {
                object_id,
                resource: res_id.to_owned(),
                kind: kind.to_owned(),
                key_version: sk.key_version,
                packets,
                pending_files: Vec::new(),
                sync_key: None,
            });
            if truncated {
                let cur_id = last_emitted.unwrap_or_else(Uuid::nil);
                next_cursor = Some(format!("{res_idx}:{cur_id}"));
                break;
            }
        } else {
            let files = t
                .query(
                    "SELECT a.id, a.name, a.kind, a.bytes, a.expected, a.epoch
                     FROM visible_attachment a
                     JOIN cloud_folder f ON f.file_id=a.id
                     WHERE a.traveler_id=$1 AND a.dream_id=$2 AND f.object_id=$3
                       AND ($4::uuid IS NULL OR a.id > $4)
                     ORDER BY a.id LIMIT 65",
                    &[&uid, &app, &object_id, &after_id],
                )
                .await?;
            let mut chosen = Vec::new();
            let mut last_emitted = after_id;
            let mut truncated = false;
            for f in files {
                let file_id: Uuid = f.get(0);
                let name: String = f.get(1);
                let mime: String = f.get(2);
                let bytes_len: i32 = f.get(3);
                let expected: String = f.get(4);
                let file_epoch: i64 = f.get(5);
                if bytes_len <= 0 || bytes_len > 512 * 1024 {
                    continue;
                }
                let blen = bytes_len as usize;
                // Double base64 expansion: file bytes -> dataB64 -> sealed ciphertextB64.
                let est_bytes = (blen.div_ceil(3) * 4).div_ceil(3) * 4 + 512;
                if emitted_items > 0 && used_bytes + est_bytes > SYNC_PULL_BUDGET {
                    truncated = true;
                    break;
                }
                if chosen.len() >= 64 {
                    truncated = true;
                    break;
                }
                used_bytes += est_bytes;
                emitted_items += 1;
                last_emitted = Some(file_id);
                chosen.push(PendingSyncFile {
                    file_id,
                    name,
                    mime,
                    bytes_len: blen,
                    expected,
                    file_epoch,
                    chunks: Vec::new(),
                });
            }
            if !chosen.is_empty() {
                let file_ids: Vec<Uuid> = chosen.iter().map(|f| f.file_id).collect();
                let chunk_rows = t
                    .query(
                        "SELECT file_id, hash, object_key FROM attachment_chunk
                         WHERE file_id = ANY($1) AND part >= 0
                         ORDER BY file_id, part",
                        &[&file_ids],
                    )
                    .await?;
                let mut by_file: std::collections::HashMap<Uuid, Vec<(String, String)>> =
                    std::collections::HashMap::new();
                for ch in chunk_rows {
                    by_file
                        .entry(ch.get(0))
                        .or_default()
                        .push((ch.get(1), ch.get(2)));
                }
                for item in &mut chosen {
                    if let Some(list) = by_file.remove(&item.file_id) {
                        item.chunks = list;
                    }
                }
            }
            let key_version = sk.key_version;
            objects.push(SyncObjectPlan {
                object_id,
                resource: res_id.to_owned(),
                kind: kind.to_owned(),
                key_version,
                packets: Vec::new(),
                pending_files: chosen,
                sync_key: Some(sk),
            });
            if truncated {
                let cur_id = last_emitted.unwrap_or_else(Uuid::nil);
                next_cursor = Some(format!("{res_idx}:{cur_id}"));
                break;
            }
        }
    }

    Ok(SyncPullPlan {
        instance,
        uid,
        app,
        epoch,
        local_digest,
        objects,
        next_cursor,
    })
}

/// Phase 2 of `syncPull`: reads folder chunks with bounded concurrency (4) outside any
/// PostgreSQL transaction and seals them with the object's ephemeral sync key.
pub(crate) async fn sync_pull_finish(plan: SyncPullPlan, disk: &Volume) -> Res<Value> {
    use futures_util::stream::{self, StreamExt};

    let mut out_objects = Vec::with_capacity(plan.objects.len());
    for obj in plan.objects {
        let mut packets = obj.packets;
        if !obj.pending_files.is_empty() {
            let sk = obj.sync_key.ok_or(Fault(500, "SYNC_SEAL_FAILED"))?;
            let instance_str = plan.instance.to_string();
            let uid_str = plan.uid.to_string();
            let app_str = plan.app.to_string();
            let object_str = obj.object_id.to_string();
            let results: Vec<Res<(usize, Value)>> = stream::iter(
                obj.pending_files.into_iter().enumerate().map(|(idx, f)| {
                    let sk = &sk;
                    let instance_str = &instance_str;
                    let uid_str = &uid_str;
                    let app_str = &app_str;
                    let object_str = &object_str;
                    async move {
                        let mut content = Vec::with_capacity(f.bytes_len);
                        for (h, k) in &f.chunks {
                            content.extend_from_slice(&disk.read(k, h).await?);
                        }
                        let clear = serde_json::to_vec(&json!({
                            "kind": "file",
                            "id": f.file_id,
                            "name": f.name,
                            "mime": f.mime,
                            "bytes": content.len(),
                            "checksum": f.expected,
                            "dataB64": STANDARD.encode(&content),
                        }))
                        .map_err(|_| Fault(500, "SYNC_ENCODE_FAILED"))?;
                        let pkt = sk
                            .seal_item(
                                daydream_device::sync_cipher::SyncItemScope {
                                    instance_id: instance_str.clone(),
                                    user_id: uid_str.clone(),
                                    dream_id: app_str.clone(),
                                    object_id: object_str.clone(),
                                    key_version: sk.key_version,
                                    item_id: f.file_id.to_string(),
                                    revision: u64::try_from(f.file_epoch.max(1)).unwrap_or(1),
                                },
                                &clear,
                            )
                            .map_err(|_| Fault(500, "SYNC_SEAL_FAILED"))?;
                        Ok((idx, json!(pkt)))
                    }
                }),
            )
            .buffer_unordered(4)
            .collect()
            .await;
            let mut indexed = Vec::with_capacity(results.len());
            for item in results {
                indexed.push(item?);
            }
            indexed.sort_unstable_by_key(|(idx, _)| *idx);
            packets.extend(indexed.into_iter().map(|(_, v)| v));
        }
        out_objects.push(json!({
            "objectId": obj.object_id,
            "resource": obj.resource,
            "kind": obj.kind,
            "keyVersion": obj.key_version,
            "localDigest": plan.local_digest,
            "items": packets,
        }));
    }
    Ok(json!({
        "epoch": plan.epoch,
        "dream": plan.app,
        "objects": out_objects,
        "nextCursor": plan.next_cursor,
    }))
}

// The gateway proves both its own identity and the operation attached to
// the browser login or isolated TLS scope. A prompt id is never authority.
pub(crate) async fn gateway(
    t: &Transaction<'_>,
    payload: &Value,
    signature: &str,
    visits: &crate::visit::Ledger,
    sync_key: Option<&[u8; 32]>,
) -> Res<Value> {
    let key = crate::visit::configured().ok_or(SESSION)?;
    verify(&key, "gateway", payload, signature)?;
    if crate::now().abs_diff(payload["issued"].as_u64().ok_or(BAD)?) > 30 {
        return Err(EXPIRED);
    }
    let prompt = id(payload, "id")?;
    if matches!(payload["action"].as_str(), Some("manage_show" | "manage_apply")) {
        let row = t
            .query_opt(
                "SELECT m.actor, m.operation, m.product, m.mode, m.transport, m.display
                 FROM cloud_manage_prompt m
                 JOIN cloud_login l ON l.operation=m.operation AND l.actor=m.actor AND NOT l.ended AND l.expires>clock_timestamp()
                 JOIN traveler a ON a.id=m.actor AND a.enabled
                 CROSS JOIN hotel_instance h
                 WHERE m.id=$1 AND m.action_taken IS NULL AND m.login_revision=h.login_revision
                   AND m.mode=ANY(h.login_modes) AND m.expires>clock_timestamp()
                 FOR UPDATE OF m",
                &[&prompt],
            )
            .await?
            .ok_or(EXPIRED)?;
        let actor: Uuid = row.get(0);
        let operation: String = row.get(1);
        let product: String = row.get(2);
        let mode: String = row.get(3);
        let transport: String = row.get(4);
        let mut display: Value = row.get(5);
        if payload["action"] == "manage_show" {
            if let Some(st) = visits.status(&operation, actor, &product) {
                if let Some(p) = st.get("preset") {
                    display["preset"] = p.clone();
                }
                display["cloudAllowed"] = st["cloudAllowed"].clone();
            } else {
                display["cloudAllowed"] = json!([]);
            }
            if product == "traveler" {
                display["preferences"] =
                    preferences(t, actor, "privacyPreferences", &Value::Null, None).await?;
            }
            return Ok(json!({
                "kind": "manage",
                "product": product,
                "operation": operation,
                "mode": mode,
                "transport": transport,
                "display": display,
            }));
        }
        if payload["operation"] != operation {
            return Err(DENIED);
        }
        let op = text(payload, "op")?;
        let taken = match op {
            "cancel" => json!({"cancelled": true}),
            "revoke_login" => {
                let scope = text(payload, "scope")?;
                match scope {
                    "all" | "cloudPrivacy" => {
                        visits.revoke_all(&operation, actor, &product);
                        rotate_all_sync_keys(t, sync_key, actor, None).await?;
                        let detail = json!({"id": prompt, "scope": scope, "product": product});
                        t.execute(
                            "INSERT INTO event_log(actor,action,detail) VALUES($1,'manageRevokeLogin',$2)",
                            &[&actor, &detail],
                        )
                        .await?;
                        json!({"revoked": scope, "discardSyncKey": true})
                    }
                    cap if crate::visit::is_cloud_capability(cap) => {
                        visits.revoke_one(&operation, actor, &product, cap);
                        if cap == "cloudPrivacyRead" {
                            rotate_all_sync_keys(t, sync_key, actor, None).await?;
                        }
                        let detail = json!({"id": prompt, "scope": cap, "product": product});
                        t.execute(
                            "INSERT INTO event_log(actor,action,detail) VALUES($1,'manageRevokeLogin',$2)",
                            &[&actor, &detail],
                        )
                        .await?;
                        json!({
                            "revoked": cap,
                            "discardSyncKey": cap == "cloudPrivacyRead",
                        })
                    }
                    _ => return Err(DENIED),
                }
            }
            "forget_privacy" if product == "traveler" => {
                let obj = id(payload, "object")?;
                let res = preferences(
                    t,
                    actor,
                    "forgetPrivacy",
                    &json!({"object": obj}),
                    sync_key,
                )
                .await?;
                let detail = json!({"id": prompt, "object": obj, "syncKeyVersion": res["syncKeyVersion"]});
                t.execute(
                    "INSERT INTO event_log(actor,action,detail) VALUES($1,'manageForgetPrivacy',$2)",
                    &[&actor, &detail],
                )
                .await?;
                res
            }
            _ => return Err(DENIED),
        };
        t.execute(
            "UPDATE cloud_manage_prompt SET action_taken=$2 WHERE id=$1",
            &[&prompt, &taken],
        )
        .await?;
        return Ok(json!({"saved": true, "result": taken}));
    }
    if payload["action"] == "choose" {
        // Use the same order as the polling RPC: traveler, edition, prompt.
        // Otherwise the event_log FK takes a late key share on the traveler
        // while the poller holds that row and waits for this prompt.
        t.query_opt(
            "SELECT a.id FROM cloud_prompt p JOIN cloud_run r ON r.id=p.run
             JOIN traveler a ON a.id=r.actor AND a.enabled
             WHERE p.id=$1 FOR SHARE OF a",
            &[&prompt],
        )
        .await?
        .ok_or(EXPIRED)?;
    }
    let row=t.query_opt("SELECT r.actor,r.operation,p.mode,p.transport,p.display,o.dream,
       jsonb_build_object('resources',e.manifest->'resources'),jsonb_build_object('resources',live.manifest->'resources')
       FROM cloud_prompt p
       JOIN cloud_run r ON p.run=r.id JOIN cloud_object o ON p.object_id=o.object_id
       JOIN cloud_login l ON l.operation=r.operation AND l.actor=r.actor AND NOT l.ended AND l.expires>clock_timestamp()
       JOIN dream d ON d.id=o.dream AND d.id=r.dream
       JOIN edition live ON live.dream_id=d.id AND live.digest=d.current_digest
       JOIN traveler a ON a.id=r.actor AND a.enabled
       JOIN edition e ON e.dream_id=d.id AND e.digest=r.package AND e.sdk=5 AND NOT e.revoked
       AND (e.until_time IS NULL OR e.until_time>clock_timestamp())
       JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
       AND b.published AND b.status='verified'
       JOIN grants_v2 g ON g.traveler_id=r.actor AND g.dream_id=r.dream AND g.cap='open'
       CROSS JOIN hotel_instance h
       WHERE p.id=$1 AND p.choice IS NULL AND p.revision=o.revision AND p.login_revision=h.login_revision AND p.mode=ANY(h.login_modes)
       AND p.expires>clock_timestamp() AND r.expires>clock_timestamp() AND r.epoch=h.epoch
       FOR SHARE OF d,e FOR UPDATE OF p",&[&prompt]).await?.ok_or(EXPIRED)?;
    if !reviews::compatible(&row.get(6), &row.get(7)) {
        return Err(EXPIRED);
    }
    let actor: Uuid = row.get(0);
    let operation: String = row.get(1);
    let mode: String = row.get(2);
    let transport: String = row.get(3);
    let display: Value = row.get(4);
    let dream: Uuid = row.get(5);
    if payload["action"] == "show" {
        return Ok(json!({
            "product": "traveler",
            "operation": operation,
            "mode": mode,
            "transport": transport,
            "display": display
        }));
    }
    let choice = text(payload, "choice")?;
    let allowed_choice = if display["onlyOnce"] == true {
        matches!(choice, "once" | "cancel")
    } else {
        matches!(choice, "once" | "running" | "remember" | "cancel")
    };
    if payload["action"] != "choose" || payload["operation"] != operation || !allowed_choice {
        return Err(DENIED);
    }
    t.execute(
        "UPDATE cloud_prompt SET choice=$2 WHERE id=$1",
        &[&prompt, &choice],
    )
    .await?;
    let detail = json!({"dream":dream,"id":prompt,"choice":choice,"mode":mode});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'privacyChoice',$2)",
        &[&actor, &detail],
    )
    .await?;
    Ok(json!({"saved":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_trust_is_invariant_across_frontends_but_binds_local_backend_client_and_reader() {
        let a = permanent_trust(false, "https://id.example.test", "native", "local_v1", "");
        let b = permanent_trust(false, "https://id.example.test", "native", "local_v1", "");
        assert_eq!(a, b);
        // Changing local backend digest invalidates trust.
        assert_ne!(
            a,
            permanent_trust(false, "https://id.example.test", "native", "local_v2", "")
        );
        // Changing client, origin, web mode, or paired automation reader invalidates trust.
        assert_ne!(
            a,
            permanent_trust(false, "https://id.example.test", "other-client", "local_v1", "")
        );
        assert_ne!(
            a,
            permanent_trust(true, "https://id.example.test", "native", "local_v1", "")
        );
        assert_ne!(
            a,
            permanent_trust(false, "https://other.example.test", "native", "local_v1", "")
        );
        assert_ne!(
            a,
            permanent_trust(false, "https://id.example.test", "native", "local_v1", "tool-fp")
        );
    }

    #[test]
    fn sync_pull_cursor_and_raw_record_encoding_work_without_dom_parse() {
        let id = Uuid::new_v4();
        assert_eq!(parse_sync_cursor(None).unwrap(), None);
        assert_eq!(
            parse_sync_cursor(Some(&format!("2:{id}"))).unwrap(),
            Some((2, id))
        );
        assert!(parse_sync_cursor(Some("bad")).is_err());
        assert!(parse_sync_cursor(Some(&format!("0:{}", id.to_string().to_uppercase()))).is_err());

        let encoded = encode_record_sync_payload(
            id,
            "notes",
            Some("k1"),
            br#"{"title":"hello","n":42}"#,
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(parsed["kind"], "record");
        assert_eq!(parsed["id"], id.to_string());
        assert_eq!(parsed["collection"], "notes");
        assert_eq!(parsed["alias"], "k1");
        assert_eq!(parsed["value"]["title"], "hello");
        assert_eq!(parsed["value"]["n"], 42);
    }
}
