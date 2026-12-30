//! Published agreements, notifications, optional purposes and access decisions are
//! separate from SDK grants, device permissions and the offline software notice.
use super::*;
#[path = "legal/render.rs"]
mod render;
#[path = "legal/rights.rs"]
pub(super) mod rights;

const DENIED: Fault = Fault(403, "LEGAL_DENIED");
const STALE: Fault = Fault(409, "LEGAL_REVIEW_STALE");
const INVALID: Fault = Fault(400, "LEGAL_INVALID");
const ABSENT: Fault = Fault(409, "POLICY_NOT_PUBLISHED");

static RECEIVER_CACHE: std::sync::OnceLock<Mutex<HashMap<String, (i64, Vec<String>)>>> =
    std::sync::OnceLock::new();

pub(super) fn invalidate_receivers() {
    if let Some(cache) = RECEIVER_CACHE.get()
        && let Ok(mut map) = cache.lock()
    {
        map.clear();
    }
}

async fn live_receivers(t: &Transaction<'_>, target: &str, epoch_gen: i64) -> Res<Vec<String>> {
    if let Ok(map) = RECEIVER_CACHE.get_or_init(Mutex::default).lock()
        && let Some((cached_gen, cached)) = map.get(target)
        && *cached_gen == epoch_gen
    {
        return Ok(cached.clone());
    }
    let stmt = t.prepare_cached("SELECT legal_receivers($1)").await?;
    let val: Value = t.query_one(&stmt, &[&target]).await?.get(0);
    let list: Vec<String> = val
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if let Ok(mut map) = RECEIVER_CACHE.get_or_init(Mutex::default).lock() {
        if map.len() >= 512 {
            map.retain(|_, (g, _)| *g == epoch_gen);
            if map.len() >= 512 {
                map.clear();
            }
        }
        map.insert(target.to_owned(), (epoch_gen, list.clone()));
    }
    Ok(list)
}

fn receivers_covered(snapshot: &Value, live: &[String]) -> bool {
    let Some(arr) = snapshot.as_array() else {
        return false;
    };
    live.iter()
        .all(|needed| arr.iter().any(|x| x.as_str() == Some(needed.as_str())))
}

fn scope(data: &Value) -> Res<String> {
    if data.get("dream").is_none() && data.get("digest").is_none() {
        return Ok("hotel".into());
    }
    let app = id(data, "dream")?;
    let h = field(data, "digest", 64)?;
    if !hash(h) || h.len() != 64 {
        return Err(INVALID);
    }
    Ok(format!("{app}@{h}"))
}
async fn current(t: &Transaction<'_>, target: &str) -> Res<Value> {
    Ok(t.query_opt(
        "SELECT snapshot FROM legal_issue WHERE scope=$1 ORDER BY revision DESC LIMIT 1",
        &[&target],
    )
    .await?
    .map(|row| row.get(0))
    .unwrap_or(Value::Null))
}
async fn context(s: &Hotel, t: &Transaction<'_>, data: &Value) -> Res<Value> {
    let mut result = json!({});
    let mut lines = vec![];
    let mut binding = Value::Null;
    if data.get("dream").is_some() {
        let dream = id(data, "dream")?;
        let package = field(data, "digest", 64)?;
        let base = current(t, "hotel").await?;
        if base.is_null() {
            return Err(ABSENT);
        }
        let row=t.query_opt("SELECT d.title,e.version,e.manifest FROM dream d JOIN edition e ON e.dream_id=d.id WHERE d.id=$1 AND e.digest=$2 AND NOT e.revoked
 AND EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=d.id AND b.digest=e.digest AND b.revision=e.revision AND b.status='verified')",&[&dream,&package]).await?.ok_or(Fault(409,"BUILD_REQUIRED"))?;
        let m: Value = row.get(2);
        result = json!({"hotel":base["name"],"dream":row.get::<_,String>(0),"version":row.get::<_,String>(1),"package":package});
        lines.push(format!(
            "SDK　{} · {}",
            m["sdk"],
            m["version"].as_str().unwrap_or("")
        ));
        for (key, name) in [
            ("requirements", "运行条件"),
            ("capture", "采集"),
            ("location", "定位"),
            ("clipboard", "剪贴板"),
            ("notifications", "通知"),
        ] {
            if let Some(x) = m.get(key) {
                lines.push(format!("{name}　{x}"));
            }
        }
        for a in m["actions"].as_array().into_iter().flatten() {
            lines.push(format!(
                "操作　{} · {} · {}",
                a["name"].as_str().unwrap_or(""),
                a["permission"].as_str().unwrap_or(""),
                a["layer"].as_str().unwrap_or("")
            ));
        }
        for r in m["resources"].as_array().into_iter().flatten() {
            lines.push(format!(
                "数据　{} · {} · {} · {}",
                r["id"].as_str().unwrap_or(""),
                r["location"].as_str().unwrap_or(""),
                r["classification"].as_str().unwrap_or(""),
                r["privacy"]
            ));
        }
        let mut signatures = vec![];
        for row in t.query("SELECT service,layer,urls FROM net_endpoint WHERE dream=$1 AND layer!='traveler' ORDER BY service,layer",&[&dream]).await?{
 let service:String=row.get(0);let layer:String=row.get(1);let urls:Vec<String>=row.get(2);
 for url in urls{
 let origin=url::Url::parse(&url).map_err(|_|INVALID)?.origin().ascii_serialization();
 lines.push(format!("网络接收方　{service} · {layer} · {origin}"));
 signatures.push(digest(url.as_bytes()));
 }
 }
        for row in t.query("SELECT scope,declared FROM connector_scope WHERE dream=$1 AND decision='approved' ORDER BY scope",&[&dream]).await?{
 lines.push(format!("外部服务　{}",row.get::<_,String>(0)));
 signatures.push(digest(row.get::<_,Value>(1).to_string().as_bytes()));
 }
        binding = json!([signatures, digest(m.to_string().as_bytes())]);
    } else {
        let channels = t
            .query_one(
                "SELECT ARRAY(SELECT channel FROM push_channel WHERE enabled ORDER BY channel)",
                &[],
            )
            .await?
            .get::<_, Vec<String>>(0);
        lines.push(format!(
            "酒店账号、业务存储与备份 · 文件存储 {} · 代码托管 {} · 自助注册 {} · 提醒渠道 {}",
            s.volume.kind(),
            s.forge.is_some(),
            s.enrollment.is_some(),
            channels.join("、")
        ));
    }
    result["receivers"] = t
        .query_one("SELECT legal_receivers($1)", &[&scope(data)?])
        .await?
        .get(0);
    let flows = lines.join("\n");
    result["flowsDigest"] = json!(digest(
        json!([s.instance, &result, &flows, binding])
            .to_string()
            .as_bytes()
    ));
    result["flows"] = json!(flows);
    Ok(result)
}

async fn edit(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    (operator, studio): (bool, bool),
    data: &Value,
    target: &str,
    op: &str,
) -> Res<Value> {
    let dream = target != "hotel";
    if dream {
        if !studio
            || t.query_opt(
                "SELECT 1 FROM dream WHERE owner_id=$1 AND id=$2",
                &[&uid, &id(data, "dream")?],
            )
            .await?
            .is_none()
        {
            return Err(DENIED);
        }
        control::allowed(t, uid, None, "publish").await?;
    } else if !operator {
        return Err(DENIED);
    }
    let row = t
        .query_opt(
            "SELECT revision,draft FROM legal_draft WHERE scope=$1",
            &[&target],
        )
        .await?;
    let old = row.as_ref().map(|r| r.get::<_, i64>(0)).unwrap_or(0);
    let mut draft = row.map(|r| r.get::<_, Value>(1)).unwrap_or(Value::Null);
    let previous = current(t, target).await?;
    if op == "legalDraft" {
        if data["base"] != old {
            return Err(STALE);
        }
        // Incomplete drafts are editable. Malformed shapes must not make the
        // editor unusable to the next reviewer.
        let incoming = &data["draft"];
        if incoming.to_string().len() > 144000
            || !incoming["facts"]
                .as_object()
                .is_some_and(|map| map.values().all(Value::is_string))
            || !incoming["uses"].as_array().is_some_and(|rows| {
                rows.len() <= 20
                    && rows.iter().all(|row| {
                        row.as_object().is_some_and(|entries| {
                            entries.values().all(|v| {
                                v.is_string() || v.is_boolean() || v.is_number() || v.is_null()
                            })
                        })
                    })
            })
            || ["terms", "privacy", "mode", "language", "reviewedFlows"]
                .iter()
                .any(|&k| incoming.get(k).is_some_and(|v| !v.is_string()))
        {
            return Err(INVALID);
        }
        draft = data["draft"].clone();
        t.execute("INSERT INTO legal_draft(scope,revision,draft,writer) VALUES($1,1,$2,$3) ON CONFLICT(scope)
 DO UPDATE SET revision=legal_draft.revision+1,draft=excluded.draft,writer=excluded.writer,updated=now()",&[&target,&draft,&uid]).await?;
        return Ok(json!({"base":old+1}));
    }
    let ctx = context(s, t, data).await?;
    let revision = previous["revision"].as_i64().unwrap_or(0) + 1;
    let day = t
        .query_one(
            "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD')",
            &[],
        )
        .await?
        .get::<_, String>(0);
    let prior = previous["digest"].as_str();
    let view = render::render(s.instance, target, revision, prior, &draft, &ctx, &day);
    if op == "legalEditor" {
        return Ok(
            json!({"base":old,"draft":draft,"current":previous,"context":ctx,"editor":render::editor(dream),"preview":view}),
        );
    }
    let snapshot = &view["snapshot"];
    let hash = snapshot["digest"].as_str().ok_or(INVALID)?;
    if data["base"] != old || data["review"] != hash || data["confirmed"] != true {
        return Err(STALE);
    }
    t.execute("INSERT INTO legal_issue(scope,revision,digest,prior,snapshot,source,reviewer) VALUES($1,$2,$3,$4,$5,$6,$7)",
 &[&target,&revision,&hash,&prior,snapshot,&draft,&uid]).await?;
    if !dream {
        t.execute(
            "UPDATE hotel_instance SET login_revision=login_revision+1",
            &[],
        )
        .await?;
    }
    Ok(json!({"published":snapshot}))
}

async fn events(t: &Transaction<'_>, uid: Uuid, issue: &str) -> Res<Value> {
    let mut choices = json!({});
    let mut accepted = false;
    for row in t.query("SELECT DISTINCT ON (purpose) purpose,action FROM legal_event WHERE account=$1 AND issue=$2 AND action<>'informed' ORDER BY purpose,sequence DESC",&[&uid,&issue]).await?{
 let purpose:String=row.get(0);let action:String=row.get(1);
 if purpose.is_empty(){accepted=action=="accepted"}else{choices[purpose]=json!(action=="allowed")}
 }
    Ok(json!({"accepted":accepted,"choices":choices}))
}
async fn record(
    t: &Transaction<'_>,
    uid: Uuid,
    issue: &str,
    action: &str,
    purpose: &str,
) -> Res<()> {
    t.execute(
        "INSERT INTO legal_event(account,issue,action,purpose) VALUES($1,$2,$3,$4)",
        &[&uid, &issue, &action, &purpose],
    )
    .await?;
    Ok(())
}
pub(super) async fn command(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    operator: bool,
    studio: bool,
    op: &str,
    data: &Value,
) -> Res<Value> {
    let target = scope(data)?;
    if matches!(op, "legalEditor" | "legalDraft" | "legalPublish") {
        return edit(s, t, uid, (operator, studio), data, &target, op).await;
    }
    let snapshot = current(t, &target).await?;
    let issue = snapshot["digest"].as_str().ok_or(ABSENT)?;
    let state = events(t, uid, issue).await?;
    if op == "legalRead" {
        if data.get("version").is_some() {
            let historical = field(data, "version", 64)?;
            let row = t
                .query_opt(
                    "SELECT snapshot FROM legal_issue WHERE scope=$1 AND digest=$2",
                    &[&target, &historical],
                )
                .await?
                .ok_or(DENIED)?;
            return Ok(row.get(0));
        }
        let history=list(t.query("SELECT json_build_object('digest',digest,'revision',revision,'date',snapshot->>'date') FROM legal_issue WHERE scope=$1 ORDER BY revision DESC LIMIT 100",&[&target]).await?);
        return Ok(json!({"snapshot":snapshot,"state":state,"history":history}));
    }
    if data["issue"] != issue {
        return Err(STALE);
    }
    if op == "legalAccept" || (op == "legalChoice" && data["allow"] == true) {
        let disclosed = t
            .query_one(
                "SELECT coalesce(($2::jsonb->'context'->'receivers') @> legal_receivers($1),false)",
                &[&target, &snapshot],
            )
            .await?
            .get::<_, bool>(0);
        if !disclosed {
            return Err(STALE);
        }
    }
    match op {
        "legalAccept" => {
            if data["informed"] != snapshot["privacyDigest"]
                || data["accepted"] != snapshot["agreementDigest"]
            {
                return Err(INVALID);
            }
            if state["accepted"] != true {
                record(t, uid, issue, "informed", "").await?;
                record(t, uid, issue, "accepted", "").await?;
            }
        }
        "legalChoice" => {
            let code = field(data, "purpose", 64)?;
            if !snapshot["optional"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| r["code"] == code))
                || state["accepted"] != true
            {
                return Err(DENIED);
            }
            let enable = data["allow"].as_bool().ok_or(INVALID)?;
            if state["choices"][code].as_bool().unwrap_or(false) != enable {
                record(
                    t,
                    uid,
                    issue,
                    if enable { "allowed" } else { "declined" },
                    code,
                )
                .await?;
            }
        }
        "legalWithdraw" if state["accepted"] == true => {
            for code in state["choices"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| (v == true).then_some(k))
            {
                record(t, uid, issue, "declined", code).await?;
            }
            record(t, uid, issue, "withdrawn", "").await?;
            cancel(
                t,
                uid,
                if target == "hotel" {
                    None
                } else {
                    Some(id(data, "dream")?)
                },
            )
            .await?;
        }
        _ => return Err(INVALID),
    }
    events(t, uid, issue).await
}

// Public status and historical snapshots never require an account or a business credential.
pub(super) async fn latest(s: &Hotel) -> Res<Value> {
    let row = s
        .db()
        .await?
        .query_opt(
            "SELECT snapshot FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1",
            &[],
        )
        .await?;
    Ok(row.map(|r| r.get(0)).unwrap_or(Value::Null))
}
pub(super) async fn public(
    State(s): State<Arc<Hotel>>,
    axum::extract::Path(key): axum::extract::Path<String>,
) -> Res<Json<Value>> {
    if key.len() != 64 || !hash(&key) {
        return Err(INVALID);
    }
    let row = s
        .db()
        .await?
        .query_opt("SELECT snapshot FROM legal_issue WHERE digest=$1", &[&key])
        .await?
        .ok_or(Fault(404, "UNKNOWN_TERMS"))?;
    Ok(Json(row.get(0)))
}
async fn accepted(t: &Transaction<'_>, uid: Uuid, issue: &str) -> Res<bool> {
    let stmt = t
        .prepare_cached(
            "SELECT action='accepted' FROM legal_event WHERE account=$1 AND issue=$2 AND purpose='' AND action<>'informed' ORDER BY sequence DESC LIMIT 1",
        )
        .await?;
    Ok(t
        .query_opt(&stmt, &[&uid, &issue])
        .await?
        .is_some_and(|r| r.get(0)))
}
// A successful new confirmation must not revive a session from a withdrawn policy.
pub(super) async fn sequence(t: &Transaction<'_>, uid: Uuid) -> Res<i64> {
    let stmt = t
        .prepare_cached(
            "SELECT sequence FROM legal_event WHERE account=$1 AND issue=(SELECT digest FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1)
      AND purpose='' AND action IN ('accepted','withdrawn') ORDER BY sequence DESC LIMIT 1",
        )
        .await?;
    Ok(t
        .query_opt(&stmt, &[&uid])
        .await?
        .map(|row| row.get(0))
        .unwrap_or(0))
}
pub(super) async fn gate(
    t: &Transaction<'_>,
    uid: Uuid,
    operator: bool,
    envelope: &Value,
    cmd: &str,
) -> Res<bool> {
    let issue_stmt = t
        .prepare_cached(
            "SELECT digest, coalesce(snapshot->'context'->'receivers', '[]'::jsonb),
                    (SELECT gen FROM legal_receiver_epoch WHERE id=1)
             FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1",
        )
        .await?;
    let issue = t.query_opt(&issue_stmt, &[]).await?;
    let setup = match issue.as_ref() {
        Some(row) => {
            let live = live_receivers(t, "hotel", row.get::<_, i64>(2)).await?;
            !receivers_covered(&row.get::<_, Value>(1), &live)
        }
        None => true,
    };
    // A processing restriction leaves only privacy controls and rights tickets.
    if !matches!(
        cmd,
        "legalRead" | "legalWithdraw" | "endCloudLogin" | "legalRights"
    ) {
        let rstmt = t
            .prepare_cached("SELECT 1 FROM legal_restriction WHERE account=$1")
            .await?;
        if t.query_opt(&rstmt, &[&uid]).await?.is_some() {
            return Err(Fault(403, "PROCESSING_LIMITED"));
        }
    }
    if setup && operator && matches!(cmd, "me" | "legalEditor" | "legalDraft" | "legalPublish") {
        return Ok(true);
    }
    let row = issue.ok_or(ABSENT)?;
    let issue: String = row.get(0);
    // Account-bound client backends attach their own push-session ID and
    // acceptance sequence outside application data. Neither comes from a dream.
    if (envelope["pushSession"].is_string() || envelope.get("legalSequence").is_some())
        && !(cmd == "me" && envelope["interactive"] == true)
        && !matches!(cmd, "legalRead" | "endCloudLogin")
        && envelope["legalSequence"].as_i64() != Some(sequence(t, uid).await?)
    {
        return Err(Fault(401, "LEGAL_LOGIN_REQUIRED"));
    }
    if setup
        && !matches!(
            cmd,
            "legalRead" | "legalWithdraw" | "endCloudLogin" | "legalRights"
        )
    {
        return Err(STALE);
    }
    if cmd == "me" && envelope["interactive"] == true {
        let policy = current(t, "hotel").await?;
        let reply = &envelope["data"]["legal"];
        if reply["issue"] != issue
            || reply["accepted"] != policy["agreementDigest"]
            || reply["informed"] != policy["privacyDigest"]
        {
            return Err(STALE);
        }
        if !accepted(t, uid, &issue).await? {
            record(t, uid, &issue, "informed", "").await?;
            record(t, uid, &issue, "accepted", "").await?;
        }
        return Ok(false);
    }
    if matches!(
        cmd,
        "legalRead" | "legalWithdraw" | "endCloudLogin" | "legalRights"
    ) {
        return Ok(false);
    }
    if !accepted(t, uid, &issue).await? {
        return Err(Fault(401, "LEGAL_LOGIN_REQUIRED"));
    }
    Ok(false)
}
pub(super) async fn package(t: &Transaction<'_>, uid: Option<Uuid>, app: Uuid, h: &str) -> Res<()> {
    package_issue(t, uid, app, h).await.map(|_| ())
}

pub(super) async fn package_issue(
    t: &Transaction<'_>,
    uid: Option<Uuid>,
    app: Uuid,
    h: &str,
) -> Res<String> {
    let target = format!("{app}@{h}");
    let stmt = t
        .prepare_cached(
            "SELECT digest, coalesce(snapshot->'context'->'receivers', '[]'::jsonb),
                    (SELECT gen FROM legal_receiver_epoch WHERE id=1)
             FROM legal_issue WHERE scope=$1 ORDER BY revision DESC LIMIT 1",
        )
        .await?;
    let row = t.query_opt(&stmt, &[&target]).await?.ok_or(ABSENT)?;
    let live = live_receivers(t, &target, row.get::<_, i64>(2)).await?;
    if !receivers_covered(&row.get::<_, Value>(1), &live) {
        return Err(STALE);
    }
    if let Some(uid) = uid
        && !accepted(t, uid, &row.get::<_, String>(0)).await?
    {
        return Err(Fault(403, "DREAM_TERMS_REQUIRED"));
    }
    Ok(row.get(0))
}

/// Issued only for a verified download, never a new source of permission.
pub(super) async fn download_agreement(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    digest: &str,
    issue: &str,
) -> Res<Value> {
    let snapshot = current(t, &format!("{app}@{digest}")).await?;
    let state = events(t, uid, issue).await?;
    if snapshot["digest"] != issue || state["accepted"] != true {
        return Err(STALE);
    }
    Ok(json!({"account":uid, "snapshot":snapshot, "state":state}))
}

/// Live legal re-check for multi-phase out-of-transaction execution (e.g. cloud
/// functions and connectors): verifies no processing restriction, live hotel
/// legal coverage + acceptance, and live dream package legal coverage + acceptance.
pub(crate) async fn recheck_execution(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    h: &str,
) -> Res<()> {
    let rstmt = t
        .prepare_cached("SELECT 1 FROM legal_restriction WHERE account=$1")
        .await?;
    if t.query_opt(&rstmt, &[&uid]).await?.is_some() {
        return Err(Fault(403, "PROCESSING_LIMITED"));
    }
    let issue_stmt = t
        .prepare_cached(
            "SELECT digest, coalesce(snapshot->'context'->'receivers', '[]'::jsonb),
                    (SELECT gen FROM legal_receiver_epoch WHERE id=1)
             FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1",
        )
        .await?;
    let row = t.query_opt(&issue_stmt, &[]).await?.ok_or(ABSENT)?;
    let live = live_receivers(t, "hotel", row.get::<_, i64>(2)).await?;
    if !receivers_covered(&row.get::<_, Value>(1), &live) {
        return Err(STALE);
    }
    if !accepted(t, uid, &row.get::<_, String>(0)).await? {
        return Err(Fault(401, "LEGAL_LOGIN_REQUIRED"));
    }
    package(t, Some(uid), app, h).await
}

async fn cancel(t: &Transaction<'_>, uid: Uuid, dream: Option<Uuid>) -> Res<()> {
    if dream.is_none() {
        t.execute(
            "UPDATE cloud_login SET ended=true WHERE actor=$1 AND NOT ended",
            &[&uid],
        )
        .await?;
        t.execute("DELETE FROM push_binding WHERE actor=$1", &[&uid])
            .await?;
    }
    for sql in [
        "DELETE FROM managed_subscription WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM net_lease WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM background_execution WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM cloud_run WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM connector_consent WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM function_grant WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM push_consent WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM device_scope WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM push_setting WHERE actor=$1 AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM push_notice WHERE (actor=$1 OR sender=$1) AND ($2::uuid IS NULL OR dream=$2)",
        "DELETE FROM program_run_grant WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2)",
        "DELETE FROM program_module_grant WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2)",
        "DELETE FROM program_grant WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2)",
        "DELETE FROM grants_v2 WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2)",
        "DELETE FROM upload_consent WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2)",
        "UPDATE attachment SET cancelled=true WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2) AND committed IS NULL AND NOT cancelled",
        "UPDATE activity SET stamp='-infinity' WHERE traveler_id=$1 AND ($2::uuid IS NULL OR dream_id=$2)",
    ] {
        t.execute(sql, &[&uid, &dream]).await?;
    }
    Ok(())
}
