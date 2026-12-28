use super::*;
mod delivery;
mod inspection;
#[path = "peer.rs"]
mod peer;
#[path="edition_watch.rs"]
mod edition_watch;
#[path="protocol_policy.rs"]
mod protocol_policy;
#[path="edition_grants.rs"]
mod edition_grants;
#[path = "legal.rs"]
mod legal;
#[path = "listing.rs"]
mod listing;
#[path = "studio.rs"]
mod studio;
#[path = "studio_data/mod.rs"]
pub(crate) mod studio_data;
use axum::{
    Router,
    extract::State,
    routing::{get, post},
};
use deadpool_postgres::{Manager, Object, Pool, Transaction};
use serde_json::Value;
use std::sync::Arc;
use tokio_postgres::NoTls;
use uuid::Uuid;
fn protocols(earlier: &str) -> Res<Vec<i32>> {
    let mut versions = vec![PROTOCOL, PROTOCOL - 1];
    if !earlier.trim().is_empty() {
        for token in earlier.split(',') {
            let v = token
                .trim()
                .parse::<i32>()
                .ok()
                .filter(|v| (1..PROTOCOL - 1).contains(v) && LIBRARY_PROTOCOLS.contains(v))
                .ok_or(Fault(400, "UNSUPPORTED_PROTOCOL"))?;
            if !versions.contains(&v) {
                versions.push(v)
            }
        }
    }
    versions.sort_unstable_by(|a, b| b.cmp(a));
    Ok(versions)
}
#[path="dream_identity.rs"]
mod dream_identity;
#[path = "enrollment.rs"]
pub(crate) mod enrollment;
struct Hotel {
    enrollment: Option<enrollment::Policy>,
    origins: dream_identity::Origins,
    data_key: Option<[u8; 32]>,
    sync_key: Option<[u8; 32]>,
    visits: visit::Ledger,
    push: Arc<push::Adapters>,
    forge: Option<forge::Forge>,
    sources: builder::Sources,
    protocols: Vec<i32>,
    volume: volume::Volume,
    pool: Pool,
    verify_hint: tokio::sync::mpsc::Sender<Uuid>,
    trusted: Option<Vec<u8>>,
    instance: Uuid,
    keys: [String; 3],
}
impl Hotel {
    async fn db(&self) -> Res<Object> {
        self.pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))
    }
}
const APPS: [&str; 3] = ["traveler", "studio", "admin"];
pub(crate) fn pool() -> Pool {
    let config = required("DATABASE_URL")
        .parse::<tokio_postgres::Config>()
        .expect("DATABASE_URL");
    for host in config.get_hosts() {
        match host {
            tokio_postgres::config::Host::Tcp(s) => {
                assert!(
                    matches!(s.as_str(), "127.0.0.1" | "::1"),
                    "use local PostgreSQL or a private TLS tunnel"
                );
            }
            #[cfg(unix)]
            _ => (),
        }
    }
    let max_size = env::var("HOTEL_DB_POOL_SIZE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(8, 256))
        .unwrap_or(48);
    Pool::builder(Manager::new(config, NoTls))
        .max_size(max_size)
        .build()
        .unwrap()
}
pub async fn start() {
    assert!(env::var_os("BUILDER_PRIVATE_FILE").is_none(),
      "Remove BUILDER_PRIVATE_FILE from the API and configure hotel builder separately");
    let pool=pool();
    let mut db = pool.get().await.expect("PostgreSQL");
    crate::legacy::migrate(&mut db).await.expect("legacy library publication");
    db.batch_execute(include_str!("schema.sql"))
        .await
        .expect("migration");
    db.batch_execute(include_str!("listing.sql"))
        .await
        .expect("listing schema");
    db.batch_execute(include_str!("records/schema.sql"))
        .await
        .expect("managed record migration");
    db.batch_execute(include_str!("control/schema.sql"))
        .await
        .expect("SDK policy scopes");
    db.batch_execute(include_str!("push/schema.sql")).await.expect("notification settings");
    db.batch_execute(include_str!("network/schema.sql")).await.expect("network policy");
    db.batch_execute(include_str!("functions/schema.sql"))
        .await
        .expect("cloud function migration");
    db.batch_execute(include_str!("legal/schema.sql")).await.expect("legal schema");
    db.batch_execute(include_str!("privacy/schema.sql"))
        .await
        .expect("privacy migration");
    db.batch_execute(include_str!("vault/schema.sql"))
        .await
        .expect("encrypted storage migration");
    db.batch_execute(include_str!("recovery/schema.sql"))
        .await
        .expect("recovery migration");
    db.batch_execute(include_str!("studio_data/schema.sql"))
        .await
        .expect("studio data migration");
    db.batch_execute(mls::SCHEMA)
        .await
        .expect("MLS delivery service migration");
    let instance: Uuid = required("HOTEL_ID").parse().expect("HOTEL_ID");
    db.execute(
        "INSERT INTO hotel_instance(id) VALUES ($1) ON CONFLICT DO NOTHING",
        &[&instance],
    )
    .await
    .unwrap();
    assert!(
        db.query_opt(
            "SELECT 1 FROM hotel_instance WHERE id=$1 AND schema_version=1",
            &[&instance]
        )
        .await
        .unwrap()
        .is_some(),
        "instance mismatch"
    );
    let data_key = studio_data::initialize(&db).await.expect("check HOTEL_DATA_KEY");
    let sync_key = mls::configured_sync_key().expect("invalid HOTEL_SYNC_KEY");
    let forge = forge::Forge::configure(&db, instance, false)
        .await
        .expect("invalid private Forgejo configuration");
    drop(db);
    let keys = APPS.map(|app| env::var(format!("KEY_{}", app.to_uppercase())).unwrap_or_default());
    assert!(keys.iter().any(|s| s.len() >= 32));
    for (i, key) in keys.iter().enumerate() {
        assert!(key.is_empty() || (key.len() >= 32 && !keys[..i].contains(key)))
    }
    let trusted = builder::trust();
    let sources = builder::Sources::configure().expect("invalid PUBLIC_GIT_ORIGIN");
    let volume = volume::Volume::configure(instance)
        .await
        .expect("file volume");
    if volume.thresholds().is_some() {
        let mut db=pool.get().await.expect("volume configuration");
        let t=db.transaction().await.expect("volume transaction");
        recovery::refresh(&t,&volume).await.expect("load volume limits");
        t.commit().await.expect("volume transaction");
    }
    let push=Arc::new(push::Adapters::configure());
    push::start(pool.clone(),push.clone());
    // The database is the durable queue. A hint only gives a compatibility
    // caller's first batch a turn ahead of a long-running older checkpoint.
    let (verify_hint, mut hints) = tokio::sync::mpsc::channel(8);
    let state = Arc::new(Hotel {
        enrollment: enrollment::Policy::configured(),
        origins: dream_identity::Origins::load(instance,trusted.as_deref()).expect("invalid HOTEL_IMPORT_ORIGINS"),
        push,
        data_key,
        sync_key,
        visits: visit::Ledger::new(),
        forge,
        sources,
        protocols: protocols(&env::var("HOTEL_EARLIER_PROTOCOLS").unwrap_or_default())
            .expect("invalid protocol setting"),
        volume,
        trusted,
        pool,
        verify_hint,
        instance,
        keys,
    });
    let worker = state.clone();
    tokio::spawn(async move {
        // Short boot grace period so startup logins never contend with checkpoint ticks.
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        loop {
            if tick(&worker).await.is_err() {
                eprintln!("checkpoint unavailable")
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
    let verifier = state.clone();
    tokio::spawn(async move {
        // Wake during the startup grace period for a direct verification.
        // Between hinted batches always give the oldest job a regular turn.
        use std::time::Duration;
        let mut hint = tokio::time::timeout(Duration::from_secs(6), hints.recv())
            .await
            .ok()
            .flatten();
        loop {
            let step = seals::step_verify_job(&verifier.pool, &verifier.volume, hint, 64).await;
            hint = next_verify_hint(step, hint.is_some(), &mut hints).await;
        }
    });
    let router = Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"version":VERSION,"build":BUILD,"channel":CHANNEL})) }),
        )
        .route("/ready", get(ready))
        .route("/legal/{digest}",get(legal::public))
        .route("/v2", post(api))
        .route("/private/forge-ui", get(community_proxy))
        .route("/private/git", post(git_proxy))
        .route("/private/cloud-approval", post(privacy_approval))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);
    serve(router, "127.0.0.1:4920").await;
}

// A finished job does not imply an empty queue. Only park after a database
// check found no runnable or locked work. Never hold a connection here.
async fn next_verify_hint(
    step: Res<seals::StepResult>,
    hinted: bool,
    hints: &mut tokio::sync::mpsc::Receiver<Uuid>,
) -> Option<Uuid> {
    use seals::StepResult;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};
    match step {
        Ok(StepResult::Idle) => {
            return timeout(Duration::from_secs(2), hints.recv())
                .await
                .ok()
                .flatten();
        }
        Ok(StepResult::Done) => {}
        Ok(StepResult::More) => sleep(Duration::from_millis(10)).await,
        Ok(StepResult::Busy) => sleep(Duration::from_millis(50)).await,
        Err(_) => sleep(Duration::from_secs(5)).await,
    }
    if hinted { None } else { hints.try_recv().ok() }
}

#[cfg(test)]
#[tokio::test]
async fn verification_completion_rechecks_the_queue_and_hints_yield_to_older_work() {
    use seals::StepResult;
    let (tx, mut hints) = tokio::sync::mpsc::channel(8);
    // Keep the sender open. Completing an unhinted job with no new messages
    // must recheck the database immediately, even if another job is pending.
    tokio::select! {
        biased;
        next = next_verify_hint(Ok(StepResult::Done), false, &mut hints) => assert_eq!(next, None),
        _ = std::future::ready(()) => panic!("completion parked an active queue"),
    }
    let first = Uuid::new_v4();
    tx.try_send(first).unwrap();
    let wake = next_verify_hint(Ok(StepResult::Idle), false, &mut hints).await;
    assert_eq!(wake, Some(first));
    let second = Uuid::new_v4();
    tx.try_send(second).unwrap();
    let oldest = next_verify_hint(Ok(StepResult::More), true, &mut hints).await;
    assert_eq!(oldest, None);
    let queued = next_verify_hint(Ok(StepResult::More), false, &mut hints).await;
    assert_eq!(queued, Some(second));
    // A renewed hint must still yield a normal batch, even for the same job.
    tx.try_send(second).unwrap();
    let oldest = next_verify_hint(Ok(StepResult::More), true, &mut hints).await;
    assert_eq!(oldest, None);
    let renewed = next_verify_hint(Ok(StepResult::More), false, &mut hints).await;
    assert_eq!(renewed, Some(second));
}

async fn tick(s: &Hotel) -> Res<()> {
    let mut db = s.db().await?;
    let t = db.transaction().await?;
    t.execute("DELETE FROM push_notice WHERE expires<=now() OR epoch<>(SELECT epoch FROM hotel_instance)",&[]).await?;
    t.execute("DELETE FROM push_binding WHERE expires<=now()",&[]).await?;
    t.execute("DELETE FROM push_meter WHERE greatest(stamp,delivery)<=now()-interval '1 hour'",&[]).await?;
    t.execute("DELETE FROM net_lease WHERE expires<=clock_timestamp() OR generation<>(SELECT epoch FROM hotel_instance)", &[]).await?;
    t.execute("DELETE FROM studio_task WHERE expires<=clock_timestamp()", &[]).await?;
    t.execute("DELETE FROM cloud_manage_prompt WHERE expires<=clock_timestamp()", &[]).await?;
    t.execute(
        "UPDATE attachment a SET cancelled=true
         WHERE a.committed IS NULL AND NOT a.cancelled AND a.expires<=now()
           AND NOT EXISTS(SELECT 1 FROM attachment_chunk c WHERE c.file_id=a.id)",
        &[],
    )
    .await?;
    mls::prune(&t).await?;
    history::capture(&t, true).await?;
    t.commit().await?;
    if s.volume.kind() != "offline" {
        let t = db.transaction().await?;
        recovery::refresh(&t, &s.volume).await?;
        recovery::tick(&t, &s.volume).await?;
        t.commit().await?;
        reclamation::drain(&mut db, &s.volume, 8).await?;
    }
    let t = db.transaction().await?;
    seals::enqueue_periodic_if_idle(&t).await?;
    t.commit().await?;
    Ok(())
}
async fn ready(State(s): State<Arc<Hotel>>) -> Res<Json<Value>> {
    let row = s
        .db()
        .await?
        .query_one(
            "SELECT login_modes, login_revision, protocol_rules FROM hotel_instance WHERE id=$1",
            &[&s.instance],
        )
        .await?;
    let protocols = protocol_policy::resolve(&s,row.get(2))?;
    Ok(Json(
        json!({"id":s.instance,"legal":legal::latest(&s).await?,"enrollment":s.enrollment,"sdk":protocols,"protocolVersion":PROTOCOL,"protocols":protocols,"manifestVersion":LIBRARY_MANIFEST,"modes":row.get::<_,Vec<String>>(0),"loginRevision":row.get::<_,i64>(1)}),
    ))
}
pub fn id(v: &Value, k: &str) -> Res<Uuid> {
    let raw = v[k].as_str().ok_or(Fault(400, "INVALID_ID"))?;
    let parsed: Uuid = raw.parse().map_err(|_| Fault(400, "INVALID_ID"))?;
    if parsed.to_string() != raw {
        return Err(Fault(400, "INVALID_ID"));
    }
    Ok(parsed)
}
fn field<'a>(v: &'a Value, k: &str, max: usize) -> Res<&'a str> {
    v[k].as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= max && !s.contains('\0'))
        .ok_or(Fault(400, "INVALID_FIELD"))
}
fn hash(raw: &str) -> bool {
    raw.bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
async fn community_proxy(
    State(s): State<Arc<Hotel>>,
    request: axum::extract::Request,
) -> Res<Response> {
    const DENY:Fault=Fault(403,"COMMUNITY_DENIED");
    let key=&s.keys[1];
    if key.is_empty(){return Err(DENY)}
    let h=request.headers();
    check(h,"x-hotel-key",key)?;
    let header=h.get("x-hotel-community").filter(|v|v.len()<=4096).ok_or(DENY)?;
    let (instance,subject,expires):(Uuid,String,u64)=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header.as_bytes()).map_err(|_|DENY)?).map_err(|_|DENY)?;
    if instance!=s.instance || expires<=now() {return Err(DENY)}
    let gate=forge::active(&s.forge)?.community.clone().ok_or(DENY)?;
    forge::web::open(gate,s.pool.clone(),subject,request).await
}
struct GitCreatorSlot(String);
static GIT_CREATOR_SLOTS: std::sync::OnceLock<Mutex<HashMap<String, usize>>> =
    std::sync::OnceLock::new();
impl Drop for GitCreatorSlot {
    fn drop(&mut self) {
        if let Some(m) = GIT_CREATOR_SLOTS.get()
            && let Ok(mut map) = m.lock()
            && let Some(c) = map.get_mut(&self.0)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.0);
            }
        }
    }
}

async fn git_proxy(
    State(s): State<Arc<Hotel>>,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Res<Response> {
    let key = &s.keys[1];
    if key.is_empty() {return Err(Fault(403,"GIT_DENIED"))}
    check(&headers, "x-hotel-key", key)?;
    let ticket = headers.get("x-hotel-git").filter(|x|x.len()<=8192).ok_or(Fault(403,"GIT_DENIED"))?;
    let ticket:forge::git::Ticket=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(ticket.as_bytes()).map_err(|_|Fault(403,"GIT_DENIED"))?)
        .map_err(|_|Fault(403,"GIT_DENIED"))?;
    if ticket.instance != s.instance {return Err(Fault(403,"GIT_DENIED"))}
    let _creator_slot = {
        let mut map = GIT_CREATOR_SLOTS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap();
        let entry = map.entry(ticket.subject.clone()).or_insert(0);
        if *entry >= 2 {
            return Err(Fault(429, "GIT_LIMIT"));
        }
        *entry += 1;
        GitCreatorSlot(ticket.subject.clone())
    };
    static SLOTS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(4);
    let _slot=SLOTS.try_acquire().map_err(|_|Fault(429,"GIT_LIMIT"))?;
    let forge=forge::active(&s.forge)?;
    let body = axum::body::to_bytes(request.into_body(),forge::git::LIMIT).await.map_err(|_|Fault(413,"GIT_LIMIT"))?;
    forge.git(&s.pool,ticket,body).await
}
async fn privacy_approval(
    State(s): State<Arc<Hotel>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Res<Json<Value>> {
    let signature = headers
        .get(privacy::PRIVATE)
        .and_then(|s| s.to_str().ok())
        .ok_or(Fault(403, "DENIED"))?;
    let mut db = s.db().await?;
    let t = db.transaction().await?;
    let result = privacy::gateway(&t, &body, signature, &s.visits, s.sync_key.as_ref()).await?;
    // The owner of a managed revocation comes from the validated prompt.
    let changed = if body["action"] == "manage_apply" && result["result"]["discardSyncKey"] == true
    {
        Some(
            t.query_one(
                "SELECT actor FROM cloud_manage_prompt WHERE id=$1",
                &[&id(&body, "id")?],
            )
            .await?
            .get::<_, Uuid>(0),
        )
    } else {
        None
    };
    t.commit().await?;
    if let Some(actor) = changed {
        delivery::cancel(Some(actor), None);
    }
    Ok(Json(result))
}
pub(crate) async fn check_upload_context(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    envelope: &Value,
    cmd: &str,
) -> Res<()> {
    legal::gate(t, uid, false, envelope, cmd).await?;
    let package = field(&envelope["data"], "digest", 64)?;
    legal::package(t, Some(uid), app, package).await?;
    if t.query_opt(
        "SELECT 1 FROM edition WHERE dream_id=$1 AND digest=$2 AND NOT revoked
         AND NOT operator_hold AND (until_time IS NULL OR until_time>clock_timestamp()) FOR SHARE",
        &[&app, &package],
    )
    .await?
    .is_none()
    {
        return Err(Fault(403, "DENIED"));
    }
    Ok(())
}

pub(crate) async fn recheck_execution_legal(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    h: &str,
) -> Res<()> {
    legal::recheck_execution(t, uid, app, h).await
}
fn function_permission(manifest: &Value, data: &Value) -> Option<&'static str> {
    let action = manifest["actions"].as_array().and_then(|actions| {
        actions
            .iter()
            .find(|a| a["name"] == data["name"] && a["version"] == data["actionVersion"])
    })?;
    match action["sideEffect"].as_str() {
        Some("payment") => Some("payment"),
        Some("external") => Some("outboundSend"),
        _ => None,
    }
}
fn is_read_only_command(cmd: &str, v: &Value) -> bool {
    let data = &v["data"];
    match cmd {
        "catalog"
        | "capabilities"
        | "permissions"
        | "reviews"
        | "listingDetails"
        | "myReports"
        | "listingReports"
        | "projects"
        | "jobs"
        | "releaseDetails"
        | "points"
        | "checkpointStatus"
        | "verifyPointStatus"
        | "fileStorage"
        | "storageTables"
        | "storage"
        | "sdkPolicy"
        | "functionPolicy"
        | "recordPolicy"
        | "vaultPolicy"
        | "offlinePolicy"
        | "loginPolicy"
        | "protocolPolicy"
        | "editionHistory"
        | "listConnectors"
        | "forgeState"
        | "buildPolicy"
        | "privacyPreferences"
        | "checkPrivacyPrompt"
        | "checkManagePrompt"
        | "mlsFetchCommits"
        | "mlsFetchWelcomes"
        | "mlsGroupStatus"
        | "studioContent"
        | "read"
        | "fileList"
        | "fileRead"
        | "functionAccess" => true,
        "me" => v["interactive"] != true,
        "check" => {
            data["validationOnly"] == true
                && data.get("delegationProbe").is_none()
                && data.get("memberProbe").is_none()
        }
        "records" => data["operation"]["kind"] != "commit"
            && !matches!(
                data["operation"]["kind"].as_str(),
                Some("subscribe" | "poll" | "unsubscribe")
            ),
        "pushInbox" => data["op"] == "wake",
        "network" => data["op"] == "status",
        "notifications" => matches!(data["op"].as_str(), Some("settings" | "status")),
        _ => false,
    }
}

async fn api(
    State(s): State<Arc<Hotel>>,
    headers: HeaderMap,
    Json(v): Json<Value>,
) -> Res<axum::response::Response> {
    let started = tokio::time::Instant::now();
    let product = field(&v, "product", 16)?;
    let key = APPS
        .iter()
        .position(|p| *p == product)
        .map(|i| &s.keys[i])
        .filter(|k| !k.is_empty())
        .ok_or(Fault(403, "DENIED"))?;
    check(&headers, "x-hotel-key", key)?;
    if id(&v, "instance")? != s.instance {
        return Err(Fault(403, "WRONG_INSTANCE"));
    }
    let subject = field(&v, "subject", 512)?;
    let cmd = field(&v, "command", 32)?;
    let data = &v["data"];
    if cmd == "inspect" && matches!(product, "admin" | "studio") {
        return Ok(Json(inspection::review(&s, subject, product, &v).await?).into_response());
    }
    if cmd=="watchEditions" && product=="traveler" {
        return Ok(Json(edition_watch::listen(&s,subject,&v).await?).into_response());
    }
    let public = if product == "studio" && (cmd == "publish" || (cmd=="studioData" && data["op"]=="activate")) {
        s.sources.prepare(&s.pool,subject,cmd,data).await?
    } else { None };
    let preflight = if public.is_some() {
        None
    } else if product == "studio" && cmd=="studioData" && data["op"]=="activate" && let Some(forge)=&s.forge {
        tokio::time::timeout(std::time::Duration::from_secs(12),studio_data::preflight(&s,forge,subject,data))
           .await.map_err(|_| Fault(503,"FORGE_UNAVAILABLE"))??
    } else if product == "studio"
        && matches!(
            cmd,
            "create" | "previewForge" | "askForge" | "queue" | "publish"
        )
        && let Some(forge) = &s.forge
    {
        tokio::time::timeout(
            std::time::Duration::from_secs(12),
            forge.preflight(&s.pool, s.instance, subject, cmd, data),
        )
        .await
        .map_err(|_| Fault(503, "FORGE_UNAVAILABLE"))??
    } else {
        None
    };
    let publication = builder::Publication { forge: preflight, public };
    let preflight = &publication.forge;
    let predecoded = if product == "studio" && cmd == "studioData" {
        studio_data::predecode_import(&s, subject, &v).await?
    } else {
        None
    };
    let predecoded_listing = if product == "studio" && cmd == "saveListing" {
        listing::predecode_save(&s, subject, &v).await?
    } else {
        None
    };
    let mut file_stage = if product == "traveler" {
        files::prestage(&s.pool, &s.volume, subject, cmd, &v).await
    } else {
        files::FileStage::default()
    };
    let read_only = is_read_only_command(cmd, &v);
    let mut db = s.db().await?;
    let t = db.transaction().await?;
    let actor = enrollment::actor(&t, s.enrollment.as_ref(), subject, &v, !read_only).await?;
    let uid: Uuid = actor.get(0);
    let admin: bool = actor.get(2);
    let creator: bool = actor.get(3);
    if (product == "admin" && !admin) || (product == "studio" && !creator) {
        return Err(Fault(403, "WRONG_ROLE"));
    }
    let operator = admin && product == "admin";
    let studio = creator && product == "studio";
    let editing = matches!(
        cmd,
        "setSdkPolicy"
            | "restrictEdition"
            | "setProtocol"
            | "setQuota"
            | "setMembership"
            | "decideAccess"
            | "requestAccess"
            | "setBuildPolicy"
            | "forgeMode"
            | "decideForge"
            | "setOfflinePolicy"
            | "setVaultPolicy"
            | "setRecordPolicy"
            | "setFunctionPolicy"
            | "offerConnector"
            | "reviewConnector"
            | "setServiceKey"
            | "revokeServiceKey"
    );
    let network_save = cmd == "networkSettings" && data["op"] == "save";
    if network_save {
        // Reject invalid roles/versions before asking for the global writer lock.
        // configure repeats all checks with row and revision locks after admission.
        crate::network::admit_save(&t, uid, product, data).await?;
    }
    control::lock(
        &t,
        editing
            || matches!(
                cmd,
                "legalDraft" | "legalPublish" | "legalWithdraw" | "legalRights"
            )
            || cmd == "pushChannel"
            || (network_save && product != "traveler"),
    )
    .await?;
    let setup_only=legal::gate(&t,uid,operator,&v,cmd).await?;
    if matches!(cmd, "favorites" | "review" | "create" | "queue" | "publish") {
        control::allowed(&t, uid, None, cmd).await?;
    }
    if cmd == "me"
        && matches!(product, "traveler" | "studio" | "admin")
        && v["interactive"] == true
        && v["privacySession"].is_object()
    {
        privacy::establish(&t, s.instance, uid, product, &v).await?;
    }
    if v["fromClientProxy"] == true && matches!(cmd, "closeLoginChoice" | "forgetPrivacy") {
        return Err(Fault(403, "HIGHER_PRIVILEGE_REQUIRED"));
    }
    let mut http_status = StatusCode::OK;
    let mut sync_plan: Option<privacy::SyncPullPlan> = None;
    let mut call_plan: Option<functions::CallPlan> = None;
    let mut limited_account = None;
    let mut pending_fetch: Option<files::PendingFetch> = None;
    let mut wake_users: Vec<Uuid> = Vec::new();
    let push_wake_sub = if cmd == "pushInbox" && data["op"] == "wake" && data["waitMs"].is_u64() {
        Some(push::subscribe(uid))
    } else {
        None
    };
    let result=match cmd{
 "backgroundSettings" if product=="traveler"=>crate::background::manage(&t,uid,data).await?,
 "memberSettings" if product=="traveler"=>crate::members::settings(&t,uid,data).await?,
 "endCloudLogin" if matches!(product, "traveler" | "studio" | "admin") =>{
 if product=="traveler" && let Ok(login)=id(&v,"pushSession"){t.execute("DELETE FROM background_execution WHERE actor=$1 AND login=$2",&[&uid,&login]).await?;}
 privacy::end(&t,uid,&v,s.sync_key.as_ref()).await?},
 "devices"|"beginDevice"|"confirmDevice" if product=="traveler" => devices::member(&t,s.instance,uid,cmd,data,v["authenticated"].as_u64()).await?,
 "deviceRecoveries"|"recoverDevice" if operator => devices::operator(&t,s.instance,uid,cmd,data,v["authenticated"].as_u64()).await?,
 "sdkPolicy"|"setSdkPolicy"|"trustReader"|"setQuota"|"setMembership"|"decideAccess"|"requestAccess"=>control::manage(&t,uid,operator,studio,cmd,data).await?,
 "privacyPreferences"|"forgetPrivacy" if product=="traveler"=>privacy::preferences(&t,uid,cmd,data,s.sync_key.as_ref()).await?,
 "checkPrivacyPrompt" if product=="traveler"=>privacy::check_prompt(&t,uid,data).await?,
 "openCloudManage" if matches!(product, "traveler" | "studio" | "admin") => privacy::open_manage(&t, s.instance, uid, product, &v, &s.visits).await?,
 "checkManagePrompt" if matches!(product, "traveler" | "studio" | "admin") => privacy::check_manage(&t, uid, data).await?,
 "pushChannel" if operator=>s.push.configure_channel(&t,data).await?,
 "pushDevice" if product=="traveler"||(operator&&data["op"]=="list")=>s.push.binding(&t,uid,&v).await?,
 "pushInbox" if product=="traveler"=>push::inbox(&t,uid,id(&v,"pushSession")?,data).await?,
 "networkSettings"=>crate::network::configure(&t,uid,product,data).await?,
 "releaseNetwork" if product=="traveler"=>crate::network::release(&t,uid,data).await?,
 "capabilities" if product=="traveler"=>control::capabilities(&t,uid,id(data,"dream")?,protocol_policy::effective(&s,&t).await?.contains(&5).then_some((s.instance,s.trusted.as_deref()))).await?,
 "forgeState" if studio||operator=>{
   let mut out=match &s.forge{
     Some(f)=> f.state(&t,s.instance,if studio{Some(uid)}else{None}).await?,
     None=>json!({"enabled":false,"requests":[]})
   };
   if let Some(site)=&s.sources.extra { out["publicGitOrigin"]=json!(site); }
   out
 },
 "buildPolicy" if studio||operator=>builder::rust::policy(&t,uid,None).await?,
 "setBuildPolicy" if operator=>{
   if v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
   builder::rust::policy(&t,uid,Some(data)).await?
 },
 "forgeMode"|"decideForge" if operator=>{
   let at=v["authenticated"].as_u64().ok_or(Fault(403,"REAUTH_REQUIRED"))?;
   if at>now()+5||now().saturating_sub(at)>120{return Err(Fault(403,"REAUTH_REQUIRED"))}
   forge::active(&s.forge)?.change(&t,s.instance,uid,cmd,data).await?
 },
 "previewForge"|"askForge" if studio=>{
   control::allowed(&t,uid,None,"publish").await?;
   forge::active(&s.forge)?.preview(&t,s.instance,uid,cmd,data,preflight.as_ref().ok_or(Fault(403,"SOURCE_DENIED"))?).await?
 },
 "recordPolicy" if studio||operator=>{
   if !operator && data.get("modes").is_some(){return Err(Fault(403,"DENIED"))}
   records::policy(&t,uid,cmd,data).await?},
 "listConnectors" if operator||studio||product=="traveler"=>functions::directory(&t,(s.instance,uid,product),data).await?,
 "connectorAccess"|"offerConnector"|"reviewConnector"|"setServiceKey"|"revokeServiceKey"|"connectorCharges"=>{
 if !matches!(cmd,"revokeServiceKey"|"connectorCharges")&&!(cmd=="reviewConnector"&&data["decision"]=="revoked")&&!protocol_policy::effective(&s,&t).await?.contains(&5){return Err(Fault(409,"PROTOCOL_INCOMPATIBLE"))}
 if matches!(cmd,"reviewConnector"|"setServiceKey"|"revokeServiceKey")&&v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 functions::manage(&t,(s.instance,uid,product),s.trusted.as_deref(),cmd,data).await?},
 "functionPolicy"|"setFunctionPolicy" if operator=>functions::policy(&t,uid,cmd,data).await?,
 "setRecordPolicy" if operator=>records::policy(&t,uid,cmd,data).await?,
 "vaultPolicy" if operator||studio=>vault_policy(&t).await?,
 "setVaultPolicy" if operator=>{
   if v["authenticated"].as_u64().is_none_or(|at| at>now()+5||at+120<now()){return Err(Fault(403,"REAUTH_REQUIRED"))}
   let guard=&data["policy"];
   let rev=data["revision"].as_i64().ok_or(Fault(400,"INVALID_VAULT_POLICY"))?;
   if device_runtime::vault_rules::Guard::parse(guard).is_none(){return Err(Fault(400,"INVALID_VAULT_POLICY"))}
   let row=t.query_opt("UPDATE hotel_instance SET vault_rule=$1,vault_revision=vault_revision+1 WHERE id=$2 AND vault_revision=$3 RETURNING vault_revision",&[guard,&s.instance,&rev]).await?.ok_or(Fault(409,"STALE_VAULT_POLICY"))?;
   let result=json!({"rule":guard,"revision":row.get::<_,i64>(0)});
   t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",&[&uid,&cmd,&result]).await?;
   result},
 "offlinePolicy" if operator=>{
 let r=t.query_one("SELECT offline_days,offline_revision FROM hotel_instance WHERE id=$1",&[&s.instance]).await?;
 json!({"days":r.get::<_,i32>(0),"revision":r.get::<_,i64>(1)})},
 "setOfflinePolicy" if operator=>{
 let days=data["days"].as_i64().filter(|d|(-1..=3650).contains(d)).ok_or(Fault(400,"OFFLINE_POLICY"))? as i32;
 let rev=data["revision"].as_i64().ok_or(Fault(400,"OFFLINE_POLICY"))?;
 let row=t.query_opt("UPDATE hotel_instance SET offline_days=$2,offline_revision=offline_revision+1 WHERE id=$1 AND offline_revision=$3 RETURNING offline_revision",&[&s.instance,&days,&rev]).await?.ok_or(Fault(409,"STALE_OFFLINE_POLICY"))?;
 let result=json!({"days":days,"revision":row.get::<_,i64>(0)});
 t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",&[&uid,&cmd,&result]).await?;
 result},
 "loginPolicy" if operator=>{
 let row=t.query_one("SELECT login_modes,login_revision FROM hotel_instance WHERE id=$1",&[&s.instance]).await?;
 json!({"modes":row.get::<_,Vec<String>>(0),"revision":row.get::<_,i64>(1)})},
 "setLoginPolicy" if operator=>{
 let at=v["authenticated"].as_u64().ok_or(Fault(403,"REAUTH_REQUIRED"))?;
 if at>now()+5||at+120<now(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 let modes:Vec<String>=serde_json::from_value(data["modes"].clone()).map_err(|_|Fault(400,"LOGIN_POLICY"))?;
 if modes.is_empty()||modes.len()>2||modes.iter().any(|v|!matches!(v.as_str(),"internal"|"external"))||(modes.len()==2&&modes[0]==modes[1]){return Err(Fault(400,"LOGIN_POLICY"))}
 let rev=data["revision"].as_i64().ok_or(Fault(400,"REVISION_REQUIRED"))?;
 let row=t.query_opt("UPDATE hotel_instance SET login_modes=$2,login_revision=login_revision+1 WHERE id=$1 AND login_revision=$3 RETURNING login_revision",&[&s.instance,&modes,&rev]).await?.ok_or(Fault(409,"STALE_LOGIN_POLICY"))?;
 let result=json!({"modes":modes,"revision":row.get::<_,i64>(0)});
 t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,'setLoginPolicy',$2)",&[&uid,&result]).await?;
 result},
 "closeLoginChoice" if data["scope"].as_str().is_some_and(|scope| {
     matches!(scope, "all" | "cloudPrivacy" | "localPrivacy" | "device")
         || visit::is_cloud_capability(scope)
 }) => {
     let scope = data["scope"].as_str().unwrap();
     match scope {
         "all" | "cloudPrivacy" => {
             s.visits.cloud(&v, uid, product, true);
             privacy::rotate_all_sync_keys(&t, s.sync_key.as_ref(), uid, None).await?;
             json!({"cloudPrivacy": false})
         }
         "localPrivacy" | "device" => {
             let cloud_privacy = s.visits.cloud(&v, uid, product, false);
             let mut out = json!({"cloudPrivacy": cloud_privacy, "closed": scope});
             if let Some(op) = v["visit"].as_str()
                 && let Some(st) = s.visits.status(op, uid, product)
                 && let Some(preset) = st.get("preset")
             {
                 out["preset"] = preset.clone();
                 out["cloudAllowed"] = st["cloudAllowed"].clone();
             }
             out
         }
         cap => {
             if let Some(op) = v["visit"].as_str() {
                 s.visits.revoke_one(op, uid, product, cap);
             }
             if cap == "cloudPrivacyRead" {
                 privacy::rotate_all_sync_keys(&t, s.sync_key.as_ref(), uid, None).await?;
             }
             let cloud_privacy = s.visits.cloud(&v, uid, product, false);
             let mut out = json!({"cloudPrivacy": cloud_privacy, "revoked": cap});
             if let Some(op) = v["visit"].as_str()
                 && let Some(st) = s.visits.status(op, uid, product)
                 && let Some(preset) = st.get("preset")
             {
                 out["preset"] = preset.clone();
                 out["cloudAllowed"] = st["cloudAllowed"].clone();
             }
             out
         }
     }
 },
 "me" => {
     let cloud_privacy = s.visits.cloud(&v, uid, product, false);
     let mut login_choices = json!({
         "cloudPrivacy": cloud_privacy,
         "localPrivacy": false,
         "device": false,
         "preset": "personal",
         "cloudAllowed": if cloud_privacy { json!(["cloudPrivacyRead"]) } else { json!([]) },
     });
     let mut visit_active = false;
     let mut visit_enforced = false;
     if let Some(op) = v["visit"].as_str()
         && let Some(st) = s.visits.status(op, uid, product)
     {
         visit_active = true;
         visit_enforced = s.visits.is_enforced(op, uid, product);
         if let Some(preset) = st.get("preset") {
             login_choices["preset"] = preset.clone();
         }
         login_choices["cloudAllowed"] = st["cloudAllowed"].clone();
         if let Some(exp) = st.get("expires") {
             login_choices["expires"] = exp.clone();
         }
     } else if let Some(exp) = v["visitExpires"].as_u64().or_else(|| v["privacySession"]["expires"].as_u64()) {
         login_choices["expires"] = json!(exp);
     }
     let mut me_out = json!({"legalSequence":if !setup_only && v["interactive"]==true {legal::sequence(&t,uid).await?}else{0},"setupOnly":setup_only,"loginChoices":login_choices,"id":uid,"name":actor.get::<_,String>(1),"favorites":actor.get::<_,Vec<Uuid>>(5),"revision":actor.get::<_,i64>(4),"product":product,"instance":s.instance,"version":VERSION,"channel":CHANNEL});
     if v["interactive"] == true {
         if visit_active {
             me_out["visitActive"] = json!(true);
         }
         if visit_enforced {
             me_out["visitEnforced"] = json!(true);
         }
         if s.visits.is_configured() {
             me_out["visitConfigured"] = json!(true);
         }
     }
     me_out
 },
 "legalRights"=>legal::rights::handle(&t,uid,operator,data,v["authenticated"].as_u64(),&mut limited_account).await?,
 "legalEditor"|"legalDraft"|"legalPublish"|"legalRead"|"legalAccept"|"legalChoice"|"legalWithdraw"=>{
   let out = legal::command(&s,&t,uid,operator,studio,cmd,data).await?;
   if cmd == "legalWithdraw" {
     let dream_scope = data["dream"].as_str().and_then(|raw| Uuid::parse_str(raw).ok());
     privacy::rotate_all_sync_keys(&t, s.sync_key.as_ref(), uid, dream_scope).await?;
   }
   out
 },
 "listingDetails"=>listing::details(&t,uid,false,data).await?,
 "editListing" if studio=>listing::details(&t,uid,true,data).await?,
 "saveListing" if studio=>{
   control::allowed(&t,uid,None,"publish").await?;
   listing::save(&t,uid,data,predecoded_listing).await?
 },
 "report" if studio||product=="traveler"=>listing::report(&t,uid,data,studio).await?,
 "myReports"=>listing::queue(&t,uid,false).await?,
 "listingReports" if operator=>listing::queue(&t,uid,true).await?,
 "moderateListing" if operator=>listing::decide(&t,uid,data).await?,
 "catalog"=>{
 let items=t.query("SELECT jsonb_build_object('detailsAvailable',true,'group',l.category_group,'icon',l.icon,'id',d.id,'title',title,'summary',about,'category',category,'slug',slug,'recommended',recommended,'published',published,'version',e.version,'digest',current_digest,'protocols',$1::int[],'protocolHeld',coalesce(((SELECT protocol_rules FROM hotel_instance)->(e.sdk::text)->>'held')::boolean,false),'manifest',jsonb_strip_nulls(jsonb_build_object('format',e.manifest->>'format','sdk',e.sdk,'protocolVersion',e.sdk,'manifestVersion',$2::int,'sdkVersion',e.manifest->>'sdkVersion','requirements',e.manifest->'requirements',
 'secure',jsonb_path_exists(e.manifest,'$.layers.*.secure[*]'),
 'managedRecords',jsonb_path_exists(e.manifest,'$.resources[*] ? (@.access == \"owner\").schema') OR jsonb_path_exists(e.manifest,'$.resources[*] ? (@.access == \"owner\" && @.kind == \"database\" && @.location == \"cloud\" && @.encrypted == true)'),
 'localObjects',jsonb_path_exists(e.manifest,'$.resources[*] ? (@.location == \"local\" && @.access == \"owner\")'),
 'localModule',jsonb_path_exists(e.manifest,'$.layers.* ? (@.role == \"local\")'),
 'passwordWrapped',jsonb_path_exists(e.manifest,'$.resources[*] ? (@.encryption == \"server_password_wrapped\")'),
 'playsAudio',jsonb_path_exists(e.manifest,'$.actions[*] ? (@.permission == \"media.control\")'))),'rating',(SELECT round(avg(score),1) FROM review WHERE dream_id=d.id AND NOT hidden),'uses',(SELECT count(*) FROM activity WHERE dream_id=d.id),'online',(SELECT count(*) FROM activity WHERE dream_id=d.id AND stamp>now()-interval '90 seconds')) FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest LEFT JOIN listing_details l ON l.dream=d.id WHERE NOT revoked AND NOT d.unlisted ORDER BY published DESC,id LIMIT 500",&[&protocol_policy::effective(&s,&t).await?,&LIBRARY_MANIFEST]).await?;
 list(items)},
 "favorites" if product=="traveler"=>{
 let ids:Vec<Uuid>=serde_json::from_value(data["ids"].clone()).map_err(|_|Fault(400,"INVALID_ID"))?;
 if ids.len()>500||data["revision"].as_i64()!=Some(actor.get(4)){return Err(Fault(409,"WRITE_CONFLICT"))}
 let count:i64=t.query_one("SELECT count(*) FROM dream WHERE id=ANY($1) AND current_digest IS NOT NULL",&[&ids]).await?.get(0);
 if count as usize!=ids.len(){return Err(Fault(400,"INVALID_LIST"))}
 t.execute("UPDATE traveler SET favorites=$2,revision=revision+1 WHERE id=$1",&[&uid,&ids]).await?;
 json!({"revision":actor.get::<_,i64>(4)+1})},
 "review"|"deleteReview" if product=="traveler"=>listing::review(&t,uid,cmd=="deleteReview",data).await?,
 "reviews"=>listing::reviews(&t,uid,data).await?,
 "originReceipt"|"importOrigin"|"renameDream" if studio=>dream_identity::manage(&s,&t,uid,cmd,data).await?,
 "projects" if studio=>list(t.query("SELECT to_jsonb(d)-'builder_lock' FROM dream d WHERE owner_id=$1 ORDER BY created DESC LIMIT 500",&[&uid]).await?),
 "create" if studio=>{
 let slug=field(data,"slug",50)?;let raw=field(data,"source",512)?;
 let repo=if raw.starts_with("forgejo:"){
   forge::active(&s.forge)?;
   preflight.as_ref().filter(|e|e.view.owner==uid).map(|e|e.view.source.as_str()).ok_or(Fault(403,"SOURCE_DENIED"))?
 }else{s.sources.validate(raw)?;raw};
 if !slug.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||c==b'-'){return Err(Fault(400,"INVALID_SOURCE"))}
 let owned:i64=t.query_one("SELECT count(*) FROM dream WHERE owner_id=$1",&[&uid]).await?.get(0);
 if owned>=200{return Err(Fault(429,"DREAM_LIMIT"))}
 let row=t.query_one("INSERT INTO dream(owner_id,slug,title,about,category,source) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",&[&uid,&slug,&field(data,"title",90)?,&field(data,"summary",500)?,&field(data,"category",48)?,&repo]).await?;
 json!({"id":row.get::<_,Uuid>(0)})},
 "queue" if studio=>{
 let revision=field(data,"revision",64)?;
 if !matches!(revision.len(),40|64)||!hash(revision){return Err(Fault(400,"INVALID_COMMIT"))}
 if t.query_one("SELECT count(*) FROM build_job j JOIN dream d ON d.id=j.dream_id WHERE d.owner_id=$1 AND j.status IN ('queued','building')",&[&uid]).await?.get::<_,i64>(0)>=10{return Err(Fault(429,"QUEUE_LIMIT"))}
 let dream=id(data,"dream")?;
 let owner=t.query_opt("SELECT source,origin FROM dream WHERE id=$1 AND owner_id=$2 FOR SHARE",&[&dream,&uid]).await?.ok_or(Fault(403,"DENIED"))?;
 let source:String=owner.get(0);
 dream_identity::check(&s,&t,uid,dream,owner.get(1),Some(revision),None).await?;
 let guard=if source.starts_with("forgejo:"){
   let entry=preflight.as_ref().filter(|e|e.view.source==source).ok_or(Fault(403,"FORGE_DISABLED"))?;
   Some(json!(forge::active(&s.forge)?.authorize(&t,s.instance,dream,uid,entry).await?))
 }else{None};
 builder::enqueue(&t,s.instance,uid,dream,&source,revision,guard).await?},
 "cancelBuild" if studio=>builder::cancel(&t,uid,id(data,"dream")?,id(data,"id")?,id(data,"runId")?).await?,
 "jobs" if studio=>studio::jobs(&t,uid,data).await?,
 "releaseDetails" if studio=>studio::details(&s,&t,uid,data).await?,
 "withdraw" if studio=>{
    control::allowed(&t,uid,None,"publish").await?;
    studio::withdraw(&t,uid,data).await?
 },
 "studioData" if studio=>{
   if data["op"] == "activate" {
     s.visits.require_permission(&v, uid, "studio", "studioPublish", true)?;
   }
   studio_data::execute(&s,&t,uid,data,v["authenticated"].as_u64(),&publication,predecoded).await?
 },
 "publish" if studio=>{
   s.visits.require_permission(&v, uid, "studio", "studioPublish", true)?;
   publish_build(&s,&t,uid,data,&publication,false).await?
 },
 "protocolPolicy"|"previewProtocol"|"setProtocol" if operator=>protocol_policy::manage(&s,&t,uid,cmd,&v).await?,
 "editionHistory"|"restrictEdition" if operator=>edition_watch::manage(&t,uid,cmd,data).await?,
 "recommend" if operator=>{let count=t.execute("UPDATE dream SET recommended=$2 WHERE id=$1 AND current_digest IS NOT NULL",&[&id(data,"dream")?,&data["enabled"].as_bool().ok_or(Fault(400,"INVALID_FIELD"))?]).await?;json!({"changed":count})},
 "reviewCleanup"|"cleanStorage" if operator=>{
 if cmd=="cleanStorage"&&v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 reclamation::plan(&t,&s.volume,uid,cmd,data).await?},
 "storageTables" if operator=>files::table_sizes(&t).await?,
 "fileStorage" if operator=>{
 recovery::refresh(&t,&s.volume).await?;
 recovery::report(&t,&s.volume,data).await?},
 "setStorageThresholds" if operator=>{
 if v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 recovery::configure(&t,&s.volume,uid,data).await?},
 "purgePreview"|"resumeCleanup" if operator=>{
 if v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 recovery::purge(&t,&s.volume,uid,cmd).await?},
 "storage" if operator=>list(t.query("SELECT jsonb_build_object('traveler',traveler_id,'dream',dream_id,'bytes',sum(octet_length(payload)),'changes',count(*)) FROM journal LEFT JOIN record_blob USING(digest) GROUP BY traveler_id,dream_id ORDER BY sum(octet_length(payload)) DESC NULLS LAST LIMIT 500",&[]).await?),
 "checkpoint" if operator=>{
 let detail=json!({"point":history::capture(&t,false).await?});
 t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,'checkpoint',$2)",&[&uid,&detail]).await?;
 detail},
 "checkpointStatus" if operator=>seals::status(&t).await?,
 "setPointLock" if operator=>{
 if v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 seals::lock_point(&t,uid,data).await?},
 "verifyPoint"|"startVerifyPoint" if operator=>seals::start_verify_job(&t,Some(uid),id(data,"point")?).await?,
 "verifyPointStatus" if operator=>seals::job_status(&t,id(data,"jobId")?).await?,
 "cancelVerifyPoint" if operator=>seals::cancel_job(&t,uid,id(data,"jobId")?).await?,
 "points" if operator||studio=>recovery::points(&t,uid,operator,data).await?,
 "recoveryDelegates"|"setRecoveryDelegate"|"recoverableDreams" if studio=>{
 if cmd=="setRecoveryDelegate"&&v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 recovery::delegate(&t,uid,cmd,data).await?},
 "restore" if operator||studio=>{
 if v["authenticated"].as_u64().filter(|&a|a<=now()&&now()-a<=120).is_none(){return Err(Fault(403,"REAUTH_REQUIRED"))}
 history::restore(&s.volume,&t,uid,operator,cmd,data).await?},
 "consentUpload" if product=="traveler"=>{
 let app=id(data,"dream")?;
 control::allowed(&t,uid,Some(app),"fileUpload").await?;
 files::consent(&t,uid,app,&v).await?;
 json!({"saved":true})},
 "allowProgram" if product=="traveler"=>{
 let app=id(data,"dream")?;
 let hash=field(data,"digest",64)?;
 let row=t.query_opt("SELECT e.revoked,e.sdk,(SELECT protocol_rules FROM hotel_instance) FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest WHERE d.id=$1 AND d.current_digest=$2 FOR SHARE OF e,d",&[&app,&hash]).await?.ok_or(Fault(409,"UNKNOWN_PACKAGE"))?;
 if row.get::<_,bool>(0){return Err(Fault(409,"VERSION_REVOKED"))}
 if row.get::<_,i32>(1)!=5{return Err(Fault(409,"PROTOCOL_INCOMPATIBLE"))}
 protocol_policy::check(&s,row.get(2),5)?;
 let package=builder::verify(&t,s.trusted.as_deref(),s.instance,app,hash).await?;
 legal::package(&t,Some(uid),app,hash).await?;
 let required=program::features(&package);
 if data["allow"]!=json!(required){return Err(Fault(409,"PERMISSION_CHANGED"))}
 if let Some(review)=data.get("review"){
    let existing:Vec<String>=t.query("SELECT cap FROM current_dream_grant WHERE traveler_id=$1 AND dream_id=$2",&[&uid,&app]).await?.into_iter().map(|r|r.get(0)).collect();
    let missing:Vec<_>=required.iter().filter(|c|!existing.iter().any(|v|v==**c)).collect();
    if !existing.iter().any(|s|s=="open") || missing.is_empty() || *review!=json!(missing) {return Err(Fault(409,"PERMISSION_CHANGED"))}
 }
 control::allowed(&t,uid,Some(app),"open").await?;
 for cap in required{
 control::allowed(&t,uid,Some(app),cap).await?;
 t.execute("INSERT INTO program_grant(traveler_id,dream_id,package,cap) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",&[&uid,&app,&hash,&cap]).await?;
 }
 t.execute("INSERT INTO grants_v2 VALUES($1,$2,'open') ON CONFLICT DO NOTHING",&[&uid,&app]).await?;
 json!({"granted":true})},
 "grant"|"revoke" if product=="traveler"=>{
 let app=id(data,"dream")?;let cap=field(data,"cap",32)?;
 let package_cap=matches!(cap,"localCompute"|"localState"|"mediaPlayback");
 // Package-specific capabilities can only be granted by allowProgram for a verified digest.
 if !(matches!(cap,"open"|"read"|"write"|"fileUpload"|"fileDelete") || cmd=="revoke" && package_cap){return Err(Fault(403,"CAPABILITY_UNAVAILABLE"))}
 if cmd=="revoke"{t.query_one("SELECT id FROM dream WHERE id=$1 FOR UPDATE",&[&app]).await?;
 if matches!(cap,"open"|"localCompute"|"localState"|"mediaPlayback"|"read"|"write"){
   t.execute("DELETE FROM background_execution WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;
   t.execute("UPDATE background_choice SET revision=gen_random_uuid() WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;
 }}
 if cmd=="grant"{
 let package:String=t.query_opt("SELECT current_digest FROM dream WHERE id=$1 AND current_digest IS NOT NULL",&[&app]).await?.ok_or(Fault(409,"UNKNOWN_PACKAGE"))?.get(0);
 legal::package(&t,Some(uid),app,&package).await?;
 control::allowed(&t,uid,Some(app),cap).await?;t.execute("INSERT INTO grants_v2 SELECT $1,id,$3 FROM dream WHERE id=$2 AND current_digest IS NOT NULL ON CONFLICT DO NOTHING",&[&uid,&app,&cap]).await?;}else{if matches!(cap,"open"|"fileUpload"){
 if cap=="open"{t.execute("DELETE FROM net_lease WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;}
 t.execute("DELETE FROM upload_consent WHERE traveler_id=$1 AND dream_id=$2",&[&uid,&app]).await?;
 t.execute("UPDATE attachment SET cancelled=true WHERE traveler_id=$1 AND dream_id=$2 AND committed IS NULL AND NOT cancelled",&[&uid,&app]).await?;
 }
 if package_cap || matches!(cap,"open"|"read"|"write"){
 t.execute("DELETE FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND (cap=$3 OR $3='open')",&[&uid,&app,&cap]).await?;
 }
 if matches!(cap,"open"|"read"|"write"){
 t.execute("DELETE FROM cloud_run WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;
 t.execute("DELETE FROM connector_consent WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;
 t.execute("DELETE FROM function_grant WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;
 t.execute("DELETE FROM managed_subscription WHERE actor=$1 AND dream=$2",&[&uid,&app]).await?;
 }
 if matches!(cap,"open"|"read"){
 privacy::rotate_all_sync_keys(&t, s.sync_key.as_ref(), uid, Some(app)).await?;
 }
 if cap=="open"{
 crate::members::leave(&t,uid,app).await?;
 push::forget(&t,uid,app).await?;
 secure::forget(&t,uid,app).await?;}
 t.execute("DELETE FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND (cap=$3 OR $3='open')",&[&uid,&app,&cap]).await?;}
 json!({"saved":true})},
 cmd if product=="traveler" && mls::is_mls_command(cmd) => {
    let (status, payload) = run_mls(&s, &t, uid, cmd, &v).await?;
    http_status = status;
    payload
 },
 "backgroundRun"|"notifications"|"network"|"studioContent"|"sealed"|"fileBegin"|"filePart"|"fileCommit"|"fileAbort"|"fileList"|"fileRead"|"fileDelete"|"open"|"read"|"write"|"delete"|"check"|"records"|"functionAccess"|"allowFunction"|"callFunction"|"startPrivacyRun"|"endPrivacyRun"|"privacyRead"|"cancelPrivacy"|"syncPull" if product=="traveler"=>match run_with_sync(&s,&t,uid,cmd,&v,&mut sync_plan,&mut call_plan,&mut file_stage,&mut pending_fetch,&mut wake_users).await {
    Ok(result)=>result,
    Err(fault) if peer::refusal(cmd,data,&fault)=>{
        t.rollback().await?;
        peer::log_refusal(&db,uid,cmd,&fault).await?;
        return Err(fault);
    }
    Err(fault)=>return Err(fault)
 },
 "permissions" if product=="traveler"=>list(t.query("SELECT to_jsonb(cap) FROM current_dream_grant WHERE traveler_id=$1 AND dream_id=$2",&[&uid,&id(data,"dream")?]).await?),
 "close" if product=="traveler"=>{
 let dream = id(data, "dream")?;
 if let Some(operation)=v["privacySession"]["operation"].as_str(){
   let deleted = t.execute("DELETE FROM cloud_run WHERE actor=$1 AND dream=$2 AND operation=$3",&[&uid,&dream,&operation]).await?;
   if deleted > 0 {
     privacy::rotate_all_sync_keys(&t, s.sync_key.as_ref(), uid, Some(dream)).await?;
   }
 }
 t.execute("UPDATE activity SET stamp='-infinity' WHERE traveler_id=$1 AND dream_id=$2",&[&uid,&dream]).await?;json!({"closed":true})},
 _=>return Err(Fault(403,"DENIED"))
 };
    if matches!(
        cmd,
        "create"
            | "queue"
            | "cancelBuild"
            | "publish"
            | "withdraw"
            | "recommend"
            | "saveListing"
            | "pushChannel"
            | "deleteReview"
            | "report"
            | "checkpoint"
            | "grant"
            | "revoke"
            | "allowProgram"
    ) {
        let info = json!({"dream":data["dream"].as_str().and_then(|v|v.parse::<Uuid>().ok()),"action":cmd});
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
            &[&uid, &cmd, &info],
        )
        .await?;
    }
    let delivery = if sync_plan.is_some() || pending_fetch.is_some() {
        Some(delivery::Pending::new(uid, id(data, "dream")?))
    } else {
        None
    };
    t.commit().await?;
    if let Some(account) = limited_account {
        delivery::cancel(Some(account), None);
    }
    delivery::committed(cmd, data, uid);
    if (network_save && product != "traveler")
        || matches!(
            cmd,
            "pushChannel" | "reviewConnector" | "legalPublish" | "publish"
        )
    {
        legal::invalidate_receivers();
    }
    if !wake_users.is_empty() {
        for target_uid in wake_users {
            push::wake_user(target_uid);
        }
    }
    if (cmd == "pushDevice" && data["op"] == "forget")
        || (cmd == "revoke" && data["cap"] == "open")
        || cmd == "legalWithdraw"
    {
        push::wake_user(uid);
    } else if cmd == "pushChannel" {
        push::wake_all();
    }
    if let Some(mut rx) = push_wake_sub {
        if result["pending"] == true {
            return Ok((http_status, Json(result)).into_response());
        }
        drop(db);
        let wait_ms = data["waitMs"].as_u64().unwrap_or(15_000).clamp(100, 18_000);
        if tokio::time::timeout(std::time::Duration::from_millis(wait_ms), rx.changed())
            .await
            .is_ok_and(|r| r.is_ok())
        {
            let mut db2 = s.db().await?;
            let t2 = db2.transaction().await?;
            let refreshed = push::inbox(&t2, uid, id(&v, "pushSession")?, data).await?;
            t2.commit().await?;
            return Ok(Json(refreshed).into_response());
        }
        return Ok(Json(result).into_response());
    }
    if let Some(delivery) = delivery {
        drop(db);
        let value = match (sync_plan, pending_fetch) {
            (Some(plan), None) => privacy::sync_pull_finish(plan, &s.volume).await?,
            (None, Some(fetch)) => files::complete_fetch(&s.pool, &s.volume, fetch).await?,
            _ => return Err(Fault(500, "INVALID_READ_PLAN")),
        };
        return delivery.deliver(Json(value).into_response());
    }
    if matches!(cmd,"publish"|"withdraw"|"restrictEdition"|"setProtocol"|"revoke"|"restore"|"setSdkPolicy"|"setMembership") {
        let dream_scope = if matches!(cmd, "publish" | "withdraw" | "restrictEdition" | "revoke") {
            data["dream"].as_str().and_then(|raw| Uuid::parse_str(raw).ok())
        } else {
            None
        };
        edition_watch::changed(dream_scope);
    }
    if let Some(plan) = call_plan {
        drop(db);
        return Ok(Json(
            functions::complete_call(
                &s.pool,
                (s.instance, uid, s.trusted.as_deref()),
                data,
                plan,
            )
            .await?,
        )
        .into_response());
    }
    if cmd == "setStorageThresholds" {
        let committed = db.transaction().await?;
        recovery::refresh(&committed,&s.volume).await?;
        committed.commit().await?;
    }
    if cmd == "cleanStorage" {
        let mut result = result;
        // Retire only after committing the metadata fence, even on cancellation.
        result["worker"] = match reclamation::drain(&mut db, &s.volume, 8).await {
            Ok(value) => value,
            Err(_) => json!({"pending":true}),
        };
        return Ok(Json(result).into_response());
    }
    if cmd == "verifyPoint" && result["pending"] == true {
        // Do not pin a request connection or run a competing repair in the HTTP task.
        drop(db);
        let job_id = id(&result, "jobId")?;
        // A full hint channel must not delay or discard an already committed job.
        let hint = || {
            let _ = s.verify_hint.try_send(job_id);
        };
        hint();
        let status = seals::wait_for_job(&s.pool, job_id, result, started, hint).await?;
        return Ok(Json(status).into_response());
    }
    Ok((http_status, Json(result)).into_response())
}
async fn publish_build(s:&Hotel,t:&Transaction<'_>,uid:Uuid,data:&Value,publication:&builder::Publication,joint:bool)->Res<Value>{
 let dream=id(data,"dream")?;
 let h=field(data,"digest",64)?;
 let target=t.query_opt("SELECT current_digest,source,origin FROM dream WHERE id=$1 AND (owner_id=$2 OR $3) FOR UPDATE",&[&dream,&uid,&joint]).await?.ok_or(Fault(403,"DENIED"))?;
 let old:Option<String>=target.get(0);
 let source:String=target.get(1);
 if old.as_deref()!=data["base"].as_str(){return Err(Fault(409,"WRITE_CONFLICT"))}
 let verified=t.query_opt("SELECT e.sdk,(SELECT protocol_rules FROM hotel_instance) FROM edition e JOIN build_job b USING(dream_id,digest,revision) WHERE dream_id=$1 AND digest=$2 AND NOT revoked AND NOT operator_hold AND status='verified'",&[&dream,&h]).await?.ok_or(Fault(409,"BUILD_REQUIRED"))?;
 protocol_policy::check(s,verified.get(1),verified.get(0))?;
 let manifest=builder::verify(t,s.trusted.as_deref(),s.instance,dream,h).await?;
 builder::rust::publication(t,dream,h,&manifest).await?;
 legal::package(t,None,dream,h).await?;
 dream_identity::check(s,t,uid,dream,target.get(2),None,Some(h)).await?;
 if !joint && manifest["dataMigrations"].as_array().is_some_and(|items| !items.is_empty()){
    let current=studio_data::current_schema(t,dream).await?;
    if !studio_data::compatible(&manifest,current){return Err(studio_data::INCOMPATIBLE)}
 }
 if manifest["sdk"]==5 && protected_resources(&manifest).next().is_some() {
     let policy=vault_policy(t).await?;
     use device_runtime::vault_rules::Guard;
     let base=Guard::parse(&policy["rule"]).ok_or(Fault(403,"VAULT_UNAVAILABLE"))?;
     for rule in protected_resources(&manifest) {
         let requested=Guard::parse(rule).ok_or(Fault(400,"INVALID_VAULT_POLICY"))?;
         if base==Guard::Each && requested!=Guard::Each{return Err(Fault(409,"VAULT_VERIFY_EACH_REQUIRED"))}
     }
 }
 if manifest["sdk"]==5 {privacy::publish(t,dream,uid,&manifest,data).await?; records::publish(t,dream,&manifest).await?;}
 if old.as_deref()==Some(h){return Err(Fault(409,"ALREADY_CURRENT"))}
 let until=match data["policy"].as_str(){Some("compatible")=>None,Some("deadline")=>Some(data["until"].as_i64().filter(|n|*n>now() as i64&&*n<4102444800).ok_or(Fault(400,"DEADLINE"))?),Some("force"|"revoke")=>Some(now()as i64),_=>return Err(Fault(400,"POLICY"))};
 t.execute("UPDATE edition SET until_time=to_timestamp($3::bigint::double precision),revoked=revoked OR $4 WHERE dream_id=$1 AND digest=$2",&[&dream,&old,&until,&(data["policy"]=="revoke")]).await?;
 if let Some(deadline)=until{
    t.execute("UPDATE edition SET until_time=to_timestamp($3::bigint::double precision) WHERE dream_id=$1 AND digest<>$2 AND
          (until_time IS NULL OR until_time>to_timestamp($3::bigint::double precision))
          AND EXISTS (SELECT 1 FROM build_job b WHERE b.dream_id=edition.dream_id AND b.digest=edition.digest AND b.published)",&[&dream,&h,&deadline]).await?;
 }
 t.execute("UPDATE edition SET until_time=NULL WHERE dream_id=$1 AND digest=$2",&[&dream,&h]).await?;
 if source.starts_with("forgejo:"){
   let entry=publication.forge.as_ref().filter(|e|e.view.source==source).ok_or(Fault(403,"FORGE_DISABLED"))?;
   forge::active(&s.forge)?.publish(t,s.instance,uid,dream,h,entry).await?;
 } else {
   publication.public.as_ref().ok_or(Fault(409,"SOURCE_RECHECK_REQUIRED"))?
       .confirm(t,dream,&source,h).await?;
 }
 t.execute("UPDATE build_job SET published=true WHERE dream_id=$1 AND digest=$2 AND status='verified'",&[&dream,&h]).await?;
 edition_grants::transfer(s,t,dream,old.as_deref(),h,&manifest).await?;
 t.execute("UPDATE dream SET current_digest=$2,published=now() WHERE id=$1",&[&dream,&h]).await?;
 privacy::retire(t,dream,h,&manifest).await?;
 Ok(json!({"digest":h}))
}

fn list(rows: Vec<tokio_postgres::Row>) -> Value {
    Value::Array(rows.into_iter().map(|r| r.get(0)).collect())
}
async fn vault_policy(t:&Transaction<'_>)->Res<Value>{
    let row=t.query_one("SELECT vault_rule,vault_revision FROM hotel_instance",&[]).await?;
    Ok(json!({"rule":row.get::<_,Value>(0),"revision":row.get::<_,i64>(1)}))
}
fn protected_resources(m:&Value)->impl Iterator<Item=&Value>{
    m["resources"].as_array().into_iter().flatten().filter_map(|r|r.get("verification"))
}
async fn run_mls(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    cmd: &str,
    envelope: &Value,
) -> Res<(StatusCode, Value)> {
    let pure_read = is_read_only_command(cmd, envelope);
    let data = &envelope["data"];
    let app = id(data, "dream")?;
    let h = field(data, "digest", 64)?;
    let pkg_sql = if pure_read {
        "SELECT e.version,e.sdk,e.revoked,e.operator_hold,d.current_digest,
             (SELECT epoch FROM hotel_instance),e.until_time<=clock_timestamp(),
             b.published AND b.status='verified',(SELECT protocol_rules FROM hotel_instance)
             FROM edition e JOIN dream d ON d.id=e.dream_id
             JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             WHERE e.dream_id=$1 AND e.digest=$2"
    } else {
        "SELECT e.version,e.sdk,e.revoked,e.operator_hold,d.current_digest,
             (SELECT epoch FROM hotel_instance),e.until_time<=clock_timestamp(),
             b.published AND b.status='verified',(SELECT protocol_rules FROM hotel_instance)
             FROM edition e JOIN dream d ON d.id=e.dream_id
             JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             WHERE e.dream_id=$1 AND e.digest=$2 FOR SHARE OF d,e"
    };
    let pkg_stmt = t.prepare_cached(pkg_sql).await?;
    let row = t
        .query_opt(&pkg_stmt, &[&app, &h])
        .await?
        .ok_or(Fault(409, "UPDATE_REQUIRED"))?;
    let protocol: i32 = row.get(1);
    if protocol != 5 {
        return Err(Fault(403, "UNDECLARED_OPERATION"));
    }
    if row.get::<_, bool>(2)
        || row.get::<_, Option<bool>>(6) == Some(true)
        || row.get::<_, Option<bool>>(7) != Some(true)
    {
        return Err(Fault(409, "VERSION_REVOKED"));
    }
    if row.get::<_, Option<bool>>(3) == Some(true) {
        return Err(Fault(409, "UPDATE_REQUIRED"));
    }
    if data.get("hostSdkVersion").is_none()
        || data.get("protocolVersion").is_none()
        || data.get("manifestVersion").is_none()
    {
        return Err(Fault(400, "MISSING_RUNTIME_CONTEXT"));
    }
    protocol_policy::check(s, row.get(8), protocol)?;
    if data["protocolVersion"] != protocol {
        return Err(Fault(409, "PROTOCOL_INCOMPATIBLE"));
    }
    if data["manifestVersion"] != LIBRARY_MANIFEST {
        return Err(Fault(409, "MANIFEST_INCOMPATIBLE"));
    }
    if data["version"] != row.get::<_, String>(0) || data["sdk"] != protocol {
        return Err(Fault(409, "SDK_INCOMPATIBLE"));
    }
    legal::package(t, Some(uid), app, h).await?;
    let manifest = builder::verify(t, s.trusted.as_deref(), s.instance, app, h).await?;
    let epoch: i64 = row.get(5);
    if data["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    let open_stmt = t
        .prepare_cached(if pure_read {
            "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open'"
        } else {
            "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open' FOR SHARE"
        })
        .await?;
    let open = t.query_opt(&open_stmt, &[&uid, &app]).await?.is_some();
    if !open {
        return Err(Fault(403, "DENIED"));
    }
    let feats = program::features(&manifest);
    let mut caps: Vec<&str> = Vec::with_capacity(feats.len() + 3);
    caps.push("open");
    caps.push("e2eeRead");
    caps.push("e2eeSend");
    for &c in &feats {
        if !caps.contains(&c) {
            caps.push(c);
        }
    }
    let verdicts = control::check_many_verdicts(t, uid, Some(app), &caps).await?;
    if let Some(reason) = verdicts.get("open").copied().flatten() {
        return Err(Fault(403, reason));
    }
    for &cap in &feats {
        if let Some(reason) = verdicts.get(cap).copied().flatten() {
            return Err(Fault(403, reason));
        }
    }
    if !feats.is_empty() {
        let feat_list: Vec<String> = feats.iter().map(|c| (*c).to_owned()).collect();
        let pg_stmt = t
            .prepare_cached(
                "SELECT count(*) FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=ANY($4)",
            )
            .await?;
        let granted: i64 = t
            .query_one(&pg_stmt, &[&uid, &app, &h, &feat_list])
            .await?
            .get(0);
        if granted as usize != feats.len() {
            return Err(Fault(403, "CONSENT_REQUIRED"));
        }
    }
    let source = field(data, "source", 64)?;
    let layer = &manifest["layers"][source];
    let body = if data.get("mls").is_some_and(Value::is_object) {
        &data["mls"]
    } else {
        data
    };
    let device = id(body, "deviceId")?;
    let mut member_ids = vec![uid];
    if cmd == "mlsSubmitCommit"
        && let Some(added) = body.get("addedDevices").and_then(Value::as_array)
    {
        for item in added.iter().take(4) {
            if let Some(raw) = item.get("travelerId").and_then(Value::as_str)
                && let Ok(member) = Uuid::parse_str(raw)
                && member.to_string() == raw
                && !member_ids.contains(&member)
            {
                member_ids.push(member);
            }
        }
    }
    let mem_stmt = t
        .prepare_cached("SELECT account FROM app_member WHERE dream=$1 AND account = ANY($2)")
        .await?;
    let authorized_members: std::collections::HashSet<Uuid> = t
        .query(&mem_stmt, &[&app, &member_ids])
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    let read = verdicts.get("e2eeRead").copied().flatten().is_none();
    let send = verdicts.get("e2eeSend").copied().flatten().is_none();
    let access = mls::MlsAccess {
        uid,
        app,
        device,
        open,
        read,
        send,
        authorized_members: &authorized_members,
    };
    match mls::handle_rpc(t, layer, cmd, body, &access).await? {
        mls::MlsRpcOutcome::Ok(value) => Ok((StatusCode::OK, json!({"epoch": epoch, "result": value}))),
        mls::MlsRpcOutcome::EpochConflict(value) => Ok((StatusCode::CONFLICT, value)),
    }
}
fn is_destructive_commit(op: &Value) -> bool {
    op["kind"] == "commit"
        && op["actions"].as_array().is_some_and(|actions| {
            actions
                .iter()
                .any(|a| matches!(a["kind"].as_str(), Some("delete" | "kvDelete")))
        })
}
async fn run(s: &Hotel, t: &Transaction<'_>, uid: Uuid, cmd: &str, envelope: &Value) -> Res<Value> {
    let mut unused = None;
    let mut unused_call = None;
    let mut unused_stage = files::FileStage::default();
    let mut unused_fetch = None;
    let mut unused_wake = Vec::new();
    run_with_sync(
        s,
        t,
        uid,
        cmd,
        envelope,
        &mut unused,
        &mut unused_call,
        &mut unused_stage,
        &mut unused_fetch,
        &mut unused_wake,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
async fn run_with_sync(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    cmd: &str,
    envelope: &Value,
    sync_plan: &mut Option<privacy::SyncPullPlan>,
    call_plan: &mut Option<functions::CallPlan>,
    file_stage: &mut files::FileStage,
    pending_fetch: &mut Option<files::PendingFetch>,
    wake_users: &mut Vec<Uuid>,
) -> Res<Value> {
    let data = &envelope["data"];
    // Delegation is a one-hop eligibility check. The probe is never
    // an authority for reading resources or issuing other commands.
    if (cmd != "check" && data.get("delegationProbe").is_some())
        || ["chain", "origin", "depth"].iter().any(|k| data.get(k).is_some())
    {
        return Err(Fault(403, "DELEGATION_CHAIN_DENIED"));
    }
    let cloud = matches!(
        cmd,
        "startPrivacyRun" | "endPrivacyRun" | "privacyRead" | "cancelPrivacy"
    );
    let pure_read = is_read_only_command(cmd, envelope);
    let app = id(data, "dream")?;
    let h = field(data, "digest", 64)?;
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
    if row.get::<_, Option<bool>>(3) == Some(true) {
        return Err(Fault(409, "UPDATE_REQUIRED"));
    }
    if data.get("hostSdkVersion").is_some_and(|v| {
        v.as_str()
            .is_none_or(|v| v.len() > 128 || semver::Version::parse(v).is_err())
    }) {
        return Err(Fault(400, "INVALID_SDK_VERSION"));
    }
    let protocol: i32 = row.get(1);
    let function = matches!(cmd, "functionAccess" | "allowFunction" | "callFunction");
    if (matches!(cmd,"backgroundRun"|"records"|"notifications"|"network"|"studioContent"|"syncPull") || function || cloud) && protocol != 5 {
        return Err(Fault(403, "UNDECLARED_OPERATION"));
    }
    if protocol == 5 {
        if data.get("hostSdkVersion").is_none()
            || data.get("protocolVersion").is_none()
            || data.get("manifestVersion").is_none()
        {
            return Err(Fault(400, "MISSING_RUNTIME_CONTEXT"));
        }
        // A fifth-generation program cannot inherit direct access to an
        // earlier library's private data by reusing its local app UUID.
        if !function && !cloud && !matches!(cmd, "backgroundRun" | "open" | "check" | "records" | "network" | "notifications" | "sealed" | "studioContent" | "syncPull") {
            return Err(Fault(403, "UNDECLARED_OPERATION"));
        }
    }
    protocol_policy::check(s,row.get(8),protocol)?;
    if data.get("protocolVersion").is_some_and(|p| p != protocol)
    {
        return Err(Fault(409, "PROTOCOL_INCOMPATIBLE"));
    }
    if data
        .get("manifestVersion")
        .is_some_and(|m| m != LIBRARY_MANIFEST)
    {
        return Err(Fault(409, "MANIFEST_INCOMPATIBLE"));
    }
    if data["version"] != row.get::<_, String>(0) || data["sdk"] != protocol {
        return Err(Fault(409, "SDK_INCOMPATIBLE"));
    }
    let mut sdk4_cap_denial: Option<&'static str> = None;
    if matches!(cmd, "read" | "write" | "delete") {
        let cap = if cmd == "read" { "read" } else { "write" };
        let verdicts = control::check_many_verdicts(t, uid, Some(app), &["open", cap]).await?;
        if let Some(reason) = verdicts.get("open").copied().flatten() {
            return Err(Fault(403, reason));
        }
        sdk4_cap_denial = verdicts.get(cap).copied().flatten();
    } else {
        control::allowed_many(t, uid, Some(app), &["open"]).await?;
    }
    let signed_issue = legal::package_issue(t,Some(uid),app,h).await?;
    let manifest = builder::verify(t, s.trusted.as_deref(), s.instance, app, h).await?;
    if manifest["dataMigrations"].is_array() && !studio_data::compatible(&manifest,studio_data::current_schema(t,app).await?){
        return Err(studio_data::INCOMPATIBLE)
    }
    let current: String = row.get(4);
    if current != h && protocol == 5 {
        privacy::reviews::previous(t, app, &current, &manifest).await?;
    }
    let state = if current == h {
        "CURRENT"
    } else {
        "UPDATE_AVAILABLE"
    };
    let epoch: i64 = row.get(5);
    let mut value = Value::Null;
    let mut offline = None;
    let guarded=protected_resources(&manifest).next().is_some();
    let mut local_compute = false;
    if function || cloud || (cmd=="sealed" && protocol==5) || matches!(cmd, "backgroundRun" | "open" | "check" | "records" | "network" | "notifications" | "studioContent" | "syncPull") {
        let open_stmt = t
            .prepare_cached(if pure_read {
                "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open'"
            } else {
                "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open' FOR SHARE"
            })
            .await?;
        if t.query_opt(&open_stmt, &[&uid, &app]).await?.is_none() {
            return Err(Fault(403, "DENIED"));
        }
        if protocol == 5 {
            let feats = program::features(&manifest);
            local_compute = feats.contains(&"localCompute");
            if !feats.is_empty() {
                control::allowed_many(t, uid, Some(app), &feats).await?;
                let feat_list: Vec<String> = feats.iter().map(|c| (*c).to_owned()).collect();
                let pg_stmt = t
                    .prepare_cached(
                        "SELECT count(*) FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=ANY($4)",
                    )
                    .await?;
                let granted: i64 = t
                    .query_one(&pg_stmt, &[&uid, &app, &h, &feat_list])
                    .await?
                    .get(0);
                if granted as usize != feats.len() {
                    return Err(Fault(403, "CONSENT_REQUIRED"));
                }
            }
        }
        if cmd=="check" && let Some(probe)=data.get("delegationProbe") {
            if protocol!=5 || data["epoch"]!=epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"))}
            let cap=field(probe,"cap",32)?;
            if !matches!(cap, "automationAction"|"automationOpen"|"automationRead"|"automationControl"|
                            "automationVisual"|"automationPoint"|"dreamInvoke"|"backgroundMedia"){
                return Err(Fault(403,"UNDECLARED_OPERATION"))
            }
            control::allowed(t,uid,Some(app),cap).await?;
            if matches!(cap,"automationAction"|"dreamInvoke") {
                let name=field(probe,"name",128)?;
                let audience=if cap=="dreamInvoke"{"dream"}else{"ai"};
                if !manifest["actions"].as_array().is_some_and(|actions|actions.iter().any(|a|
                    a["name"]==name && a["version"]==probe["version"] &&
                    a["audience"].as_array().is_some_and(|items|items.iter().any(|item|item==audience)))){
                    return Err(Fault(403,"UNDECLARED_OPERATION"))
                }
            }
            if cap=="backgroundMedia"{
                control::allowed(t,uid,Some(app),"mediaPlayback").await?;
                if !program::features(&manifest).contains(&"mediaPlayback"){return Err(Fault(403,"UNDECLARED_OPERATION"))}
            }
            value=if cap=="dreamInvoke"{
                s.visits.require_permission(envelope, uid, "traveler", "crossDreamDelegation", false)?;
                peer::peer(s,t,uid,app,epoch,&manifest,probe).await?
            }else{json!({"allowed":true,"cap":cap})};
        } else if cmd=="backgroundRun"{
            if protocol!=5 || data["epoch"]!=epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"))}
            value=crate::background::check(t,(uid,app,epoch),&manifest,envelope).await?;
        } else if cmd=="check" && let Some(probe)=data.get("captureProbe"){
            if protocol!=5 || data["epoch"]!=epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"))}
            value=crate::capture::check(t,uid,app,&manifest,probe).await?;
        } else if cmd=="check" && let Some(probe)=data.get("locationProbe"){
            if protocol!=5 || data["epoch"]!=epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"))}
            value=crate::location::check(t,uid,app,&manifest,probe).await?;
        } else if cmd=="check" && let Some(probe)=data.get("memberProbe"){
            if protocol!=5 || data["epoch"]!=epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"))}
            value=crate::members::check(t,uid,app,h,&manifest,probe).await?;
        } else if cmd=="check" && let Some(probe)=data.get("clipboardProbe"){
            if protocol!=5 || data["epoch"]!=epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"))}
            value=crate::clipboard::check(t,uid,app,&manifest,probe).await?;
        } else if cmd=="check" && data["limits"]==true {
            if data["epoch"] != epoch {return Err(Fault(409,"DATA_GENERATION_CHANGED"));}
            value=control::effective_limits(t,uid,app).await?;
        }
        if cmd == "notifications" {
            if data["op"] == "send" {
                s.visits.require_permission(envelope, uid, "traveler", "outboundSend", false)?;
            }
            return push::request(t,uid,app,epoch,&manifest,data,wake_users).await;
        }
        if cmd == "network" {
            if data["op"] != "status" {
                s.visits.require_permission(envelope, uid, "traveler", "outboundSend", false)?;
            }
            return crate::network::flow(t,uid,app,epoch,&manifest,data).await;
        }
        if cmd == "studioContent" {
            if data["epoch"] != epoch {
                return Err(Fault(409, "DATA_GENERATION_CHANGED"));
            }
            if !program::uses_content(&manifest) {
                return Err(Fault(403, "UNDECLARED_OPERATION"));
            }
            let result=studio_data::content(t,app,data).await?;
            return Ok(json!({"state":state,"target":current,"deadline":row.get::<_,Option<i64>>(6),"epoch":epoch,"result":result}));
        }
        if cmd=="sealed" {
            if data["epoch"] != epoch {
                return Err(Fault(409, "DATA_GENERATION_CHANGED"));
            }
            if data["sealed"]["command"] == "vaultDelete" {
                s.visits.require_permission(envelope, uid, "traveler", "destructiveDelete", false)?;
            }
            let mut inner_fetch = None;
            let mut export_audit = None;
            let result = secure::run(
                t,
                (s.instance, &s.volume),
                (uid, app, h, epoch),
                &data["sealed"],
                Some((&manifest, field(data, "source", 64)?)),
                file_stage,
                &mut inner_fetch,
                &mut export_audit,
                wake_users,
            )
            .await?;
            let shell = json!({"state":state,"target":current,"deadline":row.get::<_,Option<i64>>(6),"epoch":epoch,"result":result});
            if let Some(plan) = inner_fetch {
                *pending_fetch = Some(files::PendingFetch {
                    plan,
                    envelope: match export_audit {
                        Some(detail) => files::FetchEnvelope::SecureExport { shell, uid, detail },
                        None => files::FetchEnvelope::Run(shell),
                    },
                });
                return Ok(Value::Null);
            }
            return Ok(shell);
        }
        if cmd == "syncPull" {
            *sync_plan = Some(
                privacy::sync_pull_prepare(
                    t,
                    (s.instance, uid, app, epoch),
                    &manifest,
                    data,
                    s.sync_key.as_ref(),
                    envelope,
                )
                .await?,
            );
            return Ok(Value::Null);
        }
        if cloud {
            if cmd == "privacyRead" {
                let op = &data["operation"];
                if matches!(op["command"].as_str(), Some("fileDelete" | "vaultDelete"))
                    || is_destructive_commit(op)
                {
                    s.visits.require_permission(envelope, uid, "traveler", "destructiveDelete", false)?;
                }
            }
            return privacy::run(
                t,
                (s.instance, uid, app, epoch),
                &s.volume,
                &manifest,
                envelope,
                s.visits.cloud(envelope, uid, "traveler", false),
                s.sync_key.as_ref(),
                call_plan,
                file_stage,
                pending_fetch,
            )
            .await;
        }
        if function {
            if cmd == "callFunction"
                && let Some(cap) = function_permission(&manifest, data)
            {
                s.visits.require_permission(envelope, uid, "traveler", cap, false)?;
            }
            return functions::run(t, (s.instance, uid, app, epoch), &manifest, cmd, data, call_plan).await;
        }
        if cmd == "records" {
            let op = &data["operation"];
            if is_destructive_commit(op) {
                s.visits.require_permission(envelope, uid, "traveler", "destructiveDelete", false)?;
            }
            if op["kind"] != "cacheGet" {
                return records::run(t, uid, app, epoch, &manifest, data).await;
            }
            // Explicit per-key snapshot. Never persist a private, shared, or
            // encrypted record or a query result by way of this operation.
            let mode = manifest["requirements"]["offline"].as_str().unwrap_or("");
            if op.as_object().map(|m| m.len()) != Some(2)
                || !manifest["resources"].as_array().is_some_and(|items| items.iter().any(|r|
                    r["id"] == data["resource"] && r["kind"] == "database"
                    && r["location"] == "cloud" && r["classification"] == "ordinary"
                    && r["access"] == "owner" && r["encrypted"] != true && r["schema"]["kv"] == true
                )) {
                return Err(Fault(403,"CACHE_DENIED"));
            }
            let config = t.query_one("SELECT offline_days,extract(epoch from statement_timestamp())::bigint FROM hotel_instance WHERE id=$1 FOR SHARE", &[&s.instance]).await?;
            let at: i64 = config.get(1);
            let deadline = offline_until(mode, config.get(0), at, row.get(6))
                .ok_or(Fault(403,"OFFLINE_DISABLED"))?
                .unwrap_or(at + 3600).min(at + 3600);
            let mut q = data.clone();
            q["operation"] = json!({"kind":"kvGet","key":op["key"]});
            let mut reply = records::run(t, uid, app, epoch, &manifest, &q).await?;
            reply["cache"] = json!({"source":"hotel","updatedAt":at,"validUntil":deadline});
            return Ok(reply);
        }
        if protocol == 5
            && let Some(mode) = manifest["requirements"]["offline"].as_str()
        {
            let r=t.query_one("SELECT offline_days,offline_revision,extract(epoch from statement_timestamp())::bigint FROM hotel_instance WHERE id=$1 FOR SHARE",&[&s.instance]).await?;
            let time = r.get::<_, i64>(2);
            let days = r.get::<_, i32>(0);
            let deadline = row.get::<_, Option<i64>>(6);
            if let Some(until) = offline_until(mode, days, time, deadline) {
                let mut offer =
                    json!({"verifiedAt":time,"validUntil":until,"revision":r.get::<_,i64>(1)});
                offer["issue"] = json!(signed_issue);
                if cmd == "open" && data["download"] == true {
                    offer["agreement"] =
                        legal::download_agreement(t, uid, app, h, &signed_issue).await?;
                    let release=t.query_one("SELECT e.revision, d.source, e.signature,d.title,d.slug,d.about,d.category,d.published FROM edition e JOIN dream d ON d.id=e.dream_id WHERE e.dream_id=$1 AND e.digest=$2",&[&app,&h]).await?;
                    offer["proof"] = json!({"revision":release.get::<_,String>(0),"source":release.get::<_,String>(1),
                      "signature":URL_SAFE_NO_PAD.encode(release.get::<_,Vec<u8>>(2)),
                      "key":URL_SAFE_NO_PAD.encode(s.trusted.as_ref().ok_or(Fault(409,"UNVERIFIED_BUILD"))?),
                      "title":release.get::<_,String>(3),"slug":release.get::<_,String>(4),
                      "summary":release.get::<_,String>(5),"category":release.get::<_,String>(6)});
                }
                offline = Some(offer);
            }
        }
        if data["download"] == true && offline.is_none() {
            return Err(Fault(403, "OFFLINE_DISABLED"));
        }
        if cmd == "open" {
            crate::members::join(t,uid,app,data["download"]!=true).await?;
            value = program::for_client(manifest)?;
        }
        // Background verification of downloaded packages is not a visit.
        if (cmd == "open" && data["download"] != true)
            || (cmd == "check" && data["validationOnly"] != true)
        {
            t.execute("INSERT INTO activity(traveler_id,dream_id) VALUES ($1,$2) ON CONFLICT(traveler_id,dream_id) DO UPDATE SET stamp=now()",&[&uid,&app]).await?;
        }
    } else {
        if data["epoch"] != epoch {
            return Err(Fault(409, "DATA_GENERATION_CHANGED"));
        }
        let mut inner_fetch = None;
        let mut export_audit = None;
        if cmd == "sealed" {
            if data["sealed"]["command"] == "vaultDelete" {
                s.visits.require_permission(envelope, uid, "traveler", "destructiveDelete", false)?;
            }
            value = secure::run(
                t,
                (s.instance, &s.volume),
                (uid, app, h, epoch),
                &data["sealed"],
                None,
                file_stage,
                &mut inner_fetch,
                &mut export_audit,
                wake_users,
            )
            .await?;
        } else if cmd.starts_with("file") {
            if cmd == "fileDelete" {
                s.visits.require_permission(envelope, uid, "traveler", "destructiveDelete", false)?;
            }
            value = files::execute(
                t,
                &s.volume,
                (uid, app, epoch),
                cmd,
                envelope,
                file_stage,
                &mut inner_fetch,
            )
            .await?;
        } else {
            if cmd == "delete" {
                s.visits.require_permission(envelope, uid, "traveler", "destructiveDelete", false)?;
            }
            let cap = if cmd == "read" { "read" } else { "write" };
            let g_stmt = t
                .prepare_cached(if pure_read {
                    "SELECT cap FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap IN ('open',$3)"
                } else {
                    "SELECT cap FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap IN ('open',$3) FOR SHARE"
                })
                .await?;
            if t.query(&g_stmt, &[&uid, &app, &cap]).await?.len() != 2 {
                return Err(Fault(403, "DENIED"));
            }
            if let Some(reason) = sdk4_cap_denial {
                return Err(Fault(403, reason));
            }
            value = history::record(t, uid, app, cmd, data).await?;
        }
        if let Some(plan) = inner_fetch {
            let shell = json!({"state":state,"target":current,"deadline":row.get::<_,Option<i64>>(6),"epoch":epoch,"result":Value::Null});
            *pending_fetch = Some(files::PendingFetch {
                plan,
                envelope: match export_audit {
                    Some(detail) => files::FetchEnvelope::SecureExport { shell, uid, detail },
                    None => files::FetchEnvelope::Run(shell),
                },
            });
            return Ok(Value::Null);
        }
    }
    let mut response = json!({"state":state,"target":current,"deadline":row.get::<_,Option<i64>>(6),"epoch":epoch,"result":value});
    if matches!(cmd,"check"|"open") && protocol==5 && guarded{
        response["vaultPolicy"]=vault_policy(t).await?;
    }
    if matches!(cmd, "check" | "open" | "backgroundRun") && protocol == 5 && local_compute {
        response["computeLimits"] = control::compute_limits(t, uid, app).await?;
    }
    if cmd=="open" && protocol==5 && data["download"]!=true && response["result"]["resources"].as_array().is_some_and(|r| r.iter().any(|v|v["classification"]=="private" && v["location"]=="local")){
        response["privacyCorrections"]=privacy::reviews::local(t,app,h).await?;
    }
    if let Some(offer) = offline {
        response["offline"] = offer
    }
    Ok(response)
}
// An unlimited grant requires a matching declaration by both parties.
// A pending mandatory update always caps the offline interval.
fn offline_until(mode: &str, days: i32, time: i64, deadline: Option<i64>) -> Option<Option<i64>> {
    let allowed = match (mode, days) {
        ("unlimited", -1) => None,
        ("verified", -1) => Some(time + 7 * 86400),
        ("verified" | "unlimited", 1..=3650) => Some(time + i64::from(days) * 86400),
        _ => return None,
    };
    let until = match (allowed, deadline) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (x, y) => x.or(y),
    };
    if until.is_some_and(|v| v <= time) {
        None
    } else {
        Some(until)
    }
}

#[cfg(test)]
mod protocol_test {
    use super::*;
    #[test]
    fn offline_permissions() {
        assert_eq!(offline_until("verified", 7, 1, None), Some(Some(604801)));
        assert_eq!(offline_until("verified", -1, 1, None), Some(Some(604801)));
        assert_eq!(offline_until("online", -1, 1, None), None);
        assert_eq!(offline_until("unlimited", 0, 1, None), None);
        assert_eq!(offline_until("unlimited", -1, 1, None), Some(None));
        assert_eq!(
            offline_until("unlimited", -1, 1, Some(200)),
            Some(Some(200))
        );
        assert_eq!(offline_until("verified", 7, 1, Some(0)), None);
    }
    #[test]
    fn compatibility() {
        assert_eq!(protocols("").unwrap(), [5, 4]);
        assert_eq!(protocols("1, 2,1,3").unwrap(), [5, 4, 3, 2, 1]);
        for v in ["0", "4", "5", "6", "0.4.1", "-1", "1,"] {
            assert!(protocols(v).is_err());
        }
    }
    #[test]
    fn sec24_function_permission_matches_integer_action_version() {
        let manifest = json!({
            "actions": [
                {"name": "buy", "version": 1, "sideEffect": "payment"},
                {"name": "hook", "version": 2, "sideEffect": "external"},
                {"name": "calc", "version": 1, "sideEffect": "none"}
            ]
        });
        assert_eq!(
            function_permission(
                &manifest,
                &json!({"name": "buy", "version": "1.0.0", "actionVersion": 1})
            ),
            Some("payment")
        );
        assert_eq!(
            function_permission(
                &manifest,
                &json!({"name": "hook", "version": "1.0.0", "actionVersion": 2})
            ),
            Some("outboundSend")
        );
        assert_eq!(
            function_permission(
                &manifest,
                &json!({"name": "calc", "version": "1.0.0", "actionVersion": 1})
            ),
            None
        );
        assert_eq!(
            function_permission(
                &manifest,
                &json!({"name": "buy", "version": "1.0.0", "actionVersion": 99})
            ),
            None
        );
    }
    #[test]
    fn read_only_classifier_excludes_mutating_checks_and_sync_pull() {
        assert!(!is_read_only_command("syncPull", &json!({"data": {}})));
        assert!(is_read_only_command(
            "check",
            &json!({"data": {"validationOnly": true}})
        ));
        assert!(!is_read_only_command(
            "check",
            &json!({"data": {"delegationProbe": {"cap": "dreamInvoke"}}})
        ));
        assert!(!is_read_only_command(
            "check",
            &json!({"data": {"validationOnly": true, "delegationProbe": {"cap": "dreamInvoke"}}})
        ));
        assert!(!is_read_only_command(
            "check",
            &json!({"data": {"validationOnly": true, "memberProbe": {"op": "choose"}}})
        ));
        assert!(!is_read_only_command(
            "check",
            &json!({"data": {"limits": true}})
        ));
    }
}
