//! Read a cluster of related PostgreSQL databases through simultaneous
//! repeatable-read views. Only the short view-creation phase blocks writers.
use super::*;
#[path = "identity.rs"]
mod identity;
use archive::{Package, Stream, Writer};
use daydream_platform::volume::Volume;
use futures_util::{SinkExt, TryStreamExt, pin_mut};
use sha2::{Digest, Sha256};
use std::{
    io::Cursor,
    time::{Duration, Instant},
};
use tokio::time::timeout;
use tokio_postgres::{Client, IsolationLevel, NoTls, Transaction};

const SKIP: &[&str] = &[
    "activity",
    "background_execution",
    "cloud_login",
    "cloud_run",
    "cloud_prompt",
    "cloud_manage_prompt",
    // Do not clone unused one-shot material. Devices replenish it after reconnect.
    "mls_key_package",
    "cloud_run_preference",
    "connector_consent",
    "recovery_meter",
    "recovery_pressure",
    "member_invite",
    "upload_consent",
    "device_challenge",
    "device_recovery",
    "managed_subscription",
    "net_lease",
    "net_meter",
    "device_scope",
    "program_run_grant",
    "push_consent",
    "push_binding",
    "push_notice",
    "push_meter",
    "push_receipt",
    "studio_task",
    "studio_part",
    "secure_consent",
    "restore_review",
    "removal_review",
    "chunk_retirement",
    "chunk_staging",
];
const GUARDED: &[&str] = &[
    "legal_issue",
    "legal_event",
    "legal_case",
    "legal_restriction",
    "legal_preservation",
    "traveler",
    "device_identity",
    "sdk_policy",
    "sdk_access",
    "sdk_membership",
    "sdk_subject",
    "sdk_budget",
    "record_limits",
    "sdk_group_role",
    "sdk_dream_rule",
    "net_endpoint",
    "background_choice",
    "push_setting",
    "push_channel",
    "program_grant",
    "program_module_grant",
    "member_card",
    "grants_v2",
    "erase_barrier",
    "secure_reader",
    "secure_room",
    "secure_member",
    "secure_room_device",
    "secure_media",
    "managed_item",
    "studio_key",
    "studio_authority",
    "studio_delegate",
    "recovery_delegate",
    "function_policy",
    "function_grant",
    "function_award",
    "connector_scope",
    "connector_key",
    "connector_charge",
    "recovery_guard",
    "encrypted_recipient",
    "encrypted_edition",
    "cloud_preference",
    "encrypted_release",
    "managed_contract",
    "managed_function_scope",
    "managed_policy",
    "forge_permission",
    "forge_policy",
    "edition",
    "secure_message",
    // A fresh witness must cover removals and consumption, not just trust in
    // the device itself. Never revive a group invalidated by a data rewind.
    "mls_group",
    "mls_group_member",
    "mls_commit_log",
    "mls_delivery",
    "mls_welcome",
    "sync_object_key",
    "managed_file_permission",
    "app_member",
    "hotel_instance",
];
const WRONG: &str = "DATABASE_LAYOUT_MISMATCH";

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Schema {
    pub schema: String,
    pub profile: Option<String>,
    // Foreign tables are opt-in. Classify every table in a reviewed release.
    #[serde(default)]
    pub persistent: BTreeSet<String>,
    #[serde(default)]
    pub transient: BTreeSet<String>,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Table {
    columns: String,
    definition: Value,
    dependencies: BTreeSet<String>,
    keep: bool,
    rows: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Database {
    #[serde(default)]
    profile: Option<String>,
    tables: BTreeMap<String, Table>,
    sequences: BTreeMap<String, (i64, bool)>,
    owner_grants: Value,
    extensions: Value,
    major: i32,
}
fn ident(k: &str) -> Result<String> {
    require(
        !k.is_empty() && k.len() <= 63 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        WRONG,
    )?;
    Ok(format!("\"{k}\""))
}
pub fn pg<T>(v: std::result::Result<T, tokio_postgres::Error>) -> Result<T> {
    v.map_err(|e| {
        if let Some(code) = e.code() {
            eprintln!("postgres state {}", code.code());
        }
        DB
    })
}
pub struct Source {
    pub name: String,
    pub schema: Schema,
    db: Client,
}
async fn connect(name: &str) -> Result<Client> {
    let opts: tokio_postgres::Config = pg(env::var(format!(
        "MIGRATE_{}_DATABASE_URL",
        name.to_ascii_uppercase()
    ))
    .map_err(|_| CONFIG)?
    .parse())?;
    for host in opts.get_hosts() {
        match host {
            tokio_postgres::config::Host::Tcp(v) => {
                require(v == "127.0.0.1" || v == "::1", CONFIG)?
            }
            #[cfg(unix)]
            _ => (),
        }
    }
    let (client, conn) = pg(opts.connect(NoTls).await)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    pg(client.batch_execute("SET search_path=pg_catalog; SET timezone='UTC'; SET DateStyle='ISO, YMD'; SET intervalstyle='postgres'; SET client_encoding='UTF8'; SET bytea_output='hex'; SET extra_float_digits=3; SET lock_timeout='4s'; SET row_security=off").await)?;
    Ok(client)
}
/// Build only an unused, isolated schema, on a separate target connection.
/// This local command takes no archive, grants no recovery authority and
/// never issues DDL or seed cleanup against an existing application schema.
pub async fn prepare(path: &Path) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Target {
        schema: String,
    }
    let Target { schema } = decode(&read_file(path, 4096, true)?)?;
    quarantine(&schema)?;
    let quoted = ident(&schema)?;
    let mut db = connect("hotel").await?;
    require(
        pg(db
            .query_opt(
                "SELECT 1 FROM pg_namespace WHERE nspname=$1
                 UNION ALL SELECT 1 FROM pg_class WHERE relname='hotel_instance' LIMIT 1",
                &[&schema],
            )
            .await)?
        .is_none(),
        "TARGET_DATABASE_NOT_EMPTY",
    )?;
    // CREATE without IF NOT EXISTS is the race-free final guard. A failure
    // later leaves an isolated, unusable template. Retry on a fresh database.
    pg(db
        .batch_execute(&format!("CREATE SCHEMA {quoted}; SET search_path={quoted}"))
        .await)?;
    pg(daydream_platform::schema::initialize(&db).await)?;
    let tx = pg(db.transaction().await)?;
    set_path(&tx, &schema).await?;
    // Only defaults inserted by this build into the new schema. Deleting
    // push_channel fires the legal epoch trigger even on an empty statement.
    pg(tx
        .batch_execute(
            "DELETE FROM sdk_policy;
             DELETE FROM managed_policy;
             DELETE FROM function_policy;
             DELETE FROM push_channel;
             DELETE FROM legal_receiver_epoch;",
        )
        .await)?;
    let names = tables(&tx, &schema).await?;
    require(!names.is_empty(), WRONG)?;
    for name in &names {
        let sql = format!("SELECT 1 FROM {quoted}.{} LIMIT 1", ident(name)?);
        require(
            pg(tx.query_opt(&sql, &[]).await)?.is_none(),
            "TARGET_DATABASE_NOT_EMPTY",
        )?;
    }
    pg(tx.commit().await)?;
    Ok(json!({"schema":schema,"empty":true,"tables":names.len(),"version":VERSION,"build":BUILD}))
}

fn quarantine(schema: &str) -> Result<()> {
    require(
        schema.starts_with("restore_") && schema.len() >= 16,
        "NOT_QUARANTINE",
    )
}

pub async fn connections(layout: &BTreeMap<String, Schema>, target: bool) -> Result<Vec<Source>> {
    require(
        (2..=3).contains(&layout.len())
            && layout.contains_key("hotel")
            && layout.contains_key("rauthy"),
        CONFIG,
    )?;
    let mut list = Vec::new();
    for (key, s) in layout {
        require(
            matches!(key.as_str(), "hotel" | "rauthy" | "forgejo"),
            CONFIG,
        )?;
        let s = identity::configure(key, s)?;
        ident(&s.schema)?;
        require(
            !s.schema.starts_with("pg_") && s.schema != "information_schema",
            CONFIG,
        )?;
        if target {
            quarantine(&s.schema)?;
        }
        if key == "hotel" {
            require(s.persistent.is_empty() && s.transient.is_empty(), CONFIG)?;
        } else {
            require(
                !s.persistent.is_empty() && s.persistent.is_disjoint(&s.transient),
                CONFIG,
            )?;
        }
        let db = connect(key).await?;
        list.push(Source {
            name: key.clone(),
            schema: s,
            db,
        });
    }
    Ok(list)
}

pub async fn operator_source(schema: String) -> Result<Source> {
    ident(&schema)?;
    Ok(Source {
        name: "hotel".to_string(),
        schema: Schema {
            schema,
            profile: None,
            persistent: BTreeSet::new(),
            transient: BTreeSet::new(),
        },
        db: connect("hotel").await?,
    })
}
pub async fn live_operator(sources: &[Source], id: Uuid, operator: Uuid) -> Result<()> {
    let src = sources.iter().find(|s| s.name == "hotel").ok_or(WRONG)?;
    let schema = ident(&src.schema.schema)?;
    let sql = format!(
        "SELECT 1 FROM {schema}.hotel_instance h,{schema}.traveler t WHERE h.id=$1 AND t.id=$2 AND t.enabled AND t.operator"
    );
    let row = pg(src.db.query_opt(&sql, &[&id, &operator]).await)?;
    require(row.is_some(), "OPERATOR_REQUIRED")
}
pub struct View<'a> {
    pub name: String,
    schema: Schema,
    pub tx: Transaction<'a>,
}
async fn tables(tx: &Transaction<'_>, schema: &str) -> Result<Vec<String>> {
    let names=pg(tx.query("SELECT c.relname,c.relkind::text FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname=$1 AND c.relkind IN ('r','p','m','f') ORDER BY c.relname",&[&schema]).await)?;
    let mut out = Vec::new();
    for row in names {
        require(row.get::<_, &str>(1) == "r", "UNSUPPORTED_RELATION")?;
        let name: String = row.get(0);
        ident(&name)?;
        out.push(name);
    }
    Ok(out)
}
pub async fn pin() -> Result<Client> {
    let db = connect("hotel").await?;
    // Acquire on a distinct session *before* forming a view. Reclamation
    // takes this same lock exclusively before its first object selection.
    let ok: bool = pg(db
        .query_one("SELECT pg_try_advisory_lock_shared(208040)", &[])
        .await)?
    .get(0);
    require(ok, "RECLAMATION_IN_PROGRESS")?;
    Ok(db)
}
async fn set_path(tx: &Transaction<'_>, schema: &str) -> Result<()> {
    pg(tx
        .batch_execute(&format!(
            "SET LOCAL search_path={}, pg_catalog",
            ident(schema)?
        ))
        .await)
}
async fn freeze<'a>(dbs: &'a mut [Source], guards: &mut [Source]) -> Result<Vec<View<'a>>> {
    let mut locks = Vec::new();
    for g in guards {
        let tx = pg(g.db.transaction().await)?;
        pg(tx.batch_execute("SET LOCAL idle_in_transaction_session_timeout='24s'; SET LOCAL statement_timeout='5s'").await)?;
        let schema = ident(&g.schema.schema)?;
        let list = tables(&tx, &g.schema.schema).await?;
        require(!list.is_empty(), WRONG)?;
        let names = list
            .iter()
            .map(|n| ident(n).map(|t| format!("{schema}.{t}")))
            .collect::<Result<Vec<_>>>()?;
        // Writers can lock these tables in the opposite order. Never wait
        // while holding a partial set and force a business transaction to abort.
        let sql = format!("LOCK TABLE {} IN SHARE MODE NOWAIT", names.join(","));
        let start = Instant::now();
        loop {
            pg(tx.batch_execute("SAVEPOINT attempt").await)?;
            match tx.batch_execute(&sql).await {
                Ok(()) => {
                    pg(tx.batch_execute("RELEASE SAVEPOINT attempt").await)?;
                    break;
                }
                Err(error)
                    if error.code()
                        == Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE)
                        && start.elapsed() < Duration::from_secs(4) =>
                {
                    pg(tx
                        .batch_execute("ROLLBACK TO SAVEPOINT attempt; RELEASE SAVEPOINT attempt")
                        .await)?;
                    tokio::time::sleep(Duration::from_millis(13)).await;
                }
                Err(error) => return pg(Err(error)),
            }
        }
        locks.push((tx, list));
    }
    let mut views = Vec::new();
    for (src, (_, expected)) in dbs.iter_mut().zip(&locks) {
        let tx = pg(src
            .db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await)?;
        set_path(&tx, &src.schema.schema).await?;
        let names = tables(&tx, &src.schema.schema).await?;
        require(*expected == names, WRONG)?;
        // Hold only access-share locks after handing the application back.
        let locked = names.iter().map(|t| ident(t)).collect::<Result<Vec<_>>>()?;
        pg(tx
            .batch_execute(&format!(
                "LOCK TABLE {} IN ACCESS SHARE MODE",
                locked.join(",")
            ))
            .await)?;
        if src.name == "hotel" {
            let ok: bool = pg(tx
                .query_one(
                    "SELECT NOT EXISTS(SELECT FROM build_job WHERE status='building')",
                    &[],
                )
                .await)?
            .get(0);
            require(ok, "BUILDER_BUSY")?;
        }
        views.push(View {
            name: src.name.clone(),
            schema: src.schema.clone(),
            tx,
        });
    }
    for (guard, _) in locks {
        pg(guard.rollback().await)?;
    }
    Ok(views)
}
pub async fn snapshot<'a>(
    dbs: &'a mut [Source],
    guards: &mut [Source],
) -> Result<(Vec<View<'a>>, u64)> {
    let start = Instant::now();
    let views = timeout(Duration::from_secs(20), freeze(dbs, guards))
        .await
        .map_err(|_| "SNAPSHOT_TIMEOUT")??;
    Ok((views, start.elapsed().as_millis() as u64))
}

fn classify(name: &str, schema: &Schema, table: &str) -> Result<bool> {
    if name == "hotel" && SKIP.contains(&table) {
        return Ok(false);
    }
    if name != "hotel" && schema.transient.contains(table) {
        return Ok(false);
    }
    if schema.profile.is_some() {
        require(schema.persistent.contains(table), "SERVICE_SCHEMA_CHANGED")?;
        return Ok(true);
    }
    let lower = table.to_ascii_lowercase();
    require(
        ![
            "session",
            "token",
            "login_choice",
            "challenge",
            "preallow",
            "pre_allow",
            "one_time",
            "oauth2_grant",
            "otp_code",
            "access_code",
            "magic_link",
            "jwt_sign",
            "jwk",
            "_queue",
            "pending_job",
        ]
        .iter()
        .any(|v| lower.contains(v)),
        "TRANSIENT_TABLE_UNCLASSIFIED",
    )?;
    if name != "hotel" {
        require(schema.persistent.contains(table), "UNCLASSIFIED_TABLE")?;
    }
    Ok(true)
}
async fn describe(v: &View<'_>) -> Result<Database> {
    let tx = &v.tx;
    let schema = &v.schema.schema;
    let mut map = BTreeMap::new();
    for name in tables(tx, schema).await? {
        let keep = classify(&v.name, &v.schema, &name)?;
        let columns=pg(tx.query("SELECT a.attname, format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity::text,a.attgenerated::text
   FROM pg_attribute a JOIN pg_class c ON a.attrelid=c.oid JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname=$1 AND c.relname=$2 AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum",&[schema,&name]).await)?;
        let mut insert = Vec::new();
        let mut description = Vec::new();
        for row in columns {
            let col: &str = row.get(0);
            let generated: &str = row.get(4);
            if generated.is_empty() {
                insert.push(ident(col)?);
            }
            description.push(json!([
                col,
                row.get::<_, &str>(1),
                row.get::<_, bool>(2),
                row.get::<_, &str>(3),
                generated
            ]));
        }
        require(!insert.is_empty(), WRONG)?;
        let deps=pg(tx.query("SELECT p.relname,n2.nspname FROM pg_constraint k JOIN pg_class c ON k.conrelid=c.oid
   JOIN pg_class p ON k.confrelid=p.oid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_namespace n2 ON n2.oid=p.relnamespace
   WHERE k.contype='f' AND n.nspname=$1 AND c.relname=$2 AND p.oid<>c.oid AND NOT k.condeferrable",&[schema,&name]).await)?;
        let mut dependencies = BTreeSet::new();
        for r in deps {
            require(r.get::<_, &str>(1) == schema, WRONG)?;
            dependencies.insert(r.get(0));
        }
        map.insert(
            name,
            Table {
                columns: insert.join(","),
                definition: json!(description),
                dependencies,
                keep,
                rows: 0,
            },
        );
    }
    if v.name != "hotel" {
        require(
            v.schema.persistent.len() + v.schema.transient.len() == map.len(),
            "STALE_CLASSIFICATION",
        )?;
    }
    let mut sequences = BTreeMap::new();
    for row in pg(tx
        .query(
            "SELECT sequencename FROM pg_sequences WHERE schemaname=$1",
            &[schema],
        )
        .await)?
    {
        let name: String = row.get(0);
        let r = pg(tx
            .query_one(
                &format!("SELECT last_value,is_called FROM {}", ident(&name)?),
                &[],
            )
            .await)?;
        sequences.insert(name, (r.get(0), r.get(1)));
    }
    let info=pg(tx.query_one("SELECT current_setting('server_version_num')::int/10000,
    (SELECT jsonb_object_agg(extname,extversion) FROM pg_extension),
    (SELECT jsonb_agg(jsonb_build_array(c.relname,pg_get_userbyid(c.relowner),c.relacl::text) ORDER BY c.relname) FROM pg_class c
     JOIN pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname=$1 AND c.relkind IN ('r','S','v'))",&[schema]).await)?;
    require(!map.is_empty(), WRONG)?;
    let db = Database {
        profile: v.schema.profile.clone(),
        tables: map,
        sequences,
        extensions: info.get(1),
        owner_grants: info.get(2),
        major: info.get(0),
    };
    identity::verify(v, &db).await?;
    Ok(db)
}

pub async fn restrictions(views: &[View<'_>]) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"daydream/transfer/restrictions/1");
    for v in views {
        h.update(v.name.as_bytes());
        if let Some(profile) = &v.schema.profile {
            describe(v).await?;
            h.update(profile.as_bytes());
        }
        for name in tables(&v.tx, &v.schema.schema).await? {
            if !classify(&v.name, &v.schema, &name)? {
                continue;
            }
            if v.name == "hotel"
                && !GUARDED.contains(&name.as_str())
                && !name.contains("privacy")
                && !name.contains("barrier")
                && !name.contains("permission")
                && !name.contains("consent")
                && !name.contains("revoke")
                && !name.contains("restrict")
            {
                continue;
            }
            let projection = if let Some(profile) = &v.schema.profile {
                let Some(columns) = identity::protected(profile, &name) else {
                    continue;
                };
                columns
            } else {
                match (v.name.as_str(), name.as_str()) {
                    ("hotel", "traveler") => "id,subject,enabled,operator,creator,trust_revision",
                    ("hotel", "edition") => "dream_id,digest,revoked,until_time,operator_hold",
                    ("hotel", "background_choice") => "actor,dream,blocked",
                    ("hotel", "sync_object_key") => "actor,object_id,key_version,revoked_at",
                    ("hotel", "mls_commit_log") => "group_id,epoch,actor_device",
                    ("hotel", "mls_delivery") => {
                        "seq,id,group_id,epoch,sender_id,sender_device,route,transport_group,source_id,target_device,target_joined_epoch,history_package"
                    }
                    ("hotel", "mls_welcome") => "id,group_id,recipient_device,epoch,consumed_at",
                    _ => "*",
                }
            };
            h.update(name.as_bytes());
            h.update([0]);
            let stmt = format!(
                "COPY (SELECT row_to_json(q)::text AS line FROM (SELECT {projection} FROM {}) q ORDER BY row_to_json(q)::text COLLATE \"C\") TO STDOUT",
                ident(&name)?
            );
            let data = pg(v.tx.copy_out(&*stmt).await)?;
            pin_mut!(data);
            while let Some(chunk) = pg(data.try_next().await)? {
                h.update(chunk);
            }
            h.update([0]);
        }
    }
    Ok(format!("{:x}", h.finalize()))
}
pub async fn export(v: &View<'_>, out: &mut Writer<'_>) -> Result<Database> {
    let mut db = describe(v).await?;
    for (name, t) in &mut db.tables {
        if !t.keep {
            continue;
        }
        let stmt = if v.schema.profile.is_some() {
            format!("COPY ({}) TO STDOUT", identity::select(&v.schema, name, t)?)
        } else {
            format!("COPY {} ({}) TO STDOUT", ident(name)?, t.columns)
        };
        let data = pg(v.tx.copy_out(&*stmt).await)?;
        pin_mut!(data);
        let mut entry = Stream::new();
        while let Some(chunk) = pg(data.try_next().await)? {
            t.rows += chunk.iter().filter(|b| **b == b'\n').count() as u64;
            entry.push(out, &chunk)?;
        }
        entry.finish(out, &format!("db/{}/{name}", v.name), false)?;
    }
    Ok(db)
}

pub fn hotel<'v, 't>(views: &'v [View<'t>]) -> Result<&'v Transaction<'t>> {
    views
        .iter()
        .find(|v| v.name == "hotel")
        .map(|v| &v.tx)
        .ok_or(WRONG)
}

pub async fn authorize(tx: &Transaction<'_>, id: Uuid, operator: Uuid) -> Result<()> {
    let state=pg(tx.query_opt("SELECT 1 FROM hotel_instance,traveler WHERE hotel_instance.id=$1 AND schema_version=1 AND traveler.id=$2 AND enabled AND operator",&[&id,&operator]).await)?;
    require(state.is_some(), "OPERATOR_REQUIRED")
}

pub async fn studio_key(tx: &Transaction<'_>, supplied: Option<&str>) -> Result<()> {
    let row = pg(tx
        .query_opt("SELECT fingerprint FROM studio_key", &[])
        .await)?;
    let expected = row.as_ref().map(|r| r.get::<_, &str>(0));
    require(expected == supplied, "STUDIO_KEY_MISMATCH")
}

// The export connection is read only. Refuse corruption instead of invoking
// repair routines which would replace data in the source environment.
pub async fn inspect(
    tx: &Transaction<'_>,
    instance: Uuid,
    public: &[u8],
) -> Result<(u64, Option<String>, Option<String>)> {
    require(
        pg(tx
            .query_opt(
                "SELECT id FROM hotel_instance WHERE id=$1 AND schema_version=1",
                &[&instance],
            )
            .await)?
        .is_some(),
        "WRONG_INSTANCE",
    )?;
    require(
        daydream_platform::seals::healthy(tx)
            .await
            .map_err(|_| INTEGRITY)?,
        "POINT_CORRUPT",
    )?;
    let points = pg(tx
        .query(
            "SELECT id,captured::text FROM checkpoint ORDER BY captured,id",
            &[],
        )
        .await)?;
    for row in &points {
        daydream_platform::seals::validate(tx, row.get(0))
            .await
            .map_err(|_| "POINT_CORRUPT")?;
    }
    for (err,query) in [
  ("RECORD_CORRUPT","SELECT 1 FROM record_blob WHERE sha256(payload)<>decode(digest,'hex') OR payload<>replica LIMIT 1"),
  ("PARITY_CORRUPT","SELECT 1 FROM repair_stripe WHERE sha256(payload)<>decode(checksum,'hex') LIMIT 1"),
  ("SOURCE_CORRUPT","SELECT 1 FROM build_source WHERE sha256(content)<>decode(hash,'hex') LIMIT 1"),
  ("SOURCE_MISSING","SELECT 1 FROM build_job b LEFT JOIN build_source s ON s.job=b.id WHERE b.status='verified' AND s.job IS NULL LIMIT 1"),
  ("PACKAGE_MISSING","SELECT 1 FROM dream d LEFT JOIN edition e ON d.id=e.dream_id AND d.current_digest=e.digest WHERE d.current_digest IS NOT NULL AND e.digest IS NULL LIMIT 1"),
  ("ATTACHMENT_CORRUPT","SELECT a.id FROM attachment a JOIN attachment_protection p ON p.id=a.id LEFT JOIN attachment_chunk c ON c.file_id=a.id WHERE a.committed IS NOT NULL AND p.reason<>'unreferenced' GROUP BY a.id
     HAVING sum(c.bytes) FILTER(WHERE part>=0) IS DISTINCT FROM a.bytes::bigint OR min(c.part) FILTER(WHERE part>=0)<>0 OR max(c.part)+1<>count(*) FILTER(WHERE part>=0)
     OR (a.kind LIKE 'image/%' AND count(*) FILTER(WHERE part=-1)<>1)
     OR encode(sha256(convert_to(string_agg(c.hash,chr(10) ORDER BY c.part) FILTER(WHERE part>=0),'UTF8')),'hex') IS DISTINCT FROM a.expected
     OR NOT EXISTS(SELECT FROM repair_link r WHERE r.file_id=a.id) LIMIT 1")
 ]{require(pg(tx.query_opt(query,&[]).await)?.is_none(),err)?;}
    let editions=pg(tx.query_raw("SELECT e.dream_id,e.revision,d.source,e.manifest,e.digest,e.signature FROM edition e JOIN dream d ON d.id=e.dream_id",
    std::iter::empty::<&str>()).await)?;
    pin_mut!(editions);
    while let Some(row) = pg(editions.try_next().await)? {
        let app: Uuid = row.get(0);
        let rev: &str = row.get(1);
        let source: &str = row.get(2);
        let mut m: Value = row.get(3);
        let h: &str = row.get(4);
        let sig: &[u8] = row.get::<_, Option<&[u8]>>(5).ok_or("PACKAGE_UNSIGNED")?;
        require(
            m["format"] == "daydream.dream/1"
                && m["protocolVersion"] == 5
                && m["manifestVersion"] == 1
                && m["sdk"] == 5,
            "PACKAGE_CORRUPT",
        )?;
        for layer in m["layers"].as_object_mut().ok_or(INTEGRITY)?.values_mut() {
            let raw = layer
                .as_object_mut()
                .ok_or(INTEGRITY)?
                .remove("body")
                .ok_or(INTEGRITY)?;
            let body = B64
                .decode(raw.as_str().ok_or(INTEGRITY)?)
                .map_err(|_| INTEGRITY)?;
            require(layer["sha256"] == digest(&body), INTEGRITY)?;
        }
        require(digest(&bytes(&m)?) == h, "PACKAGE_CORRUPT")?;
        let msg = format!("ddh-program-v1\n{instance}\n{app}\n{rev}\n{source}\n{h}");
        UnparsedPublicKey::new(&ED25519, public)
            .verify(msg.as_bytes(), sig)
            .map_err(|_| "PACKAGE_UNSIGNED")?;
    }
    let date = |row: &tokio_postgres::Row| row.get::<_, String>(1);
    Ok((
        points.len() as u64,
        points.first().map(date),
        points.last().map(date),
    ))
}
const OBJECTS: &str =
    "SELECT DISTINCT object_key,hash,bytes FROM attachment_chunk ORDER BY object_key,hash,bytes";
// Limit per-operation object staging to four 512 KiB chunks. Keep manifest
// order deterministic and drain outstanding writes before reporting failure.
const OBJECT_IO: usize = 4;
pub async fn objects(tx: &Transaction<'_>, disk: &Volume, out: &mut Writer<'_>) -> Result<()> {
    use futures_util::{StreamExt, future::try_join_all};
    let batches = pg(tx.query_raw(OBJECTS, std::iter::empty::<&str>()).await)?.chunks(OBJECT_IO);
    pin_mut!(batches);
    while let Some(rows) = batches.next().await {
        let reads = rows.into_iter().map(|row| async move {
            let row = pg(row)?;
            let key: &str = row.get(0);
            let hash: &str = row.get(1);
            let raw = disk
                .read(key, hash)
                .await
                .map_err(|_| "OBJECT_MISSING_OR_CORRUPT")?;
            require(raw.len() == row.get::<_, i32>(2) as usize, INTEGRITY)?;
            Result::Ok((row, raw))
        });
        for (row, raw) in try_join_all(reads).await? {
            let key: &str = row.get(0);
            require(
                out.add(&format!("objects/{key}"), &raw)? == row.get::<_, &str>(1),
                INTEGRITY,
            )?;
        }
    }
    Ok(())
}

pub async fn import_objects(
    tx: &Transaction<'_>,
    disk: &Volume,
    p: &std::sync::Arc<Package>,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    use futures_util::{StreamExt, future::join_all};
    let mut count = 0;
    // Read and authenticate the immutable package away from the async executor.
    // Up to eight chunks per batch, including decodes. A failed or revoked
    // batch drains before returning so no late object writes can follow the receipt.
    const RESTORE_IO: usize = 8;
    let batches = pg(tx.query_raw(OBJECTS, std::iter::empty::<&str>()).await)?.chunks(RESTORE_IO);
    pin_mut!(batches);
    while let Some(rows) = batches.next().await {
        let writes = rows.into_iter().map(|row| async move {
            let row = pg(row)?;
            check()?;
            let key: &str = row.get(0);
            let hash: &str = row.get(1);
            let name = format!("objects/{key}");
            let part = p.part(&name)?;
            require(
                part.sha256 == hash && part.size == row.get::<_, i32>(2) as u64,
                INTEGRITY,
            )?;
            // small() authenticates the bytes against this manifest entry.
            // Volume::put independently checks the database hash before and
            // after the write, for both local storage and S3.
            let package = p.clone();
            let raw = tokio::task::spawn_blocking(move || {
                package.small(&name, daydream_platform::volume::CHUNK)
            })
            .await
            .map_err(|_| IO)??;
            check()?;
            disk.put(key, hash, raw)
                .await
                .map_err(|_| "TARGET_OBJECT_WRITE_FAILED")
        });
        for result in join_all(writes).await {
            result?;
            count += 1;
        }
        check()?;
    }
    require(
        count
            == p.manifest
                .files
                .keys()
                .filter(|n| n.starts_with("objects/"))
                .count(),
        INTEGRITY,
    )
}

pub async fn empty_views(dbs: &mut [Source]) -> Result<Vec<View<'_>>> {
    let mut out = Vec::new();
    for d in dbs {
        let tx = pg(d.db.transaction().await)?;
        let occupied=pg(tx.query_opt("SELECT FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
      WHERE n.nspname<>$1 AND n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND relkind IN ('r','p','m','f') LIMIT 1",&[&d.schema.schema]).await)?;
        require(occupied.is_none(), "TARGET_DATABASE_NOT_EMPTY")?;
        let names = tables(&tx, &d.schema.schema).await?;
        require(!names.is_empty(), "NO_SCHEMA_TEMPLATE")?;
        set_path(&tx, &d.schema.schema).await?;
        for name in &names {
            let t = ident(name)?;
            pg(tx
                .batch_execute(&format!("LOCK TABLE {t} IN ACCESS EXCLUSIVE MODE NOWAIT"))
                .await)?;
            require(
                pg(tx
                    .query_opt(&format!("SELECT 1 FROM {t} LIMIT 1"), &[])
                    .await)?
                .is_none(),
                "TARGET_DATABASE_NOT_EMPTY",
            )?;
        }
        out.push(View {
            name: d.name.clone(),
            schema: d.schema.clone(),
            tx,
        });
    }
    Ok(out)
}
pub async fn restore(
    v: &View<'_>,
    expected: &Database,
    p: &Package,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let actual = describe(v).await?;
    require(
        actual.profile == expected.profile
            && actual.major == expected.major
            && actual.extensions == expected.extensions
            && actual.owner_grants == expected.owner_grants
            && actual.tables.len() == expected.tables.len()
            && actual.sequences.keys().eq(expected.sequences.keys()),
        WRONG,
    )?;
    for (name, def) in &actual.tables {
        let original = expected.tables.get(name).ok_or(WRONG)?;
        require(
            def.columns == original.columns
                && def.definition == original.definition
                && def.dependencies == original.dependencies
                && def.keep == original.keep,
            WRONG,
        )?;
    }
    let tx = &v.tx;
    pg(tx.batch_execute("SET CONSTRAINTS ALL DEFERRED").await)?;
    if v.name == "hotel" {
        // COPY replays both projections verbatim. Keep both trigger changes
        // transactional so a failed import cannot leave either disabled.
        pg(tx
            .batch_execute("ALTER TABLE journal DISABLE TRIGGER journal_sizes;ALTER TABLE traveler DISABLE TRIGGER recovery_profiles")
            .await)?;
    }
    let mut done = BTreeSet::new();
    while done.len() < expected.tables.len() {
        let (name, t) = expected
            .tables
            .iter()
            .find(|(key, t)| !done.contains(*key) && t.dependencies.is_subset(&done))
            .ok_or("UNSUPPORTED_FK_CYCLE")?;
        done.insert(name.clone());
        if !t.keep {
            continue;
        }
        let stmt = format!("COPY {} ({}) FROM STDIN", ident(name)?, t.columns);
        let entry = p.part(&format!("db/{}/{name}", v.name))?;
        let sink = pg(tx.copy_in::<_, Cursor<Vec<u8>>>(&*stmt).await)?;
        pin_mut!(sink);
        let mut hash = Sha256::new();
        for id in &entry.blocks {
            check()?;
            let data = p.read(id)?;
            hash.update(&data);
            pg(sink.send(Cursor::new(data)).await)?;
        }
        require(format!("{:x}", hash.finalize()) == entry.sha256, INTEGRITY)?;
        let rows = pg(sink.as_mut().finish().await)?;
        require(rows == t.rows, "ROW_COUNT_MISMATCH")?;
    }
    // setval is not transactional. Only empty, explicitly paired recovery databases
    // are accepted. A failed run must be discarded, never treated as a standby.
    for (name, (value, called)) in &expected.sequences {
        let quoted = ident(name)?;
        pg(tx
            .query_one(
                "SELECT setval($1::text::regclass,$2,$3)",
                &[&quoted, &value, &called],
            )
            .await)?;
    }
    if v.name == "hotel" {
        pg(tx.batch_execute("ALTER TABLE journal ENABLE TRIGGER journal_sizes; ALTER TABLE traveler ENABLE TRIGGER recovery_profiles; UPDATE hotel_instance SET epoch=epoch+1,login_revision=login_revision+1;
      UPDATE background_choice SET revision=gen_random_uuid(),pending_until=NULL;
      UPDATE verify_job SET status='cancelled',problem='TRANSFER_RESTART_REQUIRED',
          updated=clock_timestamp(),finished=clock_timestamp() WHERE status IN ('queued','running');
      UPDATE sync_object_key SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL;
      UPDATE attachment SET cancelled=true WHERE committed IS NULL;
      UPDATE build_job SET status='blocked',claimed=NULL WHERE status IN ('queued','building');").await)?;
    }
    identity::invalidate(v).await?;
    pg(tx.batch_execute("SET CONSTRAINTS ALL IMMEDIATE").await)?;
    for (name, t) in &expected.tables {
        let actual: i64 = pg(tx
            .query_one(&format!("SELECT count(*) FROM {}", ident(name)?), &[])
            .await)?
        .get(0);
        require(actual as u64 == t.rows, "ROW_COUNT_MISMATCH")?;
    }
    Ok(())
}
