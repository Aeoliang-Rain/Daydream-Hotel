//! Studio tasks bind to the authenticated source actor, live dream and grant.
//! Long-lived content is versioned in the same journal as checkpoints.
//! No private record payload is exposed to the maintenance surface.
use super::*;
use base64::engine::general_purpose::STANDARD;
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::Row;
mod package;
mod task;
use package::{Attachment, Document, Record};
use task::Task;
const BAD: Fault = Fault(400, "INVALID_DATA_PACKAGE");
const RULE: Fault = Fault(400, "INVALID_MIGRATION");
const DENIED: Fault = Fault(403, "DENIED");
const TASK: Fault = Fault(409, "DATA_TASK_EXPIRED");
const CLASH: Fault = Fault(409, "BATCH_CONFLICT");
const STALE: Fault = Fault(409, "DATA_BASELINE_CHANGED");
const DISABLED: Fault = Fault(409, "DATA_MAINTENANCE_DISABLED");
const REVIEW: Fault = Fault(409, "REVIEW_REQUIRED");
const CORRUPT: Fault = Fault(503, "DATA_CONTENT_DAMAGED");
const PERMISSIONS: [&str; 7] = [
    "read", "import", "export", "migrate", "publish", "policy", "quota",
];
const BLOCK: usize = 256 * 1024;
const MAX: usize = 32 * 1024 * 1024;

fn decode(key: &str) -> Res<[u8; 32]> {
    URL_SAFE_NO_PAD
        .decode(key)
        .ok()
        .and_then(|v| v.try_into().ok())
        .filter(|k: &[u8; 32]| k.iter().any(|x| *x != 0))
        .ok_or(BAD)
}

pub(super) async fn initialize(db: &Object) -> Res<Option<[u8; 32]>> {
    let Ok(raw) = env::var("HOTEL_DATA_KEY") else {
        return Ok(None);
    };
    let key = decode(&raw)?;
    let fingerprint = digest(&key);
    db.execute(
        "INSERT INTO studio_key(fingerprint) VALUES($1) ON CONFLICT DO NOTHING",
        &[&fingerprint],
    )
    .await?;
    if db
        .query_opt(
            "SELECT FROM studio_key WHERE fingerprint=$1",
            &[&fingerprint],
        )
        .await?
        .is_none()
    {
        return Err(DISABLED);
    }
    Ok(Some(key))
}

fn cipher(key: &[u8; 32]) -> Res<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| BAD)?,
    ))
}
fn seal(key: &[u8; 32], context: &str, b: &[u8]) -> Res<Vec<u8>> {
    let mut n = [0u8; 12];
    SystemRandom::new().fill(&mut n).map_err(|_| CORRUPT)?;
    let mut data = b.to_vec();
    cipher(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(n),
            aead::Aad::from(context.as_bytes()),
            &mut data,
        )
        .map_err(|_| CORRUPT)?;
    let mut out = n.to_vec();
    out.extend(data);
    Ok(out)
}
fn open(key: &[u8; 32], context: &str, input: &[u8]) -> Res<Vec<u8>> {
    if input.len() < 28 {
        return Err(BAD);
    }
    let n = aead::Nonce::try_assume_unique_for_key(&input[..12]).map_err(|_| BAD)?;
    let mut data = input[12..].to_vec();
    let len = cipher(key)?
        .open_in_place(n, aead::Aad::from(context.as_bytes()), &mut data)
        .map_err(|_| BAD)?
        .len();
    data.truncate(len);
    Ok(data)
}

struct Access {
    actor: Uuid,
    app: Uuid,
    owner: Uuid,
    title: String,
    permissions: Vec<String>,
    issued: Uuid,
    expires: Option<String>,
    authority: i64,
    current: Option<String>,
    instance: Uuid,
}
impl Access {
    fn require(&self, op: &str) -> Res<()> {
        if op == "read" || self.permissions.iter().any(|k| k == op) {
            Ok(())
        } else {
            Err(DENIED)
        }
    }
    async fn check(&self, t: &Transaction<'_>) -> Res<()> {
        if self.actor!=self.owner && t.query_opt("SELECT 1 FROM studio_delegate WHERE actor=$1 AND dream=$2 AND issued=$3 AND expires>clock_timestamp() FOR SHARE",&[&self.actor,&self.app,&self.issued]).await?.is_none(){return Err(DENIED)}
        Ok(())
    }
    async fn load(
        t: &Transaction<'_>,
        instance: Uuid,
        actor: Uuid,
        app: Uuid,
        write: bool,
    ) -> Res<Self> {
        let lock = if write { "UPDATE" } else { "SHARE" };
        let r = t
            .query_opt(
                &format!(
                    "SELECT owner_id,title,current_digest,coalesce(a.revision,0) FROM dream d
       LEFT JOIN studio_authority a ON a.dream=d.id WHERE d.id=$1 FOR {lock} OF d"
                ),
                &[&app],
            )
            .await?
            .ok_or(DENIED)?;
        let owner = r.get(0);
        let (permissions, issued, expires) = if owner == actor {
            (
                PERMISSIONS.iter().map(|s| s.to_string()).collect(),
                owner,
                None,
            )
        } else {
            let x=t.query_opt("SELECT permissions,issued,expires::text FROM studio_delegate WHERE dream=$1 AND actor=$2 AND grantor=$3 AND expires>clock_timestamp() FOR SHARE",&[&app,&actor,&owner]).await?.ok_or(DENIED)?;
            (x.get(0), x.get(1), Some(x.get(2)))
        };
        Ok(Self {
            actor,
            app,
            owner,
            title: r.get(1),
            current: r.get(2),
            authority: r.get(3),
            instance,
            permissions,
            issued,
            expires,
        })
    }
    fn context(&self, id: Uuid, suffix: &str) -> String {
        format!(
            "studio/v1/{}/{}/{}/{}/{id}/{suffix}",
            self.instance, self.app, self.actor, self.issued
        )
    }
    async fn audit(&self, t: &Transaction<'_>, op: &str, detail: Value) -> Res<()> {
        let event = json!({"dream":self.app,"operation":op,"detail":detail});
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES ($1,'studioData',$2)",
            &[&self.actor, &event],
        )
        .await?;
        Ok(())
    }
    async fn grant(&mut self, t: &Transaction<'_>, v: &Value) -> Res<()> {
        if self.actor != self.owner {
            return Err(DENIED);
        }
        if v["authority"] != self.authority {
            return Err(STALE);
        }
        let actor = id(v, "maintainer")?;
        let hours = v["hours"]
            .as_i64()
            .filter(|n| (0..=8760).contains(n))
            .ok_or(BAD)?;
        if actor == self.owner {
            return Err(DENIED);
        }
        let mut permissions = BTreeSet::new();
        if hours > 0 {
            if t.query_opt(
                "SELECT 1 FROM traveler WHERE id=$1 AND creator AND enabled FOR SHARE SKIP LOCKED",
                &[&actor],
            )
            .await?
            .is_none()
            {
                // The recipient may be waiting to edit this project while
                // holding their own account lock. Do not wait in reverse order.
                if t.query_opt(
                    "SELECT 1 FROM traveler WHERE id=$1 AND creator AND enabled",
                    &[&actor],
                )
                .await?
                .is_some()
                {
                    return Err(STALE);
                }
                return Err(DENIED);
            }
            for p in v["permissions"].as_array().ok_or(BAD)? {
                let p = p.as_str().filter(|k| PERMISSIONS.contains(k)).ok_or(BAD)?;
                permissions.insert(p);
            }
            if permissions.is_empty() {
                return Err(BAD);
            }
            permissions.insert("read");
            t.execute("INSERT INTO studio_delegate(dream,actor,grantor,permissions,expires)
          VALUES ($1,$2,$3,$4,clock_timestamp()+$5::bigint*interval '1 hour')
          ON CONFLICT(dream,actor) DO UPDATE SET issued=gen_random_uuid(),permissions=$4,grantor=$3,expires=excluded.expires",
          &[&self.app,&actor,&self.actor,&permissions.iter().copied().collect::<Vec<_>>(),&hours]).await?;
        } else {
            t.execute(
                "DELETE FROM studio_delegate WHERE dream=$1 AND actor=$2",
                &[&self.app, &actor],
            )
            .await?;
        }
        t.execute(
            "DELETE FROM studio_task WHERE dream=$1 AND actor=$2",
            &[&self.app, &actor],
        )
        .await?;
        self.authority=t.query_one("INSERT INTO studio_authority(dream,revision) VALUES($1,1) ON CONFLICT(dream) DO UPDATE SET revision=studio_authority.revision+1 RETURNING revision",&[&self.app]).await?.get(0);
        self.audit(
            t,
            "grant",
            json!({"maintainer":actor,"permissions":permissions,"hours":hours}),
        )
        .await
    }
}

mod candidate;
pub(crate) const INCOMPATIBLE: Fault = Fault(409, "DATA_MIGRATION_REQUIRED");
pub(crate) fn compatible(m: &Value, schema: i32) -> bool {
    m["dataMigrations"]
        .as_array()
        .is_none_or(|items| items.is_empty() || items.iter().any(|rule| rule["to"] == schema))
}

pub(crate) fn validate_rules(items: &[Value]) -> Res<()> {
    let mut seen = BTreeSet::new();
    if items.len() > 32 {
        return Err(RULE);
    }
    for item in items {
        package::rules(item)?;
        if item.get("package").is_some()
            || !seen.insert((item["from"].as_i64(), item["to"].as_i64()))
        {
            return Err(RULE);
        }
    }
    Ok(())
}
async fn status(t: &Transaction<'_>, a: &Access, enabled: bool) -> Res<Value> {
    let d = package::Dataset::load(t, a).await?;
    let delegates = if a.owner == a.actor {
        list(t.query("SELECT jsonb_build_object('actor',actor,'permissions',permissions,'expires',expires) FROM studio_delegate
  WHERE dream=$1 AND grantor=$2 AND expires>clock_timestamp() ORDER BY expires",&[&a.app,&a.owner]).await?)
    } else {
        json!([])
    };
    let recent=list(t.query("SELECT jsonb_strip_nulls(jsonb_build_object('action',detail->>'operation','at',at,'task',detail->'detail'->>'task'))
   FROM event_log WHERE action='studioData' AND detail->>'dream'=$1 AND (actor=$2 OR $3) ORDER BY n DESC LIMIT 25",&[&a.app.to_string(),&a.actor,&(a.owner==a.actor)]).await?);
    let tasks = Task::list(t, a).await?;
    let size = d.bytes();
    let source = (!d.source.is_empty()).then_some(&d.source);
    Ok(
        json!({"dream":a.app,"title":a.title,"owner":a.owner==a.actor,"permissions":a.permissions,"expires":a.expires,
    "revision":d.revision,"schema":d.schema,"source":source,"records":d.records.len(),"files":d.files.len(),"bytes":size,
    "exportable":{"records":d.records.len(),"files":d.files.len(),"bytes":size,"fields":d.fields()},
    "currentDigest":a.current,"authority":a.authority,"enabled":enabled,"tasks":tasks,"recent":recent,"delegates":delegates}),
    )
}
pub(super) struct PredecodedImport {
    task_id: Uuid,
    fingerprint: String,
    doc: Document,
    files: std::collections::HashMap<String, Vec<u8>>,
}

/// Loads and decodes import attachments (including bounded image thumbnailing)
/// completely OUTSIDE the main write DB transaction so image decoding never pins
/// PostgreSQL pool connections (`SEC-21`). Enforces creator/legal/permission/reauth/
/// `studioPublish` gates before decrypting or acquiring the decode semaphore so
/// unauthorized callers never burn CPU/semaphore slots or get pre-authz oracles.
pub(super) async fn predecode_import(
    s: &Hotel,
    subject: &str,
    envelope: &Value,
) -> Res<Option<PredecodedImport>> {
    let v = &envelope["data"];
    let Ok(op) = field(v, "op", 16) else {
        return Ok(None);
    };
    if !matches!(op, "preview" | "activate") {
        return Ok(None);
    }
    let Some(key) = s.data_key.as_ref() else {
        return Ok(None);
    };
    let Ok(app) = id(v, "dream") else {
        return Ok(None);
    };
    if op == "activate" {
        if envelope["authenticated"]
            .as_u64()
            .filter(|&a| a <= now() && now() - a <= 120)
            .is_none()
        {
            return Ok(None);
        }
        if id(v, "confirmDream").ok() != Some(app) {
            return Ok(None);
        }
    }
    let mut db = s.db().await?;
    let t = db.transaction().await?;
    let Some(user_row) = t
        .query_opt(
            "SELECT id, operator FROM traveler WHERE subject=$1 AND enabled AND creator",
            &[&subject],
        )
        .await?
    else {
        return Ok(None);
    };
    let uid: Uuid = user_row.get(0);
    let operator: bool = user_row.get(1);
    if op == "activate"
        && s.visits
            .require_permission(envelope, uid, "studio", "studioPublish", true)
            .is_err()
    {
        return Ok(None);
    }
    if legal::gate(&t, uid, operator, envelope, "studioData")
        .await
        .is_err()
    {
        return Ok(None);
    }
    let Ok(a) = Access::load(&t, s.instance, uid, app, false).await else {
        return Ok(None);
    };
    if a.require("import").is_err() {
        return Ok(None);
    }
    let Ok(task) = Task::load(&t, &a, v, key).await else {
        return Ok(None);
    };
    if task.state != "ready" || task.kind != "import" {
        return Ok(None);
    }
    if task.opts["package"].is_string()
        && (a.require("publish").is_err()
            || control::allowed(&t, uid, None, "publish").await.is_err())
    {
        return Ok(None);
    }
    let Ok(mut doc) = task.document(&t, &a, key).await else {
        return Ok(None);
    };
    let task_id = task.id;
    let fingerprint = task.fingerprint;
    drop(t);
    drop(db);
    let files = package::predecode_document(&mut doc).await?;
    Ok(Some(PredecodedImport {
        task_id,
        fingerprint,
        doc,
        files,
    }))
}

pub(super) async fn execute(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    v: &Value,
    auth: Option<u64>,
    publication: &builder::Publication,
    predecoded: Option<PredecodedImport>,
) -> Res<Value> {
    let op = field(v, "op", 16)?;
    if op == "projects" {
        return Ok(list(t.query("SELECT jsonb_strip_nulls(jsonb_build_object('dream',d.id,'title',title,'owner',owner_id=$1,
     'permissions',CASE WHEN owner_id=$1 THEN $2::text[] ELSE m.permissions END,'expires',m.expires))
     FROM dream d LEFT JOIN studio_delegate m ON d.id=m.dream AND m.actor=$1 AND m.expires>clock_timestamp() AND d.owner_id=m.grantor
     WHERE d.owner_id=$1 OR m.actor=$1 ORDER BY title,d.id LIMIT 500",&[&uid,&&PERMISSIONS[..]]).await?));
    }
    if matches!(op, "activate" | "grant")
        && auth.filter(|&a| a <= now() && now() - a <= 120).is_none()
    {
        return Err(Fault(403, "REAUTH_REQUIRED"));
    }
    t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
        .await?;
    let mut a = Access::load(
        t,
        s.instance,
        uid,
        id(v, "dream")?,
        matches!(op, "grant" | "begin"),
    )
    .await?;
    if op == "status" {
        return status(t, &a, s.data_key.is_some()).await;
    }
    if op == "grant" {
        // Revocation and SDK-only delegation remain available when data
        // maintenance is disabled. No transfer rights can be added here.
        if s.data_key.is_none() && v["hours"] != 0 {
            let list = v["permissions"].as_array().ok_or(BAD)?;
            if !list.iter().any(|p| p == "policy" || p == "quota")
                || list
                    .iter()
                    .any(|p| !matches!(p.as_str(), Some("read" | "policy" | "quota")))
            {
                return Err(DISABLED);
            }
        }
        a.grant(t, v).await?;
        return status(t, &a, s.data_key.is_some()).await;
    }
    let key = s.data_key.as_ref().ok_or(DISABLED)?;
    t.execute(
        "DELETE FROM studio_task WHERE dream=$1 AND expires<=clock_timestamp()",
        &[&a.app],
    )
    .await?;
    let output = match op {
        "begin" => Task::begin(t, &a, v, key).await?,
        _ => {
            let task = Task::load(t, &a, v, key).await?;
            if matches!(op, "preview" | "activate") {
                candidate::apply(s, t, &a, task, v, publication, predecoded).await?
            } else {
                task.operate(t, &a, key, op, v).await?
            }
        }
    };
    a.check(t).await?;
    Ok(output)
}
pub(super) async fn preflight(
    s: &Hotel,
    api: &forge::Forge,
    subject: &str,
    v: &Value,
) -> Res<Option<forge::Entry>> {
    let db = s.db().await?;
    let app = id(v, "dream")?;
    let candidate=db.query_opt("SELECT p.package FROM studio_task p JOIN dream d ON d.id=p.dream JOIN traveler u ON u.id=p.actor
    WHERE u.subject=$1 AND u.enabled AND u.creator AND p.id=$2 AND p.dream=$3 AND p.state='ready' AND p.expires>clock_timestamp()
      AND p.package IS NOT NULL AND d.source LIKE 'forgejo:%' AND d.owner_id=u.id",&[&subject,&id(v,"task")?,&app]).await?;
    drop(db);
    let Some(r) = candidate else { return Ok(None) };
    let pkg = json!({"dream":app,"digest":r.get::<_,String>(0)});
    api.preflight(&s.pool, s.instance, subject, "publish", &pkg)
        .await
}

pub(super) async fn content(t: &Transaction<'_>, app: Uuid, v: &Value) -> Res<Value> {
    let owner = t
        .query_one("SELECT owner_id FROM dream WHERE id=$1", &[&app])
        .await?
        .get::<_, Uuid>(0);
    const READ: usize = 16 * 1024;
    let n = v["offset"].as_i64().filter(|x| *x >= 0).ok_or(BAD)?;
    let root = package::versions(t, owner, app, "@content/root").await?;
    let meta: Value = if let Some(root) = root.first() {
        serde_json::from_slice(&package::verified(root)?).map_err(|_| CORRUPT)?
    } else {
        json!({"schema":1,"revision":0})
    };
    match v["type"].as_str() {
        Some("list") => {
            let rows=t.query("WITH item AS (SELECT DISTINCT ON(k) k,digest FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k LIKE '@content/row/%' ORDER BY k,change_id DESC)
       SELECT k,digest,payload,replica FROM item JOIN record_blob USING(digest) ORDER BY k LIMIT 51 OFFSET $3",&[&owner,&app,&n]).await?;
            let mut records = vec![];
            let mut len = 0;
            for r in rows.iter().take(50) {
                let bytes = package::verified(r)?;
                if len + bytes.len() + 51 > 24 * 1024 {
                    break;
                }
                len += bytes.len();
                let row: Record = serde_json::from_slice(&bytes).map_err(|_| CORRUPT)?;
                if row.member.is_some() {
                    return Err(CORRUPT);
                }
                records.push(row);
            }
            let next = (records.len() < rows.len()).then_some(n + records.len() as i64);
            Ok(
                json!({"schema":meta["schema"],"revision":meta["revision"],"records":records,"next":next}),
            )
        }
        Some("part") => {
            let id = field(v, "asset", 100)?;
            if !package::identifier(id) || !(n as usize).is_multiple_of(READ) {
                return Err(BAD);
            }
            let read = async |k: String| -> Res<Vec<u8>> {
                let r=t.query_opt("SELECT k,digest,payload,replica FROM (SELECT k,digest FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k=$3 ORDER BY change_id DESC LIMIT 1) v JOIN record_blob USING(digest)",&[&owner,&app,&k]).await?.ok_or(BAD)?;
                package::verified(&r)
            };
            let f: Attachment = serde_json::from_slice(&read(format!("@content/file/{id}")).await?)
                .map_err(|_| CORRUPT)?;
            if f.id != id || (v["thumbnail"] != true && n as usize >= f.bytes) {
                return Err(BAD);
            }
            let (b, mime, total, h) = if v["thumbnail"] == true {
                let b = STANDARD
                    .decode(f.thumbnail.ok_or(BAD)?)
                    .map_err(|_| CORRUPT)?;
                let h = digest(&b);
                let size = b.len();
                let start = n as usize;
                if start >= size {
                    return Err(BAD);
                }
                (
                    b[start..size.min(start + READ)].to_vec(),
                    "image/jpeg".to_string(),
                    size,
                    h,
                )
            } else {
                let full = read(format!("@content/part/{id}/{}", n as usize / BLOCK)).await?;
                let start = n as usize % BLOCK;
                if start >= full.len() {
                    return Err(CORRUPT);
                }
                (
                    full[start..full.len().min(start + READ)].to_vec(),
                    f.kind,
                    f.bytes,
                    f.sha256,
                )
            };
            let end = n as usize + b.len();
            Ok(
                json!({"content":STANDARD.encode(&b),"sha256":digest(&b),"fileSha256":h,"bytes":total,"offset":n,
       "mime":mime,"name":f.name,"next":(end<total).then_some(end)}),
            )
        }
        _ => Err(BAD),
    }
}

pub(super) async fn current_schema(t: &Transaction<'_>, app: Uuid) -> Res<i32> {
    let owner = t
        .query_one("SELECT owner_id FROM dream WHERE id=$1", &[&app])
        .await?
        .get::<_, Uuid>(0);
    let root = package::versions(t, owner, app, "@content/root").await?;
    let Some(row) = root.first() else {
        return Ok(1);
    };
    let meta: Value = serde_json::from_slice(&package::verified(row)?).map_err(|_| CORRUPT)?;
    Ok(meta["schema"].as_i64().ok_or(CORRUPT)? as i32)
}
