use super::*;
use crate::{
    hotel::id,
    volume::{CHUNK, Volume},
};
use base64::engine::general_purpose::STANDARD;
use deadpool_postgres::Transaction;
use futures_util::stream::{self, StreamExt};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_postgres::Row;
use uuid::Uuid;

/// Pre-transaction disk/S3/image/parity results staged outside PostgreSQL
/// transactions so heavy I/O and CPU work never pin DB connections or locks.
#[derive(Default)]
pub(crate) struct FileStage {
    volume_status: Option<Res<Option<(u64, u64)>>>,
    part: Option<PreparedPart>,
    publish: Option<PreparedPublish>,
}

struct PreparedPart {
    file: Uuid,
    part: i32,
    hash: String,
    base_key: String,
    object_key: String,
    bytes_len: i32,
    put_result: Res<()>,
}

struct PreparedThumb {
    hash: String,
    base_key: String,
    object_key: String,
    bytes_len: i32,
}

struct PreparedPublishData {
    thumb: Option<PreparedThumb>,
    stripes: Vec<protection::ComputedStripe>,
}

struct PreparedPublish {
    file: Uuid,
    user: Uuid,
    app: Uuid,
    data_chunks: Vec<(i32, String, String, i32)>,
    outcome: Res<PreparedPublishData>,
}

pub(crate) enum FetchPlan {
    Cached(Value),
    SingleChunk {
        object_key: String,
        hash: String,
        checksum: String,
        kind: String,
        bytes: i32,
    },
    Preview {
        file: Uuid,
        kind: String,
        bytes: i32,
        expected: String,
        pending_reserved: u64,
        thumb: Option<(String, String)>,
        chunks: Vec<(String, String)>,
    },
}

impl FetchPlan {
    pub(crate) fn expected_checksum(&self) -> &str {
        match self {
            Self::Cached(v) => v["checksum"].as_str().unwrap_or_default(),
            Self::SingleChunk { checksum, .. } => checksum,
            Self::Preview { expected, .. } => expected,
        }
    }
}

pub(crate) enum FetchEnvelope {
    Run(Value),
    Privacy {
        security: Option<Value>,
        sync_key: Option<Value>,
    },
    SecureExport {
        shell: Value,
        uid: Uuid,
        detail: Value,
    },
}

pub(crate) struct PendingFetch {
    pub(crate) plan: FetchPlan,
    pub(crate) envelope: FetchEnvelope,
}
const BAD: Fault = Fault(400, "INVALID_FILE");
const MISSING: Fault = Fault(404, "FILE_NOT_FOUND");
const DENY: Fault = Fault(403, "DENIED");
const CORRUPT: Fault = Fault(503, "FILE_CORRUPT");
const CONFLICT: Fault = Fault(409, "IDEMPOTENCY_CONFLICT");
const EXPIRED: Fault = Fault(409, "UPLOAD_EXPIRED");
const FULL: Fault = Fault(507, "STORAGE_FULL");
const QUOTA: Fault = Fault(409, "QUOTA_EXCEEDED");
fn hash(s: &Value) -> Res<&str> {
    s.as_str()
        .filter(|x| {
            x.len() == 64
                && x.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
        .ok_or(BAD)
}
fn text(s: &Value, n: usize) -> Res<&str> {
    s.as_str()
        .filter(|x| !x.trim().is_empty() && x.len() <= n && !x.chars().any(char::is_control))
        .ok_or(BAD)
}
pub(crate) fn valid_filename(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && name.len() <= 240
        && !matches!(trimmed, "." | "..")
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{feff}'
                )
        })
}
pub(super) fn key(user: Uuid, app: Uuid, h: &str) -> String {
    digest(format!("{user}/{app}/{h}").as_bytes())
}
fn count(n: i32) -> usize {
    (n as usize).div_ceil(CHUNK)
}
fn sum(parts: &[Row]) -> String {
    digest(
        parts
            .iter()
            .map(|p| p.get::<_, &str>(1))
            .collect::<Vec<_>>()
            .join("\n")
            .as_bytes(),
    )
}
fn index(v: &Value) -> Res<i32> {
    v["part"]
        .as_i64()
        .filter(|i| (0..2048).contains(i))
        .map(|i| i as i32)
        .ok_or(BAD)
}
async fn grant(t: &Transaction<'_>, user: Uuid, app: Uuid, cap: &str) -> Res<bool> {
    Ok(t.query_opt(
        "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap=$3 FOR SHARE",
        &[&user, &app, &cap],
    )
    .await?
    .is_some())
}
async fn can_inherit(t: &Transaction<'_>, user: Uuid, app: Uuid) -> Res<bool> {
    if !grant(t, user, app, "read").await? {
        return Ok(false);
    }
    match control::allowed(t, user, Some(app), "read").await {
        Ok(()) => Ok(true),
        Err(Fault(403, _)) => Ok(false),
        Err(e) => Err(e),
    }
}
async fn readable(t: &Transaction<'_>, user: Uuid, app: Uuid, record: &str) -> Res<bool> {
    Ok(can_inherit(t, user, app).await?
        && t.query_opt(
            "SELECT 1 FROM live_record_size WHERE traveler_id=$1 AND dream_id=$2 AND k=$3",
            &[&user, &app, &record],
        )
        .await?
        .is_some())
}
async fn parts(t: &tokio_postgres::Transaction<'_>, file: Uuid) -> Res<Vec<Row>> {
    Ok(t.query("SELECT part,hash,object_key,bytes FROM attachment_chunk WHERE file_id=$1 AND part>=0 ORDER BY part",&[&file]).await?)
}
async fn put(
    t: &Transaction<'_>,
    disk: &Volume,
    file: Uuid,
    part: i32,
    k: &str,
    h: &str,
    b: Vec<u8>,
    stage: &mut FileStage,
) -> Res<()> {
    let bytes = b.len() as i32;
    if let Some(row) = t
        .query_opt(
            "SELECT hash FROM attachment_chunk WHERE file_id=$1 AND part=$2",
            &[&file, &part],
        )
        .await?
        && row.get::<_, &str>(0) != h
    {
        return Err(CONFLICT);
    }
    t.execute(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,4))",
        &[&k],
    )
    .await?;
    let current = reclamation::generation(t, k).await?;
    let matched_stage = stage.part.take().filter(|p| {
        p.file == file
            && p.part == part
            && p.hash == h
            && p.base_key == k
            && p.object_key == current
            && p.bytes_len == bytes
    });
    if digest(&b) != h {
        return Err(Fault(400, "BAD_CHECKSUM"));
    }
    let pre = matched_stage.ok_or(CONFLICT)?;
    pre.put_result?;
    t.execute(
        "DELETE FROM chunk_staging WHERE file_id=$1 AND part=$2 AND target=$3 AND object_key=$4",
        &[&file, &part, &disk.target()?, &current],
    )
    .await?;
    t.execute(
        "INSERT INTO attachment_chunk VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
        &[&file, &part, &h, &current, &bytes],
    )
    .await?;
    Ok(())
}
async fn begin(
    t: &Transaction<'_>,
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    v: &Value,
    epoch: i64,
    stage: &mut FileStage,
) -> Res<Value> {
    let request = id(v, "request")?;
    let bytes = v["bytes"]
        .as_i64()
        .filter(|i| (1..=1073741824).contains(i))
        .ok_or(BAD)? as i32;
    let name = text(&v["name"], 240)?;
    if !valid_filename(name) {
        return Err(BAD);
    }
    let kind = text(&v["kind"], 40)?;
    if !matches!(
        kind,
        "image/png"
            | "image/jpeg"
            | "image/webp"
            | "application/octet-stream"
            | "text/plain"
            | "application/pdf"
            | "application/ciphertext"
    ) {
        return Err(BAD);
    }
    if kind.starts_with("image/") && bytes > 16 * 1024 * 1024 {
        return Err(Fault(413, "IMAGE_TOO_LARGE"));
    }
    let record = if v["recordKey"].is_null() {
        None
    } else {
        let k = text(&v["recordKey"], 128)?;
        if k.starts_with("@file/")
            || k.starts_with("@sealed/")
            || k.starts_with("@record/")
            || !readable(t, user, app, k).await?
        {
            return Err(DENY);
        }
        Some(k)
    };
    let expected = hash(&v["checksum"])?;
    if let Some(old)=t.query_opt("SELECT id,name,kind,bytes,expected,record_key,epoch,committed IS NOT NULL, cancelled OR expires<=now() FROM attachment WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3",&[&user,&app,&request]).await?{
 if old.get::<_,&str>(1)!=name||old.get::<_,&str>(2)!=kind||old.get::<_,i32>(3)!=bytes||old.get::<_,&str>(4)!=expected||old.get::<_,Option<&str>>(5)!=record||old.get::<_,i64>(6)!=epoch{return Err(CONFLICT)}
 let file:Uuid=old.get(0);
 let done:bool=old.get(7);
 if !done && old.get::<_,bool>(8){return Err(EXPIRED)}
 let received=parts(t,file).await?.into_iter().map(|p|p.get::<_,i32>(0)).collect::<Vec<_>>();
 return Ok(json!({"id":file,"received":received,"committed":done}))
 }
    control::check_upload(t, user, app, bytes).await?;
    let vol_status = match stage.volume_status.take() {
        Some(res) => res?,
        None => disk.status().await?,
    };
    if disk.kind() == "local" {
        t.execute("SELECT pg_advisory_xact_lock(208004)", &[])
            .await?;
        let in_flight = reclamation::reserved(t).await?;
        if vol_status.is_some_and(|(free, reserve)| {
            free.saturating_sub(reserve).saturating_sub(in_flight) < bytes as u64
        }) {
            return Err(FULL);
        }
    }
    if control::limits(t, user, app, true)
        .await?
        .remaining
        .is_some_and(|n| n < bytes as i64)
    {
        return Err(QUOTA);
    }
    if t.query_one("SELECT count(*) FROM attachment WHERE traveler_id=$1 AND committed IS NULL AND NOT cancelled AND expires>now() AND epoch=$2",&[&user,&epoch]).await?.get::<_,i64>(0)>=12{return Err(Fault(429,"UPLOAD_LIMIT"))}
    let file:Uuid=t.query_one("INSERT INTO attachment(traveler_id,dream_id,request_id,bytes,kind,name,record_key,epoch,expected) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id",&[&user,&app,&request,&bytes,&kind,&name,&record,&epoch,&expected]).await?.get(0);
    Ok(json!({"id":file,"committed":false,"received":[]}))
}
async fn render_chunks(
    disk: &Volume,
    chunks: &[(String, String)],
    kind: &str,
    edge: u32,
) -> Res<Vec<u8>> {
    static JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let slot = JOBS.try_acquire().map_err(|_| Fault(429, "PREVIEW_BUSY"))?;
    let format = image::ImageFormat::from_mime_type(kind)
        .filter(|_| kind.starts_with("image/"))
        .ok_or(BAD)?;
    if chunks.len() > 32 {
        return Err(BAD);
    }
    let loaded: Vec<Res<(usize, Vec<u8>)>> = stream::iter(
        chunks
            .to_vec()
            .into_iter()
            .enumerate()
            .map(|(i, (h, k))| async move {
                let bytes = disk.read(&k, &h).await?;
                Ok((i, bytes))
            }),
    )
    .buffer_unordered(4)
    .collect()
    .await;
    let mut ordered = Vec::with_capacity(loaded.len());
    for item in loaded {
        ordered.push(item?);
    }
    ordered.sort_unstable_by_key(|(i, _)| *i);
    let mut buf = Vec::new();
    for (_, part) in ordered {
        buf.extend(part);
    }
    tokio::task::spawn_blocking(move || {
        let _guard = slot;
        let mut reader = image::ImageReader::with_format(std::io::Cursor::new(buf), format);
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(8192);
        limits.max_image_height = Some(8192);
        limits.max_alloc = Some(96 * 1024 * 1024);
        reader.limits(limits);
        let image = reader.decode().map_err(|_| BAD)?;
        let mut size = edge;
        loop {
            let small = image.thumbnail(size, size).to_rgb8();
            let mut bytes = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut bytes, 82)
                .encode_image(&small)
                .map_err(|_| BAD)?;
            if bytes.len() <= CHUNK {
                return Ok(bytes);
            }
            size /= 2;
            if size < 96 {
                return Err(BAD);
            }
        }
    })
    .await
    .map_err(|_| BAD)?
}

// Only high-resolution renderings use this RAM-only cache. Each slot is
// independent, so administrative sampling never acquires two locks at once.
type PreviewSlot = tokio::sync::Mutex<Option<(Uuid, Vec<u8>)>>;
static PREVIEWS: std::sync::LazyLock<[PreviewSlot; 16]> =
    std::sync::LazyLock::new(|| std::array::from_fn(|_| tokio::sync::Mutex::new(None)));

// Rendering is serialized per cache stripe, separately from the short read lock.
// Waiters recheck the cache after the first render. Distinct images still use
// the bounded decoder pool, and a cancelled render releases its guard.
static RENDERING: std::sync::LazyLock<[tokio::sync::Mutex<()>; 64]> =
    std::sync::LazyLock::new(|| std::array::from_fn(|_| tokio::sync::Mutex::new(())));

static GENERATED: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static CACHE_BYTES: AtomicU64 = AtomicU64::new(0);
static CACHE_ENTRIES: AtomicU64 = AtomicU64::new(0);

fn set_preview_slot(slot: &mut Option<(Uuid, Vec<u8>)>, next: Option<(Uuid, Vec<u8>)>) -> u64 {
    let released = if let Some((_, old)) = slot.take() {
        let len = old.len() as u64;
        CACHE_BYTES.fetch_sub(len, Ordering::Relaxed);
        CACHE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
        len
    } else {
        0
    };
    if let Some((id, data)) = next {
        let len = data.len() as u64;
        *slot = Some((id, data));
        CACHE_BYTES.fetch_add(len, Ordering::Relaxed);
        CACHE_ENTRIES.fetch_add(1, Ordering::Relaxed);
    }
    released
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreviewMode {
    Thumbnail,
    Temporary,
    Cache,
}

fn preview_mode(free: u64, pending: u64, reserve: u64, warning: u64) -> PreviewMode {
    let remaining = free.saturating_sub(pending);
    if remaining <= reserve {
        PreviewMode::Thumbnail
    } else if remaining <= warning.max(reserve.saturating_add(CHUNK as u64)) {
        // Allow a one-off view but do not immediately repopulate a cache
        // evicted by the cleanup worker. Include active upload reservations.
        PreviewMode::Temporary
    } else {
        PreviewMode::Cache
    }
}

async fn preview_capacity_out_of_tx(disk: &Volume, pending: u64) -> Res<PreviewMode> {
    let Some((free, reserve)) = disk.status().await? else {
        // Unknown S3 quota does not imply exhaustion. This is a RAM-only cache.
        return Ok(PreviewMode::Cache);
    };
    Ok(preview_mode(
        free,
        pending,
        reserve,
        disk.capacity().1.unwrap_or(reserve),
    ))
}

pub async fn cache_status() -> Value {
    json!({
        "kind": "memory",
        "bytes": CACHE_BYTES.load(Ordering::Relaxed),
        "entries": CACHE_ENTRIES.load(Ordering::Relaxed),
        "generated": GENERATED.load(Ordering::Relaxed),
        "hits": HITS.load(Ordering::Relaxed),
        "maxBytes": PREVIEWS.len() * CHUNK,
        "released": 0u64,
    })
}
pub async fn purge_preview(dry_run: bool) -> Value {
    if dry_run {
        return cache_status().await;
    }
    let mut released = 0_u64;
    for slot in PREVIEWS.iter() {
        let mut item = slot.lock().await;
        released += set_preview_slot(&mut item, None);
    }
    json!({
        "kind": "memory",
        "bytes": CACHE_BYTES.load(Ordering::Relaxed),
        "entries": CACHE_ENTRIES.load(Ordering::Relaxed),
        "generated": GENERATED.load(Ordering::Relaxed),
        "hits": HITS.load(Ordering::Relaxed),
        "maxBytes": PREVIEWS.len() * CHUNK,
        "released": released,
    })
}
async fn preview_cached(file: Uuid) -> Option<Vec<u8>> {
    let slot = PREVIEWS[file.as_bytes()[0] as usize % PREVIEWS.len()]
        .lock()
        .await;
    if let Some((id, data)) = slot.as_ref()
        && *id == file
    {
        HITS.fetch_add(1, Ordering::Relaxed);
        return Some(data.clone());
    }
    None
}
/// Phase 1 of `fileRead`: validates attachment visibility and collects chunk
/// coordinates inside the DB transaction with ZERO disk/S3/image I/O.
pub(super) async fn plan_fetch(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    v: &Value,
) -> Res<FetchPlan> {
    let file = id(v, "id")?;
    let row=t.query_opt("SELECT kind,bytes,record_key,expected FROM visible_attachment WHERE id=$1 AND traveler_id=$2 AND dream_id=$3",&[&file,&user,&app]).await?.ok_or(MISSING)?;
    if let Some(k) = row.get::<_, Option<&str>>(2)
        && !readable(t, user, app, k).await?
    {
        return Err(MISSING);
    }
    let kind: String = row.get(0);
    let bytes: i32 = row.get(1);
    let expected: String = row.get(3);
    let variant = v["variant"].as_str().unwrap_or("original");
    if variant == "preview"
        && kind.starts_with("image/")
        && let Some(cached) = preview_cached(file).await
    {
        return Ok(FetchPlan::Cached(json!({
            "data": STANDARD.encode(&cached),
            "checksum": expected,
            "sha256": digest(&cached),
            "kind": "image/jpeg",
            "bytes": bytes,
        })));
    }
    match variant {
        "original" => {
            let part = index(v)?;
            let chunk = t
                .query_opt(
                    "SELECT hash,object_key FROM attachment_chunk WHERE file_id=$1 AND part=$2",
                    &[&file, &part],
                )
                .await?
                .ok_or(MISSING)?;
            Ok(FetchPlan::SingleChunk {
                hash: chunk.get(0),
                object_key: chunk.get(1),
                checksum: expected,
                kind,
                bytes,
            })
        }
        "thumbnail" => {
            let chunk = t
                .query_opt(
                    "SELECT hash,object_key FROM attachment_chunk WHERE file_id=$1 AND part=-1",
                    &[&file],
                )
                .await?
                .ok_or(MISSING)?;
            Ok(FetchPlan::SingleChunk {
                hash: chunk.get(0),
                object_key: chunk.get(1),
                checksum: expected,
                kind: "image/jpeg".to_owned(),
                bytes,
            })
        }
        "preview" if kind.starts_with("image/") => {
            let pending_reserved = reclamation::reserved(t).await?;
            let thumb = t
                .query_opt(
                    "SELECT hash,object_key FROM attachment_chunk WHERE file_id=$1 AND part=-1",
                    &[&file],
                )
                .await?
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)));
            let pieces = parts(t, file).await?;
            if sum(&pieces) != expected {
                return Err(CORRUPT);
            }
            let chunks = pieces
                .into_iter()
                .map(|r| (r.get::<_, String>(1), r.get::<_, String>(2)))
                .collect();
            Ok(FetchPlan::Preview {
                file,
                kind,
                bytes,
                expected,
                pending_reserved,
                thumb,
                chunks,
            })
        }
        _ => Err(BAD),
    }
}

/// Phase 2 of `fileRead`: performs disk/S3 reads and preview image decoding
/// completely outside any PostgreSQL transaction.
pub(crate) async fn finish_fetch(plan: FetchPlan, disk: &Volume) -> Res<Value> {
    match plan {
        FetchPlan::Cached(v) => Ok(v),
        FetchPlan::SingleChunk {
            object_key,
            hash,
            checksum,
            kind,
            bytes,
        } => {
            let data = disk.read(&object_key, &hash).await?;
            Ok(json!({
                "data": STANDARD.encode(&data),
                "checksum": checksum,
                "sha256": digest(&data),
                "kind": kind,
                "bytes": bytes,
            }))
        }
        FetchPlan::Preview {
            file,
            kind,
            bytes,
            expected,
            pending_reserved,
            thumb,
            chunks,
        } => {
            let _render = RENDERING[file.as_bytes()[0] as usize % RENDERING.len()]
                .lock()
                .await;
            if let Some(hit) = preview_cached(file).await {
                return Ok(json!({
                    "data": STANDARD.encode(&hit),
                    "checksum": expected,
                    "sha256": digest(&hit),
                    "kind": "image/jpeg",
                    "bytes": bytes,
                }));
            }
            let mode = preview_capacity_out_of_tx(disk, pending_reserved).await?;
            let data = if mode == PreviewMode::Thumbnail {
                let (h, k) = thumb.ok_or(MISSING)?;
                disk.read(&k, &h).await?
            } else {
                let rendered = render_chunks(disk, &chunks, &kind, 1280).await?;
                GENERATED.fetch_add(1, Ordering::Relaxed);
                if mode == PreviewMode::Cache
                    && preview_capacity_out_of_tx(disk, pending_reserved).await?
                        == PreviewMode::Cache
                {
                    let mut slot = PREVIEWS[file.as_bytes()[0] as usize % PREVIEWS.len()]
                        .lock()
                        .await;
                    set_preview_slot(&mut slot, Some((file, rendered.clone())));
                }
                rendered
            };
            Ok(json!({
                "data": STANDARD.encode(&data),
                "checksum": expected,
                "sha256": digest(&data),
                "kind": "image/jpeg",
                "bytes": bytes,
            }))
        }
    }
}

pub(crate) async fn complete_fetch(
    pool: &deadpool_postgres::Pool,
    disk: &Volume,
    pending: PendingFetch,
) -> Res<Value> {
    let value = finish_fetch(pending.plan, disk).await?;
    match pending.envelope {
        FetchEnvelope::Run(mut shell) => {
            shell["result"] = value;
            Ok(shell)
        }
        FetchEnvelope::Privacy { security, sync_key } => {
            let mut out = json!({"state": "approved", "value": value});
            if let Some(sec) = security {
                out["security"] = sec;
            }
            if let Some(sk) = sync_key {
                out["syncKey"] = sk;
            }
            Ok(out)
        }
        FetchEnvelope::SecureExport {
            mut shell,
            uid,
            detail,
        } => {
            let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
            let t = db.transaction().await?;
            t.execute(
                "INSERT INTO event_log(actor,action,detail) VALUES($1,'secureExport',$2)",
                &[&uid, &detail],
            )
            .await?;
            t.commit().await?;
            shell["result"] = json!({"allowed": true});
            Ok(shell)
        }
    }
}

async fn precompute_publish_io(
    pool: &deadpool_postgres::Pool,
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    file: Uuid,
    kind: &str,
    data_chunks: &[(i32, String, String, i32)],
) -> Res<PreparedPublishData> {
    let mut all_refs: Vec<protection::ChunkRef> = data_chunks
        .iter()
        .map(|(_, h, k, b)| protection::ChunkRef {
            hash: h.clone(),
            object_key: k.clone(),
            bytes: *b,
        })
        .collect();
    let thumb = if kind.starts_with("image/") {
        let img_chunks: Vec<(String, String)> = data_chunks
            .iter()
            .map(|(_, h, k, _)| (h.clone(), k.clone()))
            .collect();
        let bytes = render_chunks(disk, &img_chunks, kind, 160).await?;
        let bytes_len = bytes.len() as i32;
        let thumb_hash = digest(&bytes);
        let thumb_base = key(user, app, &thumb_hash);
        let thumb_key = {
            let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
            let t = db.transaction().await?;
            let generation =
                reclamation::reserve_part(&t, disk, file, -1, &thumb_base, &thumb_hash, bytes_len)
                    .await?;
            t.commit().await?;
            generation
        };
        staged_write(disk, &thumb_key, &thumb_hash, bytes).await?;
        all_refs.push(protection::ChunkRef {
            hash: thumb_hash.clone(),
            object_key: thumb_key.clone(),
            bytes: bytes_len,
        });
        Some(PreparedThumb {
            hash: thumb_hash,
            base_key: thumb_base,
            object_key: thumb_key,
            bytes_len,
        })
    } else {
        None
    };
    let stripes = protection::compute_stripes(disk, user, app, &all_refs).await?;
    Ok(PreparedPublishData { thumb, stripes })
}

async fn staged_write(disk: &Volume, key: &str, hash: &str, bytes: Vec<u8>) -> Res<()> {
    // Stay well inside the reservation lifetime, even if the storage service stalls.
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        disk.put(key, hash, bytes),
    )
    .await
    .map_err(|_| Fault(503, "STORAGE_TIMEOUT"))?
}

/// Performs upload disk/S3/image/parity I/O completely OUTSIDE the main write
/// PostgreSQL transaction. Any disk/S3 error is stored inside
/// `FileStage` and surfaced only after authoritative authz checks run in the
/// main transaction so pre-authz error precedence never changes.
pub(crate) async fn prestage(
    pool: &deadpool_postgres::Pool,
    disk: &Volume,
    subject: &str,
    cmd: &str,
    envelope: &Value,
) -> FileStage {
    let mut stage = FileStage::default();
    let data = &envelope["data"];
    let (effective_cmd, op) = match cmd {
        "fileBegin" | "filePart" | "fileCommit" => (cmd, data),
        "privacyRead" => match data["operation"]["command"].as_str() {
            Some(c @ ("fileBegin" | "filePart" | "fileCommit")) => (c, &data["operation"]),
            Some("vaultPut") => ("vaultPut", &data["operation"]),
            _ => return stage,
        },
        "sealed" => match data["sealed"]["action"].as_str() {
            Some(c @ ("fileBegin" | "filePart")) => (c, &data["sealed"]),
            Some("send") => ("secureSend", &data["sealed"]),
            _ => return stage,
        },
        _ => return stage,
    };
    if effective_cmd == "fileBegin" {
        stage.volume_status = Some(disk.status().await);
        return stage;
    }
    let Ok(app) = id(data, "dream") else {
        return stage;
    };
    if effective_cmd == "filePart" {
        let (Ok(file), Ok(request), Ok(part), Ok(h), Some(raw_b64)) = (
            id(op, "id"),
            id(op, "request"),
            index(op),
            hash(&op["sha256"]),
            op["data"].as_str(),
        ) else {
            return stage;
        };
        let Ok(bytes) = STANDARD.decode(raw_b64) else {
            return stage;
        };
        if bytes.len() > CHUNK || digest(&bytes) != h {
            return stage;
        }
        let lookup = async {
            let mut db = pool.get().await.ok()?;
            let t = db.transaction().await.ok()?;
            let uid: Uuid = t
                .query_opt(
                    "SELECT id FROM traveler WHERE subject=$1 AND enabled",
                    &[&subject],
                )
                .await
                .ok()??
                .get(0);
            control::lock(&t, false).await.ok()?;
            hotel::check_upload_context(&t, uid, app, envelope, cmd)
                .await
                .ok()?;
            if !grant(&t, uid, app, "open").await.ok()? {
                return None;
            }
            if control::allowed(&t, uid, Some(app), "fileUpload")
                .await
                .is_err()
            {
                return None;
            }
            let has_upload_grant = grant(&t, uid, app, "fileUpload").await.ok()?;
            if !has_upload_grant && cmd != "sealed" {
                let sess = login(envelope)?;
                let ok_consent = t
                    .query_opt(
                        "SELECT 1 FROM upload_consent
                         WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3
                           AND login_session=$4 AND epoch=(SELECT epoch FROM hotel_instance)
                           AND expires>clock_timestamp()",
                        &[&uid, &app, &request, &sess],
                    )
                    .await
                    .ok()?
                    .is_some();
                if !ok_consent {
                    return None;
                }
            }
            let row = t
                .query_opt(
                    "SELECT a.bytes, a.epoch=(SELECT epoch FROM hotel_instance)
                     FROM attachment a
                     WHERE a.id=$1 AND a.traveler_id=$2 AND a.dream_id=$3 AND a.request_id=$4
                       AND a.committed IS NULL AND NOT a.cancelled AND a.expires>clock_timestamp()
                       AND $5 = EXISTS(SELECT 1 FROM secure_media sm WHERE sm.file_id=a.id)
                       AND $6 = EXISTS(SELECT 1 FROM cloud_folder cf WHERE cf.file_id=a.id)
                       FOR SHARE OF a",
                    &[
                        &file,
                        &uid,
                        &app,
                        &request,
                        &(cmd == "sealed"),
                        &(cmd == "privacyRead"),
                    ],
                )
                .await
                .ok()??;
            if !row.get::<_, bool>(1) {
                return None;
            }
            let total_bytes = row.get::<_, i32>(0) as usize;
            let expected_len = total_bytes.saturating_sub(part as usize * CHUNK).min(CHUNK);
            if expected_len == 0 || bytes.len() != expected_len {
                return None;
            }
            let existing = t
                .query_opt(
                    "SELECT hash, object_key FROM attachment_chunk WHERE file_id=$1 AND part=$2",
                    &[&file, &part],
                )
                .await
                .ok()?;
            let base_key = key(uid, app, h);
            let current = reclamation::generation(&t, &base_key).await.ok()?;
            let already_saved = match existing {
                Some(r) => {
                    if r.get::<_, &str>(0) != h {
                        return None;
                    }
                    r.get::<_, String>(1) == current
                }
                None => false,
            };
            let object = if already_saved {
                current
            } else {
                let reserved = reclamation::reserve_part(
                    &t,
                    disk,
                    file,
                    part,
                    &base_key,
                    h,
                    bytes.len() as i32,
                )
                .await
                .ok()?;
                t.commit().await.ok()?;
                reserved
            };
            Some((base_key, object, already_saved))
        }
        .await;
        if let Some((base_key, object_key, already_saved)) = lookup {
            let bytes_len = bytes.len() as i32;
            let put_result = if already_saved {
                Ok(())
            } else {
                staged_write(disk, &object_key, h, bytes).await
            };
            stage.part = Some(PreparedPart {
                file,
                part,
                hash: h.to_owned(),
                base_key,
                object_key,
                bytes_len,
                put_result,
            });
        }
        return stage;
    }

    // Commit / publish paths: fileCommit, vaultPut (with file), secureSend (with media).
    let (file, req_filter): (Uuid, Option<Uuid>) = match effective_cmd {
        "fileCommit" => {
            let (Ok(f), Ok(r)) = (id(op, "id"), id(op, "request")) else {
                return stage;
            };
            (f, Some(r))
        }
        "vaultPut" => {
            let Some(f) = op["packet"]["body"]["scope"]["file"]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                return stage;
            };
            (f, None)
        }
        "secureSend" => {
            let Some(f) = op["packet"]["mediaIds"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                return stage;
            };
            (f, None)
        }
        _ => return stage,
    };

    let lookup = async {
        let mut db = pool.get().await.ok()?;
        let t = db.transaction().await.ok()?;
        let uid: Uuid = t
            .query_opt(
                "SELECT id FROM traveler WHERE subject=$1 AND enabled",
                &[&subject],
            )
            .await
            .ok()??
            .get(0);
        control::lock(&t, false).await.ok()?;
        hotel::check_upload_context(&t, uid, app, envelope, cmd).await.ok()?;
        if !grant(&t, uid, app, "open").await.ok()? {
            return None;
        }
        if control::allowed(&t, uid, Some(app), "fileUpload")
            .await
            .is_err()
        {
            return None;
        }
        let row = t
            .query_opt(
                "SELECT a.bytes, a.kind, a.expected
                 FROM attachment a
                 WHERE a.id=$1 AND a.traveler_id=$2 AND a.dream_id=$3
                   AND ($4::uuid IS NULL OR a.request_id=$4)
                   AND a.epoch=(SELECT epoch FROM hotel_instance)
                   AND a.committed IS NULL AND NOT a.cancelled AND a.expires>clock_timestamp()
                   AND (a.kind NOT LIKE 'image/%' OR
                        EXISTS(SELECT 1 FROM grants_v2 g WHERE g.traveler_id=$2 AND g.dream_id=$3 AND g.cap='fileUpload')
                        OR EXISTS(SELECT 1 FROM upload_consent u WHERE u.traveler_id=$2 AND u.dream_id=$3
                                  AND u.request_id=a.request_id AND u.login_session=$5 AND u.epoch=a.epoch
                                  AND u.expires>clock_timestamp()))",
                &[&file, &uid, &app, &req_filter, &login(envelope)],
            )
            .await
            .ok()??;
        let total_bytes: i32 = row.get(0);
        let kind: String = row.get(1);
        let expected: String = row.get(2);
        let chunks = parts(&t, file).await.ok()?;
        if chunks.len() != count(total_bytes) || sum(&chunks) != expected {
            return None;
        }
        let data_chunks: Vec<(i32, String, String, i32)> = chunks
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
        Some((uid, kind, data_chunks))
    }
    .await;

    if let Some((uid, kind, data_chunks)) = lookup {
        let outcome = precompute_publish_io(pool, disk, uid, app, file, &kind, &data_chunks).await;
        stage.publish = Some(PreparedPublish {
            file,
            user: uid,
            app,
            data_chunks,
            outcome,
        });
    }
    stage
}
async fn publish(
    t: &Transaction<'_>,
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    row: &Row,
    stage: &mut FileStage,
) -> Res<Value> {
    let file: Uuid = row.get(0);
    let n: i32 = row.get(1);
    control::check_upload(t, user, app, n).await?;
    let kind: &str = row.get(2);
    let expected: &str = row.get(3);
    let chunks = parts(t, file).await?;
    if chunks.len() != count(n) {
        return Err(Fault(409, "MISSING_PART"));
    }
    if sum(&chunks) != expected {
        return Err(Fault(409, "CHECKSUM_MISMATCH"));
    }
    if let Some(record) = row.get::<_, Option<&str>>(7)
        && !readable(t, user, app, record).await?
    {
        return Err(DENY);
    }
    // Recheck current ceilings including the outstanding reservation under the same lock.
    if control::limits(t, user, app, true).await?.exceeded {
        return Err(QUOTA);
    }
    let current_chunks: Vec<(i32, String, String, i32)> = chunks
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect();
    let pre = stage.publish.take().filter(|p| {
        p.file == file && p.user == user && p.app == app && p.data_chunks == current_chunks
    });
    let mut used_precomputed = false;
    let mut thumb = None;
    if let Some(pre) = pre {
        let data = pre.outcome?;
        let thumb_gen_ok = if let Some(ref th) = data.thumb {
            t.execute(
                "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,4))",
                &[&th.base_key],
            )
            .await?;
            reclamation::generation(t, &th.base_key).await? == th.object_key
        } else {
            true
        };
        if thumb_gen_ok {
            if let Some(th) = data.thumb {
                t.execute(
                    "INSERT INTO attachment_chunk VALUES($1,-1,$2,$3,$4) ON CONFLICT DO NOTHING",
                    &[&file, &th.hash, &th.object_key, &th.bytes_len],
                )
                .await?;
                t.execute(
                    "DELETE FROM chunk_staging WHERE file_id=$1 AND part=-1 AND target=$2 AND object_key=$3",
                    &[&file,&disk.target()?,&th.object_key],
                ).await?;
                thumb = Some(th.hash);
            }
            protection::commit_stripes(t, file, &data.stripes).await?;
            used_precomputed = true;
        }
    }
    if !used_precomputed {
        // An image may only be published with its verified, reserved thumbnail.
        // Other ciphertext attachments in a multi-file message have no thumbnail.
        if kind.starts_with("image/") {
            return Err(CONFLICT);
        }
        protection::protect(t, disk, user, app, file, false).await?;
    }
    let payload =
        serde_json::to_vec(&json!({"file":file,"checksum":expected,"thumbnail":thumb})).unwrap();
    let h = digest(&payload);
    t.execute(
        "INSERT INTO record_blob VALUES($1,$2,$2) ON CONFLICT DO NOTHING",
        &[&h, &payload],
    )
    .await?;
    t.execute(
        "UPDATE attachment SET committed=now() WHERE id=$1",
        &[&file],
    )
    .await?;
    t.execute("INSERT INTO journal(traveler_id,dream_id,k,digest,request_id) VALUES($1,$2,$3,$4,gen_random_uuid())",&[&user,&app,&format!("@file/{file}"),&h]).await?;
    Ok(json!({"id":file,"committed":true}))
}
#[path = "file_consent.rs"]
mod file_consent;
pub(crate) use file_consent::{consent, login};

pub(crate) async fn execute(
    t: &Transaction<'_>,
    disk: &Volume,
    scope: (Uuid, Uuid, i64),
    cmd: &str,
    envelope: &Value,
    stage: &mut FileStage,
    fetch_plan: &mut Option<FetchPlan>,
) -> Res<Value> {
    scoped(
        t,
        disk,
        scope,
        cmd,
        &envelope["data"],
        None,
        login(envelope),
        stage,
        fetch_plan,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn folder(
    t: &Transaction<'_>,
    disk: &Volume,
    scope: (Uuid, Uuid, i64),
    object: Uuid,
    encrypted: bool,
    op: &Value,
    session: Option<Uuid>,
    stage: &mut FileStage,
    fetch_plan: &mut Option<FetchPlan>,
) -> Res<Value> {
    let (user, app, epoch) = scope;
    let cmd = op["command"].as_str().ok_or(BAD)?;
    if !op["recordKey"].is_null()
        || (cmd == "fileBegin" && (op["kind"] == "application/ciphertext") != encrypted)
        || (encrypted
            && cmd == "fileRead"
            && op["variant"].as_str().unwrap_or("original") != "original")
    {
        return Err(DENY);
    }
    // A cloud vault owns its ciphertext. The upload is a reservation until
    // the signed, versioned packet and its wrappers commit atomically.
    let cmd = if encrypted && cmd == "fileCommit" {
        "stageCiphertext"
    } else {
        cmd
    };
    scoped(
        t,
        disk,
        (user, app, epoch),
        cmd,
        op,
        Some(object),
        session,
        stage,
        fetch_plan,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
async fn scoped(
    t: &Transaction<'_>,
    disk: &Volume,
    scope: (Uuid, Uuid, i64),
    cmd: &str,
    v: &Value,
    folder: Option<Uuid>,
    session: Option<Uuid>,
    stage: &mut FileStage,
    fetch_plan: &mut Option<FetchPlan>,
) -> Res<Value> {
    let (user, app, epoch) = scope;
    if cmd != "fileList" {
        // Check both request replay and direct UUID lookups. Even an old
        // protocol-4 edition of the same dream cannot enumerate these files.
        let (query, target) = if cmd == "fileBegin" {
            (
                "SELECT f.object_id FROM attachment a LEFT JOIN cloud_folder f ON f.file_id=a.id WHERE a.traveler_id=$1 AND a.dream_id=$2 AND a.request_id=$3",
                id(v, "request")?,
            )
        } else {
            (
                "SELECT f.object_id FROM attachment a LEFT JOIN cloud_folder f ON f.file_id=a.id WHERE a.traveler_id=$1 AND a.dream_id=$2 AND a.id=$3",
                id(v, "id")?,
            )
        };
        if let Some(row) = t.query_opt(query, &[&user, &app, &target]).await?
            && row.get::<_, Option<Uuid>>(0) != folder
        {
            return Err(MISSING);
        }
    }

    if !grant(t, user, app, "open").await? {
        return Err(DENY);
    }
    let cap = match cmd {
        "fileRead" | "fileList" => "fileRead",
        "fileDelete" => "fileDelete",
        _ => "fileUpload",
    };
    control::allowed(t, user, Some(app), cap).await?;
    // Even regular upload/read grants cannot address an encrypted room object.
    if cmd != "fileList" {
        let staged = if cmd == "fileBegin" {
            let request = id(v, "request")?;
            t.query_opt("SELECT 1 FROM attachment a JOIN secure_media m ON a.id=m.file_id WHERE a.traveler_id=$1 AND a.dream_id=$2 AND a.request_id=$3",&[&user,&app,&request]).await?
        } else {
            let file = id(v, "id")?;
            t.query_opt("SELECT 1 FROM secure_media WHERE file_id=$1", &[&file])
                .await?
        };
        if staged.is_some() {
            return Err(MISSING);
        }
    }
    if cmd == "fileRead" {
        *fetch_plan = Some(plan_fetch(t, user, app, v).await?);
        return Ok(Value::Null);
    }
    if cmd == "fileList" {
        let inherit = can_inherit(t, user, app).await?;
        let cursor = if v["after"].is_null() {
            Uuid::nil()
        } else {
            id(v, "after")?
        };
        let rows=t.query("SELECT jsonb_build_object('id',a.id,'name',a.name,'kind',a.kind,'bytes',a.bytes,'checksum',a.expected,'recordKey',a.record_key,'created',a.committed) FROM visible_attachment a WHERE a.traveler_id=$1 AND a.dream_id=$2 AND a.id>$3 AND (SELECT f.object_id FROM cloud_folder f WHERE f.file_id=a.id) IS NOT DISTINCT FROM $5::uuid AND NOT EXISTS(SELECT 1 FROM secure_media WHERE file_id=a.id) AND (a.record_key IS NULL OR ($4 AND EXISTS(SELECT 1 FROM live_record_size l WHERE l.traveler_id=$1 AND l.dream_id=$2 AND l.k=a.record_key))) ORDER BY a.id LIMIT 100",&[&user,&app,&cursor,&inherit,&folder]).await?;
        return Ok(Value::Array(rows.into_iter().map(|r| r.get(0)).collect()));
    }
    let request = id(v, "request")?;
    if cmd == "fileDelete" {
        if !grant(t, user, app, cap).await? {
            return Err(DENY);
        }
        let file = id(v, "id")?;
        let k = format!("@file/{file}");
        if let Some(prior)=t.query_opt("SELECT k,digest IS NULL FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3",&[&user,&app,&request]).await?{
 if prior.get::<_,&str>(0)!=k||!prior.get::<_,bool>(1){return Err(CONFLICT)}
 }else{
 let n=t.execute("INSERT INTO journal(traveler_id,dream_id,k,request_id) SELECT traveler_id,dream_id,ledger_key,$4 FROM visible_attachment WHERE traveler_id=$1 AND dream_id=$2 AND id=$3",&[&user,&app,&file,&request]).await?;
 if n==0{return Err(MISSING)}
 }
        return Ok(json!({"removed":true}));
    }
    if !grant(t, user, app, cap).await? {
        file_consent::check(t, scope, request, folder, session, cmd, v).await?;
    }
    if cmd == "fileBegin" {
        let reply = begin(t, disk, user, app, v, epoch, stage).await?;
        if let Some(object) = folder {
            let file = id(&reply, "id")?;
            t.execute(
                "INSERT INTO cloud_folder(file_id,object_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
                &[&file, &object],
            )
            .await?;
        }
        return Ok(reply);
    }
    upload(t, disk, user, app, cmd, v, epoch, stage).await
}
#[allow(clippy::too_many_arguments)]
async fn upload(
    t: &Transaction<'_>,
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    cmd: &str,
    v: &Value,
    epoch: i64,
    stage: &mut FileStage,
) -> Res<Value> {
    let request = id(v, "request")?;
    let file = id(v, "id")?;
    let row=t.query_opt("SELECT id,bytes,kind,expected,epoch,committed IS NOT NULL,cancelled OR expires<=now(),record_key FROM attachment WHERE id=$1 AND traveler_id=$2 AND dream_id=$3 AND request_id=$4 FOR UPDATE",&[&file,&user,&app,&request]).await?.ok_or(MISSING)?;
    if row.get::<_, i64>(4) != epoch {
        return Err(EXPIRED);
    }
    if row.get::<_, bool>(5) {
        return if cmd == "fileCommit" {
            Ok(json!({"id":file,"committed":true}))
        } else {
            Err(CONFLICT)
        };
    }
    if cmd == "fileAbort" {
        t.execute("UPDATE attachment SET cancelled=true WHERE id=$1", &[&file])
            .await?;
        return Ok(json!({"cancelled":true}));
    }
    if row.get::<_, bool>(6) {
        return Err(EXPIRED);
    }
    if cmd == "stageCiphertext" {
        return Ok(json!({"id":file,"staged":true}));
    }
    if cmd == "fileCommit" {
        return publish(t, disk, user, app, &row, stage).await;
    }
    if cmd != "filePart" {
        return Err(DENY);
    }
    let part = index(v)?;
    let bytes = row.get::<_, i32>(1) as usize;
    let len = bytes.saturating_sub(part as usize * CHUNK).min(CHUNK);
    if len == 0 {
        return Err(BAD);
    }
    let b = STANDARD
        .decode(v["data"].as_str().ok_or(BAD)?)
        .map_err(|_| BAD)?;
    if b.len() != len {
        return Err(BAD);
    }
    let h = hash(&v["sha256"])?;
    put(t, disk, file, part, &key(user, app, h), h, b, stage).await?;
    Ok(json!({"received":part}))
}

pub(super) async fn publish_vault_file(
    t: &Transaction<'_>,
    disk: &Volume,
    (user, app, epoch): (Uuid, Uuid, i64),
    object: Uuid,
    file: Uuid,
    checksum: &str,
    stage: &mut FileStage,
) -> Res<()> {
    control::allowed(t, user, Some(app), "fileUpload").await?;
    let row = t
        .query_opt(
            "SELECT a.id,a.bytes,a.kind,a.expected,a.epoch,false,false,a.record_key
           FROM attachment a JOIN cloud_folder f ON f.file_id=a.id
          WHERE a.id=$1 AND a.traveler_id=$2 AND a.dream_id=$3 AND f.object_id=$4
            AND a.expected=$5 AND a.epoch=$6 AND a.kind='application/ciphertext'
            AND NOT a.cancelled AND a.committed IS NULL AND a.expires>clock_timestamp()
            AND NOT EXISTS(SELECT 1 FROM encrypted_edition e WHERE e.file_id=a.id)
          FOR UPDATE OF a",
            &[&file, &user, &app, &object, &checksum, &epoch],
        )
        .await?
        .ok_or(MISSING)?;
    // Standalone and clipboard transfers cannot authorize a different
    // operation that publishes a sealed record and its key wrappers.
    if !grant(t, user, app, "open").await? || !grant(t, user, app, "fileUpload").await? {
        return Err(DENY);
    }
    publish(t, disk, user, app, &row, stage).await?;
    Ok(())
}

pub struct PrivateFile<'a> {
    pub disk: &'a Volume,
    pub user: Uuid,
    pub app: Uuid,
    pub device: Uuid,
    pub room: Uuid,
    pub epoch: i64,
}
impl PrivateFile<'_> {
    pub(crate) async fn stage(
        &self,
        t: &Transaction<'_>,
        cmd: &str,
        v: &Value,
        stage: &mut FileStage,
    ) -> Res<Value> {
        control::allowed(t, self.user, Some(self.app), "fileUpload").await?;
        if cmd == "fileBegin" {
            if v["kind"] != "application/ciphertext"
                || v["name"] != "sealed.bin"
                || !v["recordKey"].is_null()
                || !(43..=16777216).contains(&v["bytes"].as_i64().ok_or(BAD)?)
            {
                return Err(BAD);
            }
            let request = id(v, "request")?;
            // Never convert an existing ordinary file or reuse a different room's reservation.
            if let Some(row)=t.query_opt("SELECT m.room,m.sender FROM attachment a LEFT JOIN secure_media m ON a.id=m.file_id
         WHERE a.traveler_id=$1 AND a.dream_id=$2 AND a.request_id=$3 FOR UPDATE OF a",&[&self.user,&self.app,&request]).await?
        && (row.get::<_,Option<Uuid>>(0)!=Some(self.room)||row.get::<_,Option<Uuid>>(1)!=Some(self.device)){return Err(CONFLICT)}
            let result = begin(t, self.disk, self.user, self.app, v, self.epoch, stage).await?;
            let file = id(&result, "id")?;
            t.execute("INSERT INTO secure_media(file_id,room,sender) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",&[&file,&self.room,&self.device]).await?;
            return Ok(result);
        }
        let file = id(v, "id")?;
        let request = id(v, "request")?;
        if t.query_opt("SELECT 1 FROM secure_media m JOIN attachment a ON a.id=m.file_id WHERE m.file_id=$1 AND m.sender=$2 AND m.room=$3 AND m.message IS NULL AND a.request_id=$4 AND a.epoch=$5 AND NOT a.cancelled AND a.expires>clock_timestamp() FOR UPDATE OF m",&[&file,&self.device,&self.room,&request,&self.epoch]).await?.is_none(){return Err(MISSING)}
        // Publish only when the signed message commits. The client can retry until then.
        if cmd == "fileCommit" {
            return Ok(json!({"staged":true}));
        }
        if !matches!(cmd, "filePart" | "fileAbort") {
            return Err(DENY);
        }
        upload(t, self.disk, self.user, self.app, cmd, v, self.epoch, stage).await
    }
    pub(crate) async fn commit(
        &self,
        t: &Transaction<'_>,
        file: Uuid,
        sequence: i64,
        stage: &mut FileStage,
    ) -> Res<()> {
        control::allowed(t, self.user, Some(self.app), "fileUpload").await?;
        let row=t.query_opt("SELECT a.id,a.bytes,a.kind,a.expected,a.epoch,false,false,a.record_key FROM secure_media m JOIN attachment a ON a.id=m.file_id WHERE m.file_id=$1 AND m.sender=$2 AND m.room=$3 AND m.message IS NULL AND a.traveler_id=$4 AND a.dream_id=$5 AND a.epoch=$6 AND NOT a.cancelled AND a.committed IS NULL AND a.expires>clock_timestamp() FOR UPDATE OF m,a",&[&file,&self.device,&self.room,&self.user,&self.app,&self.epoch]).await?.ok_or(MISSING)?;
        publish(t, self.disk, self.user, self.app, &row, stage).await?;
        t.execute(
            "UPDATE secure_media SET message=$2 WHERE file_id=$1",
            &[&file, &sequence],
        )
        .await?;
        Ok(())
    }
    pub(crate) async fn plan_read(
        &self,
        t: &Transaction<'_>,
        v: &Value,
        since: i64,
    ) -> Res<FetchPlan> {
        control::allowed(t, self.user, Some(self.app), "fileRead").await?;
        let file = id(v, "id")?;
        let msg = id(v, "message")?;
        let row=t.query_opt("SELECT d.traveler_id FROM secure_media f JOIN secure_message m ON m.n=f.message
      JOIN device_identity d ON d.id=m.sender AND d.state='trusted'
      JOIN live_record_size l ON l.traveler_id=d.traveler_id AND l.dream_id=$3 AND l.k=m.ledger_key
      WHERE f.file_id=$1 AND m.room=$2 AND m.n>$4 AND NOT m.retracted AND m.message_id=$5
      AND (m.sender=$6 OR EXISTS(SELECT 1 FROM secure_envelope e WHERE e.channel=m.channel AND e.sender=m.sender AND e.recipient=$6))",
      &[&file,&self.room,&self.app,&since,&msg,&self.device]).await?.ok_or(MISSING)?;
        plan_fetch(
            t,
            row.get(0),
            self.app,
            &json!({"id":file,"part":index(v)?}),
        )
        .await
    }
}
pub async fn check_restore(
    t: &tokio_postgres::Transaction<'_>,
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    k: &str,
    b: &[u8],
) -> Res<u64> {
    let data: Value = serde_json::from_slice(b).map_err(|_| CORRUPT)?;
    let file = id(&data, "file").map_err(|_| CORRUPT)?;
    let row=t.query_opt("SELECT expected,bytes FROM attachment WHERE id=$1 AND traveler_id=$2 AND dream_id=$3 AND ledger_key=$4 AND committed IS NOT NULL",&[&file,&user,&app,&k]).await?.ok_or(CORRUPT)?;
    let chunks = parts(t, file).await?;
    if chunks.len() != count(row.get(1))
        || sum(&chunks) != row.get::<_, &str>(0)
        || data["checksum"] != row.get::<_, &str>(0)
    {
        return Err(CORRUPT);
    }
    let repairs = protection::protect(t, disk, user, app, file, true).await?;
    if let Some(h) = data["thumbnail"].as_str() {
        let thumb = t
            .query_opt(
                "SELECT object_key FROM attachment_chunk WHERE file_id=$1 AND part=-1 AND hash=$2",
                &[&file, &h],
            )
            .await?
            .ok_or(CORRUPT)?;
        disk.read(thumb.get(0), h).await?;
    }
    Ok(repairs)
}
// Measure each relation once. pg_total_relation_size would walk both
// the table and its indexes again just to sort the same figures.
pub async fn table_sizes(t: &tokio_postgres::Transaction<'_>) -> Res<Value> {
    let rows = t
        .query(
            "WITH sizes AS MATERIALIZED (
            SELECT relname,pg_table_size(relid) AS data_bytes,pg_indexes_size(relid) AS index_bytes
            FROM pg_stat_user_tables WHERE schemaname=current_schema()
         ) SELECT jsonb_build_object('name',relname,'table',data_bytes,'indexes',index_bytes)
         FROM sizes ORDER BY data_bytes+index_bytes DESC,relname LIMIT 500",
            &[],
        )
        .await?;
    Ok(Value::Array(rows.into_iter().map(|r| r.get(0)).collect()))
}

#[allow(dead_code)]
pub async fn report(t: &Transaction<'_>, disk: &Volume, v: &Value) -> Res<Value> {
    let user = if v["traveler"].is_null() {
        None
    } else {
        Some(id(v, "traveler")?)
    };
    let app = if v["dream"].is_null() {
        None
    } else {
        Some(id(v, "dream")?)
    };
    let kind = if v["kind"].is_null() {
        None
    } else {
        Some(text(&v["kind"], 40)?)
    };
    let r=t.query_one("WITH subset AS (SELECT id,bytes FROM visible_attachment WHERE ($1::uuid IS NULL OR traveler_id=$1) AND ($2::uuid IS NULL OR dream_id=$2) AND ($3::text IS NULL OR kind=$3)), objects AS (SELECT object_key, max(c.bytes) AS bytes,bool_or(part>=0) AS original FROM attachment_chunk c JOIN subset s ON c.file_id=s.id GROUP BY object_key)
 SELECT (SELECT count(*) FROM subset),(SELECT coalesce(sum(bytes),0) FROM subset),coalesce(sum(bytes) FILTER(WHERE original),0),coalesce(sum(bytes) FILTER(WHERE NOT original),0) FROM objects",&[&user,&app,&kind]).await?;
    let areas=t.query("SELECT jsonb_build_object('traveler',traveler_id,'dream',dream_id,'kind',kind,'count',count(*),'bytes',sum(bytes)) FROM visible_attachment WHERE ($1::uuid IS NULL OR traveler_id=$1) AND ($2::uuid IS NULL OR dream_id=$2) AND ($3::text IS NULL OR kind=$3) GROUP BY traveler_id,dream_id,kind ORDER BY sum(bytes) DESC,traveler_id,dream_id,kind LIMIT 500",&[&user,&app,&kind]).await?;
    let tables = if v["includeTables"] == false {
        Value::Null
    } else {
        table_sizes(t).await?
    };
    let (total, warning) = disk.capacity();
    let status = disk.status().await;
    let available = status.is_ok();
    let free = status.ok().flatten();
    Ok(
        json!({"previewCache":cache_status().await,"reclamation":reclamation::status(t).await?,"backend":disk.kind(),"sampled":now(),"total":total,"warning":warning,"available":available,"free":free.map(|s|s.0),"reserve":free.map(|s|s.1),"files":r.get::<_,i64>(0),"logical":r.get::<_,i64>(1),"physical":r.get::<_,i64>(2),"thumbnails":r.get::<_,i64>(3),"groups":areas.into_iter().map(|p|p.get::<_,Value>(0)).collect::<Vec<_>>(),"tables":tables}),
    )
}

#[cfg(test)]
mod preview_tests {
    use super::*;
    #[test]
    fn outstanding_uploads_and_recovery_margin() {
        let m = CHUNK as u64;
        let mode = |free, pending| preview_mode(free, pending, 2 * m, 5 * m);
        assert_eq!(mode(9 * m, u64::MAX), PreviewMode::Thumbnail);
        assert_eq!(mode(9 * m, 7 * m), PreviewMode::Thumbnail);
        assert_eq!(mode(9 * m, 6 * m), PreviewMode::Temporary);
        assert_eq!(mode(9 * m, 4 * m), PreviewMode::Temporary);
        assert_eq!(mode(9 * m, 4 * m - 1), PreviewMode::Cache);
        assert_eq!(preview_mode(3 * m, 0, 2 * m, 2 * m), PreviewMode::Temporary);
    }
    #[test]
    fn valid_filename_rejects_traversal_colons_control_and_bidi_controls() {
        assert!(valid_filename("photo-01.png"));
        assert!(valid_filename("旅途笔记.txt"));
        for bad in [
            "",
            "   ",
            ".",
            "..",
            " . ",
            " .. ",
            "a/b.png",
            "a\\b.png",
            "C:evil.png",
            "bad\0name.png",
            "bad\nname.png",
            "invoice\u{202e}gpj.exe",
            "hidden\u{200b}space.txt",
            "\u{feff}bom.txt",
            "rtl\u{061c}mark.png",
            "isolate\u{2066}name.png",
        ] {
            assert!(!valid_filename(bad), "expected reject for {bad:?}");
        }
    }

    #[tokio::test]
    async fn finish_fetch_reads_single_chunk_and_renders_cached_preview_out_of_tx() {
        let instance = Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ddh-fetch-{instance}"));
        let disk = Volume::test_local(&root, instance);

        // 1. SingleChunk fetch outside any DB transaction.
        let raw = b"hello-daydream-chunk".to_vec();
        let raw_hash = digest(&raw);
        let raw_key = key(Uuid::new_v4(), Uuid::new_v4(), &raw_hash);
        disk.put(&raw_key, &raw_hash, raw.clone()).await.unwrap();
        let single = finish_fetch(
            FetchPlan::SingleChunk {
                object_key: raw_key,
                hash: raw_hash.clone(),
                checksum: raw_hash.clone(),
                kind: "text/plain".to_owned(),
                bytes: raw.len() as i32,
            },
            &disk,
        )
        .await
        .unwrap();
        assert_eq!(single["data"], STANDARD.encode(&raw));
        assert_eq!(single["sha256"], raw_hash);
        assert_eq!(single["kind"], "text/plain");

        // 2. Preview fetch renders PNG -> JPEG out-of-tx and serves RAM cache on repeat.
        let mut png = Vec::new();
        let img = image::RgbImage::from_fn(4, 4, |x, y| {
            image::Rgb([(x * 60) as u8, (y * 60) as u8, 128])
        });
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let png_hash = digest(&png);
        let png_key = key(Uuid::new_v4(), Uuid::new_v4(), &png_hash);
        disk.put(&png_key, &png_hash, png.clone()).await.unwrap();
        let file_id = Uuid::new_v4();
        let concurrent = futures_util::future::join_all((0..5).map(|_| {
            finish_fetch(
                FetchPlan::Preview {
                    file: file_id,
                    kind: "image/png".to_owned(),
                    bytes: png.len() as i32,
                    expected: png_hash.clone(),
                    pending_reserved: 0,
                    thumb: None,
                    chunks: vec![(png_hash.clone(), png_key.clone())],
                },
                &disk,
            )
        }))
        .await;
        let first = concurrent[0].as_ref().unwrap();
        assert!(concurrent.iter().all(|v| v.as_ref().unwrap() == first));
        assert_eq!(first["kind"], "image/jpeg");
        let jpeg_bytes = STANDARD.decode(first["data"].as_str().unwrap()).unwrap();
        assert!(jpeg_bytes.starts_with(&[0xff, 0xd8]));

        // Remove underlying chunk to prove cached preview succeeds without disk I/O.
        disk.retire(&png_key, &png_hash).await.unwrap();
        let second = finish_fetch(
            FetchPlan::Preview {
                file: file_id,
                kind: "image/png".to_owned(),
                bytes: png.len() as i32,
                expected: png_hash.clone(),
                pending_reserved: 0,
                thumb: None,
                chunks: vec![(png_hash, png_key)],
            },
            &disk,
        )
        .await
        .unwrap();
        assert_eq!(second["sha256"], first["sha256"]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
