//! Immutable, bounded file chunks. Keys never come from clients.
use super::*;
use object_store::{
    ObjectStore, ObjectStoreExt, PutMode,
    aws::{AmazonS3, AmazonS3Builder},
    path::Path as Key,
};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

pub const CHUNK: usize = 512 * 1024;
const OFF: Fault = Fault(503, "VOLUME_UNAVAILABLE");
const FULL: Fault = Fault(507, "STORAGE_FULL");
const CORRUPT: Fault = Fault(503, "FILE_CORRUPT");
#[derive(Clone)]
pub enum Volume {
    Offline,
    Local(Arc<Disk>),
    S3(Arc<AmazonS3>, String, String),
}
pub struct Disk {
    root: PathBuf,
    instance: Uuid,
    thresholds: std::sync::RwLock<Thresholds>,
    total: u64,
}
#[derive(Clone, Copy)]
pub(crate) struct Thresholds {
    pub warning: i32,
    pub reserve: i32,
    pub minimum: u64,
    pub revision: i64,
}
impl Disk {
    fn settings(&self) -> Thresholds {
        *self.thresholds.read().unwrap_or_else(|e| e.into_inner())
    }
    fn limits(&self) -> (u64, u64) {
        let config = self.settings();
        let floor = (self.total / 100 * config.reserve as u64).max(config.minimum);
        (floor, (self.total / 100 * config.warning as u64).max(floor))
    }
}
fn io(e: std::io::Error) -> Fault {
    match e.kind() {
        std::io::ErrorKind::NotFound => Fault(503, "CHUNK_MISSING"),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => FULL,
        _ => OFF,
    }
}
// S3 may echo the requested object in Key or Resource. Read only
// top-level service error fields. Unknown formats remain unavailable.
fn quota_response(body: &str) -> bool {
    #[derive(serde::Deserialize)]
    enum Reply {
        Error {
            #[serde(rename = "Code", default)]
            code: String,
            #[serde(rename = "Message", default)]
            message: String,
        },
    }
    fn quota_code(s: &str) -> bool {
        matches!(
            s.trim(),
            "QuotaExceeded" | "XMinioStorageFull" | "InsufficientStorage"
        )
    }
    fn quota_message(s: &str) -> bool {
        let message = s.trim();
        let message = message.strip_prefix("Forbidden: ").unwrap_or(message);
        quota_code(message)
            || [
                "Bucket size quota is reached",
                "Bucket object count quota is reached",
                "Object quota is reached, maximum objects for this bucket:",
            ]
            .iter()
            .any(|prefix| message.starts_with(prefix))
    }
    let text = body.trim();
    if text.starts_with('<') {
        return match quick_xml::de::from_str::<Reply>(text) {
            Ok(Reply::Error { code, message }) => quota_code(&code) || quota_message(&message),
            Err(_) => false,
        };
    }
    quota_message(text)
}
fn remote(e: object_store::Error) -> Fault {
    // Do not send endpoint details, object names or signed headers to the caller.
    if matches!(e, object_store::Error::NotFound { .. }) {
        return Fault(503, "CHUNK_MISSING");
    }
    // Garage also returns AccessDenied for bucket quotas. Match only the
    // provider response, never the object path, request URL or a bare 403.
    let Some(reply) = std::error::Error::source(&e)
        .and_then(|source| source.downcast_ref::<object_store::RetryError>())
    else {
        return OFF;
    };
    if reply.status().is_some_and(|s| s.as_u16() == 507) || reply.body().is_some_and(quota_response)
    {
        FULL
    } else {
        OFF
    }
}
fn checked(b: Vec<u8>, hash: &str) -> Res<Vec<u8>> {
    if b.len() > CHUNK || digest(&b) != hash {
        Err(CORRUPT)
    } else {
        Ok(b)
    }
}
fn valid(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn regular(p: &Path) -> Res<()> {
    if !p.symlink_metadata().map_err(io)?.is_file() {
        return Err(OFF);
    }
    Ok(())
}
impl Disk {
    fn ready(&self) -> Res<u64> {
        if self.root.canonicalize().map_err(io)? != self.root {
            return Err(OFF);
        }
        let file = self.root.join("daydream.volume");
        regular(&file).map_err(|_| OFF)?;
        let mut data = String::new();
        std::fs::File::open(file)
            .map_err(io)?
            .take(64)
            .read_to_string(&mut data)
            .map_err(io)?;
        if data.trim() != self.instance.to_string() {
            return Err(OFF);
        }
        fs2::available_space(&self.root).map_err(io)
    }
    fn location(&self, key: &str, create: bool) -> Res<PathBuf> {
        let free = self.ready()?;
        if create && free < self.limits().0.saturating_add(CHUNK as u64) {
            return Err(FULL);
        }
        let dir = self.root.join(&key[..2]);
        if create && let Err(e) = std::fs::create_dir(&dir) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(io(e));
            }
        } else if create {
            sync_dir(&self.root)?
        }
        if !dir.symlink_metadata().map_err(io)?.is_dir() || dir.canonicalize().map_err(io)? != dir {
            return Err(OFF);
        }
        Ok(dir.join(key))
    }
    fn get(&self, key: &str, h: &str) -> Res<Vec<u8>> {
        let p = self.location(key, false)?;
        regular(&p)?;
        let mut buf = Vec::new();
        std::fs::File::open(p)
            .map_err(io)?
            .take((CHUNK + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(io)?;
        checked(buf, h)
    }
    fn put(&self, key: &str, h: &str, b: &[u8]) -> Res<()> {
        let p = self.location(key, true)?;
        let temp = p.with_file_name(format!(".part-{}", Uuid::new_v4()));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temp).map_err(io)?;
        let result = (|| {
            file.write_all(b).map_err(io)?;
            file.sync_all().map_err(io)?;
            drop(file);
            if let Err(e) = std::fs::hard_link(&temp, &p)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(io(e));
            }
            Ok(())
        })();
        let _ = std::fs::remove_file(&temp);
        result?;
        sync_dir(p.parent().unwrap())?;
        self.get(key, h).map(|_| ())
    }
}
#[cfg(unix)]
fn sync_dir(p: &Path) -> Res<()> {
    std::fs::File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(io)
}
#[cfg(not(unix))]
fn sync_dir(_: &Path) -> Res<()> {
    Ok(())
}
async fn disk<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tokio::task::spawn_blocking(f).await.map_err(|_| OFF)?
}
fn prefix(p: &str) -> bool {
    p.len() <= 128
        && p.split('/').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}
fn path(prefix: &str, key: &str) -> Key {
    Key::from(format!("{prefix}/{}/{key}", &key[..2]))
}
impl Volume {
    pub async fn configure(instance: Uuid) -> Res<Self> {
        match env::var("FILE_BACKEND").as_deref().unwrap_or("local") {
            "local" => {
                let Some(p) = env::var_os("FILE_ROOT") else {
                    return Ok(Self::Offline);
                };
                let p = PathBuf::from(p);
                if !p.is_absolute() || !p.symlink_metadata().map_err(io)?.is_dir() {
                    return Err(OFF);
                }
                let root = p.canonicalize().map_err(io)?;
                let total = fs2::total_space(&root).map_err(io)?;
                let percent = |name: &str, fallback: u64| -> Res<i32> {
                    let pct = env::var(name)
                        .unwrap_or_else(|_| fallback.to_string())
                        .parse::<u64>()
                        .map_err(|_| OFF)?;
                    if pct >= 100 {
                        return Err(OFF);
                    }
                    Ok(pct as i32)
                };
                let reserve = percent("FILE_RESERVE_PERCENT", 15)?;
                let warning = percent("FILE_WARNING_PERCENT", 20)?;
                if warning <= reserve || total == 0 {
                    return Err(OFF);
                }
                let d = Disk {
                    root,
                    instance,
                    total,
                    thresholds: std::sync::RwLock::new(Thresholds {
                        warning,
                        reserve,
                        revision: 0,
                        minimum: env::var("FILE_RESERVE_BYTES")
                            .unwrap_or_else(|_| "1073741824".to_owned())
                            .parse()
                            .map_err(|_| OFF)?,
                    }),
                };
                d.ready()?;
                Ok(Self::Local(Arc::new(d)))
            }
            "s3" => {
                let endpoint = required("FILE_S3_ENDPOINT");
                let u = web_url(&endpoint)?;
                if u.origin().ascii_serialization() != endpoint {
                    return Err(OFF);
                }
                let pre = required("FILE_S3_PREFIX");
                if !prefix(&pre) {
                    return Err(OFF);
                }
                let bucket = required("FILE_S3_BUCKET");
                if bucket.len() > 63
                    || bucket.len() < 3
                    || !bucket.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.')
                    })
                {
                    return Err(OFF);
                }
                let client = object_store::ClientOptions::new()
                    .with_allow_http(u.scheme() == "http")
                    .with_timeout(Duration::from_secs(8))
                    .with_connect_timeout(Duration::from_secs(3));
                let target = digest(format!("s3/{endpoint}/{bucket}/{pre}/{instance}").as_bytes());
                let s3 = AmazonS3Builder::new()
                    .with_endpoint(endpoint)
                    .with_bucket_name(bucket)
                    .with_access_key_id(required("FILE_S3_ACCESS_KEY"))
                    .with_secret_access_key(required("FILE_S3_SECRET_KEY"))
                    .with_region(required("FILE_S3_REGION"))
                    .with_client_options(client)
                    .with_retry(object_store::RetryConfig {
                        max_retries: 1,
                        retry_timeout: Duration::from_secs(10),
                        ..Default::default()
                    })
                    .build()
                    .map_err(remote)?;
                let pre = format!("{pre}/{instance}");
                let probe = Key::from(format!("{pre}/checks/{}", Uuid::new_v4()));
                let token = secret();
                s3.put_opts(
                    &probe,
                    token.clone().into_bytes().into(),
                    PutMode::Create.into(),
                )
                .await
                .map_err(remote)?;
                let result = fetch(&s3, &probe, &digest(token.as_bytes())).await;
                s3.delete(&probe).await.map_err(remote)?;
                result?;
                let volume = Self::S3(Arc::new(s3), pre, target);
                volume.status().await?;
                Ok(volume)
            }
            _ => Err(OFF),
        }
    }
    // Bound queued deletes to the original storage destination across restarts.
    pub fn target(&self) -> Res<String> {
        match self {
            Self::Offline => Err(OFF),
            Self::Local(d) => Ok(digest(
                format!("local/{:?}/{}", d.root, d.instance).as_bytes(),
            )),
            Self::S3(_, _, target) => Ok(target.clone()),
        }
    }
    pub async fn retire(&self, key: &str, hash: &str) -> Res<()> {
        if !valid(key) || !valid(hash) {
            return Err(CORRUPT);
        }
        match self {
            Self::Offline => Err(OFF),
            Self::Local(d) => {
                let (d, k, h) = (d.clone(), key.to_owned(), hash.to_owned());
                disk(move || {
                    let p = d.location(&k, false)?;
                    match p.symlink_metadata() {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                        Ok(m) if m.is_file() => (),
                        _ => return Err(CORRUPT),
                    }
                    d.get(&k, &h)?;
                    std::fs::remove_file(&p).map_err(io)?;
                    sync_dir(p.parent().ok_or(OFF)?)
                })
                .await
            }
            Self::S3(s, pre, _) => {
                let k = path(pre, key);
                match s.head(&k).await {
                    Err(object_store::Error::NotFound { .. }) => return Ok(()),
                    Err(e) => return Err(remote(e)),
                    Ok(_) => (),
                }
                fetch(s, &k, hash).await?;
                s.delete(&k).await.map_err(remote)?;
                match s.head(&k).await {
                    Err(object_store::Error::NotFound { .. }) => Ok(()),
                    _ => Err(Fault(503, "REMOVAL_PENDING")),
                }
            }
        }
    }
    pub(crate) fn thresholds(&self) -> Option<Thresholds> {
        match self {
            Self::Local(d) => Some(d.settings()),
            _ => None,
        }
    }
    pub(crate) fn apply_thresholds(&self, v: Thresholds) {
        if let Self::Local(d) = self {
            let mut current = d.thresholds.write().unwrap_or_else(|e| e.into_inner());
            if v.revision > current.revision {
                *current = v;
            }
        }
    }
    pub fn capacity(&self) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Local(d) => (Some(d.total), Some(d.limits().1)),
            _ => (None, None),
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Local(_) => "local",
            Self::S3(..) => "s3",
        }
    }
    pub async fn status(&self) -> Res<Option<(u64, u64)>> {
        match self {
            Self::Offline => Err(OFF),
            Self::Local(d) => {
                let d = d.clone();
                disk(move || d.ready().map(|n| Some((n, d.limits().0)))).await
            }
            Self::S3(s, pre, _) => {
                use futures_util::TryStreamExt;
                // Narrow health check. The identity is restricted to the configured prefix.
                let p = Key::from(pre.clone());
                s.list(Some(&p)).try_next().await.map_err(remote)?;
                Ok(None)
            }
        }
    }
    pub async fn read(&self, key: &str, h: &str) -> Res<Vec<u8>> {
        if !valid(key) || !valid(h) {
            return Err(CORRUPT);
        }
        match self {
            Self::Offline => Err(OFF),
            Self::Local(d) => {
                let (d, k, h) = (d.clone(), key.to_owned(), h.to_owned());
                disk(move || d.get(&k, &h)).await
            }
            Self::S3(s, pre, _) => fetch(s, &path(pre, key), h).await,
        }
    }
    pub async fn put(&self, key: &str, h: &str, b: Vec<u8>) -> Res<()> {
        if !valid(key) || !valid(h) || b.len() > CHUNK || digest(&b) != h {
            return Err(Fault(400, "BAD_CHECKSUM"));
        }
        match self {
            Self::Offline => Err(OFF),
            Self::Local(d) => {
                let (d, k, h) = (d.clone(), key.to_owned(), h.to_owned());
                disk(move || d.put(&k, &h, &b)).await
            }
            Self::S3(s, pre, _) => {
                let k = path(pre, key);
                match s.put_opts(&k, b.into(), PutMode::Create.into()).await {
                    Ok(_) | Err(object_store::Error::AlreadyExists { .. }) => {}
                    Err(e) => return Err(remote(e)),
                }
                fetch(s, &k, h).await.map(|_| ())
            }
        }
    }
}
async fn fetch(s: &AmazonS3, k: &Key, h: &str) -> Res<Vec<u8>> {
    use futures_util::StreamExt;
    let reply = s.get(k).await.map_err(remote)?;
    if reply.meta.size > CHUNK as u64 {
        return Err(CORRUPT);
    }
    let mut stream = reply.into_stream();
    let mut buf = Vec::new();
    while let Some(part) = stream.next().await {
        let part = part.map_err(remote)?;
        if part.len() > CHUNK - buf.len() {
            return Err(CORRUPT);
        }
        buf.extend_from_slice(&part)
    }
    checked(buf, h)
}

#[cfg(test)]
impl Volume {
    pub(crate) fn test_local(root: &Path, instance: Uuid) -> Self {
        std::fs::create_dir_all(root).unwrap();
        let dir = root.canonicalize().unwrap();
        std::fs::write(dir.join("daydream.volume"), instance.to_string()).unwrap();
        Volume::Local(Arc::new(Disk {
            root: dir,
            instance,
            total: 64 * 1024 * 1024,
            thresholds: std::sync::RwLock::new(Thresholds {
                warning: 20,
                reserve: 0,
                minimum: 0,
                revision: 0,
            }),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_paths() {
        for p in ["", "..", "a/..", "/v1", "q/", "p//s", "d%2fq", "x?x", "a.b"] {
            assert!(!prefix(p))
        }
        assert!(prefix("ddh/test_b-1"));
        assert!(!valid("../chunk"));
    }
    #[test]
    fn quota_markers_in_echoed_paths_and_comments_are_ignored() {
        for other in [
            "<Key>QuotaExceeded</Key>",
            "<Resource>/bucket/QuotaExceeded</Resource>",
            "<Key><![CDATA[<Code>QuotaExceeded</Code>]]></Key>",
            "<Resource><Message>Bucket size quota is reached</Message></Resource>",
            "<!-- <Code>QuotaExceeded</Code> -->",
        ] {
            let body = format!(
                "<Error><Code>AccessDenied</Code><Message>Forbidden</Message>{other}</Error>"
            );
            assert!(!quota_response(&body));
        }
        assert!(!quota_response("<Error><Code>QuotaExceeded"));
        assert!(!quota_response("Access denied: /bucket/QuotaExceeded"));
        assert!(!quota_response("<Other><Code>QuotaExceeded</Code></Other>"));
        assert!(quota_response("<Error><Code>QuotaExceeded</Code></Error>"));
        assert!(quota_response("InsufficientStorage"));
    }
    #[tokio::test]
    async fn garage_quota_and_write_denial_remain_distinct() {
        use axum::{Router, extract::Path, http::StatusCode, routing::put};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", socket.local_addr().unwrap());
        async fn reject(Path(key): Path<String>) -> (StatusCode, String) {
            let message = match key.rsplit('/').next().unwrap() {
                "objects" => "Object quota is reached, maximum objects for this bucket: 1",
                "bytes" => {
                    "Bucket size quota is reached, maximum total size of objects for this bucket: 4"
                }
                "full" => return (StatusCode::INSUFFICIENT_STORAGE, String::new()),
                _ => "Access denied",
            };
            let body = format!(
                "<Error><Code>AccessDenied</Code><Message>Forbidden: {message}</Message><Key>QuotaExceeded</Key><Resource>/bucket/QuotaExceeded</Resource></Error>"
            );
            (StatusCode::FORBIDDEN, body)
        }
        let app = Router::new().route("/{*key}", put(reject));
        let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let s3 = AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_allow_http(true)
            .with_bucket_name("quota-test")
            .with_region("garage")
            .with_access_key_id("fixture")
            .with_secret_access_key("fixture")
            .with_retry(object_store::RetryConfig {
                max_retries: 0,
                ..Default::default()
            })
            .build()
            .unwrap();
        for key in ["objects", "bytes", "full", "denied", "QuotaExceeded"] {
            let e = s3
                .put(&Key::from(key), b"sample".to_vec().into())
                .await
                .unwrap_err();
            let fault = remote(e);
            if matches!(key, "denied" | "QuotaExceeded") {
                assert_eq!((fault.0, fault.1), (503, "VOLUME_UNAVAILABLE"), "{key}");
            } else {
                assert_eq!((fault.0, fault.1), (507, "STORAGE_FULL"), "{key}");
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn local_integrity_and_reserve() {
        let instance = Uuid::new_v4();
        let root = env::temp_dir().join(format!("vol-{instance}"));
        std::fs::create_dir(&root).unwrap();
        let dir = root.canonicalize().unwrap();
        let marker = root.join("daydream.volume");
        let make = |reserve| {
            Volume::Local(Arc::new(Disk {
                root: dir.clone(),
                instance,
                total: 10000,
                thresholds: std::sync::RwLock::new(Thresholds {
                    warning: 20,
                    reserve: 0,
                    minimum: reserve,
                    revision: 0,
                }),
            }))
        };
        let sample = b"one".to_vec();
        let h = digest(&sample);
        assert!(matches!(make(0).status().await, Err(Fault(503, _))));
        std::fs::write(&marker, instance.to_string()).unwrap();
        assert!(matches!(
            make(u64::MAX).put(&h, &h, sample.clone()).await,
            Err(Fault(507, _))
        ));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        let v = make(0);
        v.put(&h, &h, sample.clone()).await.unwrap();
        v.put(&h, &h, sample.clone()).await.unwrap();
        assert_eq!(v.read(&h, &h).await.unwrap(), sample);
        let shard = dir.join(&h[..2]);
        let file = shard.join(&h);
        std::fs::write(&file, b"bad").unwrap();
        assert!(matches!(
            v.read(&h, &h).await,
            Err(Fault(503, "FILE_CORRUPT"))
        ));
        assert!(matches!(
            v.put(&h, &h, sample).await,
            Err(Fault(503, "FILE_CORRUPT"))
        ));
        assert!(matches!(
            v.retire(&h, &h).await,
            Err(Fault(503, "FILE_CORRUPT"))
        ));
        assert!(file.is_file());
        std::fs::write(&file, b"one").unwrap();
        v.retire(&h, &h).await.unwrap();
        assert!(!file.exists());
        v.retire(&h, &h).await.unwrap();
        std::fs::remove_file(marker).unwrap();
        std::fs::remove_dir(shard).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
