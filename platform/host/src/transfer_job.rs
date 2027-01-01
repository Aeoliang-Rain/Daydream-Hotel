use super::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) enum Job {
    Verify {
        path: PathBuf,
        authority: Vec<u8>,
        expected: String,
        history: bool,
    },
    Transfer {
        ticket: Arc<Ticket>,
        path: Option<PathBuf>,
        cancel: bool,
    },
}
fn status(s: &Value) -> Result<bool> {
    match s["phase"].as_str() {
        Some("complete") => Ok(true),
        Some("waiting" | "working") => Ok(false),
        Some("failed") => Err(match s["error"].as_str() {
            Some("INSUFFICIENT_SPACE") => SPACE,
            Some("VERSION_MISMATCH") => "VERSION_MISMATCH",
            Some("BLOCK_AUTH_FAILED") => "RECOVERY_KEY",
            Some(
                "TARGET_DATABASE_NOT_EMPTY" | "TARGET_VOLUME_NOT_EMPTY" | "TARGET_ASSETS_NOT_EMPTY",
            ) => "TARGET_NOT_EMPTY",
            Some("RESTRICTIONS_CHANGED" | "STALE_WITNESS") => "STALE_WITNESS",
            _ => "REMOTE_FAILED",
        }),
        _ => Err(BAD),
    }
}
fn is_retryable_transfer_error(err: &str) -> bool {
    matches!(err, SSH | "REMOTE_UNAVAILABLE")
}

#[derive(Clone, Copy, Debug)]
struct RetryPolicy {
    budget: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
}
impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            budget: Duration::from_secs(30),
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(5),
        }
    }
}

trait Channel: Sized + Send {
    fn expires_at(&self) -> u64;
    fn send(
        &mut self,
        method: &str,
        path: &str,
        data: Vec<u8>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
    fn status(&mut self, start: bool) -> impl Future<Output = Result<Value>> + Send;
    fn worker(&self) -> impl Future<Output = Result<Self>> + Send;
}

impl Channel for Link<'_> {
    fn expires_at(&self) -> u64 {
        Link::expires_at(self)
    }
    fn send(
        &mut self,
        method: &str,
        path: &str,
        data: Vec<u8>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send {
        Link::send(self, method, path, data, limit)
    }
    fn status(&mut self, start: bool) -> impl Future<Output = Result<Value>> + Send {
        Link::status(self, start)
    }
    fn worker(&self) -> impl Future<Output = Result<Self>> + Send {
        Link::worker(self)
    }
}

async fn sleep_controlled(p: &Panel, delay: Duration) -> Result<()> {
    if delay.is_zero() {
        return check(p);
    }
    controlled(p, async {
        tokio::time::sleep(delay).await;
        Ok(())
    })
    .await
}

async fn wait_backoff(
    p: &Panel,
    expires_at: u64,
    err: &'static str,
    deadline: tokio::time::Instant,
    backoff: &mut Duration,
    policy: RetryPolicy,
) -> Result<()> {
    if !is_retryable_transfer_error(err) {
        return Err(err);
    }
    check(p)?;
    ensure(now() < expires_at, EXPIRED)?;
    let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
        return Err(err);
    };
    if remaining.is_zero() {
        return Err(err);
    }
    let wait = (*backoff).min(remaining);
    sleep_controlled(p, wait).await?;
    *backoff = backoff.saturating_mul(2).min(policy.max_backoff);
    Ok(())
}

async fn reconnect_with_budget<C: Channel>(
    p: &Panel,
    link: &mut C,
    deadline: tokio::time::Instant,
    backoff: &mut Duration,
    policy: RetryPolicy,
) -> Result<()> {
    loop {
        check(p)?;
        ensure(now() < link.expires_at(), EXPIRED)?;
        match controlled(p, link.worker()).await {
            Ok(fresh) => {
                *link = fresh;
                return Ok(());
            }
            Err(e) => {
                wait_backoff(p, link.expires_at(), e, deadline, backoff, policy).await?;
            }
        }
    }
}

async fn status_with_reconnect<C: Channel>(
    p: &Panel,
    link: &mut C,
    start: bool,
    policy: RetryPolicy,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + policy.budget;
    let mut backoff = policy.initial_backoff;
    loop {
        check(p)?;
        ensure(now() < link.expires_at(), EXPIRED)?;
        match controlled(p, link.status(start)).await {
            Ok(value) => return Ok(value),
            Err(e) => {
                wait_backoff(p, link.expires_at(), e, deadline, &mut backoff, policy).await?;
                reconnect_with_budget(p, link, deadline, &mut backoff, policy).await?;
            }
        }
    }
}

async fn send_with_reconnect<C: Channel>(
    p: &Panel,
    link: &mut C,
    method: &str,
    path: &str,
    data: &[u8],
    limit: usize,
    policy: RetryPolicy,
) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + policy.budget;
    let mut backoff = policy.initial_backoff;
    loop {
        check(p)?;
        ensure(now() < link.expires_at(), EXPIRED)?;
        match controlled(p, link.send(method, path, data.to_vec(), limit)).await {
            Ok(value) => return Ok(value),
            Err(e) => {
                wait_backoff(p, link.expires_at(), e, deadline, &mut backoff, policy).await?;
                reconnect_with_budget(p, link, deadline, &mut backoff, policy).await?;
            }
        }
    }
}

async fn open_worker_with_retry<C: Channel>(
    p: &Panel,
    control: &C,
    policy: RetryPolicy,
) -> Result<C> {
    let deadline = tokio::time::Instant::now() + policy.budget;
    let mut backoff = policy.initial_backoff;
    loop {
        check(p)?;
        ensure(now() < control.expires_at(), EXPIRED)?;
        match controlled(p, control.worker()).await {
            Ok(worker) => return Ok(worker),
            Err(e) => {
                wait_backoff(p, control.expires_at(), e, deadline, &mut backoff, policy).await?;
            }
        }
    }
}

async fn open_initial_link<'a>(
    t: &'a Ticket,
    p: &Panel,
    policy: RetryPolicy,
) -> Result<Link<'a>> {
    let deadline = tokio::time::Instant::now() + policy.budget;
    let mut backoff = policy.initial_backoff;
    loop {
        check(p)?;
        ensure(now() < t.expires_at, EXPIRED)?;
        let key = tokio::task::spawn_blocking(device)
            .await
            .map_err(|_| IO)??;
        match controlled(p, Link::open(t, key)).await {
            Ok(link) => return Ok(link),
            Err(e) => {
                wait_backoff(p, t.expires_at, e, deadline, &mut backoff, policy).await?;
            }
        }
    }
}
fn check(p: &Panel) -> Result<()> {
    p.active()?;
    match p.control.load(Ordering::Acquire) {
        ACTIVE => Ok(()),
        PAUSE => Err("PAUSED"),
        _ => Err(CANCELLED),
    }
}
fn local_verify(p: &Panel, root: &Path, index: &Index) -> Result<()> {
    let blocks = root.join("blocks");
    ensure(meta(&blocks)?.is_dir(), IO)?;
    let bytes = index.size();
    let readers = worker_count(bytes, MAX_READERS);
    let pending = Mutex::new(index.blocks.iter());
    let completed = Mutex::new(0u64);
    let failed = std::sync::atomic::AtomicBool::new(false);
    let read = || -> Result<()> {
        while !failed.load(Ordering::Acquire) {
            check(p)?;
            let item = pending.lock().map_err(|_| IO)?.next();
            let Some((id, n)) = item else {
                break;
            };
            if let Err(error) = verify_block(&blocks, id, *n) {
                failed.store(true, Ordering::Release);
                return Err(error);
            }
            let mut done = completed.lock().map_err(|_| IO)?;
            *done += *n as u64;
            p.adjust("checking", *done, bytes);
        }
        check(p)
    };
    // Keep the preflight barrier before PUT /v1/index. Bounded readers overlap
    // first opens of newly copied files on Windows, never the upload itself.
    std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(readers - 1);
        for _ in 1..readers {
            let Ok(thread) = std::thread::Builder::new().spawn_scoped(scope, read) else {
                break;
            };
            threads.push(thread);
        }
        let mut result = read();
        for thread in threads {
            result = result.and(thread.join().unwrap_or(Err(IO)));
        }
        result
    })
}
impl Job {
    pub fn prepare(
        p: &Panel,
        action: &str,
        proof: &str,
        package: Option<&str>,
        expected: Option<String>,
    ) -> Result<Self> {
        let s = p.selection()?;
        if action == "verify" {
            ensure(s.authority.len() == 32, INVALID)?;
            let path = match package {
                Some(id) if valid_id(id) => s.folder.as_ref().ok_or(IO)?.join(id),
                None => s.archive.clone().ok_or(IO)?,
                _ => return Err(INVALID),
            };
            let expected = expected.ok_or(INVALID)?;
            if package.is_none() {
                ensure(s.archive_digest.as_deref() == Some(expected.as_str()), BAD)?;
            }
            return Ok(Self::Verify {
                path,
                authority: s.authority.clone(),
                expected,
                history: package.is_some(),
            });
        }
        let ticket = s.ticket.clone().ok_or(INVALID)?;
        ensure(
            ticket.summary()?["fingerprint"] == proof.trim(),
            "FINGERPRINT_MISMATCH",
        )?;
        ticket.validate(&device()?, p.owner.as_ref())?;
        let cancel = action == "cancel";
        let path = if cancel {
            None
        } else if ticket.action == "restore" {
            Some(s.archive.clone().ok_or(IO)?)
        } else {
            Some(s.folder.clone().ok_or(IO)?)
        };
        Ok(Self::Transfer {
            ticket,
            path,
            cancel,
        })
    }
    pub async fn run(self, p: &Arc<Panel>) -> Result<Value> {
        let (t, path, cancel) = match self {
            Self::Verify {
                path,
                authority,
                expected,
                history,
            } => {
                let digest = expected.clone();
                let panel = p.clone();
                let summary = tokio::task::spawn_blocking(move || -> Result<Value> {
                    let (i, raw) = catalog(&path, &authority)?;
                    ensure(hash(&raw) == expected, BAD)?;
                    local_verify(&panel, &path, &i)?;
                    Ok(i.summary())
                })
                .await
                .map_err(|_| IO)??;
                return Ok(
                    json!({"phase":"verified","result":summary,"digest":digest,"history":history}),
                );
            }
            Self::Transfer {
                ticket,
                path,
                cancel,
            } => (ticket, path, cancel),
        };
        let info = t.summary()?;
        let label = if cancel {
            "撤销操作授权"
        } else if t.action == "restore" {
            "上传并隔离恢复"
        } else {
            "保存整实例异机副本"
        };
        let text = format!(
            "{label}\n\n服务器  {}:{}\n酒店  {}\n目标机  {}\n操作人  {}\n整包  {}\n本机位置  {}\n\nSSH 指纹  {}\n签名指纹  {}\n\n请与管理员独立保管的资料核对。确认继续？",
            t.host,
            t.port,
            t.instance,
            t.target.as_deref().unwrap_or("本机"),
            t.actor,
            t.package,
            path.as_deref().unwrap_or(Path::new("—")).display(),
            info["fingerprint"].as_str().ok_or(INVALID)?,
            info["source"].as_str().ok_or(INVALID)?
        );
        tokio::task::spawn_blocking(move || confirm(&text))
            .await
            .map_err(|_| IO)??;
        check(p)?;
        p.adjust("connecting", 0, 0);
        let policy = RetryPolicy::default();
        let mut link = open_initial_link(&t, p, policy).await?;
        let current = status_with_reconnect(p, &mut link, false, policy).await?;
        let result = if cancel {
            Err(CANCELLED)
        } else {
            let path = path.as_ref().ok_or(IO)?;
            if t.action == "restore" {
                restore(&t, p, &mut link, path, current).await
            } else {
                backup(&t, p, &mut link, path, current).await
            }
        };
        if result == Err(CANCELLED) {
            link.revoke().await?;
            p.selection()?.ticket = None;
            return Ok(json!({"phase":"revoked"}));
        }
        result
    }
}
async fn finish_job<C: Channel>(
    p: &Panel,
    link: &mut C,
    mut state: Value,
    policy: RetryPolicy,
    poll_interval: Duration,
) -> Result<Value> {
    check(p)?;
    if state["phase"] == "waiting" {
        state = status_with_reconnect(p, link, true, policy).await?;
    }
    while !status(&state)? {
        sleep_controlled(p, poll_interval).await?;
        state = status_with_reconnect(p, link, false, policy).await?;
    }
    check(p)?;
    Ok(state["result"].clone())
}
fn required_space(remaining: u64, blocks: usize) -> Result<u64> {
    let overhead = (blocks as u64).checked_mul(4096).ok_or(SPACE)?;
    remaining
        .checked_add(overhead)
        .and_then(|v| v.checked_add(1024 * 1024))
        .ok_or(SPACE)
}
fn reserve(need: u64, available: u64) -> Result<()> {
    ensure(need <= available, SPACE)
}
#[test]
fn capacity_counts_new_blocks_and_denies_shortfall() {
    assert_eq!(required_space(100, 2), Ok(100 + 8192 + 1024 * 1024));
    assert_eq!(required_space(u64::MAX, 1), Err(SPACE));
    assert_eq!(reserve(124, 123), Err(SPACE));
    assert_eq!(reserve(124, 124), Ok(()));
}

// stdio on Windows OpenSSH is particularly slow for large uploads.
// Amortize handshakes and keep small / mostly resumed jobs on one link.
// The control channel remains idle during parallel I/O so cancellation
// never has to reuse an abandoned HTTP body or a failed worker.
const MAX_UPLOADS: u64 = 8;
const MAX_DOWNLOADS: u64 = 4;
const MAX_READERS: u64 = 8;
fn worker_count(remaining: u64, max: u64) -> usize {
    (remaining / (32 * 1024 * 1024)).clamp(1, max) as usize
}

#[test]
fn bounded_channels_for_remaining_bytes_only() {
    const MIB: u64 = 1024 * 1024;
    for cap in [MAX_UPLOADS, MAX_DOWNLOADS, MAX_READERS] {
        assert_eq!(worker_count(0, cap), 1);
        assert_eq!(worker_count(64 * MIB - 1, cap), 1);
        assert_eq!(worker_count(64 * MIB, cap), 2);
        assert_eq!(worker_count(u64::MAX, cap), cap as usize);
    }
}

// gateway.rs serializes writes by the first digest byte modulo 64. A sorted
// index can send hundreds of consecutive blocks to one lock. Rotate through
// one cursor per stripe, skipping received blocks before yielding a turn.
// This changes only upload order, never the signed index or worker count.
fn pending_blocks<'a, K: Ord + std::borrow::Borrow<str>>(
    blocks: &'a BTreeMap<String, usize>,
    known: &'a BTreeSet<K>,
    parallel_upload: bool,
) -> impl Iterator<Item = (&'a String, &'a usize)> {
    use std::ops::Bound::{Excluded, Included, Unbounded};
    const STRIPES: usize = 64;
    // One full range preserves the original order on downloads and single-link uploads.
    let ranges = if parallel_upload { 256 } else { 1 };
    let mut cursors: VecDeque<_> = (0..ranges.min(STRIPES))
        .map(|stripe| {
            (stripe..ranges).step_by(STRIPES).flat_map(move |prefix| {
                let start = if prefix == 0 {
                    Unbounded
                } else {
                    Included(format!("{prefix:02x}"))
                };
                let end = if prefix + 1 == ranges {
                    Unbounded
                } else {
                    Excluded(format!("{:02x}", prefix + 1))
                };
                blocks.range::<String, _>((start, end))
            })
        })
        .collect();
    std::iter::from_fn(move || {
        while let Some(mut cursor) = cursors.pop_front() {
            if let Some(item) = cursor.find(|(id, _)| !known.contains(id.as_str())) {
                cursors.push_back(cursor);
                return Some(item);
            }
        }
        None
    })
}

#[test]
fn parallel_upload_rotates_all_gateway_stripes_without_changing_inventory() {
    let blocks: BTreeMap<_, _> = (0..256)
        .flat_map(|prefix| (0..3).map(move |i| (format!("{prefix:02x}{i:062x}"), 100 + i)))
        .collect();
    let empty = BTreeSet::<String>::new();
    let ordered = pending_blocks(&blocks, &empty, true).collect::<Vec<_>>();
    for turn in ordered.chunks(64) {
        let stripes = turn
            .iter()
            .map(|(id, _)| u8::from_str_radix(&id[..2], 16).unwrap() % 64);
        assert!(stripes.eq(0..64));
    }
    let mut restored = ordered;
    restored.sort_unstable();
    assert!(restored.into_iter().eq(blocks.iter()));
}

#[test]
fn resumed_upload_skips_received_blocks_before_rotating_and_keeps_sparse_tails() {
    let blocks: BTreeMap<_, _> = ["00", "01", "02", "03", "40", "41", "80", "c0", "ff"]
        .into_iter()
        .map(|id| (format!("{id}{}", "0".repeat(62)), 100))
        .collect();
    let known: BTreeSet<_> = ["00", "02", "03", "41"]
        .into_iter()
        .map(|id| format!("{id}{}", "0".repeat(62)))
        .collect();
    let prefixes = |parallel| {
        pending_blocks(&blocks, &known, parallel)
            .map(|(id, _)| &id[..2])
            .collect::<Vec<_>>()
    };
    assert_eq!(prefixes(true), ["40", "01", "ff", "80", "c0"]);
    assert_eq!(prefixes(false), ["01", "40", "80", "c0", "ff"]);
    let all = blocks.keys().cloned().collect::<BTreeSet<_>>();
    assert!(pending_blocks(&blocks, &all, true).next().is_none());
}

enum Direction<'a> {
    Upload,
    Download {
        stage: &'a Path,
        prior: Option<&'a Path>,
    },
}
struct Blocks<'a, K> {
    panel: &'a Arc<Panel>,
    index: &'a Index,
    known: &'a BTreeSet<K>,
    folder: &'a Path,
    direction: Direction<'a>,
}
// Dropping a worker drops its ssh.exe child too. Watch the control state
// even when every worker is waiting for a handshake or a block.
async fn controlled<T>(p: &Panel, task: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::pin!(task);
    loop {
        check(p)?;
        tokio::select! {
            result = &mut task => return result,
            _ = tokio::time::sleep(Duration::from_millis(150)) => (),
        }
    }
}

impl<K: Ord + std::borrow::Borrow<str>> Blocks<'_, K> {
    async fn transfer_with_policy<C: Channel>(
        &self,
        control: &mut C,
        policy: RetryPolicy,
    ) -> Result<u64> {
        use futures_util::future::try_join_all;
        let p = self.panel;
        check(p)?;
        let bytes = self.index.size();
        let remaining = self
            .index
            .blocks
            .iter()
            .filter(|(id, _)| !self.known.contains(id.as_str()))
            .map(|(_, n)| *n as u64)
            .sum::<u64>();
        if remaining == 0 {
            return Ok(0);
        }
        let upload = matches!(self.direction, Direction::Upload);
        let count = worker_count(remaining, if upload { MAX_UPLOADS } else { MAX_DOWNLOADS });
        let mut workers = Vec::with_capacity(count);
        // Keep unauthenticated connections below typical SSH startup caps.
        while count > 1 && workers.len() < count {
            let width = (count - workers.len()).min(4);
            let open = try_join_all((0..width).map(|_| open_worker_with_retry(p, control, policy)));
            workers.extend(controlled(p, open).await?);
        }
        let links: Vec<&mut C> = if count == 1 {
            vec![control]
        } else {
            workers.iter_mut().collect()
        };
        let queue = &Mutex::new(pending_blocks(
            &self.index.blocks,
            self.known,
            upload && count > 1,
        ));
        let completed = &Mutex::new(bytes - remaining);
        let mut jobs = Vec::with_capacity(count);
        for link in links {
            jobs.push(async move {
                let mut reused = 0u64;
                loop {
                    check(p)?;
                    let item = queue.lock().map_err(|_| IO)?.next();
                    let Some((id, n)) = item else {
                        return Result::Ok(reused);
                    };
                    let path = format!("/v1/blocks/{id}");
                    let block_reused = match self.direction {
                        Direction::Upload => {
                            let folder = self.folder.to_path_buf();
                            let block_id = id.clone();
                            let block_len = *n;
                            let data = tokio::task::spawn_blocking(move || {
                                verify_block(&folder, &block_id, block_len)
                            })
                            .await
                            .map_err(|_| IO)??;
                            send_with_reconnect(p, link, "PUT", &path, &data, 4096, policy)
                                .await?;
                            0
                        }
                        Direction::Download { stage, prior } => {
                            let reused_local = if let Some(prior_dir) = prior {
                                let prior_dir = prior_dir.to_path_buf();
                                let stage_dir = stage.to_path_buf();
                                let dst_dir = self.folder.to_path_buf();
                                let block_id = id.clone();
                                let block_len = *n;
                                let panel = p.clone();
                                tokio::task::spawn_blocking(move || -> Result<bool> {
                                    let Ok(d) = verify_block(&prior_dir, &block_id, block_len)
                                    else {
                                        return Ok(false);
                                    };
                                    ensure(d.len() == block_len && hash(&d) == block_id, BAD)?;
                                    check(&panel)?;
                                    let tmp = stage_dir.join(Uuid::new_v4().to_string());
                                    save(&tmp, &d)?;
                                    fs::rename(&tmp, dst_dir.join(&block_id)).map_err(|_| IO)?;
                                    Ok(true)
                                })
                                .await
                                .map_err(|_| IO)??
                            } else {
                                false
                            };
                            if reused_local {
                                *n as u64
                            } else {
                                let data =
                                    send_with_reconnect(p, link, "GET", &path, &[], *n, policy)
                                        .await?;
                                check(p)?;
                                let stage_dir = stage.to_path_buf();
                                let dst_dir = self.folder.to_path_buf();
                                let block_id = id.clone();
                                let block_len = *n;
                                let panel = p.clone();
                                tokio::task::spawn_blocking(move || -> Result<()> {
                                    ensure(data.len() == block_len && hash(&data) == block_id, BAD)?;
                                    check(&panel)?;
                                    let tmp = stage_dir.join(Uuid::new_v4().to_string());
                                    save(&tmp, &data)?;
                                    fs::rename(&tmp, dst_dir.join(&block_id)).map_err(|_| IO)?;
                                    Ok(())
                                })
                                .await
                                .map_err(|_| IO)??;
                                0
                            }
                        }
                    };
                    reused += block_reused;
                    let mut done = completed.lock().map_err(|_| IO)?;
                    *done += *n as u64;
                    p.adjust(
                        if upload { "uploading" } else { "downloading" },
                        *done,
                        bytes,
                    );
                }
            });
        }
        let batch = try_join_all(jobs);
        let reused = if count > 1 {
            controlled(p, batch).await?
        } else {
            batch.await?
        };
        check(p)?;
        Ok(reused.into_iter().sum())
    }
}

#[tokio::test]
async fn stalled_workers_observe_pause_cancel_and_account_change() {
    let local = Arc::new(crate::Local {
        access: Mutex::new(crate::Access::new("owner")),
        port: 1,
        product: "admin".to_owned(),
        connection: tokio::sync::Mutex::new(None),
    });
    let p = panel(&local, None).unwrap();
    let pending = std::future::pending::<Result<()>>;
    for (action, expected) in [("pause", "PAUSED"), ("cancel", CANCELLED)] {
        p.begin().unwrap();
        let interrupt = async {
            tokio::task::yield_now().await;
            dispatch(p.clone(), json!({"action":action})).await.unwrap();
        };
        let task = controlled(&p, pending());
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(task, interrupt)
        })
        .await
        .unwrap();
        assert_eq!(result, Err(expected));
        if action == "cancel" {
            dispatch(p.clone(), json!({"action":"pause"}))
                .await
                .unwrap();
            assert_eq!(check(&p), Err(CANCELLED));
        }
        p.stop();
    }
    p.begin().unwrap();
    *local.access.lock().unwrap() = crate::Access::new("different");
    assert_eq!(controlled(&p, async { Ok(()) }).await, Err(DENIED));
    p.stop();
}

pub(super) async fn backup(
    t: &Ticket,
    p: &Arc<Panel>,
    link: &mut Link<'_>,
    folder: &Path,
    current: Value,
) -> Result<Value> {
    backup_with(
        t,
        p,
        link,
        folder,
        current,
        RetryPolicy::default(),
        Duration::from_millis(500),
    )
    .await
}

async fn backup_with<C: Channel>(
    t: &Ticket,
    p: &Arc<Panel>,
    link: &mut C,
    folder: &Path,
    current: Value,
    policy: RetryPolicy,
    poll_interval: Duration,
) -> Result<Value> {
    let destination = folder.join(&t.package);
    {
        let folder_buf = folder.to_path_buf();
        let dest_buf = destination.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            check_local(&folder_buf)?;
            ensure(!dest_buf.try_exists().map_err(|_| IO)?, "DUPLICATE_PACKAGE")
        })
        .await
        .map_err(|_| IO)??;
    }
    p.adjust("snapshot", 0, 0);
    let summary = finish_job(p, link, current, policy, poll_interval).await?;
    ensure(summary["package"] == t.package, BAD)?;
    let raw = send_with_reconnect(p, link, "GET", "/v1/index", &[], INDEX_LIMIT, policy).await?;
    let authority = t.authority()?;
    let i = Index::parse(&raw, &authority)?;
    ensure(i.instance == t.instance && i.package == t.package, BAD)?;
    let bytes = i.size();
    let stage = folder.join(format!(".partial-{}", t.generation));
    let blocks = stage.join("blocks");
    let (verified, remaining, space, prior) = {
        let folder_buf = folder.to_path_buf();
        let stage_buf = stage.clone();
        let blocks_buf = blocks.clone();
        let raw_clone = raw.clone();
        let block_specs: Vec<(String, usize)> =
            i.blocks.iter().map(|(id, n)| (id.clone(), *n)).collect();
        let instance = i.instance.clone();
        let panel = p.clone();
        tokio::task::spawn_blocking(move || -> Result<(BTreeSet<String>, u64, u64, Option<PathBuf>)> {
            if !stage_buf.try_exists().map_err(|_| IO)? {
                fs::create_dir(&stage_buf).map_err(|_| IO)?;
                fs::create_dir(&blocks_buf).map_err(|_| IO)?;
                save(&stage_buf.join("pending"), &raw_clone)?;
            }
            check_local(&blocks_buf)?;
            ensure(read(&stage_buf.join("pending"), INDEX_LIMIT)? == raw_clone, BAD)?;
            let mut verified = BTreeSet::new();
            let mut remaining = bytes;
            for (id, n) in block_specs {
                check(&panel)?;
                if blocks_buf.join(&id).try_exists().map_err(|_| IO)? {
                    verify_block(&blocks_buf, &id, n)?;
                    remaining -= n as u64;
                    verified.insert(id);
                }
            }
            let space = free(&folder_buf)?;
            let prior = history(&folder_buf, &authority, &instance)?
                .first()
                .and_then(|v| v["package"].as_str())
                .map(|id| folder_buf.join(id).join("blocks"));
            Ok((verified, remaining, space, prior))
        })
        .await
        .map_err(|_| IO)??
    };
    let need = required_space(remaining, i.blocks.len() - verified.len())?;
    p.progress(
        json!({"phase":"space","total":bytes,"done":bytes-remaining,"need":need,"free":space}),
    );
    reserve(need, space)?;
    let reused = Blocks {
        panel: p,
        index: &i,
        known: &verified,
        folder: &blocks,
        direction: Direction::Download {
            stage: &stage,
            prior: prior.as_deref(),
        },
    }
    .transfer_with_policy(link, policy)
    .await?;
    {
        let panel = p.clone();
        let stage_buf = stage.clone();
        let i_clone = Index::parse(&raw, &t.authority()?)?;
        let raw_clone = raw.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            local_verify(&panel, &stage_buf, &i_clone)?;
            ensure(read(&stage_buf.join("pending"), INDEX_LIMIT)? == raw_clone, BAD)
        })
        .await
        .map_err(|_| IO)??;
    }
    send_with_reconnect(p, link, "POST", "/v1/finish", &[], 0, policy).await?;
    {
        let stage_buf = stage.clone();
        let dest_buf = destination.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            fs::rename(stage_buf.join("pending"), stage_buf.join("index.json")).map_err(|_| IO)?;
            fs::rename(stage_buf, &dest_buf).map_err(|_| IO)
        })
        .await
        .map_err(|_| IO)??;
    }
    let mut summary = i.summary();
    summary["reused"] = json!(reused);
    Ok(json!({"phase":"saved","result":summary}))
}
pub(super) async fn restore(
    t: &Ticket,
    p: &Arc<Panel>,
    link: &mut Link<'_>,
    root: &Path,
    current: Value,
) -> Result<Value> {
    restore_with(
        t,
        p,
        link,
        root,
        current,
        RetryPolicy::default(),
        Duration::from_millis(500),
    )
    .await
}

async fn restore_with<C: Channel>(
    t: &Ticket,
    p: &Arc<Panel>,
    link: &mut C,
    root: &Path,
    current: Value,
    policy: RetryPolicy,
    poll_interval: Duration,
) -> Result<Value> {
    let authority = t.authority()?;
    let (i, raw) = {
        let root_buf = root.to_path_buf();
        let expected_instance = t.instance.clone();
        let expected_package = t.package.clone();
        let panel = p.clone();
        tokio::task::spawn_blocking(move || -> Result<(Index, Vec<u8>)> {
            let (i, raw) = catalog(&root_buf, &authority)?;
            ensure(i.instance == expected_instance && i.package == expected_package, BAD)?;
            local_verify(&panel, &root_buf, &i)?;
            Ok((i, raw))
        })
        .await
        .map_err(|_| IO)??
    };
    if current["phase"] == "waiting" {
        let response =
            send_with_reconnect(p, link, "PUT", "/v1/index", &raw, INDEX_LIMIT, policy).await?;
        #[derive(Deserialize)]
        struct Reply {
            received: BTreeSet<String>,
        }
        let known: Reply = serde_json::from_slice(&response).map_err(|_| BAD)?;
        ensure(
            known.received.iter().all(|id| i.blocks.contains_key(id)),
            BAD,
        )?;
        Blocks {
            panel: p,
            index: &i,
            known: &known.received,
            folder: &root.join("blocks"),
            direction: Direction::Upload,
        }
        .transfer_with_policy(link, policy)
        .await?;
    }
    p.adjust("restoring", 0, 0);
    let summary = finish_job(p, link, current, policy, poll_interval).await?;
    ensure(
        summary["quarantined"] == true
            && summary["target"] == json!(t.target)
            && summary["package"] == t.package,
        BAD,
    )?;
    send_with_reconnect(p, link, "POST", "/v1/finish", &[], 0, policy).await?;
    Ok(json!({"phase":"quarantined","result":i.summary()}))
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn retryable_transfer_errors_exclude_terminal_conditions() {
        assert!(is_retryable_transfer_error(SSH));
        assert!(is_retryable_transfer_error("REMOTE_UNAVAILABLE"));
        for err in [CANCELLED, "PAUSED", DENIED, EXPIRED, SPACE, BAD, "ACCOUNT_CHANGED"] {
            assert!(!is_retryable_transfer_error(err), "must not retry {err}");
        }
    }

    struct FaultState {
        raw_index: Vec<u8>,
        source_blocks: BTreeMap<String, Vec<u8>>,
        uploaded_blocks: BTreeMap<String, Vec<u8>>,
        upload_put_counts: BTreeMap<String, usize>,
        faults: BTreeMap<String, VecDeque<&'static str>>,
        worker_faults: VecDeque<&'static str>,
        reconnects: usize,
        finished: bool,
        phase: String,
        target: Option<String>,
        package: String,
    }

    struct MockChannel {
        expires: u64,
        state: Arc<Mutex<FaultState>>,
    }

    impl Channel for MockChannel {
        fn expires_at(&self) -> u64 {
            self.expires
        }
        async fn send(
            &mut self,
            method: &str,
            path: &str,
            data: Vec<u8>,
            _limit: usize,
        ) -> Result<Vec<u8>> {
            let mut st = self.state.lock().unwrap();
            let fault_key = if path.starts_with("/v1/blocks/") {
                format!("{method} /v1/blocks/*")
            } else {
                format!("{method} {path}")
            };
            if let Some(err) = st.faults.get_mut(&fault_key).and_then(|q| q.pop_front()) {
                return Err(err);
            }
            if let Some(err) = st
                .faults
                .get_mut(&format!("{method} {path}"))
                .and_then(|q| q.pop_front())
            {
                return Err(err);
            }
            match (method, path) {
                ("GET", "/v1/index") => Ok(st.raw_index.clone()),
                ("PUT", "/v1/index") => {
                    ensure(data == st.raw_index, BAD)?;
                    let received: Vec<String> = st.uploaded_blocks.keys().cloned().collect();
                    Ok(serde_json::to_vec(&json!({"received": received})).unwrap())
                }
                ("PUT", p) if p.starts_with("/v1/blocks/") => {
                    let id = p.strip_prefix("/v1/blocks/").unwrap().to_owned();
                    ensure(hash(&data) == id, BAD)?;
                    *st.upload_put_counts.entry(id.clone()).or_insert(0) += 1;
                    st.uploaded_blocks.entry(id).or_insert(data);
                    Ok(br#"{"received":true}"#.to_vec())
                }
                ("GET", p) if p.starts_with("/v1/blocks/") => {
                    let id = p.strip_prefix("/v1/blocks/").unwrap();
                    st.source_blocks.get(id).cloned().ok_or(BAD)
                }
                ("POST", "/v1/finish") => {
                    st.finished = true;
                    Ok(vec![])
                }
                _ => Err(BAD),
            }
        }
        async fn status(&mut self, start: bool) -> Result<Value> {
            let mut st = self.state.lock().unwrap();
            let key = if start { "POST /v1/start" } else { "GET /v1/status" };
            if let Some(err) = st.faults.get_mut(key).and_then(|q| q.pop_front()) {
                return Err(err);
            }
            if start && st.phase == "waiting" {
                st.phase = "working".into();
            } else if !start && st.phase == "working" {
                st.phase = "complete".into();
            }
            let result = if st.phase == "complete" {
                json!({
                    "package": st.package,
                    "quarantined": st.target.is_some(),
                    "target": st.target
                })
            } else {
                Value::Null
            };
            Ok(json!({
                "phase": st.phase,
                "result": result
            }))
        }
        async fn worker(&self) -> Result<Self> {
            let mut st = self.state.lock().unwrap();
            if let Some(err) = st.worker_faults.pop_front() {
                return Err(err);
            }
            st.reconnects += 1;
            Ok(Self {
                expires: self.expires,
                state: self.state.clone(),
            })
        }
    }

    fn test_archive(
        action: &str,
        target: Option<String>,
    ) -> (Ticket, Vec<u8>, BTreeMap<String, Vec<u8>>) {
        let authority_pair = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let device_pair = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
        let instance = Uuid::new_v4().to_string();
        let package = Uuid::new_v4().to_string();
        let mut source_blocks = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        for i in 0u8..6 {
            let payload = vec![100 + i; 64 + i as usize * 17];
            let id = hash(&payload);
            sizes.insert(id.clone(), payload.len());
            source_blocks.insert(id, payload);
        }
        let catalog: Vec<String> = source_blocks.keys().take(1).cloned().collect();
        let index: Index = serde_json::from_value(json!({
            "format": "daydream.transfer/1",
            "instance": instance,
            "package": package,
            "started": now(),
            "version": env!("CARGO_PKG_VERSION"),
            "revision": "local",
            "channel": "local",
            "checkpoints": 1,
            "oldest": null,
            "newest": null,
            "catalog": catalog,
            "blocks": sizes,
        }))
        .unwrap();
        let msg = [
            b"daydream/transfer/index/1\n".as_slice(),
            &serde_json::to_vec(&index).unwrap(),
        ]
        .concat();
        let raw_index = serde_json::to_vec(&json!({
            "index": index,
            "signature": B64.encode(authority_pair.sign(&msg)),
        }))
        .unwrap();
        let ssh_pub = base64::engine::general_purpose::STANDARD.encode(
            [
                b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20".as_slice(),
                &[32; 32],
            ]
            .concat(),
        );
        let ticket: Ticket = serde_json::from_value(json!({
            "instance": instance,
            "actor": Uuid::new_v4().to_string(),
            "package": package,
            "action": action,
            "generation": Uuid::new_v4().to_string(),
            "target": target,
            "expiresAt": now() + 600,
            "ticket": B64.encode([11; 32]),
            "identity": ssh_pub,
            "hostKey": ssh_pub,
            "device": B64.encode(device_pair.public_key()),
            "authority": B64.encode(authority_pair.public_key()),
            "host": "backup.example",
            "port": 22,
            "gateway": 5440,
            "user": "transfer",
        }))
        .unwrap();
        (ticket, raw_index, source_blocks)
    }

    fn test_panel() -> (Arc<crate::Local>, Arc<Panel>) {
        let local = Arc::new(crate::Local {
            access: Mutex::new(crate::Access::new("owner")),
            port: 1,
            product: "admin".to_owned(),
            connection: tokio::sync::Mutex::new(None),
        });
        let context = hash(local.access.lock().unwrap().ticket.as_bytes());
        let p = Arc::new(Panel {
            owner: None,
            context,
            local: Arc::downgrade(&local),
            control: AtomicU8::new(ACTIVE),
            running: false.into(),
            settings: Mutex::new(Selection::default()),
            progress: Mutex::new(json!({"phase": "idle"})),
        });
        p.begin().unwrap();
        (local, p)
    }

    #[tokio::test]
    async fn dropped_channel_mid_transfer_recovers_backup_and_restore_without_loss_or_duplication() {
        let fast = RetryPolicy {
            budget: Duration::from_secs(5),
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        };
        let poll = Duration::from_millis(5);

        // 1. Restore (upload): drops on PUT /v1/index, mid-transfer block PUTs, worker reconnect, status, and finish
        let target_id = Uuid::new_v4().to_string();
        let (t_restore, raw_restore, blocks_restore) =
            test_archive("restore", Some(target_id.clone()));
        let restore_dir = std::env::temp_dir().join(format!("ddh-restore-retry-{}", Uuid::new_v4()));
        fs::create_dir_all(restore_dir.join("blocks")).unwrap();
        save(&restore_dir.join("index.json"), &raw_restore).unwrap();
        for (id, data) in &blocks_restore {
            save(&restore_dir.join("blocks").join(id), data).unwrap();
        }
        let mut restore_faults = BTreeMap::new();
        restore_faults.insert("PUT /v1/index".into(), VecDeque::from(["REMOTE_UNAVAILABLE"]));
        restore_faults.insert("PUT /v1/blocks/*".into(), VecDeque::from([SSH, "REMOTE_UNAVAILABLE"]));
        restore_faults.insert("POST /v1/start".into(), VecDeque::from([SSH]));
        restore_faults.insert("GET /v1/status".into(), VecDeque::from(["REMOTE_UNAVAILABLE"]));
        restore_faults.insert("POST /v1/finish".into(), VecDeque::from([SSH]));
        let restore_state = Arc::new(Mutex::new(FaultState {
            raw_index: raw_restore,
            source_blocks: BTreeMap::new(),
            uploaded_blocks: BTreeMap::new(),
            upload_put_counts: BTreeMap::new(),
            faults: restore_faults,
            worker_faults: VecDeque::from([SSH, "REMOTE_UNAVAILABLE"]),
            reconnects: 0,
            finished: false,
            phase: "waiting".into(),
            target: Some(target_id),
            package: t_restore.package.clone(),
        }));
        let (_local1, p1) = test_panel();
        let mut ch1 = MockChannel {
            expires: t_restore.expires_at,
            state: restore_state.clone(),
        };
        let out_restore = restore_with(
            &t_restore,
            &p1,
            &mut ch1,
            &restore_dir,
            json!({"phase": "waiting"}),
            fast,
            poll,
        )
        .await
        .unwrap();
        assert_eq!(out_restore["phase"], "quarantined");
        {
            let st = restore_state.lock().unwrap();
            assert!(st.finished);
            assert_eq!(st.uploaded_blocks.len(), blocks_restore.len());
            assert_eq!(st.uploaded_blocks, blocks_restore);
            // Every block succeeded exactly once (failed attempts rejected before persisting)
            assert!(st.upload_put_counts.values().all(|&c| c == 1));
            assert_eq!(st.reconnects, 6);
            assert!(st.worker_faults.is_empty());
        }
        p1.stop();
        let _ = fs::remove_dir_all(&restore_dir);

        // 2. Backup (download): drops on status, GET /v1/index, mid-transfer block GETs, worker reconnect, and finish
        let (t_backup, raw_backup, blocks_backup) = test_archive("backup", None);
        let backup_dir = std::env::temp_dir().join(format!("ddh-backup-retry-{}", Uuid::new_v4()));
        fs::create_dir_all(&backup_dir).unwrap();
        let mut backup_faults = BTreeMap::new();
        backup_faults.insert("POST /v1/start".into(), VecDeque::from([SSH]));
        backup_faults.insert("GET /v1/status".into(), VecDeque::from(["REMOTE_UNAVAILABLE"]));
        backup_faults.insert("GET /v1/index".into(), VecDeque::from([SSH]));
        backup_faults.insert("GET /v1/blocks/*".into(), VecDeque::from(["REMOTE_UNAVAILABLE", SSH]));
        backup_faults.insert("POST /v1/finish".into(), VecDeque::from(["REMOTE_UNAVAILABLE"]));
        let backup_state = Arc::new(Mutex::new(FaultState {
            raw_index: raw_backup.clone(),
            source_blocks: blocks_backup.clone(),
            uploaded_blocks: BTreeMap::new(),
            upload_put_counts: BTreeMap::new(),
            faults: backup_faults,
            worker_faults: VecDeque::from([SSH]),
            reconnects: 0,
            finished: false,
            phase: "waiting".into(),
            target: None,
            package: t_backup.package.clone(),
        }));
        let (_local2, p2) = test_panel();
        let mut ch2 = MockChannel {
            expires: t_backup.expires_at,
            state: backup_state.clone(),
        };
        let out_backup = backup_with(
            &t_backup,
            &p2,
            &mut ch2,
            &backup_dir,
            json!({"phase": "waiting"}),
            fast,
            poll,
        )
        .await
        .unwrap();
        assert_eq!(out_backup["phase"], "saved");
        let saved_pkg = backup_dir.join(&t_backup.package);
        assert_eq!(fs::read(saved_pkg.join("index.json")).unwrap(), raw_backup);
        let saved_blocks_dir = saved_pkg.join("blocks");
        let mut saved_entries = 0usize;
        for entry in fs::read_dir(&saved_blocks_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = fs::read(entry.path()).unwrap();
            assert_eq!(blocks_backup.get(&name), Some(&bytes));
            saved_entries += 1;
        }
        assert_eq!(saved_entries, blocks_backup.len());
        assert!(backup_state.lock().unwrap().finished);
        assert_eq!(backup_state.lock().unwrap().reconnects, 6);
        p2.stop();
        let _ = fs::remove_dir_all(&backup_dir);
    }

    #[tokio::test]
    async fn retry_backoff_respects_pause_cancel_expiry_and_budget() {
        struct AlwaysDrop {
            expires: u64,
        }
        impl Channel for AlwaysDrop {
            fn expires_at(&self) -> u64 {
                self.expires
            }
            async fn send(&mut self, _: &str, _: &str, _: Vec<u8>, _: usize) -> Result<Vec<u8>> {
                Err(SSH)
            }
            async fn status(&mut self, _: bool) -> Result<Value> {
                Err(SSH)
            }
            async fn worker(&self) -> Result<Self> {
                Err("REMOTE_UNAVAILABLE")
            }
        }

        // Expired ticket stops immediately
        let (_local, p) = test_panel();
        let mut expired = AlwaysDrop { expires: now() };
        assert_eq!(
            status_with_reconnect(&p, &mut expired, false, RetryPolicy::default()).await,
            Err(EXPIRED)
        );

        // Pause interrupts backoff promptly
        let mut live = AlwaysDrop { expires: now() + 600 };
        let pause_panel = p.clone();
        let pause_task = async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            pause_panel.control.store(PAUSE, Ordering::Release);
        };
        let (res, ()) = tokio::join!(
            status_with_reconnect(&p, &mut live, false, RetryPolicy::default()),
            pause_task
        );
        assert_eq!(res, Err("PAUSED"));

        // Cancel interrupts backoff promptly
        p.control.store(ACTIVE, Ordering::Release);
        let cancel_panel = p.clone();
        let cancel_task = async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_panel.control.store(STOP, Ordering::Release);
        };
        let (res, ()) = tokio::join!(
            status_with_reconnect(&p, &mut live, false, RetryPolicy::default()),
            cancel_task
        );
        assert_eq!(res, Err(CANCELLED));

        // Exhausted budget returns last transient error
        p.control.store(ACTIVE, Ordering::Release);
        let tiny = RetryPolicy {
            budget: Duration::from_millis(40),
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
        };
        let res = status_with_reconnect(&p, &mut live, false, tiny).await;
        assert!(matches!(res, Err(SSH) | Err("REMOTE_UNAVAILABLE")));
        p.stop();
    }
}
