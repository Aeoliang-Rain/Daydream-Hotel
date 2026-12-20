use super::*;
use std::collections::BTreeSet;

pub(super) enum Job {
    Verify {
        path: PathBuf,
        authority: Vec<u8>,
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
    pub fn prepare(p: &Panel, action: &str, proof: &str, package: Option<&str>) -> Result<Self> {
        let s = p.selection()?;
        if action == "verify" {
            ensure(s.authority.len() == 32, INVALID)?;
            let path = match package {
                Some(id) if valid_id(id) => s.folder.as_ref().ok_or(IO)?.join(id),
                None => s.archive.clone().ok_or(IO)?,
                _ => return Err(INVALID),
            };
            return Ok(Self::Verify {
                path,
                authority: s.authority.clone(),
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
    pub async fn run(self, p: &Panel) -> Result<Value> {
        let (t, path, cancel) = match self {
            Self::Verify { path, authority } => {
                let (i, _) = catalog(&path, &authority)?;
                local_verify(p, &path, &i)?;
                return Ok(json!({"phase":"verified","result":i.summary()}));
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
        let mut link = Link::open(&t, device()?).await?;
        let current = link.status(false).await?;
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
async fn finish_job(p: &Panel, link: &mut Link<'_>, mut state: Value) -> Result<Value> {
    check(p)?;
    if state["phase"] == "waiting" {
        state = link.status(true).await?;
    }
    while !status(&state)? {
        check(p)?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        state = link.status(false).await?;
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

enum Direction<'a> {
    Upload,
    Download {
        stage: &'a Path,
        prior: Option<&'a Path>,
    },
}
struct Blocks<'a, K> {
    panel: &'a Panel,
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
    async fn transfer(&self, control: &mut Link<'_>) -> Result<u64> {
        use futures_util::future::try_join_all;
        let p = self.panel;
        check(p)?;
        let bytes = self.index.size();
        let pending = self
            .index
            .blocks
            .iter()
            .filter(|(id, _)| !self.known.contains(id.as_str()));
        let remaining = pending.clone().map(|(_, n)| *n as u64).sum::<u64>();
        if remaining == 0 {
            return Ok(0);
        }
        let upload = matches!(self.direction, Direction::Upload);
        let count = worker_count(remaining, if upload { MAX_UPLOADS } else { MAX_DOWNLOADS });
        let mut workers = Vec::with_capacity(count);
        // Keep unauthenticated connections below typical SSH startup caps.
        while count > 1 && workers.len() < count {
            let width = (count - workers.len()).min(4);
            let open = try_join_all((0..width).map(|_| control.worker()));
            workers.extend(controlled(p, open).await?);
        }
        let links: Vec<_> = if count == 1 {
            vec![control]
        } else {
            workers.iter_mut().collect()
        };
        let queue = &Mutex::new(pending);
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
                    let mut attempts = 0u32;
                    let block_reused = loop {
                        check(p)?;
                        let step: Result<u64> = match self.direction {
                            Direction::Upload => {
                                let data = verify_block(self.folder, id, *n)?;
                                link.send("PUT", &path, data, 4096).await.map(|_| 0)
                            }
                            Direction::Download { stage, prior } => {
                                if let Some(d) =
                                    prior.and_then(|dir| verify_block(dir, id, *n).ok())
                                {
                                    ensure(d.len() == *n && hash(&d) == *id, BAD)?;
                                    check(p)?;
                                    let tmp = stage.join(Uuid::new_v4().to_string());
                                    save(&tmp, &d)?;
                                    fs::rename(&tmp, self.folder.join(id)).map_err(|_| IO)?;
                                    Ok(*n as u64)
                                } else {
                                    match link.send("GET", &path, vec![], *n).await {
                                        Ok(data) => {
                                            ensure(data.len() == *n && hash(&data) == *id, BAD)?;
                                            check(p)?;
                                            let tmp = stage.join(Uuid::new_v4().to_string());
                                            save(&tmp, &data)?;
                                            fs::rename(&tmp, self.folder.join(id))
                                                .map_err(|_| IO)?;
                                            Ok(0)
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                            }
                        };
                        match step {
                            Ok(r) => break r,
                            Err(e) if is_retryable_transfer_error(e) && attempts < 3 => {
                                attempts += 1;
                                let delay = Duration::from_millis((250 * attempts as u64).min(1500));
                                controlled(p, async {
                                    tokio::time::sleep(delay).await;
                                    Ok(())
                                })
                                .await?;
                                check(p)?;
                                // Rebuild only the dropped worker channel using the same pinned session.
                                *link = controlled(p, link.worker()).await?;
                            }
                            Err(e) => return Err(e),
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
    p: &Panel,
    link: &mut Link<'_>,
    folder: &Path,
    current: Value,
) -> Result<Value> {
    check_local(folder)?;
    let destination = folder.join(&t.package);
    ensure(
        !destination.try_exists().map_err(|_| IO)?,
        "DUPLICATE_PACKAGE",
    )?;
    p.adjust("snapshot", 0, 0);
    let summary = finish_job(p, link, current).await?;
    ensure(summary["package"] == t.package, BAD)?;
    let raw = link.send("GET", "/v1/index", vec![], INDEX_LIMIT).await?;
    let authority = t.authority()?;
    let i = Index::parse(&raw, &authority)?;
    ensure(i.instance == t.instance && i.package == t.package, BAD)?;
    let bytes = i.size();
    let stage = folder.join(format!(".partial-{}", t.generation));
    let blocks = stage.join("blocks");
    if !stage.try_exists().map_err(|_| IO)? {
        fs::create_dir(&stage).map_err(|_| IO)?;
        fs::create_dir(&blocks).map_err(|_| IO)?;
        save(&stage.join("pending"), &raw)?;
    }
    check_local(&blocks)?;
    ensure(read(&stage.join("pending"), INDEX_LIMIT)? == raw, BAD)?;
    let mut verified = BTreeSet::new();
    let mut remaining = bytes;
    for (id, n) in &i.blocks {
        check(p)?;
        if blocks.join(id).try_exists().map_err(|_| IO)? {
            verify_block(&blocks, id, *n)?;
            remaining -= *n as u64;
            verified.insert(id.as_str());
        }
    }
    let space = free(folder)?;
    let need = required_space(remaining, i.blocks.len() - verified.len())?;
    p.progress(
        json!({"phase":"space","total":bytes,"done":bytes-remaining,"need":need,"free":space}),
    );
    reserve(need, space)?;
    let prior = history(folder, &authority, &i.instance)?
        .first()
        .and_then(|v| v["package"].as_str())
        .map(|id| folder.join(id).join("blocks"));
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
    .transfer(link)
    .await?;
    local_verify(p, &stage, &i)?;
    ensure(read(&stage.join("pending"), INDEX_LIMIT)? == raw, BAD)?;
    link.send("POST", "/v1/finish", vec![], 0).await?;
    fs::rename(stage.join("pending"), stage.join("index.json")).map_err(|_| IO)?;
    fs::rename(stage, &destination).map_err(|_| IO)?;
    let mut summary = i.summary();
    summary["reused"] = json!(reused);
    Ok(json!({"phase":"saved","result":summary}))
}
pub(super) async fn restore(
    t: &Ticket,
    p: &Panel,
    link: &mut Link<'_>,
    root: &Path,
    current: Value,
) -> Result<Value> {
    let (i, raw) = catalog(root, &t.authority()?)?;
    ensure(i.instance == t.instance && i.package == t.package, BAD)?;
    local_verify(p, root, &i)?;
    if current["phase"] == "waiting" {
        let response = link.send("PUT", "/v1/index", raw, INDEX_LIMIT).await?;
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
        .transfer(link)
        .await?;
    }
    p.adjust("restoring", 0, 0);
    let summary = finish_job(p, link, current).await?;
    ensure(
        summary["quarantined"] == true
            && summary["target"] == json!(t.target)
            && summary["package"] == t.package,
        BAD,
    )?;
    link.send("POST", "/v1/finish", vec![], 0).await?;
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
}
