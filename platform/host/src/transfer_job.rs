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
    let mut done = 0;
    let bytes = index.size();
    for (id, n) in &index.blocks {
        check(p)?;
        verify_block(&blocks, id, *n)?;
        done += *n as u64;
        p.adjust("checking", done, bytes);
    }
    check(p)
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
            link.send("POST", "/v1/cancel", vec![], 0)
                .await
                .map_err(|_| "REVOKE_UNCONFIRMED")?;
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
            verified.insert(id);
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
    let mut reused = 0u64;
    for (id, n) in &i.blocks {
        check(p)?;
        if verified.contains(id) {
            continue;
        }
        let data = if let Some(d) = prior
            .as_ref()
            .and_then(|root| verify_block(root, id, *n).ok())
        {
            reused += *n as u64;
            d
        } else {
            link.send("GET", &format!("/v1/blocks/{id}"), vec![], *n)
                .await?
        };
        ensure(data.len() == *n && hash(&data) == *id, BAD)?;
        check(p)?;
        let tmp = stage.join(Uuid::new_v4().to_string());
        save(&tmp, &data)?;
        fs::rename(&tmp, blocks.join(id)).map_err(|_| IO)?;
        remaining -= *n as u64;
        p.adjust("downloading", bytes - remaining, bytes);
    }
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
        let bytes = i.size();
        let mut done = 0;
        for (id, n) in &i.blocks {
            check(p)?;
            if !known.received.contains(id) {
                let data = verify_block(&root.join("blocks"), id, *n)?;
                link.send("PUT", &format!("/v1/blocks/{id}"), data, 4096)
                    .await?;
            }
            done += *n as u64;
            p.adjust("uploading", done, bytes);
        }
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
