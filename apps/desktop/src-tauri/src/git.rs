use super::*;
use gix::protocol::transport::client::http;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Repo {
    immutable_repo_id: String,
    owner: String,
    repo_name: String,
    clone_url_https: String,
    default_branch: String,
    #[serde(default)]
    slug: Option<String>,
}
impl Repo {
    pub fn clone_url(&self, p: &Profile) -> Res<Url> {
        require(identifier(&self.owner) && identifier(&self.repo_name))?;
        transport::route(
            &p.services.git_origin,
            &format!("/{}/{}.git", self.owner, self.repo_name),
        )
    }
    fn clone_base(&self) -> Res<Url> {
        require(identifier(&self.owner) && identifier(&self.repo_name))?;
        let raw = self.clone_url_https.as_str();
        require(
            !raw.contains(['@', '?', '#', '\\', '%'])
                && !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
        )?;
        let parsed = transport::clean_http_url(raw)?;
        let (_, rest) = raw.split_once("://").ok_or(DENY)?;
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, String::new()),
        };
        let suffix = format!("/{}/{}.git", self.owner, self.repo_name);
        require(
            !authority.is_empty()
                && path.starts_with('/')
                && path.ends_with(&suffix)
                && !path.contains("//")
                && path
                    .split('/')
                    .skip(1)
                    .all(|part| !part.is_empty() && part != "." && part != "..")
                && parsed.path() == path.as_str(),
        )?;
        let prefix = &path[..path.len() - suffix.len()];
        let base = format!("{}://{}{}", parsed.scheme(), authority, prefix);
        transport::base_url(&base)
    }
    pub(super) fn smart_origin_matches(&self, origin: &str) -> Res<bool> {
        transport::same_base(origin, self.clone_base()?.as_str())
    }
    pub fn validate(&self, p: &Profile, slug: &str) -> Res<()> {
        require(
            self.immutable_repo_id
                .parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == self.immutable_repo_id)
                && identifier(&self.owner)
                && !self.owner.eq_ignore_ascii_case("daydream-packages")
                && identifier(slug)
                && self.repo_name == slug
                && self
                    .slug
                    .as_deref()
                    .is_none_or(|value| value == self.repo_name)
                && identifier(&self.default_branch),
        )?;
        self.clone_url(p)?;
        self.clone_base()?;
        Ok(())
    }
}
#[derive(Clone)]
pub(super) struct Lease {
    cleanup: Arc<Mutex<Option<reqwest::RequestBuilder>>>,
    id: String,
    halt: Arc<AtomicBool>,
    cancel: watch::Sender<bool>,
}
impl Lease {
    pub fn stop(&self) {
        self.halt.store(true, Ordering::SeqCst);
        self.cancel.send_replace(true);
    }
    pub async fn revoke(&self) -> Res<()> {
        self.stop();
        // The single-use DELETE was bound to the issuing generation. It
        // cannot be redirected, reused for data, or acquire any new header.
        let request = self.cleanup.lock().unwrap().take();
        if let Some(request) = request {
            transport::json_response(request).await?;
        }
        Ok(())
    }
}
pub(super) struct Credential {
    auth: String,
    expires: i64,
}
pub(super) fn prompt(kind: &str) -> Res<Value> {
    let task = match kind {
        "new-miniapp" => {
            "Implement a typed mini app using the public SDK and declare only required permissions."
        }
        "wasi-worker" => {
            "Implement a bounded WASI worker with explicit capabilities and no network access."
        }
        _ => return Err(DENY),
    };
    Ok(json!(format!("{task} Follow https://github.com/Aeoliang-Rain/Daydream-Hotel/blob/main/docs/03-miniapp-developer-guide.md . Use placeholders for deployment URLs. Include tests. Do not request credentials.")))
}
pub(super) fn checkout(
    url: &str,
    parent: &Path,
    branch: &str,
    auth: String,
    scope: (Arc<Host>, u64),
    halt: Arc<AtomicBool>,
) -> Res<()> {
    let expected = url.to_owned();
    let stop = halt.clone();
    let mut fetch = gix::clone::PrepareFetch::new(
        url,
        parent,
        gix::create::Kind::WithWorktree,
        Default::default(),
        gix::open::Options::isolated(),
    )
    .map_err(|_| NET)?
    .with_ref_name(Some(branch))
    .map_err(|_| DENY)?
    .configure_connection(move |conn| {
        let (base, token, h, closed) =
            (expected.clone(), auth.clone(), scope.clone(), stop.clone());
        let backend = http::reqwest::Options {
            configure_request: Some(Box::new(move |req| {
                let url = req.url().as_str();
                if closed.load(Ordering::SeqCst)
                    || !(url == format!("{base}/info/refs?service=git-upload-pack")
                        || url == format!("{base}/git-upload-pack"))
                {
                    return Err("invalid destination".into());
                }
                h.0.with_repo(h.1, |_, headers| {
                    if closed.load(Ordering::SeqCst) {
                        return Err(CHANGED);
                    }
                    req.headers_mut()
                        .insert("authorization", token.parse().map_err(|_| DENY)?);
                    for header in &headers {
                        req.headers_mut().insert(
                            reqwest::header::HeaderName::from_bytes(header.name.as_bytes())
                                .map_err(|_| DENY)?,
                            header.value.parse().map_err(|_| DENY)?,
                        );
                    }
                    Ok(())
                })?;
                *req.timeout_mut() = Some(Duration::from_secs(45));
                Ok(())
            })),
        };
        conn.set_transport_options(Box::new(http::Options {
            follow_redirects: http::options::FollowRedirects::None,
            backend: Some(Arc::new(Mutex::new(backend))),
            ..Default::default()
        }));
        Ok(())
    });
    let (mut work, _) = fetch
        .fetch_then_checkout(gix::progress::Discard, &halt)
        .map_err(|_| NET)?;
    let (repo, out) = work
        .main_worktree(gix::progress::Discard, &halt)
        .map_err(|_| NET)?;
    require(
        out.errors.is_empty()
            && out.collisions.is_empty()
            && repo.head_id().is_ok()
            && repo.index().is_ok()
            && parent.join(".git/index").is_file(),
    )?;
    let cfg = std::fs::read_to_string(parent.join(".git/config")).map_err(|_| NET)?;
    require(
        cfg.contains(url)
            && !cfg.to_lowercase().contains("extraheader")
            && !cfg.to_lowercase().contains("credential"),
    )
}
fn ensure_writable_dir(dir: &Path) -> Res<()> {
    std::fs::create_dir_all(dir).map_err(|_| DENY)?;
    let meta = std::fs::symlink_metadata(dir).map_err(|_| DENY)?;
    require(meta.is_dir() && !meta.file_type().is_symlink())?;
    let probe = dir.join(format!(".daydream-write-probe-{}", random()?));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|_| DENY)?;
    drop(file);
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

fn prepare_parent_dir(host: &Host, parent: &str, allow_default: bool) -> Res<PathBuf> {
    let target = if parent.is_empty() && allow_default {
        host.os.path().join("repositories")
    } else {
        PathBuf::from(parent)
    };
    require(target.is_absolute())?;
    ensure_writable_dir(&target)?;
    target.canonicalize().map_err(|_| DENY)
}

fn prepare_child_path(parent: &Path, slug: &str) -> Res<PathBuf> {
    require(identifier(slug))?;
    let path = parent.join(slug);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            require(meta.is_dir() && !meta.file_type().is_symlink())?;
            let mut entries = std::fs::read_dir(&path).map_err(|_| DENY)?;
            require(entries.next().is_none())?;
            drop(entries);
            std::fs::remove_dir(&path).map_err(|_| DENY)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(DENY),
    }
    Ok(path)
}

fn repo_task_id(task_id: Option<&str>) -> Res<String> {
    match task_id {
        Some(id) => {
            require(identifier(id))?;
            Ok(id.to_owned())
        }
        None => random(),
    }
}

impl Host {
    fn register_repo_task(&self, g: u64, task_id: &str) -> Res<Arc<AtomicBool>> {
        let mut s = self.at(g)?;
        require(s.session.is_some())?;
        require(identifier(task_id) && !s.repo_tasks.contains_key(task_id))?;
        let flag = Arc::new(AtomicBool::new(false));
        s.repo_tasks.insert(task_id.to_owned(), flag.clone());
        Ok(flag)
    }

    pub(super) fn cancel_repo_operation(&self, g: u64, task_id: &str) -> Res<()> {
        let s = self.at(g)?;
        if let Some(flag) = s.repo_tasks.get(task_id) {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    pub(super) async fn issue(
        &self,
        g: u64,
        repo: &Repo,
        write: bool,
        prefix: Option<&str>,
    ) -> Res<(Lease, Credential)> {
        let api = self.api(g)?;
        let epoch = &api.session.as_ref().ok_or(DENY)?.epoch;
        repo.validate(&api.profile, &repo.repo_name)?;
        self.with_repo(g, |_, _| Ok(()))?;
        let (mode, ttl) = if write { ("write", 900) } else { ("read", 300) };
        let mut body = json!({"mode":mode,"ttlSeconds":ttl});
        if write {
            body["allowedRefPrefix"] = json!(prefix.ok_or(DENY)?);
        }
        let data = api
            .call(
                "POST",
                &format!(
                    "/api/v1/forgejo/repos/{}/git-credentials",
                    repo.immutable_repo_id
                ),
                Some(body),
            )
            .await?;
        let id = field(&data, "credentialId")?;
        require(identifier(id))?;
        let lease = Lease {
            cleanup: Arc::new(Mutex::new(Some(
                api.request("DELETE", &format!("/api/v1/forgejo/git-credentials/{id}"))?,
            ))),
            id: id.into(),
            halt: Arc::new(AtomicBool::new(false)),
            cancel: watch::channel(false).0,
        };
        let checked = (|| {
            let expires = OffsetDateTime::parse(field(&data, "expiresAt")?, &Rfc3339)
                .map_err(|_| DENY)?
                .unix_timestamp();
            require(
                expires > now()
                    && expires <= now() + ttl
                    && data["boundUserEpoch"] == *epoch
                    && repo.smart_origin_matches(field(&data, "gitSmartHttpOrigin")?)?
                    && data["immutableRepoId"] == repo.immutable_repo_id
                    && data["instanceId"] == api.profile.instance_id
                    && data["mode"] == mode
                    && data["allowedRefPrefix"] == json!(prefix),
            )?;
            let user = field(&data, "httpBasicUsername")?;
            require(!user.contains(':'))?;
            let auth = format!(
                "Basic {}",
                STANDARD.encode(format!("{user}:{}", field(&data, "ephemeralSecret")?))
            );
            let mut s = self.at(g)?;
            s.readers.insert(id.into(), lease.clone());
            Ok(Credential { auth, expires })
        })();
        match checked {
            Ok(c) => Ok((lease, c)),
            Err(e) => {
                let _ = lease.revoke().await;
                Err(e)
            }
        }
    }
    async fn clone_with_lease(
        self: &Arc<Self>,
        g: u64,
        task_id: &str,
        flag: &Arc<AtomicBool>,
        repo: &Repo,
        path: &Path,
        url: &str,
    ) -> Res<Value> {
        let worktree = path.display().to_string();
        let repo_id = repo.immutable_repo_id.as_str();
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                Some(repo_id),
                Some(worktree.as_str()),
            );
            return Err("CANCELLED");
        }
        self.repo_progress(
            g,
            task_id,
            "issuing_credential",
            Some("正在签发临时仓库凭据"),
            None,
            Some(repo_id),
            Some(worktree.as_str()),
        );
        let (lease, cred) = match self.issue(g, repo, false, None).await {
            Ok(value) => value,
            Err(error) => {
                if error == CHANGED {
                    return Err(CHANGED);
                }
                let cancelled = flag.load(Ordering::SeqCst) || error == "CANCELLED";
                self.repo_progress(
                    g,
                    task_id,
                    if cancelled { "cancelled" } else { "failed" },
                    Some(if cancelled {
                        "仓库操作已取消"
                    } else {
                        "临时仓库凭据签发失败"
                    }),
                    Some(if cancelled { "CANCELLED" } else { error }),
                    Some(repo_id),
                    Some(worktree.as_str()),
                );
                return Err(if cancelled { "CANCELLED" } else { error });
            }
        };
        let outcome: Res<()> = async {
            if flag.load(Ordering::SeqCst) {
                return Err("CANCELLED");
            }
            self.repo_progress(
                g,
                task_id,
                "cloning",
                Some("正在克隆仓库"),
                None,
                Some(repo_id),
                Some(worktree.as_str()),
            );
            let halt = flag.clone();
            let dir = path.to_owned();
            let branch = repo.default_branch.clone();
            let git_url = url.to_owned();
            let host = self.clone();
            let joined = tokio::task::spawn_blocking(move || {
                checkout(&git_url, &dir, &branch, cred.auth, (host, g), halt)
            })
            .await
            .map_err(|_| NET)?;
            joined?;
            Ok(())
        }
        .await;
        self.repo_progress(
            g,
            task_id,
            "revoking_credential",
            Some("正在回收临时仓库凭据"),
            None,
            Some(repo_id),
            Some(worktree.as_str()),
        );
        let revoked = lease.revoke().await;
        self.lock().readers.remove(&lease.id);
        if self.at(g).is_err() {
            return Err(CHANGED);
        }
        if let Err(error) = revoked {
            self.repo_progress(
                g,
                task_id,
                "failed",
                Some("临时仓库凭据回收失败"),
                Some(error),
                Some(repo_id),
                Some(worktree.as_str()),
            );
            return Err(error);
        }
        if let Err(error) = outcome {
            if error == CHANGED {
                return Err(CHANGED);
            }
            let cancelled = error == "CANCELLED" || flag.load(Ordering::SeqCst);
            self.repo_progress(
                g,
                task_id,
                if cancelled { "cancelled" } else { "failed" },
                Some(if cancelled {
                    "仓库操作已取消"
                } else {
                    "仓库克隆失败"
                }),
                Some(if cancelled { "CANCELLED" } else { error }),
                Some(repo_id),
                Some(worktree.as_str()),
            );
            return Err(if cancelled { "CANCELLED" } else { error });
        }
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                Some(repo_id),
                Some(worktree.as_str()),
            );
            return Err("CANCELLED");
        }
        let value = json!({
            "immutableRepoId": repo.immutable_repo_id,
            "cloneUrlHttps": url,
            "worktreePath": worktree,
        });
        self.repo_progress(
            g,
            task_id,
            "done",
            Some("仓库克隆完成"),
            None,
            Some(repo_id),
            Some(worktree.as_str()),
        );
        Ok(value)
    }

    pub(super) async fn clone_repo(
        self: &Arc<Self>,
        g: u64,
        slug: &str,
        parent: &str,
        task_id: Option<&str>,
    ) -> Res<Value> {
        require(slug.len()<=64 && slug!="shell" && !slug.starts_with("sbx-") && slug.split('-').all(|part|!part.is_empty() && part.bytes().all(|b|b.is_ascii_digit()||b.is_ascii_lowercase())))?;
        let task_id = repo_task_id(task_id)?;
        let api = self.api(g)?;
        require(api.session.is_some())?;
        let flag = self.register_repo_task(g, &task_id)?;
        let result = self
            .clone_repo_inner(g, &task_id, &flag, api, slug, parent)
            .await;
        self.lock().repo_tasks.remove(&task_id);
        result
    }

    async fn clone_repo_inner(
        self: &Arc<Self>,
        g: u64,
        task_id: &str,
        flag: &Arc<AtomicBool>,
        api: transport::Api,
        slug: &str,
        parent: &str,
    ) -> Res<Value> {
        self.repo_progress(
            g,
            task_id,
            "provisioning",
            Some("正在准备本地仓库目录"),
            None,
            None,
            None,
        );
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                None,
                None,
            );
            return Err("CANCELLED");
        }
        let parent_dir = match prepare_parent_dir(self, parent, true) {
            Ok(value) => value,
            Err(error) => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("目标目录不可用或不可写"),
                    Some(error),
                    None,
                    None,
                );
                return Err(error);
            }
        };
        let path = match prepare_child_path(&parent_dir, slug) {
            Ok(value) => value,
            Err(error) => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("目标子目录不可用或非空"),
                    Some(error),
                    None,
                    None,
                );
                return Err(error);
            }
        };
        let worktree = path.display().to_string();
        self.repo_progress(
            g,
            task_id,
            "creating_remote",
            Some("正在创建远程仓库"),
            None,
            None,
            Some(worktree.as_str()),
        );
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                None,
                Some(worktree.as_str()),
            );
            return Err("CANCELLED");
        }
        let created = match api
            .call("POST", "/api/v1/forgejo/repos", Some(json!({"slug": slug})))
            .await
        {
            Ok(value) => parse::<Repo>(value),
            Err(error) => Err(error),
        };
        let repo = match created {
            Ok(repo) => repo,
            Err(error) => {
                if error == CHANGED {
                    return Err(CHANGED);
                }
                let cancelled = flag.load(Ordering::SeqCst) || error == "CANCELLED";
                self.repo_progress(
                    g,
                    task_id,
                    if cancelled { "cancelled" } else { "failed" },
                    Some(if cancelled {
                        "仓库操作已取消"
                    } else {
                        "创建远程仓库失败"
                    }),
                    Some(if cancelled { "CANCELLED" } else { error }),
                    None,
                    Some(worktree.as_str()),
                );
                return Err(if cancelled { "CANCELLED" } else { error });
            }
        };
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                Some(repo.immutable_repo_id.as_str()),
                Some(worktree.as_str()),
            );
            return Err("CANCELLED");
        }
        if let Err(error) = repo.validate(&api.profile, slug) {
            self.repo_progress(
                g,
                task_id,
                "failed",
                Some("远程仓库信息校验失败"),
                Some(error),
                Some(repo.immutable_repo_id.as_str()),
                Some(worktree.as_str()),
            );
            return Err(error);
        }
        {
            let mut s = self.at(g)?;
            s.repos
                .insert(repo.immutable_repo_id.clone(), repo.clone());
        }
        let url = match repo.clone_url(&api.profile) {
            Ok(url) => url.to_string(),
            Err(error) => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("克隆地址不可用"),
                    Some(error),
                    Some(repo.immutable_repo_id.as_str()),
                    Some(worktree.as_str()),
                );
                return Err(error);
            }
        };
        self.clone_with_lease(g, task_id, flag, &repo, &path, &url)
            .await
    }

    pub(super) async fn clone_existing_repo(
        self: &Arc<Self>,
        g: u64,
        immutable_repo_id: &str,
        parent: &str,
        task_id: &str,
    ) -> Res<Value> {
        require(
            immutable_repo_id
                .parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == immutable_repo_id)
                && identifier(task_id),
        )?;
        let api = self.api(g)?;
        require(api.session.is_some())?;
        let flag = self.register_repo_task(g, task_id)?;
        let result = self
            .clone_existing_inner(g, task_id, &flag, api, immutable_repo_id, parent)
            .await;
        self.lock().repo_tasks.remove(task_id);
        result
    }

    async fn clone_existing_inner(
        self: &Arc<Self>,
        g: u64,
        task_id: &str,
        flag: &Arc<AtomicBool>,
        api: transport::Api,
        immutable_repo_id: &str,
        parent: &str,
    ) -> Res<Value> {
        self.repo_progress(
            g,
            task_id,
            "provisioning",
            Some("正在准备目标目录并读取远程仓库列表"),
            None,
            Some(immutable_repo_id),
            None,
        );
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                Some(immutable_repo_id),
                None,
            );
            return Err("CANCELLED");
        }
        let parent_dir = match prepare_parent_dir(self, parent, false) {
            Ok(value) => value,
            Err(error) => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("目标目录不可用或不可写"),
                    Some(error),
                    Some(immutable_repo_id),
                    None,
                );
                return Err(error);
            }
        };
        let listed: Res<Vec<Value>> = match api.call("GET", "/api/v1/forgejo/repos", None).await {
            Ok(Value::Array(items)) => Ok(items),
            Ok(_) => Err(DENY),
            Err(error) => Err(error),
        };
        let items = match listed {
            Ok(items) => items,
            Err(error) => {
                if error == CHANGED {
                    return Err(CHANGED);
                }
                let cancelled = flag.load(Ordering::SeqCst) || error == "CANCELLED";
                self.repo_progress(
                    g,
                    task_id,
                    if cancelled { "cancelled" } else { "failed" },
                    Some(if cancelled {
                        "仓库操作已取消"
                    } else {
                        "读取远程仓库列表失败"
                    }),
                    Some(if cancelled { "CANCELLED" } else { error }),
                    Some(immutable_repo_id),
                    None,
                );
                return Err(if cancelled { "CANCELLED" } else { error });
            }
        };
        if flag.load(Ordering::SeqCst) {
            self.repo_progress(
                g,
                task_id,
                "cancelled",
                Some("仓库操作已取消"),
                Some("CANCELLED"),
                Some(immutable_repo_id),
                None,
            );
            return Err("CANCELLED");
        }
        let mut found: Option<Repo> = None;
        for item in items {
            if item.get("immutableRepoId").and_then(Value::as_str) == Some(immutable_repo_id) {
                match parse::<Repo>(item) {
                    Ok(repo) => {
                        found = Some(repo);
                        break;
                    }
                    Err(error) => {
                        self.repo_progress(
                            g,
                            task_id,
                            "failed",
                            Some("远程仓库信息格式无效"),
                            Some(error),
                            Some(immutable_repo_id),
                            None,
                        );
                        return Err(error);
                    }
                }
            }
        }
        let repo = match found {
            Some(repo) => repo,
            None => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("未找到指定的远程仓库"),
                    Some(DENY),
                    Some(immutable_repo_id),
                    None,
                );
                return Err(DENY);
            }
        };
        if repo.immutable_repo_id.as_str() != immutable_repo_id {
            self.repo_progress(
                g,
                task_id,
                "failed",
                Some("远程仓库标识不匹配"),
                Some(DENY),
                Some(immutable_repo_id),
                None,
            );
            return Err(DENY);
        }
        if let Err(error) = repo.validate(&api.profile, &repo.repo_name) {
            self.repo_progress(
                g,
                task_id,
                "failed",
                Some("远程仓库信息校验失败"),
                Some(error),
                Some(immutable_repo_id),
                None,
            );
            return Err(error);
        }
        let path = match prepare_child_path(&parent_dir, &repo.repo_name) {
            Ok(path) => path,
            Err(error) => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("目标目录不可用或非空"),
                    Some(error),
                    Some(immutable_repo_id),
                    None,
                );
                return Err(error);
            }
        };
        let worktree = path.display().to_string();
        {
            let mut s = self.at(g)?;
            s.repos
                .insert(repo.immutable_repo_id.clone(), repo.clone());
        }
        let url = match repo.clone_url(&api.profile) {
            Ok(url) => url.to_string(),
            Err(error) => {
                self.repo_progress(
                    g,
                    task_id,
                    "failed",
                    Some("克隆地址不可用"),
                    Some(error),
                    Some(immutable_repo_id),
                    Some(worktree.as_str()),
                );
                return Err(error);
            }
        };
        self.clone_with_lease(g, task_id, flag, &repo, &path, &url)
            .await
    }
    pub(super) async fn relay(
        self: &Arc<Self>,
        g: u64,
        id: &str,
        mode: &str,
        prefix: Option<&str>,
    ) -> Res<Value> {
        let repo = self.at(g)?.repos.get(id).cloned().ok_or(DENY)?;
        let write = mode == "write";
        require(if write {
            matches!(
                prefix,
                Some("refs/heads/feat/" | "refs/heads/main" | "refs/tags/v")
            )
        } else {
            mode == "read" && prefix.is_none()
        })?;
        let scope = match prefix {
            Some("refs/heads/feat/") => "开发分支",
            Some("refs/heads/main") => "主分支，仅更新",
            Some("refs/tags/v") => "仅新增语义版本标签",
            _ => "只读",
        };
        let operation = if write { "写操作" } else { "读取操作" };
        require(self.os.confirm(&format!(
            "是否允许本机进程对仓库 {} 执行一次{operation}（{scope}，{}）？同一系统账户下的其他进程必须可信。",
            repo.repo_name,
            prefix.unwrap_or("只读")
        )))?;
        let listener = exclusive()?;
        let host = listener.local_addr().map_err(|_| NET)?.to_string();
        let key = format!("/{}/{}.git", random()?, id);
        let (lease, cred) = self.issue(g, &repo, write, prefix).await?;
        let expires = cred.expires;
        let mut cancel = lease.cancel.subscribe();
        let previous = {
            let mut s = self.at(g)?;
            s.readers.remove(&lease.id);
            s.relay.replace(lease.clone())
        };
        if let Some(old) = previous {
            old.stop();
            tokio::spawn(async move {
                let _ = old.revoke().await;
            });
        }
        let result = json!({"loopbackUrl":format!("http://{host}{key}"),"expiresAt":iso(expires)?});
        let client = self.net.git.clone();
        let allowed = prefix.map(str::to_owned);
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let cancel_flag = cancel.clone();
            let serve = async {
                if *cancel_flag.borrow() {
                    return;
                }
                let mut advertised = false;
                while let Ok((mut stream, _)) = listener.accept().await {
                    let process = async {
                        let (path, body) = match incoming(
                            &mut stream,
                            &host,
                            &key,
                            allowed.as_deref(),
                        )
                        .await
                        {
                            Ok(v)
                                if now() < expires
                                    && !lease.halt.load(Ordering::SeqCst)
                                    && v.1.is_some() == advertised =>
                            {
                                v
                            }
                            _ => {
                                let _=stream.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
                                return Ok(false);
                            }
                        };
                        let posted = body.is_some();
                        let service = if write {
                            "git-receive-pack"
                        } else {
                            "git-upload-pack"
                        };
                        let host_ref = weak.upgrade().ok_or(CHANGED)?;
                        let req = host_ref.with_repo(g, |p, headers| {
                            if lease.halt.load(Ordering::SeqCst) {
                                return Err(CHANGED);
                            }
                            let url = transport::route(
                                &p.services.git_origin,
                                &format!("/{}/{}.git{path}", repo.owner, repo.repo_name),
                            )?;
                            let req = if let Some(body) = body {
                                client
                                    .post(url)
                                    .header("content-type", format!("application/x-{service}-request"))
                                    .body(body)
                            } else {
                                client.get(url)
                            };
                            let mut req = req.header("authorization", &cred.auth);
                            for header in &headers {
                                req = req.header(header.name.as_str(), header.value.as_str());
                            }
                            Ok(req)
                        })?;
                        let r = req.send().await.map_err(|_| NET)?;
                        if matches!(r.status().as_u16(), 401 | 403) {
                            if let Some(host) = weak.upgrade() {
                                let _ = host.revoke(g, "revoked");
                            }
                            return Err(DENY);
                        }
                        require(r.status().is_success())?;
                        let data = transport::bytes(r, 64 * 1024 * 1024).await?;
                        let kind = if posted { "result" } else { "advertisement" };
                        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-{service}-{kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",data.len()).as_bytes()).await.map_err(|_|NET)?;
                        stream.write_all(&data).await.map_err(|_| NET)?;
                        advertised = true;
                        Ok::<bool, &str>(posted)
                    };
                    let done = tokio::time::timeout(Duration::from_secs(30), process).await;
                    if !matches!(done, Ok(Ok(false))) {
                        break;
                    }
                }
            };
            tokio::select! {biased;_=cancel.changed()=>{},_=tokio::time::sleep(Duration::from_secs((expires-now()).max(0)as u64))=>{},_=serve=>{}}
            drop(listener);
            if let Some(host) = weak.upgrade() {
                let mut s = host.lock();
                if s.relay.as_ref().is_some_and(|v| v.id == lease.id) {
                    s.relay = None;
                }
            }
            if !lease.halt.load(Ordering::SeqCst) {
                let _ = lease.revoke().await;
            }
        });
        Ok(result)
    }
}
pub(super) fn exclusive() -> Res<TcpListener> {
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        .map_err(|_| NET)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows::Win32::Networking::WinSock::*;
        let status = unsafe {
            setsockopt(
                SOCKET(sock.as_raw_socket() as usize),
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                Some(&1i32.to_ne_bytes()),
            )
        };
        require(status == 0)?;
    }
    sock.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .map_err(|_| NET)?;
    sock.listen(4).map_err(|_| NET)?;
    sock.set_nonblocking(true).map_err(|_| NET)?;
    TcpListener::from_std(sock.into()).map_err(|_| NET)
}
fn is_strict_semver_tag(name: &str) -> bool {
    let Some(ver) = name.strip_prefix("refs/tags/v") else {
        return false;
    };
    if ver.is_empty() || ver.len() > 64 {
        return false;
    }
    let (core, pre) = match ver.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (ver, None),
    };
    let mut core_parts = core.split('.');
    let (Some(major), Some(minor), Some(patch)) = (
        core_parts.next(),
        core_parts.next(),
        core_parts.next(),
    ) else {
        return false;
    };
    if core_parts.next().is_some() {
        return false;
    }
    let valid_core = |segment: &str| {
        !segment.is_empty()
            && segment.bytes().all(|c| c.is_ascii_digit())
            && (segment.len() == 1 || !segment.starts_with('0'))
    };
    if !(valid_core(major) && valid_core(minor) && valid_core(patch)) {
        return false;
    }
    if let Some(pre) = pre {
        if pre.is_empty() {
            return false;
        }
        for segment in pre.split('.') {
            if segment.is_empty()
                || !segment
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || (segment.len() > 1
                    && segment.bytes().all(|c| c.is_ascii_digit())
                    && segment.starts_with('0'))
            {
                return false;
            }
        }
    }
    true
}
pub(super) fn refs(mut data: &[u8], prefix: &str) -> Res<()> {
    require(matches!(
        prefix,
        "refs/heads/feat/" | "refs/heads/main" | "refs/tags/v"
    ))?;
    let mut seen = HashSet::new();
    let mut count = 0;
    loop {
        let size = usize::from_str_radix(
            std::str::from_utf8(data.get(..4).ok_or(DENY)?).map_err(|_| DENY)?,
            16,
        )
        .map_err(|_| DENY)?;
        if size == 0 {
            return require(count > 0 && (data.len() == 4 || data[4..].starts_with(b"PACK")));
        }
        let line = std::str::from_utf8(data.get(4..size).ok_or(DENY)?).map_err(|_| DENY)?;
        let mut parts = line.trim_end_matches('\n').split('\0');
        let mut fields = parts.next().ok_or(DENY)?.split(' ');
        let old_id = fields.next().ok_or(DENY)?;
        let new_id = fields.next().ok_or(DENY)?;
        let name = fields.next().ok_or(DENY)?;
        require(
            fields.next().is_none()
                && matches!(old_id.len(), 40 | 64)
                && old_id.len() == new_id.len()
                && old_id.bytes().all(|c| c.is_ascii_hexdigit())
                && new_id.bytes().all(|c| c.is_ascii_hexdigit()),
        )?;
        require(seen.insert(name.to_owned()))?;
        require(
            !name.contains("..")
                && !name.contains("//")
                && !name.ends_with('/')
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
                && name.split('/').all(|segment| {
                    !segment.is_empty()
                        && !segment.starts_with('.')
                        && !segment.ends_with('.')
                        && !segment.ends_with(".lock")
                }),
        )?;
        if let Some(caps) = parts.next() {
            require(
                count == 0
                    && !caps.contains("push-options")
                    && !caps.contains(['\n', '\r'])
                    && parts.next().is_none(),
            )?;
        }
        let is_zero = |s: &str| s.bytes().all(|b| b == b'0');
        if prefix == "refs/heads/main" {
            require(name == "refs/heads/main" && !is_zero(new_id))?;
        } else if prefix == "refs/tags/v" {
            require(is_strict_semver_tag(name) && is_zero(old_id) && !is_zero(new_id))?;
        } else {
            require(name.starts_with("refs/heads/feat/") && name.len() > prefix.len())?;
        }
        if name == "refs/heads/main" {
            require(!is_zero(new_id))?;
        }
        if name.starts_with("refs/tags/v") {
            require(is_strict_semver_tag(name) && is_zero(old_id) && !is_zero(new_id))?;
        }
        data = &data[size..];
        count += 1;
    }
}
pub(super) async fn incoming(
    stream: &mut TcpStream,
    host: &str,
    key: &str,
    prefix: Option<&str>,
) -> Res<(String, Option<Vec<u8>>)> {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        require(buf.len() < 16384)?;
        buf.push(stream.read_u8().await.map_err(|_| DENY)?);
    }
    let mut lines = std::str::from_utf8(&buf).map_err(|_| DENY)?.split("\r\n");
    let first = lines.next().ok_or(DENY)?;
    let mut headers = HashMap::new();
    for line in lines.filter(|v| !v.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(DENY)?;
        let name = name.to_ascii_lowercase();
        require(
            matches!(
                name.as_str(),
                "host"
                    | "user-agent"
                    | "accept"
                    | "accept-encoding"
                    | "accept-language"
                    | "pragma"
                    | "cache-control"
                    | "git-protocol"
                    | "content-length"
                    | "content-type"
                    | "connection"
            ) && headers.insert(name, value.trim()).is_none(),
        )?;
    }
    require(headers.get("host") == Some(&host))?;
    let service = if prefix.is_some() {
        "git-receive-pack"
    } else {
        "git-upload-pack"
    };
    let info = format!("/info/refs?service={service}");
    if eq(first, &format!("GET {key}{info} HTTP/1.1")) {
        require(!headers.contains_key("content-length"))?;
        return Ok((info, None));
    }
    require(
        eq(first, &format!("POST {key}/{service} HTTP/1.1"))
            && headers
                .get("content-type")
                .is_some_and(|v| **v == format!("application/x-{service}-request")),
    )?;
    let n = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(DENY)?;
    require(n > 0 && n <= 32 * 1024 * 1024)?;
    let mut data = vec![0; n];
    stream.read_exact(&mut data).await.map_err(|_| DENY)?;
    if let Some(p) = prefix {
        refs(&data, p)?;
    }
    Ok((format!("/{service}"), Some(data)))
}

#[cfg(test)]
mod checks {
    use super::*;

    fn profile(git: &str) -> Profile {
        parse(json!({
            "instanceId":"one",
            "displayName":"One",
            "services":{
                "platformOrigin":"http://127.0.0.1:8080/hotel/",
                "gitOrigin":git,
                "authOrigin":"http://127.0.0.1:8080/hotel/"
            },
            "oidcIssuerUrl":"http://127.0.0.1:8080/hotel/auth/v1/",
            "catalogRootPublicKeys":[]
        }))
        .unwrap()
    }

    fn repo(clone: &str) -> Repo {
        parse(json!({
            "immutableRepoId":"42",
            "owner":"alice",
            "repoName":"hello-app",
            "defaultBranch":"main",
            "cloneUrlHttps":clone
        }))
        .unwrap()
    }

    #[test]
    fn clone_target_always_uses_configured_git_origin() {
        let p = profile("http://127.0.0.1:8080/hotel/git/");
        let good = repo("http://127.0.0.1:8080/hotel/alice/hello-app.git");
        good.validate(&p, "hello-app").unwrap();
        assert_eq!(
            good.clone_url(&p).unwrap().as_str(),
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git"
        );
        assert!(good
            .smart_origin_matches("http://127.0.0.1:8080/hotel")
            .unwrap());
        assert!(!good
            .smart_origin_matches("http://127.0.0.1:8080/hotel/git")
            .unwrap());
    }

    #[test]
    fn independent_service_base_and_path_alias() {
        let p = profile("http://proxy.alias.test:9443/custom/git-entry/");
        let good = repo("https://git.internal.example:8443/forge/base/alice/hello-app.git");
        good.validate(&p, "hello-app").unwrap();
        assert_eq!(
            good.clone_url(&p).unwrap().as_str(),
            "http://proxy.alias.test:9443/custom/git-entry/alice/hello-app.git"
        );
        assert!(good
            .smart_origin_matches("https://git.internal.example:8443/forge/base")
            .unwrap());
        assert!(good
            .smart_origin_matches("https://git.internal.example:8443/forge/base/")
            .unwrap());
        assert!(!good
            .smart_origin_matches("https://git.internal.example:8443/forge")
            .unwrap());
        assert!(!good
            .smart_origin_matches("http://proxy.alias.test:9443/custom/git-entry")
            .unwrap());

        let bare = repo("http://git.internal.example/alice/hello-app.git");
        bare.validate(&p, "hello-app").unwrap();
        assert!(bare
            .smart_origin_matches("http://git.internal.example")
            .unwrap());
        assert!(bare
            .smart_origin_matches("http://git.internal.example/")
            .unwrap());
        assert!(!bare
            .smart_origin_matches("http://proxy.alias.test:9443/custom/git-entry")
            .unwrap());

        let https_route = profile("https://proxy.alias.test/git-prefix");
        let http_response = repo("http://git.internal.example/base/alice/hello-app.git");
        http_response.validate(&https_route, "hello-app").unwrap();
        assert_eq!(
            http_response.clone_url(&https_route).unwrap().as_str(),
            "https://proxy.alias.test/git-prefix/alice/hello-app.git"
        );
    }

    #[test]
    fn clone_url_rejects_unsafe_or_wrong_repository_paths() {
        let p = profile("http://127.0.0.1:8080/hotel/git/");
        let good = repo("http://127.0.0.1:8080/hotel/git/alice/hello-app.git");
        good.validate(&p, "hello-app").unwrap();
        for bad in [
            "http://127.0.0.1:8080/hotel/git//alice/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/./alice/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/alice/../alice/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/alice/../bob/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/%2e%2e/alice/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git/",
            "http://127.0.0.1:8080/hotel/git/alice/other.git",
            "http://127.0.0.1:8080/hotel/git/bob/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/Alice/hello-app.git",
            "http://alice:secret@127.0.0.1:8080/hotel/git/alice/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git?token=1",
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git?",
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git#x",
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git#",
            "http://127.0.0.1:8080/hotel/git\\alice/hello-app.git",
            "ftp://127.0.0.1:8080/hotel/git/alice/hello-app.git",
            "file:///hotel/git/alice/hello-app.git",
            "http://127.0.0.1:8080/hotel/git/alice/hello-app.git/extra",
        ] {
            assert!(repo(bad).validate(&p, "hello-app").is_err(), "{bad}");
            assert!(
                repo(bad)
                    .smart_origin_matches("http://127.0.0.1:8080/hotel/git")
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn trusted_fields_and_package_owner_are_enforced() {
        let p = profile("http://127.0.0.1:8080/hotel/git/");
        let good = repo("http://127.0.0.1:8080/hotel/git/alice/hello-app.git");
        assert!(good.validate(&p, "other-app").is_err());
        let mut package = repo("http://127.0.0.1:8080/hotel/git/daydream-packages/hello-app.git");
        package.owner = "daydream-packages".into();
        assert!(package.validate(&p, "hello-app").is_err());
        let mut invalid_id = good.clone();
        invalid_id.immutable_repo_id = "042".into();
        assert!(invalid_id.validate(&p, "hello-app").is_err());
    }
}
