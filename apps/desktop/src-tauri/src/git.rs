use super::*;
use gix::protocol::transport::client::http;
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
}
impl Repo {
    pub fn validate(&self, p: &Profile, slug: &str) -> Res<()> {
        require(
            self.immutable_repo_id
                .parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == self.immutable_repo_id)
                && identifier(&self.owner)
                && !self.owner.eq_ignore_ascii_case("daydream-packages")
                && identifier(slug)
                && self.repo_name == slug
                && identifier(&self.default_branch)
                && self.clone_url_https
                    == format!("{}/{}/{}.git", p.services.git_origin, self.owner, slug),
        )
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
                h.0.with_repo(h.1, |_, header| {
                    if closed.load(Ordering::SeqCst) {
                        return Err(CHANGED);
                    }
                    req.headers_mut()
                        .insert("authorization", token.parse().map_err(|_| DENY)?);
                    if let Some(header) = header {
                        req.headers_mut().insert(
                            reqwest::header::HeaderName::try_from(&header.0).map_err(|_| DENY)?,
                            header.1.parse().map_err(|_| DENY)?,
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
impl Host {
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
                    && data["gitSmartHttpOrigin"] == api.profile.services.git_origin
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
    pub(super) async fn clone_repo(
        self: &Arc<Self>,
        g: u64,
        slug: &str,
        parent: &str,
    ) -> Res<Value> {
        require(identifier(slug) && !slug.starts_with('-'))?;
        let target = if parent.is_empty() {
            self.os.path().join("repositories")
        } else {
            PathBuf::from(parent)
        };
        require(
            target.is_absolute()
                && self
                    .os
                    .confirm(&format!("Create {slug} in {}?", target.display())),
        )?;
        std::fs::create_dir_all(&target).map_err(|_| DENY)?;
        let path = target.canonicalize().map_err(|_| DENY)?.join(slug);
        require(!path.exists())?;
        let api = self.api(g)?;
        require(api.session.is_some())?;
        let repo: Repo = parse(
            api.call("POST", "/api/v1/forgejo/repos", Some(json!({"slug":slug})))
                .await?,
        )?;
        repo.validate(&api.profile, slug)?;
        self.at(g)?
            .repos
            .insert(repo.immutable_repo_id.clone(), repo.clone());
        let (lease, cred) = self.issue(g, &repo, false, None).await?;
        let halt = lease.halt.clone();
        let (url, dir, branch) = (
            repo.clone_url_https.clone(),
            path.clone(),
            repo.default_branch,
        );
        let host = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            checkout(&url, &dir, &branch, cred.auth, (host, g), halt)
        })
        .await;
        let revoked = lease.revoke().await;
        self.at(g)?.readers.remove(&lease.id);
        revoked?;
        result.map_err(|_| NET)??;
        Ok(
            json!({"immutableRepoId":repo.immutable_repo_id,"cloneUrlHttps":repo.clone_url_https,"worktreePath":path}),
        )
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
            prefix == Some("refs/heads/feat/")
        } else {
            mode == "read" && prefix.is_none()
        })?;
        require(self.os.confirm(&format!("Allow one local {mode} operation on {} ({})? Other processes under this system account must be trusted.",repo.repo_name,prefix.unwrap_or("read only"))))?;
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
        let upstream = repo.clone_url_https;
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
                        let url = format!("{upstream}{path}");
                        let req = if let Some(body) = body {
                            client
                                .post(url)
                                .header("content-type", format!("application/x-{service}-request"))
                                .body(body)
                        } else {
                            client.get(url)
                        };
                        let req = weak.upgrade().ok_or(CHANGED)?.with_repo(g, |_, header| {
                            if lease.halt.load(Ordering::SeqCst) {
                                return Err(CHANGED);
                            }
                            let req = req.header("authorization", &cred.auth);
                            Ok(if let Some(h) = header {
                                req.header(h.0, h.1)
                            } else {
                                req
                            })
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
pub(super) fn refs(mut data: &[u8], prefix: &str) -> Res<()> {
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
        for _ in 0..2 {
            let id = fields.next().ok_or(DENY)?;
            require(matches!(id.len(), 40 | 64) && id.bytes().all(|c| c.is_ascii_hexdigit()))?;
        }
        let name = fields.next().ok_or(DENY)?;
        require(
            name.starts_with(prefix)
                && name.len() > prefix.len()
                && !name.contains("..")
                && !name.contains("//")
                && !name.ends_with('/')
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
                && fields.next().is_none(),
        )?;
        if let Some(caps) = parts.next() {
            require(
                count == 0
                    && !caps.contains("push-options")
                    && !caps.contains(['\n', '\r'])
                    && parts.next().is_none(),
            )?;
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
