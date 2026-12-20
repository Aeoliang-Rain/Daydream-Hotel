//! A tunnel is a single direct-tcpip channel through the system OpenSSH
//! client. No local listener, shell, password, global known_hosts or proxy.
use super::*;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use hyper::{Request, client::conn::http1};
use hyper_util::rt::TokioIo;
use ring::signature::KeyPair;
use std::{collections::BTreeMap, process::Stdio};
use tokio::{
    process::{Child, Command},
    time::timeout,
};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Index {
    pub format: String,
    pub instance: String,
    pub package: String,
    pub started: u64,
    pub version: String,
    pub revision: String,
    pub channel: String,
    pub checkpoints: u64,
    pub oldest: Option<String>,
    pub newest: Option<String>,
    pub blocks: BTreeMap<String, usize>,
    catalog: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    index: Index,
    signature: String,
}
impl Index {
    pub fn parse(raw: &[u8], authority: &[u8]) -> Result<Self> {
        ensure(raw.len() <= INDEX_LIMIT, BAD)?;
        let s: Signed = serde_json::from_slice(raw).map_err(|_| BAD)?;
        let i = s.index;
        let data = serde_json::to_vec(&i).map_err(|_| BAD)?;
        let message = [b"daydream/transfer/index/1\n".as_slice(), &data].concat();
        let signature = B64.decode(s.signature).map_err(|_| BAD)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, authority)
            .verify(&message, &signature)
            .map_err(|_| "BAD_SIGNATURE")?;
        ensure(
            i.format == "daydream.transfer/1"
                && valid_id(&i.instance)
                && valid_id(&i.package)
                && i.blocks.len() <= 700_000
                && i.blocks.iter().all(|(id, n)| {
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|v| v.is_ascii_digit() || matches!(v, b'a'..=b'f'))
                        && (34..=BLOCK_LIMIT).contains(n)
                })
                && (1..=256).contains(&i.catalog.len())
                && i.catalog.iter().all(|id| i.blocks.contains_key(id)),
            BAD,
        )?;
        Ok(i)
    }
    pub fn size(&self) -> u64 {
        self.blocks.values().map(|n| *n as u64).sum()
    }
    pub fn summary(&self) -> Value {
        json!({"package":self.package,"instance":self.instance,"started":self.started,
        "version":self.version,"channel":self.channel,"checkpoints":self.checkpoints,"oldest":self.oldest,"newest":self.newest,
        "bytes":self.size(),"blocks":self.blocks.len()})
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Ticket {
    pub action: String,
    pub instance: String,
    pub package: String,
    pub actor: String,
    pub generation: String,
    pub target: Option<String>,
    pub expires_at: u64,
    pub ticket: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub gateway: u16,
    pub host_key: String,
    pub identity: String,
    pub authority: String,
    pub device: String,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ticket.zeroize();
    }
}
fn ssh_key(data: &str) -> Result<Vec<u8>> {
    const HEADER: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    let v = STANDARD.decode(data).map_err(|_| INVALID)?;
    ensure(
        v.starts_with(HEADER) && v.len() == HEADER.len() + 32 && STANDARD.encode(&v) == data,
        INVALID,
    )?;
    Ok(v)
}
fn fingerprint(raw: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest(raw)))
}
impl Ticket {
    pub fn validate(&self, key: &Ed25519KeyPair, owner: Option<&(String, String)>) -> Result<()> {
        let t = now();
        ensure(t < self.expires_at && self.expires_at - t <= 7200, EXPIRED)?;
        ensure(
            [&self.instance, &self.package, &self.actor, &self.generation]
                .iter()
                .all(|v| valid_id(v))
                && self.user.len() <= 64
                && !self.user.is_empty()
                && !self.user.starts_with('-')
                && self
                    .user
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
                && self.host.len() <= 253
                && self.host.split('.').all(|v| {
                    !v.is_empty()
                        && v.len() <= 63
                        && !v.starts_with('-')
                        && !v.ends_with('-')
                        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && self.gateway >= 1024
                && self.port != 0
                && self.device == B64.encode(key.public_key().as_ref())
                && self.authority != self.device
                && self.authority()?.len() == 32
                && B64.decode(&self.ticket).is_ok_and(|v| v.len() == 32),
            INVALID,
        )?;
        ssh_key(&self.host_key)?;
        ssh_key(&self.identity)?;
        match self.action.as_str() {
            "backup" | "serve" => ensure(
                self.target.is_none()
                    && owner.is_some_and(|(i, a)| i == &self.instance && a == &self.actor),
                DENIED,
            ),
            "restore" => ensure(self.target.as_deref().is_some_and(valid_id), DENIED),
            _ => Err(INVALID),
        }
    }
    pub fn authority(&self) -> Result<Vec<u8>> {
        B64.decode(&self.authority).map_err(|_| INVALID)
    }
    pub fn summary(&self) -> Result<Value> {
        Ok(
            json!({"host":self.host,"port":self.port,"action":self.action,"instance":self.instance,
            "package":self.package,"generation":self.generation,"actor":self.actor,"target":self.target,
            "expiresAt":self.expires_at,"fingerprint":fingerprint(&ssh_key(&self.host_key)?),
            "source":fingerprint(&self.authority()?)}),
        )
    }
    pub fn matches(&self, status: &Value) -> Result<()> {
        ensure(
            status["action"] == self.action
                && status["instance"] == self.instance
                && status["package"] == self.package
                && status["generation"] == self.generation
                && status["actor"] == self.actor
                && status.get("target") == Some(&json!(self.target)),
            DENIED,
        )
    }
}
pub(super) struct Link<'a> {
    sender: http1::SendRequest<axum::body::Body>,
    _process: Child,
    session: &'a Ticket,
    identity: Arc<Ed25519KeyPair>,
    #[cfg(test)]
    test_key: Option<PathBuf>,
    files: Files,
}
struct Files {
    dir: PathBuf,
}
impl Drop for Files {
    fn drop(&mut self) {
        for file in ["hosts", "id.pub"] {
            let _ = fs::remove_file(self.dir.join(file));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}
impl<'a> Link<'a> {
    pub async fn open(s: &'a Ticket, key: Ed25519KeyPair) -> Result<Self> {
        Self::open_at(
            s,
            key,
            &vault()?,
            #[cfg(test)]
            None,
        )
        .await
    }
    pub(super) async fn open_at(
        s: &'a Ticket,
        key: impl Into<Arc<Ed25519KeyPair>>,
        root: &Path,
        #[cfg(test)] test_key: Option<&Path>,
    ) -> Result<Self> {
        let name = Uuid::new_v4();
        let dir = root.join(name.to_string());
        fs::create_dir(&dir).map_err(|_| IO)?;
        let files = Files { dir };
        save(
            &files.dir.join("hosts"),
            format!("daydream-backup ssh-ed25519 {}\n", s.host_key).as_bytes(),
        )?;
        save(
            &files.dir.join("id.pub"),
            format!("ssh-ed25519 {}\n", s.identity).as_bytes(),
        )?;
        let windows_root = PathBuf::from(std::env::var_os("SystemRoot").ok_or(SSH)?);
        let executable = windows_root.join("System32/OpenSSH/ssh.exe");
        ensure(
            executable.is_absolute() && executable.is_file(),
            "SSH_NOT_INSTALLED",
        )?;
        let mut cmd = Command::new(executable);
        // Windows locks a child's working directory until the process
        // actually exits. Keep it off the per-channel cleanup path.
        cmd.current_dir(root)
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .args(["-F", "none", "-T", "-a", "-x", "-i"])
            .arg(format!("{name}/id.pub"))
            .arg("-o")
            .arg(format!("UserKnownHostsFile={name}/hosts"));
        #[cfg(test)]
        if let Some(path) = test_key {
            ensure(
                s.host == "127.0.0.1" && path.parent() == Some(root),
                INVALID,
            )?;
            cmd.args(["-o", "IdentityAgent=none", "-i"]).arg(path);
        }
        for option in [
            "HostKeyAlias=daydream-backup",
            "GlobalKnownHostsFile=none",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "HostKeyAlgorithms=ssh-ed25519",
            "CheckHostIP=no",
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "PreferredAuthentications=publickey",
            "PermitLocalCommand=no",
            "ConnectTimeout=12",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=6",
        ] {
            cmd.args(["-o", option]);
        }
        cmd.arg("-p")
            .arg(s.port.to_string())
            .arg("-W")
            .arg(format!("127.0.0.1:{}", s.gateway))
            .arg("--")
            .arg(format!("{}@{}", s.user, s.host));
        let mut process = cmd.spawn().map_err(|_| SSH)?;
        let io = tokio::io::join(
            process.stdout.take().ok_or(SSH)?,
            process.stdin.take().ok_or(SSH)?,
        );
        let (sender, connection) = http1::handshake(TokioIo::new(io)).await.map_err(|_| SSH)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            sender,
            _process: process,
            session: s,
            identity: key.into(),
            #[cfg(test)]
            test_key: test_key.map(Path::to_owned),
            files,
        })
    }
    // Every worker uses its own pinned direct channel. Only the in-memory
    // device key is shared, and each signed request gets its own nonce.
    pub async fn worker(&self) -> Result<Self> {
        let mut lane = Self::open_at(
            self.session,
            self.identity.clone(),
            self.files.dir.parent().ok_or(IO)?,
            #[cfg(test)]
            self.test_key.as_deref(),
        )
        .await?;
        lane.status(false).await?;
        Ok(lane)
    }
    pub fn expires_at(&self) -> u64 {
        self.session.expires_at
    }
    pub async fn revoke(&mut self) -> Result<()> {
        self.send("POST", "/v1/cancel", vec![], 0)
            .await
            .map(|_| ())
            .map_err(|_| "REVOKE_UNCONFIRMED")
    }
    pub async fn send(
        &mut self,
        method: &str,
        path: &str,
        data: Vec<u8>,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let s = self.session;
        let t = now();
        ensure(t < s.expires_at, EXPIRED)?;
        let nonce = Uuid::new_v4();
        let text = format!(
            "daydream/transfer/request/1\n{}\n{}\n{method}\n{path}\n{nonce}\n{t}\n{}",
            s.generation,
            s.package,
            hash(s.ticket.as_bytes())
        );
        let sig = B64.encode(self.identity.sign(text.as_bytes()).as_ref());
        let mut auth = hyper::header::HeaderValue::from_str(&format!("Bearer {}", s.ticket))
            .map_err(|_| INVALID)?;
        auth.set_sensitive(true);
        let req = Request::builder()
            .uri(path)
            .method(method)
            .header("host", format!("127.0.0.1:{}", s.gateway))
            .header("authorization", auth)
            .header("x-transfer-signature", sig)
            .header("x-transfer-nonce", nonce.to_string())
            .header("x-transfer-time", t.to_string())
            .header("content-length", data.len())
            .body(axum::body::Body::from(data))
            .map_err(|_| INVALID)?;
        timeout(Duration::from_secs(90), async {
            let response = self.sender.send_request(req).await.map_err(|_| SSH)?;
            match response.status().as_u16() {
                200 | 204 => {}
                401 | 403 => return Err(EXPIRED),
                507 => return Err(SPACE),
                422 => return Err(BAD),
                _ => return Err("REMOTE_UNAVAILABLE"),
            }
            let body = axum::body::Body::new(response.into_body());
            Ok(axum::body::to_bytes(body, limit)
                .await
                .map_err(|_| BAD)?
                .to_vec())
        })
        .await
        .map_err(|_| SSH)?
    }
    pub async fn status(&mut self, start: bool) -> Result<Value> {
        let (verb, path) = if start {
            ("POST", "/v1/start")
        } else {
            ("GET", "/v1/status")
        };
        let data = self.send(verb, path, vec![], 16384).await?;
        let status: Value = serde_json::from_slice(&data).map_err(|_| BAD)?;
        self.session.matches(&status)?;
        Ok(status)
    }
}
