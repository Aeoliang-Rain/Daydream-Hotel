#![cfg_attr(not(any(test, windows, target_os = "android")), allow(dead_code))]
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
    Engine,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::sync::{mpsc, watch};
use url::Url;
use zeroize::Zeroize;
mod egress;
mod events;
mod git;
mod oidc;
mod transport;
#[cfg(windows)]
mod windows_host;
#[cfg(windows)]
pub use windows_host::run;
#[cfg(target_os = "android")]
mod android;
#[cfg(test)]
mod tests;
type Res<T> = Result<T, &'static str>;
const DENY: &str = "FORBIDDEN";
const CHANGED: &str = "CONNECTION_CHANGED";
const STORE: &str = "SECURE_STORAGE_UNAVAILABLE";
const NET: &str = "SERVICE_UNAVAILABLE";
const INVALID: &str = "INVALID_INSTANCE_TOPOLOGY";
fn require(ok: bool) -> Res<()> {
    ok.then_some(()).ok_or(DENY)
}
fn random() -> Res<String> {
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| STORE)?;
    Ok(B64.encode(bytes))
}
fn eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn iso(at: i64) -> Res<String> {
    OffsetDateTime::from_unix_timestamp(at)
        .map_err(|_| DENY)?
        .format(&Rfc3339)
        .map_err(|_| DENY)
}
fn field<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str().filter(|s| !s.is_empty()).ok_or(DENY)
}
fn parse<T: serde::de::DeserializeOwned>(v: Value) -> Res<T> {
    serde_json::from_value(v).map_err(|_| DENY)
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Services {
    platform_origin: String,
    git_origin: String,
    auth_origin: String,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pin {
    kid: String,
    public_key_base64: String,
    sha256_fingerprint: String,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
    instance_id: String,
    display_name: String,
    services: Services,
    oidc_issuer_url: String,
    catalog_root_public_keys: Vec<Pin>,
    #[serde(default)]
    has_custom_headers: HashMap<String, bool>,
}
impl Profile {
    fn validate(&self) -> Res<()> {
        require(
            identifier(&self.instance_id)
                && self.display_name.trim().len() > 0
                && self.display_name.len() <= 128,
        )?;
        transport::validate_distinct_https_services(&self.services, &self.oidc_issuer_url)?;
        require(!self.catalog_root_public_keys.is_empty())?;
        for key in &self.catalog_root_public_keys {
            let bytes = STANDARD.decode(&key.public_key_base64).map_err(|_| DENY)?;
            require(
                identifier(&key.kid)
                    && bytes.len() == 32
                    && format!("{:x}", Sha256::digest(&bytes)) == key.sha256_fingerprint,
            )?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes.try_into().map_err(|_| DENY)?)
                .map_err(|_| DENY)?;
        }
        Ok(())
    }
    fn key(&self, service: &str) -> String {
        let fields = [
            self.instance_id.as_str(),
            self.services.platform_origin.as_str(),
            self.services.git_origin.as_str(),
            self.services.auth_origin.as_str(),
            self.oidc_issuer_url.as_str(),
        ];
        let digest = if fields.iter().any(|field| field.contains('|')) {
            let mut hash = Sha256::new();
            hash.update(b"daydream.profile-key.v2\0");
            for field in fields {
                hash.update((field.len() as u64).to_be_bytes());
                hash.update(field.as_bytes());
            }
            hash.finalize()
        } else {
            Sha256::digest(format!(
                "{}|{}|{}|{}|{}",
                fields[0], fields[1], fields[2], fields[3], fields[4]
            ))
        };
        format!("{:x}-{}", digest, service)
    }
}
#[derive(Serialize, Deserialize, Default, Clone)]
struct Profiles {
    active: String,
    entries: HashMap<String, Profile>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Header(String, String);
#[derive(Serialize, Deserialize, Clone)]
struct Session {
    user: String,
    epoch: String,
    token: String,
}
#[derive(Serialize, Deserialize)]
struct StoredSession {
    nonce: String,
    #[serde(flatten)]
    session: Session,
}
fn sync_directory(path: &Path) -> Res<()> {
    #[cfg(unix)]
    std::fs::File::open(path)
        .and_then(|d| d.sync_all())
        .map_err(|_| STORE)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
fn persist(dir: &Path, name: &str, data: &[u8]) -> Res<()> {
    use std::io::Write;
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = std::fs::File::create(&tmp).map_err(|_| STORE)?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|_| STORE)?;
    drop(f);
    std::fs::rename(tmp, dir.join(name)).map_err(|_| STORE)?;
    sync_directory(dir)
}
trait Platform: Send + Sync {
    fn path(&self) -> PathBuf;
    fn close_repos(&self) {}
    fn share_clock(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
    }
    fn cancel_read(&self, _id: &str) {}
    #[cfg(any(test, target_os = "android"))]
    fn take_read(&self, _id: &str) -> bool {
        false
    }
    fn read(&self, key: &str) -> Res<Option<String>>;
    fn write(&self, key: &str, value: Option<&str>) -> Res<()>;
    fn edit(&self, service: &str) -> Res<Option<Header>>;
    fn confirm(&self, message: &str) -> bool;
    fn launch(&self, url: &str) -> Res<()>;
    fn repo(&self, g: u64, p: &Profile, url: &str, header: Option<Header>) -> Res<()>;
    fn post(&self, packet: Value, generation: u64);
}
#[derive(Clone)]
struct Frame {
    main: bool,
    host: bool,
    source: String,
}
impl Frame {
    fn verify(&self) -> Res<()> {
        let local = if cfg!(target_os = "android") {
            "https://appassets.androidplatform.net"
        } else {
            "http://tauri.localhost/native.html"
        };
        require(self.main && self.host && self.source == local)
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Message {
    id: String,
    method: String,
    cap_token: Option<String>,
    args: Vec<Value>,
}
struct State {
    profiles: Profiles,
    generation: u64,
    cap: String,
    issued: bool,
    session: Option<Session>,
    pending_logout: Option<Session>,
    closed: bool,
    tx: Option<oidc::Transaction>,
    subscriptions: Vec<String>,
    queue: VecDeque<Value>,
    shares: HashMap<String, events::Share>,
    share_reads: HashMap<String, events::ShareRead>,
    sockets: HashMap<String, mpsc::Sender<String>>,
    repos: HashMap<String, git::Repo>,
    stop: watch::Sender<bool>,
    relay: Option<git::Lease>,
    readers: HashMap<String, git::Lease>,
}
impl State {
    fn active(&self) -> Res<&Profile> {
        self.profiles
            .entries
            .get(&self.profiles.active)
            .ok_or("SETUP_REQUIRED")
    }
    fn snapshot(&self) -> Value {
        let p = self.active().cloned().unwrap_or_default();
        json!({"instanceId":p.instance_id,"connectionGeneration":self.generation,"profile":p,"authenticatedUserId":self.session.as_ref().map(|s|&s.user)})
    }
    fn check(&self, g: u64) -> Res<()> {
        if self.closed || self.generation != g {
            Err(CHANGED)
        } else {
            Ok(())
        }
    }
    fn admit(&self, frame: &Frame, m: &Message) -> Res<u64> {
        frame.verify()?;
        require(self.issued && eq(&self.cap, m.cap_token.as_deref().ok_or(DENY)?))?;
        let argc = m.args.len();
        require(match m.method.as_str() {
            "getConnectionSnapshot" => argc == 0,
            "logout"
            | "subscribeHostEvents"
            | "listPendingQuarantinedShares"
            | "apiRequest"
            | "miniappEgressRequest" => argc == 1,
            "openNativeSecretHeaderEditor" | "sendChatSocket" | "createAndCloneMiniAppRepo" => {
                argc == 3
            }
            "enableLoopbackGitRelay" => matches!(argc, 3 | 4),
            "openIsolatedRepoWindow" => matches!(argc, 1 | 2),
            "claimQuarantinedShareBytes" => argc == 4,
            _ => argc == 2,
        })?;
        let index = match m.method.as_str() {
            "getConnectionSnapshot" => {
                require(m.args.is_empty())?;
                return Ok(self.generation);
            }
            "apiRequest" | "miniappEgressRequest" => {
                require(m.args.len() == 1)?;
                self.check(m.args[0]["expectedGeneration"].as_u64().ok_or(DENY)?)?;
                return Ok(self.generation);
            }
            "switchInstance"
            | "startOidcLogin"
            | "sendChatSocket"
            | "closeChatSocket"
            | "unsubscribeHostEvents"
            | "inspectQuarantinedShare"
            | "discardQuarantinedShare" => 1,
            "claimQuarantinedShareBytes" => 3,
            "saveInstanceProfile"
            | "logout"
            | "openNativeSecretHeaderEditor"
            | "openChatSocket"
            | "subscribeHostEvents"
            | "createAndCloneMiniAppRepo"
            | "enableLoopbackGitRelay"
            | "openIsolatedRepoWindow"
            | "generateZeroSecretAiPrompt"
            | "listPendingQuarantinedShares" => 0,
            _ => return Err(DENY),
        };
        self.check(m.args.get(index).and_then(Value::as_u64).ok_or(DENY)?)?;
        Ok(self.generation)
    }
    fn invalidate(&mut self, os: &dyn Platform, reason: &str) -> Value {
        self.stop.send_replace(true);
        os.close_repos();
        let old = self.generation;
        self.generation += 1;
        self.tx = None;
        self.pending_logout = None;
        self.queue.clear();
        self.clear_shares();
        self.sockets.clear();
        self.repos.clear();
        self.stop = watch::channel(false).0;
        for lease in self
            .readers
            .drain()
            .map(|(_, l)| l)
            .chain(self.relay.take())
        {
            lease.stop();
            tokio::spawn(async move {
                let _ = lease.revoke().await;
            });
        }
        let snap = self.snapshot();
        for id in self.subscriptions.drain(..) {
            os.post(json!({"subscriptionId":id,"event":{"kind":"connection_invalidated","oldGeneration":old,"newSnapshot":snap,"reason":reason}}),self.generation);
        }
        snap
    }
}
struct Host {
    os: Arc<dyn Platform>,
    state: Mutex<State>,
    net: transport::Clients,
    egress: egress::EgressLimiter,
}
impl Host {
    fn new(os: Arc<dyn Platform>) -> Res<Arc<Self>> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let file = os.path().join("profiles.json");
        std::fs::create_dir_all(os.path()).map_err(|_| STORE)?;
        let profiles: Profiles = if file.exists() {
            serde_json::from_slice(&std::fs::read(file).map_err(|_| STORE)?).map_err(|_| STORE)?
        } else {
            Profiles::default()
        };
        for p in profiles.entries.values() {
            p.validate()?;
        }
        // A vault record alone never grants a session. Consume the one-use
        // handoff before accepting it. While live, even a read-only vault
        // and a crash during logout cannot leave a resumable credential.
        let grant = os.path().join("resume");
        let nonce = match std::fs::read_to_string(&grant) {
            Ok(v) => {
                std::fs::remove_file(&grant).map_err(|_| STORE)?;
                sync_directory(&os.path())?;
                Some(v)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(STORE),
        };
        let mut session = None;
        if let Some(p) = profiles.entries.get(&profiles.active) {
            let key = p.key("session");
            if let Some(n) = nonce {
                if let Some(raw) = os.read(&key)? {
                    let stored: StoredSession = serde_json::from_str(&raw).map_err(|_| STORE)?;
                    if n.len() == 43 && eq(&n, &stored.nonce) {
                        session = Some(stored.session);
                    }
                }
            }
            if session.is_none() {
                // Retry local cleanup without reading a revoked token.
                let _ = os.write(&key, None);
            }
        }
        Ok(Arc::new(Self {
            os,
            net: transport::Clients::new()?,
            egress: egress::EgressLimiter::new(),
            state: Mutex::new(State {
                generation: 1,
                profiles,
                session,
                pending_logout: None,
                closed: false,
                cap: random()?,
                issued: false,
                tx: None,
                subscriptions: vec![],
                queue: Default::default(),
                shares: Default::default(),
                share_reads: Default::default(),
                sockets: Default::default(),
                repos: Default::default(),
                stop: watch::channel(false).0,
                relay: None,
                readers: Default::default(),
            }),
        }))
    }
    // Only an orderly handoff of a still-active session enables resumption.
    fn shutdown(&self) -> Res<()> {
        let mut s = self.lock();
        if s.closed {
            return Ok(());
        }
        s.closed = true;
        s.subscriptions.clear();
        let session = s.session.take();
        s.invalidate(&*self.os, "revoked");
        if let Some(session) = session {
            let key = s.active()?.key("session");
            let raw = self.os.read(&key)?.ok_or(STORE)?;
            let stored: StoredSession = serde_json::from_str(&raw).map_err(|_| STORE)?;
            require(eq(&stored.session.token, &session.token))?;
            persist(&self.os.path(), "resume", stored.nonce.as_bytes())?;
        }
        Ok(())
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("state unavailable")
    }
    fn at(&self, g: u64) -> Res<MutexGuard<'_, State>> {
        let s = self.lock();
        s.check(g)?;
        Ok(s)
    }
    fn header(&self, p: &Profile, service: &str) -> Res<Option<Header>> {
        let h = self
            .os
            .read(&p.key(service))?
            .map(|s| serde_json::from_str::<Header>(&s).map_err(|_| STORE))
            .transpose()?;
        if p.has_custom_headers.get(service) == Some(&true) && h.is_none() {
            return Err(STORE);
        }
        if let Some(h) = &h {
            transport::valid_custom(h)?;
        }
        Ok(h)
    }
    // Slow vault I/O must not block revocation. Serialize only the actual
    // transfer (including child registration or acknowledgement) with close.
    fn with_repo<T>(
        &self,
        g: u64,
        send: impl FnOnce(&Profile, Option<Header>) -> Res<T>,
    ) -> Res<T> {
        let p = {
            let s = self.at(g)?;
            require(s.session.is_some())?;
            s.active()?.clone()
        };
        let header = self.header(&p, "git");
        let s = self.at(g)?;
        require(s.session.is_some() && *s.active()? == p)?;
        send(&p, header?)
    }
    fn update(&self, g: u64, profile: Profile, reason: &str) -> Res<Value> {
        let mut s = self.at(g)?;
        let mut profiles = s.profiles.clone();
        let mut p = profile;
        p.validate()?;
        // Never let JS or a missing entry erase a native requirement. A changed
        // credential key starts with fresh requirements from its own entries.
        let previous = profiles.entries.get(&p.instance_id);
        let mut flags = HashMap::new();
        for service in ["platform", "auth", "git"] {
            let same_key = previous.is_some_and(|v| v.key(service) == p.key(service));
            if same_key {
                if previous.is_some_and(|v| v.has_custom_headers.get(service) == Some(&true)) {
                    p.has_custom_headers.insert(service.into(), true);
                }
            } else {
                p.has_custom_headers.remove(service);
            }
            flags.insert(service.into(), self.header(&p, service)?.is_some());
        }
        p.has_custom_headers = flags;
        let old_key = s.active().ok().map(|v| v.key("session"));
        let new_key = p.key("session");
        profiles.active = p.instance_id.clone();
        profiles.entries.insert(profiles.active.clone(), p);
        persist(
            &self.os.path(),
            "profiles.json",
            &serde_json::to_vec(&profiles).map_err(|_| STORE)?,
        )?;
        let erased = self.erase_session(&mut s).and_then(|()| {
            if old_key.as_deref() == Some(new_key.as_str())
                || self.os.read(&new_key)?.is_none()
            {
                Ok(())
            } else {
                self.erase_session_key(&new_key)
            }
        });
        s.profiles = profiles;
        let snap = s.invalidate(&*self.os, reason);
        erased.map(|_| snap)
    }
    fn erase_session_key(&self, key: &str) -> Res<()> {
        self.os.write(key, None)?;
        if self.os.read(key)?.is_some() {
            return Err(STORE);
        }
        Ok(())
    }
    fn erase_session(&self, s: &mut State) -> Res<()> {
        s.session = None;
        if let Ok(p) = s.active() {
            self.erase_session_key(&p.key("session"))?;
        }
        Ok(())
    }
    fn revoke(&self, g: u64, reason: &str) -> Res<Value> {
        let mut s = self.at(g)?;
        let result = self.erase_session(&mut s);
        let v = s.invalidate(&*self.os, reason);
        result.map(|_| v)
    }
    async fn logout(&self, g: u64) -> Res<Value> {
        let (snap, local, pending) = {
            let mut s = self.at(g)?;
            let session = s.session.take().or_else(|| s.pending_logout.take());
            let local = self.erase_session(&mut s);
            let snap = s.invalidate(&*self.os, "logged_out");
            s.pending_logout = session.clone();
            (snap, local, session)
        };
        // Only this endpoint may use the detached credential. It is never
        // available to normal requests, snapshots or the next startup.
        if let Some(session) = pending {
            let mut api = self.api(g + 1).map_err(|_| "LOGOUT_UNCONFIRMED")?;
            api.session = Some(session);
            let remote = api.call("POST", "/api/v1/auth/logout", None).await;
            let mut s = self.at(g + 1)?;
            if !matches!(remote, Ok(ref v) if v["loggedOut"]==true) {
                return Err("LOGOUT_UNCONFIRMED");
            }
            s.pending_logout = None;
        }
        local.map(|_| snap)
    }
    async fn dispatch(self: Arc<Self>, frame: Frame, raw: String) {
        if frame.verify().is_err() || raw.len() > 36 * 1024 * 1024 {
            return;
        }
        let Ok(m) = serde_json::from_str::<Message>(&raw) else {
            return;
        };
        if !identifier(&m.id) {
            return;
        }
        let g = {
            let mut s = self.lock();
            if m.method == "hello" && !s.issued && m.cap_token.is_none() && m.args.is_empty() {
                s.issued = true;
                self.os
                    .post(json!({"id":m.id,"result":s.cap}), s.generation);
                return;
            }
            match s.admit(&frame, &m) {
                Ok(g) => g,
                Err(e) => {
                    if m.method == "claimQuarantinedShareBytes"
                        && s.issued
                        && m.cap_token.as_deref().is_some_and(|c| eq(c, &s.cap))
                    {
                        if let Some(id) = m.args.first().and_then(Value::as_str) {
                            s.remove_share(id);
                        }
                    }
                    self.os.post(json!({"id":m.id,"error":e}), s.generation);
                    return;
                }
            }
        };
        let mut result = self.execute(g, &m).await;
        if matches!(result, Err("UNAUTHORIZED")) && m.method != "startOidcLogin" {
            let _ = self.revoke(g, "revoked");
            result = Err(CHANGED);
        }
        let mut s = self.lock();
        if frame.verify().is_err() || !eq(&s.cap, m.cap_token.as_deref().unwrap_or("")) {
            return;
        }
        let result = result.and_then(|(committed, v)| {
            s.check(committed)?;
            Ok(v)
        });
        let sub = m.method == "subscribeHostEvents" && result.is_ok();
        let packet = match result {
            Ok(v) => json!({"id":m.id,"result":v}),
            Err(e) => json!({"id":m.id,"error":e}),
        };
        self.os.post(packet, s.generation);
        if sub {
            s.prune();
            while let Some(event) = s.queue.pop_front() {
                s.emit(&*self.os, event);
            }
        }
    }
    async fn execute(self: &Arc<Self>, g: u64, m: &Message) -> Res<(u64, Value)> {
        let a = &m.args;
        let arg = |i: usize| a.get(i).and_then(Value::as_str).ok_or(DENY);
        let os = &*self.os;
        let updated = |v| Ok((g + 1, v));
        let v = match m.method.as_str() {
            "getConnectionSnapshot" => {
                let s = self.lock();
                return Ok((s.generation, s.snapshot()));
            }
            "saveInstanceProfile" => {
                let (_, p) = parse::<(u64, Profile)>(json!(a))?;
                return updated(self.update(g, p, "profile_updated")?);
            }
            "switchInstance" => {
                let p = self
                    .at(g)?
                    .profiles
                    .entries
                    .get(arg(0)?)
                    .cloned()
                    .ok_or(DENY)?;
                return updated(self.update(g, p, "switched")?);
            }
            "openNativeSecretHeaderEditor" => {
                let service = arg(2)?;
                let p = self.at(g)?.active()?.clone();
                require(
                    a.len() == 3
                        && arg(1)? == p.instance_id
                        && matches!(service, "platform" | "git" | "auth"),
                )?;
                if let Some(h) = os.edit(service)? {
                    let clear = h.0.is_empty() && h.1.is_empty();
                    if !clear {
                        transport::valid_custom(&h)?;
                    }
                    let value = (!clear).then(|| json!(h).to_string());
                    let mut s = self.at(g)?;
                    let configured = p.has_custom_headers.get(service) == Some(&true);
                    let key = p.key(service);
                    if os.read(&key)? != value || configured != value.is_some() {
                        return updated(self.save_header_state(
                            &mut s,
                            p,
                            service,
                            value.as_deref(),
                        )?);
                    }
                }
                self.at(g)?.snapshot()
            }
            "startOidcLogin" => return updated(self.login(g, arg(0)?).await?),
            "logout" => return updated(self.logout(g).await?),
            "apiRequest" => self.proxy(g, parse(a[0].clone())?).await?,
            "miniappEgressRequest" => self.miniapp_egress(g, parse(a[0].clone())?).await?,
            "createAndCloneMiniAppRepo" => self.clone_repo(g, arg(1)?, arg(2)?).await?,
            "enableLoopbackGitRelay" => {
                self.relay(g, arg(1)?, arg(2)?, a.get(3).and_then(Value::as_str))
                    .await?
            }
            "openIsolatedRepoWindow" => {
                let path = a.get(1).and_then(Value::as_str).unwrap_or("/");
                self.with_repo(g, |p, header| {
                    let url = transport::route(&p.services.git_origin, path)?;
                    os.repo(g, p, url.as_str(), header)
                })?;
                Value::Null
            }
            "generateZeroSecretAiPrompt" => git::prompt(arg(1)?)?,
            "subscribeHostEvents" => {
                let id = random()?;
                let mut s = self.at(g)?;
                require(s.subscriptions.len() < 8)?;
                s.subscriptions.push(id.clone());
                json!({"subscriptionId":id})
            }
            "unsubscribeHostEvents" => {
                let mut s = self.at(g)?;
                let id = arg(0)?;
                let i = s.subscriptions.iter().position(|v| v == id).ok_or(DENY)?;
                s.subscriptions.remove(i);
                Value::Null
            }
            "openChatSocket" => {
                self.open_socket(g, a.get(1).and_then(Value::as_str))
                    .await?
            }
            "closeChatSocket" => {
                self.at(g)?.sockets.remove(arg(0)?).ok_or(DENY)?;
                Value::Null
            }
            "sendChatSocket" => {
                let msg = arg(2)?;
                require(msg.len() <= 16384 && serde_json::from_str::<Value>(msg).is_ok())?;
                self.at(g)?
                    .sockets
                    .get(arg(0)?)
                    .ok_or(DENY)?
                    .try_send(msg.to_owned())
                    .map_err(|_| DENY)?;
                Value::Null
            }
            _ => self.at(g)?.share_command(m)?,
        };
        Ok((g, v))
    }
    fn save_header_state(
        &self,
        s: &mut State,
        mut p: Profile,
        service: &str,
        value: Option<&str>,
    ) -> Res<Value> {
        // Require the header durably before writing it. Lift that requirement
        // only after an explicit clear and a confirmed physical deletion.
        let key = p.key(service);
        let erased = self.erase_session(s);
        let mut save = |set| -> Res<()> {
            p.has_custom_headers.insert(service.into(), set);
            let mut profiles = s.profiles.clone();
            profiles.entries.insert(p.instance_id.clone(), p.clone());
            persist(
                &self.os.path(),
                "profiles.json",
                &serde_json::to_vec(&profiles).map_err(|_| STORE)?,
            )?;
            s.profiles = profiles;
            Ok(())
        };
        let result = (|| {
            save(true)?;
            self.os.write(&key, value)?;
            if self.os.read(&key)?.as_deref() != value {
                return Err(STORE);
            }
            if value.is_none() {
                save(false)?;
            }
            Ok(())
        })();
        let snap = s.invalidate(&*self.os, "profile_updated");
        result?;
        erased.map(|_| snap)
    }
}
