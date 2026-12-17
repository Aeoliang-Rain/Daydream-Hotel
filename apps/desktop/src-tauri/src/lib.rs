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
mod permissions;
mod vault;

pub(crate) mod channel {
    pub const IS_PREVIEW: bool = cfg!(feature = "preview");
    pub const CHANNEL_NAME: &str = if IS_PREVIEW { "preview" } else { "stable" };
    pub const APP_NAME: &str = if IS_PREVIEW {
        "Daydream Hotel Preview"
    } else {
        "Daydream Hotel"
    };
    pub const APP_IDENTIFIER: &str = if IS_PREVIEW {
        "org.daydream.hotel.preview"
    } else {
        "org.daydream.hotel"
    };
    pub const AUTH_WINDOW_TITLE: &str = if IS_PREVIEW {
        "Daydream Hotel Preview · 成员登录"
    } else {
        "Daydream Hotel · 成员登录"
    };
    pub const REPO_WINDOW_TITLE: &str = if IS_PREVIEW {
        "Daydream Hotel Preview · 代码仓库"
    } else {
        "Daydream Hotel · 代码仓库"
    };
    pub const APP_VERSION: &str = if IS_PREVIEW {
        "1.4.0-preview.1"
    } else {
        env!("CARGO_PKG_VERSION")
    };
}

mod events;
mod git;
mod oidc;
pub(crate) mod oidc_proxy;
mod probe;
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
fn canonical_origin(raw: &str) -> Res<String> {
    Ok(transport::base_url(raw)?.origin().ascii_serialization())
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Services {
    pub platform_origin: String,
    pub git_origin: String,
    pub auth_origin: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceCustomHeaders {
    #[serde(default)]
    pub platform: Vec<CustomHeader>,
    #[serde(default)]
    pub auth: Vec<CustomHeader>,
    #[serde(default)]
    pub git: Vec<CustomHeader>,
}

impl ServiceCustomHeaders {
    fn get(&self, service: &str) -> Res<&Vec<CustomHeader>> {
        match service {
            "platform" => Ok(&self.platform),
            "auth" => Ok(&self.auth),
            "git" => Ok(&self.git),
            _ => Err(DENY),
        }
    }
    fn get_mut(&mut self, service: &str) -> Res<&mut Vec<CustomHeader>> {
        match service {
            "platform" => Ok(&mut self.platform),
            "auth" => Ok(&mut self.auth),
            "git" => Ok(&mut self.git),
            _ => Err(DENY),
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HasCustomHeaders {
    #[serde(default)]
    pub platform: bool,
    #[serde(default)]
    pub auth: bool,
    #[serde(default)]
    pub git: bool,
}

impl HasCustomHeaders {
    fn get(&self, service: &str) -> Res<bool> {
        match service {
            "platform" => Ok(self.platform),
            "auth" => Ok(self.auth),
            "git" => Ok(self.git),
            _ => Err(DENY),
        }
    }
    fn set(&mut self, service: &str, value: bool) -> Res<()> {
        match service {
            "platform" => self.platform = value,
            "auth" => self.auth = value,
            "git" => self.git = value,
            _ => return Err(DENY),
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pin {
    pub kid: String,
    pub public_key_base64: String,
    pub sha256_fingerprint: String,
}

impl Pin {
    fn validate(&self) -> Res<()> {
        require(
            identifier(&self.kid)
                && self.sha256_fingerprint.len() == 64
                && self
                    .sha256_fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        )?;
        let bytes = STANDARD
            .decode(&self.public_key_base64)
            .map_err(|_| DENY)?;
        require(
            bytes.len() == 32
                && format!("{:x}", Sha256::digest(&bytes)) == self.sha256_fingerprint,
        )?;
        ed25519_dalek::VerifyingKey::from_bytes(&bytes.try_into().map_err(|_| DENY)?)
            .map_err(|_| DENY)?;
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub instance_id: String,
    pub display_name: String,
    pub services: Services,
    pub oidc_issuer_url: String,
    pub catalog_root_public_keys: Vec<Pin>,
    #[serde(default)]
    pub has_custom_headers: HasCustomHeaders,
    #[serde(default)]
    pub custom_headers: ServiceCustomHeaders,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migration_warnings: Vec<String>,
}

impl Profile {
    fn validate(&self) -> Res<()> {
        require(
            identifier(&self.instance_id)
                && !self.display_name.trim().is_empty()
                && self.display_name.len() <= 128,
        )?;
        transport::validate_distinct_https_services(&self.services, &self.oidc_issuer_url)?;
        for key in &self.catalog_root_public_keys {
            key.validate()?;
        }
        transport::valid_custom_headers(&self.custom_headers.platform)?;
        transport::valid_custom_headers(&self.custom_headers.auth)?;
        transport::valid_custom_headers(&self.custom_headers.git)?;
        Ok(())
    }
    fn service_headers(&self, service: &str) -> Res<Vec<CustomHeader>> {
        let configured = self.custom_headers.get(service)?;
        if self.has_custom_headers.get(service)? && configured.is_empty() {
            return Err(STORE);
        }
        transport::valid_custom_headers(configured)
    }
    fn binding(&self) -> String {
        binding_key(&self.instance_id, &self.services, &self.oidc_issuer_url)
    }
    fn key(&self, service: &str) -> String {
        format!("{}-{}", self.binding(), service)
    }
}

fn binding_key(instance_id: &str, services: &Services, oidc_issuer_url: &str) -> String {
    let fields = [
        instance_id,
        services.platform_origin.as_str(),
        services.git_origin.as_str(),
        services.auth_origin.as_str(),
        oidc_issuer_url,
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
        format!("{:x}", digest)
}

// Host-private record of the last successful probe for a profile binding.
// It is persisted alongside profiles.json and never exposed through the bridge.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct VerifiedGroup {
    origin: String,
    #[serde(default)]
    headers: Vec<CustomHeader>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct VerifiedServices {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    platform: Option<VerifiedGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<VerifiedGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git: Option<VerifiedGroup>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct Profiles {
    active: String,
    #[serde(default)]
    entries: HashMap<String, Profile>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    discoveries: HashMap<String, VerifiedServices>,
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

#[allow(dead_code)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    instance_id: String,
    connection_generation: u64,
    profile: Profile,
    authenticated_user_id: Option<String>,
    channel: String,
    app_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    migration_warnings: Vec<String>,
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
    // Only Android may restore a session from the hardware vault without an
    // orderly shutdown handoff. Desktop keeps the one-use resume grant.
    fn cold_restore_allowed(&self) -> bool {
        false
    }
    fn pick_directory(&self, _default_dir: Option<&str>) -> Res<Option<String>> {
        Err("UNSUPPORTED")
    }
    fn confirm(&self, message: &str) -> bool;
    fn launch(&self, url: &str, on_exit: Arc<tokio::sync::Notify>) -> Res<()>;
    fn repo(
        &self,
        g: u64,
        p: &Profile,
        url: &str,
        headers: Vec<CustomHeader>,
        ticket: Option<&str>,
    ) -> Res<()>;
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
    repo_tasks: HashMap<String, Arc<std::sync::atomic::AtomicBool>>,
    stop: watch::Sender<bool>,
    relay: Option<git::Lease>,
    readers: HashMap<String, git::Lease>,
    pub(crate) protected_unlocks: HashMap<(String, String, String), std::time::Instant>,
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
        let migration_warnings = p.migration_warnings.clone();
        let snapshot = Snapshot {
            instance_id: p.instance_id.clone(),
            connection_generation: self.generation,
            profile: p,
            authenticated_user_id: self.session.as_ref().map(|s| s.user.clone()),
            channel: channel::CHANNEL_NAME.to_owned(),
            app_version: channel::APP_VERSION.to_owned(),
            migration_warnings,
        };
        serde_json::to_value(snapshot).unwrap_or(Value::Null)
    }
    fn check(&self, g: u64) -> Res<()> {
        if self.closed || self.generation != g {
            Err(CHANGED)
        } else {
            Ok(())
        }
    }
    fn verified_group(
        &self,
        binding: &str,
        service: &str,
        target_origin: &str,
    ) -> Res<Option<&VerifiedGroup>> {
        let Some(record) = self.profiles.discoveries.get(binding) else {
            return Ok(None);
        };
        let group = match service {
            "platform" => record.platform.as_ref(),
            "auth" => record.auth.as_ref(),
            "git" => record.git.as_ref(),
            _ => return Err(DENY),
        };
        let target = canonical_origin(target_origin)?;
        Ok(group.filter(|group| group.origin == target))
    }
    fn effective_headers(
        &self,
        p: &Profile,
        service: &str,
        target_origin: &str,
    ) -> Res<Vec<CustomHeader>> {
        let manual = p.service_headers(service)?;
        let binding = p.binding();
        let discovered = match self.verified_group(&binding, service, target_origin)? {
            Some(group) => group.headers.as_slice(),
            None => &[],
        };
        transport::merge_custom_headers(&manual, discovered)
    }
    pub(crate) fn authenticated_identity(&self, g: u64) -> Res<(String, String)> {
        self.check(g)?;
        let instance_id = self.active()?.instance_id.clone();
        let user_id = self.session.as_ref().ok_or(DENY)?.user.clone();
        Ok((instance_id, user_id))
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
            | "miniappEgressRequest"
            | "listDevicePermissions"
            | "setDevicePermission"
            | "resetAppPermissions"
            | "appendDevicePermissionAudit"
            | "listDevicePermissionAudit"
            | "chatStorageKey"
            | "vaultGet"
            | "vaultSet"
            | "vaultDelete"
            | "vaultList"
            | "vaultStats"
            | "vaultUnlockProtected"
            | "vaultLockProtected"
            | "vaultClear" => argc == 1,
            "saveInstanceProfile"
            | "probeInstance"
            | "cancelRepoOperation"
            | "generateZeroSecretAiPrompt"
            | "switchInstance"
            | "unsubscribeHostEvents"
            | "inspectQuarantinedShare"
            | "discardQuarantinedShare"
            | "closeChatSocket" => argc == 2,
            "startOidcLogin" => argc == 2,
            "registerWithInvite" => argc == 3,
            "updateCatalogTrustPins" | "sendChatSocket" => argc == 3,
            "claimQuarantinedShareBytes"
            | "cloneExistingMiniAppRepo" => argc == 4,
            "createAndCloneMiniAppRepo" => matches!(argc, 3 | 4),
            "enableLoopbackGitRelay" => matches!(argc, 3 | 4),
            "pickDirectory" | "openIsolatedRepoWindow" | "openChatSocket" => {
                matches!(argc, 1 | 2)
            }
            _ => false,
        })?;
        let index = match m.method.as_str() {
            "getConnectionSnapshot" => {
                require(m.args.is_empty())?;
                return Ok(self.generation);
            }
            "apiRequest"
            | "miniappEgressRequest"
            | "listDevicePermissions"
            | "setDevicePermission"
            | "resetAppPermissions"
            | "appendDevicePermissionAudit"
            | "listDevicePermissionAudit"
            | "chatStorageKey"
            | "vaultGet"
            | "vaultSet"
            | "vaultDelete"
            | "vaultList"
            | "vaultStats"
            | "vaultUnlockProtected"
            | "vaultLockProtected"
            | "vaultClear" => {
                require(m.args.len() == 1)?;
                self.check(m.args[0]["expectedGeneration"].as_u64().ok_or(DENY)?)?;
                return Ok(self.generation);
            }
            "saveInstanceProfile"
            | "logout"
            | "probeInstance"
            | "updateCatalogTrustPins"
            | "pickDirectory"
            | "cancelRepoOperation"
            | "createAndCloneMiniAppRepo"
            | "cloneExistingMiniAppRepo"
            | "enableLoopbackGitRelay"
            | "openIsolatedRepoWindow"
            | "generateZeroSecretAiPrompt"
            | "subscribeHostEvents"
            | "listPendingQuarantinedShares"
            | "openChatSocket" => 0,
            "switchInstance"
            | "registerWithInvite"
            | "startOidcLogin"
            | "sendChatSocket"
            | "closeChatSocket"
            | "unsubscribeHostEvents"
            | "inspectQuarantinedShare"
            | "discardQuarantinedShare" => 1,
            "claimQuarantinedShareBytes" => 3,
            _ => return Err(DENY),
        };
        self.check(m.args.get(index).and_then(Value::as_u64).ok_or(DENY)?)?;
        Ok(self.generation)
    }
    fn invalidate(&mut self, os: &dyn Platform, reason: &str) -> Value {
        self.stop.send_replace(true);
        for flag in self.repo_tasks.values() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.repo_tasks.clear();
        os.close_repos();
        let old = self.generation;
        self.generation += 1;
        self.tx = None;
        self.pending_logout = None;
        self.queue.clear();
        self.protected_unlocks.clear();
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

fn migrate_legacy_headers(os: &dyn Platform, profiles: &mut Profiles) -> Res<()> {
    if channel::IS_PREVIEW {
        return Ok(());
    }
    let mut old_keys: Vec<String> = Vec::new();
    let mut dirty = false;
    for p in profiles.entries.values_mut() {
        let display_name = p.display_name.clone();
        for service in ["platform", "auth", "git"] {
            if !p.has_custom_headers.get(service)? || !p.custom_headers.get(service)?.is_empty() {
                continue;
            }
            let key = p.key(service);
            let mut migrated = false;
            if let Ok(Some(raw)) = os.read(&key) {
                if let Ok(header) = serde_json::from_str::<Header>(&raw) {
                    let candidate = CustomHeader {
                        name: header.0,
                        value: header.1,
                    };
                    if let Ok(normalized) =
                        transport::valid_custom_headers(std::slice::from_ref(&candidate))
                    {
                        if let Ok(list) = p.custom_headers.get_mut(service) {
                            *list = normalized;
                            p.has_custom_headers.set(service, false)?;
                            old_keys.push(key.clone());
                            migrated = true;
                        }
                    }
                }
            }
            if migrated {
                dirty = true;
            } else {
                let label = match service {
                    "platform" => "平台",
                    "auth" => "认证",
                    "git" => "Git",
                    _ => service,
                };
                let warning = format!(
                    "实例「{}」的 {}（{}）服务存在旧版自定义请求头标记，但系统凭据库中的条目缺失或无法安全迁移，请重新填写该服务的自定义请求头。",
                    display_name, label, service
                );
                if !p.migration_warnings.iter().any(|w| w == &warning) {
                    p.migration_warnings.push(warning);
                    dirty = true;
                }
            }
        }
    }
    if dirty {
        persist(
            &os.path(),
            "profiles.json",
            &serde_json::to_vec(&profiles).map_err(|_| STORE)?,
        )?;
    }
    for key in old_keys {
        let _ = os.write(&key, None);
    }
    Ok(())
}

struct Host {
    os: Arc<dyn Platform>,
    state: Mutex<State>,
    net: transport::Clients,
    egress: egress::EgressLimiter,
    pub(crate) device_store_lock: Mutex<()>,
}

impl Host {
    fn new(os: Arc<dyn Platform>) -> Res<Arc<Self>> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let file = os.path().join("profiles.json");
        std::fs::create_dir_all(os.path()).map_err(|_| STORE)?;
        let mut profiles: Profiles = if file.exists() {
            serde_json::from_slice(&std::fs::read(file).map_err(|_| STORE)?).map_err(|_| STORE)?
        } else {
            Profiles::default()
        };
        for p in profiles.entries.values() {
            p.validate()?;
        }
        migrate_legacy_headers(&*os, &mut profiles)?;
        for p in profiles.entries.values() {
            p.validate()?;
        }
        let mut discoveries_dirty = false;
        let bindings: std::collections::HashSet<String> =
            profiles.entries.values().map(Profile::binding).collect();
        let valid_group = |group: &Option<VerifiedGroup>| match group {
            None => true,
            Some(group) => {
                canonical_origin(&group.origin).is_ok_and(|origin| origin == group.origin)
                    && transport::valid_custom_headers(&group.headers).is_ok()
            }
        };
        profiles.discoveries.retain(|binding, record| {
            let keep = bindings.contains(binding)
                && valid_group(&record.platform)
                && valid_group(&record.auth)
                && valid_group(&record.git);
            if !keep {
                discoveries_dirty = true;
            }
            keep
        });
        if discoveries_dirty {
            persist(
                &os.path(),
                "profiles.json",
                &serde_json::to_vec(&profiles).map_err(|_| STORE)?,
            )?;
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
            let load = |raw: Option<String>| -> Option<Session> {
                let raw = raw?;
                let stored: StoredSession = serde_json::from_str(&raw).ok()?;
                let valid_nonce = stored.nonce.len() == 43
                    && stored
                        .nonce
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !valid_nonce
                    || stored.session.user.is_empty()
                    || stored.session.epoch.is_empty()
                    || stored.session.token.is_empty()
                {
                    return None;
                }
                Some(stored.session)
            };
            if let Some(n) = nonce {
                let raw = match os.read(&key) {
                    Ok(raw) => raw,
                    Err(_) => None,
                };
                if let Some(raw) = raw {
                    if let Ok(stored) = serde_json::from_str::<StoredSession>(&raw) {
                        if n.len() == 43 && eq(&n, &stored.nonce) {
                            session = load(Some(raw));
                        }
                    }
                }
            } else if os.cold_restore_allowed() {
                // Android may resume from the hardware vault after the process
                // is killed without an orderly shutdown handoff.
                let raw = match os.read(&key) {
                    Ok(raw) => raw,
                    Err(_) => None,
                };
                session = load(raw);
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
            device_store_lock: Mutex::new(()),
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
                repo_tasks: Default::default(),
                stop: watch::channel(false).0,
                relay: None,
                readers: Default::default(),
                protected_unlocks: HashMap::new(),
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
    fn discoveries_for(&self, g: u64, binding: &str) -> Res<VerifiedServices> {
        let s = self.at(g)?;
        Ok(s.profiles
            .discoveries
            .get(binding)
            .cloned()
            .unwrap_or_default())
    }
    fn record_verified_services(
        &self,
        g: u64,
        binding: &str,
        record: VerifiedServices,
    ) -> Res<()> {
        let mut s = self.at(g)?;
        let mut profiles = s.profiles.clone();
        let empty =
            record.platform.is_none() && record.auth.is_none() && record.git.is_none();
        let previous = profiles.discoveries.get(binding).cloned();
        if empty {
            profiles.discoveries.remove(binding);
        } else {
            profiles.discoveries.insert(binding.to_owned(), record);
        }
        let current = profiles.discoveries.get(binding).cloned();
        if previous == current {
            return Ok(());
        }
        persist(
            &self.os.path(),
            "profiles.json",
            &serde_json::to_vec(&profiles).map_err(|_| STORE)?,
        )?;
        s.profiles = profiles;
        Ok(())
    }
    // Slow vault I/O must not block revocation. Serialize only the actual
    // transfer (including child registration or acknowledgement) with close.
    fn with_repo<T>(
        &self,
        g: u64,
        send: impl FnOnce(&Profile, Vec<CustomHeader>) -> Res<T>,
    ) -> Res<T> {
        let s = self.at(g)?;
        require(s.session.is_some())?;
        let p = s.active()?.clone();
        let headers = s.effective_headers(&p, "git", &p.services.git_origin)?;
        send(&p, headers)
    }
    async fn request_forgejo_ticket(&self, g: u64) -> Res<String> {
        let api = self.api(g)?;
        let response = api
            .call("POST", "/api/v1/forgejo/window-ticket", None)
            .await?;
        let ticket = response["ticket"].as_str().ok_or(DENY)?;
        require(
            !ticket.is_empty()
                && ticket.len() <= 4096
                && !ticket.chars().any(char::is_control),
        )?;
        Ok(ticket.to_owned())
    }
    async fn open_repo_window(&self, g: u64, path: &str) -> Res<()> {
        let (p, headers, eligible, url) = {
            let s = self.at(g)?;
            require(s.session.is_some())?;
            let p = s.active()?.clone();
            let headers = s.effective_headers(&p, "git", &p.services.git_origin)?;
            let eligible = s
                .verified_group(&p.binding(), "git", &p.services.git_origin)?
                .is_some();
            let url = transport::route(&p.services.git_origin, path)?;
            (p, headers, eligible, url)
        };
        // Ticket acquisition failures only downgrade to the normal repository
        // login flow; they must never block opening the window.
        let ticket = if eligible {
            self.request_forgejo_ticket(g).await.ok()
        } else {
            None
        };
        {
            let s = self.at(g)?;
            require(s.session.is_some())?;
            require(s.active()?.binding() == p.binding())?;
        }
        self.os
            .repo(g, &p, url.as_str(), headers, ticket.as_deref())
    }
    fn update(&self, g: u64, profile: Profile, reason: &str) -> Res<Value> {
        let mut s = self.at(g)?;
        let mut profiles = s.profiles.clone();
        let mut p = profile;
        p.validate()?;
        let platform_headers = transport::valid_custom_headers(&p.custom_headers.platform)?;
        let auth_headers = transport::valid_custom_headers(&p.custom_headers.auth)?;
        let git_headers = transport::valid_custom_headers(&p.custom_headers.git)?;
        p.custom_headers.platform = platform_headers;
        p.custom_headers.auth = auth_headers;
        p.custom_headers.git = git_headers;
        // Never let JS or a missing entry erase a native requirement. A changed
        // credential key starts with fresh requirements from its own entries.
        let previous = profiles.entries.get(&p.instance_id);
        let mut flags = HasCustomHeaders::default();
        for service in ["platform", "auth", "git"] {
            let has_headers = !p.custom_headers.get(service)?.is_empty();
            let legacy_kept = previous.is_some_and(|v| {
                v.key(service) == p.key(service)
                    && v.has_custom_headers.get(service).unwrap_or(false)
                    && v.custom_headers
                        .get(service)
                        .is_ok_and(|headers| headers.is_empty())
                    && !has_headers
            });
            flags.set(service, has_headers || legacy_kept)?;
        }
        p.has_custom_headers = flags;
        let old_key = s.active().ok().map(|v| v.key("session"));
        let new_key = p.key("session");
        profiles.active = p.instance_id.clone();
        profiles.entries.insert(profiles.active.clone(), p);
        // Host-private discovery records follow the profile binding key. Old
        // bindings for the same instance (and any removed profiles) are cleaned.
        profiles.discoveries.retain(|binding, _| {
            profiles
                .entries
                .values()
                .any(|entry| entry.binding() == *binding)
        });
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
    fn update_catalog_trust_pins(&self, g: u64, instance_id: &str, pins: Vec<Pin>) -> Res<Value> {
        let mut s = self.at(g)?;
        require(s.active()?.instance_id == instance_id)?;
        let mut p = s.active()?.clone();
        for pin in &pins {
            pin.validate()?;
        }
        p.catalog_root_public_keys = pins;
        p.validate()?;
        let mut profiles = s.profiles.clone();
        profiles.entries.insert(instance_id.to_owned(), p);
        persist(
            &self.os.path(),
            "profiles.json",
            &serde_json::to_vec(&profiles).map_err(|_| STORE)?,
        )?;
        s.profiles = profiles;
        Ok(s.invalidate(&*self.os, "catalog_trust_updated"))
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
            let binding = s.active().ok().map(Profile::binding);
            let session = s.session.take().or_else(|| s.pending_logout.take());
            let local = self.erase_session(&mut s).and_then(|()| {
                if binding.is_some_and(|binding| s.profiles.discoveries.remove(&binding).is_some()) {
                    persist(
                        &self.os.path(),
                        "profiles.json",
                        &serde_json::to_vec(&s.profiles).map_err(|_| STORE)?,
                    )?;
                }
                Ok(())
            });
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
    pub(crate) fn repo_progress(
        &self,
        g: u64,
        task_id: &str,
        stage: &str,
        message: Option<&str>,
        code: Option<&str>,
        immutable_repo_id: Option<&str>,
        worktree_path: Option<&str>,
    ) {
        let mut event = json!({
            "kind": "repo_op_progress",
            "generation": g,
            "taskId": task_id,
            "stage": stage,
        });
        if let Some(message) = message {
            event["message"] = json!(message);
        }
        if let Some(code) = code {
            event["code"] = json!(code);
        }
        if let Some(id) = immutable_repo_id {
            event["immutableRepoId"] = json!(id);
        }
        if let Some(path) = worktree_path {
            event["worktreePath"] = json!(path);
        }
        if let Ok(mut s) = self.state.lock() {
            s.emit(&*self.os, event);
        }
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
        if matches!(result, Err("UNAUTHORIZED") | Err("AUTH_REQUIRED"))
            && !matches!(m.method.as_str(),"startOidcLogin" | "registerWithInvite")
        {
            let _ = self.revoke(g, "revoked");
            result = Err("AUTH_REQUIRED");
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
            "probeInstance" => {
                let req: probe::InstanceProbeRequest = parse(a[1].clone())?;
                let result = self.probe_instance(g, req).await?;
                json!(result)
            }
            "updateCatalogTrustPins" => {
                let pins: Vec<Pin> = parse(a[2].clone())?;
                return updated(self.update_catalog_trust_pins(g, arg(1)?, pins)?);
            }
            "pickDirectory" => {
                let default_dir = match a.get(1) {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.as_str()),
                    Some(_) => return Err(DENY),
                };
                match os.pick_directory(default_dir)? {
                    Some(path) => Value::String(path),
                    None => Value::Null,
                }
            }
            "cancelRepoOperation" => {
                self.cancel_repo_operation(g, arg(1)?)?;
                Value::Null
            }
            "startOidcLogin" => return updated(self.login(g, arg(0)?).await?),
            "registerWithInvite" => {
                let api = self.api(g)?;
                require(api.session.is_none() && api.profile.instance_id == arg(0)?
                    && api.profile.services.platform_origin.starts_with("https://"))?;
                let input = a[2].as_object().ok_or(DENY)?;
                require(input.len()==4 && ["invite","username","email","password"].iter()
                    .all(|key|input.get(*key).is_some_and(Value::is_string))
                    && a[2].to_string().len()<=4096)?;
                let result = api.call("POST", "/api/v1/auth/invite-registration", Some(a[2].clone())).await?;
                require(result["registered"]==true)?;
                json!(true)
            }
            "logout" => return updated(self.logout(g).await?),
            "apiRequest" => self.proxy(g, parse(a[0].clone())?).await?,
            "miniappEgressRequest" => self.miniapp_egress(g, parse(a[0].clone())?).await?,
            "listDevicePermissions" => {
                self.list_device_permissions(g, parse(a[0].clone())?)?
            }
            "setDevicePermission" => self.set_device_permission(g, parse(a[0].clone())?)?,
            "resetAppPermissions" => self.reset_app_permissions(g, parse(a[0].clone())?)?,
            "appendDevicePermissionAudit" => {
                self.append_device_permission_audit(g, parse(a[0].clone())?)?
            }
            "listDevicePermissionAudit" => {
                self.list_device_permission_audit(g, parse(a[0].clone())?)?
            }
            "chatStorageKey" => self.chat_storage_key(g, parse(a[0].clone())?)?,
            "vaultGet" => self.vault_get(g, parse(a[0].clone())?)?,
            "vaultSet" => self.vault_set(g, parse(a[0].clone())?)?,
            "vaultDelete" => self.vault_delete(g, parse(a[0].clone())?)?,
            "vaultList" => self.vault_list(g, parse(a[0].clone())?)?,
            "vaultStats" => self.vault_stats(g, parse(a[0].clone())?)?,
            "vaultUnlockProtected" => {
                self.vault_unlock_protected(g, parse(a[0].clone())?)
                    .await?
            }
            "vaultLockProtected" => self.vault_lock_protected(g, parse(a[0].clone())?)?,
            "vaultClear" => self.vault_clear(g, parse(a[0].clone())?)?,
            "createAndCloneMiniAppRepo" => {
                let task_id = match a.get(3) {
                    None | Some(Value::Null) => None,
                    Some(Value::String(value)) => Some(value.as_str()),
                    Some(_) => return Err(DENY),
                };
                self.clone_repo(g, arg(1)?, arg(2)?, task_id).await?
            }
            "cloneExistingMiniAppRepo" => {
                self.clone_existing_repo(g, arg(1)?, arg(2)?, arg(3)?)
                    .await?
            }
            "enableLoopbackGitRelay" => {
                self.relay(g, arg(1)?, arg(2)?, a.get(3).and_then(Value::as_str))
                    .await?
            }
            "openIsolatedRepoWindow" => {
                let path = a.get(1).and_then(Value::as_str).unwrap_or("/");
                self.open_repo_window(g, path).await?;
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
}
