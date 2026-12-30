//! Persistent sign-in choices for the native hosts. Never return a saved
//! proxy, header, routing cookie or hotel session to the renderer.
use super::*;
#[path = "offline.rs"]
pub(super) mod offline;
pub(crate) mod trust;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Clone, Copy, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Retention {
    remember: bool,
    cache: bool,
    stay: bool,
    auto: bool,
    #[serde(rename = "keepOnline")]
    pub(super) background: bool,
    pub(super) keys: bool,
}
impl Default for Retention {
    fn default() -> Self {
        Self {
            remember: true,
            cache: true,
            stay: true,
            auto: true,
            background: true,
            keys: true,
        }
    }
}
impl Retention {
    fn validate(self) -> Outcome<Self> {
        if (self.auto && !self.stay) || (!self.remember && (self.cache || self.stay || self.keys)) {
            return Err(fail(StatusCode::BAD_REQUEST, "INVALID_RETENTION"));
        }
        Ok(self)
    }
}
impl From<Retention> for crate::login_policy::AccountRetention {
    fn from(r: Retention) -> Self {
        Self {
            remember_account: r.remember,
            retain_local_data: r.cache,
            keep_logged_in: r.stay,
            auto_login: r.auto,
            background_online: r.background,
            retain_device_keys: r.keys,
        }
    }
}
impl From<crate::login_policy::AccountRetention> for Retention {
    fn from(r: crate::login_policy::AccountRetention) -> Self {
        Self {
            remember: r.remember_account,
            cache: r.retain_local_data,
            stay: r.keep_logged_in,
            auto: r.auto_login,
            background: r.background_online,
            keys: r.retain_device_keys,
        }
    }
}
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Route {
    pub(super) entry: String,
    #[serde(default)]
    pub(super) proxy: String,
    #[serde(default)]
    pub(super) headers: BTreeMap<String, String>,
}
impl Route {
    fn minimal(&self) -> Self {
        Self {
            entry: self.entry.clone(),
            proxy: String::new(),
            headers: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Profile {
    id: String,
    instance: String,
    user: String,
    name: String,
    route: Route,
    services: trust::Snapshot,
    session: Option<String>,
    policy: Retention,
    #[cfg(windows)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git: Option<Value>,
}
impl Profile {
    fn view(&self, default: bool) -> Value {
        json!({"id":self.id,"name":self.name,"user":self.user,"instance":self.instance,
        "entry":self.route.entry,"default":default,"saved":self.session.is_some(),"policy":self.policy})
    }
}
#[derive(Serialize, Deserialize, Default)]
struct Book {
    profiles: Vec<Profile>,
    preferred: Option<String>,
    exit: Option<String>,
}
impl Book {
    fn default_id(&self) -> Option<&str> {
        self.preferred
            .as_deref()
            .filter(|id| self.profiles.iter().any(|p| p.id == *id))
            .or_else(|| self.profiles.first().map(|p| p.id.as_str()))
    }
    fn record(&self, id: &str) -> Outcome<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(changed)
    }
    fn list(&self) -> Value {
        let primary = self.default_id();
        json!({"profiles":self.profiles.iter().map(|p|p.view(Some(p.id.as_str())==primary)).collect::<Vec<_>>(),"exit":self.exit.as_deref().unwrap_or("ask")})
    }
    fn upsert(&mut self, mut profile: Profile) -> Outcome<()> {
        if !profile.policy.remember {
            return Ok(());
        }
        if !profile.policy.stay {
            profile.session = None;
        }
        if !profile.policy.cache && !profile.policy.stay {
            profile.route = profile.route.minimal();
        }
        if let Some(slot) = self.profiles.iter_mut().find(|p| p.id == profile.id) {
            *slot = profile;
        } else {
            if self.profiles.len() >= 64 {
                return Err(fail(StatusCode::CONFLICT, "PROFILE_LIMIT"));
            }
            self.profiles.push(profile);
        }
        Ok(())
    }
    fn forget(&mut self, id: &str) -> Outcome<Profile> {
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(changed)?;
        if self.preferred.as_deref() == Some(id) {
            self.preferred = None
        }
        Ok(self.profiles.remove(idx))
    }
}

fn changed() -> (StatusCode, Json<Value>) {
    fail(StatusCode::CONFLICT, "ACCOUNT_CHANGED")
}
fn unavailable() -> (StatusCode, Json<Value>) {
    fail(StatusCode::SERVICE_UNAVAILABLE, "PROFILES_UNAVAILABLE")
}
fn digest(v: &Value) -> String {
    ring::digest::digest(&ring::digest::SHA256, v.to_string().as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
#[derive(Clone)]
struct Store {
    dir: PathBuf,
    label: String,
}
impl Store {
    fn open(product: &str) -> Outcome<Self> {
        let channel = preferences::channel().map_err(|_| unavailable())?;
        let dir = preferences::root()
            .map_err(|_| unavailable())?
            .join("accounts-v1")
            .join(channel)
            .join(product);
        let label = digest(&json!(["account-directory-v1", channel, product]));
        Ok(Self { dir, label })
    }
    fn lock(&self, name: &str, exclusive: bool) -> Outcome<File> {
        fs::create_dir_all(&self.dir).map_err(|_| unavailable())?;
        let handle = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.dir.join(name))
            .map_err(|_| unavailable())?;
        if exclusive {
            handle
                .try_lock()
                .map_err(|_| fail(StatusCode::CONFLICT, "ACCOUNT_OPEN"))?;
        } else {
            handle.lock().map_err(|_| unavailable())?;
        }
        Ok(handle)
    }
    fn claim(&self, instance: &str, user: &str) -> Outcome<File> {
        #[cfg(windows)]
        {
            let id = digest(&json!(["account-use-v1", instance, user]));
            use std::os::windows::fs::OpenOptionsExt;
            use windows::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
            fs::create_dir_all(&self.dir).map_err(|_| unavailable())?;
            // The live marker disappears even if an incognito process crashes.
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE.0)
                .open(self.dir.join(id))
                .map_err(|_| fail(StatusCode::CONFLICT, "ACCOUNT_OPEN"))
        }
        #[cfg(not(windows))]
        {
            // Android has one foreground traveler per product. A stable
            // advisory lock survives process races without recording identity.
            let _ = (instance, user);
            self.lock("active.lock", true)
        }
    }
    // Authenticate the entire wire image, including OS-specific metadata.
    // Some DPAPI versions accept changes to unused bytes of the blob header.
    fn seal(&self, plain: &[u8]) -> Outcome<Zeroizing<Vec<u8>>> {
        let mut input = Zeroizing::new(vec![0; 32]);
        SystemRandom::new()
            .fill(&mut input)
            .map_err(|_| unavailable())?;
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &input);
        input.extend_from_slice(plain);
        let mut blob = custody::protect(&self.label, true, &input).map_err(|_| unavailable())?;
        let tag = ring::hmac::sign(&key, &blob);
        blob.extend_from_slice(tag.as_ref());
        Ok(blob)
    }
    fn unseal(&self, cipher: &[u8]) -> Outcome<Book> {
        self.decode(cipher)
    }
    fn decode<T: serde::de::DeserializeOwned>(&self, cipher: &[u8]) -> Outcome<T> {
        let (blob, tag) = cipher
            .split_at_checked(cipher.len().checked_sub(32).ok_or_else(unavailable)?)
            .ok_or_else(unavailable)?;
        let input = custody::protect(&self.label, false, blob).map_err(|_| unavailable())?;
        let (secret, plain) = input.split_at_checked(32).ok_or_else(unavailable)?;
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
        ring::hmac::verify(&key, blob, tag).map_err(|_| unavailable())?;
        serde_json::from_slice(plain).map_err(|_| unavailable())
    }
    fn transaction<T>(
        &self,
        write: bool,
        action: impl FnOnce(&mut Book) -> Outcome<T>,
    ) -> Outcome<T> {
        let _guard = self.lock("directory.lock", false)?;
        let path = self.dir.join("directory");
        let mut book: Book = match File::open(&path) {
            Ok(source) => {
                let mut cipher = Vec::new();
                source
                    .take(4 * 1024 * 1024 + 1)
                    .read_to_end(&mut cipher)
                    .map_err(|_| unavailable())?;
                if cipher.len() > 4 * 1024 * 1024 {
                    return Err(unavailable());
                }
                self.unseal(&cipher)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Book::default(),
            _ => return Err(unavailable()),
        };
        let result = action(&mut book)?;
        if write {
            let b = Zeroizing::new(serde_json::to_vec(&book).map_err(|_| unavailable())?);
            let bytes = self.seal(&b)?;
            if bytes.len() > 4 * 1024 * 1024 {
                return Err(unavailable());
            }
            let tmp = self.dir.join(format!("{}.new", Uuid::new_v4()));
            let mut f = File::create_new(&tmp).map_err(|_| unavailable())?;
            let save = (|| {
                f.write_all(&bytes)?;
                f.sync_all()?;
                drop(f);
                fs::rename(&tmp, &path)
            })();
            if save.is_err() {
                let _ = fs::remove_file(&tmp);
                return Err(unavailable());
            }
        }
        Ok(result)
    }
}
async fn store<T: Send + 'static>(
    product: &str,
    write: bool,
    action: impl FnOnce(&mut Book) -> Outcome<T> + Send + 'static,
) -> Outcome<T> {
    let db = Store::open(product)?;
    tokio::task::spawn_blocking(move || db.transaction(write, action))
        .await
        .map_err(|_| unavailable())?
}
pub(super) struct Binding {
    pub(crate) services: trust::Services,
    route: Route,
    pub(super) policy: Retention,
    expected: Option<Profile>,
    pub(super) owner: Option<String>,
    pub(super) generation: String,
    _lease: Option<File>,
    #[cfg(windows)]
    pub(super) git: git::Book,
    #[cfg(windows)]
    pub(super) community: Option<Arc<community::Window>>,
}
impl Binding {
    pub(super) fn new(route: Route, v: &Value) -> Outcome<Self> {
        let policy = match v.get("policy") {
            Some(raw) => serde_json::from_value::<Retention>(raw.clone())
                .map_err(|_| bad())?
                .validate()?,
            None => Retention::default(),
        };
        Ok(Self {
            services: trust::Services::initial(&route.entry),
            route,
            policy,
            expected: None,
            owner: None,
            generation: Uuid::new_v4().to_string(),
            _lease: None,
            #[cfg(windows)]
            git: Default::default(),
            #[cfg(windows)]
            community: None,
        })
    }
    pub(super) fn accepts_identity(&self, me: &Value) -> bool {
        self.expected.as_ref().is_none_or(|p| {
            me["id"] == p.user && me["instance"] == p.instance && p.route.entry == self.route.entry
        }) && self.owner.as_ref().is_none_or(|owner| me["id"].as_str() == Some(owner.as_str()))
    }
    pub(super) fn verify(&self, h: &HeaderMap) -> Outcome<()> {
        if self.owner.is_none()
            || !h
                .get("x-daydream-context")
                .is_some_and(|v| bool::from(v.as_bytes().ct_eq(self.generation.as_bytes())))
        {
            return Err(changed());
        }
        Ok(())
    }
    // Called only after identify has set both fields from a verified "me" response.
    // The document cannot possess its new generation until this call returns.
    pub(super) fn verify_identified(&self, me: &Value) -> Outcome<()> {
        if self.owner.is_none()
            || self.owner.as_deref() != me["id"].as_str()
            || me["context"].as_str() != Some(self.generation.as_str())
        {
            return Err(changed());
        }
        Ok(())
    }
    pub(super) async fn identify(
        &mut self,
        product: &str,
        instance: &str,
        cookie: &str,
        me: &mut Value,
    ) -> Outcome<()> {
        let user = me["id"]
            .as_str()
            .and_then(|v| v.parse::<Uuid>().ok())
            .ok_or_else(upstream)?
            .to_string();
        if let Some(owner) = &self.owner {
            if owner != &user {
                return Err(changed());
            }
        } else {
            if let Some(p) = &self.expected
                && (p.user != user || p.instance != instance || p.route.entry != self.route.entry)
            {
                return Err(changed());
            }
            let db = Store::open(product)?;
            let name = me["name"]
                .as_str()
                .ok_or_else(upstream)?
                .chars()
                .take(128)
                .collect::<String>();
            let mut p = Profile {
                id: Uuid::new_v4().to_string(),
                name,
                instance: instance.into(),
                user: user.clone(),
                route: self.route.clone(),
                services: self.services.snapshot(),
                session: Some(cookie.into()),
                policy: self.policy,
                #[cfg(windows)]
                git: None,
            };
            let expected = self
                .expected
                .as_ref()
                .map(|r| (r.id.clone(), r.session.clone()));
            #[cfg(windows)]
            let studio = product == "studio";
            let (lease, account) = tokio::task::spawn_blocking(move || {
                let lease = db.claim(&p.instance, &p.user)?;
                if !p.policy.remember {
                    return Ok((lease, None));
                }
                db.transaction(true, |b| {
                    if let Some(existing) = b.profiles.iter().find(|e| {
                        e.instance == p.instance
                            && e.user == p.user
                            && e.route.entry == p.route.entry
                    }) {
                        p.id = existing.id.clone();
                        #[cfg(windows)]
                        if studio && p.policy.stay && p.policy.cache {
                            p.git = existing.git.clone();
                        }
                    }
                    if let Some((ref id, ref previous)) = expected
                        && (p.id != *id || &b.record(id)?.session != previous)
                    {
                        return Err(changed());
                    }
                    b.upsert(p.clone())?;
                    Ok((lease, Some(p)))
                })
            })
            .await
            .map_err(|_| unavailable())??;
            self._lease = Some(lease);
            self.expected = account;
            self.owner = Some(user);
            #[cfg(windows)]
            if studio && self.keeps_login() {
                self.git = git::Book::restore(self.expected.as_ref().and_then(|p|p.git.clone()));
            }
        }
        me["context"] = json!(self.generation);
        Ok(())
    }
    #[cfg(windows)]
    pub(super) fn can_auto_start(&self)->bool{
        self.policy.auto && self.policy.background && self.policy.stay
    }
    #[cfg(windows)]
    pub(super) fn profile_id(&self)->Option<&str>{
        self.expected.as_ref().map(|p|p.id.as_str())
    }
    pub(crate) fn keeps_login(&self)->bool{
        self.policy.remember && self.policy.cache && self.policy.stay && self.expected.as_ref().is_some_and(|p|p.session.is_some())
    }
    #[cfg(windows)]
    pub(super) fn prepare_sync_git(&self) -> Outcome<Option<(String, Option<String>, Value)>> {
        if !self.keeps_login() {
            return Ok(None);
        }
        let profile = self.expected.as_ref().ok_or_else(changed)?;
        let data = self.git.snapshot()?;
        Ok(Some((profile.id.clone(), profile.session.clone(), data)))
    }
    #[cfg(windows)]
    pub(super) async fn sync_git_async(
        plan: Option<(String, Option<String>, Value)>,
    ) -> Outcome<()> {
        let Some((id, session, data)) = plan else {
            return Ok(());
        };
        store("studio", true, move |b| {
            let row = b
                .profiles
                .iter_mut()
                .find(|r| r.id == id && r.session == session)
                .ok_or_else(changed)?;
            row.git = Some(data);
            Ok(())
        })
        .await
    }
    pub(super) fn borrowed_session(&self, cookie: &str) -> bool {
        self.owner.is_none()
            && self.expected.as_ref().and_then(|p| p.session.as_deref()) == Some(cookie)
    }
    pub(super) async fn expire(&self, product: &str) -> Outcome<()> {
        self.expire_inner(product, false).await
    }
    async fn expire_inner(&self, product: &str, _explicit: bool) -> Outcome<()> {
        if let Some(p) = &self.expected {
            let id = p.id.clone();
            let cookie = p.session.clone();
            store(product, true, move |b| {
                if let Some(row) = b
                    .profiles
                    .iter_mut()
                    .find(|r| r.id == id && r.session == cookie)
                {
                    row.session = None;
                    #[cfg(windows)]
                    if _explicit { row.git = None; }
                    if !row.policy.cache {
                        row.route = row.route.minimal();
                    }
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
}

async fn revoke(c: &Connection, cookie: &str) -> Outcome<()> {
    c.binding.services.require(Service::Business)?;
    crate::revoke_cloud_session(&c.http, &c.entry, &c.routing, cookie).await
}
pub(super) async fn release(c: &Connection, product: &str, explicit: bool) -> Outcome<bool> {
    if let Some(cookie) = c.session.as_deref() {
        // Until identify has acquired the account lock this may be a
        // different process's live credential. Only discard our reference.
        if c.binding.borrowed_session(cookie) {
            return Ok(false);
        }
        if explicit && c.binding.owner.is_some() {
            c.binding.expire_inner(product, true).await?
        }
        if explicit || !c.binding.policy.stay || c.binding.owner.is_none() {
            return Ok(revoke(c, cookie).await.is_ok());
        }
    } else if let Some(staged) = &c.staged {
        return Ok(revoke(c, &staged.session).await.is_ok());
    } else if let Some(pending) = &c.pending {
        return Ok(revoke(c, &pending.credential).await.is_ok());
    }
    Ok(true)
}
#[cfg(windows)]
pub(super) async fn desktop_list(product:&str)->Outcome<Value>{
    store(product,false,|b|Ok(b.list())).await
}
#[cfg(windows)]
pub(super) async fn exit_setting(product:&str,setting:String)->Outcome<()>{
    if !matches!(setting.as_str(),"ask"|"stay"|"quit"){return Err(bad())}
    store(product,true,move|b|{b.exit=Some(setting);Ok(())}).await
}
pub(super) async fn handle(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let action = v["action"].as_str().ok_or_else(bad)?;
    let target = v["target"].as_str().unwrap_or("").to_owned();
    let (has_connection, expected_id, prev_gen, active_non_win) = {
        let state = s.connection.lock().await;
        check(&s, &h)?;
        if let Some(c) = state.as_ref()
            && c.binding.owner.is_some()
        {
            c.binding.verify(&h)?;
        }
        let has_connection = state.is_some();
        let expected_id = state
            .as_ref()
            .and_then(|c| c.binding.expected.as_ref().map(|p| p.id.clone()));
        let prev_gen = state.as_ref().map(|c| c.session_gen);
        #[cfg(not(windows))]
        let active_non_win = state.as_ref().and_then(|c| {
            c.binding
                .owner
                .as_ref()
                .map(|user| (c.instance.clone(), user.clone()))
        });
        #[cfg(windows)]
        let active_non_win: Option<(String, String)> = None;
        (has_connection, expected_id, prev_gen, active_non_win)
    };
    #[cfg(windows)]
    let _ = active_non_win;
    match action {
        #[cfg(windows)]
        "exitSetting" if desktop::running() => {
            exit_setting(&s.product, target).await?;
            Ok(Json(json!({"ok":true})))
        }
        #[cfg(windows)]
        "window" if desktop::running() => {
            if !target.is_empty() {
                let key = target.clone();
                store(&s.product, false, move |b| b.record(&key).map(|_| ())).await?;
            }
            if !desktop::open(target) {
                return Err(unavailable());
            }
            Ok(Json(json!({"ok":true})))
        }
        "reviewConnection" if has_connection => {
            let discovered = trust::refresh(&s, Some(&h), true).await?;
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock.as_ref().filter(|c| Some(c.session_gen) == prev_gen).ok_or_else(changed)?;
            c.binding.verify(&h)?;
            Ok(Json(json!({"discovered":discovered,"issues":c.binding.services.snapshot().problems()})))
        }
        "list" => {
            let mut out = store(&s.product, false, |b| Ok(b.list())).await?;
            {
                let state = s.connection.lock().await;
                check(&s, &h)?;
                if let Some(c) = state.as_ref()
                    && c.binding.owner.is_some()
                {
                    c.binding.verify(&h)?;
                    out["current"] = json!(c.binding.expected.as_ref().map(|r| &r.id));
                    out["policy"] = json!(c.binding.policy);
                    out["issues"] = c.binding.services.snapshot().problems();
                }
            }
            #[cfg(windows)]
            desktop::describe(&mut out);
            Ok(Json(out))
        }
        "default" => {
            store(&s.product, true, move |b| {
                b.record(&target)?;
                b.preferred = Some(target);
                Ok(Json(b.list()))
            })
            .await
        }
        "forget" => {
            let product = s.product.clone();
            #[cfg(not(windows))]
            let active = active_non_win;
            let p = tokio::task::spawn_blocking(move || {
                let db = Store::open(&product)?;
                db.transaction(true, |b| {
                    let p = b.record(&target)?;
                    #[cfg(windows)]
                    let _guard = db.claim(&p.instance, &p.user)?;
                    #[cfg(not(windows))]
                    let _guard = match &active {
                        Some((instance, user)) if instance == &p.instance && user == &p.user => {
                            return Err(fail(StatusCode::CONFLICT, "ACCOUNT_OPEN"));
                        }
                        Some(_) => None,
                        None => Some(db.claim(&p.instance, &p.user)?),
                    };
                    b.forget(&target)
                })
            })
            .await
            .map_err(|_| unavailable())??;
            let revoked = if let Some(cookie) = p.session.as_ref() {
                match super::resolve(&s, json!(p.route)).await {
                    Ok(c) if c.instance == p.instance => {
                        let mut live = c.binding.services.snapshot();
                        live.reconcile(&p.services);
                        c.binding.services.install(live);
                        revoke(&c, cookie).await.is_ok()
                    }
                    _ => false,
                }
            } else {
                true
            };
            Ok(Json(json!({"revoked":revoked})))
        }
        "restore" | "select" => {
            if has_connection {
                return Err(changed());
            }
            let automatic = action == "restore";
            let profile = store(&s.product, false, move |b| {
                if automatic {
                    return Ok(b.default_id().and_then(|id| b.record(id).ok()).cloned());
                }
                b.record(&target).cloned().map(Some)
            })
            .await?;
            let Some(p) = profile else {
                return Ok(Json(json!({})));
            };
            // A transient discovery outage need not invalidate an unexpired
            // account route. Only Traveler may also fall back to local data.
            let trusted_business = p.services.require(Service::Business).is_ok();
            let cached = ((trusted_business || (s.product == "traveler" && p.policy.cache))
                && p.policy.stay
                && (!automatic || p.policy.auto)
                && p.session.is_some())
            .then_some(p.instance.as_str());
            let mut c = super::resolve_with_cache(&s, json!(p.route), cached, true).await?;
            if c.instance != p.instance {
                return Err(changed());
            }
            if c.disconnected {
                c.binding.services.install(p.services.clone());
                c.disconnected = !trusted_business;
            } else {
                let mut fresh = c.binding.services.snapshot();
                fresh.reconcile(&p.services);
                c.binding.services.install(fresh);
                if c.binding.services.require(Service::Business).is_err() {
                    c.binding.services.review(Service::Business, &s.product, &p.user).await;
                    c.binding.services.require(Service::Business)?;
                }
            }
            if !automatic || p.policy.auto {
                c.session = p.session.clone();
            }
            if c.session.is_none() && !c.disconnected && c.modes.is_empty() {
                c.binding.services.require(Service::Identity)?;
                return Err(fail(StatusCode::CONFLICT, "NO_LOGIN_METHOD"));
            }
            c.binding.policy = p.policy;
            c.binding.expected = Some(p);
            let out =
                json!({"entry":c.entry,"modes":c.modes,"legal":c.legal,"signed":c.session.is_some(),
                       "profile":c.binding.expected.as_ref().map(|p| &p.id)});
            let mut state = s.connection.lock().await;
            check(&s, &h)?;
            if state.is_some() {
                return Err(changed());
            }
            *state = Some(c);
            Ok(Json(out))
        }
        "choose" if !has_connection => {
            let next = if target.is_empty() {
                "new".into()
            } else {
                let target_lookup = target.clone();
                store(&s.product, false, move |b| {
                    b.record(&target_lookup).map(|p| p.id.clone())
                })
                .await?
            };
            let state = s.connection.lock().await;
            check(&s, &h)?;
            if state.is_some() {
                return Err(changed());
            }
            Ok(Json(json!({"boot":rotate(&s,&next)})))
        }
        "switch" => {
            if !has_connection {
                return Err(signed_out());
            }
            if expected_id.as_deref() == Some(target.as_str()) {
                return Err(changed());
            }
            let next = if target.is_empty() {
                "new".into()
            } else {
                let target_lookup = target.clone();
                store(&s.product, false, move |b| {
                    b.record(&target_lookup).map(|p| p.id.clone())
                })
                .await?
            };
            let old = {
                let mut state = s.connection.lock().await;
                check(&s, &h)?;
                let c = state.as_mut().ok_or_else(signed_out)?;
                if Some(c.session_gen) != prev_gen {
                    return Err(changed());
                }
                c.binding.verify(&h)?;
                if c.binding.expected.as_ref().is_some_and(|p| p.id == target) {
                    return Err(changed());
                }
                c.sync_keys.discard_all();
                state.take().ok_or_else(signed_out)?
            };
            let revoked = release(&old, &s.product, false).await?;
            check(&s, &h)?;
            Ok(Json(json!({"revoked":revoked,"boot":rotate(&s,&next)})))
        }
        _ => Err(bad()),
    }
}

#[cfg(all(test, windows))]
mod preset_tests;

#[cfg(test)]
mod tests {
    use super::*;
    fn profile(id: &str) -> Profile {
        Profile {
            id: id.into(),
            instance: "hotel-A".into(),
            user: format!("user-{id}"),
            name: format!("traveler-{id}"),
            route: Route {
                entry: "https://hotel.invalid".into(),
                proxy: "https://private-proxy.invalid".into(),
                headers: BTreeMap::from([("cookie".into(), "routing=private-value".into())]),
            },
            services: trust::Snapshot::default(),
            session: Some(format!("fake-test-session-{id}")),
            policy: Retention::default(),
            #[cfg(windows)]
            git: None,
        }
    }
    #[test]
    fn policy_order_and_summary() {
        let mut b = Book::default();
        b.upsert(profile("early")).unwrap();
        let mut p = profile("temp");
        p.policy = Retention {
            cache: false,
            stay: false,
            auto: false,
            background: false,
            ..Retention::default()
        }
        .validate()
        .unwrap();
        b.upsert(p.clone()).unwrap();
        p.id = "private".into();
        p.policy.keys = false;
        p.policy.remember = false;
        p.policy.validate().unwrap();
        b.upsert(p).unwrap();
        assert_eq!(b.profiles.len(), 2);
        let t = b.record("temp").unwrap();
        assert!(
            t.policy.keys
                && t.route.headers.is_empty()
                && t.route.proxy.is_empty()
                && t.session.is_none()
        );
        b.upsert(profile("late")).unwrap();
        assert_eq!(b.default_id(), Some("early"));
        b.preferred = Some("late".into());
        b.upsert(profile("early")).unwrap();
        assert_eq!(b.default_id(), Some("late"));
        let public = b.list().to_string();
        for hidden in [
            "private-value",
            "private-proxy",
            "fake-test-session",
            "headers",
            "cookie",
        ] {
            assert!(!public.contains(hidden))
        }
        b.forget("late").unwrap();
        assert_eq!(b.default_id(), Some("early"));
        b.forget("early").unwrap();
        assert_eq!(b.default_id(), Some("temp"));
        assert!(
            Retention {
                stay: false,
                ..Retention::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Retention {
                remember: false,
                ..Retention::default()
            }
            .validate()
            .is_err()
        );
    }
    #[test]
    fn concurrent_restore_does_not_revoke_the_owner() {
        let p = profile("a");
        let mut b = Binding::new(p.route.clone(), &json!({})).unwrap();
        let cookie = p.session.clone().unwrap();
        assert!(!b.borrowed_session(&cookie));
        b.expected = Some(p);
        assert!(b.borrowed_session(&cookie));
        assert!(!b.borrowed_session("different-login"));
        b.owner = Some("a".into());
        assert!(!b.borrowed_session(&cookie));
    }
    #[test]
    fn first_me_survives_restore_but_never_authorizes_an_unbound_document() {
        let p = profile("a");
        let mut binding = Binding::new(p.route, &json!({})).unwrap();
        let response = json!({"id":"a", "context":binding.generation});
        assert!(binding.verify_identified(&response).is_err());
        binding.owner = Some("a".into());
        assert!(binding.verify_identified(&response).is_ok());
        assert!(binding.verify(&HeaderMap::new()).is_err());
        binding.owner = Some("b".into());
        assert!(binding.verify_identified(&response).is_err());
        binding.owner = Some("a".into());
        binding.generation = Uuid::new_v4().to_string();
        assert!(binding.verify_identified(&response).is_err());
    }
    #[test]
    fn stale_document_cannot_issue_commands() {
        let p = profile("a");
        let mut active = Binding::new(p.route, &json!({})).unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&active.generation).unwrap(),
        );
        assert!(active.verify(&h).is_err());
        active.owner = Some("a".into());
        active.verify(&h).unwrap();
        active.generation = Uuid::new_v4().to_string();
        assert!(active.verify(&h).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn protected_book_and_exclusive_account() {
        let dir = std::env::temp_dir().join(format!("ddh-book-{}", Uuid::new_v4()));
        let db = Store {
            dir: dir.clone(),
            label: digest(&json!(["test", dir])),
        };
        let lease = db.claim("hotel1", "a").unwrap();
        assert!(db.claim("hotel1", "a").is_err());
        db.claim("hotel1", "b").unwrap();
        db.claim("hotel2", "a").unwrap();
        drop(lease);
        db.claim("hotel1", "a").unwrap();
        db.transaction(true, |b| b.upsert(profile("one"))).unwrap();
        db.transaction(true, |b| b.upsert(profile("two"))).unwrap();
        let file = dir.join("directory");
        let mut data = fs::read(&file).unwrap();
        for v in [
            "hotel-A",
            "fake-test-session",
            "private-value",
            "private-proxy",
            "traveler-one",
        ] {
            assert!(!data.windows(v.len()).any(|w| w == v.as_bytes()))
        }
        let mut wrong = db.clone();
        wrong.label = digest(&json!(["wrong", dir]));
        assert!(wrong.transaction(true, |_| Ok(())).is_err());
        db.transaction(false, |b| {
            assert_eq!(
                b.record("one")?.session.as_deref(),
                Some("fake-test-session-one")
            );
            assert_eq!(
                b.record("two")?.route.headers["cookie"],
                "routing=private-value"
            );
            Ok(())
        })
        .unwrap();
        for pos in [0, 4, data.len() / 2, data.len() - 1] {
            let mut corrupt = data.clone();
            corrupt[pos] ^= 1;
            assert!(db.unseal(&corrupt).is_err());
        }
        assert!(db.unseal(&data[..31]).is_err());
        data[4] ^= 1;
        fs::write(&file, &data).unwrap();
        assert!(
            db.transaction(true, |b| b.upsert(profile("three")))
                .is_err()
        );
        assert_eq!(fs::read(file).unwrap(), data);
        for f in fs::read_dir(&dir).unwrap() {
            fs::remove_file(f.unwrap().path()).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
