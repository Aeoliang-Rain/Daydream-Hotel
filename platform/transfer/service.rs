//! Explicit, short-lived operator authorizations live outside the transferable
//! data. Never read connection strings or keys from a restored archive.
use super::*;
use archive::{Package, Writer};
use database::{Database, Schema};
use daydream_platform::volume::Volume;
use std::time::{Duration, Instant};
use tokio::time::timeout;

const WITNESS: &str = "daydream/transfer/restrictions/1\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Switch {
    enabled: bool,
    epoch: Uuid,
    instance: Uuid,
    scopes: BTreeSet<String>,
    pub target: Option<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Permit {
    epoch: Uuid,
    enabled: bool,
    pub generation: Uuid,
    pub actor: Uuid,
    pub scope: String,
    instance: Uuid,
    issued_at: u64,
    expires_at: u64,
    #[serde(default)]
    pub target: Option<Uuid>,
    pub package: Option<Uuid>,
    pub device_hash: Option<String>,
    pub ticket_hash: Option<String>,
    #[serde(default)]
    restrictions_hash: Option<String>,
}
pub struct Gate {
    pub permit: Permit,
    path: PathBuf,
    raw: Vec<u8>,
    switch: Vec<u8>,
    policy_path: PathBuf,
    deadline: Instant,
    receipt: PathBuf,
    revoked: PathBuf,
}
impl Gate {
    pub fn open(path: &Path, scope: &str, instance: Uuid) -> Result<Self> {
        require(path.is_absolute(), CONFIG)?;
        let raw = read_file(path, 8192, true)?;
        let gate = Self::validate(path, scope, instance, &raw)?;
        gate.check()?;
        Ok(gate)
    }
    pub fn validate(path: &Path, scope: &str, instance: Uuid, raw: &[u8]) -> Result<Self> {
        let policy_path = env::var_os("TRANSFER_POLICY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| path.with_file_name("transfer-policy.json"));
        require(policy_path.is_absolute(), FORBIDDEN)?;
        let switch = read_file(&policy_path, 8192, true).map_err(|_| FORBIDDEN)?;
        let policy: Switch = decode(&switch)?;
        let permit: Permit = decode(raw)?;
        let t = now();
        require(
            policy.enabled
                && policy.instance == instance
                && !instance.is_nil()
                && policy.scopes.contains(scope)
                && policy.epoch == permit.epoch
                && !policy.epoch.is_nil()
                && (scope != "restore"
                    || policy.target.is_some() && policy.target == permit.target)
                && permit.actor != Uuid::nil()
                && permit.generation != Uuid::nil()
                && permit.enabled
                && permit.scope == scope
                && permit.instance == instance
                && permit.issued_at <= t
                && t < permit.expires_at
                && permit.expires_at - permit.issued_at <= 7200,
            FORBIDDEN,
        )?;
        let deadline = Instant::now() + Duration::from_secs(permit.expires_at - t);
        let marker = |ext: &str| path.with_file_name(format!("{}.{}", permit.generation, ext));
        let revoked = marker("revoked");
        let receipt = marker("receipt");
        let gate = Self {
            permit,
            path: path.to_path_buf(),
            raw: raw.to_vec(),
            switch,
            policy_path,
            deadline,
            receipt,
            revoked,
        };
        Ok(gate)
    }
    pub fn remote(&self) -> Result<()> {
        let policy: Switch = decode(&self.switch)?;
        require(policy.scopes.contains("serve"), FORBIDDEN)
    }
    pub fn claim(&self) -> Result<()> {
        self.check()?;
        let p = self.receipt.with_extension("claimed");
        save(
            &p,
            &bytes(
                &json!({"started":now(),"operator":self.permit.actor,"scope":self.permit.scope,"generation":self.permit.generation}),
            )?,
        )?;
        sync_dir(p.parent().ok_or(IO)?)
    }
    pub fn check(&self) -> Result<()> {
        require(
            Instant::now() < self.deadline
                && now() < self.permit.expires_at
                && read_file(&self.policy_path, 8192, true).map_err(|_| FORBIDDEN)? == self.switch
                && !self.revoked.try_exists().map_err(|_| FORBIDDEN)?
                && read_file(&self.path, 8192, true).map_err(|_| FORBIDDEN)? == self.raw,
            FORBIDDEN,
        )
    }
    pub fn revoke(&self) -> Result<()> {
        save(&self.revoked, b"cancelled")?;
        sync_dir(self.revoked.parent().ok_or(IO)?)
    }
    pub fn audit(&self, r: &Result<Value>) -> Result<()> {
        let v = json!({"finished":now(),"operator":self.permit.actor,"scope":self.permit.scope,
      "generation":self.permit.generation,"success":r.is_ok(),"error":r.as_ref().err(),"summary":r.as_ref().ok()});
        save(&self.receipt, &bytes(&v)?)?;
        sync_dir(self.receipt.parent().ok_or(IO)?)
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    instance: Uuid,
    permit: PathBuf,
    package: PathBuf,
    authority: Option<PathBuf>,
    recovery: Option<PathBuf>,
    signing: Option<PathBuf>,
    #[serde(default)]
    databases: BTreeMap<String, Schema>,
    assets: Option<PathBuf>,
    previous: Option<PathBuf>,
    forge_hook: Option<PathBuf>,
    witness: Option<PathBuf>,
    witness_key: Option<PathBuf>,
    pub target: Option<Uuid>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Meta {
    databases: BTreeMap<String, Database>,
    restrictions: String,
    builder_public: String,
    volume_target: String,
    storage: String,
    freeze_ms: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    instance: Uuid,
    issued: u64,
    digest: String,
    revision: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    evidence: Evidence,
    signature: String,
}

async fn hook(bin: &Path, command: &str, id: Uuid) -> Result<()> {
    require(bin.is_absolute(), CONFIG)?;
    let _ = check_file(bin, false)?;
    let mut process = tokio::process::Command::new(bin);
    process
        .arg(command)
        .arg(id.to_string())
        .env_clear()
        .kill_on_drop(true);
    #[cfg(windows)]
    process
        .env("SystemRoot", env::var_os("SystemRoot").ok_or(CONFIG)?)
        .creation_flags(0x08000000);
    process
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let status = timeout(Duration::from_secs(3), process.status())
        .await
        .map_err(|_| "FORGE_TIMEOUT")?
        .map_err(|_| "FORGE_HOOK")?;
    require(status.success(), "FORGE_HOOK")
}
fn files(out: &mut Writer<'_>, root: &Path, dir: &Path, depth: usize) -> Result<()> {
    require(depth <= 48, CONFIG)?;
    let mut sorted = Vec::new();
    for entry in fs::read_dir(dir).map_err(|_| IO)? {
        sorted.push(entry.map_err(|_| IO)?.path());
    }
    sorted.sort();
    for p in sorted {
        let relative = p
            .strip_prefix(root)
            .map_err(|_| IO)?
            .iter()
            .map(|s| s.to_str().ok_or(IO))
            .collect::<Result<Vec<_>>>()?
            .join("/");
        let m = p.symlink_metadata().map_err(|_| IO)?;
        if m.is_dir() {
            files(out, root, &p, depth + 1)?;
        } else {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(IO)?
                .to_ascii_lowercase();
            require(
                m.is_file()
                    && !matches!(
                        name.as_str(),
                        ".env"
                            | "recovery.key"
                            | "source.pk8"
                            | "restrictions.pk8"
                            | "index.json"
                            | "hotel_visit_key"
                            | "credentials"
                            | "app.ini"
                            | "id_rsa"
                            | "id_ed25519"
                    ),
                "UNSAFE_ASSET",
            )?;
            out.asset(&format!("assets/{relative}"), &p)?;
        }
    }
    Ok(())
}
fn assets(out: &mut Writer<'_>, root: &Path, layout: &BTreeMap<String, Schema>) -> Result<Vec<u8>> {
    let forge = layout.contains_key("forgejo");
    let has_profile = |name: &str| layout.get(name).is_some_and(|s| s.profile.is_some());
    let root = directory(root)?;
    let mut scopes = BTreeSet::from(["runtime", "templates", "legal", "keys"]);
    for service in ["rauthy", "forgejo"] {
        if has_profile(service) {
            scopes.insert(service);
            for file in [
                format!("runtime/{service}"),
                format!("templates/{service}.sql"),
            ] {
                require(
                    check_file(&root.join(file), false)?.len() > 0,
                    "ASSET_MISSING",
                )?;
            }
            if service == "rauthy" {
                directory(&root.join("rauthy/pictures"))?;
            } else {
                for dir in ["avatars", "repo-avatars", "packages"] {
                    directory(&root.join("forgejo").join(dir))?;
                }
            }
        }
    }
    if forge {
        scopes.insert("forgejo");
    }
    let mut found = BTreeSet::new();
    for item in fs::read_dir(&root).map_err(|_| IO)? {
        let item = item.map_err(|_| IO)?;
        let key = item.file_name().into_string().map_err(|_| IO)?;
        require(
            scopes.contains(&*key) && item.file_type().map_err(|_| IO)?.is_dir(),
            "UNSAFE_ASSET",
        )?;
        found.insert(key);
    }
    require(found.len() == scopes.len(), "ASSET_MISSING")?;
    for name in [
        "runtime/hotel",
        "runtime/admin",
        "runtime/studio",
        "runtime/traveler",
        "runtime/identity",
        "runtime/hotel-transfer",
        "runtime/BUILD",
        "templates/deployment.json",
        "legal/versions.json",
        "keys/rauthy.key",
        "keys/builder.seed",
    ] {
        require(
            check_file(&root.join(name), name.starts_with("keys/"))?.len() > 0,
            "ASSET_MISSING",
        )?;
    }
    let revision = String::from_utf8(read_file(&root.join("runtime/BUILD"), 4096, false)?)
        .map_err(|_| CONFIG)?;
    for marker in [
        format!("commit={BUILD}"),
        format!("channel={CHANNEL}"),
        format!("version={VERSION}"),
    ] {
        require(revision.lines().any(|s| s == marker), "RUNTIME_MISMATCH")?;
    }
    if forge {
        for name in ["repositories", "lfs", "attachments"] {
            directory(&root.join("forgejo").join(name))?;
        }
        require(
            check_file(&root.join("keys/forgejo.key"), true)?.len() > 0,
            "ASSET_MISSING",
        )?;
    }
    for e in fs::read_dir(root.join("keys")).map_err(|_| IO)? {
        let key = e
            .map_err(|_| IO)?
            .file_name()
            .into_string()
            .map_err(|_| IO)?;
        require(
            matches!(
                &*key,
                "builder.seed" | "rauthy.key" | "forgejo.key" | "data-keys.json" | "studio.key"
            ),
            "UNSAFE_KEY",
        )?;
        check_file(&root.join("keys").join(key), true)?;
    }
    let signer = Ed25519KeyPair::from_seed_unchecked(&key_file(&root.join("keys/builder.seed"))?)
        .map_err(|_| CONFIG)?;
    let public = signer.public_key().as_ref().to_vec();
    files(out, &root, &root, 0)?;
    Ok(public)
}
fn keys(cfg: &Config) -> Result<([u8; 32], [u8; 32])> {
    let recovery = key_file(cfg.recovery.as_ref().ok_or(CONFIG)?)?;
    let authority = key_file(cfg.authority.as_ref().ok_or(CONFIG)?)?;
    require(recovery != authority, CONFIG)?;
    Ok((recovery, authority))
}
async fn backup(cfg: &Config, gate: &Gate, witness: bool) -> Result<Value> {
    let signer = signing_key(cfg.signing.as_ref().ok_or(CONFIG)?)?;
    let check = || gate.check();
    let mut dbs = database::connections(&cfg.databases, false).await?;
    database::live_operator(&dbs, cfg.instance, gate.permit.actor).await?;
    let mut archive = if witness {
        None
    } else {
        let (key, authority) = keys(cfg)?;
        require(signer.public_key().as_ref() == authority, CONFIG)?;
        let previous = cfg
            .previous
            .as_ref()
            .map(|p| Package::open(p, cfg.instance, &authority, &key))
            .transpose()?;
        Some(Writer::create(
            &cfg.package,
            cfg.instance,
            &key,
            &check,
            previous,
        )?)
    };
    let mut guards = database::connections(&cfg.databases, false).await?;
    let pin = database::pin().await?;
    // Do not quiesce a live service until a current operator has been proved.
    database::live_operator(&dbs, cfg.instance, gate.permit.actor).await?;
    let forge = cfg.databases.contains_key("forgejo");
    require(forge == cfg.forge_hook.is_some(), "FORGE_HOOK_REQUIRED")?;
    let job = gate.permit.generation;
    let pause = Instant::now();
    let result = async {
        gate.check()?;
        if let Some(bin) = &cfg.forge_hook {
            hook(bin, "pause", job).await?;
        }
        database::snapshot(&mut dbs, &mut guards).await
    }
    .await;
    if let Some(bin) = &cfg.forge_hook {
        hook(bin, "resume", job).await?;
    }
    let (views, _) = result?;
    let freeze_ms = pause.elapsed().as_millis() as u64;
    require(freeze_ms < 30_000, "SNAPSHOT_TIMEOUT")?;
    let hotel = database::hotel(&views)?;
    database::authorize(hotel, cfg.instance, gate.permit.actor).await?;
    let restrictions = database::restrictions(&views).await?;
    if witness {
        let evidence = Evidence {
            instance: cfg.instance,
            issued: now(),
            digest: restrictions,
            revision: job,
        };
        let signature = sign(WITNESS, &evidence, &signer)?;
        let proof = bytes(&Witness {
            evidence,
            signature,
        })?;
        gate.check()?;
        save(&cfg.package, &proof)?;
        return Ok(json!({"receiptSha256":digest(&proof),"revision":job}));
    }
    let mut out = archive.take().ok_or(CONFIG)?;
    if let Some(package) = gate.permit.package {
        require(!package.is_nil(), CONFIG)?;
        out.index.package = package;
    }
    let path = cfg.assets.as_ref().ok_or(CONFIG)?;
    require(
        !directory(&cfg.package)?.starts_with(directory(path)?),
        CONFIG,
    )?;
    let public = assets(&mut out, path, &cfg.databases)?;
    database::studio_key(hotel, out.file_digest("assets/keys/studio.key")).await?;
    let (count, oldest, newest) = database::inspect(hotel, cfg.instance, &public).await?;
    out.index.checkpoints = count;
    out.index.oldest = oldest;
    out.index.newest = newest;
    let volume = Volume::configure(cfg.instance)
        .await
        .map_err(|_| "VOLUME_UNAVAILABLE")?;
    let target = volume.target().map_err(|_| "VOLUME_UNAVAILABLE")?;
    let mut databases = BTreeMap::new();
    for v in &views {
        gate.check()?;
        databases.insert(v.name.clone(), database::export(v, &mut out).await?);
    }
    database::objects(hotel, &volume, &mut out).await?;
    require(!pin.is_closed(), "SNAPSHOT_LOST")?;
    database::live_operator(&guards, cfg.instance, gate.permit.actor).await?;
    let meta = Meta {
        databases,
        restrictions,
        builder_public: B64.encode(public),
        volume_target: target,
        storage: volume.kind().into(),
        freeze_ms,
    };
    let mut summary = out.finish(serde_json::to_value(meta).map_err(|_| BAD)?, &signer)?;
    summary["freezeMs"] = json!(freeze_ms);
    Ok(summary)
}

fn check_witness(cfg: &Config, gate: &Gate, meta: &Meta, index: &archive::Index) -> Result<()> {
    let target = cfg.target.ok_or(CONFIG)?;
    require(
        gate.permit.package == Some(index.package)
            && gate.permit.target == Some(target)
            && target != Uuid::nil(),
        "PAIRING_REQUIRED",
    )?;
    let raw = read_file(cfg.witness.as_ref().ok_or(CONFIG)?, 8192, false)?;
    require(
        gate.permit.restrictions_hash.as_deref() == Some(&digest(&raw)),
        "STALE_WITNESS",
    )?;
    let w: Witness = decode(&raw)?;
    let key = key_file(cfg.witness_key.as_ref().ok_or(CONFIG)?)?;
    require(
        key != key_file(cfg.authority.as_ref().ok_or(CONFIG)?)?,
        CONFIG,
    )?;
    verify(WITNESS, &w.evidence, &w.signature, &key)?;
    require(
        w.evidence.instance == cfg.instance
            && w.evidence.issued >= index.started
            && w.evidence.issued <= now()
            && w.evidence.digest == meta.restrictions,
        "RESTRICTIONS_CHANGED",
    )
}
fn preflight_assets(p: &Package, path: &Path) -> Result<()> {
    require(
        path.is_absolute() && !path.try_exists().map_err(|_| IO)?,
        "TARGET_ASSETS_NOT_EMPTY",
    )?;
    let root = directory(path.parent().ok_or(IO)?)?;
    let mut total = 0u64;
    for (name, f) in &p.manifest.files {
        if name.starts_with("assets/") {
            total = total.checked_add(f.size).ok_or(BAD)?;
        }
    }
    require(
        fs2::available_space(&root).map_err(|_| IO)? > total,
        "INSUFFICIENT_SPACE",
    )
}
async fn empty_volume(volume: &Volume, source: &str, required: u64) -> Result<()> {
    require(
        volume.target().map_err(|_| IO)? != source,
        "SOURCE_STORAGE_REFUSED",
    )?;
    match volume {
        Volume::Local(_) => {
            let root = PathBuf::from(env::var_os("FILE_ROOT").ok_or(CONFIG)?);
            for file in fs::read_dir(root).map_err(|_| IO)? {
                require(
                    file.map_err(|_| IO)?.file_name() == "daydream.volume",
                    "TARGET_VOLUME_NOT_EMPTY",
                )?;
            }
            let (free, reserve) = volume.status().await.map_err(|_| IO)?.ok_or(IO)?;
            require(
                free > reserve.saturating_add(required),
                "INSUFFICIENT_SPACE",
            )?;
        }
        Volume::S3(s, prefix, _) => {
            use futures_util::TryStreamExt;
            use object_store::ObjectStore;
            let path = object_store::path::Path::from(prefix.clone());
            require(
                s.list(Some(&path))
                    .try_next()
                    .await
                    .map_err(|_| IO)?
                    .is_none(),
                "TARGET_VOLUME_NOT_EMPTY",
            )?;
        }
        Volume::Offline => return Err("VOLUME_UNAVAILABLE"),
    }
    Ok(())
}
async fn restore(cfg: &Config, g: &Gate, p: &std::sync::Arc<Package>, meta: Meta) -> Result<Value> {
    check_witness(cfg, g, &meta, &p.index)?;
    let assets = cfg.assets.as_ref().ok_or(CONFIG)?;
    preflight_assets(p, assets)?;
    require(
        cfg.databases.keys().eq(meta.databases.keys()),
        "DATABASE_LAYOUT_MISMATCH",
    )?;
    let mut dbs = database::connections(&cfg.databases, true).await?;
    let views = database::empty_views(&mut dbs).await?;
    let check = || g.check();
    // Volume::configure performs a conditional write/read probe. Never run
    // that probe against the physical source named in the signed inventory.
    if env::var("FILE_BACKEND").as_deref() == Ok("s3") {
        let endpoint = env::var("FILE_S3_ENDPOINT").map_err(|_| CONFIG)?;
        let bucket = env::var("FILE_S3_BUCKET").map_err(|_| CONFIG)?;
        let prefix = env::var("FILE_S3_PREFIX").map_err(|_| CONFIG)?;
        let fingerprint =
            digest(format!("s3/{endpoint}/{bucket}/{prefix}/{}", cfg.instance).as_bytes());
        require(fingerprint != meta.volume_target, "SOURCE_STORAGE_REFUSED")?;
    }
    let volume = Volume::configure(cfg.instance)
        .await
        .map_err(|_| "VOLUME_UNAVAILABLE")?;
    let size = p
        .manifest
        .files
        .iter()
        .filter(|(n, _)| n.starts_with("objects/"))
        .map(|(_, f)| f.size)
        .sum();
    empty_volume(&volume, &meta.volume_target, size).await?;
    for v in &views {
        g.check()?;
        database::restore(v, &meta.databases[&v.name], p, &check).await?;
    }
    let hotel = database::hotel(&views)?;
    let public = B64.decode(&meta.builder_public).map_err(|_| BAD)?;
    let seed = p.small("assets/keys/builder.seed", 32)?;
    require(
        Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| BAD)?
            .public_key()
            .as_ref()
            == public,
        INTEGRITY,
    )?;
    database::studio_key(
        hotel,
        p.manifest
            .files
            .get("assets/keys/studio.key")
            .map(|f| f.sha256.as_str()),
    )
    .await?;
    let inventory = database::inspect(hotel, cfg.instance, &public).await?;
    require(
        inventory
            == (
                p.index.checkpoints,
                p.index.oldest.clone(),
                p.index.newest.clone(),
            ),
        INTEGRITY,
    )?;
    database::import_objects(hotel, &volume, p, &check).await?;
    create_dir(assets)?;
    let root = directory(assets)?;
    for name in p
        .manifest
        .files
        .keys()
        .filter(|name| name.starts_with("assets/"))
    {
        p.restore_asset(name, &root, &check)?;
    }
    for (name, folders) in [
        ("rauthy", ["pictures"].as_slice()),
        (
            "forgejo",
            ["avatars", "repo-avatars", "packages"].as_slice(),
        ),
    ] {
        if cfg.databases.get(name).is_some_and(|s| s.profile.is_some()) {
            for folder in folders {
                fs::create_dir_all(root.join(name).join(folder)).map_err(|_| IO)?;
            }
        }
    }
    if meta.databases.contains_key("forgejo") {
        for dir in ["repositories", "lfs", "attachments"] {
            fs::create_dir_all(root.join("forgejo").join(dir)).map_err(|_| IO)?;
        }
    }
    check_witness(cfg, g, &meta, &p.index)?;
    for v in views {
        g.check()?;
        database::pg(v.tx.commit().await)?;
    }
    g.check()?;
    let summary = json!({"quarantined":true,"instance":cfg.instance,"target":cfg.target,"package":p.index.package,
    "checkpoints":inventory.0,"storage":volume.kind(),"migration":g.permit.generation});
    save(&root.join("RESTORED-QUARANTINED.json"), &bytes(&summary)?)?;
    sync_dir(&root)?;
    Ok(summary)
}
impl Config {
    pub fn open(path: &Path) -> Result<Self> {
        require(path.is_absolute(), CONFIG)?;
        decode(&read_file(path, 1024 * 1024, true)?)
    }
    pub fn accepts(
        &self,
        gate: &Gate,
        authority: &[u8],
        instance: Uuid,
        package: &Path,
        schema: &str,
    ) -> Result<()> {
        let actor = &gate.permit;
        require(
            self.permit == gate.path
                && self.instance == instance
                && self.package == package
                && self.target == actor.target
                && self
                    .databases
                    .get("hotel")
                    .is_some_and(|v| v.schema == schema)
                && key_file(self.authority.as_ref().ok_or(CONFIG)?)? == authority
                && matches!(actor.scope.as_str(), "backup" | "restore"),
            CONFIG,
        )
    }
}
pub async fn run(cfg: &Config, gate: &Gate) -> Result<Value> {
    let scope = gate.permit.scope.as_str();
    if matches!(scope, "backup" | "restore") && env::var("FILE_BACKEND").as_deref() == Ok("s3") {
        for key in [
            "FILE_S3_ENDPOINT",
            "FILE_S3_BUCKET",
            "FILE_S3_PREFIX",
            "FILE_S3_ACCESS_KEY",
            "FILE_S3_SECRET_KEY",
            "FILE_S3_REGION",
        ] {
            require(
                env::var(key).is_ok_and(|v| !v.trim().is_empty()),
                "S3_INCOMPLETE",
            )?;
        }
    }
    require(cfg.package.is_absolute(), CONFIG)?;
    if matches!(scope, "backup" | "witness") {
        return backup(cfg, gate, scope == "witness").await;
    }
    let (key, authority) = keys(cfg)?;
    let p = Package::open(&cfg.package, cfg.instance, &authority, &key)?;
    p.verify_all(&|| gate.check())?;
    let meta: Meta = serde_json::from_value(p.manifest.metadata.clone()).map_err(|_| BAD)?;
    if scope == "verify" {
        gate.check()?;
        return Ok(p.index.summary());
    }
    require(
        p.index.revision == BUILD && p.index.channel == CHANNEL && p.index.version == VERSION,
        "VERSION_MISMATCH",
    )?;
    restore(cfg, gate, &std::sync::Arc::new(p), meta).await
}
pub async fn execute(scope: &str, path: &Path) -> Result<Value> {
    let cfg = Config::open(path)?;
    let gate = Gate::open(&cfg.permit, scope, cfg.instance)?;
    gate.claim()?;
    let result = run(&cfg, &gate).await;
    gate.audit(&result)?;
    result
}
