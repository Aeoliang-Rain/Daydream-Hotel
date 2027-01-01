//! Packages and local records are separate. Removing an authorization or
//! expiring an offline lease never discards existing local drafts.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ED25519, UnparsedPublicKey};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "record_cache.rs"]
pub(crate) mod record_cache;
const INVALID: &str = "OFFLINE_INTEGRITY";
const EXPIRED: &str = "OFFLINE_EXPIRED";
const STORAGE: &str = "LOCAL_STORAGE_UNAVAILABLE";
type Result<T> = std::result::Result<T, &'static str>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn sha(b: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, b)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v[name].as_str().ok_or(INVALID)
}
fn id(v: &Value) -> Result<String> {
    Ok(Uuid::parse_str(field(v, "dream")?)
        .map_err(|_| INVALID)?
        .to_string())
}
fn raw(v: &Value, key: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(field(v, key)?).map_err(|_| INVALID)
}
fn fresh(v: &Value, time: u64) -> Result<()> {
    let lease = &v["offline"];
    let at = lease["verifiedAt"].as_u64().ok_or(INVALID)?;
    if time.saturating_add(30) < at {
        return Err(EXPIRED);
    }
    match lease.get("validUntil") {
        Some(Value::Null) if v["result"]["requirements"]["offline"] == "unlimited" => Ok(()),
        Some(until) if until.as_u64().is_some_and(|x| x > time) => Ok(()),
        _ => Err(EXPIRED),
    }
}
// The trust anchor and lease metadata arrive only inside an authenticated
// response, protected locally by the platform vault. Guest calls cannot
// supply a public key, replacement body or new lease.
fn verify(instance: &str, dream: &str, reply: &Value) -> Result<String> {
    let mut package = reply["result"].clone();
    let proof = &reply["offline"]["proof"];
    if package["format"] != "daydream.dream/1"
        || package["protocolVersion"] != 5
        || package["manifestVersion"] != 1
        || package["sdk"] != 5
        || !matches!(
            package["requirements"]["offline"].as_str(),
            Some("verified" | "unlimited")
        )
    {
        return Err(INVALID);
    }
    let layers = package["layers"].as_object_mut().ok_or(INVALID)?;
    if layers.is_empty() {
        return Err(INVALID);
    }
    for layer in layers.values_mut() {
        if layer["role"] == "cloud" {
            if layer.get("body").is_some() {
                return Err(INVALID);
            }
        } else if layer["sha256"] != sha(&raw(layer, "body")?) {
            return Err(INVALID);
        }
        layer.as_object_mut().ok_or(INVALID)?.remove("body");
    }
    let hash = digest(&package);
    let rev = field(proof, "revision")?;
    let source = field(proof, "source")?;
    if rev.contains(['\n', '\r']) || source.contains(['\n', '\r']) {
        return Err(INVALID);
    }
    let signed = format!("ddh-program-v1\n{instance}\n{dream}\n{rev}\n{source}\n{hash}");
    UnparsedPublicKey::new(&ED25519, raw(proof, "key")?)
        .verify(signed.as_bytes(), &raw(proof, "signature")?)
        .map_err(|_| INVALID)?;
    Ok(hash)
}

// Each vault already binds one hotel, traveler and connection. No local
// labels, authorizations, or database records enter the hotel transport.
fn local_scope(request: &Value) -> Result<String> {
    let item = &request["resource"];
    let declaration = &item["privacy"];
    let contents = declaration["contents"].as_array().ok_or(INVALID)?;
    if item["classification"] != "private"
        || item["location"] != "local"
        || item["access"] != "owner"
        || !matches!(item["kind"].as_str(), Some("database" | "folder"))
        || declaration["revision"].as_u64().unwrap_or_default() == 0
        || !declaration["purpose"]
            .as_str()
            .is_some_and(|s| s.trim().chars().count() >= 3)
        || contents.is_empty()
        || contents.len() > 16
        || contents.iter().any(|s| {
            !s.as_str().is_some_and(|v| {
                v.trim().chars().count() >= 2
                    && !matches!(v.trim(), "个人信息" | "隐私数据" | "用于优化体验")
            })
        })
    {
        return Err("PRIVACY_DESCRIPTION_REQUIRED");
    }
    let material = json!([
        "local-choice-v1",
        request["dream"],
        item["kind"],
        item["id"],
        declaration["revision"],
        declaration["purpose"],
        contents,
        request["epoch"]
    ]);
    Ok(digest(&material))
}
// The server's review is necessary but not sufficient. The local backend
// independently checks that the reviewed edit is limited to one character.
fn limited_correction(prior: &Value, after: &Value) -> bool {
    let (Some(a), Some(b)) = (prior["contents"].as_array(), after["contents"].as_array()) else {
        return false;
    };
    if prior["purpose"] != after["purpose"]
        || prior["revision"] != after["revision"]
        || a.len() != b.len()
    {
        return false;
    }
    let mut edits = 0;
    for (old, new) in a.iter().zip(b) {
        let (Some(x), Some(y)) = (old.as_str(), new.as_str()) else {
            return false;
        };
        if x.chars().count() != y.chars().count() {
            return false;
        }
        edits += x.chars().zip(y.chars()).filter(|(l, r)| l != r).count();
    }
    edits == 1
}
// Only a disclosure built from the verified running package can be remembered.
// A missing digest must never produce a reusable "null" trust binding.
fn trust(request: &Value) -> Result<String> {
    let package = field(request, "digest")?;
    if package.len() != 64
        || !package.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || field(request, "local")?.is_empty()
        || field(request, "localDigest")?.is_empty()
        || request["epoch"].as_u64().is_none()
    {
        return Err(INVALID);
    }
    Ok(digest(&json!([
        request["local"],
        request["localDigest"],
        package
    ])))
}
fn clean(v: &Value) -> String {
    v.as_str().unwrap_or("来源未核实").chars().filter(|c|!c.is_control()&&!matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')).collect()
}
fn summary(request: &Value, changed: bool) -> Result<String> {
    let item = &request["resource"];
    let details = &item["privacy"];
    let items = details["contents"]
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .map(clean)
        .collect::<Vec<_>>()
        .join("、");
    let name = if request["interfaceLabel"].is_string() {
        clean(&request["interfaceLabel"])
    } else {
        clean(&request["frontend"])
    };
    let note = if changed {
        "梦境已升级或本地模块已变化，请重新确认。\n"
    } else {
        ""
    };
    Ok(format!(
        "{note}请确认允许以下梦境本地后端读取本地隐私数据。\n梦境　{}\n本地{}　{}\n用途（造梦者声明）　{}\n包含内容（造梦者声明）　{}\n当前前端实例　{}（{}）\n唯一业务消费者（梦境本地后端）　{}\n负责鉴权与提醒　白日梦酒店本地客户端\n选项：单次 / 单运行 / 永久（次要危险选项：鉴权方此后将不再提示，仅建议在你认为该数据不算隐私时开启）。\n关闭或返回将取消本次操作并保留草稿。",
        clean(&request["dream"]),
        if item["kind"] == "folder" {
            "文件夹"
        } else {
            "数据库"
        },
        clean(&item["label"]),
        clean(&details["purpose"]),
        items,
        name,
        clean(&request["frontend"]),
        clean(&request["local"])
    ))
}
impl Vault {
    fn preferences(&self) -> Result<serde_json::Map<String, Value>> {
        self.load("privacy-local")?
            .unwrap_or_else(|| json!({}))
            .as_object()
            .cloned()
            .ok_or(INVALID)
    }
    pub(crate) fn already_allowed(&self, request: &Value) -> Result<bool> {
        let key = local_scope(request)?;
        let binding = trust(request)?;
        Ok(self
            .preferences()?
            .get(&key)
            .is_some_and(|row| row["trust"] == binding))
    }
    fn read_decision(&self, request: &Value, ask: impl FnOnce(&str) -> i32) -> Result<i32> {
        let key = local_scope(request)?;
        let binding = trust(request)?;
        let remembered = self.preferences()?;
        if remembered
            .get(&key)
            .is_some_and(|entry| entry["trust"] == binding)
        {
            return Ok(1);
        }
        let changed = remembered.values().any(|entry| {
            entry["dream"] == request["dream"]
                && entry["resource"] == request["resource"]["id"]
                && entry["kind"] == request["resource"]["kind"]
                && entry["trust"] != binding
        });
        let message = summary(request, changed)?;
        match ask(&message) {
            code @ 1..=3 => Ok(code),
            _ => Err("LOCAL_PRIVACY_CANCELLED"),
        }
    }
    // The hotel attests only to a packaging correction. It cannot set a
    // preference. Keep the original local trust binding and epoch. If an
    // earlier choice was cleared there is nothing to transfer.
    pub(crate) fn review_open(&self, request: &Value, reply: &Value) -> Result<()> {
        let Some(reviews) = reply["privacyCorrections"]
            .as_array()
            .filter(|v| !v.is_empty())
        else {
            return Ok(());
        };
        let _guard = self.db.lock("privacy.lock", false).map_err(|_| STORAGE)?;
        let mut choices = self.preferences()?;
        let mut updated = false;
        for receipt in reviews {
            if receipt["toDigest"] != request["digest"]
                || receipt["fromDigest"] == request["digest"]
                || !receipt["fromDigest"]
                    .as_str()
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                continue;
            }
            let Some(item) = reply["result"]["resources"].as_array().and_then(|rows| {
                rows.iter().find(|r| {
                    r["location"] == "local"
                        && r["classification"] == "private"
                        && r["id"] == receipt["resource"]
                })
            }) else {
                continue;
            };
            let after = &item["privacy"];
            let prior = &receipt["previous"];
            if !limited_correction(prior, after) {
                continue;
            }
            let mut scope =
                json!({"dream":request["dream"],"epoch":reply["epoch"],"resource":item});
            let key = local_scope(&scope)?;
            scope["resource"]["privacy"] = prior.clone();
            let old = local_scope(&scope)?;
            if choices.contains_key(&key) {
                continue;
            }
            if let Some(mut entry) = choices.remove(&old) {
                entry["object"] = json!(key);
                entry["label"] = item["label"].clone();
                entry["declaration"] = after.clone();
                choices.insert(key, entry);
                updated = true;
            }
        }
        if updated {
            self.save("privacy-local", Value::Object(choices))?
        }
        Ok(())
    }
    pub(crate) fn remember_read(&self, request: &Value) -> Result<()> {
        let key = local_scope(request)?;
        let _guard = self.db.lock("privacy.lock", false).map_err(|_| STORAGE)?;
        let mut choices = self.preferences()?;
        let r = &request["resource"];
        choices.retain(|_, v| {
            v["dream"] != request["dream"] || v["resource"] != r["id"] || v["kind"] != r["kind"]
        });
        choices.insert(key.clone(),json!({
    "object": key,"dream":request["dream"],"resource":r["id"],"kind":r["kind"],"label":r["label"],
    "declaration":r["privacy"],"updated":now(),"trust":trust(request)?
   }));
        self.save("privacy-local", Value::Object(choices))
    }
    pub(crate) fn manage_read(&self, cmd: &str, request: &Value) -> Result<Value> {
        let _guard = self.db.lock("privacy.lock", false).map_err(|_| STORAGE)?;
        let mut choices = self.preferences()?;
        if cmd == "localPrivacyPreferences" {
            for item in choices.values_mut() {
                item.as_object_mut().ok_or(INVALID)?.remove("trust");
            }
            return Ok(Value::Array(choices.into_values().collect()));
        }
        if cmd != "forgetLocalPrivacy" {
            return Err(INVALID);
        }
        let object = field(request, "object")?;
        let cleared = choices.remove(object).is_some();
        if cleared {
            self.save("privacy-local", Value::Object(choices))?
        }
        Ok(json!({"cleared":cleared}))
    }
}
pub(crate) async fn confirm(vault: Vault, request: Value) -> Outcome<i32> {
    tokio::task::spawn_blocking(move || vault.read_decision(&request, crate::choices::private))
        .await
        .map_err(|_| unavailable())?
        .map_err(|e| fail(StatusCode::FORBIDDEN, e))
}

#[derive(Clone)]
pub(crate) struct Vault {
    db: Store,
    instance: String,
    user: String,
}
impl Binding {
    pub(crate) fn vault(&self) -> Option<Vault> {
        let p = self.expected.as_ref()?;
        if !self.policy.cache || !self.policy.remember || self.owner.as_ref() != Some(&p.user) {
            return None;
        }
        Vault::for_profile(p).ok()
    }
}
impl Vault {
    fn for_profile(p: &Profile) -> Result<Self> {
        let mut db = Store::open("traveler").map_err(|_| STORAGE)?;
        let label = digest(&json!([
            "dream-v1",
            db.label,
            p.instance,
            p.user,
            p.route.entry,
            p.id
        ]));
        db.dir = db.dir.join("dreams").join(&label);
        db.label = label;
        Ok(Self {
            db,
            instance: p.instance.clone(),
            user: p.user.clone(),
        })
    }
    fn file(&self, name: &str) -> Result<std::path::PathBuf> {
        if name.is_empty()
            || name.len() > 80
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(INVALID);
        }
        Ok(self.db.dir.join(name))
    }
    // Only ciphertext snapshots need room for the 16 MiB cache plus
    // serialization and the OS-protected envelope. Preserve all other caps.
    fn file_limit(name: &str) -> usize {
        if name.strip_prefix("sync-packets-").is_some_and(|id| Uuid::parse_str(id).is_ok()) {
            20 * 1024 * 1024
        } else {
            1_500_000
        }
    }
    pub(crate) fn load(&self, name: &str) -> Result<Option<Value>> {
        let path = self.file(name)?;
        if path.is_symlink() {
            return Err(INVALID);
        }
        let mut bytes = Vec::new();
        match File::open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(STORAGE),
            Ok(file) => file
                .take(Self::file_limit(name) as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| STORAGE)?,
        };
        if bytes.len() > Self::file_limit(name) {
            return Err(INVALID);
        }
        let mut value: Value = self.db.decode(&bytes).map_err(|_| INVALID)?;
        if value["name"] != name || value["scope"] != self.db.label {
            return Err(INVALID);
        }
        Ok(Some(value["data"].take()))
    }
    // Never silently keep an older, more permissive ledger after a
    // failed replace. Unlink requires no additional data blocks. If the
    // volume is read-only the caller must still report the storage fault.
    pub(crate) fn save_grants(&self, name: &str, data: Value) -> Result<()> {
        self.save(name, data).inspect_err(|_| {
            let _ = self.forget(name);
        })
    }
    pub(crate) fn save_vault_rule(&self, data:Value)->Result<()>{self.save("vault-policy",data)}
    pub(crate) fn save_sync_packets(&self, app: &str, data: Value) -> Result<()> {
        self.save(&format!("sync-packets-{app}"), data)
    }
    pub(crate) fn load_sync_packets(&self, app: &str) -> Result<Option<Value>> {
        self.load(&format!("sync-packets-{app}"))
    }
    pub(crate) fn forget_sync_packets(&self, app: &str) -> Result<()> {
        self.forget(&format!("sync-packets-{app}"))
    }
    fn save(&self, name: &str, data: Value) -> Result<()> {
        self.save_checked(name, data, &|| true)
    }
    fn save_checked(&self, name: &str, data: Value, valid: &dyn Fn() -> bool) -> Result<()> {
        let path = self.file(name)?;
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({"name":name,"scope":self.db.label,"data":data}))
                .map_err(|_| INVALID)?,
        );
        let bytes = self.db.seal(&body).map_err(|_| STORAGE)?;
        if bytes.len() > Self::file_limit(name) {
            return Err(STORAGE);
        }
        fs::create_dir_all(&self.db.dir).map_err(|_| STORAGE)?;
        let tmp = self.db.dir.join(format!("{}.new", Uuid::new_v4()));
        let f = File::create_new(&tmp).map_err(|_| STORAGE)?;
        let saved = (|| {
            let mut file = f;
            file.write_all(&bytes).map_err(|_| STORAGE)?;
            file.sync_all().map_err(|_| STORAGE)?;
            drop(file);
            // Publishing the staged revision is the commit boundary.
            if !valid() {
                return Err("DELEGATION_EXPIRED");
            }
            fs::rename(&tmp, &path).map_err(|_| STORAGE)
        })();
        if saved.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        saved
    }
    fn installed(&self) -> Result<Vec<String>> {
        if !self.db.dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = vec![];
        for row in fs::read_dir(&self.db.dir).map_err(|_| STORAGE)? {
            let name = row.map_err(|_| STORAGE)?.file_name();
            if let Some(uuid) = name
                .to_str()
                .and_then(|n| n.strip_prefix("package-"))
                .and_then(|v| Uuid::parse_str(v).ok())
            {
                ids.push(uuid.to_string())
            }
            if ids.len() > 32 {
                return Err(STORAGE);
            }
        }
        ids.sort();
        Ok(ids)
    }
    fn check_agreement(&self, dream: &str, hash: &str, lease: &Value) -> Result<()> {
        let doc = &lease["agreement"];
        let snapshot = &doc["snapshot"];
        if doc["account"] != self.user
            || doc["state"]["accepted"] != true
            || snapshot["instance"] != self.instance
            || snapshot["scope"] != format!("{dream}@{hash}")
            || !lease["issue"]
                .as_str()
                .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            || snapshot["digest"] != lease["issue"]
        {
            return Err("DREAM_TERMS_REQUIRED");
        }
        Ok(())
    }
    pub(crate) fn download(&self, request: &Value, reply: &Value) -> Result<Value> {
        let dream = id(request)?;
        let name = format!("package-{dream}");
        if !self.file(&name)?.exists() && self.installed()?.len() >= 32 {
            return Err("OFFLINE_LIMIT");
        }
        let hash = verify(&self.instance, &dream, reply)?;
        if request["digest"] != hash
            || reply["result"]["version"] != request["version"]
            || reply["state"] != "CURRENT"
            || reply["epoch"].as_i64().is_none()
        {
            return Err(INVALID);
        }
        fresh(reply, now())?;
        self.check_agreement(&dream, &hash, &reply["offline"])?;
        let mut data = reply.clone();
        data["digest"] = json!(hash);
        self.erase_cache(&dream)?;
        self.save(&name, data)?;
        self.status(&dream)
    }
    fn read_package(&self, dream: &str) -> Result<Value> {
        let value = self
            .load(&format!("package-{dream}"))?
            .ok_or("NOT_INSTALLED")?;
        if value["digest"] != verify(&self.instance, dream, &value)? {
            return Err(INVALID);
        }
        fresh(&value, now())?;
        self.check_agreement(dream, field(&value, "digest")?, &value["offline"])?;
        Ok(value)
    }
    pub(crate) fn status(&self, dream: &str) -> Result<Value> {
        let mut status = match self.read_package(dream) {
            Ok(v) => {
                json!({"installed":true,"digest":v["digest"],"validUntil":v["offline"]["validUntil"],"verifiedAt":v["offline"]["verifiedAt"]})
            }
            Err(e) => json!({"installed":false,"reason":e}),
        };
        if self.file(&format!("snapshot-{dream}"))?.is_file() {
            status["hasSnapshot"] = Value::Bool(true);
        }
        Ok(status)
    }
    pub(crate) fn discard(&self, dream: &str) -> Result<()> {
        self.forget(&format!("package-{dream}"))?;
        self.forget_sync_packets(dream)?;
        self.erase_cache(dream)
    }
    // The vault belongs to this hotel and traveler. Only offline grants and
    // remembered prompts expire. Keep authored records and their keys intact.
    fn withdraw(&self, dream: Option<&str>) -> Result<()> {
        if !self.db.dir.exists() {
            return Ok(());
        }
        let apps = match dream {
            Some(app) => vec![app.to_owned()],
            None => self.installed()?,
        };
        let mut result = Ok(());
        for app in apps {
            result = result.and(self.discard(&app));
        }
        let _guard = self.db.lock("privacy.lock", false).map_err(|_| STORAGE)?;
        if let Some(id) = dream {
            let mut choices = self.preferences()?;
            let size = choices.len();
            choices.retain(|_, row| row["dream"] != id);
            if size != choices.len() {
                self.save("privacy-local", Value::Object(choices))?;
            }
        } else {
            self.forget("privacy-local")?;
        }
        result
    }
    fn forget(&self, name: &str) -> Result<()> {
        let path = self.file(name)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(STORAGE),
        }
    }
    pub(crate) fn checked(&self, request: &Value, response: &Value) -> Result<()> {
        let dream = id(request)?;
        let name = format!("package-{dream}");
        let mut saved = match self.load(&name) {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(()),
            Err(INVALID) => return self.discard(&dream),
            Err(e) => return Err(e),
        };
        if saved["digest"] != request["digest"]
            || saved["result"]["version"] != request["version"]
        {
            return Ok(());
        }
        if saved["epoch"] != response["epoch"]
            || saved["offline"]["issue"] != response["offline"]["issue"]
            || response["offline"]["verifiedAt"].as_u64().is_none()
            || response["offline"]["revision"].as_u64().is_none()
            || !response["offline"].get("validUntil").is_some_and(|until| {
                until.is_u64() ||
                    (until.is_null() && saved["result"]["requirements"]["offline"] == "unlimited")
            })
        {
            return self.discard(&dream);
        }
        // Ignore an older response that arrived after a newer online validation.
        if response["offline"]["verifiedAt"].as_u64() < saved["offline"]["verifiedAt"].as_u64()
            || response["offline"]["revision"].as_u64() < saved["offline"]["revision"].as_u64()
        {
            return Ok(());
        }
        for key in ["verifiedAt", "validUntil", "revision"] {
            saved["offline"][key] = response["offline"][key].clone();
        }
        for key in ["state", "deadline", "target", "computeLimits", "vaultPolicy"] {
            saved[key] = response[key].clone();
        }
        self.save(&name, saved)
    }
    fn listing(&self, dream: &str) -> Result<Value> {
        let value = self.read_package(dream)?;
        let m = &value["result"];
        let proof = &value["offline"]["proof"];
        let permissions = permissions(m);
        Ok(
            json!({"id":dream,"title":proof["title"],"slug":proof["slug"],"summary":proof["summary"],"category":proof["category"],
            "uses":0,"online":0,"rating":null,"recommended":false,"published":null,"digest":value["digest"],"protocols":[5],
            "version":m["version"],"manifest":{"sdk":m["sdk"],"format":m["format"],"requirements":m["requirements"],
            "sdkVersion":m["sdkVersion"],"protocolVersion":m["protocolVersion"],"manifestVersion":m["manifestVersion"],"localModule":permissions.contains(&"localCompute"),"localObjects":device_runtime::has_local_objects(m),
            "playsAudio":permissions.contains(&"mediaPlayback")}}),
        )
    }
    pub(crate) fn catalog(&self) -> Result<Vec<Value>> {
        Ok(self
            .installed()?
            .iter()
            .filter_map(|id| self.listing(id).ok())
            .collect())
    }
    fn catalog_page(&self, request: &Value) -> Result<Value> {
        let number = |key: &str, default: u64, limit: u64| -> Result<usize> {
            let n = match request.get(key) {
                None => default,
                Some(v) => v.as_u64().ok_or(INVALID)?,
            };
            if n > limit {
                return Err(INVALID);
            }
            Ok(n as usize)
        };
        let limit = number("limit", 24, 48)?;
        let offset = number("offset", 0, i32::MAX as u64)?;
        if limit == 0 || !request.is_object() {
            return Err(INVALID);
        }
        let ids = match request.get("ids") {
            Some(v) => Some(
                v.as_array()
                    .filter(|a| a.len() <= 48)
                    .ok_or(INVALID)?
                    .iter()
                    .map(|id| {
                        let uuid = Uuid::parse_str(id.as_str().ok_or(INVALID)?).map_err(|_| INVALID)?;
                        Ok(uuid.to_string())
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
            None => None,
        };
        // Only read known package files. A request cannot select an arbitrary path.
        let items = self.installed()?
            .into_iter()
            .filter(|id| ids.as_ref().is_none_or(|list| list.contains(id)))
            .filter_map(|id| self.listing(&id).ok())
            .skip(offset)
            .take(limit)
            .collect::<Vec<_>>();
        Ok(Value::Array(items))
    }
    pub(crate) fn offline(&self, command: &str, request: &Value) -> Result<Value> {
        match command {
            "catalog" => return self.catalog_page(request),
            "reviews" => return Ok(json!([])),
            "close" => return Ok(json!({"closed":true})),
            "open" | "permissions" | "check" | "legalRead" => {}
            _ => return Err("OFFLINE"),
        }
        let dream = id(request)?;
        let mut package = self.read_package(&dream)?;
        if command == "permissions" {
            return Ok(json!(permissions(&package["result"])));
        }
        if command == "legalRead" {
            if request.get("version").is_some() || request["digest"] != package["digest"] {
                return Err("DREAM_TERMS_REQUIRED");
            }
            let doc = &package["offline"]["agreement"];
            return Ok(
                json!({"snapshot":doc["snapshot"],"state":doc["state"],"history":[],
                "readOnly":true,"verifiedAt":package["offline"]["verifiedAt"]}),
            );
        }
        if package["digest"] != request["digest"]
            || package["result"]["version"] != request["version"]
            || request["sdk"] != 5
            || request["protocolVersion"] != 5
            || request["manifestVersion"] != 1
            || request["download"] == true
        {
            return Err(INVALID);
        }
        package["offline"]["proof"] = Value::Null;
        package["offline"]["agreement"] = Value::Null;
        if command == "check" {
            package["result"] = Value::Null
        }
        Ok(package)
    }
}
fn permissions(v: &Value) -> Vec<&'static str> {
    let mut p = vec!["open"];
    if v["layers"]
        .as_object()
        .is_some_and(|x| x.values().any(|l| l["role"] == "local"))
    {
        p.push("localCompute")
    }
    if v["actions"]
        .as_array()
        .is_some_and(|x| x.iter().any(|a| a["permission"] == "media.control"))
    {
        p.push("mediaPlayback")
    }
    if v["requirements"]["localState"].is_string() || device_runtime::has_local_objects(v) {
        p.push("localState")
    }
    p
}
#[path = "attachments.rs"]
mod attachments;
impl device_runtime::Journal for Vault {
    fn read_file(&self, key: &str) -> Result<(Value, Vec<u8>)> {
        self.read_folder_file(key)
    }
    fn replace_file(
        &self,
        key: &str,
        previous: Option<&str>,
        next: Option<(&Value, &[u8])>,
    ) -> Result<()> {
        self.replace_folder_file(key, previous, next)
    }
    fn read(&self, key: &str) -> Result<(u64, Value)> {
        let Some(v) = self.load(&format!("db-{key}"))? else {
            return Ok((0, json!({})));
        };
        if v["user"] != self.user || v["instance"] != self.instance || !v["state"].is_object() {
            return Err(INVALID);
        }
        Ok((v["revision"].as_u64().ok_or(INVALID)?, v["state"].clone()))
    }
    fn commit(&self, key: &str, previous: u64, state: &Value) -> Result<()> {
        self.commit_checked(key, previous, state, &|| true)
    }
    fn commit_checked(
        &self,
        key: &str,
        previous: u64,
        state: &Value,
        valid: &dyn Fn() -> bool,
    ) -> Result<()> {
        let _guard = self.db.lock("records.lock", false).map_err(|_| STORAGE)?;
        if self.read(key)?.0 != previous {
            return Err("LOCAL_WRITE_CONFLICT");
        }
        self.save_checked(
            &format!("db-{key}"),
            json!({"user":self.user,"instance":self.instance,"revision":previous+1,"state":state}),
            valid,
        )
    }
}

impl Binding {
    pub(crate) fn can_disconnect(&self) -> bool {
        self.expected
            .as_ref()
            .is_some_and(|p| p.session.is_some() && p.policy.cache && p.policy.stay)
    }
}
async fn blocking<F>(op: F) -> Outcome<Value>
where
    F: FnOnce() -> Result<Value> + Send + 'static,
{
    tokio::task::spawn_blocking(op)
        .await
        .map_err(|_| unavailable())?
        .map_err(|e| fail(StatusCode::CONFLICT, e))
}
pub(crate) async fn dispatch(binding: &Binding, cmd: &str, request: Value) -> Outcome<Value> {
    if cmd == "me" && binding.can_disconnect() {
        let p = binding.expected.as_ref().ok_or_else(unavailable)?;
        let vault = Vault::for_profile(p).map_err(|_| unavailable())?;
        let mut me = json!({"id":p.user,"name":p.name,"product":"traveler","instance":p.instance,
            "revision":0,"version":"离线","channel":"本机","loginChoices":{"cloudPrivacy":false}});
        return blocking(move || {
            let items = vault.catalog()?;
            if items.is_empty() {
                return Err("OFFLINE_UNAVAILABLE");
            }
            me["favorites"] = json!(items.iter().map(|v| v["id"].clone()).collect::<Vec<_>>());
            Ok(me)
        })
        .await;
    }
    if cmd == "offlineStatus" && !binding.can_disconnect() {
        return Ok(
            json!({"reason":"CACHE_DISABLED","installed":false,"canStore":binding.vault().is_some()}),
        );
    }
    let Some(vault) = binding.vault() else {
        return if cmd == "offlineStatus" {
            Ok(json!({"reason":"CACHE_DISABLED","installed":false,"canStore":false}))
        } else {
            Err(unavailable())
        };
    };
    let cmd = cmd.to_owned();
    blocking(move || match cmd.as_str() {
        "offlineStatus" => {
            let mut status = vault.status(&id(&request)?)?;
            status["canStore"] = json!(true);
            Ok(status)
        }
        "clearCloudSnapshot" => {
            let dream = id(&request)?;
            vault.erase_cache(&dream)?;
            vault.status(&dream)
        }
        "removeDownload" => {
            vault.discard(&id(&request)?)?;
            Ok(json!({"installed":false}))
        }
        _ => vault.offline(&cmd, &request),
    })
    .await
}
pub(crate) async fn download(binding: &Binding, request: Value, response: Value) -> Outcome<Value> {
    if !binding.can_disconnect() {
        return Err(fail(StatusCode::CONFLICT, "CACHE_DISABLED"));
    }
    let vault = binding.vault().ok_or_else(unavailable)?;
    blocking(move || vault.download(&request, &response)).await
}
// Check even expired leases, since legitimate packages may be renewed.
// Reads and writes of the local records are intentionally not part of this flow.
pub(crate) async fn probes(binding: &Binding) -> Outcome<Vec<Value>> {
    let Some(vault) = binding.vault() else {
        return Ok(Vec::new());
    };
    tokio::task::spawn_blocking(move || -> Result<Vec<Value>> {
        let mut probes = Vec::new();
        for dream in vault.installed()? {
            // Reconnect only renews the package, never cached data permissions.
            vault.erase_cache(&dream)?;
            let data = match vault.load(&format!("package-{dream}")) {
                Ok(Some(v)) => v,
                Ok(None) => continue,
                Err(INVALID) => {
                    vault.discard(&dream)?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if verify(&vault.instance, &dream, &data).is_err() {
                vault.discard(&dream)?;
                continue;
            }
            probes.push(
                json!({"dream":dream,"digest":data["digest"],"version":data["result"]["version"],
               "sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":"0.7.0","validationOnly":true}),
            );
        }
        Ok(probes)
    })
    .await
    .map_err(|_| unavailable())?
    .map_err(|e| fail(StatusCode::CONFLICT, e))
}
pub(crate) async fn refresh(binding: &Binding, request: &Value, response: &Value) -> Outcome<()> {
    let Some(vault) = binding.vault() else {
        return Ok(());
    };
    let mut summary = json!({});
    for k in ["state", "deadline", "target", "epoch", "offline", "computeLimits", "vaultPolicy"] {
        summary[k] = response[k].clone();
    }
    let req = request.clone();
    blocking(move || {
        vault.checked(&req, &summary)?;
        Ok(Value::Null)
    })
    .await?;
    Ok(())
}
pub(crate) async fn withdrawn(binding: &Binding, cookie: &str, dream: Option<String>) -> Outcome<()> {
    // An expired saved login can be declined by the hotel before identify().
    // Only invalidate its exact saved profile. A fresh login is not that profile.
    let Some(profile) = binding.expected.as_ref().filter(|p| {
        binding.owner.as_ref() == Some(&p.user) || binding.borrowed_session(cookie)
    }) else {
        return Ok(());
    };
    let vault = Vault::for_profile(profile).map_err(|_| unavailable())?;
    blocking(move || {
        vault.withdraw(dream.as_deref())?;
        Ok(Value::Null)
    })
    .await?;
    Ok(())
}
pub(crate) async fn denied(binding: &Binding, request: &Value) -> Outcome<()> {
    let Some(vault) = binding.vault() else {
        return Ok(());
    };
    let Ok(dream) = id(request) else {
        return Ok(());
    };
    blocking(move || {
        vault.discard(&dream)?;
        Ok(Value::Null)
    })
    .await?;
    Ok(())
}

#[cfg(all(test, windows))]
pub(super) mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    fn key() -> String {
        Uuid::new_v4().to_string()
    }
    fn reopen_test_vault(vault: Vault) -> Vault {
        // The isolated store contains only the directory and scope label.
        let db = vault.db.clone();
        let user = vault.user.clone();
        let instance = vault.instance.clone();
        drop(vault);
        Vault { db, user, instance }
    }

    #[test]
    fn journal_cancellation_before_publish_keeps_prior_revision() {
        use crate::device_runtime::Journal;
        let (vault, _, _) = fixture();
        let key = "lease-test";
        let good = json!({"state":"persisted"});
        assert_eq!(vault.read(key).unwrap(), (0, json!({})));
        assert_eq!(vault.commit_checked(key, 0, &good, &|| true), Ok(()));
        let vault = reopen_test_vault(vault);
        assert_eq!(vault.read(key).unwrap(), (1, good.clone()));

        // Cancellation and expiry both invalidate the publication check.
        let cancelled = vault.commit_checked(key, 1, &json!({"state":"discarded"}), &|| false);
        assert_eq!(cancelled, Err("DELEGATION_EXPIRED"));
        let vault = reopen_test_vault(vault);
        assert_eq!(vault.read(key).unwrap(), (1, good.clone()));

        // Retrying the accepted write with its old revision is not a second success.
        let retry = vault.commit_checked(key, 0, &good, &|| true);
        assert_eq!(retry, Err("LOCAL_WRITE_CONFLICT"));
        let vault = reopen_test_vault(vault);
        assert_eq!(vault.read(key).unwrap(), (1, good));
        assert!(
            fs::read_dir(&vault.db.dir).unwrap().all(|v| !v
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".new"))
        );
        vault.forget("db-lease-test").unwrap();
        let _ = fs::remove_file(vault.db.dir.join("records.lock"));
        fs::remove_dir(vault.db.dir).unwrap();
    }

    #[test]
    fn failed_grant_update_invalidates_old_copy_only() {
        let (vault, _, _) = fixture();
        let name = "automation-v1";
        vault.save("other", json!(true)).unwrap();
        vault.save_grants(name, json!({"active":true})).unwrap();
        assert!(vault.load(name).unwrap().is_some());
        assert!(
            vault
                .save_grants(name, json!("x".repeat(1_500_001)))
                .is_err()
        );
        assert!(vault.load(name).unwrap().is_none());
        assert_eq!(vault.load("other").unwrap(), Some(json!(true)));
        vault.forget("other").unwrap();
        fs::remove_dir(vault.db.dir).unwrap();
    }
    fn fixture() -> (Vault, Value, Value) {
        make_fixture(false)
    }
    fn make_fixture(private: bool) -> (Vault, Value, Value) {
        fixture_with_cloud(private, false)
    }
    fn fixture_with_cloud(private: bool, cloud: bool) -> (Vault, Value, Value) {
        let user = key();
        let instance = key();
        let store = Vault {
            db: Store {
                dir: std::env::temp_dir().join(format!("ddh-test-{}", key())),
                label: digest(&json!(key())),
            },
            user,
            instance,
        };
        let (request, response) = signed_notes(&store, private, cloud);
        (store, request, response)
    }

    pub(in crate::profiles) fn signed_notes(
        store: &Vault,
        private: bool,
        cloud: bool,
    ) -> (Value, Value) {
        let dream = key();
        let instance = &store.instance;
        let pair = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let mut manifest: Value =
            serde_json::from_slice(include_bytes!("../../fixtures/programs/notes/dream.json")).unwrap();
        for name in ["notes.list", "notes.append"] {
            assert!(manifest["actions"].as_array().unwrap().iter().any(|a|
                a["name"] == name && a["audience"] == json!(["ui", "ai"])));
        }
        if private {
            manifest["resources"][0]["classification"] = json!("private");
            manifest["resources"][0]["privacy"] =
                json!({"purpose":"编写私人日记","contents":["日记正文","记录日期"],"revision":1});
        }
        if cloud {
            manifest["resources"].as_array_mut().unwrap().push(json!({
                "id":"prefs","location":"cloud","label":"偏好","kind":"database","encrypted":false,
                "classification":"ordinary","access":"owner","schema":{"version":1,"kv":true}
            }));
        }
        let report: Value =
            serde_json::from_slice(include_bytes!("../../fixtures/programs/notes/dream.lock.json")).unwrap();
        let mut package = manifest.clone();
        for layer in package["layers"].as_object_mut().unwrap().values_mut() {
            layer.as_object_mut().unwrap().remove("body");
        }
        let hash = digest(&package);
        if !private && !cloud {
            assert_eq!(json!(hash), report["packageManifestDigest"])
        }
        let revision = "4".repeat(64);
        let src = "https://example.invalid/notes";
        let message = format!("ddh-program-v1\n{instance}\n{dream}\n{revision}\n{src}\n{hash}");
        let proof = json!({"source":src,"revision":revision,"key":URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            "signature":URL_SAFE_NO_PAD.encode(pair.sign(message.as_bytes()).as_ref()),"title":"测试便笺","slug":"notes","category":"测试","summary":"验证"});
        let response = json!({"state":"CURRENT","target":hash,"result":manifest,"epoch":1,
            "offline":{"verifiedAt":now(),"validUntil":now()+604800,"proof":proof,"revision":0,
                "issue":"a".repeat(64), "agreement":{"account":store.user, "state":{"accepted":true,"choices":{}},
                    "snapshot":{"instance":instance,"scope":format!("{dream}@{hash}"),"digest":"a".repeat(64)}}}});
        let request = json!({"dream":dream,"version":"0.1.0","sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":"0.7.0","digest":hash});
        (request, response)
    }
    #[test]
    fn downloaded_agreement_is_read_only_bound_and_expires_with_the_artifact() {
        let (vault, q, data) = fixture();
        let mut bad = data.clone();
        bad["offline"]["agreement"]["account"] = json!(key());
        assert!(vault.download(&q, &bad).is_err());
        bad = data.clone();
        bad["offline"]["agreement"]["state"]["accepted"] = json!(false);
        assert!(vault.download(&q, &bad).is_err());
        vault.download(&q, &data).unwrap();
        let read = json!({"dream":q["dream"],"digest":q["digest"]});
        let doc = vault.offline("legalRead", &read).unwrap();
        assert_eq!(doc["readOnly"], true);
        assert_eq!(doc["state"]["accepted"], true);
        assert!(vault.offline("legalChoice", &read).is_err());
        assert!(
            vault
                .offline(
                    "legalRead",
                    &json!({"dream":q["dream"],"digest":"b".repeat(64)})
                )
                .is_err()
        );
        assert!(vault.offline("open", &q).unwrap()["offline"]["agreement"].is_null());
        let mut changed = data;
        changed["offline"]["issue"] = json!("b".repeat(64));
        vault.checked(&q, &changed).unwrap();
        assert!(vault.offline("legalRead", &read).is_err());
        assert!(vault.offline("open", &q).is_err());
        fs::remove_dir(vault.db.dir).unwrap();
    }

    #[tokio::test]
    async fn expired_notes_require_a_live_recheck_and_keep_the_last_local_revision() {
        let (vault, q, data) = fixture();
        let app = id(&q).unwrap();
        let legal = json!({"dream":app,"digest":q["digest"]});
        assert_eq!(
            vault.offline("legalRead", &legal).unwrap_err(),
            "NOT_INSTALLED"
        );
        let mut no_consent = data.clone();
        no_consent["offline"]["agreement"]["state"]["accepted"] = json!(false);
        assert_eq!(
            vault.download(&q, &no_consent).unwrap_err(),
            "DREAM_TERMS_REQUIRED"
        );
        assert!(vault.catalog().unwrap().is_empty());

        vault.download(&q, &data).unwrap();
        let saved = run(&vault, &q, "notes.append", json!({"text":"随行草稿"})).await;
        assert_eq!(saved["revision"], 1);
        let mut expired = data.clone();
        expired["offline"]["validUntil"] = json!(now());
        vault.checked(&q, &expired).unwrap();
        assert!(vault.catalog().unwrap().is_empty());
        assert_eq!(vault.status(&app).unwrap()["reason"], EXPIRED);
        assert_eq!(vault.offline("legalRead", &legal).unwrap_err(), EXPIRED);
        assert_eq!(vault.offline("open", &q).unwrap_err(), EXPIRED);

        vault.checked(&q, &data).unwrap();
        assert_eq!(
            vault.offline("legalRead", &legal).unwrap()["readOnly"],
            true
        );
        vault.withdraw(Some(&app)).unwrap();
        assert_eq!(
            vault.offline("legalRead", &legal).unwrap_err(),
            "NOT_INSTALLED"
        );
        assert_eq!(vault.offline("open", &q).unwrap_err(), "NOT_INSTALLED");
        vault.download(&q, &data).unwrap();
        let read = run(&vault, &q, "notes.list", json!({})).await;
        assert_eq!(read["value"]["lines"], json!(["随行草稿"]));
        assert_eq!(read["revision"], 1);
        fs::remove_dir_all(vault.db.dir).unwrap();
    }

    #[tokio::test]
    async fn seven_day_launch_lease_only_renews_after_matching_live_validation() {
        let (vault, request, mut data) = fixture();
        let app = id(&request).unwrap();
        let start = now() - 60;
        let end = start + 7 * 24 * 60 * 60;
        data["offline"]["verifiedAt"] = json!(start);
        data["offline"]["validUntil"] = json!(end);
        vault.download(&request, &data).unwrap();
        run(&vault, &request, "notes.append", json!({"text":"离线手记"})).await;
        assert!(fresh(&data, end - 1).is_ok());
        assert_eq!(fresh(&data, end), Err(EXPIRED));
        for _ in 0..2 {
            assert!(!vault.catalog().unwrap().is_empty());
            vault.offline("open", &request).unwrap();
            vault.offline("check", &request).unwrap();
            assert_eq!(vault.status(&app).unwrap()["validUntil"], end);
        }
        let mut live = data.clone();
        live["offline"]["verifiedAt"] = json!(start + 30);
        live["offline"]["validUntil"] = json!(end + 30);
        for field in ["digest", "version"] {
            let mut other = request.clone();
            other[field] = json!("other");
            vault.checked(&other, &live).unwrap();
            assert_eq!(vault.status(&app).unwrap()["validUntil"], end);
        }
        vault.checked(&request, &live).unwrap();
        assert_eq!(vault.status(&app).unwrap()["validUntil"], end + 30);
        vault.checked(&request, &data).unwrap();
        assert_eq!(vault.status(&app).unwrap()["validUntil"], end + 30);
        let mut rollback = live.clone();
        rollback["epoch"] = json!(2);
        vault.checked(&request, &rollback).unwrap();
        assert!(vault.offline("open", &request).is_err());
        vault.download(&request, &rollback).unwrap();
        let draft = run(&vault, &request, "notes.list", json!({})).await;
        assert_eq!(draft["value"]["lines"], json!(["离线手记"]));
        assert_eq!(draft["revision"], 1);
        fs::remove_dir_all(vault.db.dir).unwrap();
    }

    #[test]
    fn cloud_snapshot_expires_without_removing_local_drafts() {
        let (vault, mut q, data) = fixture_with_cloud(true, true);
        let app = id(&q).unwrap();
        vault.download(&q, &data).unwrap();
        let reply = json!({"value":"blue","revision":"r","cache":{"updatedAt":now(),"validUntil":now()+600,"source":"hotel"}});
        q["epoch"] = json!(1);
        q["resource"] = json!("prefs");
        q["operation"] = json!({"kind":"cacheGet","key":"accent"});
        vault.save("local-draft", json!("pending")).unwrap();
        assert_eq!(vault.cache_io(&q, None), Err("CACHE_MISS"));
        assert_eq!(vault.cache_io(&q, Some(reply.clone())).unwrap(), reply);
        let copy = vault.cache_io(&q, None).unwrap();
        assert_eq!(copy["value"], "blue");
        assert_eq!(copy["cache"]["source"], "device");
        assert_eq!(copy["cache"]["validUntil"], reply["cache"]["validUntil"]);
        for (k, bad) in [
            ("digest", json!("stale")),
            ("resource", json!("entries")),
            ("epoch", json!(2)),
            ("operation", json!({"kind":"cacheGet","key":"other"})),
        ] {
            let mut wrong = q.clone();
            wrong[k] = bad;
            assert!(vault.cache_io(&wrong, None).is_err());
        }
        let (other, _, _) = fixture_with_cloud(false, true);
        assert_eq!(other.cache_io(&q, None), Err("NOT_INSTALLED"));
        let file = format!("snapshot-{app}");
        // Even if two encrypted files are copied into a different account's
        // directory on the same device, the vault label must still match.
        fs::create_dir_all(&other.db.dir).unwrap();
        for name in [file.clone(), format!("package-{app}")] {
            fs::copy(vault.file(&name).unwrap(), other.file(&name).unwrap()).unwrap();
        }
        assert_eq!(other.cache_io(&q, None), Err(INVALID));
        other.discard(&app).unwrap();
        fs::remove_dir(other.db.dir).unwrap();
        let mut saved = vault.load(&file).unwrap().unwrap();
        let cache =
            &mut saved.as_object_mut().unwrap().values_mut().next().unwrap()["reply"]["cache"];
        cache["updatedAt"] = json!(now() - 30);
        cache["validUntil"] = json!(now() - 1);
        vault.save(&file, saved).unwrap();
        assert_eq!(vault.cache_io(&q, None), Err("CACHE_MISS"));
        let mut huge = reply.clone();
        huge["value"] = json!("x".repeat(262144));
        assert_eq!(vault.cache_io(&q, Some(huge)), Err("CACHE_LIMIT"));
        let mut clear = q.clone();
        clear["operation"] = json!({"kind":"cacheClear"});
        vault.cache_io(&q, Some(reply.clone())).unwrap();
        assert_eq!(vault.cache_io(&clear, None).unwrap()["cleared"], true);
        assert_eq!(vault.cache_io(&q, None), Err("CACHE_MISS"));
        vault.cache_io(&q, Some(reply)).unwrap();
        let mut changed = data;
        changed["epoch"] = json!(2);
        vault.checked(&q, &changed).unwrap();
        assert!(vault.load(&file).unwrap().is_none());
        assert_eq!(vault.load("local-draft").unwrap(), Some(json!("pending")));
        vault.forget("local-draft").unwrap();
        fs::remove_dir(vault.db.dir).unwrap();
    }
    #[test]
    fn digest_signature_user_and_expiry() {
        let (vault, r, mut data) = fixture();
        let app = id(&r).unwrap();
        assert!(verify(&key(), &app, &data).is_err());
        assert!(verify(&vault.instance, &key(), &data).is_err());
        assert_eq!(fresh(&data, now() + 604801).unwrap_err(), EXPIRED);
        let mut altered = data.clone();
        altered["result"]["layers"]["main"]["body"] = json!("YQ");
        assert_eq!(vault.download(&r, &altered).unwrap_err(), INVALID);
        altered = data.clone();
        altered["result"]["version"] = json!("0.1.1");
        assert_eq!(vault.download(&r, &altered).unwrap_err(), INVALID);
        data["offline"]["validUntil"] = Value::Null;
        assert_eq!(vault.download(&r, &data).unwrap_err(), EXPIRED);
        assert!(!vault.db.dir.exists());
    }
    pub(in crate::profiles) async fn run(
        vault: &Vault,
        r: &Value,
        name: &str,
        input: Value,
    ) -> Value {
        let (runs, body) = prepare_call(vault, r, name, input, Arc::new(vault.clone())).await;
        runs.call(body).await.unwrap()
    }

    async fn prepare_call(
        vault: &Vault,
        r: &Value,
        name: &str,
        input: Value,
        storage: Arc<dyn device_runtime::Journal>,
    ) -> (device_runtime::Sessions, Value) {
        let mut runs = device_runtime::Sessions::default();
        runs.bind(storage);
        let mut reply = vault.offline("open", r).unwrap();
        runs.accepted("open", r, &mut reply).await.unwrap();
        let mut body = r.clone();
        body["method"] = json!("attach");
        body["frontend"] = json!("main");
        body["session"] = reply["local"]["session"].clone();
        body["owner"] = reply["local"]["owner"].clone();
        body["epoch"] = reply["epoch"].clone();
        let link = runs.call(body.clone()).await.unwrap();
        body["channel"] = link["channel"].clone();
        body["method"] = json!("invoke");
        body["name"] = json!(name);
        body["input"] = input;
        body["request"] = json!(key());
        body["version"] = json!(1);
        let probe = runs.probe(&body).unwrap().unwrap();
        assert!(!probe.to_string().contains("旅行草稿"));
        let mut check = vault.offline("check", &probe).unwrap();
        runs.accepted("check", &probe, &mut check).await.unwrap();
        (runs, body)
    }

    #[tokio::test]
    async fn journal_replays_only_published_notes_and_keeps_one_revision_on_reopen() {
        use crate::device_runtime::Journal;

        // The runtime checks its own lease first. Expire the write at the
        // real store's publication boundary, after the staged file is synced.
        struct Expired(Vault);
        impl Journal for Expired {
            fn read(&self, key: &str) -> Result<(u64, Value)> {
                self.0.read(key)
            }
            fn commit(&self, key: &str, previous: u64, value: &Value) -> Result<()> {
                self.0.commit_checked(key, previous, value, &|| false)
            }
        }

        let (vault, r, data) = fixture();
        vault.download(&r, &data).unwrap();
        {
            let (runs, body) = prepare_call(
                &vault,
                &r,
                "notes.append",
                json!({"text":"已保存"}),
                Arc::new(vault.clone()),
            )
            .await;
            let mut receipt = runs.call(body.clone()).await.unwrap();
            assert_eq!(receipt["revision"], 1);
            assert!(receipt.get("replayed").is_none());
            receipt["replayed"] = json!(true);
            assert_eq!(runs.call(body).await.unwrap(), receipt);
        }
        {
            let (runs, body) = prepare_call(
                &vault,
                &r,
                "notes.append",
                json!({"text":"未发布"}),
                Arc::new(Expired(vault.clone())),
            )
            .await;
            for _ in 0..2 {
                assert_eq!(runs.call(body.clone()).await, Err("DELEGATION_EXPIRED"));
            }
        }
        let vault = reopen_test_vault(vault);
        let read = run(&vault, &r, "notes.list", json!({})).await;
        assert_eq!(read["value"]["lines"], json!(["已保存"]));
        assert_eq!(read["revision"], 1);
        fs::remove_dir_all(vault.db.dir).unwrap();
    }

    #[tokio::test]
    async fn signed_notes_share_one_account_journal_with_authorized_tool_actions() {
        use crate::login_policy::{LoginPreset, UnifiedLoginPolicy};
        let personal = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        let script = UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
        assert_eq!(personal.retention, script.retention);
        let (vault, req, package) = fixture();
        vault.download(&req, &package).unwrap();
        let app = req["dream"].as_str().unwrap().to_owned();
        // Attach before the manual write so a stale in-memory snapshot
        // cannot accidentally make this pass.
        let (runs, body) = prepare_call(
            &vault, &req, "notes.append", json!({"text":"工具续记"}), Arc::new(vault.clone()),
        ).await;
        let exposed = runs.exposed(&app, "ai").unwrap();
        assert!(exposed["actions"].as_array().unwrap().iter().any(|a|
            a["name"]=="notes.append" && a["localState"]=="entries"));
        assert!(runs.exposed(&app, "dream").unwrap()["actions"].as_array().unwrap().is_empty());
        let first = run(&vault, &req, "notes.append", json!({"text":"手动首笔"})).await;
        assert_eq!(first["revision"], 1);
        assert!(runs.perform(app.clone(), "ai", body.clone(), || false).await.is_err());
        let next = runs.perform(app.clone(), "ai", body.clone(), || true).await.unwrap();
        assert_eq!(next["revision"], 2);
        assert_eq!(next["value"]["lines"],json!(["手动首笔","工具续记"]));
        runs.forget(&req["dream"]);
        assert!(runs.perform(app, "ai", body, || true).await.is_err());
        let vault = reopen_test_vault(vault);
        let manual = run(&vault, &req, "notes.list", json!({})).await;
        assert_eq!(manual["revision"], 2);
        assert_eq!(manual["value"]["lines"],json!(["手动首笔","工具续记"]));
        let mut other = vault.clone();
        other.user = key();
        let key = digest(&json!(["local-db-v1",req["dream"],"entries"]));
        assert_eq!(device_runtime::Journal::read(&vault, &key).unwrap().0, 2);
        assert!(device_runtime::Journal::read(&other, &key).is_err());
        fs::remove_dir_all(vault.db.dir).unwrap();
    }

    #[tokio::test]
    async fn signed_private_notes_are_gated_by_native_read_and_frontend_lifetime() {
        let (vault, r, data) = make_fixture(true);
        vault.download(&r, &data).unwrap();
        let mut runs = device_runtime::Sessions::default();
        runs.bind(Arc::new(vault.clone()));
        let mut reply = vault.offline("open", &r).unwrap();
        runs.accepted("open", &r, &mut reply).await.unwrap();
        assert!(runs.exposed(r["dream"].as_str().unwrap(),"ai").unwrap()["actions"]
            .as_array().unwrap().is_empty());
        let mut attach = r.clone();
        attach["method"] = json!("attach");
        attach["frontend"] = json!("main");
        attach["session"] = reply["local"]["session"].clone();
        attach["owner"] = reply["local"]["owner"].clone();
        attach["epoch"] = reply["epoch"].clone();
        let mut body = attach.clone();
        body["channel"] = runs.call(attach.clone()).await.unwrap()["channel"].clone();
        body["method"] = json!("invoke");
        body["name"] = json!("notes.append");
        body["input"] = json!({"text":"不会发往酒店"});
        body["request"] = json!(key());
        body["version"] = json!(1);
        body["allow"] = json!(true);
        body["privacy"] = json!("remember");
        let scope = runs.disclosure(&body).unwrap().unwrap();
        assert_eq!(scope["digest"], r["digest"]);
        let mut missing = scope.clone();
        missing.as_object_mut().unwrap().remove("digest");
        assert_eq!(vault.remember_read(&missing), Err(INVALID));
        assert_eq!(vault.already_allowed(&missing), Err(INVALID));
        assert_eq!(vault.read_decision(&missing, |_| panic!("missing digest")), Err(INVALID));
        assert!(!scope.to_string().contains("不会发往酒店"));
        assert!(
            !runs
                .probe(&body)
                .unwrap()
                .unwrap()
                .to_string()
                .contains("不会发往酒店")
        );
        assert_eq!(
            runs.call(body.clone()).await.unwrap_err(),
            "LOCAL_PRIVACY_REQUIRED"
        );
        assert_eq!(
            vault
                .read_decision(&scope, |msg| {
                    assert!(msg.contains("日记正文"));
                    0
                })
                .unwrap_err(),
            "LOCAL_PRIVACY_CANCELLED"
        );
        assert_eq!(vault.read_decision(&scope, |_| 1), Ok(1));
        let answer = runs
            .call_approved(body.clone(), Some((scope.clone(), false)))
            .await
            .unwrap();
        assert_eq!(answer["revision"], 1);
        assert!(runs.disclosure(&body).unwrap().is_none());
        assert_eq!(runs.call(body.clone()).await.unwrap()["replayed"], true);
        body["request"] = json!(key());
        body["name"] = json!("notes.list");
        body["input"] = json!({});
        let next = runs.disclosure(&body).unwrap().unwrap();
        assert_eq!(
            runs.call_approved(body.clone(), Some((scope.clone(), true)))
                .await
                .unwrap_err(),
            "OPERATION_DENIED"
        );
        let answer = runs
            .call_approved(body.clone(), Some((next.clone(), true)))
            .await
            .unwrap();
        assert_eq!(answer["value"]["lines"], json!(["不会发往酒店"]));
        assert!(vault.preferences().unwrap().is_empty());
        body["request"] = json!(key());
        assert!(runs.disclosure(&body).unwrap().is_none());
        runs.call(body.clone()).await.unwrap();
        body["channel"] = runs.call(attach).await.unwrap()["channel"].clone();
        let renewed = runs.disclosure(&body).unwrap().unwrap();
        assert_ne!(renewed["channel"], scope["channel"]);
        assert_eq!(vault.read_decision(&renewed, |_| 3), Ok(3));
        vault.remember_read(&renewed).unwrap();
        let fresh = vault.clone();
        assert_eq!(
            fresh.read_decision(&scope, |_| panic!("already trusted")),
            Ok(1)
        );
        // Switching dream frontends without upgrading the dream keeps permanent preference valid.
        let mut switched_frontend = renewed.clone();
        switched_frontend["frontend"] = json!("large-print");
        switched_frontend["frontendDigest"] = json!("unrelated-frontend-digest");
        assert_eq!(
            fresh.read_decision(&switched_frontend, |_| panic!("frontend switch must stay trusted")),
            Ok(1)
        );
        // Upgrading the local backend module invalidates permanent preference and re-prompts with upgrade notice.
        let mut upgraded_local = renewed.clone();
        upgraded_local["localDigest"] = json!("upgraded-local-module-digest");
        assert_eq!(
            fresh.read_decision(&upgraded_local, |msg| {
                assert!(msg.contains("已变化"));
                1
            }),
            Ok(1)
        );
        // Upgrading the dream package digest also invalidates permanent preference.
        let mut upgraded_pkg = renewed.clone();
        upgraded_pkg["digest"] = json!("d".repeat(64));
        assert!(!fresh.already_allowed(&upgraded_pkg).unwrap());
        assert_eq!(
            fresh.read_decision(&upgraded_pkg, |msg| {
                assert!(msg.starts_with("梦境已升级"));
                0
            }),
            Err("LOCAL_PRIVACY_CANCELLED")
        );
        assert_eq!(
            fresh.read_decision(&upgraded_pkg, |msg| {
                assert!(msg.contains("已升级"));
                1
            }),
            Ok(1)
        );
        let mut correction = renewed.clone();
        correction["resource"]["privacy"]["contents"][1] = json!("记录日其");
        assert_eq!(
            fresh.read_decision(&correction, |_| 0),
            Err("LOCAL_PRIVACY_CANCELLED")
        );
        let to = "b".repeat(64);
        let notice = json!({"epoch":renewed["epoch"],"result":{"resources":[correction["resource"]]},
            "privacyCorrections":[{"resource":correction["resource"]["id"],"fromDigest":"a".repeat(64),"toDigest":to,
            "previous":renewed["resource"]["privacy"]}]});
        let binding = json!({"dream":renewed["dream"],"digest":to});
        fresh
            .review_open(
                &json!({"dream":renewed["dream"],"digest":"mismatch"}),
                &notice,
            )
            .unwrap();
        assert!(fresh.read_decision(&correction, |_| 0).is_err());
        let mut invalid = notice.clone();
        invalid["result"]["resources"][0]["privacy"]["contents"][1] = json!("旅行地点");
        fresh.review_open(&binding, &invalid).unwrap();
        assert_eq!(fresh.read_decision(&renewed, |_| 0), Ok(1));
        fresh.review_open(&binding, &notice).unwrap();
        assert_eq!(
            fresh.read_decision(&correction, |_| panic!("reviewed correction")),
            Ok(1)
        );
        let mut other_front = correction.clone();
        other_front["frontend"] = json!("alt-frontend");
        other_front["frontendDigest"] = json!("other");
        assert_eq!(
            fresh.read_decision(&other_front, |_| panic!("frontend switch after correction stays trusted")),
            Ok(1)
        );
        let mut other_local = correction.clone();
        other_local["localDigest"] = json!("other-local");
        assert!(fresh.read_decision(&other_local, |_| 0).is_err());
        correction["epoch"] = json!(99999);
        assert_eq!(
            fresh.read_decision(&correction, |_| 0),
            Err("LOCAL_PRIVACY_CANCELLED")
        );
        let mut expanded = renewed.clone();
        expanded["resource"]["privacy"]["revision"] = json!(2);
        expanded["resource"]["privacy"]["contents"] =
            json!(["日记正文", "记录日期", "日记心情标签"]);
        assert_eq!(
            fresh.read_decision(&expanded, |message| {
                assert!(message.contains("日记心情标签"));
                0
            }),
            Err("LOCAL_PRIVACY_CANCELLED")
        );
        for path in ["/resource/id", "/dream", "/resource/privacy/contents/0"] {
            let mut other = renewed.clone();
            *other.pointer_mut(path).unwrap() = json!("另一份资料");
            assert!(fresh.read_decision(&other, |_| 0).is_err());
        }
        let other = fixture().0;
        assert!(other.read_decision(&scope, |_| 0).is_err());
        let entries = fresh
            .manage_read("localPrivacyPreferences", &json!({}))
            .unwrap();
        assert_eq!(entries.as_array().unwrap().len(), 1);
        assert!(!entries.to_string().contains("不会发往酒店"));
        assert_eq!(
            fresh
                .manage_read("forgetLocalPrivacy", &entries[0])
                .unwrap()["cleared"],
            true
        );
        fresh.review_open(&binding, &notice).unwrap();
        correction["epoch"] = renewed["epoch"].clone();
        assert!(fresh.read_decision(&correction, |_| 0).is_err());
        assert!(fresh.read_decision(&scope, |_| 0).is_err());
        fs::remove_dir_all(vault.db.dir).unwrap();
    }
    #[tokio::test]
    async fn legal_withdraw_expires_offline_grants_but_retains_drafts() {
        let (vault, request, data) = fixture();
        let app = id(&request).unwrap();
        let other = key();
        vault.download(&request, &data).unwrap();
        vault.save(&format!("package-{other}"), json!({"untouched":true})).unwrap();
        vault.save("privacy-local", json!({"a":{"dream":app},"b":{"dream":other}})).unwrap();
        run(&vault, &request, "notes.append", json!({"text":"旅行草稿"})).await;
        vault.withdraw(Some(&app)).unwrap();
        assert_eq!(vault.offline("open", &request).unwrap_err(), "NOT_INSTALLED");
        assert_eq!(vault.installed().unwrap(), std::slice::from_ref(&other));
        assert_eq!(json!(vault.preferences().unwrap()), json!({"b":{"dream":other}}));
        vault.download(&request, &data).unwrap();
        vault.withdraw(None).unwrap();
        assert!(vault.installed().unwrap().is_empty());
        assert!(vault.preferences().unwrap().is_empty());
        assert_eq!(vault.offline("open", &request).unwrap_err(), "NOT_INSTALLED");
        vault.download(&request, &data).unwrap();
        assert_eq!(
            run(&vault, &request, "notes.list", json!({})).await["value"]["lines"],
            json!(["旅行草稿"])
        );
        fs::remove_dir_all(vault.db.dir).unwrap();
    }
    #[tokio::test]
    async fn signed_offline_notes_survive_restart_and_authorization_changes() {
        let (vault, r, mut data) = fixture();
        let app = id(&r).unwrap();
        vault.download(&r, &data).unwrap();
        assert_eq!(vault.catalog().unwrap().len(), 1);
        let page = vault
            .offline("catalog", &json!({"ids":[app], "limit":1}))
            .unwrap();
        assert_eq!(page[0]["id"], app);
        assert_eq!(page[0]["manifest"]["requirements"]["localState"], "entries");
        assert_eq!(page[0]["manifest"]["localObjects"], false);
        for query in [
            json!({"ids":[Uuid::new_v4().to_string()], "limit":1}),
            json!({"ids":[]}),
            json!({"offset":1}),
        ] {
            assert_eq!(vault.offline("catalog", &query).unwrap(), json!([]));
        }
        for query in [
            json!({"ids":["not-an-id"]}),
            json!({"limit":0}),
            json!({"limit":49}),
            json!({"offset":-1}),
            json!({"limit":"1"}),
        ] {
            assert_eq!(vault.offline("catalog", &query).unwrap_err(), INVALID);
        }
        assert_eq!(
            run(&vault, &r, "notes.append", json!({"text":"旅行草稿"})).await["revision"],
            1
        );
        assert_eq!(
            run(&vault, &r, "notes.list", json!({})).await["value"]["lines"],
            json!(["旅行草稿"])
        );
        assert_eq!(
            run(&vault, &r, "notes.remove", json!({"index":0,"revision":0})).await["revision"],
            1
        );
        let path = vault.file(&format!("package-{app}")).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[100] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(vault.catalog().unwrap().is_empty());
        assert!(vault.offline("open", &r).is_err());
        vault.download(&r, &data).unwrap();
        let previous = data.clone();
        data["offline"] = Value::Null;
        vault.checked(&r, &data).unwrap();
        assert!(!path.exists());
        assert_eq!(vault.offline("open", &r).unwrap_err(), "NOT_INSTALLED");
        data["offline"] = fixture().2["offline"].clone();
        assert!(vault.download(&r, &data).is_err());
        vault.download(&r, &previous).unwrap();
        assert_eq!(
            run(&vault, &r, "notes.remove", json!({"index":0,"revision":1})).await["revision"],
            2
        );
        assert_eq!(
            run(&vault, &r, "notes.list", json!({})).await["value"]["lines"],
            json!([])
        );
        let mut count = 0;
        for row in fs::read_dir(&vault.db.dir).unwrap() {
            let path = row.unwrap().path();
            if path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("db-")
            {
                assert!(!String::from_utf8_lossy(&fs::read(path).unwrap()).contains("旅行草稿"));
                count += 1;
            }
        }
        assert_eq!(count, 1);
        fs::remove_dir_all(vault.db.dir).unwrap();
    }
}
