//! Packages and local records are separate. Removing an authorization or
//! expiring an offline lease never discards existing local drafts.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ED25519, UnparsedPublicKey};
use std::time::{SystemTime, UNIX_EPOCH};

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
    fn load(&self, name: &str) -> Result<Option<Value>> {
        let path = self.file(name)?;
        if path.is_symlink() {
            return Err(INVALID);
        }
        let mut bytes = Vec::new();
        match File::open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(STORAGE),
            Ok(file) => file
                .take(1_500_001)
                .read_to_end(&mut bytes)
                .map_err(|_| STORAGE)?,
        };
        if bytes.len() > 1_500_000 {
            return Err(INVALID);
        }
        let mut value: Value = self.db.decode(&bytes).map_err(|_| INVALID)?;
        if value["name"] != name || value["scope"] != self.db.label {
            return Err(INVALID);
        }
        Ok(Some(value["data"].take()))
    }
    fn save(&self, name: &str, data: Value) -> Result<()> {
        let path = self.file(name)?;
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({"name":name,"scope":self.db.label,"data":data}))
                .map_err(|_| INVALID)?,
        );
        let bytes = self.db.seal(&body).map_err(|_| STORAGE)?;
        if bytes.len() > 1_500_000 {
            return Err(STORAGE);
        }
        fs::create_dir_all(&self.db.dir).map_err(|_| STORAGE)?;
        let tmp = self.db.dir.join(format!("{}.new", Uuid::new_v4()));
        let mut f = File::create_new(&tmp).map_err(|_| STORAGE)?;
        let saved = (|| {
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)
        })();
        if saved.is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(STORAGE);
        }
        Ok(())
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
        let mut data = reply.clone();
        data["digest"] = json!(hash);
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
        Ok(value)
    }
    pub(crate) fn status(&self, dream: &str) -> Result<Value> {
        Ok(match self.read_package(dream) {
            Ok(v) => {
                json!({"installed":true,"digest":v["digest"],"validUntil":v["offline"]["validUntil"],"verifiedAt":v["offline"]["verifiedAt"]})
            }
            Err(e) => json!({"installed":false,"reason":e}),
        })
    }
    pub(crate) fn discard(&self, dream: &str) -> Result<()> {
        let path = self.file(&format!("package-{dream}"))?;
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
        if saved["digest"] != request["digest"] {
            return Ok(());
        }
        if saved["epoch"] != response["epoch"]
            || response["offline"]["verifiedAt"].as_u64().is_none()
        {
            return self.discard(&dream);
        }
        for key in ["verifiedAt", "validUntil", "revision"] {
            saved["offline"][key] = response["offline"][key].clone();
        }
        for key in ["state", "deadline", "target"] {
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
            "version":m["version"],"manifest":{"sdk":5,"format":m["format"],"requirements":m["requirements"],
            "sdkVersion":m["sdkVersion"],"protocolVersion":5,"manifestVersion":1,"localModule":permissions.contains(&"localCompute"),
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
    pub(crate) fn offline(&self, command: &str, request: &Value) -> Result<Value> {
        match command {
            "catalog" => return Ok(json!(self.catalog()?)),
            "reviews" => return Ok(json!([])),
            "close" => return Ok(json!({"closed":true})),
            "open" | "permissions" | "check" => {}
            _ => return Err("OFFLINE"),
        }
        let dream = id(request)?;
        let mut package = self.read_package(&dream)?;
        if command == "permissions" {
            return Ok(json!(permissions(&package["result"])));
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
    if v["requirements"]["localState"].is_string() {
        p.push("localState")
    }
    p
}
impl device_runtime::Journal for Vault {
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
        let _guard = self.db.lock("records.lock", false).map_err(|_| STORAGE)?;
        if self.read(key)?.0 != previous {
            return Err("LOCAL_WRITE_CONFLICT");
        }
        self.save(
            &format!("db-{key}"),
            json!({"user":self.user,"instance":self.instance,"revision":previous+1,"state":state}),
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
        return Ok(json!({"reason":"CACHE_DISABLED","installed":false}));
    }
    let Some(vault) = binding.vault() else {
        return if cmd == "offlineStatus" {
            Ok(json!({"reason":"CACHE_DISABLED","installed":false}))
        } else {
            Err(unavailable())
        };
    };
    let cmd = cmd.to_owned();
    blocking(move || match cmd.as_str() {
        "offlineStatus" => vault.status(&id(&request)?),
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
               "sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":"0.5.0","validationOnly":true}),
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
    for k in ["state", "deadline", "target", "epoch", "offline"] {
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
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    fn key() -> String {
        Uuid::new_v4().to_string()
    }
    fn fixture() -> (Vault, Value, Value) {
        let user = key();
        let instance = key();
        let dream = key();
        let store = Vault {
            db: Store {
                dir: std::env::temp_dir().join(format!("ddh-test-{}", key())),
                label: digest(&json!(key())),
            },
            user,
            instance: instance.clone(),
        };
        let pair = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let manifest: Value =
            serde_json::from_slice(include_bytes!("../../examples/notes/dream.json")).unwrap();
        let report: Value =
            serde_json::from_slice(include_bytes!("../../examples/notes/dream.lock.json")).unwrap();
        let hash = report["packageManifestDigest"].as_str().unwrap();
        let revision = "4".repeat(64);
        let src = "https://example.invalid/notes";
        let message = format!("ddh-program-v1\n{instance}\n{dream}\n{revision}\n{src}\n{hash}");
        let proof = json!({"source":src,"revision":revision,"key":URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            "signature":URL_SAFE_NO_PAD.encode(pair.sign(message.as_bytes()).as_ref()),"title":"测试便笺","slug":"notes","category":"测试","summary":"验证"});
        let response = json!({"state":"CURRENT","target":hash,"result":manifest,"epoch":1,
            "offline":{"verifiedAt":now(),"validUntil":now()+604800,"proof":proof,"revision":0}});
        let request = json!({"dream":dream,"version":"0.1.0","sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":"0.5.0","digest":hash});
        (store, request, response)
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
    async fn run(vault: &Vault, r: &Value, name: &str, input: Value) -> Value {
        let runs = &mut device_runtime::Sessions::default();
        runs.bind(Arc::new(vault.clone()));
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
        runs.call(body).await.unwrap()
    }
    #[tokio::test]
    async fn signed_offline_notes_survive_restart_and_authorization_changes() {
        let (vault, r, mut data) = fixture();
        let app = id(&r).unwrap();
        vault.download(&r, &data).unwrap();
        assert_eq!(vault.catalog().unwrap().len(), 1);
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
