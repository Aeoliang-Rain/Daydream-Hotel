//! Native device identity belongs to the host, not the transient WebView origin.
use super::*;
use daydream_device::DeviceVault;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use uuid::Uuid;
use zeroize::Zeroizing;
#[cfg(windows)]
mod dpapi;
#[cfg(target_os = "android")]
use crate::android::crypt;
#[cfg(windows)]
use dpapi::crypt;

type Safe<T> = Result<T, ()>;
pub(super) fn protect(label: &str, seal: bool, data: &[u8]) -> Safe<Zeroizing<Vec<u8>>> {
    crypt(label, seal, data)
}
fn encode(device: &DeviceVault) -> Safe<Zeroizing<Vec<u8>>> {
    let public = device.public_identity().map_err(|_| ())?;
    let mut key = Zeroizing::new([0u8; 32]);
    SystemRandom::new().fill(key.as_mut()).map_err(|_| ())?;
    let state = device.protect(key.to_vec()).map_err(|_| ())?;
    let mut out = Zeroizing::new(Vec::with_capacity(36 + public.len() + state.len()));
    out.extend((public.len() as u32).to_be_bytes());
    out.extend(public.as_bytes());
    out.extend_from_slice(key.as_ref());
    out.extend(state);
    Ok(out)
}
fn decode(data: &[u8]) -> Safe<DeviceVault> {
    let (size, rest) = data.split_first_chunk::<4>().ok_or(())?;
    let (public, rest) = rest
        .split_at_checked(u32::from_be_bytes(*size) as usize)
        .ok_or(())?;
    let (key, sealed) = rest.split_at_checked(32).ok_or(())?;
    DeviceVault::resume(
        std::str::from_utf8(public).map_err(|_| ())?,
        key.to_vec(),
        sealed,
    )
    .map_err(|_| ())
}
fn directory() -> Safe<PathBuf> {
    Ok(preferences::root()?.join("devices-v1"))
}
fn namespace(entry: &str, instance: &str, user: &str) -> Safe<String> {
    Ok(tag(preferences::channel()?, entry, instance, user))
}
fn tag(channel: &str, entry: &str, instance: &str, user: &str) -> String {
    let scope = json!(["ddh-device-v1", channel, entry, instance, user]).to_string();
    ring::digest::digest(&ring::digest::SHA256, scope.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn create(path: &Path, label: &str, device: &DeviceVault) -> Safe<()> {
    let bytes = crypt(label, true, &encode(device)?)?;
    let tmp = path.with_extension(Uuid::new_v4().simple().to_string());
    let mut file = File::create_new(&tmp).map_err(|_| ())?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|_| ())
}
fn local(root: &Path, label: &str, instance: &str, user: &str, v: &Value) -> Safe<Value> {
    if label.len() != 64 || !label.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(());
    }
    let op = v["op"].as_str().ok_or(())?;
    fs::create_dir_all(root).map_err(|_| ())?;
    let path = root.join(label);
    let guard = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("lock"))
        .map_err(|_| ())?;
    guard.try_lock().map_err(|_| ())?;
    let mut vault = match File::open(&path) {
        Ok(file) => {
            let mut data = Vec::new();
            file.take(5 * 1024 * 1024 + 1)
                .read_to_end(&mut data)
                .map_err(|_| ())?;
            if data.len() > 5 * 1024 * 1024 {
                return Err(());
            }
            decode(&crypt(label, false, &data)?)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && op == "status" => {
            return Ok(Value::Null);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && op == "create" => {
            let identity =
                DeviceVault::new(instance, user, &Uuid::new_v4().to_string()).map_err(|_| ())?;
            create(&path, label, &identity)?;
            identity
        }
        _ => return Err(()),
    };
    let identity: Value =
        serde_json::from_str(&vault.public_identity().map_err(|_| ())?).map_err(|_| ())?;
    if identity["instanceId"] != instance || identity["userId"] != user {
        return Err(());
    }
    if matches!(op, "status" | "create") {
        return Ok(json!({"generation":identity["deviceId"],"device":identity}));
    }
    if v["generation"] != identity["deviceId"] {
        return Err(());
    }
    let args = &v["args"];
    let text = |name: &str| args[name].as_str().ok_or(());
    let ctx = || args["context"].to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs() as i64;
    fn parse(wire: Result<String, daydream_device::Error>) -> Safe<Value> {
        serde_json::from_str(&wire.map_err(|_| ())?).map_err(|_| ())
    }
    let result = match op {
        "attest" => {
            return vault
                .attest(
                    &args["challenge"].to_string(),
                    text("action")?,
                    &args["target"].to_string(),
                    now,
                )
                .map(Value::String)
                .map_err(|_| ());
        }
        "permit" => {
            return vault
                .permit(
                    &args["challenge"].to_string(),
                    &args["approved"].to_string(),
                    now,
                )
                .map(Value::String)
                .map_err(|_| ());
        }
        "storageSeal" => {
            return parse(vault.storage_seal(
                &ctx(),
                &args["targets"].to_string(),
                text("text")?.to_owned(),
            ));
        }
        "storageOpen" => {
            return vault
                .storage_open(&ctx(), &args["delivery"].to_string())
                .map(Value::String)
                .map_err(|_| ());
        }
        "storageShare" => {
            return parse(vault.storage_share(
                &ctx(),
                &args["delivery"].to_string(),
                &args["targets"].to_string(),
            ));
        }
        "issue" => parse(vault.issue(now))?,
        "prepare" => parse(vault.prepare(
            &ctx(),
            &args["recipients"].to_string(),
            text("messageId")?,
            text("text")?.to_string(),
            now,
            args["file"].as_str().map(str::to_owned),
        ))?,
        "delivery" => return parse(vault.delivery(&ctx(), text("messageId")?, false)),
        "settle" => {
            vault
                .delivery(&ctx(), text("messageId")?, true)
                .map_err(|_| ())?;
            Value::Null
        }
        "reopen" => Value::String(
            vault
                .reopen(
                    &ctx(),
                    &args["sender"].to_string(),
                    &args["envelope"].to_string(),
                    &args["message"].to_string(),
                )
                .map_err(|_| ())?,
        ),
        "clear" => {
            fs::remove_file(path).map_err(|_| ())?;
            #[cfg(target_os = "android")]
            crate::android::erase(label)?;
            return Ok(Value::Null);
        }
        _ => return Err(()),
    };
    // Advance the ratchet, consumed keys and durable outbox in a single replacement.
    create(&path, label, &vault)?;
    Ok(result)
}

async fn read_account(c: &Connection, cmd: &str) -> Outcome<Value> {
    let cookie = c.session.as_ref().ok_or_else(signed_out)?;
    let response = c
        .http
        .post(format!("{}/client/rpc", c.entry))
        .header(header::COOKIE, combine(&c.routing, cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&json!({"command":cmd,"data":{}}))
        .send()
        .await
        .map_err(|_| upstream())?;
    if response.status() == StatusCode::UNAUTHORIZED {
        return Err(signed_out());
    }
    if !response.status().is_success() {
        return Err(upstream());
    }
    parse(response).await
}
pub(super) async fn handle(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    if s.product != "traveler"
        || !matches!(
            v["op"].as_str(),
            Some(
                "create"
                    | "status"
                    | "clear"
                    | "attest"
                    | "permit"
                    | "issue"
                    | "prepare"
                    | "delivery"
                    | "settle"
                    | "reopen"
                    | "storageSeal"
                    | "storageOpen"
                    | "storageShare"
            )
        )
    {
        return Err(bad());
    }
    let lock = s.connection.lock().await;
    let c = lock.as_ref().ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    if !c.binding.policy.keys {
        return Err(fail(StatusCode::CONFLICT, "EPHEMERAL_IDENTITY"));
    }
    let local_only = (v["op"] == "status" && v["args"]["location"] == "local")
        || (matches!(v["op"].as_str(), Some("storageSeal" | "storageOpen"))
            && v["args"]["context"]["location"] == "local");
    let me = if local_only {
        // The account was verified above against the active host binding.
        // Offline use never unlocks cloud envelopes or permits enrollment.
        if c.disconnected && !c.binding.can_disconnect() {
            return Err(signed_out());
        }
        json!({"instance":c.instance,"id":c.binding.owner,"product":s.product})
    } else {
        read_account(c, "me").await?
    };
    let user = me["id"]
        .as_str()
        .and_then(|x| Uuid::parse_str(x).ok())
        .ok_or_else(upstream)?
        .to_string();
    if me["instance"] != c.instance
        || me["product"] != s.product
        || v["instance"] != c.instance
        || v["user"] != user
    {
        return Err(fail(StatusCode::CONFLICT, "DEVICE_CHANGED"));
    }
    if v["op"] == "clear" {
        let list = read_account(c, "devices").await?;
        let active = list["devices"].as_array().ok_or_else(upstream)?;
        if !v["generation"].is_string()
            || active.iter().any(|e| {
                !e["device"]["deviceId"].is_string() || e["device"]["deviceId"] == v["generation"]
            })
        {
            return Err(fail(StatusCode::CONFLICT, "DEVICE_CHANGED"));
        }
    }
    let entry = c.entry.clone();
    let instance = c.instance.clone();
    let result = tokio::task::spawn_blocking(move || {
        let label = namespace(&entry, &instance, &user)?;
        local(&directory()?, &label, &instance, &user, &v)
    })
    .await;
    drop(lock);
    result
        .unwrap_or(Err(()))
        .map(Json)
        .map_err(|_| fail(StatusCode::CONFLICT, "DEVICE_UNAVAILABLE"))
}

// This ABI exists only in the isolated emulator artifact. Exercise the actual
// Rust/JNI/Keystore path on a worker thread before serving the first page.
#[cfg(all(target_os = "android", target_arch = "x86_64"))]
pub(super) fn emulator_check() -> Safe<()> {
    let i = Uuid::new_v4().to_string();
    let u = Uuid::new_v4().to_string();
    let label = tag("emulator", "https://test.invalid", &i, &u);
    let root = directory()?.join(format!("self-test-{i}"));
    fs::create_dir_all(&root).map_err(|_| ())?;
    let invoke = |v| local(&root, &label, &i, &u, &v);
    let path = root.join(&label);
    let result = (|| {
        let me = invoke(json!({"op":"create"}))?;
        let dev = &me["device"];
        let id = &me["generation"];
        if invoke(json!({"op":"status"}))? != me || !id.is_string() {
            return Err(());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ())?
            .as_secs();
        let challenge = json!({"action":"enroll","signer":id,"target":dev,"nonce":"check","revision":"1","expires":now+55});
        let signed = invoke(
            json!({"op":"attest","generation":id,"args":{"action":"enroll","target":dev,"challenge":challenge}}),
        )?;
        if !signed.is_string() {
            return Err(());
        }
        let mut copy = fs::read(&path).map_err(|_| ())?;
        *copy.last_mut().ok_or(())? ^= 1;
        if crypt(&label, false, &copy).is_ok() {
            return Err(());
        }
        *copy.last_mut().ok_or(())? ^= 1;
        invoke(json!({"op":"clear","generation":id}))?;
        if !invoke(json!({"op":"status"}))?.is_null() || crypt(&label, false, &copy).is_ok() {
            return Err(());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = crate::android::erase(&label);
        let _ = fs::remove_file(&path);
    }
    let _ = fs::remove_file(path.with_extension("lock"));
    let _ = fs::remove_dir(&root);
    result
}
#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn protected_native_custody() {
        let user = Uuid::new_v4().to_string();
        let instance = Uuid::new_v4().to_string();
        let a = tag("stable", "https://example.invalid", &instance, &user);
        let b = tag("preview", "https://example.invalid", &instance, &user);
        assert_ne!(a, b);
        assert_ne!(a, tag("stable", "https://second.invalid", &instance, &user));
        let root = std::env::temp_dir().join(format!("device-test-{user}"));
        fs::create_dir(&root).unwrap();
        let read = |v: Value| local(&root, &a, &instance, &user, &v);
        assert!(read(json!({"op":"status"})).unwrap().is_null());
        let state = read(json!({"op":"create"})).unwrap();
        assert_eq!(read(json!({"op":"create"})).unwrap(), state);
        assert_eq!(read(json!({"op":"status"})).unwrap(), state);
        let p = root.join(&a);
        let encrypted = fs::read(&p).unwrap();
        assert!(!encrypted.windows(user.len()).any(|w| w == user.as_bytes()));
        assert!(crypt(&b, false, &encrypted).is_err());
        let id = &state["generation"];
        assert!(id.is_string());
        let device = &state["device"];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let challenge = json!({"target":device,"signer":id,"action":"enroll","expires":now+60,"revision":"0","nonce":"abc"});
        let mut args = json!({"op":"attest","generation":id,"args":{"challenge":challenge,"target":device,"action":"enroll"}});
        assert!(read(args.clone()).unwrap().is_string());
        args["args"]["action"] = json!("revoke");
        assert!(read(args).is_err());
        assert!(read(json!({"op":"clear","generation":"wrong"})).is_err());
        fs::write(&p, &encrypted[..encrypted.len() - 7]).unwrap();
        assert!(read(json!({"op":"create"})).is_err());
        assert_eq!(
            fs::metadata(&p).unwrap().len() as usize,
            encrypted.len() - 7
        );
        fs::write(&p, &encrypted).unwrap();
        read(json!({"op":"clear","generation":id})).unwrap();
        assert!(read(json!({"op":"status"})).unwrap().is_null());
        fs::remove_file(p.with_extension("lock")).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
