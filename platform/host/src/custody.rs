//! Native device identity belongs to the host, not the transient WebView origin.
use super::*;
use daydream_device::{
    DeviceVault,
    password_wrap::{PasswordWrapScope, UnlockGuard},
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CustodyError {
    Unavailable,
    PasswordLocked { retry_after_secs: u64 },
    PasswordCancelled,
}

impl From<()> for CustodyError {
    fn from(_: ()) -> Self {
        Self::Unavailable
    }
}

fn map_custody_error(err: CustodyError) -> (StatusCode, Json<Value>) {
    match err {
        CustodyError::Unavailable => fail(StatusCode::CONFLICT, "DEVICE_UNAVAILABLE"),
        CustodyError::PasswordLocked { retry_after_secs } => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "PASSWORD_LOCKED",
                "retryAfterSecs": retry_after_secs
            })),
        ),
        CustodyError::PasswordCancelled => fail(StatusCode::CONFLICT, "PASSWORD_CANCELLED"),
    }
}

const GUARD_MAGIC: &[u8; 8] = b"DDGRD001";
const MAX_GUARD_ENTRIES: usize = 1024;
const MAX_GUARD_JSON_BYTES: usize = 128 * 1024;
const MAX_GUARD_FILE_BYTES: usize = 256 * 1024;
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

fn guard_path(vault_path: &Path) -> PathBuf {
    vault_path.with_extension("guard")
}

fn guard_scope_key(instance: &str, user: &str, scope_json: &str) -> String {
    let material = json!(["ddh-unlock-guard-v1", instance, user, scope_json]).to_string();
    ring::digest::digest(&ring::digest::SHA256, material.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn valid_scope_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

fn load_guard_map<F>(
    path: &Path,
    label: &str,
    seal: &F,
) -> Safe<BTreeMap<String, UnlockGuard>>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    let mut data = Vec::new();
    match File::open(path) {
        Ok(file) => {
            file.take((MAX_GUARD_FILE_BYTES + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|_| ())?;
            if data.len() > MAX_GUARD_FILE_BYTES {
                return Err(());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err(()),
    }
    if data.len() < GUARD_MAGIC.len() + 1 + 32 || !data.starts_with(GUARD_MAGIC) {
        return Err(());
    }
    let (body, tag) = data.split_at(data.len() - 32);
    let sealed = &body[GUARD_MAGIC.len()..];
    let plain = seal(label, false, sealed)?;
    let rest = plain.strip_prefix(GUARD_MAGIC).ok_or(())?;
    let (mac_key, json_bytes) = rest.split_at_checked(32).ok_or(())?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, mac_key);
    ring::hmac::verify(&key, body, tag).map_err(|_| ())?;
    if json_bytes.len() > MAX_GUARD_JSON_BYTES {
        return Err(());
    }
    let guards: BTreeMap<String, UnlockGuard> =
        serde_json::from_slice(json_bytes).map_err(|_| ())?;
    if guards.len() > MAX_GUARD_ENTRIES
        || !guards
            .keys()
            .all(|k| k.len() == 64 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(());
    }
    Ok(guards)
}

fn save_guard_map<F>(
    path: &Path,
    label: &str,
    guards: &BTreeMap<String, UnlockGuard>,
    seal: &F,
) -> Safe<()>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    if guards.len() > MAX_GUARD_ENTRIES {
        return Err(());
    }
    let json_bytes = Zeroizing::new(serde_json::to_vec(guards).map_err(|_| ())?);
    if json_bytes.len() > MAX_GUARD_JSON_BYTES {
        return Err(());
    }
    let mut mac_key = Zeroizing::new([0u8; 32]);
    SystemRandom::new().fill(mac_key.as_mut()).map_err(|_| ())?;
    let mut plain = Zeroizing::new(Vec::with_capacity(
        GUARD_MAGIC.len() + 32 + json_bytes.len(),
    ));
    plain.extend_from_slice(GUARD_MAGIC);
    plain.extend_from_slice(mac_key.as_ref());
    plain.extend_from_slice(&json_bytes);
    let sealed = seal(label, true, &plain)?;
    let mut out = Vec::with_capacity(GUARD_MAGIC.len() + sealed.len() + 32);
    out.extend_from_slice(GUARD_MAGIC);
    out.extend_from_slice(&sealed);
    let tag = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, mac_key.as_ref()),
        &out,
    );
    out.extend_from_slice(tag.as_ref());
    if out.len() > MAX_GUARD_FILE_BYTES {
        return Err(());
    }
    let tmp = path.with_extension(format!("guard-{}", Uuid::new_v4().simple()));
    let mut file = File::create_new(&tmp).map_err(|_| ())?;
    let result = (|| {
        file.write_all(&out)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|_| ())
}

fn create_with<F>(path: &Path, label: &str, device: &DeviceVault, seal: &F) -> Safe<()>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    let bytes = seal(label, true, &encode(device)?)?;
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

fn local(
    root: &Path,
    label: &str,
    instance: &str,
    user: &str,
    v: &Value,
) -> Result<Value, CustodyError> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| CustodyError::Unavailable)?
        .as_secs();
    local_at(root, label, instance, user, v, now_unix, crypt)
}

fn local_at<F>(
    root: &Path,
    label: &str,
    instance: &str,
    user: &str,
    v: &Value,
    now_unix: u64,
    seal: F,
) -> Result<Value, CustodyError>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    if label.len() != 64 || !label.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CustodyError::Unavailable);
    }
    let op = v["op"].as_str().ok_or(CustodyError::Unavailable)?;
    fs::create_dir_all(root).map_err(|_| CustodyError::Unavailable)?;
    let path = root.join(label);
    let guard = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("lock"))
        .map_err(|_| CustodyError::Unavailable)?;
    guard.try_lock().map_err(|_| CustodyError::Unavailable)?;
    let mut vault = match File::open(&path) {
        Ok(file) => {
            let mut data = Vec::new();
            file.take(5 * 1024 * 1024 + 1)
                .read_to_end(&mut data)
                .map_err(|_| CustodyError::Unavailable)?;
            if data.len() > 5 * 1024 * 1024 {
                return Err(CustodyError::Unavailable);
            }
            decode(&seal(label, false, &data)?)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && op == "status" => {
            return Ok(Value::Null);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && op == "create" => {
            let identity = DeviceVault::new(instance, user, &Uuid::new_v4().to_string())
                .map_err(|_| CustodyError::Unavailable)?;
            create_with(&path, label, &identity, &seal)?;
            identity
        }
        _ => return Err(CustodyError::Unavailable),
    };
    let identity: Value = serde_json::from_str(
        &vault
            .public_identity()
            .map_err(|_| CustodyError::Unavailable)?,
    )
    .map_err(|_| CustodyError::Unavailable)?;
    if identity["instanceId"] != instance || identity["userId"] != user {
        return Err(CustodyError::Unavailable);
    }
    if matches!(op, "status" | "create") {
        return Ok(json!({"generation":identity["deviceId"],"device":identity}));
    }
    if v["generation"] != identity["deviceId"] {
        return Err(CustodyError::Unavailable);
    }
    let args = &v["args"];
    let text = |name: &str| args[name].as_str().ok_or(());
    let ctx = || args["context"].to_string();
    let now = i64::try_from(now_unix).map_err(|_| CustodyError::Unavailable)?;
    fn parse(wire: Result<String, daydream_device::Error>) -> Safe<Value> {
        serde_json::from_str(&wire.map_err(|_| ())?).map_err(|_| ())
    }
    if is_mls_or_password_op(op) {
        if !args.is_object() || args["deviceId"] != identity["deviceId"] {
            return Err(CustodyError::Unavailable);
        }
        if op == "passwordUnwrapKey" {
            return perform_password_unwrap(
                &vault, &path, label, instance, user, args, now_unix, &seal,
            );
        }
        let pending = perform_mls_or_password(&mut vault, op, args)?;
        // Persist the updated MLS/vault state atomically before releasing any output or secret.
        create_with(&path, label, &vault, &seal)?;
        return Ok(pending.into_value()?);
    }
    let result = match op {
        "attest" => {
            return Ok(vault
                .attest(
                    &args["challenge"].to_string(),
                    text("action")?,
                    &args["target"].to_string(),
                    now,
                )
                .map(Value::String)
                .map_err(|_| ())?);
        }
        "permit" => {
            return Ok(vault
                .permit(
                    &args["challenge"].to_string(),
                    &args["approved"].to_string(),
                    now,
                )
                .map(Value::String)
                .map_err(|_| ())?);
        }
        "storageSeal" => {
            return Ok(parse(vault.storage_seal(
                &ctx(),
                &args["targets"].to_string(),
                text("text")?.to_owned(),
            ))?);
        }
        "storageOpen" => {
            return Ok(vault
                .storage_open(&ctx(), &args["delivery"].to_string())
                .map(Value::String)
                .map_err(|_| ())?);
        }
        "storageShare" => {
            return Ok(parse(vault.storage_share(
                &ctx(),
                &args["delivery"].to_string(),
                &args["targets"].to_string(),
            ))?);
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
        "delivery" => return Ok(parse(vault.delivery(&ctx(), text("messageId")?, false))?),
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
            fs::remove_file(&path).map_err(|_| ())?;
            match fs::remove_file(guard_path(&path)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(CustodyError::Unavailable),
            }
            #[cfg(target_os = "android")]
            crate::android::erase(label)?;
            return Ok(Value::Null);
        }
        _ => return Err(CustodyError::Unavailable),
    };
    // Advance the ratchet, consumed keys and durable outbox in a single replacement.
    create_with(&path, label, &vault, &seal)?;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn perform_password_unwrap<F>(
    vault: &DeviceVault,
    vault_path: &Path,
    label: &str,
    instance: &str,
    user: &str,
    args: &Value,
    now_unix: u64,
    seal: &F,
) -> Result<Value, CustodyError>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    perform_password_unwrap_with_password(
        vault, vault_path, label, instance, user, args, None, now_unix, seal,
    )
}

fn parse_validated_password_scope(
    args: &Value,
    instance: &str,
    user: &str,
) -> Result<(PasswordWrapScope, String), CustodyError> {
    if !args["scope"].is_object() {
        return Err(CustodyError::Unavailable);
    }
    let parsed_scope: PasswordWrapScope =
        serde_json::from_value(args["scope"].clone()).map_err(|_| CustodyError::Unavailable)?;
    if parsed_scope.instance_id != instance
        || parsed_scope.user_id != user
        || !valid_scope_label(&parsed_scope.dream_id)
        || !valid_scope_label(&parsed_scope.resource_id)
        || parsed_scope.key_version == 0
    {
        return Err(CustodyError::Unavailable);
    }
    let canonical_scope_json = serde_json::to_value(&parsed_scope)
        .map_err(|_| CustodyError::Unavailable)?
        .to_string();
    Ok((parsed_scope, canonical_scope_json))
}

fn precheck_password_lockout<F>(
    root: &Path,
    label: &str,
    instance: &str,
    user: &str,
    args: &Value,
    now_unix: u64,
    seal: &F,
) -> Result<String, CustodyError>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    let (scope, canonical_scope_json) = parse_validated_password_scope(args, instance, user)?;
    let vault_path = root.join(label);
    let guard_file = guard_path(&vault_path);
    let key = guard_scope_key(instance, user, &canonical_scope_json);
    let guards = load_guard_map(&guard_file, label, seal)?;
    if let Some(existing) = guards.get(&key)
        && existing.check_allowed(now_unix).is_err()
    {
        return Err(CustodyError::PasswordLocked {
            retry_after_secs: existing.locked_until_unix.saturating_sub(now_unix),
        });
    }
    Ok(format!(
        "请为梦境 {} 的加密对象 {}（版本 {}）输入本机密码：",
        scope.dream_id, scope.resource_id, scope.key_version
    ))
}

#[allow(clippy::too_many_arguments)]
fn perform_password_unwrap_with_password<F>(
    vault: &DeviceVault,
    vault_path: &Path,
    label: &str,
    instance: &str,
    user: &str,
    args: &Value,
    supplied_password: Option<Zeroizing<Vec<u8>>>,
    now_unix: u64,
    seal: &F,
) -> Result<Value, CustodyError>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    if !args["wrapped"].is_object() {
        return Err(CustodyError::Unavailable);
    }
    let (_parsed_scope, canonical_scope_json) =
        parse_validated_password_scope(args, instance, user)?;
    let key = guard_scope_key(instance, user, &canonical_scope_json);
    let guard_file = guard_path(vault_path);
    // Fail closed if the guard file exists but is unreadable or tampered.
    let mut guards = load_guard_map(&guard_file, label, seal)?;
    if let Some(existing) = guards.get(&key)
        && existing.check_allowed(now_unix).is_err()
    {
        return Err(CustodyError::PasswordLocked {
            retry_after_secs: existing.locked_until_unix.saturating_sub(now_unix),
        });
    }
    let mut password = match supplied_password {
        Some(secret) => {
            if secret.is_empty() || secret.len() > 1024 {
                return Err(CustodyError::Unavailable);
            }
            secret
        }
        None => secret_bytes(args, "password", "passwordB64", 1, 1024, false)?,
    };
    match vault.password_unwrap_key(
        std::mem::take(&mut *password),
        &args["wrapped"].to_string(),
        &canonical_scope_json,
    ) {
        Ok(raw) => {
            let unwrapped = Zeroizing::new(raw);
            if let Some(entry) = guards.get_mut(&key)
                && (entry.consecutive_failures != 0 || entry.locked_until_unix != 0)
            {
                entry.record_success();
                save_guard_map(&guard_file, label, &guards, seal)?;
            }
            Ok(PendingOutput::SecretBytes(unwrapped).into_value()?)
        }
        Err(_) => {
            if !guards.contains_key(&key) && guards.len() >= MAX_GUARD_ENTRIES {
                guards.retain(|_, g| g.consecutive_failures > 0 || g.locked_until_unix > now_unix);
                if guards.len() >= MAX_GUARD_ENTRIES {
                    return Err(CustodyError::Unavailable);
                }
            }
            let entry = guards.entry(key).or_default();
            let _ = entry.record_failure(now_unix);
            save_guard_map(&guard_file, label, &guards, seal)?;
            Err(CustodyError::Unavailable)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn perform_prompted_password_op<F, P>(
    root: &Path,
    label: &str,
    instance: &str,
    user: &str,
    v: &Value,
    now_unix: u64,
    seal: &F,
    prompt_fn: P,
) -> Result<Value, CustodyError>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
    P: FnOnce(&str, bool) -> Option<Zeroizing<Vec<u8>>>,
{
    let op = v["op"].as_str().ok_or(CustodyError::Unavailable)?;
    let args = &v["args"];
    if !args.is_object()
        || args.get("password").is_some()
        || args.get("passwordB64").is_some()
    {
        return Err(CustodyError::Unavailable);
    }
    let create_mode = matches!(op, "passwordWrapKeyPrompt" | "passwordSealPayloadPrompt");
    let payload_mode = matches!(op, "passwordSealPayloadPrompt" | "passwordOpenPayloadPrompt");
    let summary = if create_mode {
        let (scope, _) = parse_validated_password_scope(args, instance, user)?;
        format!(
            "为梦境 {} 的存储对象 {}（版本 {}）设置本机加密密码",
            scope.dream_id, scope.resource_id, scope.key_version
        )
    } else {
        precheck_password_lockout(root, label, instance, user, args, now_unix, seal)?
    };
    let secret = prompt_fn(&summary, create_mode).ok_or(CustodyError::PasswordCancelled)?;
    if label.len() != 64 || !label.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CustodyError::Unavailable);
    }
    let path = root.join(label);
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("lock"))
        .map_err(|_| CustodyError::Unavailable)?;
    lock_file.try_lock().map_err(|_| CustodyError::Unavailable)?;
    let vault = {
        let file = File::open(&path).map_err(|_| CustodyError::Unavailable)?;
        let mut data = Vec::new();
        file.take(5 * 1024 * 1024 + 1)
            .read_to_end(&mut data)
            .map_err(|_| CustodyError::Unavailable)?;
        if data.len() > 5 * 1024 * 1024 {
            return Err(CustodyError::Unavailable);
        }
        decode(&seal(label, false, &data)?)?
    };
    let identity: Value =
        serde_json::from_str(&vault.public_identity().map_err(|_| CustodyError::Unavailable)?)
            .map_err(|_| CustodyError::Unavailable)?;
    if identity["instanceId"] != instance
        || identity["userId"] != user
        || v["generation"] != identity["deviceId"]
        || args["deviceId"] != identity["deviceId"]
    {
        return Err(CustodyError::Unavailable);
    }
    if create_mode {
        let (_, canonical_scope_json) = parse_validated_password_scope(args, instance, user)?;
        let mut pw = secret;
        if payload_mode {
            let mut plaintext = secret_bytes(args, "plaintext", "plaintextB64", 0, 1_048_576, true)?;
            let sealed_json = vault
                .password_seal_payload(
                    std::mem::take(&mut *pw),
                    &canonical_scope_json,
                    std::mem::take(&mut *plaintext),
                )
                .map_err(|_| CustodyError::Unavailable)?;
            serde_json::from_str(&sealed_json).map_err(|_| CustodyError::Unavailable)
        } else {
            let mut data_key = secret_bytes(args, "dataKey", "dataKeyB64", 32, 32, false)?;
            let wrapped_json = vault
                .password_wrap_key(
                    std::mem::take(&mut *pw),
                    std::mem::take(&mut *data_key),
                    &canonical_scope_json,
                )
                .map_err(|_| CustodyError::Unavailable)?;
            serde_json::from_str(&wrapped_json).map_err(|_| CustodyError::Unavailable)
        }
    } else if payload_mode {
        perform_password_open_payload_with_password(
            &vault,
            &path,
            label,
            instance,
            user,
            args,
            Some(secret),
            now_unix,
            seal,
        )
    } else {
        perform_password_unwrap_with_password(
            &vault,
            &path,
            label,
            instance,
            user,
            args,
            Some(secret),
            now_unix,
            seal,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn perform_password_open_payload_with_password<F>(
    vault: &DeviceVault,
    vault_path: &Path,
    label: &str,
    instance: &str,
    user: &str,
    args: &Value,
    supplied_password: Option<Zeroizing<Vec<u8>>>,
    now_unix: u64,
    seal: &F,
) -> Result<Value, CustodyError>
where
    F: Fn(&str, bool, &[u8]) -> Safe<Zeroizing<Vec<u8>>>,
{
    if !args["sealed"].is_object() {
        return Err(CustodyError::Unavailable);
    }
    let (_parsed_scope, canonical_scope_json) =
        parse_validated_password_scope(args, instance, user)?;
    let key = guard_scope_key(instance, user, &canonical_scope_json);
    let guard_file = guard_path(vault_path);
    let mut guards = load_guard_map(&guard_file, label, seal)?;
    if let Some(existing) = guards.get(&key)
        && existing.check_allowed(now_unix).is_err()
    {
        return Err(CustodyError::PasswordLocked {
            retry_after_secs: existing.locked_until_unix.saturating_sub(now_unix),
        });
    }
    let mut password = match supplied_password {
        Some(secret) => {
            if secret.is_empty() || secret.len() > 1024 {
                return Err(CustodyError::Unavailable);
            }
            secret
        }
        None => secret_bytes(args, "password", "passwordB64", 1, 1024, false)?,
    };
    match vault.password_open_payload(
        std::mem::take(&mut *password),
        &args["sealed"].to_string(),
        &canonical_scope_json,
    ) {
        Ok(raw) => {
            let plain = Zeroizing::new(raw);
            if let Some(entry) = guards.get_mut(&key)
                && (entry.consecutive_failures != 0 || entry.locked_until_unix != 0)
            {
                entry.record_success();
                save_guard_map(&guard_file, label, &guards, seal)?;
            }
            let text = String::from_utf8(plain.to_vec()).map_err(|_| CustodyError::Unavailable)?;
            Ok(json!({ "text": text, "bytes": base64::engine::general_purpose::STANDARD.encode(&*plain) }))
        }
        Err(_) => {
            if !guards.contains_key(&key) && guards.len() >= MAX_GUARD_ENTRIES {
                guards.retain(|_, g| g.consecutive_failures > 0 || g.locked_until_unix > now_unix);
                if guards.len() >= MAX_GUARD_ENTRIES {
                    return Err(CustodyError::Unavailable);
                }
            }
            let entry = guards.entry(key).or_default();
            let _ = entry.record_failure(now_unix);
            save_guard_map(&guard_file, label, &guards, seal)?;
            Err(CustodyError::Unavailable)
        }
    }
}

const MAX_SAFE_EPOCH: u64 = 9_007_199_254_740_991;

fn is_mls_or_password_op(op: &str) -> bool {
    matches!(
        op,
        "mlsGenerateKeyPackage"
            | "mlsCreateGroup"
            | "mlsPrepareAddMember"
            | "mlsPrepareRemoveMember"
            | "mlsPrepareSelfUpdate"
            | "mlsConfirmPendingCommit"
            | "mlsDiscardPendingCommit"
            | "mlsJoinFromWelcome"
            | "mlsProcessCommit"
            | "mlsEncryptApplication"
            | "mlsDecryptApplication"
            | "mlsExportSecret"
            | "mlsGroupSummary"
            | "mlsLeaveLocal"
            | "passwordWrapKey"
            | "passwordUnwrapKey"
            | "passwordWrapKeyPrompt"
            | "passwordUnwrapKeyPrompt"
            | "passwordSealPayload"
            | "passwordOpenPayload"
            | "passwordSealPayloadPrompt"
            | "passwordOpenPayloadPrompt"
    )
}

enum PendingOutput {
    Json(Value),
    SecretJson(Zeroizing<String>),
    SecretBytes(Zeroizing<Vec<u8>>),
}

impl PendingOutput {
    fn into_value(self) -> Safe<Value> {
        match self {
            Self::Json(v) => Ok(v),
            Self::SecretJson(raw) => serde_json::from_str(&raw).map_err(|_| ()),
            Self::SecretBytes(bytes) => {
                Ok(Value::Array(bytes.iter().map(|&b| Value::from(b)).collect()))
            }
        }
    }
}

fn secret_bytes(
    args: &Value,
    name: &str,
    b64_name: &str,
    min: usize,
    max: usize,
    optional: bool,
) -> Safe<Zeroizing<Vec<u8>>> {
    if let Some(raw) = args.get(name).filter(|v| !v.is_null()) {
        let arr = raw.as_array().ok_or(())?;
        if !(min..=max).contains(&arr.len()) {
            return Err(());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(arr.len()));
        for item in arr {
            let byte = item.as_u64().filter(|&n| n <= 255).ok_or(())? as u8;
            out.push(byte);
        }
        return Ok(out);
    }
    if let Some(raw) = args.get(b64_name).filter(|v| !v.is_null()) {
        let text = raw.as_str().ok_or(())?;
        let max_encoded = max.div_ceil(3).saturating_mul(4);
        if text.len() > max_encoded {
            return Err(());
        }
        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|_| ())?,
        );
        if !(min..=max).contains(&decoded.len()) {
            return Err(());
        }
        return Ok(decoded);
    }
    if optional && min == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    Err(())
}

fn perform_mls_or_password(vault: &mut DeviceVault, op: &str, args: &Value) -> Safe<PendingOutput> {
    let string_arg = |name: &str, max: usize| {
        args[name]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= max)
            .ok_or(())
    };
    let gid = || string_arg("groupIdB64", 172);
    let commit = || string_arg("commitB64", 349_528);
    let tree = || {
        args["treeHash"]
            .as_str()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(())
    };
    let epoch = || args["epoch"].as_u64().filter(|&n| n <= MAX_SAFE_EPOCH).ok_or(());
    let parse_json = |wire: Result<String, daydream_device::Error>| -> Safe<PendingOutput> {
        let parsed: Value = serde_json::from_str(&wire.map_err(|_| ())?).map_err(|_| ())?;
        Ok(PendingOutput::Json(parsed))
    };
    match op {
        "mlsGenerateKeyPackage" => parse_json(vault.mls_generate_key_package()),
        "mlsCreateGroup" => parse_json(vault.mls_create_group(gid()?)),
        "mlsPrepareAddMember" => {
            parse_json(vault.mls_prepare_add_member(gid()?, string_arg("packageB64", 87_384)?))
        }
        "mlsPrepareRemoveMember" => {
            if !args["target"].is_object() {
                return Err(());
            }
            parse_json(vault.mls_prepare_remove_member(gid()?, &args["target"].to_string()))
        }
        "mlsPrepareSelfUpdate" => parse_json(vault.mls_prepare_self_update(gid()?)),
        "mlsConfirmPendingCommit" => parse_json(vault.mls_confirm_pending_commit(
            gid()?,
            commit()?,
            epoch()?,
            tree()?,
        )),
        "mlsDiscardPendingCommit" => {
            vault
                .mls_discard_pending_commit(gid()?, commit()?)
                .map_err(|_| ())?;
            Ok(PendingOutput::Json(Value::Null))
        }
        "mlsJoinFromWelcome" => parse_json(vault.mls_join_from_welcome(
            string_arg("welcomeB64", 349_528)?,
            gid()?,
            epoch()?,
        )),
        "mlsProcessCommit" => parse_json(vault.mls_process_commit(gid()?, commit()?, tree()?)),
        "mlsEncryptApplication" => {
            let group = gid()?;
            let mut plaintext = secret_bytes(args, "plaintext", "plaintextB64", 0, 1_048_576, false)?;
            let aad = secret_bytes(args, "aad", "aadB64", 0, 65_536, true)?;
            let ct = vault
                .mls_encrypt_application(group, std::mem::take(&mut *plaintext), &aad)
                .map_err(|_| ())?;
            Ok(PendingOutput::Json(Value::String(ct)))
        }
        "mlsDecryptApplication" => {
            let raw = Zeroizing::new(
                vault
                    .mls_decrypt_application(gid()?, string_arg("ciphertextB64", 2_796_204)?)
                    .map_err(|_| ())?,
            );
            Ok(PendingOutput::SecretJson(raw))
        }
        "mlsExportSecret" => {
            let group = gid()?;
            let len = args["len"]
                .as_u64()
                .filter(|&n| (16..=64).contains(&n))
                .ok_or(())? as u32;
            let label = secret_bytes(args, "label", "labelB64", 1, 255, false)?;
            let context = secret_bytes(args, "context", "contextB64", 0, 65_536, true)?;
            let secret = Zeroizing::new(
                vault
                    .mls_export_secret(group, &label, &context, len)
                    .map_err(|_| ())?,
            );
            Ok(PendingOutput::SecretBytes(secret))
        }
        "mlsGroupSummary" => parse_json(vault.mls_group_summary(gid()?)),
        "mlsLeaveLocal" => {
            vault.mls_leave_local(gid()?).map_err(|_| ())?;
            Ok(PendingOutput::Json(Value::Null))
        }
        "passwordWrapKey" => {
            if !args["scope"].is_object() {
                return Err(());
            }
            let mut password = secret_bytes(args, "password", "passwordB64", 1, 1024, false)?;
            let mut data_key = secret_bytes(args, "dataKey", "dataKeyB64", 32, 32, false)?;
            parse_json(vault.password_wrap_key(
                std::mem::take(&mut *password),
                std::mem::take(&mut *data_key),
                &args["scope"].to_string(),
            ))
        }
        _ => Err(()),
    }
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
        || !v["op"].as_str().is_some_and(|op| {
            matches!(
                op,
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
            ) || is_mls_or_password_op(op)
        })
    {
        return Err(bad());
    }
    let lock = s.connection.lock().await;
    let c = lock.as_ref().ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    if !c.binding.policy.keys {
        return Err(fail(StatusCode::CONFLICT, "EPHEMERAL_IDENTITY"));
    }
    if matches!(
        v["op"].as_str(),
        Some(
            "mlsExportSecret"
                | "passwordWrapKey"
                | "passwordUnwrapKey"
                | "passwordWrapKeyPrompt"
                | "passwordUnwrapKeyPrompt"
        )
    ) && !c
        .choices
        .allows_local_permission(login_policy::LoginPermission::KeyExport)
    {
        return Err(fail(StatusCode::FORBIDDEN, "LOCAL_PERMISSION_DENIED"));
    }
    let local_only = (v["op"] == "status" && v["args"]["location"] == "local")
        || (matches!(
            v["op"].as_str(),
            Some(
                "storageSeal"
                    | "storageOpen"
                    | "passwordSealPayloadPrompt"
                    | "passwordOpenPayloadPrompt"
            )
        ) && (v["args"]["context"]["location"] == "local" || v["args"]["location"] == "local"));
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
    let prompted_password = matches!(
        v["op"].as_str(),
        Some(
            "passwordWrapKeyPrompt"
                | "passwordUnwrapKeyPrompt"
                | "passwordSealPayloadPrompt"
                | "passwordOpenPayloadPrompt"
        )
    );
    if prompted_password {
        if v["args"].get("password").is_some() || v["args"].get("passwordB64").is_some() {
            return Err(bad());
        }
        // Release connection lock before displaying a blocking host password dialog.
        drop(lock);
        let result = tokio::task::spawn_blocking(move || {
            let label = namespace(&entry, &instance, &user)?;
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| CustodyError::Unavailable)?
                .as_secs();
            perform_prompted_password_op(
                &directory()?,
                &label,
                &instance,
                &user,
                &v,
                now_unix,
                &crypt,
                |summary, create| {
                    if create {
                        crate::choices::prompt_password_create(summary)
                    } else {
                        crate::choices::prompt_password_unlock(summary)
                    }
                },
            )
        })
        .await;
        return result
            .unwrap_or(Err(CustodyError::Unavailable))
            .map(Json)
            .map_err(map_custody_error);
    }
    let result = tokio::task::spawn_blocking(move || {
        let label = namespace(&entry, &instance, &user)?;
        local(&directory()?, &label, &instance, &user, &v)
    })
    .await;
    drop(lock);
    result
        .unwrap_or(Err(CustodyError::Unavailable))
        .map(Json)
        .map_err(map_custody_error)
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
    let invoke = |v| local(&root, &label, &i, &u, &v).map_err(|_| ());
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
        let _ = fs::remove_file(guard_path(&path));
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

    #[test]
    fn native_custody_exposes_mls_lifecycle_and_password_wrap() {
        use base64::engine::general_purpose::STANDARD;

        let instance = Uuid::new_v4().to_string();
        let alice_user = Uuid::new_v4().to_string();
        let bob_user = Uuid::new_v4().to_string();
        let alice_label = tag("stable", "https://example.invalid", &instance, &alice_user);
        let bob_label = tag("stable", "https://example.invalid", &instance, &bob_user);
        let root = std::env::temp_dir().join(format!("device-mls-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();

        let alice_call = |v: Value| local(&root, &alice_label, &instance, &alice_user, &v);
        let bob_call = |v: Value| local(&root, &bob_label, &instance, &bob_user, &v);

        let alice_state = alice_call(json!({"op":"create"})).unwrap();
        let bob_state = bob_call(json!({"op":"create"})).unwrap();
        let alice_gen = alice_state["generation"].as_str().unwrap().to_owned();
        let bob_gen = bob_state["generation"].as_str().unwrap().to_owned();
        let gid = STANDARD.encode(b"native-mls-room-1");

        // Reject mismatched deviceId
        assert!(
            alice_call(json!({
                "op": "mlsCreateGroup",
                "generation": alice_gen,
                "args": {"deviceId": bob_gen, "groupIdB64": gid}
            }))
            .is_err()
        );

        // 1. Create group -> epoch 0 (persisted across reload)
        let g0 = alice_call(json!({
            "op": "mlsCreateGroup",
            "generation": alice_gen,
            "args": {"deviceId": alice_gen, "groupIdB64": gid}
        }))
        .unwrap();
        assert_eq!(g0["epoch"], 0);
        let summary0 = alice_call(json!({
            "op": "mlsGroupSummary",
            "generation": alice_gen,
            "args": {"deviceId": alice_gen, "groupIdB64": gid}
        }))
        .unwrap();
        assert_eq!(summary0["treeHashHex"], g0["treeHashHex"]);

        // 2. Bob generates KeyPackage; Alice prepares + confirms AddMember -> epoch 1
        let kp_bob = bob_call(json!({
            "op": "mlsGenerateKeyPackage",
            "generation": bob_gen,
            "args": {"deviceId": bob_gen}
        }))
        .unwrap();
        let add_bob = alice_call(json!({
            "op": "mlsPrepareAddMember",
            "generation": alice_gen,
            "args": {"deviceId": alice_gen, "groupIdB64": gid, "packageB64": kp_bob["packageB64"]}
        }))
        .unwrap();
        let g1 = alice_call(json!({
            "op": "mlsConfirmPendingCommit",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "groupIdB64": gid,
                "commitB64": add_bob["commitB64"],
                "epoch": 1,
                "treeHash": add_bob["nextTreeHashHex"]
            }
        }))
        .unwrap();
        assert_eq!(g1["epoch"], 1);

        // 3. Bob joins from Welcome -> converges to epoch 1
        let bob_g1 = bob_call(json!({
            "op": "mlsJoinFromWelcome",
            "generation": bob_gen,
            "args": {
                "deviceId": bob_gen,
                "groupIdB64": gid,
                "welcomeB64": add_bob["welcomeB64"],
                "epoch": 1
            }
        }))
        .unwrap();
        assert_eq!(bob_g1["treeHashHex"], g1["treeHashHex"]);

        // 4. Application encrypt/decrypt + exportSecret agreement
        let ct = alice_call(json!({
            "op": "mlsEncryptApplication",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "groupIdB64": gid,
                "plaintext": b"hello native mls".to_vec(),
                "aad": b"room-aad".to_vec()
            }
        }))
        .unwrap();
        let dec = bob_call(json!({
            "op": "mlsDecryptApplication",
            "generation": bob_gen,
            "args": {
                "deviceId": bob_gen,
                "groupIdB64": gid,
                "ciphertextB64": ct
            }
        }))
        .unwrap();
        assert_eq!(
            STANDARD.decode(dec["plaintextB64"].as_str().unwrap()).unwrap(),
            b"hello native mls"
        );
        let sa = alice_call(json!({
            "op": "mlsExportSecret",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "groupIdB64": gid,
                "label": b"sync-key".to_vec(),
                "context": b"ctx-1".to_vec(),
                "len": 32
            }
        }))
        .unwrap();
        let sb = bob_call(json!({
            "op": "mlsExportSecret",
            "generation": bob_gen,
            "args": {
                "deviceId": bob_gen,
                "groupIdB64": gid,
                "labelB64": STANDARD.encode(b"sync-key"),
                "contextB64": STANDARD.encode(b"ctx-1"),
                "len": 32
            }
        }))
        .unwrap();
        assert_eq!(sa, sb);
        assert_eq!(sa.as_array().unwrap().len(), 32);

        // 5. SelfUpdate + DiscardPendingCommit + ProcessCommit + RemoveMember + LeaveLocal
        let pending_upd = bob_call(json!({
            "op": "mlsPrepareSelfUpdate",
            "generation": bob_gen,
            "args": {"deviceId": bob_gen, "groupIdB64": gid}
        }))
        .unwrap();
        assert!(
            bob_call(json!({
                "op": "mlsDiscardPendingCommit",
                "generation": bob_gen,
                "args": {
                    "deviceId": bob_gen,
                    "groupIdB64": gid,
                    "commitB64": pending_upd["commitB64"]
                }
            }))
            .unwrap()
            .is_null()
        );
        let alice_upd = alice_call(json!({
            "op": "mlsPrepareSelfUpdate",
            "generation": alice_gen,
            "args": {"deviceId": alice_gen, "groupIdB64": gid}
        }))
        .unwrap();
        let g2 = alice_call(json!({
            "op": "mlsConfirmPendingCommit",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "groupIdB64": gid,
                "commitB64": alice_upd["commitB64"],
                "epoch": 2,
                "treeHash": alice_upd["nextTreeHashHex"]
            }
        }))
        .unwrap();
        let bob_g2 = bob_call(json!({
            "op": "mlsProcessCommit",
            "generation": bob_gen,
            "args": {
                "deviceId": bob_gen,
                "groupIdB64": gid,
                "commitB64": alice_upd["commitB64"],
                "treeHash": g2["treeHashHex"]
            }
        }))
        .unwrap();
        assert_eq!(bob_g2["treeHashHex"], g2["treeHashHex"]);

        let rm_bob = alice_call(json!({
            "op": "mlsPrepareRemoveMember",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "groupIdB64": gid,
                "target": {
                    "instanceId": instance,
                    "userId": bob_user,
                    "deviceId": bob_gen
                }
            }
        }))
        .unwrap();
        let g3 = alice_call(json!({
            "op": "mlsConfirmPendingCommit",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "groupIdB64": gid,
                "commitB64": rm_bob["commitB64"],
                "epoch": 3,
                "treeHash": rm_bob["nextTreeHashHex"]
            }
        }))
        .unwrap();
        assert_eq!(g3["epoch"], 3);
        assert!(
            bob_call(json!({
                "op": "mlsLeaveLocal",
                "generation": bob_gen,
                "args": {"deviceId": bob_gen, "groupIdB64": gid}
            }))
            .unwrap()
            .is_null()
        );
        assert!(
            bob_call(json!({
                "op": "mlsGroupSummary",
                "generation": bob_gen,
                "args": {"deviceId": bob_gen, "groupIdB64": gid}
            }))
            .is_err()
        );

        // 6. Password wrap / unwrap roundtrip + rejection on wrong password/scope
        let data_key: Vec<u8> = (0u8..32).collect();
        let scope = json!({
            "instanceId": instance,
            "userId": alice_user,
            "dreamId": Uuid::new_v4().to_string(),
            "resourceId": "diary",
            "keyVersion": 1
        });
        let wrapped = alice_call(json!({
            "op": "passwordWrapKey",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "password": b"correct horse battery staple".to_vec(),
                "dataKey": data_key,
                "scope": scope
            }
        }))
        .unwrap();
        let unwrapped = alice_call(json!({
            "op": "passwordUnwrapKey",
            "generation": alice_gen,
            "args": {
                "deviceId": alice_gen,
                "passwordB64": STANDARD.encode(b"correct horse battery staple"),
                "wrapped": wrapped,
                "scope": scope
            }
        }))
        .unwrap();
        let got: Vec<u8> = serde_json::from_value(unwrapped).unwrap();
        assert_eq!(got, data_key);
        assert!(
            alice_call(json!({
                "op": "passwordUnwrapKey",
                "generation": alice_gen,
                "args": {
                    "deviceId": alice_gen,
                    "password": b"wrong-pass".to_vec(),
                    "wrapped": wrapped,
                    "scope": scope
                }
            }))
            .is_err()
        );
        let mut wrong_scope = scope.clone();
        wrong_scope["resourceId"] = json!("other");
        assert!(
            alice_call(json!({
                "op": "passwordUnwrapKey",
                "generation": alice_gen,
                "args": {
                    "deviceId": alice_gen,
                    "password": b"correct horse battery staple".to_vec(),
                    "wrapped": wrapped,
                    "scope": wrong_scope
                }
            }))
            .is_err()
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn unlock_guard_store_backoff_thresholds_restart_and_tamper_checks() {
        let root = std::env::temp_dir().join(format!("device-guard-store-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let instance = Uuid::new_v4().to_string();
        let user = Uuid::new_v4().to_string();
        let label = tag("stable", "https://example.invalid", &instance, &user);
        let other_label = tag("preview", "https://example.invalid", &instance, &user);
        let gpath = guard_path(&root.join(&label));
        let scope_json = json!({
            "instanceId": instance,
            "userId": user,
            "dreamId": Uuid::new_v4().to_string(),
            "resourceId": "diary",
            "keyVersion": 1
        })
        .to_string();
        let key = guard_scope_key(&instance, &user, &scope_json);

        // Injectable deterministic XOR-with-label-hash seam to verify pure persistence logic,
        // followed by real DPAPI verification below.
        let mock_seal = |lbl: &str, _seal: bool, data: &[u8]| -> Safe<Zeroizing<Vec<u8>>> {
            let mask = ring::digest::digest(&ring::digest::SHA256, lbl.as_bytes());
            let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
            for (i, &b) in data.iter().enumerate() {
                out.push(b ^ mask.as_ref()[i % 32]);
            }
            Ok(out)
        };

        // Missing guard file -> treated as empty map.
        assert!(load_guard_map(&gpath, &label, &mock_seal).unwrap().is_empty());

        // Exercise all backoff thresholds: 1..=2 => 0s, 3 => 5s, 4 => 15s, 5 => 60s,
        // 6..=9 => 300s, 10 => 900s, persisting and reloading across simulated restarts.
        let expected_delays = [0u64, 0, 5, 15, 60, 300, 300, 300, 300, 900];
        let mut now = 10_000u64;
        for (idx, &expected_delay) in expected_delays.iter().enumerate() {
            let mut map = load_guard_map(&gpath, &label, &mock_seal).unwrap();
            let entry = map.entry(key.clone()).or_default();
            assert!(entry.check_allowed(now).is_ok());
            let delay = entry.record_failure(now);
            assert_eq!(delay, expected_delay, "failure #{}", idx + 1);
            save_guard_map(&gpath, &label, &map, &mock_seal).unwrap();

            // Simulate process restart by reloading from disk.
            let reloaded = load_guard_map(&gpath, &label, &mock_seal).unwrap();
            let persisted = reloaded.get(&key).unwrap();
            assert_eq!(persisted.consecutive_failures, (idx + 1) as u32);
            assert_eq!(persisted.locked_until_unix, now + expected_delay);
            if expected_delay > 0 {
                assert!(persisted.check_allowed(now + expected_delay - 1).is_err());
                assert!(persisted.check_allowed(now + expected_delay).is_ok());
            }
            now += expected_delay.max(1);
        }

        // Verify 10th failure specifically persisted 900s lockout and resets on success after expiry.
        let mut reloaded = load_guard_map(&gpath, &label, &mock_seal).unwrap();
        let persisted = reloaded.get_mut(&key).unwrap();
        assert_eq!(persisted.consecutive_failures, 10);
        let unlock_at = persisted.locked_until_unix;
        assert!(persisted.check_allowed(unlock_at - 1).is_err());
        assert!(persisted.check_allowed(unlock_at).is_ok());
        persisted.record_success();
        save_guard_map(&gpath, &label, &reloaded, &mock_seal).unwrap();
        let after_reset = load_guard_map(&gpath, &label, &mock_seal).unwrap();
        assert_eq!(after_reset.get(&key).unwrap(), &UnlockGuard::default());

        // Real DPAPI seal/unseal + tamper fail-closed suite.
        let mut dpapi_map = BTreeMap::new();
        let mut g = UnlockGuard::default();
        g.record_failure(5000);
        g.record_failure(5001);
        assert_eq!(g.record_failure(5002), 5);
        dpapi_map.insert(key.clone(), g.clone());
        save_guard_map(&gpath, &label, &dpapi_map, &crypt).unwrap();

        let raw = fs::read(&gpath).unwrap();
        assert!(raw.starts_with(GUARD_MAGIC));
        assert!(!raw.windows(key.len()).any(|w| w == key.as_bytes()));
        assert_eq!(load_guard_map(&gpath, &label, &crypt).unwrap().get(&key), Some(&g));

        // Wrong label fails closed.
        assert!(load_guard_map(&gpath, &other_label, &crypt).is_err());

        // Bit flips in magic, sealed body, and HMAC tag all fail closed.
        for pos in [0, GUARD_MAGIC.len(), raw.len() / 2, raw.len() - 1] {
            let mut tampered = raw.clone();
            tampered[pos] ^= 0x01;
            fs::write(&gpath, &tampered).unwrap();
            assert!(
                load_guard_map(&gpath, &label, &crypt).is_err(),
                "bit flip at {pos} must fail closed"
            );
        }

        // Truncated, empty, and oversized guard files all fail closed.
        fs::write(&gpath, &raw[..raw.len() - 5]).unwrap();
        assert!(load_guard_map(&gpath, &label, &crypt).is_err());
        fs::write(&gpath, b"").unwrap();
        assert!(load_guard_map(&gpath, &label, &crypt).is_err());
        fs::write(&gpath, vec![0u8; MAX_GUARD_FILE_BYTES + 1]).unwrap();
        assert!(load_guard_map(&gpath, &label, &crypt).is_err());

        // Unreadable guard path (directory instead of file) fails closed.
        fs::remove_file(&gpath).unwrap();
        fs::create_dir(&gpath).unwrap();
        assert!(load_guard_map(&gpath, &label, &crypt).is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn password_unwrap_lockout_persists_across_restarts_and_fails_closed_on_tamper() {
        let root = std::env::temp_dir().join(format!("device-pwd-lockout-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let instance = Uuid::new_v4().to_string();
        let user = Uuid::new_v4().to_string();
        let label = tag("stable", "https://example.invalid", &instance, &user);
        let call_at = |now_unix: u64, v: Value| local_at(&root, &label, &instance, &user, &v, now_unix, crypt);

        let state = call_at(1000, json!({"op":"create"})).unwrap();
        let generation = state["generation"].as_str().unwrap().to_owned();
        let data_key: Vec<u8> = (10u8..42).collect();
        let scope = json!({
            "instanceId": instance,
            "userId": user,
            "dreamId": Uuid::new_v4().to_string(),
            "resourceId": "vault-diary",
            "keyVersion": 1
        });
        let wrapped = call_at(
            1000,
            json!({
                "op": "passwordWrapKey",
                "generation": generation,
                "args": {
                    "deviceId": generation,
                    "password": b"correct-secret-passphrase".to_vec(),
                    "dataKey": data_key,
                    "scope": scope
                }
            }),
        )
        .unwrap();

        let unwrap_req = |pw: &[u8]| {
            json!({
                "op": "passwordUnwrapKey",
                "generation": generation,
                "args": {
                    "deviceId": generation,
                    "password": pw.to_vec(),
                    "wrapped": wrapped,
                    "scope": scope
                }
            })
        };

        // 3 consecutive wrong passwords trigger 5s persistent lockout.
        for t in [1000u64, 1001, 1002] {
            assert_eq!(
                call_at(t, unwrap_req(b"wrong-password")).unwrap_err(),
                CustodyError::Unavailable
            );
        }

        // Simulated process restart: fresh local_at call reloads vault + .guard from disk.
        // Even the CORRECT password is rejected during the 5s lockout window (until t = 1007).
        let locked_err = call_at(1006, unwrap_req(b"correct-secret-passphrase")).unwrap_err();
        assert_eq!(
            locked_err,
            CustodyError::PasswordLocked {
                retry_after_secs: 1
            }
        );
        let (status, Json(body)) = map_custody_error(locked_err);
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"], "PASSWORD_LOCKED");
        assert_eq!(body["retryAfterSecs"], 1);

        // After lockout expires (t = 1007), correct password succeeds and resets counter on disk.
        let recovered = call_at(1007, unwrap_req(b"correct-secret-passphrase")).unwrap();
        let got: Vec<u8> = serde_json::from_value(recovered).unwrap();
        assert_eq!(got, data_key);

        let gpath = guard_path(&root.join(&label));
        let persisted = load_guard_map(&gpath, &label, &crypt).unwrap();
        let scope_key = guard_scope_key(&instance, &user, &scope.to_string());
        assert_eq!(persisted.get(&scope_key), Some(&UnlockGuard::default()));

        // Swapping the vault file over the .guard file fails closed even for the correct password.
        let vault_bytes = fs::read(root.join(&label)).unwrap();
        fs::write(&gpath, &vault_bytes).unwrap();
        assert_eq!(
            call_at(1010, unwrap_req(b"correct-secret-passphrase")).unwrap_err(),
            CustodyError::Unavailable
        );

        // Clearing the device removes both the vault file and the sibling .guard file.
        call_at(1011, json!({"op":"clear","generation":generation})).unwrap();
        assert!(!root.join(&label).exists());
        assert!(!gpath.exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn password_prompt_ops_reject_webview_password_respect_lockout_and_wrap_unwrap() {
        let root = std::env::temp_dir().join(format!("ddh-pw-prompt-{}", Uuid::new_v4()));
        let instance = Uuid::new_v4().to_string();
        let user = Uuid::new_v4().to_string();
        let label = tag("test", "https://hotel.test", &instance, &user);
        let created = local_at(&root, &label, &instance, &user, &json!({"op":"create"}), 2000, &crypt).unwrap();
        let generation = created["generation"].as_str().unwrap().to_owned();
        let scope = json!({
            "instanceId": instance,
            "userId": user,
            "dreamId": "dream-prompt",
            "resourceId": "vault-diary",
            "keyVersion": 1
        });
        let data_key = vec![0x5Au8; 32];

        // 1. Prompted ops MUST reject any password supplied by WebView/frontend args.
        let forged = json!({
            "op": "passwordWrapKeyPrompt",
            "generation": generation,
            "args": {
                "deviceId": generation,
                "password": b"from-webview".to_vec(),
                "dataKey": data_key,
                "scope": scope
            }
        });
        assert_eq!(
            perform_prompted_password_op(
                &root,
                &label,
                &instance,
                &user,
                &forged,
                2001,
                &crypt,
                |_, _| panic!("must not prompt when WebView supplies password")
            )
            .unwrap_err(),
            CustodyError::Unavailable
        );

        // 2. Host-prompted wrap creates PasswordWrappedKey without WebView ever seeing password.
        let wrap_req = json!({
            "op": "passwordWrapKeyPrompt",
            "generation": generation,
            "args": {
                "deviceId": generation,
                "dataKey": data_key,
                "scope": scope
            }
        });
        let wrapped = perform_prompted_password_op(
            &root,
            &label,
            &instance,
            &user,
            &wrap_req,
            2002,
            &crypt,
            |summary, create| {
                assert!(create);
                assert!(summary.contains("vault-diary"));
                Some(Zeroizing::new(b"host-only-secret".to_vec()))
            },
        )
        .unwrap();
        assert!(!wrapped.to_string().contains("host-only-secret"));

        let unwrap_req = json!({
            "op": "passwordUnwrapKeyPrompt",
            "generation": generation,
            "args": {
                "deviceId": generation,
                "wrapped": wrapped,
                "scope": scope
            }
        });

        // 3. Cancel returns PasswordCancelled without incrementing failure count.
        assert_eq!(
            perform_prompted_password_op(
                &root,
                &label,
                &instance,
                &user,
                &unwrap_req,
                2003,
                &crypt,
                |_, create| {
                    assert!(!create);
                    None
                }
            )
            .unwrap_err(),
            CustodyError::PasswordCancelled
        );

        // 4. Three wrong host-entered passwords trigger lockout; 4th attempt returns PasswordLocked BEFORE prompting!
        for t in [2004, 2005, 2006] {
            assert_eq!(
                perform_prompted_password_op(
                    &root,
                    &label,
                    &instance,
                    &user,
                    &unwrap_req,
                    t,
                    &crypt,
                    |_, _| Some(Zeroizing::new(b"wrong".to_vec()))
                )
                .unwrap_err(),
                CustodyError::Unavailable
            );
        }
        assert_eq!(
            perform_prompted_password_op(
                &root,
                &label,
                &instance,
                &user,
                &unwrap_req,
                2008,
                &crypt,
                |_, _| panic!("must not prompt while locked out")
            )
            .unwrap_err(),
            CustodyError::PasswordLocked {
                retry_after_secs: 3
            }
        );

        // 5. After lockout expires, host-prompted correct password succeeds.
        let recovered = perform_prompted_password_op(
            &root,
            &label,
            &instance,
            &user,
            &unwrap_req,
            2012,
            &crypt,
            |_, _| Some(Zeroizing::new(b"host-only-secret".to_vec())),
        )
        .unwrap();
        let got: Vec<u8> = serde_json::from_value(recovered).unwrap();
        assert_eq!(got, data_key);

        // 6. Full V44 payload lifecycle via passwordSealPayloadPrompt / passwordOpenPayloadPrompt:
        // create -> cancel aborts -> seal -> wrong password lockout -> unlock returns exact plaintext.
        let payload_scope = json!({
            "instanceId": instance,
            "userId": user,
            "dreamId": "dream-v44-full",
            "resourceId": "secret-vault",
            "keyVersion": 1,
        });
        let seal_req = json!({
            "op": "passwordSealPayloadPrompt",
            "generation": generation,
            "args": {
                "deviceId": generation,
                "location": "local",
                "scope": payload_scope,
                "plaintextB64": base64::engine::general_purpose::STANDARD.encode(br#"{"title":"diary","body":"v44-top-secret"}"#),
            }
        });
        // Cancel during create produces PasswordCancelled (zero write).
        assert_eq!(
            perform_prompted_password_op(&root, &label, &instance, &user, &seal_req, 3000, &crypt, |_, create| {
                assert!(create);
                None
            })
            .unwrap_err(),
            CustodyError::PasswordCancelled
        );
        // Confirmed create produces daydream.pwstorage/1 with zero plaintext.
        let sealed_payload = perform_prompted_password_op(
            &root,
            &label,
            &instance,
            &user,
            &seal_req,
            3001,
            &crypt,
            |_, create| {
                assert!(create);
                Some(Zeroizing::new(b"v44-user-password".to_vec()))
            },
        )
        .unwrap();
        assert_eq!(sealed_payload["format"], "daydream.pwstorage/1");
        assert!(!sealed_payload.to_string().contains("v44-top-secret"));

        // Unlock after restart reads back exact plaintext, while wrong password increments persistent guard.
        let open_req = json!({
            "op": "passwordOpenPayloadPrompt",
            "generation": generation,
            "args": {
                "deviceId": generation,
                "location": "local",
                "scope": payload_scope,
                "sealed": sealed_payload,
            }
        });
        assert_eq!(
            perform_prompted_password_op(&root, &label, &instance, &user, &open_req, 3002, &crypt, |_, create| {
                assert!(!create);
                Some(Zeroizing::new(b"wrong-pass".to_vec()))
            })
            .unwrap_err(),
            CustodyError::Unavailable
        );
        let opened = perform_prompted_password_op(
            &root,
            &label,
            &instance,
            &user,
            &open_req,
            3003,
            &crypt,
            |_, create| {
                assert!(!create);
                Some(Zeroizing::new(b"v44-user-password".to_vec()))
            },
        )
        .unwrap();
        assert_eq!(opened["text"], r#"{"title":"diary","body":"v44-top-secret"}"#);

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn key_export_permission_gates_custody_handle_and_blocks_after_revoke() {
        use crate::login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        let instance = Uuid::new_v4().to_string();
        let user = Uuid::new_v4().to_string();
        let access = Access::new("restore");
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: "http://127.0.0.1:1".into(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(user.clone());
        binding.policy.keys = true;

        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:43211"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&binding.generation).unwrap(),
        );

        let mut choices = choices::Choices::default();
        choices.apply_unified_policy(
            UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
        );
        let c = Connection {
            disconnected: false,
            choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry: "http://127.0.0.1:1".into(),
            routing: String::new(),
            instance: instance.clone(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec![],
            legal: Value::Null,
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 43211,
            product: "traveler".into(),
            connection: Mutex::new(Some(c)),
        });

        let req = json!({
            "op": "mlsExportSecret",
            "instance": instance,
            "user": user,
            "generation": "dev-1",
            "args": {"deviceId": "dev-1", "groupIdB64": "YWJj", "label": [1], "len": 32}
        });

        // 1. Script preset does NOT include high-risk KeyExport -> 403 LOCAL_PERMISSION_DENIED.
        let err = handle(State(host.clone()), h.clone(), Json(req.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1.0["error"], "LOCAL_PERMISSION_DENIED");

        // 2. Grant KeyExport via custom policy -> passes local permission gate (reaches unreachable hotel 502).
        {
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().unwrap();
            let mut policy =
                UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
            policy
                .set_local_permission(LoginPermission::KeyExport, true)
                .unwrap();
            c.choices.apply_unified_policy(policy);
        }
        let err = handle(State(host.clone()), h.clone(), Json(req.clone()))
            .await
            .unwrap_err();
        assert_ne!(err.1.0["error"], "LOCAL_PERMISSION_DENIED");

        // 3. Single-item revoke of KeyExport -> immediately blocked while Script's 6 normal perms remain active.
        {
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().unwrap();
            assert!(c.choices.close("keyExport"));
            assert!(!c.choices.allows_local_permission(LoginPermission::KeyExport));
            assert!(c.choices.allows_local_permission(LoginPermission::Notifications));
        }
        let err = handle(State(host), h, Json(req)).await.unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1.0["error"], "LOCAL_PERMISSION_DENIED");
    }
}
