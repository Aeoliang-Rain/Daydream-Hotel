use super::*;
use crate::permissions::validate_app_key;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const CHAT_MASTER_KEY: &str = "daydream.chat.storage.v1";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ChatStorageRequest {
    expected_generation: u64,
    instance_id: String,
    user_id: String,
    salt: String,
    initialize: bool,
}

const VAULT_MASTER_KEY: &str = "daydream.device.vault_master.v3";
const META_FILE: &str = "meta.v3.json";
const NONCE_LEN: usize = 12;
const MAX_VAULT_KEYS: usize = 1000;
const MAX_VAULT_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_VAULT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const PROTECTED_LEASE_SECS: u64 = 300;
const MAX_TTL_MS: i64 = 315_360_000_000;
const MAX_LIST_LIMIT: usize = 200;
const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_PREFIX_BYTES: usize = 128;
const MAX_CURSOR_BYTES: usize = 256;
const VAULT_LOCKED: &str = "VAULT_LOCKED";
const VAULT_VERIFICATION_FAILED: &str = "VAULT_VERIFICATION_FAILED";
const VAULT_QUOTA_EXCEEDED: &str = "VAULT_QUOTA_EXCEEDED";
const VAULT_INTEGRITY_ERROR: &str = "VAULT_INTEGRITY_ERROR";
const CONFLICT_VERSION: &str = "CONFLICT_VERSION";
const VALIDATION_FAILED: &str = "VALIDATION_FAILED";

pub(crate) fn validate_vault_key(key: &str) -> Res<()> {
    if key.is_empty()
        || key.len() > 128
        || key == "."
        || key == ".."
        || !key.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'.' | b'-')
        })
    {
        return Err(VALIDATION_FAILED);
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultMetaEntry {
    tier: String,
    version: u64,
    plaintext_bytes: u64,
    updated_at: String,
    expires_at: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultMeta {
    vault_epoch: u64,
    wrapped_dek_standard: String,
    wrapped_dek_protected: String,
    entries: BTreeMap<String, VaultMetaEntry>,
    total_plaintext_bytes: u64,
}

impl VaultMeta {
    fn validate(&self) -> Res<()> {
        if self.vault_epoch == 0
            || self.entries.len() > MAX_VAULT_KEYS
            || self.wrapped_dek_standard.is_empty()
            || self.wrapped_dek_protected.is_empty()
        {
            return Err(VAULT_INTEGRITY_ERROR);
        }
        let mut total: u64 = 0;
        for (key, entry) in &self.entries {
            validate_vault_key(key).map_err(|_| VAULT_INTEGRITY_ERROR)?;
            if !matches!(entry.tier.as_str(), "standard" | "protected")
                || entry.version == 0
                || entry.plaintext_bytes > MAX_VAULT_ENTRY_BYTES as u64
            {
                return Err(VAULT_INTEGRITY_ERROR);
            }
            total = total
                .checked_add(entry.plaintext_bytes)
                .ok_or(VAULT_INTEGRITY_ERROR)?;
        }
        if total != self.total_plaintext_bytes || total > MAX_VAULT_TOTAL_BYTES {
            return Err(VAULT_INTEGRITY_ERROR);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultEnvelope {
    v: u8,
    payload: String,
    hmac: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultGetRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) tier: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultSetRequest {
    #[serde(default)]
    max_keys: Option<usize>,
    #[serde(default)]
    max_total_bytes: Option<u64>,
    #[serde(default)]
    max_entry_bytes: Option<usize>,
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    pub(crate) key: String,
    pub(crate) value: Value,
    #[serde(default)]
    pub(crate) tier: Option<String>,
    #[serde(default)]
    pub(crate) expected_version: Option<u64>,
    #[serde(default)]
    pub(crate) if_absent: Option<bool>,
    #[serde(default)]
    pub(crate) ttl_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultDeleteRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) tier: Option<String>,
    #[serde(default)]
    pub(crate) expected_version: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultListRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    #[serde(default)]
    pub(crate) prefix: Option<String>,
    #[serde(default)]
    pub(crate) tier: Option<String>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
    #[serde(default)]
    pub(crate) cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultStatsRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultUnlockProtectedRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    pub(crate) app_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultLockProtectedRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultClearRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
}

fn parse_tier(tier: Option<&str>) -> Res<&'static str> {
    match tier {
        None | Some("standard") => Ok("standard"),
        Some("protected") => Ok("protected"),
        Some(_) => Err(VALIDATION_FAILED),
    }
}

fn parse_tier_opt(tier: Option<&str>) -> Res<Option<&'static str>> {
    match tier {
        None => Ok(None),
        Some("standard") => Ok(Some("standard")),
        Some("protected") => Ok(Some("protected")),
        Some(_) => Err(VALIDATION_FAILED),
    }
}

fn clean_app_name(raw: &str) -> Res<String> {
    let cleaned: String = raw.chars().filter(|character| !character.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(VALIDATION_FAILED);
    }
    Ok(trimmed.to_owned())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn random_bytes_32() -> Res<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0u8; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut_slice())
        .map_err(|_| STORE)?;
    Ok(bytes)
}

fn decode_key32(raw: &str) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = B64
        .decode(raw.as_bytes())
        .or_else(|_| STANDARD.decode(raw.as_bytes()))
        .ok()?;
    if bytes.len() != 32 {
        return None;
    }
    Some(Zeroizing::new(bytes))
}

fn hkdf_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let salt = Salt::new(HKDF_SHA256, salt);
    let prk = salt.extract(ikm);
    let info_slices = [info];
    let okm = prk.expand(&info_slices, HKDF_SHA256).map_err(|_| STORE)?;
    let mut out = Zeroizing::new(vec![0u8; 32]);
    okm.fill(out.as_mut_slice()).map_err(|_| STORE)?;
    Ok(out)
}

fn vault_partition_hash(instance_id: &str, user_id: &str, app_key: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"daydream.vault.partition.v3\0");
    hash.update(channel::CHANNEL_NAME.as_bytes());
    hash.update(b"\0");
    hash.update(instance_id.as_bytes());
    hash.update(b"\0");
    hash.update(user_id.as_bytes());
    hash.update(b"\0");
    hash.update(app_key.as_bytes());
    format!("{:x}", hash.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; 32];
    for index in 0..32 {
        let high = hex_value(bytes[index * 2])?;
        let low = hex_value(bytes[index * 2 + 1])?;
        out[index] = (high << 4) | low;
    }
    Some(out)
}

fn seal_bytes(key: &[u8], aad: &str, plaintext: &[u8]) -> Res<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| STORE)?;
    let key = LessSafeKey::new(unbound);
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| STORE)?;
    let nonce_obj = Nonce::assume_unique_for_key(nonce);
    let mut buffer = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce_obj, Aad::from(aad.as_bytes()), &mut buffer)
        .map_err(|_| STORE)?;
    let mut blob = Vec::with_capacity(NONCE_LEN + buffer.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&buffer);
    buffer.zeroize();
    Ok(blob)
}

fn open_bytes(key: &[u8], aad: &str, blob: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(VAULT_INTEGRITY_ERROR);
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| VAULT_INTEGRITY_ERROR)?;
    let key = LessSafeKey::new(unbound);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[..NONCE_LEN]);
    let nonce_obj = Nonce::assume_unique_for_key(nonce);
    let mut buffer = blob[NONCE_LEN..].to_vec();
    let plaintext = {
        let opened = key
            .open_in_place(nonce_obj, Aad::from(aad.as_bytes()), &mut buffer)
            .map_err(|_| VAULT_INTEGRITY_ERROR)?;
        opened.to_vec()
    };
    buffer.zeroize();
    Ok(Zeroizing::new(plaintext))
}

struct Partition {
    instance_id: String,
    user_id: String,
    app_key: String,
    hash: String,
    dir: PathBuf,
    entries_dir: PathBuf,
    meta_key: Zeroizing<Vec<u8>>,
    kek: Zeroizing<Vec<u8>>,
}

impl Partition {
    fn new(
        os: &dyn Platform,
        instance_id: String,
        user_id: String,
        app_key: String,
        master: &[u8],
    ) -> Res<Self> {
        let hash = vault_partition_hash(&instance_id, &user_id, &app_key);
        let dir = os.path().join("vault").join(&hash);
        let entries_dir = dir.join("entries");
        let meta_salt = format!("daydream.vault.meta-hmac.v3:{}", channel::CHANNEL_NAME);
        let meta_key = hkdf_key(master, meta_salt.as_bytes(), hash.as_bytes())?;
        let kek_salt = format!("daydream.vault.kek.v3:{}", channel::CHANNEL_NAME);
        let mut info = Vec::new();
        info.extend_from_slice(instance_id.as_bytes());
        info.push(0);
        info.extend_from_slice(user_id.as_bytes());
        info.push(0);
        info.extend_from_slice(app_key.as_bytes());
        let kek = hkdf_key(master, kek_salt.as_bytes(), &info)?;
        Ok(Self {
            instance_id,
            user_id,
            app_key,
            hash,
            dir,
            entries_dir,
            meta_key,
            kek,
        })
    }

    fn meta_path(&self) -> PathBuf {
        self.dir.join(META_FILE)
    }

    fn entry_file_name(key: &str) -> String {
        format!("{:x}.v3.bin", Sha256::digest(key.as_bytes()))
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        self.entries_dir.join(Self::entry_file_name(key))
    }

    fn read_meta(&self) -> Res<VaultMeta> {
        let bytes = match std::fs::read(self.meta_path()) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(VAULT_INTEGRITY_ERROR);
            }
            Err(_) => return Err(STORE),
        };
        let envelope: VaultEnvelope =
            serde_json::from_slice(&bytes).map_err(|_| VAULT_INTEGRITY_ERROR)?;
        if envelope.v != 3
            || !verify_meta_hmac(self, envelope.payload.as_bytes(), &envelope.hmac)
        {
            return Err(VAULT_INTEGRITY_ERROR);
        }
        let meta: VaultMeta =
            serde_json::from_str(&envelope.payload).map_err(|_| VAULT_INTEGRITY_ERROR)?;
        meta.validate()?;
        Ok(meta)
    }

    fn write_meta(&self, meta: &VaultMeta) -> Res<()> {
        let payload = serde_json::to_string(meta).map_err(|_| STORE)?;
        let hmac = meta_hmac_hex(self, &payload);
        let signed = VaultEnvelope {
            v: 3,
            payload,
            hmac,
        };
        let bytes = serde_json::to_vec(&signed).map_err(|_| STORE)?;
        std::fs::create_dir_all(&self.dir).map_err(|_| STORE)?;
        persist(&self.dir, META_FILE, &bytes)
    }
}

fn meta_hmac_hex(part: &Partition, payload: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, part.meta_key.as_slice());
    let tag = ring::hmac::sign(&key, payload.as_bytes());
    hex_encode(tag.as_ref())
}

fn verify_meta_hmac(part: &Partition, payload: &[u8], hmac_hex: &str) -> bool {
    let Some(provided) = decode_hex_32(hmac_hex) else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, part.meta_key.as_slice());
    let tag = ring::hmac::sign(&key, payload);
    let mut expected = [0u8; 32];
    expected.copy_from_slice(tag.as_ref());
    bool::from(expected[..].ct_eq(&provided[..]))
}

fn wrap_aad(part: &Partition, vault_epoch: u64, tier: &str) -> String {
    format!(
        "daydream.vault.wrap.v3\0{}\0{}\0{}\0{}",
        channel::CHANNEL_NAME,
        part.hash,
        vault_epoch,
        tier
    )
}

fn wrap_dek(part: &Partition, vault_epoch: u64, tier: &str, dek: &[u8]) -> Res<String> {
    if dek.len() != 32 {
        return Err(STORE);
    }
    let aad = wrap_aad(part, vault_epoch, tier);
    let blob = seal_bytes(part.kek.as_slice(), &aad, dek)?;
    Ok(B64.encode(&blob))
}

fn unwrap_dek(
    part: &Partition,
    vault_epoch: u64,
    tier: &str,
    wrapped: &str,
) -> Res<Zeroizing<Vec<u8>>> {
    let blob = B64
        .decode(wrapped.as_bytes())
        .or_else(|_| STANDARD.decode(wrapped.as_bytes()))
        .map_err(|_| VAULT_INTEGRITY_ERROR)?;
    let aad = wrap_aad(part, vault_epoch, tier);
    let plain = open_bytes(part.kek.as_slice(), &aad, &blob)?;
    if plain.len() != 32 {
        return Err(VAULT_INTEGRITY_ERROR);
    }
    Ok(plain)
}

fn unwrap_tier_dek(part: &Partition, meta: &VaultMeta, tier: &str) -> Res<Zeroizing<Vec<u8>>> {
    let wrapped = if tier == "protected" {
        &meta.wrapped_dek_protected
    } else if tier == "standard" {
        &meta.wrapped_dek_standard
    } else {
        return Err(VAULT_INTEGRITY_ERROR);
    };
    unwrap_dek(part, meta.vault_epoch, tier, wrapped)
}

fn entry_aad(
    part: &Partition,
    key: &str,
    tier: &str,
    version: u64,
    expires_at: Option<i64>,
    vault_epoch: u64,
) -> Res<String> {
    let json_string = |value: &str| serde_json::to_string(value).map_err(|_| STORE);
    let expires_at_json = expires_at
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_owned());
    Ok(format!(
        r#"{{"appKey":{},"channel":{},"expiresAt":{},"instanceId":{},"key":{},"tier":{},"userId":{},"v":3,"vaultEpoch":{},"version":{}}}"#,
        json_string(&part.app_key)?,
        json_string(channel::CHANNEL_NAME)?,
        expires_at_json,
        json_string(&part.instance_id)?,
        json_string(key)?,
        json_string(tier)?,
        json_string(&part.user_id)?,
        vault_epoch,
        version
    ))
}

fn protected_key(instance_id: &str, user_id: &str, app_key: &str) -> (String, String, String) {
    (
        instance_id.to_owned(),
        user_id.to_owned(),
        app_key.to_owned(),
    )
}

fn require_protected_unlock(s: &mut State, key: &(String, String, String)) -> Res<()> {
    let live = s
        .protected_unlocks
        .get(key)
        .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(PROTECTED_LEASE_SECS));
    if live {
        if let Some(at) = s.protected_unlocks.get_mut(key) {
            *at = std::time::Instant::now();
        }
        Ok(())
    } else {
        let _ = s.protected_unlocks.remove(key);
        Err(VAULT_LOCKED)
    }
}

fn is_protected_unlocked(s: &mut State, key: &(String, String, String)) -> bool {
    let live = s
        .protected_unlocks
        .get(key)
        .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(PROTECTED_LEASE_SECS));
    if !live {
        let _ = s.protected_unlocks.remove(key);
    }
    live
}

fn purge_expired(part: &Partition, meta: &mut VaultMeta) -> Res<bool> {
    let cutoff = now_ms();
    let expired: Vec<String> = meta
        .entries
        .iter()
        .filter(|(_, entry)| entry.expires_at.is_some_and(|expires| expires <= cutoff))
        .map(|(key, _)| key.clone())
        .collect();
    if expired.is_empty() {
        return Ok(false);
    }
    for key in &expired {
        if let Some(entry) = meta.entries.remove(key) {
            meta.total_plaintext_bytes = meta
                .total_plaintext_bytes
                .saturating_sub(entry.plaintext_bytes);
        }
    }
    // Persist the signed metadata before deleting ciphertext files.
    part.write_meta(meta)?;
    for key in &expired {
        let _ = std::fs::remove_file(part.entry_path(key));
    }
    Ok(true)
}

fn empty_get_result() -> Value {
    json!({
        "value": null,
        "version": 0,
        "tier": null,
        "updatedAt": null,
        "expiresAt": null,
    })
}

impl Host {
    // Only the authenticated top-level client can derive its own installation key.
    // The OS master and the signing/exchange keys never cross this IPC method.
    pub(crate) fn chat_storage_key(&self, g: u64, req: ChatStorageRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        require(req.salt.len() == 44)?;
        let salt = decode_key32(&req.salt).ok_or(DENY)?;
        let _store = self.device_store_lock.lock().unwrap_or_else(|p| p.into_inner());
        let s = self.at(g)?;
        let (instance, user) = s.authenticated_identity(g)?;
        require(req.instance_id == instance && req.user_id == user)?;
        let master = match self.os.read(CHAT_MASTER_KEY)? {
            Some(raw) => decode_key32(&Zeroizing::new(raw)).ok_or(VAULT_INTEGRITY_ERROR)?,
            None if req.initialize => {
                let secret = random_bytes_32()?;
                let encoded = Zeroizing::new(B64.encode(secret.as_slice()));
                self.os.write(CHAT_MASTER_KEY, Some(encoded.as_str()))?;
                let check = Zeroizing::new(self.os.read(CHAT_MASTER_KEY)?.ok_or(STORE)?);
                require(eq(&encoded, &check))?;
                secret
            }
            None => return Err(VAULT_INTEGRITY_ERROR),
        };
        let context = json!([CHAT_MASTER_KEY, channel::CHANNEL_NAME, instance, user]).to_string();
        let scoped = hkdf_key(&master, &salt, context.as_bytes())?;
        Ok(Value::String(STANDARD.encode(scoped.as_slice())))
    }

    fn read_master(&self) -> Res<Option<Zeroizing<Vec<u8>>>> {
        match self.os.read(VAULT_MASTER_KEY)? {
            None => Ok(None),
            Some(mut raw) => {
                let parsed = decode_key32(&raw);
                raw.zeroize();
                parsed.ok_or(VAULT_INTEGRITY_ERROR).map(Some)
            }
        }
    }

    fn ensure_master(&self) -> Res<Zeroizing<Vec<u8>>> {
        if let Some(master) = self.read_master()? {
            return Ok(master);
        }
        let master = random_bytes_32()?;
        let mut encoded = B64.encode(master.as_slice());
        let written = self.os.write(VAULT_MASTER_KEY, Some(&encoded));
        encoded.zeroize();
        written?;
        Ok(master)
    }

    fn open_partition(
        &self,
        instance_id: &str,
        user_id: &str,
        app_key: &str,
    ) -> Res<Option<(Partition, VaultMeta)>> {
        let hash = vault_partition_hash(instance_id, user_id, app_key);
        let dir = self.os.path().join("vault").join(&hash);
        if !dir.join(META_FILE).exists() {
            return Ok(None);
        }
        let master = match self.read_master()? {
            Some(master) => master,
            None => return Err(VAULT_INTEGRITY_ERROR),
        };
        let part = Partition::new(
            &*self.os,
            instance_id.to_owned(),
            user_id.to_owned(),
            app_key.to_owned(),
            master.as_slice(),
        )?;
        let meta = part.read_meta()?;
        Ok(Some((part, meta)))
    }

    fn create_partition(
        &self,
        instance_id: &str,
        user_id: &str,
        app_key: &str,
    ) -> Res<(Partition, VaultMeta)> {
        let master = self.ensure_master()?;
        let part = Partition::new(
            &*self.os,
            instance_id.to_owned(),
            user_id.to_owned(),
            app_key.to_owned(),
            master.as_slice(),
        )?;
        let dek_standard = random_bytes_32()?;
        let dek_protected = random_bytes_32()?;
        let vault_epoch = 1;
        let wrapped_standard = wrap_dek(&part, vault_epoch, "standard", dek_standard.as_slice())?;
        let wrapped_protected =
            wrap_dek(&part, vault_epoch, "protected", dek_protected.as_slice())?;
        let meta = VaultMeta {
            vault_epoch,
            wrapped_dek_standard: wrapped_standard,
            wrapped_dek_protected: wrapped_protected,
            entries: BTreeMap::new(),
            total_plaintext_bytes: 0,
        };
        Ok((part, meta))
    }

    pub(crate) fn vault_get(&self, g: u64, req: VaultGetRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        validate_vault_key(&req.key)?;
        let requested_tier = parse_tier_opt(req.tier.as_deref())?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let unlock_key = protected_key(&instance_id, &user_id, &req.app_key);
        let Some((part, mut meta)) = self.open_partition(&instance_id, &user_id, &req.app_key)?
        else {
            if requested_tier == Some("protected") {
                require_protected_unlock(&mut s, &unlock_key)?;
            }
            return Ok(empty_get_result());
        };
        let entry = meta.entries.get(&req.key).cloned();
        let needs_unlock = requested_tier == Some("protected")
            || entry
                .as_ref()
                .is_some_and(|entry| entry.tier.as_str() == "protected");
        if needs_unlock {
            require_protected_unlock(&mut s, &unlock_key)?;
        }
        let Some(entry) = entry else {
            return Ok(empty_get_result());
        };
        if entry
            .expires_at
            .is_some_and(|expires| expires <= now_ms())
        {
            purge_expired(&part, &mut meta)?;
            return Ok(empty_get_result());
        }
        let dek = unwrap_tier_dek(&part, &meta, &entry.tier)?;
        let blob = match std::fs::read(part.entry_path(&req.key)) {
            Ok(blob) => blob,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(VAULT_INTEGRITY_ERROR);
            }
            Err(_) => return Err(STORE),
        };
        let aad = entry_aad(
            &part,
            &req.key,
            &entry.tier,
            entry.version,
            entry.expires_at,
            meta.vault_epoch,
        )?;
        let plain = open_bytes(dek.as_slice(), &aad, &blob)?;
        if plain.len() as u64 != entry.plaintext_bytes {
            return Err(VAULT_INTEGRITY_ERROR);
        }
        let value: Value =
            serde_json::from_slice(plain.as_slice()).map_err(|_| VAULT_INTEGRITY_ERROR)?;
        Ok(json!({
            "value": value,
            "version": entry.version,
            "tier": entry.tier,
            "updatedAt": entry.updated_at,
            "expiresAt": entry.expires_at,
        }))
    }

    pub(crate) fn vault_set(&self, g: u64, req: VaultSetRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        validate_vault_key(&req.key)?;
        let tier = parse_tier(req.tier.as_deref())?;
        if req.expected_version.is_some() && req.if_absent == Some(true) {
            return Err(VALIDATION_FAILED);
        }
        if let Some(ttl_ms) = req.ttl_ms {
            if !(0..=MAX_TTL_MS).contains(&ttl_ms) {
                return Err(VALIDATION_FAILED);
            }
        }
        let serialized = serde_json::to_vec(&req.value).map_err(|_| VALIDATION_FAILED)?;
        let entry_limit = req.max_entry_bytes.unwrap_or(MAX_VAULT_ENTRY_BYTES).min(MAX_VAULT_ENTRY_BYTES);
        let key_limit = req.max_keys.unwrap_or(MAX_VAULT_KEYS).min(MAX_VAULT_KEYS);
        let total_limit = req.max_total_bytes.unwrap_or(MAX_VAULT_TOTAL_BYTES).min(MAX_VAULT_TOTAL_BYTES);
        if serialized.len() > entry_limit {
            return Err(VAULT_QUOTA_EXCEEDED);
        }
        let plaintext_len = serialized.len() as u64;
        let serialized = Zeroizing::new(serialized);
        let expires_at = match req.ttl_ms {
            Some(ttl_ms) => Some(now_ms().checked_add(ttl_ms).ok_or(VALIDATION_FAILED)?),
            None => None,
        };
        let updated_at = iso(now())?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let unlock_key = protected_key(&instance_id, &user_id, &req.app_key);
        let loaded = self.open_partition(&instance_id, &user_id, &req.app_key)?;
        let (part, mut meta) = match loaded {
            Some(pair) => pair,
            None => {
                if tier == "protected" {
                    require_protected_unlock(&mut s, &unlock_key)?;
                }
                if let Some(expected) = req.expected_version {
                    if expected != 0 {
                        return Err(CONFLICT_VERSION);
                    }
                }
                self.create_partition(&instance_id, &user_id, &req.app_key)?
            }
        };
        let existing = meta.entries.get(&req.key).cloned();
        let touches_protected = tier == "protected"
            || existing
                .as_ref()
                .is_some_and(|entry| entry.tier.as_str() == "protected");
        if touches_protected {
            require_protected_unlock(&mut s, &unlock_key)?;
        }
        if req.if_absent == Some(true) && existing.is_some() {
            return Err(CONFLICT_VERSION);
        }
        let current_version = existing.as_ref().map_or(0, |entry| entry.version);
        if let Some(expected) = req.expected_version {
            if current_version != expected {
                return Err(CONFLICT_VERSION);
            }
        }
        let new_version = current_version.checked_add(1).ok_or(STORE)?;
        if existing.is_none() && meta.entries.len() >= key_limit {
            return Err(VAULT_QUOTA_EXCEEDED);
        }
        let old_bytes = existing.as_ref().map_or(0, |entry| entry.plaintext_bytes);
        let new_total = meta
            .total_plaintext_bytes
            .saturating_sub(old_bytes)
            .checked_add(plaintext_len)
            .ok_or(VAULT_QUOTA_EXCEEDED)?;
        if new_total > total_limit {
            return Err(VAULT_QUOTA_EXCEEDED);
        }
        let vault_epoch = meta.vault_epoch;
        let aad = entry_aad(
            &part,
            &req.key,
            tier,
            new_version,
            expires_at,
            vault_epoch,
        )?;
        let dek = unwrap_tier_dek(&part, &meta, tier)?;
        let blob = seal_bytes(dek.as_slice(), &aad, serialized.as_slice())?;
        std::fs::create_dir_all(&part.entries_dir).map_err(|_| STORE)?;
        let entry_name = Partition::entry_file_name(&req.key);
        persist(&part.entries_dir, &entry_name, &blob)?;
        meta.entries.insert(
            req.key.clone(),
            VaultMetaEntry {
                tier: tier.to_owned(),
                version: new_version,
                plaintext_bytes: plaintext_len,
                updated_at: updated_at.clone(),
                expires_at,
            },
        );
        meta.total_plaintext_bytes = new_total;
        part.write_meta(&meta)?;
        Ok(json!({
            "key": req.key,
            "version": new_version,
            "tier": tier,
            "plaintextBytes": plaintext_len,
            "updatedAt": updated_at,
            "expiresAt": expires_at,
        }))
    }

    pub(crate) fn vault_delete(&self, g: u64, req: VaultDeleteRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        validate_vault_key(&req.key)?;
        let _ = parse_tier_opt(req.tier.as_deref())?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let unlock_key = protected_key(&instance_id, &user_id, &req.app_key);
        let Some((part, mut meta)) = self.open_partition(&instance_id, &user_id, &req.app_key)?
        else {
            if req.expected_version.is_some() {
                return Err(CONFLICT_VERSION);
            }
            return Ok(json!({"deleted": false}));
        };
        let existing = meta.entries.get(&req.key).cloned();
        if existing
            .as_ref()
            .is_some_and(|entry| entry.tier.as_str() == "protected")
        {
            require_protected_unlock(&mut s, &unlock_key)?;
        }
        let Some(entry) = existing else {
            if req.expected_version.is_some() {
                return Err(CONFLICT_VERSION);
            }
            return Ok(json!({"deleted": false}));
        };
        if let Some(expected) = req.expected_version {
            if entry.version != expected {
                return Err(CONFLICT_VERSION);
            }
        }
        let _ = meta.entries.remove(&req.key);
        meta.total_plaintext_bytes = meta
            .total_plaintext_bytes
            .saturating_sub(entry.plaintext_bytes);
        part.write_meta(&meta)?;
        let _ = std::fs::remove_file(part.entry_path(&req.key));
        Ok(json!({"deleted": true}))
    }

    pub(crate) fn vault_list(&self, g: u64, req: VaultListRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        let requested_tier = parse_tier_opt(req.tier.as_deref())?;
        if let Some(prefix) = &req.prefix {
            if prefix.len() > MAX_PREFIX_BYTES || prefix.chars().any(char::is_control) {
                return Err(VALIDATION_FAILED);
            }
        }
        let limit = match req.limit {
            None => DEFAULT_LIST_LIMIT,
            Some(0) => return Err(VALIDATION_FAILED),
            Some(value) => value.min(MAX_LIST_LIMIT),
        };
        let after = match &req.cursor {
            None => None,
            Some(cursor) => {
                if cursor.len() > MAX_CURSOR_BYTES {
                    return Err(VALIDATION_FAILED);
                }
                let bytes = B64
                    .decode(cursor.as_bytes())
                    .map_err(|_| VALIDATION_FAILED)?;
                let decoded = String::from_utf8(bytes).map_err(|_| VALIDATION_FAILED)?;
                validate_vault_key(&decoded).map_err(|_| VALIDATION_FAILED)?;
                Some(decoded)
            }
        };
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let Some((part, mut meta)) = self.open_partition(&instance_id, &user_id, &req.app_key)?
        else {
            return Ok(json!({
                "items": [],
                "hasMore": false,
                "nextCursor": Value::Null,
            }));
        };
        purge_expired(&part, &mut meta)?;
        let prefix = req.prefix.as_deref().unwrap_or("");
        let mut items = Vec::new();
        let mut has_more = false;
        let mut last_key: Option<String> = None;
        for (key, entry) in &meta.entries {
            if !key.starts_with(prefix) {
                continue;
            }
            if let Some(tier) = requested_tier {
                if entry.tier.as_str() != tier {
                    continue;
                }
            }
            if let Some(after) = after.as_deref() {
                if key.as_str() <= after {
                    continue;
                }
            }
            if items.len() >= limit {
                has_more = true;
                break;
            }
            items.push(json!({
                "key": key.clone(),
                "tier": entry.tier.clone(),
                "version": entry.version,
                "plaintextBytes": entry.plaintext_bytes,
                "updatedAt": entry.updated_at.clone(),
                "expiresAt": entry.expires_at,
            }));
            last_key = Some(key.clone());
        }
        let next_cursor = if has_more {
            last_key
                .as_ref()
                .map(|key| Value::String(B64.encode(key.as_bytes())))
        } else {
            None
        };
        Ok(json!({
            "items": items,
            "hasMore": has_more,
            "nextCursor": next_cursor,
        }))
    }

    pub(crate) fn vault_stats(&self, g: u64, req: VaultStatsRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let unlock_key = protected_key(&instance_id, &user_id, &req.app_key);
        let unlocked = is_protected_unlocked(&mut s, &unlock_key);
        let (key_count, total_bytes, vault_epoch) =
            match self.open_partition(&instance_id, &user_id, &req.app_key)? {
                None => (0usize, 0u64, 1u64),
                Some((part, mut meta)) => {
                    purge_expired(&part, &mut meta)?;
                    (
                        meta.entries.len(),
                        meta.total_plaintext_bytes,
                        meta.vault_epoch,
                    )
                }
            };
        Ok(json!({
            "keyCount": key_count,
            "totalPlaintextBytes": total_bytes,
            "maxKeys": MAX_VAULT_KEYS,
            "maxTotalBytes": MAX_VAULT_TOTAL_BYTES,
            "maxEntryBytes": MAX_VAULT_ENTRY_BYTES,
            "protectedUnlocked": unlocked,
            "vaultEpoch": vault_epoch,
        }))
    }

    pub(crate) async fn vault_unlock_protected(
        &self,
        g: u64,
        req: VaultUnlockProtectedRequest,
    ) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        let (instance_id, user_id, app_name) = {
            let s = self.at(g)?;
            let (instance_id, user_id) = s.authenticated_identity(g)?;
            validate_app_key(&req.app_key)?;
            let app_name = clean_app_name(&req.app_name)?;
            (instance_id, user_id, app_name)
        };
        let prompt = format!(
            "允许小程序「{}」解锁并访问本机高敏加密储存仓？（解锁后 5 分钟内有效）",
            app_name
        );
        let os = Arc::clone(&self.os);
        let confirmed = tokio::task::spawn_blocking(move || os.confirm(&prompt))
            .await
            .map_err(|_| STORE)?;
        if !confirmed {
            return Err(VAULT_VERIFICATION_FAILED);
        }
        let mut s = self.at(g)?;
        let (current_instance, current_user) = s.authenticated_identity(g)?;
        require(current_instance == instance_id && current_user == user_id)?;
        s.protected_unlocks.insert(
            (instance_id, user_id, req.app_key),
            std::time::Instant::now(),
        );
        Ok(json!({"unlocked": true, "expiresInMs": 300_000}))
    }

    pub(crate) fn vault_lock_protected(
        &self,
        g: u64,
        req: VaultLockProtectedRequest,
    ) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        let mut s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let _ = s
            .protected_unlocks
            .remove(&(instance_id, user_id, req.app_key));
        Ok(json!(true))
    }

    pub(crate) fn vault_clear(&self, g: u64, req: VaultClearRequest) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let unlock_key = protected_key(&instance_id, &user_id, &req.app_key);
        let (part, new_meta) = match self.open_partition(&instance_id, &user_id, &req.app_key)? {
            Some((part, meta)) => {
                if meta
                    .entries
                    .values()
                    .any(|entry| entry.tier.as_str() == "protected")
                {
                    require_protected_unlock(&mut s, &unlock_key)?;
                }
                let new_epoch = meta.vault_epoch.checked_add(1).ok_or(STORE)?;
                let dek_standard = random_bytes_32()?;
                let dek_protected = random_bytes_32()?;
                let wrapped_standard =
                    wrap_dek(&part, new_epoch, "standard", dek_standard.as_slice())?;
                let wrapped_protected =
                    wrap_dek(&part, new_epoch, "protected", dek_protected.as_slice())?;
                let new_meta = VaultMeta {
                    vault_epoch: new_epoch,
                    wrapped_dek_standard: wrapped_standard,
                    wrapped_dek_protected: wrapped_protected,
                    entries: BTreeMap::new(),
                    total_plaintext_bytes: 0,
                };
                (part, new_meta)
            }
            None => self.create_partition(&instance_id, &user_id, &req.app_key)?,
        };
        let vault_epoch = new_meta.vault_epoch;
        // Shred the old DEKs first; ciphertext cleanup can safely resume afterwards.
        part.write_meta(&new_meta)?;
        if let Ok(entries) = std::fs::read_dir(&part.entries_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        let _ = s.protected_unlocks.remove(&unlock_key);
        Ok(json!({"cleared": true, "vaultEpoch": vault_epoch}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        parse, random, CustomHeader, Host, Platform, Profile, Res, Session, CHANGED, DENY, STORE,
    };
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    struct TestOs {
        dir: PathBuf,
        written: Mutex<HashMap<String, String>>,
        storage: AtomicBool,
        confirms: Mutex<Vec<String>>,
        confirm_result: AtomicBool,
        confirm_entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        confirm_release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Drop for TestOs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Platform for TestOs {
        fn path(&self) -> PathBuf {
            self.dir.clone()
        }
        fn read(&self, key: &str) -> Res<Option<String>> {
            Ok(self.written.lock().unwrap().get(key).cloned())
        }
        fn write(&self, key: &str, value: Option<&str>) -> Res<()> {
            if let Some(value) = value {
                if !self.storage.load(Ordering::SeqCst) {
                    return Err(STORE);
                }
                self.written
                    .lock()
                    .unwrap()
                    .insert(key.to_owned(), value.to_owned());
            } else {
                self.written.lock().unwrap().remove(key);
            }
            Ok(())
        }
        fn confirm(&self, message: &str) -> bool {
            self.confirms.lock().unwrap().push(message.to_owned());
            if let Some(sender) = self.confirm_entered.lock().unwrap().take() {
                let _ = sender.send(());
            }
            if let Some(receiver) = self.confirm_release.lock().unwrap().take() {
                let _ = receiver.recv();
            }
            self.confirm_result.load(Ordering::SeqCst)
        }
        fn launch(&self, _url: &str, _on_exit: Arc<tokio::sync::Notify>) -> Res<()> {
            Err(DENY)
        }
        fn repo(
            &self,
            _g: u64,
            _profile: &Profile,
            _url: &str,
            _headers: Vec<CustomHeader>,
            _ticket: Option<&str>,
        ) -> Res<()> {
            Ok(())
        }
        fn post(&self, _packet: Value, _generation: u64) {}
    }

    fn fixture() -> (Arc<Host>, Arc<TestOs>) {
        let os = Arc::new(TestOs {
            dir: std::env::temp_dir().join(random().unwrap()),
            written: Mutex::new(HashMap::new()),
            storage: AtomicBool::new(true),
            confirms: Mutex::new(Vec::new()),
            confirm_result: AtomicBool::new(true),
            confirm_entered: Mutex::new(None),
            confirm_release: Mutex::new(None),
        });
        let host = Host::new(os.clone()).unwrap();
        let profile: Profile = parse(json!({
            "instanceId": "one",
            "displayName": "One",
            "services": {
                "platformOrigin": "https://app.example.test",
                "gitOrigin": "https://git.example.test",
                "authOrigin": "https://auth.example.test"
            },
            "oidcIssuerUrl": "https://sso.example.test/",
            "catalogRootPublicKeys": []
        }))
        .unwrap();
        host.update(1, profile, "profile_updated").unwrap();
        {
            let mut state = host.lock();
            state.generation = 7;
            state.issued = true;
            state.session = Some(Session {
                user: "member".into(),
                epoch: "0".into(),
                token: "test-canary".into(),
            });
        }
        (host, os)
    }

    fn request<T: serde::de::DeserializeOwned>(value: Value) -> T {
        serde_json::from_value(value).unwrap()
    }

    fn grant_unlock(host: &Host, app_key: &str) {
        host.lock().protected_unlocks.insert(
            ("one".into(), "member".into(), app_key.into()),
            std::time::Instant::now(),
        );
    }

    fn partition_entries_dir(host: &Host, instance: &str, user: &str, app_key: &str) -> PathBuf {
        host.os
            .path()
            .join("vault")
            .join(vault_partition_hash(instance, user, app_key))
            .join("entries")
    }

    #[test]
    fn chat_storage_scopes_the_os_key_and_preserves_it_on_session_rotation() {
        let (host, os) = fixture();
        let req = |g, user: &str, salt, initialize| ChatStorageRequest {
            expected_generation: g,
            instance_id: "one".into(),
            user_id: user.into(),
            salt: STANDARD.encode([salt; 32]),
            initialize,
        };
        let derive = |g, user, salt, init| host.chat_storage_key(g, req(g, user, salt, init));
        assert!(derive(7, "member", 1, false).is_err());
        assert!(derive(7, "other", 1, true).is_err());
        assert!(derive(6, "member", 1, true).is_err());
        let first = derive(7, "member", 1, true).unwrap();
        assert_ne!(first, derive(7, "member", 2, false).unwrap());
        host.lock().generation = 8;
        assert_eq!(first, derive(8, "member", 1, false).unwrap());
        host.lock().session.as_mut().unwrap().user = "other".into();
        assert_ne!(first, derive(8, "other", 1, false).unwrap());
        assert!(derive(8, "member", 1, true).is_err());
        os.written.lock().unwrap().remove(CHAT_MASTER_KEY);
        assert!(derive(8, "other", 1, false).is_err());
        assert!(!os.written.lock().unwrap().contains_key(CHAT_MASTER_KEY));
    }

    #[test]
    fn vault_key_validation_is_strict() {
        for valid in ["a", "user:profile.1", "A_Z-9:key", ".hidden"] {
            assert_eq!(validate_vault_key(valid), Ok(()), "{valid}");
        }
        let too_long = "a".repeat(129);
        for invalid in [
            "",
            ".",
            "..",
            "has space",
            "slash/key",
            "back\\slash",
            too_long.as_str(),
        ] {
            assert_eq!(validate_vault_key(invalid), Err(VALIDATION_FAILED), "{invalid}");
        }
    }

    #[test]
    fn standard_and_protected_round_trip() {
        let (host, _) = fixture();
        let app = "slug:app-a";
        let saved = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "plain:key",
                    "value": {"nested": [1, true, "x"], "n": 2}
                })),
            )
            .unwrap();
        assert_eq!(saved["version"], 1);
        assert_eq!(saved["tier"], "standard");
        assert_eq!(saved["expiresAt"], Value::Null);
        let got = host
            .vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "plain:key"
                })),
            )
            .unwrap();
        assert_eq!(got["value"], json!({"nested": [1, true, "x"], "n": 2}));
        assert_eq!(got["version"], 1);
        assert_eq!(got["tier"], "standard");

        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret:key",
                    "value": "shh",
                    "tier": "protected"
                })),
            ),
            Err(VAULT_LOCKED)
        );
        grant_unlock(&host, app);
        let saved = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret:key",
                    "value": "shh",
                    "tier": "protected"
                })),
            )
            .unwrap();
        assert_eq!(saved["tier"], "protected");
        let got = host
            .vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret:key"
                })),
            )
            .unwrap();
        assert_eq!(got["value"], "shh");
        assert_eq!(got["tier"], "protected");
        let deleted = host
            .vault_delete(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret:key"
                })),
            )
            .unwrap();
        assert_eq!(deleted, json!({"deleted": true}));
        let missing = host
            .vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret:key"
                })),
            )
            .unwrap();
        assert_eq!(
            missing,
            json!({
                "value": Value::Null,
                "version": 0,
                "tier": Value::Null,
                "updatedAt": Value::Null,
                "expiresAt": Value::Null
            })
        );
        let listings = host
            .vault_list(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(listings["items"].as_array().unwrap().len(), 1);
        assert_eq!(listings["hasMore"], false);
        assert_eq!(listings["nextCursor"], Value::Null);
    }

    #[test]
    fn cas_and_ttl_expiry() {
        let (host, _) = fixture();
        let app = "slug:cas";
        let created = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k",
                    "value": 1,
                    "ifAbsent": true
                })),
            )
            .unwrap();
        assert_eq!(created["version"], 1);
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k",
                    "value": 2,
                    "ifAbsent": true
                })),
            ),
            Err(CONFLICT_VERSION)
        );
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k",
                    "value": 2,
                    "expectedVersion": 0
                })),
            ),
            Err(CONFLICT_VERSION)
        );
        let updated = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k",
                    "value": 2,
                    "expectedVersion": 1
                })),
            )
            .unwrap();
        assert_eq!(updated["version"], 2);
        assert_eq!(
            host.vault_delete(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k",
                    "expectedVersion": 1
                })),
            ),
            Err(CONFLICT_VERSION)
        );
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "other",
                    "value": 1,
                    "expectedVersion": 1
                })),
            ),
            Err(CONFLICT_VERSION)
        );
        let fresh = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "fresh",
                    "value": "new",
                    "expectedVersion": 0
                })),
            )
            .unwrap();
        assert_eq!(fresh["version"], 1);

        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "ephemeral",
                "value": "bye",
                "ttlMs": 5
            })),
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let expired = host
            .vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "ephemeral"
                })),
            )
            .unwrap();
        assert_eq!(expired["value"], Value::Null);
        assert_eq!(expired["version"], 0);
        let entries_dir = partition_entries_dir(&host, "one", "member", app);
        assert!(!entries_dir.join(Partition::entry_file_name("ephemeral")).exists());
        let recreated = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "ephemeral",
                    "value": "again"
                })),
            )
            .unwrap();
        assert_eq!(recreated["version"], 1);
    }

    #[test]
    fn quotas_are_enforced() {
        let (host, _) = fixture();
        let app = "slug:quota";
        let too_big = "x".repeat(MAX_VAULT_ENTRY_BYTES);
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "big",
                    "value": too_big
                })),
            ),
            Err(VAULT_QUOTA_EXCEEDED)
        );
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "seed",
                "value": "seed"
            })),
        )
        .unwrap();

        {
            let (part, mut meta) = host
                .open_partition("one", "member", app)
                .unwrap()
                .unwrap();
            meta.entries.clear();
            for index in 0..MAX_VAULT_KEYS {
                meta.entries.insert(
                    format!("key-{index}"),
                    VaultMetaEntry {
                        tier: "standard".into(),
                        version: 1,
                        plaintext_bytes: 0,
                        updated_at: "2026-01-01T00:00:00Z".into(),
                        expires_at: None,
                    },
                );
            }
            meta.total_plaintext_bytes = 0;
            part.write_meta(&meta).unwrap();
        }
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "overflow",
                    "value": 1
                })),
            ),
            Err(VAULT_QUOTA_EXCEEDED)
        );

        let (host, _) = fixture();
        let app = "slug:quota-total";
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "seed",
                "value": "seed"
            })),
        )
        .unwrap();
        {
            let (part, mut meta) = host
                .open_partition("one", "member", app)
                .unwrap()
                .unwrap();
            meta.entries.clear();
            for index in 0..16 {
                meta.entries.insert(
                    format!("large-{index}"),
                    VaultMetaEntry {
                        tier: "standard".into(),
                        version: 1,
                        plaintext_bytes: MAX_VAULT_ENTRY_BYTES as u64,
                        updated_at: "2026-01-01T00:00:00Z".into(),
                        expires_at: None,
                    },
                );
            }
            meta.total_plaintext_bytes = MAX_VAULT_TOTAL_BYTES;
            part.write_meta(&meta).unwrap();
        }
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "one-more",
                    "value": 1
                })),
            ),
            Err(VAULT_QUOTA_EXCEEDED)
        );
        let stats = host
            .vault_stats(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(stats["keyCount"], 16);
        assert_eq!(stats["totalPlaintextBytes"], MAX_VAULT_TOTAL_BYTES);
        assert_eq!(stats["maxKeys"], MAX_VAULT_KEYS);
        assert_eq!(stats["maxTotalBytes"], MAX_VAULT_TOTAL_BYTES);
        assert_eq!(stats["maxEntryBytes"], MAX_VAULT_ENTRY_BYTES);
    }

    #[test]
    fn swapped_files_and_rollback_fail_integrity() {
        let (host, _) = fixture();
        let app_a = "slug:app-a";
        let app_b = "slug:app-b";
        let set = |app: &str, key: &str, value: &str, tier: &str| {
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": key,
                    "value": value,
                    "tier": tier
                })),
            )
            .unwrap();
        };
        set(app_a, "k1", "a-one", "standard");
        set(app_a, "k2", "a-two", "standard");
        grant_unlock(&host, app_a);
        set(app_a, "kp", "a-protected", "protected");
        set(app_b, "k1", "b-one", "standard");

        let dir_a = partition_entries_dir(&host, "one", "member", app_a);
        let dir_b = partition_entries_dir(&host, "one", "member", app_b);
        let path_a1 = dir_a.join(Partition::entry_file_name("k1"));
        let path_a2 = dir_a.join(Partition::entry_file_name("k2"));
        let path_ap = dir_a.join(Partition::entry_file_name("kp"));
        let path_b1 = dir_b.join(Partition::entry_file_name("k1"));
        let read = |path: &PathBuf| std::fs::read(path).unwrap();
        let swap = |left: &PathBuf, right: &PathBuf| {
            let a = read(left);
            let b = read(right);
            std::fs::write(left, &b).unwrap();
            std::fs::write(right, &a).unwrap();
        };
        let get = |app: &str, key: &str| {
            host.vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": key
                })),
            )
        };

        // Cross-key swap.
        let a1 = read(&path_a1);
        let a2 = read(&path_a2);
        swap(&path_a1, &path_a2);
        assert_eq!(get(app_a, "k1"), Err(VAULT_INTEGRITY_ERROR));
        std::fs::write(&path_a1, &a1).unwrap();
        std::fs::write(&path_a2, &a2).unwrap();

        // Cross-tier swap.
        let ap = read(&path_ap);
        swap(&path_a1, &path_ap);
        assert_eq!(get(app_a, "k1"), Err(VAULT_INTEGRITY_ERROR));
        std::fs::write(&path_a1, &a1).unwrap();
        std::fs::write(&path_ap, &ap).unwrap();

        // Cross-app swap.
        let b1 = read(&path_b1);
        swap(&path_a1, &path_b1);
        assert_eq!(get(app_a, "k1"), Err(VAULT_INTEGRITY_ERROR));
        assert_eq!(get(app_b, "k1"), Err(VAULT_INTEGRITY_ERROR));
        std::fs::write(&path_a1, &a1).unwrap();
        std::fs::write(&path_b1, &b1).unwrap();

        // Cross-user swap.
        host.lock().session.as_mut().unwrap().user = "other".into();
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app_a,
                "key": "k1",
                "value": "other-user"
            })),
        )
        .unwrap();
        let dir_other = partition_entries_dir(&host, "one", "other", app_a);
        let path_other = dir_other.join(Partition::entry_file_name("k1"));
        let other = read(&path_other);
        swap(&path_a1, &path_other);
        assert_eq!(get(app_a, "k1"), Err(VAULT_INTEGRITY_ERROR));
        std::fs::write(&path_a1, &a1).unwrap();
        std::fs::write(&path_other, &other).unwrap();
        host.lock().session.as_mut().unwrap().user = "member".into();

        // Single-key rollback.
        set(app_a, "rollback", "v1", "standard");
        let rollback_path = dir_a.join(Partition::entry_file_name("rollback"));
        let v1 = read(&rollback_path);
        set(app_a, "rollback", "v2", "standard");
        std::fs::write(&rollback_path, &v1).unwrap();
        assert_eq!(get(app_a, "rollback"), Err(VAULT_INTEGRITY_ERROR));
        assert_eq!(get(app_a, "k1").unwrap()["value"], "a-one");
    }

    #[test]
    fn missing_master_and_tampered_meta_fail_closed() {
        let (host, os) = fixture();
        let app = "slug:meta";
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "k",
                "value": "v"
            })),
        )
        .unwrap();
        let meta_path = os
            .dir
            .join("vault")
            .join(vault_partition_hash("one", "member", app))
            .join(META_FILE);
        let original = std::fs::read_to_string(&meta_path).unwrap();
        let mut envelope: VaultEnvelope = serde_json::from_str(&original).unwrap();
        envelope.payload = envelope.payload.replace("\"version\":1", "\"version\":2");
        let tampered = serde_json::to_string(&envelope).unwrap();
        assert_ne!(original, tampered);
        std::fs::write(&meta_path, tampered).unwrap();
        assert_eq!(
            host.vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k"
                })),
            ),
            Err(VAULT_INTEGRITY_ERROR)
        );
        assert_eq!(
            host.vault_list(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            ),
            Err(VAULT_INTEGRITY_ERROR)
        );
        std::fs::write(&meta_path, &original).unwrap();
        os.write(VAULT_MASTER_KEY, None).unwrap();
        assert_eq!(
            host.vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k"
                })),
            ),
            Err(VAULT_INTEGRITY_ERROR)
        );
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "k",
                    "value": "v2"
                })),
            ),
            Err(VAULT_INTEGRITY_ERROR)
        );
    }

    #[test]
    fn clear_shreds_data_and_increments_epoch() {
        let (host, _) = fixture();
        let app = "slug:clear";
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "standard",
                "value": "one"
            })),
        )
        .unwrap();
        grant_unlock(&host, app);
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "protected",
                "value": "two",
                "tier": "protected"
            })),
        )
        .unwrap();
        let entries_dir = partition_entries_dir(&host, "one", "member", app);
        assert_eq!(std::fs::read_dir(&entries_dir).unwrap().count(), 2);
        let cleared = host
            .vault_clear(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(cleared, json!({"cleared": true, "vaultEpoch": 2}));
        assert_eq!(std::fs::read_dir(&entries_dir).unwrap().count(), 0);
        assert!(host.lock().protected_unlocks.is_empty());
        let stats = host
            .vault_stats(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(stats["vaultEpoch"], 2);
        assert_eq!(stats["keyCount"], 0);
        assert_eq!(stats["totalPlaintextBytes"], 0);
        assert_eq!(stats["protectedUnlocked"], false);
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "standard",
                "value": "again"
            })),
        )
        .unwrap();
        let got = host
            .vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "standard"
                })),
            )
            .unwrap();
        assert_eq!(got["value"], "again");
        assert_eq!(got["version"], 1);
    }

    #[test]
    fn clear_requires_protected_unlock_when_protected_entries_exist() {
        let (host, _) = fixture();
        let app = "slug:clear-protected";
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "standard-only",
                "value": "plain"
            })),
        )
        .unwrap();
        // Clearing a standard-only partition does not require protected unlock.
        let standard_clear = host
            .vault_clear(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(standard_clear, json!({"cleared": true, "vaultEpoch": 2}));

        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "standard",
                "value": "keep-me"
            })),
        )
        .unwrap();
        grant_unlock(&host, app);
        host.vault_set(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app,
                "key": "secret",
                "value": "top-secret",
                "tier": "protected"
            })),
        )
        .unwrap();
        host.vault_lock_protected(
            7,
            request(json!({"expectedGeneration": 7, "appKey": app})),
        )
        .unwrap();

        // Locked clear must fail closed and preserve both standard and protected entries.
        assert_eq!(
            host.vault_clear(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            ),
            Err(VAULT_LOCKED)
        );
        let stats = host
            .vault_stats(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(stats["vaultEpoch"], 2);
        assert_eq!(stats["keyCount"], 2);

        // Expired unlock lease must also fail closed.
        let unlock_key = ("one".to_owned(), "member".to_owned(), app.to_owned());
        host.lock().protected_unlocks.insert(
            unlock_key.clone(),
            std::time::Instant::now() - std::time::Duration::from_secs(PROTECTED_LEASE_SECS + 1),
        );
        assert_eq!(
            host.vault_clear(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            ),
            Err(VAULT_LOCKED)
        );
        assert!(!host.lock().protected_unlocks.contains_key(&unlock_key));

        // After unlocking, clear shreds everything and advances epoch.
        grant_unlock(&host, app);
        let cleared = host
            .vault_clear(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap();
        assert_eq!(cleared, json!({"cleared": true, "vaultEpoch": 3}));
        assert!(host.lock().protected_unlocks.is_empty());
    }

    #[tokio::test]
    async fn unlock_confirm_success_failure_and_lock() {
        let (host, os) = fixture();
        let app = "slug:unlock";
        os.confirm_result.store(false, Ordering::SeqCst);
        assert_eq!(
            host.vault_unlock_protected(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "appName": "  Bad\nApp  "
                })),
            )
            .await,
            Err(VAULT_VERIFICATION_FAILED)
        );
        assert!(host.lock().protected_unlocks.is_empty());
        assert_eq!(
            *os.confirms.lock().unwrap(),
            vec!["允许小程序「BadApp」解锁并访问本机高敏加密储存仓？（解锁后 5 分钟内有效）".to_owned()]
        );

        os.confirm_result.store(true, Ordering::SeqCst);
        let unlocked = host
            .vault_unlock_protected(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "appName": "My App"
                })),
            )
            .await
            .unwrap();
        assert_eq!(unlocked, json!({"unlocked": true, "expiresInMs": 300_000}));
        let key = ("one".to_owned(), "member".to_owned(), app.to_owned());
        assert!(host.lock().protected_unlocks.contains_key(&key));
        let unlocked = host
            .vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret",
                    "value": "value",
                    "tier": "protected"
                })),
            )
            .unwrap();
        assert_eq!(unlocked["tier"], "protected");
        assert_eq!(
            host.vault_lock_protected(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app})),
            )
            .unwrap(),
            Value::Bool(true)
        );
        assert!(!host.lock().protected_unlocks.contains_key(&key));
        assert_eq!(
            host.vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret"
                })),
            ),
            Err(VAULT_LOCKED)
        );
        assert_eq!(
            host.vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "missing",
                    "tier": "protected"
                })),
            ),
            Err(VAULT_LOCKED)
        );
        host.lock().protected_unlocks.insert(
            key.clone(),
            std::time::Instant::now() - std::time::Duration::from_secs(301),
        );
        assert_eq!(
            host.vault_get(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret"
                })),
            ),
            Err(VAULT_LOCKED)
        );
        assert!(!host.lock().protected_unlocks.contains_key(&key));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalidate_clears_leases_and_stale_confirm_is_rejected() {
        let (host, os) = fixture();
        let app = "slug:stale";
        let unlocked = host
            .vault_unlock_protected(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "appName": "App"
                })),
            )
            .await
            .unwrap();
        assert_eq!(unlocked["unlocked"], true);
        assert!(!host.lock().protected_unlocks.is_empty());
        host.lock().invalidate(&*os, "logged_out");
        assert!(host.lock().protected_unlocks.is_empty());

        let (host, os) = fixture();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *os.confirm_entered.lock().unwrap() = Some(entered_tx);
        *os.confirm_release.lock().unwrap() = Some(release_rx);
        let task_host = Arc::clone(&host);
        let app_key = "slug:stale".to_owned();
        let task = tokio::spawn(async move {
            task_host
                .vault_unlock_protected(
                    7,
                    request(json!({
                        "expectedGeneration": 7,
                        "appKey": app_key,
                        "appName": "App"
                    })),
                )
                .await
        });
        entered_rx.recv().unwrap();
        host.lock().invalidate(&*os, "switched");
        release_tx.send(()).unwrap();
        assert_eq!(task.await.unwrap(), Err(CHANGED));
        assert!(host.lock().protected_unlocks.is_empty());
        assert_eq!(
            host.vault_set(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app,
                    "key": "secret",
                    "value": "x",
                    "tier": "protected"
                })),
            ),
            Err(CHANGED)
        );
        assert_eq!(
            host.vault_set(
                8,
                request(json!({
                    "expectedGeneration": 8,
                    "appKey": app,
                    "key": "secret",
                    "value": "x",
                    "tier": "protected"
                })),
            ),
            Err(VAULT_LOCKED)
        );
    }
}
