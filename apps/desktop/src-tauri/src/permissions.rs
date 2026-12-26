use super::*;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

const PERM_KEYRING_KEY: &str = "daydream.device.perm_hmac.v3";
const LEDGER_FILE: &str = "permissions.v3.json";
const AUDIT_FILE: &str = "audit.v3.json";
const VALIDATION_FAILED: &str = "VALIDATION_FAILED";
const MAX_AUDIT_ENTRIES: usize = 200;
const MAX_AUDIT_BUCKETS: usize = 256;
const MAX_POLICY_SNAPSHOT_BYTES: usize = 32 * 1024;
const MAX_ACTION_CHARS: usize = 32;
const MAX_OUTCOME_CHARS: usize = 32;
const MAX_DETAIL_CHARS: usize = 128;
const MAX_POLICY_HASH_BYTES: usize = 128;

const VALID_PERMISSIONS: [&str; 18] = [
    "members",
    "kv.storage",
    "collections",
    "files.upload",
    "social.announce",
    "display.wakeLock",
    "device.haptics",
    "audio.playback",
    "audio.background",
    "clipboard.write",
    "clipboard.read",
    "media.microphone",
    "media.camera",
    "storage.vault",
    "notifications",
    "location",
    "net.egress",
    "compute.commands",
];

const PERSISTABLE_STATES: [&str; 5] = [
    "granted",
    "prompt",
    "denied_once",
    "denied_permanently",
    "disabled",
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u8,
    payload: String,
    hmac: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PermissionEntry {
    app_key: String,
    permission: String,
    state: String,
    strike_count: u8,
    precision: Option<String>,
    policy_hash: Option<String>,
    policy_snapshot: Option<Value>,
    updated_at: String,
}

impl PermissionEntry {
    fn to_json(&self) -> Value {
        json!({
            "appKey": self.app_key.clone(),
            "permission": self.permission.clone(),
            "state": self.state.clone(),
            "strikeCount": self.strike_count,
            "precision": self.precision.clone(),
            "policyHash": self.policy_hash.clone(),
            "policySnapshot": self.policy_snapshot.clone(),
            "updatedAt": self.updated_at.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerBucket {
    instance_id: String,
    user_id: String,
    app_key: String,
    permissions: BTreeMap<String, PermissionEntry>,
}

type LedgerData = BTreeMap<String, LedgerBucket>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditEntry {
    id: String,
    app_key: String,
    permission: String,
    action: String,
    outcome: String,
    detail: Option<String>,
    created_at: String,
}

impl AuditEntry {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id.clone(),
            "appKey": self.app_key.clone(),
            "permission": self.permission.clone(),
            "action": self.action.clone(),
            "outcome": self.outcome.clone(),
            "detail": self.detail.clone(),
            "createdAt": self.created_at.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditBucket {
    instance_id: String,
    user_id: String,
    app_key: String,
    last_updated_at: i64,
    entries: Vec<AuditEntry>,
}

type AuditData = BTreeMap<String, AuditBucket>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ListDevicePermissionsRequest {
    pub(crate) expected_generation: u64,
    #[serde(default)]
    pub(crate) app_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SetDevicePermissionRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    pub(crate) permission: String,
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) strike_count: Option<u8>,
    #[serde(default)]
    pub(crate) precision: Option<String>,
    #[serde(default)]
    pub(crate) policy_hash: Option<String>,
    #[serde(default)]
    pub(crate) policy_snapshot: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ResetAppPermissionsRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AppendDevicePermissionAuditRequest {
    pub(crate) expected_generation: u64,
    pub(crate) app_key: String,
    pub(crate) permission: String,
    pub(crate) action: String,
    pub(crate) outcome: String,
    #[serde(default)]
    pub(crate) detail: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ListDevicePermissionAuditRequest {
    pub(crate) expected_generation: u64,
    #[serde(default)]
    pub(crate) app_key: Option<String>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
}

fn is_lower_hex_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn validate_uuid_v4(uuid: &str) -> Res<()> {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return Err(VALIDATION_FAILED);
    }
    for (index, byte) in bytes.iter().copied().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if byte != b'-' {
                    return Err(VALIDATION_FAILED);
                }
            }
            14 => {
                if byte != b'4' {
                    return Err(VALIDATION_FAILED);
                }
            }
            19 => {
                if !matches!(byte, b'8' | b'9' | b'a' | b'b') {
                    return Err(VALIDATION_FAILED);
                }
            }
            _ => {
                if !is_lower_hex_byte(byte) {
                    return Err(VALIDATION_FAILED);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_app_key(s: &str) -> Res<()> {
    if let Some(uuid) = s.strip_prefix("app:") {
        return validate_uuid_v4(uuid);
    }
    if let Some(slug) = s.strip_prefix("slug:") {
        let valid = !slug.is_empty()
            && slug.len() <= 63
            && slug
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && slug
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && slug
                .as_bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && slug != "shell"
            && !slug.starts_with("sbx-");
        return if valid { Ok(()) } else { Err(VALIDATION_FAILED) };
    }
    if let Some(hex) = s.strip_prefix("sandbox:sbx-") {
        return if hex.len() == 32 && hex.bytes().all(is_lower_hex_byte) {
            Ok(())
        } else {
            Err(VALIDATION_FAILED)
        };
    }
    Err(VALIDATION_FAILED)
}

fn validate_permission(permission: &str) -> Res<()> {
    if VALID_PERMISSIONS.contains(&permission) {
        Ok(())
    } else {
        Err(VALIDATION_FAILED)
    }
}

fn validate_permission_state(state: &str) -> Res<()> {
    if PERSISTABLE_STATES.contains(&state) {
        Ok(())
    } else {
        Err(VALIDATION_FAILED)
    }
}

fn validate_precision(precision: Option<&str>) -> Res<()> {
    match precision {
        None | Some("coarse" | "precise") => Ok(()),
        Some(_) => Err(VALIDATION_FAILED),
    }
}

fn validate_policy_hash(policy_hash: Option<&str>) -> Res<()> {
    match policy_hash {
        None => Ok(()),
        Some(value)
            if value.len() <= MAX_POLICY_HASH_BYTES
                && !value.chars().any(char::is_control) =>
        {
            Ok(())
        }
        Some(_) => Err(VALIDATION_FAILED),
    }
}

fn validate_policy_snapshot(snapshot: Option<&Value>) -> Res<()> {
    if let Some(value) = snapshot {
        let bytes = serde_json::to_vec(value).map_err(|_| VALIDATION_FAILED)?;
        if bytes.len() > MAX_POLICY_SNAPSHOT_BYTES {
            return Err(VALIDATION_FAILED);
        }
    }
    Ok(())
}

fn clean_tag(raw: &str, max_chars: usize) -> Res<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let value: String = cleaned.trim().chars().take(max_chars).collect();
    if value.is_empty() {
        return Err(VALIDATION_FAILED);
    }
    Ok(value)
}

fn clean_detail(raw: &str) -> Res<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let lower = cleaned.to_ascii_lowercase();
    if cleaned.contains('?')
        || cleaned.contains('#')
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("authorization")
        || lower.contains("bearer")
        || lower.contains("cookie")
        || lower.contains("credential")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.contains("private key")
    {
        return Err(VALIDATION_FAILED);
    }
    let value: String = cleaned.trim().chars().take(MAX_DETAIL_CHARS).collect();
    Ok(value)
}

fn partition_id(instance_id: &str, user_id: &str, app_key: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"daydream.permissions.partition.v3\0");
    hash.update(channel::CHANNEL_NAME.as_bytes());
    hash.update(b"\0");
    for field in [instance_id, user_id, app_key] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn iso_ms(ms: i64) -> Res<String> {
    let seconds = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let base = iso(seconds)?;
    let prefix = base
        .strip_suffix('Z')
        .or_else(|| base.strip_suffix("+00:00"))
        .unwrap_or(base.as_str());
    Ok(format!("{prefix}.{millis:03}Z"))
}

fn next_audit_timestamp(audit: &AuditData) -> i64 {
    let current = now_ms();
    audit
        .values()
        .map(|bucket| bucket.last_updated_at)
        .max()
        .map_or(current, |latest| current.max(latest.saturating_add(1)))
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

fn decode_key_bytes(raw: &str) -> Option<[u8; 32]> {
    let bytes = B64
        .decode(raw.as_bytes())
        .or_else(|_| STANDARD.decode(raw.as_bytes()))
        .ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Some(key)
}

fn generate_key_pair() -> Res<([u8; 32], String)> {
    let encoded = random()?;
    let bytes = B64.decode(encoded.as_bytes()).map_err(|_| STORE)?;
    if bytes.len() != 32 {
        return Err(STORE);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok((key, encoded))
}

fn sign_payload(key: &[u8; 32], kind: &str, payload: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(32 + channel::CHANNEL_NAME.len() + kind.len() + payload.len());
    input.extend_from_slice(b"daydream.permissions.v3:");
    input.extend_from_slice(channel::CHANNEL_NAME.as_bytes());
    input.push(0);
    input.extend_from_slice(kind.as_bytes());
    input.push(0);
    input.extend_from_slice(payload);
    let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key[..]);
    let tag = ring::hmac::sign(&hmac_key, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn verify_payload(key: &[u8; 32], kind: &str, payload: &[u8], hmac_hex: &str) -> bool {
    let Some(provided) = decode_hex_32(hmac_hex) else {
        return false;
    };
    let expected = sign_payload(key, kind, payload);
    bool::from(expected[..].ct_eq(&provided[..]))
}

impl Host {
    fn read_perm_key(&self) -> Res<Option<[u8; 32]>> {
        match self.os.read(PERM_KEYRING_KEY)? {
            None => Ok(None),
            Some(raw) => Ok(decode_key_bytes(&raw)),
        }
    }

    fn ensure_perm_key(&self) -> Res<[u8; 32]> {
        if let Some(key) = self.read_perm_key()? {
            return Ok(key);
        }
        let (key, encoded) = generate_key_pair()?;
        self.os.write(PERM_KEYRING_KEY, Some(&encoded))?;
        Ok(key)
    }

    fn save_signed<T: Serialize>(
        &self,
        file: &str,
        kind: &str,
        value: &T,
        key: &[u8; 32],
    ) -> Res<()> {
        let payload = serde_json::to_string(value).map_err(|_| STORE)?;
        let tag = sign_payload(key, kind, payload.as_bytes());
        let envelope = Envelope {
            v: 3,
            payload,
            hmac: hex_encode(&tag),
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| STORE)?;
        persist(&self.os.path(), file, &bytes)
    }

    fn commit_signed<T: Serialize>(
        &self,
        file: &str,
        kind: &str,
        value: &T,
        key: Option<[u8; 32]>,
    ) -> Res<()> {
        let key = match key {
            Some(key) => key,
            None => self.ensure_perm_key()?,
        };
        self.save_signed(file, kind, value, &key)
    }

    fn load_signed<T>(&self, file: &str, kind: &str) -> Res<(T, Option<[u8; 32]>)>
    where
        T: Serialize + serde::de::DeserializeOwned + Default,
    {
        let path = self.os.path().join(file);
        let key = self.read_perm_key()?;
        if !path.exists() {
            return Ok((T::default(), key));
        }
        let key = match key {
            Some(key) => key,
            None => {
                // Fail closed: never re-sign an existing file with a freshly created key.
                let (key, encoded) = generate_key_pair()?;
                self.os.write(PERM_KEYRING_KEY, Some(&encoded))?;
                let empty = T::default();
                self.save_signed(file, kind, &empty, &key)?;
                return Ok((empty, Some(key)));
            }
        };
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((T::default(), Some(key)));
            }
            Err(_) => return Err(STORE),
        };
        let parsed = (|| -> Option<T> {
            let envelope: Envelope = serde_json::from_slice(&bytes).ok()?;
            if envelope.v != 3
                || !verify_payload(
                    &key,
                    kind,
                    envelope.payload.as_bytes(),
                    &envelope.hmac,
                )
            {
                return None;
            }
            serde_json::from_str::<T>(&envelope.payload).ok()
        })();
        match parsed {
            Some(value) => Ok((value, Some(key))),
            None => {
                // Fail closed: corrupt or unauthenticated data is replaced by an empty signed record.
                let empty = T::default();
                self.save_signed(file, kind, &empty, &key)?;
                Ok((empty, Some(key)))
            }
        }
    }

    pub(crate) fn list_device_permissions(
        &self,
        g: u64,
        req: ListDevicePermissionsRequest,
    ) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        if let Some(app_key) = &req.app_key {
            validate_app_key(app_key)?;
        }
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let (ledger, _) = self.load_signed::<LedgerData>(LEDGER_FILE, "ledger")?;
        let mut entries = Vec::new();
        for bucket in ledger.values() {
            if bucket.instance_id != instance_id || bucket.user_id != user_id {
                continue;
            }
            if let Some(app_key) = &req.app_key {
                if &bucket.app_key != app_key {
                    continue;
                }
            }
            for entry in bucket.permissions.values() {
                entries.push(entry.clone());
            }
        }
        entries.sort_by(|a, b| {
            a.app_key
                .cmp(&b.app_key)
                .then_with(|| a.permission.cmp(&b.permission))
        });
        serde_json::to_value(entries.iter().map(PermissionEntry::to_json).collect::<Vec<_>>())
            .map_err(|_| STORE)
    }

    pub(crate) fn set_device_permission(
        &self,
        g: u64,
        req: SetDevicePermissionRequest,
    ) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        validate_permission(&req.permission)?;
        validate_permission_state(&req.state)?;
        let strike_count = req.strike_count.unwrap_or(0);
        if strike_count > 2 {
            return Err(VALIDATION_FAILED);
        }
        validate_precision(req.precision.as_deref())?;
        validate_policy_hash(req.policy_hash.as_deref())?;
        validate_policy_snapshot(req.policy_snapshot.as_ref())?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let app_key = req.app_key.clone();
        let (mut ledger, key) = self.load_signed::<LedgerData>(LEDGER_FILE, "ledger")?;
        let bucket_id = partition_id(&instance_id, &user_id, &app_key);
        let entry = PermissionEntry {
            app_key: app_key.clone(),
            permission: req.permission.clone(),
            state: req.state,
            strike_count,
            precision: req.precision,
            policy_hash: req.policy_hash,
            policy_snapshot: req.policy_snapshot,
            updated_at: iso(now())?,
        };
        ledger
            .entry(bucket_id)
            .or_insert_with(|| LedgerBucket {
                instance_id,
                user_id,
                app_key,
                permissions: BTreeMap::new(),
            })
            .permissions
            .insert(req.permission, entry.clone());
        self.commit_signed(LEDGER_FILE, "ledger", &ledger, key)?;
        Ok(entry.to_json())
    }

    pub(crate) fn reset_app_permissions(
        &self,
        g: u64,
        req: ResetAppPermissionsRequest,
    ) -> Res<Value> {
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
        let bucket_id = partition_id(&instance_id, &user_id, &req.app_key);

        let ledger_exists = self.os.path().join(LEDGER_FILE).exists();
        let (mut ledger, ledger_key) = self.load_signed::<LedgerData>(LEDGER_FILE, "ledger")?;
        let removed_ledger = ledger.remove(&bucket_id).is_some();
        if ledger_exists || removed_ledger {
            self.commit_signed(LEDGER_FILE, "ledger", &ledger, ledger_key)?;
        }

        let audit_exists = self.os.path().join(AUDIT_FILE).exists();
        let (mut audit, audit_key) = self.load_signed::<AuditData>(AUDIT_FILE, "audit")?;
        let removed_audit = audit.remove(&bucket_id).is_some();
        if audit_exists || removed_audit {
            self.commit_signed(AUDIT_FILE, "audit", &audit, audit_key)?;
        }

        let _ = s
            .protected_unlocks
            .remove(&(instance_id, user_id, req.app_key));
        Ok(json!({"reset": true}))
    }

    pub(crate) fn append_device_permission_audit(
        &self,
        g: u64,
        req: AppendDevicePermissionAuditRequest,
    ) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        validate_app_key(&req.app_key)?;
        validate_permission(&req.permission)?;
        let action = clean_tag(&req.action, MAX_ACTION_CHARS)?;
        let outcome = clean_tag(&req.outcome, MAX_OUTCOME_CHARS)?;
        let detail = match &req.detail {
            None => None,
            Some(raw) => Some(clean_detail(raw)?),
        };
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let app_key = req.app_key.clone();
        let (mut audit, key) = self.load_signed::<AuditData>(AUDIT_FILE, "audit")?;
        let bucket_id = partition_id(&instance_id, &user_id, &app_key);
        let timestamp = next_audit_timestamp(&audit);
        let created_at = iso_ms(timestamp)?;
        let entry = AuditEntry {
            id: random()?,
            app_key: app_key.clone(),
            permission: req.permission,
            action,
            outcome,
            detail,
            created_at,
        };
        {
            let bucket = audit.entry(bucket_id).or_insert_with(|| AuditBucket {
                instance_id,
                user_id,
                app_key,
                last_updated_at: timestamp,
                entries: Vec::new(),
            });
            bucket.last_updated_at = timestamp;
            bucket.entries.push(entry.clone());
            if bucket.entries.len() > MAX_AUDIT_ENTRIES {
                let excess = bucket.entries.len() - MAX_AUDIT_ENTRIES;
                bucket.entries.drain(0..excess).for_each(|_| {});
            }
        }
        while audit.len() > MAX_AUDIT_BUCKETS {
            let Some(oldest) = audit
                .iter()
                .min_by(|(left_key, left), (right_key, right)| {
                    left.last_updated_at
                        .cmp(&right.last_updated_at)
                        .then_with(|| left_key.cmp(right_key))
                })
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            let _ = audit.remove(&oldest);
        }
        self.commit_signed(AUDIT_FILE, "audit", &audit, key)?;
        Ok(entry.to_json())
    }

    pub(crate) fn list_device_permission_audit(
        &self,
        g: u64,
        req: ListDevicePermissionAuditRequest,
    ) -> Res<Value> {
        if req.expected_generation != g {
            return Err(CHANGED);
        }
        if let Some(app_key) = &req.app_key {
            validate_app_key(app_key)?;
        }
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let s = self.at(g)?;
        let (instance_id, user_id) = s.authenticated_identity(g)?;
        let (audit, _) = self.load_signed::<AuditData>(AUDIT_FILE, "audit")?;
        let mut entries = Vec::new();
        for bucket in audit.values() {
            if bucket.instance_id != instance_id || bucket.user_id != user_id {
                continue;
            }
            if let Some(app_key) = &req.app_key {
                if &bucket.app_key != app_key {
                    continue;
                }
            }
            entries.extend(bucket.entries.iter().rev().cloned());
        }
        entries.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        let limit = req
            .limit
            .unwrap_or(MAX_AUDIT_ENTRIES)
            .min(MAX_AUDIT_ENTRIES);
        entries.truncate(limit);
        serde_json::to_value(entries.iter().map(AuditEntry::to_json).collect::<Vec<_>>())
            .map_err(|_| STORE)
    }

    pub(crate) fn authorized_egress_snapshot(
        &self,
        instance_id: &str,
        user_id: &str,
        app_key: &str,
    ) -> Res<Option<Value>> {
        validate_app_key(app_key)?;
        let _store = self
            .device_store_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (ledger, _) = self.load_signed::<LedgerData>(LEDGER_FILE, "ledger")?;
        let bucket_id = partition_id(instance_id, user_id, app_key);
        let Some(bucket) = ledger.get(&bucket_id) else {
            return Ok(None);
        };
        if bucket.instance_id != instance_id
            || bucket.user_id != user_id
            || bucket.app_key != app_key
        {
            return Ok(None);
        }
        let Some(entry) = bucket.permissions.get("net.egress") else {
            return Ok(None);
        };
        if entry.state.as_str() != "granted" {
            return Ok(None);
        }
        Ok(entry.policy_snapshot.clone())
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
        fn confirm(&self, _message: &str) -> bool {
            true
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

    #[test]
    fn app_key_validation_is_strict() {
        for valid in [
            "app:123e4567-e89b-42d3-a456-426614174000",
            "app:00000000-0000-4000-8000-000000000000",
            "app:ffffffff-ffff-4fff-bfff-ffffffffffff",
            "slug:hello-world-2",
            "slug:a",
            "sandbox:sbx-0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(validate_app_key(valid), Ok(()), "{valid}");
        }
        for invalid in [
            "",
            "app:123e4567-e89b-42d3-c456-426614174000",
            "app:123e4567-e89b-42d3-a456-42661417400",
            "app:123E4567-e89b-42d3-a456-426614174000",
            "app:123e4567-e89b-52d3-a456-426614174000",
            "slug:",
            "slug:Shell",
            "slug:shell",
            "slug:sbx-test",
            "slug:-leading",
            "slug:trailing-",
            "slug:has_underscore",
            "sandbox:sbx-0123456789ABCDEF0123456789abcdef",
            "sandbox:sbx-0123456789abcdef0123456789abcde",
            "other:abc",
        ] {
            assert_eq!(validate_app_key(invalid), Err(VALIDATION_FAILED), "{invalid}");
        }
        let long_slug = format!("slug:{}", "a".repeat(64));
        assert_eq!(
            validate_app_key(long_slug.as_str()),
            Err(VALIDATION_FAILED)
        );
    }

    #[test]
    fn permissions_round_trip_reset_and_isolation() {
        let (host, _) = fixture();
        let app_a = "slug:app-a";
        let app_b = "slug:app-b";
        let saved = host
            .set_device_permission(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app_a,
                    "permission": "location",
                    "state": "prompt",
                    "precision": "coarse",
                    "policyHash": "hash-one",
                    "policySnapshot": {"mode": "initial"}
                })),
            )
            .unwrap();
        assert_eq!(saved["appKey"], app_a);
        assert_eq!(saved["state"], "prompt");
        assert_eq!(saved["precision"], "coarse");
        assert_eq!(saved["strikeCount"], 0);
        assert_eq!(saved["policySnapshot"]["mode"], "initial");
        assert!(saved["updatedAt"].as_str().is_some());

        host.set_device_permission(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app_a,
                "permission": "media.camera",
                "state": "denied_once",
                "strikeCount": 1
            })),
        )
        .unwrap();
        host.set_device_permission(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": app_b,
                "permission": "members",
                "state": "granted"
            })),
        )
        .unwrap();

        let all = host
            .list_device_permissions(
                7,
                request(json!({"expectedGeneration": 7})),
            )
            .unwrap();
        assert_eq!(all.as_array().unwrap().len(), 3);
        let filtered = host
            .list_device_permissions(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app_a})),
            )
            .unwrap();
        assert_eq!(filtered.as_array().unwrap().len(), 2);

        let overwritten = host
            .set_device_permission(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app_a,
                    "permission": "location",
                    "state": "granted",
                    "precision": "precise",
                    "strikeCount": 2
                })),
            )
            .unwrap();
        assert_eq!(overwritten["state"], "granted");
        assert_eq!(overwritten["strikeCount"], 2);
        assert_eq!(overwritten["precision"], "precise");

        let unlock_key = (
            "one".to_owned(),
            "member".to_owned(),
            app_a.to_owned(),
        );
        host.lock()
            .protected_unlocks
            .insert(unlock_key.clone(), std::time::Instant::now());
        let reset = host
            .reset_app_permissions(
                7,
                request(json!({"expectedGeneration": 7, "appKey": app_a})),
            )
            .unwrap();
        assert_eq!(reset, json!({"reset": true}));
        assert!(!host.lock().protected_unlocks.contains_key(&unlock_key));
        let remaining = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(remaining.as_array().unwrap().len(), 1);
        assert_eq!(remaining[0]["appKey"], app_b);

        host.lock().session.as_mut().unwrap().user = "other".into();
        let other_user = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(other_user, json!([]));
        host.lock().session.as_mut().unwrap().user = "member".into();

        host.lock()
            .profiles
            .entries
            .get_mut("one")
            .unwrap()
            .instance_id = "two".into();
        let other_instance = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(other_instance, json!([]));
        host.lock()
            .profiles
            .entries
            .get_mut("one")
            .unwrap()
            .instance_id = "one".into();

        let restored = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(restored.as_array().unwrap().len(), 1);
    }

    #[test]
    fn permission_inputs_are_validated() {
        let (host, _) = fixture();
        let base = json!({
            "expectedGeneration": 7,
            "appKey": "slug:app-a",
            "permission": "media.camera",
            "state": "prompt"
        });
        let mut once = base.clone();
        once["state"] = json!("granted_once");
        assert_eq!(
            host.set_device_permission(7, request(once)),
            Err(VALIDATION_FAILED)
        );
        let mut stale = base.clone();
        stale["expectedGeneration"] = json!(6);
        assert_eq!(
            host.set_device_permission(7, request(stale)),
            Err(CHANGED)
        );
        let mut bad_app = base.clone();
        bad_app["appKey"] = json!("slug:shell");
        assert_eq!(
            host.set_device_permission(7, request(bad_app)),
            Err(VALIDATION_FAILED)
        );
        let mut bad_permission = base.clone();
        bad_permission["permission"] = json!("wasi.compute");
        assert_eq!(
            host.set_device_permission(7, request(bad_permission)),
            Err(VALIDATION_FAILED)
        );
        let mut bad_strikes = base.clone();
        bad_strikes["strikeCount"] = json!(3);
        assert_eq!(
            host.set_device_permission(7, request(bad_strikes)),
            Err(VALIDATION_FAILED)
        );
        let mut bad_precision = base.clone();
        bad_precision["precision"] = json!("exact");
        assert_eq!(
            host.set_device_permission(7, request(bad_precision)),
            Err(VALIDATION_FAILED)
        );
        let mut big_snapshot = base.clone();
        big_snapshot["policySnapshot"] = json!({"text": "x".repeat(MAX_POLICY_SNAPSHOT_BYTES)});
        assert_eq!(
            host.set_device_permission(7, request(big_snapshot)),
            Err(VALIDATION_FAILED)
        );
        let mut with_unknown_identity = base.clone();
        with_unknown_identity["instanceId"] = json!("one");
        assert!(
            serde_json::from_value::<SetDevicePermissionRequest>(with_unknown_identity).is_err()
        );

        let audit_base = json!({
            "expectedGeneration": 7,
            "appKey": "slug:app-a",
            "permission": "media.camera",
            "action": "request",
            "outcome": "denied_once"
        });
        let mut query_detail = audit_base.clone();
        query_detail["detail"] = json!("https://app.example.test/a?token=abc");
        assert_eq!(
            host.append_device_permission_audit(7, request(query_detail)),
            Err(VALIDATION_FAILED)
        );
        let mut secret_detail = audit_base.clone();
        secret_detail["detail"] = json!("Authorization: Bearer abc");
        assert_eq!(
            host.append_device_permission_audit(7, request(secret_detail)),
            Err(VALIDATION_FAILED)
        );
        let mut long = audit_base;
        long["action"] = json!("a".repeat(100));
        long["outcome"] = json!("b".repeat(100));
        long["detail"] = json!("c".repeat(300));
        let entry = host
            .append_device_permission_audit(7, request(long))
            .unwrap();
        assert_eq!(entry["action"].as_str().unwrap().len(), MAX_ACTION_CHARS);
        assert_eq!(entry["outcome"].as_str().unwrap().len(), MAX_OUTCOME_CHARS);
        assert_eq!(entry["detail"].as_str().unwrap().len(), MAX_DETAIL_CHARS);
    }

    #[test]
    fn tampered_payload_and_missing_key_fail_closed() {
        let (host, os) = fixture();
        host.set_device_permission(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": "slug:app-a",
                "permission": "media.camera",
                "state": "denied_permanently"
            })),
        )
        .unwrap();
        let path = os.dir.join(LEDGER_FILE);
        let original = std::fs::read_to_string(&path).unwrap();
        assert!(original.contains("denied_permanently"));
        let tampered = original.replace("denied_permanently", "granted");
        std::fs::write(&path, tampered).unwrap();
        let listed = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(listed, json!([]));
        let reset = std::fs::read_to_string(&path).unwrap();
        assert!(!reset.contains("granted"));

        host.set_device_permission(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": "slug:app-a",
                "permission": "media.camera",
                "state": "denied_permanently"
            })),
        )
        .unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(before.contains("denied_permanently"));
        os.write(PERM_KEYRING_KEY, None).unwrap();
        let tampered = before.replace("denied_permanently", "granted");
        std::fs::write(&path, tampered).unwrap();
        let listed = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(listed, json!([]));
        assert!(os.read(PERM_KEYRING_KEY).unwrap().is_some());
        let reset = std::fs::read_to_string(&path).unwrap();
        assert!(!reset.contains("app-a"));
        assert!(!reset.contains("granted"));
        host.set_device_permission(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": "slug:app-a",
                "permission": "media.camera",
                "state": "prompt"
            })),
        )
        .unwrap();
        let listed = host
            .list_device_permissions(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["state"], "prompt");
    }

    #[test]
    fn audit_ring_buffer_bucket_limit_and_reset() {
        let (host, os) = fixture();
        for index in 0..205 {
            host.append_device_permission_audit(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": "slug:ring",
                    "permission": "media.camera",
                    "action": format!("action-{index}"),
                    "outcome": "prompt"
                })),
            )
            .unwrap();
        }
        let listed = host
            .list_device_permission_audit(
                7,
                request(json!({"expectedGeneration": 7, "appKey": "slug:ring"})),
            )
            .unwrap();
        let entries = listed.as_array().unwrap();
        assert_eq!(entries.len(), MAX_AUDIT_ENTRIES);
        assert_eq!(entries[0]["action"], "action-204");
        assert_eq!(entries[199]["action"], "action-5");

        for index in 0..260 {
            let app_key = format!("slug:app-{index}");
            host.append_device_permission_audit(
                7,
                request(json!({
                    "expectedGeneration": 7,
                    "appKey": app_key,
                    "permission": "media.camera",
                    "action": "probe",
                    "outcome": "prompt"
                })),
            )
            .unwrap();
        }
        let file = std::fs::read_to_string(os.dir.join(AUDIT_FILE)).unwrap();
        let envelope: Envelope = serde_json::from_str(&file).unwrap();
        assert_eq!(envelope.v, 3);
        assert_eq!(envelope.hmac.len(), 64);
        let audit: AuditData = serde_json::from_str(&envelope.payload).unwrap();
        assert_eq!(audit.len(), MAX_AUDIT_BUCKETS);
        let oldest = partition_id("one", "member", "slug:app-0");
        let newest = partition_id("one", "member", "slug:app-259");
        assert!(!audit.contains_key(&oldest));
        assert!(audit.contains_key(&newest));
        let evicted = host
            .list_device_permission_audit(
                7,
                request(json!({"expectedGeneration": 7, "appKey": "slug:app-0"})),
            )
            .unwrap();
        assert_eq!(evicted, json!([]));
        let newest_entries = host
            .list_device_permission_audit(
                7,
                request(json!({"expectedGeneration": 7, "appKey": "slug:app-259"})),
            )
            .unwrap();
        assert_eq!(newest_entries.as_array().unwrap().len(), 1);

        host.append_device_permission_audit(
            7,
            request(json!({
                "expectedGeneration": 7,
                "appKey": "slug:app-259",
                "permission": "media.camera",
                "action": "probe",
                "outcome": "granted"
            })),
        )
        .unwrap();
        host.lock().session.as_mut().unwrap().user = "other".into();
        let isolated = host
            .list_device_permission_audit(7, request(json!({"expectedGeneration": 7})))
            .unwrap();
        assert_eq!(isolated, json!([]));
        host.lock().session.as_mut().unwrap().user = "member".into();
        host.reset_app_permissions(
            7,
            request(json!({"expectedGeneration": 7, "appKey": "slug:app-259"})),
        )
        .unwrap();
        let cleared = host
            .list_device_permission_audit(
                7,
                request(json!({"expectedGeneration": 7, "appKey": "slug:app-259"})),
            )
            .unwrap();
        assert_eq!(cleared, json!([]));
        let limited = host
            .list_device_permission_audit(
                7,
                request(json!({"expectedGeneration": 7, "limit": 3})),
            )
            .unwrap();
        assert_eq!(limited.as_array().unwrap().len(), 3);
        let zero = host
            .list_device_permission_audit(
                7,
                request(json!({"expectedGeneration": 7, "limit": 0})),
            )
            .unwrap();
        assert_eq!(zero, json!([]));
    }
}
