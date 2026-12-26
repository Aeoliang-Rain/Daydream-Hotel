//! A cloud opt-in travels only on the private identity-to-hotel path.
//! It is bound to the interactive OIDC transaction, never to a saved token.
use super::*;
use ring::hmac;
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    sync::Mutex,
};
use uuid::Uuid;

pub(crate) const HEADER: &str = "x-hotel-cloud-receipt";
pub(crate) fn configured() -> Option<hmac::Key> {
    env::var("HOTEL_VISIT_KEY").ok().map(|s| {
        let key = URL_SAFE_NO_PAD.decode(s).expect("invalid HOTEL_VISIT_KEY");
        assert_eq!(key.len(), 32, "HOTEL_VISIT_KEY needs 32 random bytes");
        hmac::Key::new(hmac::HMAC_SHA256, &key)
    })
}
pub(crate) fn operation(instance: Uuid, product: &str, nonce: &str, code: &str) -> String {
    digest(
        json!(["ddh/cloud-privacy/1", instance, product, nonce, code])
            .to_string()
            .as_bytes(),
    )
}
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) fn receipt(key: &hmac::Key, operation: &str) -> String {
    let issued = clock();
    let tag = hmac::sign(key, format!("{issued}.{operation}").as_bytes());
    format!("{issued}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
}
/// The gateway displays these public fields in the trusted login page. The
/// separate high-entropy proof never leaves the native host until a scoped
/// tool call and is never issued to either frontend or the tool itself.
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginTool {
    pub pair: Uuid,
    pub name: String,
    commitment: String,
}
impl LoginTool {
    pub fn valid(&self) -> bool {
        !self.pair.is_nil()
            && !self.name.trim().is_empty()
            && self.name.len() <= 56
            && self
                .name
                .chars()
                .all(|c| c.is_alphanumeric() || " ._-".contains(c))
            && URL_SAFE_NO_PAD
                .decode(&self.commitment)
                .is_ok_and(|x| x.len() == 32)
    }
    fn digest(&self) -> String {
        use ring::digest::{SHA256, digest};
        let payload = json!(["ddh-login-tool/1", self.pair, self.name, self.commitment]);
        URL_SAFE_NO_PAD.encode(digest(&SHA256, payload.to_string().as_bytes()).as_ref())
    }
    fn matches(caller: &Value, expected: &str) -> bool {
        use ring::digest::{SHA256, digest};
        let (Some(pair), Some(name), Some(token)) = (
            caller["pair"].as_str(),
            caller["name"].as_str(),
            caller["loginProof"].as_str(),
        ) else {
            return false;
        };
        let Ok(pair) = Uuid::parse_str(pair) else {
            return false;
        };
        if token.len() != 43 || name.len() > 56 {
            return false;
        }
        let proof = Self {
            pair,
            name: name.to_owned(),
            commitment: URL_SAFE_NO_PAD.encode(digest(&SHA256, token.as_bytes()).as_ref()),
        };
        proof.valid() && ct_eq_str(&proof.digest(), expected)
    }
}
pub(crate) fn receipt_for(key: &hmac::Key, op: &str, tool: Option<&LoginTool>) -> String {
    let Some(tool) = tool else {
        return receipt(key, op);
    };
    let issued = clock();
    let binding = tool.digest();
    let mac = hmac::sign(
        key,
        format!("ddh.login-tool/1.{issued}.{op}.{binding}").as_bytes(),
    );
    format!(
        "{issued}.{binding}.{}",
        URL_SAFE_NO_PAD.encode(mac.as_ref())
    )
}
const FORBIDDEN_CAPABILITIES: &[&str] = &[
    "login",
    "reauth",
    "deviceManagement",
    "deviceEnroll",
    "authManagement",
    "permissionManagement",
    "mandatoryUserConfirmation",
    "strongVault",
    "vaultStrong",
];
const CLOUD_CAPABILITIES: &[&str] = &[
    "cloudPrivacyRead",
    "payment",
    "destructiveDelete",
    "outboundSend",
    "crossDreamDelegation",
    "studioPublish",
];
pub(crate) fn is_cloud_capability(cap: &str) -> bool {
    CLOUD_CAPABILITIES.contains(&cap)
}
pub(crate) fn valid_preset(preset: &str) -> bool {
    matches!(
        preset,
        "personal" | "temporary" | "incognito" | "script" | "custom"
    )
}
pub(crate) fn validate_cloud_allowed(product: &str, items: &[String]) -> Res<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for item in items {
        if FORBIDDEN_CAPABILITIES
            .iter()
            .any(|f| f.eq_ignore_ascii_case(item))
            || !CLOUD_CAPABILITIES.contains(&item.as_str())
            || (item == "studioPublish" && product != "studio")
        {
            return Err(Fault(400, "INVALID_LOGIN_PERMISSION"));
        }
        out.insert(item.clone());
    }
    Ok(out)
}
pub(crate) fn receipt_v2(
    key: &hmac::Key,
    op: &str,
    tool: Option<&LoginTool>,
    preset: &str,
    cloud_allowed: &BTreeSet<String>,
) -> String {
    let issued = clock();
    let binding = tool.map(LoginTool::digest).unwrap_or_default();
    let perms = cloud_allowed.iter().cloned().collect::<Vec<_>>().join(",");
    let perms_b64 = URL_SAFE_NO_PAD.encode(perms.as_bytes());
    let message = format!("ddh.visit/2.{issued}.{op}.{binding}.{preset}.{perms}");
    let tag = hmac::sign(key, message.as_bytes());
    let mac = URL_SAFE_NO_PAD.encode(tag.as_ref());
    if binding.is_empty() {
        format!("v2.{issued}.{preset}.{perms_b64}.{mac}")
    } else {
        format!("v2.{issued}.{binding}.{preset}.{perms_b64}.{mac}")
    }
}
pub(crate) fn receipt_v2_enforced(
    key: &hmac::Key,
    op: &str,
    tool: Option<&LoginTool>,
    preset: &str,
    cloud_allowed: &BTreeSet<String>,
    script_enforced: bool,
) -> String {
    if !script_enforced || preset == "script" {
        return receipt_v2(key, op, tool, preset, cloud_allowed);
    }
    let issued = clock();
    let binding = tool.map(LoginTool::digest).unwrap_or_default();
    let perms = cloud_allowed.iter().cloned().collect::<Vec<_>>().join(",");
    let perms_b64 = URL_SAFE_NO_PAD.encode(perms.as_bytes());
    let message = format!("ddh.visit/3.{issued}.{op}.{binding}.{preset}.1.{perms}");
    let tag = hmac::sign(key, message.as_bytes());
    let mac = URL_SAFE_NO_PAD.encode(tag.as_ref());
    if binding.is_empty() {
        format!("v3.{issued}.{preset}.1.{perms_b64}.{mac}")
    } else {
        format!("v3.{issued}.{binding}.{preset}.1.{perms_b64}.{mac}")
    }
}
struct Choice {
    tool: Option<String>,
    uid: Uuid,
    product: String,
    preset: Option<String>,
    enforced: bool,
    cloud_allowed: BTreeSet<String>,
    cloud_revoked: BTreeSet<String>,
    expires: u64,
    spent_until: u64,
    enabled: bool,
}
pub(crate) struct Ledger {
    key: Option<hmac::Key>,
    started: u64,
    choices: Mutex<HashMap<String, Choice>>,
}
impl Ledger {
    pub(crate) fn new() -> Self {
        Self {
            key: configured(),
            started: clock(),
            choices: Mutex::default(),
        }
    }
    pub(crate) fn is_configured(&self) -> bool {
        self.key.is_some()
    }
    // Only the private gateway's envelope may supply the operation and proof.
    // No entry is written for a missing, old or invalid grant.
    pub(crate) fn cloud(&self, v: &Value, uid: Uuid, product: &str, close: bool) -> bool {
        self.allows(v, uid, product, "cloudPrivacyRead", close)
    }
    /// Enforces a cloud high-risk login permission fail-closed (`403 LOGIN_PERMISSION_DENIED`)
    /// for non-interactive, script (`preset == "script"`), automation, or paired-tool callers
    /// while allowing ordinary interactive human sessions (`personal` / `temporary` / `incognito`
    /// / non-automation UI) to proceed through normal business authorization, `program_grant`,
    /// interactive confirmation, and `reauth` gates.
    ///
    /// Provenance is strictly server-trusted and NEVER reads client-supplied `data.interactive`:
    /// - `visitEnforced == true`, `data.pairedReader`, or a ledger entry with `preset == "script"`
    ///   or a login-bound automation `tool` ALWAYS enforces fail-closed.
    /// - From `client.rs` (`fromClientProxy == true`), `visitEnforced == false` indicates a
    ///   verified interactive human session; omitting `visitEnforced` fails closed whenever
    ///   `visitRequired`, `visit`, `privacySession`, or `strict` is present.
    /// - Direct non-proxy requests carrying `visit`, `visitRequired`, `visitEnforced`, or
    ///   `data.pairedReader` fail closed unless actively allowed in the verified visit ledger.
    pub(crate) fn require_permission(
        &self,
        v: &Value,
        uid: Uuid,
        product: &str,
        capability: &str,
        strict: bool,
    ) -> Res<()> {
        let has_paired_reader = v["data"].get("pairedReader").is_some();
        let from_proxy = v["fromClientProxy"] == true;
        let explicit_enforced = v["visitEnforced"].as_bool();
        let op = v["visit"]
            .as_str()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut table = self
            .choices
            .lock()
            .map_err(|_| Fault(403, "LOGIN_PERMISSION_DENIED"))?;
        let time = clock();
        let receipt_ok = match op {
            Some(op) => self.redeem_locked(&mut table, v, uid, product, op, false, time),
            None => v["visitReceipt"].is_null(),
        };
        let (ledger_requires_enforcement, explicitly_revoked) = op
            .and_then(|op| {
                table
                    .get(op)
                    .filter(|entry| entry.uid == uid && entry.product == product)
                    .map(|entry| {
                        (
                            entry.enforced
                                || entry.preset.as_deref() == Some("script")
                                || entry.tool.is_some(),
                            entry.cloud_revoked.contains(capability),
                        )
                    })
            })
            .unwrap_or((false, false));
        if explicitly_revoked {
            return Err(Fault(403, "LOGIN_PERMISSION_DENIED"));
        }
        let enforced = has_paired_reader
            || explicit_enforced == Some(true)
            || ledger_requires_enforcement
            || if from_proxy {
                match explicit_enforced {
                    Some(false) => false,
                    None => {
                        v["visitRequired"] == true
                            || v["visit"].is_string()
                            || v["privacySession"].is_object()
                            || strict
                    }
                    Some(true) => true,
                }
            } else {
                v["visitRequired"] == true || v["visit"].is_string()
            };
        if !enforced {
            return Ok(());
        }
        let allowed = self.key.is_some()
            && receipt_ok
            && op.is_some_and(|op| {
                let Some(current) = table.get_mut(op) else {
                    return false;
                };
                if current.uid != uid || current.product != product {
                    return false;
                }
                if current.expires <= time {
                    current.enabled = false;
                    current.cloud_allowed.clear();
                }
                if let Some(caller) = v["data"].get("pairedReader") {
                    return current.enabled
                        && current.cloud_allowed.contains(capability)
                        && current
                            .tool
                            .as_deref()
                            .is_some_and(|expected| LoginTool::matches(caller, expected));
                }
                current.enabled && current.cloud_allowed.contains(capability)
            });
        if allowed {
            Ok(())
        } else {
            Err(Fault(403, "LOGIN_PERMISSION_DENIED"))
        }
    }
    fn redeem_locked(
        &self,
        table: &mut HashMap<String, Choice>,
        v: &Value,
        uid: Uuid,
        product: &str,
        op: &str,
        close: bool,
        time: u64,
    ) -> bool {
        let Some(value) = v["visitReceipt"].as_str() else {
            return true;
        };
        let Some(key) = &self.key else {
            return false;
        };
        let (issued, tool, preset, enforced, cloud_allowed, message, mac) =
            if let Some(rest) = value.strip_prefix("v3.") {
                let parts: Vec<&str> = rest.split('.').collect();
                let (issued, tool, preset, flag, perms_b64, mac) = match parts.as_slice() {
                    [issued, preset, flag, perms_b64, mac] => {
                        (*issued, None, *preset, *flag, *perms_b64, *mac)
                    }
                    [issued, binding, preset, flag, perms_b64, mac]
                        if binding.len() == 43 && product == "traveler" =>
                    {
                        (*issued, Some((*binding).to_owned()), *preset, *flag, *perms_b64, *mac)
                    }
                    _ => return false,
                };
                if !valid_preset(preset) || !matches!(flag, "0" | "1") {
                    return false;
                }
                let Ok(perms_bytes) = URL_SAFE_NO_PAD.decode(perms_b64) else {
                    return false;
                };
                let Ok(perms_str) = std::str::from_utf8(&perms_bytes) else {
                    return false;
                };
                let parsed: Vec<String> = if perms_str.is_empty() {
                    Vec::new()
                } else {
                    perms_str.split(',').map(str::to_owned).collect()
                };
                let Ok(allowed) = validate_cloud_allowed(product, &parsed) else {
                    return false;
                };
                let perms = allowed.iter().cloned().collect::<Vec<_>>().join(",");
                if perms != perms_str {
                    return false;
                }
                let binding = tool.as_deref().unwrap_or_default();
                let msg = format!("ddh.visit/3.{issued}.{op}.{binding}.{preset}.{flag}.{perms}");
                let enforced = flag == "1" || preset == "script" || tool.is_some();
                (issued, tool, Some(preset.to_owned()), enforced, allowed, msg, mac)
            } else if let Some(rest) = value.strip_prefix("v2.") {
                let parts: Vec<&str> = rest.split('.').collect();
                let (issued, tool, preset, perms_b64, mac) = match parts.as_slice() {
                    [issued, preset, perms_b64, mac] => {
                        (*issued, None, *preset, *perms_b64, *mac)
                    }
                    [issued, binding, preset, perms_b64, mac]
                        if binding.len() == 43 && product == "traveler" =>
                    {
                        (*issued, Some((*binding).to_owned()), *preset, *perms_b64, *mac)
                    }
                    _ => return false,
                };
                if !valid_preset(preset) {
                    return false;
                }
                let Ok(perms_bytes) = URL_SAFE_NO_PAD.decode(perms_b64) else {
                    return false;
                };
                let Ok(perms_str) = std::str::from_utf8(&perms_bytes) else {
                    return false;
                };
                let parsed: Vec<String> = if perms_str.is_empty() {
                    Vec::new()
                } else {
                    perms_str.split(',').map(str::to_owned).collect()
                };
                let Ok(allowed) = validate_cloud_allowed(product, &parsed) else {
                    return false;
                };
                let perms = allowed.iter().cloned().collect::<Vec<_>>().join(",");
                if perms != perms_str {
                    return false;
                }
                let binding = tool.as_deref().unwrap_or_default();
                let msg = format!("ddh.visit/2.{issued}.{op}.{binding}.{preset}.{perms}");
                let enforced = preset == "script" || tool.is_some();
                (issued, tool, Some(preset.to_owned()), enforced, allowed, msg, mac)
            } else {
                let Some((issued, mac)) = value.split_once('.') else {
                    return false;
                };
                let (tool, mac) = match mac.split_once('.') {
                    Some((digest, mac)) if digest.len() == 43 && product == "traveler" => {
                        (Some(digest.to_owned()), mac)
                    }
                    Some(_) => return false,
                    None => (None, mac),
                };
                let msg = match tool.as_ref() {
                    Some(binding) => format!("ddh.login-tool/1.{issued}.{op}.{binding}"),
                    None => format!("{issued}.{op}"),
                };
                let mut allowed = BTreeSet::new();
                allowed.insert("cloudPrivacyRead".to_owned());
                let enforced = tool.is_some();
                (issued, tool, None, enforced, allowed, msg, mac)
            };
        let (Ok(issued), Ok(tag)) = (issued.parse::<u64>(), URL_SAFE_NO_PAD.decode(mac)) else {
            return false;
        };
        if issued < self.started
            || issued > time.saturating_add(5000)
            || time.saturating_sub(issued) > 120000
            || hmac::verify(key, message.as_bytes(), &tag).is_err()
        {
            return false;
        }
        table.retain(|_, entry| entry.expires > time || entry.spent_until > time);
        let expires = v["visitExpires"]
            .as_u64()
            .unwrap_or_default()
            .saturating_mul(1000);
        if close || table.len() >= 10000 || expires <= time || table.contains_key(op) {
            return false;
        }
        table.insert(
            op.to_owned(),
            Choice {
                tool,
                uid,
                product: product.to_owned(),
                preset,
                enforced,
                cloud_allowed,
                cloud_revoked: BTreeSet::new(),
                expires: expires.min(time + 3600000),
                spent_until: issued + 120001,
                enabled: true,
            },
        );
        true
    }
    pub(crate) fn allows(
        &self,
        v: &Value,
        uid: Uuid,
        product: &str,
        capability: &str,
        close: bool,
    ) -> bool {
        let (Some(_), Some(op)) = (&self.key, v["visit"].as_str()) else {
            return false;
        };
        if op.len() != 64 || !op.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(mut table) = self.choices.lock() else {
            return false;
        };
        let time = clock();
        if !self.redeem_locked(&mut table, v, uid, product, op, close, time) {
            return false;
        }
        let Some(current) = table.get_mut(op) else {
            return false;
        };
        if current.uid != uid || current.product != product {
            return false;
        }
        if close || current.expires <= time {
            current.enabled = false;
            current.cloud_allowed.clear();
        }
        if let Some(caller) = v["data"].get("pairedReader") {
            return current.enabled
                && current.cloud_allowed.contains(capability)
                && current
                    .tool
                    .as_deref()
                    .is_some_and(|expected| LoginTool::matches(caller, expected));
        }
        current.enabled && current.cloud_allowed.contains(capability)
    }
    pub(crate) fn status(&self, op: &str, uid: Uuid, product: &str) -> Option<Value> {
        let table = self.choices.lock().ok()?;
        let entry = table.get(op)?;
        if entry.uid != uid || entry.product != product || !entry.enabled || entry.expires <= clock() {
            return None;
        }
        let mut out = json!({
            "cloudAllowed": entry.cloud_allowed,
            "expires": entry.expires / 1000,
        });
        if let Some(preset) = &entry.preset {
            out["preset"] = json!(preset);
        }
        Some(out)
    }
    pub(crate) fn is_enforced(&self, op: &str, uid: Uuid, product: &str) -> bool {
        let Ok(table) = self.choices.lock() else {
            return false;
        };
        table.get(op).is_some_and(|entry| {
            entry.uid == uid
                && entry.product == product
                && entry.expires > clock()
                && (entry.enforced
                    || entry.preset.as_deref() == Some("script")
                    || entry.tool.is_some())
        })
    }
    pub(crate) fn revoke_one(&self, op: &str, uid: Uuid, product: &str, cap: &str) -> bool {
        let Ok(mut table) = self.choices.lock() else {
            return false;
        };
        let Some(entry) = table.get_mut(op) else {
            return false;
        };
        if entry.uid != uid
            || entry.product != product
            || !entry.enabled
            || entry.expires <= clock()
        {
            return false;
        }
        let removed = entry.cloud_allowed.remove(cap);
        if is_cloud_capability(cap) && cap != "cloudPrivacyRead" {
            entry.cloud_revoked.insert(cap.to_owned());
        }
        removed
    }
    pub(crate) fn revoke_all(&self, op: &str, uid: Uuid, product: &str) -> bool {
        let Ok(mut table) = self.choices.lock() else {
            return false;
        };
        let Some(entry) = table.get_mut(op) else {
            return false;
        };
        if entry.uid != uid || entry.product != product || entry.expires <= clock() {
            return false;
        }
        for cap in entry.cloud_allowed.iter() {
            if cap != "cloudPrivacyRead" {
                entry.cloud_revoked.insert(cap.clone());
            }
        }
        entry.enabled = false;
        entry.cloud_allowed.clear();
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_a_cloud_login_only_to_one_preselected_tool() {
        use ring::digest::{SHA256, digest};
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"fixture signer");
        let ledger = Ledger {
            key: Some(key.clone()),
            started: clock(),
            choices: Mutex::default(),
        };
        let hotel = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let pair = Uuid::new_v4();
        let proof = URL_SAFE_NO_PAD.encode([1u8; 32]);
        let selected = LoginTool {
            pair,
            name: "Studio".into(),
            commitment: URL_SAFE_NO_PAD.encode(digest(&SHA256, proof.as_bytes()).as_ref()),
        };
        assert!(selected.valid());
        let op = operation(hotel, "traveler", "nonce", "code");
        let receipt = receipt_for(&key, &op, Some(&selected));
        let mut grant =
            json!({"visit":op,"visitExpires":now()+30,"visitReceipt":receipt,"data":{}});
        assert!(!ledger.cloud(&grant, actor, "studio", false));
        assert!(ledger.cloud(&grant, actor, "traveler", false));
        grant.as_object_mut().unwrap().remove("visitReceipt");
        grant["data"]["pairedReader"] = json!({"pair":pair,"name":"Studio","loginProof":proof});
        assert!(ledger.cloud(&grant, actor, "traveler", false));
        for (name, value) in [
            ("pair", json!(Uuid::new_v4())),
            ("name", json!("Another")),
            ("loginProof", json!(URL_SAFE_NO_PAD.encode([2u8; 32]))),
            ("loginProof", Value::Null),
        ] {
            let mut different = grant.clone();
            different["data"]["pairedReader"][name] = value;
            assert!(!ledger.cloud(&different, actor, "traveler", false));
        }
        assert!(!ledger.cloud(&grant, Uuid::new_v4(), "traveler", false));
        assert!(!ledger.cloud(&grant, actor, "traveler", true));
        assert!(!ledger.cloud(&grant, actor, "traveler", false));
        let new = operation(hotel, "traveler", "nonce", "other");
        grant["visit"] = json!(new);
        grant["visitReceipt"] = json!(receipt_for(&key, &new, None));
        assert!(!ledger.cloud(&grant, actor, "traveler", false));
        grant.as_object_mut().unwrap().remove("visitReceipt");
        grant["data"] = json!({});
        assert!(ledger.cloud(&grant, actor, "traveler", false));
    }
    #[test]
    fn cannot_convert_an_old_flag_or_redeem_another_logins_choice() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"test signing key");
        let ledger = Ledger {
            key: Some(key.clone()),
            started: clock(),
            choices: Mutex::default(),
        };
        let hotel = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let op = operation(hotel, "admin", "nonce", "code");
        let signed = receipt(&key, &op);
        let envelope = json!({"visit":op,"visitExpires":now()+90,"data":{"privacy":true,"cloudPrivacy":true,"device":true,"visitReceipt":signed}});
        assert!(!ledger.cloud(&envelope, actor, "admin", false));
        let mut grant = envelope.clone();
        grant["visitReceipt"] = json!(signed);
        for wrong in [
            operation(hotel, "admin", "nonce", "another"),
            operation(hotel, "studio", "nonce", "code"),
            operation(hotel, "admin", "n", "code"),
            operation(Uuid::new_v4(), "admin", "nonce", "code"),
        ] {
            let mut other = grant.clone();
            other["visit"] = json!(wrong);
            assert!(!ledger.cloud(&other, actor, "admin", false));
        }
        assert!(ledger.cloud(&grant, actor, "admin", false));
        assert!(!ledger.cloud(&grant, actor, "admin", false));
        assert!(!ledger.cloud(&envelope, Uuid::new_v4(), "admin", false));
        assert!(!ledger.cloud(&envelope, actor, "traveler", false));
        assert!(ledger.cloud(&envelope, actor, "admin", false));
        assert!(!ledger.cloud(&envelope, actor, "admin", true));
        assert!(!ledger.cloud(&grant, actor, "admin", false));
        assert!(!ledger.cloud(&envelope, actor, "admin", false));
    }
    #[test]
    fn v2_preset_receipts_enforce_studio_only_forbidden_and_per_item_revoke() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"v2 preset key");
        let ledger = Ledger {
            key: Some(key.clone()),
            started: clock(),
            choices: Mutex::default(),
        };
        let hotel = Uuid::new_v4();
        let actor = Uuid::new_v4();
        assert!(validate_cloud_allowed("traveler", &["studioPublish".into()]).is_err());
        assert!(validate_cloud_allowed("admin", &["studioPublish".into()]).is_err());
        assert!(validate_cloud_allowed("studio", &["studioPublish".into()]).is_ok());
        for bad in ["login", "deviceManagement", "authManagement", "strongVault"] {
            assert!(validate_cloud_allowed("studio", &[bad.into()]).is_err());
        }
        let mut perms = BTreeSet::new();
        perms.insert("cloudPrivacyRead".to_owned());
        perms.insert("studioPublish".to_owned());
        let op = operation(hotel, "studio", "n1", "c1");
        let signed = receipt_v2(&key, &op, None, "script", &perms);
        let req = json!({
            "visit": op,
            "visitExpires": now() + 60,
            "visitReceipt": signed,
            "visitPreset": "script",
            "visitCloudAllowed": ["cloudPrivacyRead", "studioPublish"],
            "data": {}
        });
        assert!(ledger.allows(&req, actor, "studio", "studioPublish", false));
        let st = ledger.status(&op, actor, "studio").unwrap();
        assert_eq!(st["preset"], "script");
        assert_eq!(st["cloudAllowed"], json!(["cloudPrivacyRead", "studioPublish"]));
        let mut poll = req.clone();
        poll.as_object_mut().unwrap().remove("visitReceipt");
        assert!(ledger.allows(&poll, actor, "studio", "cloudPrivacyRead", false));
        assert!(ledger.revoke_one(&op, actor, "studio", "studioPublish"));
        let st_after = ledger.status(&op, actor, "studio").unwrap();
        assert_eq!(st_after["preset"], "script");
        assert_eq!(st_after["cloudAllowed"], json!(["cloudPrivacyRead"]));
        assert!(!ledger.allows(&poll, actor, "studio", "studioPublish", false));
        assert!(ledger.allows(&poll, actor, "studio", "cloudPrivacyRead", false));
        assert!(!ledger.allows(&poll, actor, "studio", "cloudPrivacyRead", true));
        assert!(ledger.status(&op, actor, "studio").is_none());
        assert!(!ledger.allows(&poll, actor, "studio", "cloudPrivacyRead", false));
        assert!(!ledger.revoke_one(&op, actor, "studio", "cloudPrivacyRead"));

        // Empty-permission v2 preset (e.g. temporary / incognito) still registers status without cloudPrivacyRead.
        let op2 = operation(hotel, "traveler", "n2", "c2");
        let empty = BTreeSet::new();
        let signed2 = receipt_v2(&key, &op2, None, "temporary", &empty);
        let req2 = json!({
            "visit": op2,
            "visitExpires": now() + 60,
            "visitReceipt": signed2,
            "data": {}
        });
        assert!(!ledger.cloud(&req2, actor, "traveler", false));
        let st2 = ledger.status(&op2, actor, "traveler").unwrap();
        assert_eq!(st2["preset"], "temporary");
        assert_eq!(st2["cloudAllowed"], json!([]));

        // Legacy v1 receipt omits preset in status for backward compatibility.
        let op3 = operation(hotel, "traveler", "n3", "c3");
        let legacy = json!({
            "visit": op3,
            "visitExpires": now() + 60,
            "visitReceipt": receipt(&key, &op3),
            "data": {}
        });
        assert!(ledger.cloud(&legacy, actor, "traveler", false));
        let st3 = ledger.status(&op3, actor, "traveler").unwrap();
        assert!(st3.get("preset").is_none());
        assert!(is_cloud_capability("studioPublish"));
        assert!(!is_cloud_capability("login"));

        // SEC-11 & SEC-24: fail-closed enforcement for missing provenance, script preset,
        // tool-bound sessions, paired automation callers, and stripped native headers, while
        // allowing ordinary interactive human presets (`personal` / `temporary` / `incognito`).
        let proxy_missing_provenance = json!({"fromClientProxy": true, "data": {}});
        assert!(
            ledger
                .require_permission(&proxy_missing_provenance, actor, "studio", "studioPublish", true)
                .is_err()
        );
        let proxy_gated = json!({"fromClientProxy": true, "privacySession": {"mode": "external"}, "data": {}});
        for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
            assert!(ledger.require_permission(&proxy_gated, actor, "traveler", cap, false).is_err());
        }
        // Native header-omission on an enforced session sets visitEnforced=true with null visit & privacySession.
        let stripped_native = json!({
            "fromClientProxy": true,
            "visitRequired": true,
            "visitEnforced": true,
            "visit": null,
            "privacySession": null,
            "data": {"interactive": true}
        });
        for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
            assert!(
                ledger
                    .require_permission(&stripped_native, actor, "traveler", cap, false)
                    .is_err()
            );
        }
        assert!(
            ledger
                .require_permission(&stripped_native, actor, "studio", "studioPublish", true)
                .is_err()
        );
        // Visit token lacking a specific high-risk permission must fail closed (direct / non-proxy).
        let mut only_pay = BTreeSet::new();
        only_pay.insert("payment".to_owned());
        let op4 = operation(hotel, "traveler", "n4", "c4");
        let signed4 = receipt_v2(&key, &op4, None, "custom", &only_pay);
        let req4 = json!({
            "visit": op4,
            "visitExpires": now() + 60,
            "visitReceipt": signed4,
            "data": {}
        });
        assert!(ledger.require_permission(&req4, actor, "traveler", "payment", false).is_ok());
        let poll4 = json!({"visit": op4, "data": {}});
        assert!(ledger.require_permission(&poll4, actor, "traveler", "payment", false).is_ok());
        for denied in ["destructiveDelete", "outboundSend", "crossDreamDelegation"] {
            assert!(ledger.require_permission(&poll4, actor, "traveler", denied, false).is_err());
        }

        // Ordinary interactive human sessions (`personal`, `temporary`, `incognito`, non-automation `custom`)
        // with `fromClientProxy: true`, `visitRequired: true`, `visitEnforced: false`, `cloudAllowed: []`
        // must NOT fail with LOGIN_PERMISSION_DENIED.
        for (preset, idx) in [("personal", 1), ("temporary", 2), ("incognito", 3)] {
            let op_h = operation(hotel, "traveler", "human", &format!("c{idx}"));
            let signed_h = receipt_v2(&key, &op_h, None, preset, &BTreeSet::new());
            let init_h = json!({
                "fromClientProxy": true,
                "visitRequired": true,
                "visitEnforced": false,
                "visit": op_h,
                "visitExpires": now() + 60,
                "visitReceipt": signed_h,
                "privacySession": {"mode": "external"},
                "data": {}
            });
            assert!(!ledger.cloud(&init_h, actor, "traveler", false));
            let call_h = json!({
                "fromClientProxy": true,
                "visitRequired": true,
                "visitEnforced": false,
                "visit": op_h,
                "privacySession": {"mode": "external"},
                "data": {}
            });
            for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
                assert!(
                    ledger
                        .require_permission(&call_h, actor, "traveler", cap, false)
                        .is_ok(),
                    "human preset {preset} should not be blocked on {cap}"
                );
            }
            // Injecting pairedReader into a human session MUST still fail closed!
            let forged_pair = json!({
                "fromClientProxy": true,
                "visitRequired": true,
                "visitEnforced": false,
                "visit": op_h,
                "privacySession": {"mode": "external"},
                "data": {"pairedReader": {"pair": Uuid::new_v4(), "name": "Bot", "loginProof": "x"}, "interactive": true}
            });
            for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
                assert!(
                    ledger
                        .require_permission(&forged_pair, actor, "traveler", cap, false)
                        .is_err()
                );
            }
        }
        // Studio human `personal` preset must not fail on `studioPublish`.
        let op_studio_h = operation(hotel, "studio", "human-s", "cs1");
        let signed_studio_h = receipt_v2(&key, &op_studio_h, None, "personal", &BTreeSet::new());
        let init_studio_h = json!({
            "fromClientProxy": true,
            "visitRequired": true,
            "visitEnforced": false,
            "visit": op_studio_h,
            "visitExpires": now() + 60,
            "visitReceipt": signed_studio_h,
            "privacySession": {"mode": "external"},
            "data": {}
        });
        assert!(!ledger.cloud(&init_studio_h, actor, "studio", false));
        let call_studio_h = json!({
            "fromClientProxy": true,
            "visitRequired": true,
            "visitEnforced": false,
            "visit": op_studio_h,
            "privacySession": {"mode": "external"},
            "data": {}
        });
        assert!(
            ledger
                .require_permission(&call_studio_h, actor, "studio", "studioPublish", true)
                .is_ok()
        );

        // Defense-in-depth: even if `visitEnforced` were falsely `false`, a ledger entry with
        // `preset == "script"` OR a login-bound `LoginTool` MUST STILL fail closed!
        let op_script = operation(hotel, "traveler", "script", "sc1");
        let signed_script = receipt_v2(&key, &op_script, None, "script", &BTreeSet::new());
        let init_script = json!({
            "visit": op_script,
            "visitExpires": now() + 60,
            "visitReceipt": signed_script,
            "data": {}
        });
        assert!(!ledger.cloud(&init_script, actor, "traveler", false));
        let bypass_attempt = json!({
            "fromClientProxy": true,
            "visitRequired": true,
            "visitEnforced": false,
            "visit": op_script,
            "interactive": true,
            "data": {"interactive": true}
        });
        for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
            assert!(
                ledger
                    .require_permission(&bypass_attempt, actor, "traveler", cap, false)
                    .is_err()
            );
        }

        // Login-bound tool with `personal` preset MUST fail closed even without `pairedReader`!
        use ring::digest::{SHA256, digest};
        let tool_pair = Uuid::new_v4();
        let tool_proof = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let login_tool = LoginTool {
            pair: tool_pair,
            name: "Agent".into(),
            commitment: URL_SAFE_NO_PAD.encode(digest(&SHA256, tool_proof.as_bytes()).as_ref()),
        };
        let op_tool = operation(hotel, "traveler", "tool", "t1");
        let signed_tool = receipt_v2(&key, &op_tool, Some(&login_tool), "personal", &only_pay);
        let init_tool = json!({
            "visit": op_tool,
            "visitExpires": now() + 60,
            "visitReceipt": signed_tool,
            "data": {}
        });
        assert!(!ledger.cloud(&init_tool, actor, "traveler", false));
        let tool_bypass = json!({
            "fromClientProxy": true,
            "visitRequired": true,
            "visitEnforced": false,
            "visit": op_tool,
            "data": {"interactive": true}
        });
        assert!(
            ledger
                .require_permission(&tool_bypass, actor, "traveler", "payment", false)
                .is_ok()
        );
        for denied in ["destructiveDelete", "outboundSend", "crossDreamDelegation"] {
            assert!(
                ledger
                    .require_permission(&tool_bypass, actor, "traveler", denied, false)
                    .is_err()
            );
        }
        assert!(ledger.revoke_one(&op_tool, actor, "traveler", "payment"));
        assert!(
            ledger
                .require_permission(&tool_bypass, actor, "traveler", "payment", false)
                .is_err()
        );

        // `script` customized via checkbox -> `preset == "custom"` with `script_enforced == true`
        // produces a v3 HMAC receipt that stays fail-closed on unchecked capabilities, rejects
        // flag/version tampering, reports `is_enforced() == true`, and enforces `/_ddh/manage` revoke!
        let op_sc_custom = operation(hotel, "traveler", "sc-custom", "sc2");
        let signed_sc_custom =
            receipt_v2_enforced(&key, &op_sc_custom, None, "custom", &only_pay, true);
        assert!(signed_sc_custom.starts_with("v3."));
        // Tampering flag `1` -> `0` or downgrading `v3.` -> `v2.` MUST fail HMAC verification!
        let tampered_flag = signed_sc_custom.replacen(".custom.1.", ".custom.0.", 1);
        let init_tampered_flag = json!({
            "visit": op_sc_custom,
            "visitExpires": now() + 60,
            "visitReceipt": tampered_flag,
            "data": {}
        });
        assert!(!ledger.cloud(&init_tampered_flag, actor, "traveler", false));
        assert!(ledger.status(&op_sc_custom, actor, "traveler").is_none());
        let init_sc_custom = json!({
            "visit": op_sc_custom,
            "visitExpires": now() + 60,
            "visitReceipt": signed_sc_custom,
            "data": {}
        });
        assert!(!ledger.cloud(&init_sc_custom, actor, "traveler", false));
        assert!(ledger.is_enforced(&op_sc_custom, actor, "traveler"));
        let sc_custom_call = json!({
            "fromClientProxy": true,
            "visitRequired": true,
            "visitEnforced": false,
            "visit": op_sc_custom,
            "data": {"interactive": true}
        });
        assert!(
            ledger
                .require_permission(&sc_custom_call, actor, "traveler", "payment", false)
                .is_ok()
        );
        for denied in ["destructiveDelete", "outboundSend", "crossDreamDelegation"] {
            assert!(
                ledger
                    .require_permission(&sc_custom_call, actor, "traveler", denied, false)
                    .is_err(),
                "script-derived custom must still deny unchecked {denied}"
            );
        }
        assert!(ledger.revoke_one(&op_sc_custom, actor, "traveler", "payment"));
        assert!(
            ledger
                .require_permission(&sc_custom_call, actor, "traveler", "payment", false)
                .is_err(),
            "revoked payment on script-derived custom must stay denied"
        );

        // Human `custom` session (`enforced == false`) with `payment` pre-granted:
        // explicitly revoking `payment` (via `revoke_one` or `revoke_all`) MUST keep `payment`
        // denied instead of falling open!
        for use_revoke_all in [false, true] {
            let op_hc = operation(hotel, "traveler", "human-custom", if use_revoke_all { "hc2" } else { "hc1" });
            let signed_hc = receipt_v2_enforced(&key, &op_hc, None, "custom", &only_pay, false);
            assert!(signed_hc.starts_with("v2."));
            let init_hc = json!({
                "visit": op_hc,
                "visitExpires": now() + 60,
                "visitReceipt": signed_hc,
                "data": {}
            });
            assert!(!ledger.cloud(&init_hc, actor, "traveler", false));
            assert!(!ledger.is_enforced(&op_hc, actor, "traveler"));
            let call_hc = json!({
                "fromClientProxy": true,
                "visitRequired": true,
                "visitEnforced": false,
                "visit": op_hc,
                "data": {}
            });
            assert!(
                ledger
                    .require_permission(&call_hc, actor, "traveler", "payment", false)
                    .is_ok()
            );
            if use_revoke_all {
                assert!(ledger.revoke_all(&op_hc, actor, "traveler"));
            } else {
                assert!(ledger.revoke_one(&op_hc, actor, "traveler", "payment"));
            }
            assert!(
                ledger
                    .require_permission(&call_hc, actor, "traveler", "payment", false)
                    .is_err(),
                "revoked payment on human custom (all={use_revoke_all}) must stay denied"
            );
        }
    }
}
