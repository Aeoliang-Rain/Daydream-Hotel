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
struct Choice {
    tool: Option<String>,
    uid: Uuid,
    product: String,
    preset: String,
    cloud_allowed: BTreeSet<String>,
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
    /// Verify the login provenance before the operation's own authorizer runs.
    /// A signed, empty choice list is valid. Only allows() can skip an optional
    /// prompt, and neither method replaces a grant or mandatory confirmation.
    pub(crate) fn require_permission(
        &self,
        v: &Value,
        uid: Uuid,
        product: &str,
        capability: &str,
        strict: bool,
    ) -> Res<()> {
        let denied = || Fault(403, "LOGIN_PERMISSION_DENIED");
        if !is_cloud_capability(capability)
            || (capability == "studioPublish" && product != "studio")
        {
            return Err(denied());
        }
        let proxy = v["fromClientProxy"] == true;
        let linked = v["visitRequired"] == true
            || v["privacySession"].is_object()
            || !v["visit"].is_null()
            || !v["visitReceipt"].is_null();
        if proxy && (strict || linked) && v["visitVerified"] != true {
            return Err(denied());
        }
        // The paired reader API is scoped to reads. Its login proof only
        // enables the selected tool's approved reads, never other operations.
        if v["data"].get("pairedReader").is_some() {
            return Err(denied());
        }
        let Some(op) = v["visit"].as_str() else {
            if !v["visit"].is_null() || !v["visitReceipt"].is_null()
                || (!proxy && v["visitRequired"] == true)
            {
                return Err(denied());
            }
            return Ok(());
        };
        if op.len() != 64 || !op.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(denied());
        }
        let mut table = self.choices.lock().map_err(|_| denied())?;
        let time = clock();
        if !self.redeem_locked(&mut table, v, uid, product, op, false, time)
            || !table.get(op).is_some_and(|entry| {
                entry.enabled && entry.uid == uid && entry.product == product && entry.expires > time
            })
        {
            return Err(denied());
        }
        Ok(())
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
        let Some(rest) = value.strip_prefix("v2.") else {
            return false;
        };
        let parts: Vec<&str> = rest.split('.').collect();
        let (issued, tool, preset, perms_b64, mac) = match parts.as_slice() {
            [issued, preset, perms_b64, mac] => (*issued, None, *preset, *perms_b64, *mac),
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
        let Ok(cloud_allowed) = validate_cloud_allowed(product, &parsed) else {
            return false;
        };
        let perms = cloud_allowed.iter().cloned().collect::<Vec<_>>().join(",");
        if perms != perms_str {
            return false;
        }
        let binding = tool.as_deref().unwrap_or_default();
        let message = format!("ddh.visit/2.{issued}.{op}.{binding}.{preset}.{perms}");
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
                preset: preset.to_owned(),
                cloud_allowed,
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
        Some(json!({
            "preset": entry.preset,
            "cloudAllowed": entry.cloud_allowed,
            "expires": entry.expires / 1000,
        }))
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
        entry.cloud_allowed.remove(cap)
    }
    pub(crate) fn revoke_all(&self, op: &str, uid: Uuid, product: &str) -> bool {
        let Ok(mut table) = self.choices.lock() else {
            return false;
        };
        let Some(entry) = table.get_mut(op) else {
            return false;
        };
        if entry.uid != uid || entry.product != product || entry.expires <= clock() || !entry.enabled {
            return false;
        }
        // Revoking preselection does not log out the traveler or invalidate
        // independent per-dream grants. Logout closes the visit separately.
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
        let caps = BTreeSet::from(["cloudPrivacyRead".to_string()]);
        let receipt = receipt_v2(&key, &op, Some(&selected), "custom", &caps);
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
        grant["visitReceipt"] = json!(receipt_v2(&key, &new, None, "custom", &caps));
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
        let caps = BTreeSet::from(["cloudPrivacyRead".to_string()]);
        let signed = receipt_v2(&key, &op, None, "custom", &caps);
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

        assert!(is_cloud_capability("studioPublish"));
        assert!(!is_cloud_capability("login"));
    }

    #[test]
    fn unchecked_permissions_have_the_same_business_path_for_every_verified_login() {
        use ring::digest::{SHA256, digest};
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"test visit key");
        let ledger = Ledger { key: Some(key.clone()), started: clock(), choices: Mutex::default() };
        let hotel = Uuid::new_v4();
        let actor = Uuid::new_v4();
        let proof = URL_SAFE_NO_PAD.encode([3u8; 32]);
        let tool = LoginTool {
            pair: Uuid::new_v4(),
            name: "Local reader".into(),
            commitment: URL_SAFE_NO_PAD.encode(digest(&SHA256, proof.as_bytes()).as_ref()),
        };
        for preset in ["personal", "temporary", "incognito", "script", "custom"] {
            for selected in [None, Some(&tool)] {
                let op = operation(hotel, "traveler", preset, &Uuid::new_v4().to_string());
                let caps = BTreeSet::from(["payment".to_string(), "cloudPrivacyRead".to_string()]);
                let signature = receipt_v2(&key, &op, selected, preset, &caps);
                let mut req = json!({
                    "fromClientProxy": true, "visitRequired": true, "visitVerified": true,
                    "visit": op, "visitExpires": now()+60, "visitReceipt": signature,
                    "data": {"interactive":false}
                });
                let mut invalid = req.clone();
                invalid["visitReceipt"] = json!(signature.replace(
                    &format!(".{preset}."), if preset == "script" { ".custom." } else { ".script." }
                ));
                assert!(!ledger.cloud(&invalid, actor, "traveler", false));
                assert!(ledger.status(&op, actor, "traveler").is_none());
                assert!(ledger.cloud(&req, actor, "traveler", false));
                assert!(!ledger.cloud(&req, actor, "traveler", false));
                req.as_object_mut().unwrap().remove("visitReceipt");
                for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
                    assert!(ledger.require_permission(&req, actor, "traveler", cap, false).is_ok());
                    assert_eq!(ledger.allows(&req, actor, "traveler", cap, false), cap == "payment");
                    assert!(ledger.require_permission(&req, Uuid::new_v4(), "traveler", cap, false).is_err());
                }
                let mut reader = req.clone();
                reader["data"]["pairedReader"] = json!({"pair":tool.pair, "name":tool.name, "loginProof":proof});
                assert_eq!(ledger.cloud(&reader, actor, "traveler", false), selected.is_some());
                assert!(ledger.require_permission(&reader, actor, "traveler", "payment", false).is_err());
                assert!(ledger.revoke_one(&op, actor, "traveler", "payment"));
                assert!(!ledger.allows(&req, actor, "traveler", "payment", false));
                assert!(ledger.cloud(&req, actor, "traveler", false));
                assert!(ledger.revoke_all(&op, actor, "traveler"));
                assert!(!ledger.cloud(&reader, actor, "traveler", false));
                assert!(!ledger.cloud(&req, actor, "traveler", false));
                assert!(ledger.require_permission(&req, actor, "traveler", "payment", false).is_ok());
                ledger.cloud(&req, actor, "traveler", true);
                assert!(ledger.require_permission(&req, actor, "traveler", "payment", false).is_err());
            }
        }
    }

    #[test]
    fn high_risk_operations_require_an_intact_proxy_binding() {
        let ledger = Ledger { key: None, started: clock(), choices: Mutex::default() };
        let uid = Uuid::new_v4();
        for req in [
            json!({"fromClientProxy":true, "visitRequired":true, "data":{"interactive":true}}),
            json!({"fromClientProxy":true, "privacySession":{"mode":"external"}}),
            json!({"fromClientProxy":true, "visitRequired":true, "visitVerified":false}),
            json!({"fromClientProxy":true, "visitVerified":true, "visit":"unknown"}),
            json!({"visitRequired":true, "data":{"interactive":true}}),
            json!({"visitReceipt":"unbound"}),
        ] {
            for cap in ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"] {
                assert!(ledger.require_permission(&req, uid, "traveler", cap, false).is_err());
            }
            assert!(ledger.require_permission(&req, uid, "studio", "studioPublish", true).is_err());
        }
        assert!(ledger.require_permission(
            &json!({"fromClientProxy":true}), uid, "studio", "studioPublish", true
        ).is_err());
    }
}
