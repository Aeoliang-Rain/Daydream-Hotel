//! A cloud opt-in travels only on the private identity-to-hotel path.
//! It is bound to the interactive OIDC transaction, never to a saved token.
use super::*;
use ring::hmac;
use serde_json::Value;
use std::{collections::HashMap, sync::Mutex};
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
        proof.valid() && proof.digest() == expected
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
struct Choice {
    tool: Option<String>,
    uid: Uuid,
    product: String,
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
    // Only the private gateway's envelope may supply the operation and proof.
    // No entry is written for a missing, old or invalid grant.
    pub(crate) fn cloud(&self, v: &Value, uid: Uuid, product: &str, close: bool) -> bool {
        let (Some(key), Some(op)) = (&self.key, v["visit"].as_str()) else {
            return false;
        };
        if op.len() != 64 || !op.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(mut table) = self.choices.lock() else {
            return false;
        };
        let time = clock();
        if let Some(value) = v["visitReceipt"].as_str() {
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
            let (Ok(issued), Ok(tag)) = (issued.parse::<u64>(), URL_SAFE_NO_PAD.decode(mac)) else {
                return false;
            };
            let message = match tool.as_ref() {
                Some(binding) => format!("ddh.login-tool/1.{issued}.{op}.{binding}"),
                None => format!("{issued}.{op}"),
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
                    expires: expires.min(time + 3600000),
                    spent_until: issued + 120001,
                    enabled: true,
                },
            );
        }
        let Some(current) = table.get_mut(op) else {
            return false;
        };
        if current.uid != uid || current.product != product {
            return false;
        }
        if close || current.expires <= time {
            current.enabled = false;
        }
        if let Some(caller) = v["data"].get("pairedReader") {
            return current.enabled
                && current
                    .tool
                    .as_deref()
                    .is_some_and(|expected| LoginTool::matches(caller, expected));
        }
        current.enabled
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
}
