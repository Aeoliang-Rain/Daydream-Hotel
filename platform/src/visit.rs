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
struct Choice {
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
            let (Ok(issued), Ok(tag)) = (issued.parse::<u64>(), URL_SAFE_NO_PAD.decode(mac)) else {
                return false;
            };
            if issued < self.started
                || issued > time.saturating_add(5000)
                || time.saturating_sub(issued) > 120000
                || hmac::verify(key, format!("{issued}.{op}").as_bytes(), &tag).is_err()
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
        current.enabled
    }
}
#[cfg(test)]
mod tests {
    use super::*;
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
