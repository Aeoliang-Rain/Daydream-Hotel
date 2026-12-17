//! Statements are limited to granting a specific device access to a single
//! version of an application in a single room, for a bounded time.
use super::*;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    instance: String,
    user: String,
    device: String,
    app: String,
    package: String,
    session: String,
    permission: String,
    purpose: String,
    generation: String,
    policy: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    scope: Scope,
    nonce: String,
    expires: i64,
}
impl Consent {
    fn bytes(&self, d: &Device, now: i64) -> Result<Vec<u8>> {
        let s = &self.scope;
        d.active()?;
        require(
            s.instance == d.instance_id
                && s.user == d.user_id
                && s.device == d.device_id
                && [
                    &s.app,
                    &s.session,
                    &s.policy,
                    &s.generation,
                    &s.purpose,
                    &self.nonce,
                ]
                .iter()
                .all(|x| label(x))
                && s.package.len() == 64
                && s.package.bytes().all(|b| b.is_ascii_hexdigit())
                && matches!(s.permission.as_str(), "e2eeView" | "e2eeSend" | "e2eeRead")
                && self.expires >= now
                && self.expires <= now.saturating_add(125),
            Error::Untrusted,
        )?;
        input(b"daydream-room-consent-v1\0", self)
    }
    pub(super) fn sign(&self, owner: &Identity, scope: &Scope, now: i64) -> Result<String> {
        require(&self.scope == scope, Error::Untrusted)?;
        Ok(owner.sign(&self.bytes(&owner.device, now)?))
    }
    pub fn verify(&self, device: &Device, signature: &str, now: i64) -> Result<()> {
        device.verify(signature, &self.bytes(device, now)?)
    }
}
