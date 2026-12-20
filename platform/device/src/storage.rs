//! Encrypted storage is independent of the ephemeral messaging ratchet.
//! Every immutable version has a new random content key. Device-specific
//! HPKE envelopes can be added for approved history without exposing a key
//! or sending the plaintext through the storage or transport service.
use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hpke::{OpModeR, OpModeS, aead::AesGcm256, kdf::HkdfSha256};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::de::DeserializeOwned;
use std::collections::BTreeSet;
use wasm_bindgen::prelude::*;

const LIMIT: usize = 24576;
const BODY: &[u8] = b"ddh-storage-aead-v1\0";
const SIGN: &[u8] = b"ddh-storage-body-v1\0";
const INFO: &[u8] = b"ddh-storage-hpke-v1\0";
const WRAP: &[u8] = b"ddh-storage-wrap-v1\0";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageScope {
    pub instance: String,
    pub owner: String,
    pub app: String,
    pub resource: String,
    pub location: String,
    pub kind: String,
    pub item: String,
    pub revision: String,
    pub parent: Option<String>,
    pub epoch: String,
    pub file: Option<String>,
    pub checksum: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageBody {
    format: u8,
    pub scope: StorageScope,
    pub author: String,
    nonce: String,
    data: String,
    signature: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageGrant {
    pub issuer: String,
    pub recipient: String,
    pub admission: String,
    enc: String,
    box64: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoragePacket {
    pub body: StorageBody,
    pub grants: Vec<StorageGrant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    device: Device,
    admission: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    body: StorageBody,
    author: Device,
    issuer: Device,
    grant: StorageGrant,
}
fn parse<T: DeserializeOwned>(s: &str) -> Result<T> {
    require(s.len() <= 131072, Error::Invalid)?;
    serde_json::from_str(s).map_err(|_| Error::Invalid)
}
fn wire(v: &impl Serialize) -> Result<String> {
    serde_json::to_string(v).map_err(|_| Error::Invalid)
}
impl StorageScope {
    fn check(&self) -> Result<()> {
        let fields = [
            &self.instance,
            &self.owner,
            &self.app,
            &self.resource,
            &self.item,
            &self.revision,
            &self.epoch,
        ];
        require(
            fields.iter().all(|s| label(s))
                && matches!(self.location.as_str(), "cloud" | "local")
                && self
                    .parent
                    .as_ref()
                    .is_none_or(|v| label(v) && v != &self.revision)
                && match self.kind.as_str() {
                    "database" => self.file.is_none() && self.checksum.is_none(),
                    "folder" if self.location == "local" => {
                        self.file.is_none() && self.checksum.is_none()
                    }
                    "folder" => {
                        self.file.as_ref().is_some_and(|s| label(s))
                            && self.checksum.as_ref().is_some_and(|s| {
                                s.len() == 64 && s.bytes().all(|v| v.is_ascii_hexdigit())
                            })
                    }
                    _ => false,
                },
            Error::Invalid,
        )
    }
    fn owner(&self, device: &Device) -> Result<()> {
        device.active()?;
        require(
            device.instance_id == self.instance && device.user_id == self.owner,
            Error::Untrusted,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessChange {
    member: String,
    history: String,
    #[serde(
        default,
        rename = "historyWindow",
        skip_serializing_if = "Option::is_none"
    )]
    history_window: Option<[i64; 2]>,
    epoch: String,
    counter: String,
}
impl StorageBody {
    fn access_change(&self, change: &AccessChange) -> Result<Vec<u8>> {
        require(
            self.scope.location == "cloud"
                && label(&change.member)
                && matches!(
                    change.history.as_str(),
                    "future" | "current" | "history" | "revoke"
                )
                && change.history_window.is_none_or(|[from, until]| {
                    change.history == "history"
                        && from >= 0
                        && from < until
                        && until <= 253_402_300_800_000
                })
                && change.epoch.parse::<u64>().is_ok()
                && change.counter.parse::<u64>().is_ok(),
            Error::Invalid,
        )?;
        input(b"ddh-storage-membership-v1\0", &(&self.signature, change))
    }
    pub fn verify_access(&self, issuer: &Device, change: &str, proof: &str) -> Result<()> {
        self.scope.owner(issuer)?;
        let change = parse(change)?;
        issuer.verify(proof, &self.access_change(&change)?)
    }
    fn signed(&self) -> Result<Vec<u8>> {
        input(
            SIGN,
            &(
                self.format,
                &self.scope,
                &self.author,
                &self.nonce,
                &self.data,
            ),
        )
    }
    fn aad(&self) -> Result<Vec<u8>> {
        input(BODY, &(self.format, &self.scope, &self.author))
    }
    pub fn verify(&self, author: &Device) -> Result<()> {
        self.scope.check()?;
        self.scope.owner(author)?;
        require(
            self.format == 1 && self.author == author.device_id,
            Error::Untrusted,
        )?;
        decode::<12>(&self.nonce)?;
        require(bounded(&self.data, LIMIT + 16)?.len() > 16, Error::Invalid)?;
        author.verify(&self.signature, &self.signed()?)
    }
}

impl StorageGrant {
    fn aad(&self, body: &StorageBody) -> Result<Vec<u8>> {
        input(
            INFO,
            &(
                &body.signature,
                &self.issuer,
                &self.recipient,
                &self.admission,
            ),
        )
    }
    fn signed(&self, body: &StorageBody) -> Result<Vec<u8>> {
        input(
            WRAP,
            &(
                &body.signature,
                &self.issuer,
                &self.recipient,
                &self.admission,
                &self.enc,
                &self.box64,
            ),
        )
    }
    fn check(&self, body: &StorageBody, issuer: &Device, recipient: &Device) -> Result<()> {
        body.scope.owner(issuer)?;
        recipient.active()?;
        require(
            issuer.device_id == self.issuer
                && recipient.instance_id == body.scope.instance
                && recipient.device_id == self.recipient
                && label(&self.admission)
                && (body.scope.location == "cloud"
                    || (issuer == recipient && self.issuer == body.author)),
            Error::Untrusted,
        )
    }
    pub fn verify(&self, body: &StorageBody, issuer: &Device, recipient: &Device) -> Result<()> {
        self.check(body, issuer, recipient)?;
        decode::<32>(&self.enc)?;
        decode::<48>(&self.box64)?;
        issuer.verify(&self.signature, &self.signed(body)?)
    }
    fn create(
        body: &StorageBody,
        sender: &Identity,
        key: &Key,
        targets: &str,
    ) -> Result<Vec<Self>> {
        let peers: Vec<Target> = parse(targets)?;
        require((1..=32).contains(&peers.len()), Error::Invalid)?;
        let mut seen = BTreeSet::new();
        let mut rng = ChaCha20Rng::from_seed(*random()?);
        let mut grants = Vec::new();
        for peer in peers {
            let device = peer.device;
            require(seen.insert(device.device_id.clone()), Error::Invalid)?;
            let mut grant = Self {
                issuer: sender.device.device_id.clone(),
                recipient: device.device_id.clone(),
                admission: peer.admission,
                enc: String::new(),
                box64: String::new(),
                signature: String::new(),
            };
            grant.check(body, &sender.device, &device)?;
            let (enc, mut ctx) = hpke::setup_sender::<AesGcm256, HkdfSha256, X, _>(
                &OpModeS::Base,
                &device.public()?,
                &grant.aad(body)?,
                &mut rng,
            )
            .map_err(|_| Error::Untrusted)?;
            grant.enc = encode(enc.to_bytes());
            grant.box64 = encode(
                ctx.seal(key.as_ref(), body.signature.as_bytes())
                    .map_err(|_| Error::Integrity)?,
            );
            grant.signature = sender.sign(&grant.signed(body)?);
            grants.push(grant);
        }
        Ok(grants)
    }
}
impl Delivery {
    fn content_key(&self, owner: &Identity, scope: &str) -> Result<Key> {
        require(
            self.body.scope == parse::<StorageScope>(scope)?,
            Error::Untrusted,
        )?;
        self.body.verify(&self.author)?;
        require(
            self.grant.recipient == owner.device.device_id,
            Error::MissingKey,
        )?;
        self.grant.verify(&self.body, &self.issuer, &owner.device)?;
        let enc = <X as Kem>::EncappedKey::from_bytes(&decode::<32>(&self.grant.enc)?)
            .map_err(|_| Error::Invalid)?;
        let mut ctx = hpke::setup_receiver::<AesGcm256, HkdfSha256, X>(
            &OpModeR::Base,
            &dh(owner.dh.as_ref())?,
            &enc,
            &self.grant.aad(&self.body)?,
        )
        .map_err(|_| Error::Integrity)?;
        let raw = Zeroizing::new(
            ctx.open(
                &decode::<48>(&self.grant.box64)?,
                self.body.signature.as_bytes(),
            )
            .map_err(|_| Error::Integrity)?,
        );
        Ok(Zeroizing::new(
            raw.as_slice().try_into().map_err(|_| Error::Integrity)?,
        ))
    }
}

#[wasm_bindgen]
impl DeviceVault {
    #[wasm_bindgen(js_name=storageSeal)]
    pub fn storage_seal(&self, scope: &str, targets: &str, text: String) -> Result<String> {
        let text = Zeroizing::new(text);
        let scope: StorageScope = parse(scope)?;
        let identity = &self.identity;
        scope.check()?;
        scope.owner(&identity.device)?;
        require((1..=LIMIT).contains(&text.len()), Error::Invalid)?;
        let key: Key = random()?;
        let nonce = random::<12>()?;
        let mut body = StorageBody {
            scope,
            format: 1,
            author: identity.device.device_id.clone(),
            nonce: encode(nonce.as_ref()),
            data: String::new(),
            signature: String::new(),
        };
        let aes = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        body.data = encode(
            aes.encrypt(
                &Nonce::from(*nonce),
                Payload {
                    msg: text.as_bytes(),
                    aad: &body.aad()?,
                },
            )
            .map_err(|_| Error::Integrity)?,
        );
        body.signature = identity.sign(&body.signed()?);
        let grants = StorageGrant::create(&body, identity, &key, targets)?;
        require(
            grants.iter().any(|v| v.recipient == body.author),
            Error::MissingKey,
        )?;
        wire(&StoragePacket { body, grants })
    }

    #[wasm_bindgen(js_name=storageOpen)]
    pub fn storage_open(&self, scope: &str, message: &str) -> Result<String> {
        let d: Delivery = parse(message)?;
        let key = d.content_key(&self.identity, scope)?;
        let body = d.body;
        let aes = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        let raw = aes
            .decrypt(
                &Nonce::from(decode::<12>(&body.nonce)?),
                Payload {
                    msg: &bounded(&body.data, LIMIT + 16)?,
                    aad: &body.aad()?,
                },
            )
            .map_err(|_| Error::Integrity)?;
        String::from_utf8(raw).map_err(|_| Error::Invalid)
    }

    #[wasm_bindgen(js_name=storageShare)]
    pub fn storage_share(&self, scope: &str, message: &str, targets: &str) -> Result<String> {
        let d: Delivery = parse(message)?;
        require(d.body.scope.location == "cloud", Error::Untrusted)?;
        d.body.scope.owner(&self.identity.device)?;
        let key = d.content_key(&self.identity, scope)?;
        if targets.trim_start().starts_with('{') {
            let change = parse(targets)?;
            return wire(&self.identity.sign(&d.body.access_change(&change)?));
        }
        wire(&StorageGrant::create(
            &d.body,
            &self.identity,
            &key,
            targets,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    #[test]
    fn signed_storage_objects_and_recovery() {
        let owner = DeviceVault::new("hotel", "owner", "home").unwrap();
        let backup = DeviceVault::new("hotel", "owner", "mobile").unwrap();
        let other = DeviceVault::new("hotel", "visitor", "other").unwrap();
        let context = json!({"instance":"hotel","app":"library","owner":"owner","item":"doc","revision":"v1","epoch":"1",
          "resource":"books","location":"cloud","kind":"database","parent":null,"file":null,"checksum":null});
        let text = "synthetic private material";
        let targets = |d: &DeviceVault| {
            json!([{"device":d.identity.device,"admission":"allowed-once"}]).to_string()
        };
        let msg = owner
            .storage_seal(&context.to_string(), &targets(&owner), text.into())
            .unwrap();
        assert!(!msg.contains(text));
        let p: Value = serde_json::from_str(&msg).unwrap();
        let mut delivery = json!({"body":p["body"],"author":owner.identity.device,"issuer":owner.identity.device,"grant":p["grants"][0]});
        let proof = |name: &str| {
            json!({"counter":"0","epoch":"1","history":"current","member":name}).to_string()
        };
        let response = owner
            .storage_share(
                &context.to_string(),
                &delivery.to_string(),
                &proof("member"),
            )
            .unwrap();
        let approval: String = parse(&response).unwrap();
        let item: StoragePacket = parse(&msg).unwrap();
        item.body
            .verify_access(&owner.identity.device, &proof("member"), &approval)
            .unwrap();
        assert!(
            item.body
                .verify_access(&owner.identity.device, &proof("other"), &approval)
                .is_err()
        );
        assert!(
            item.body
                .verify_access(&other.identity.device, &proof("member"), &approval)
                .is_err()
        );
        let replacement = owner
            .storage_share(
                &context.to_string(),
                &delivery.to_string(),
                &targets(&backup),
            )
            .unwrap();
        delivery["grant"] = parse::<Value>(&replacement).unwrap()[0].clone();
        assert_eq!(
            backup
                .storage_open(&context.to_string(), &delivery.to_string())
                .unwrap(),
            text
        );
        assert!(
            other
                .storage_open(&context.to_string(), &delivery.to_string())
                .is_err()
        );
        let mut changed = context.clone();
        changed["app"] = json!("another");
        assert!(
            backup
                .storage_open(&changed.to_string(), &delivery.to_string())
                .is_err()
        );
        for key in [
            "box64",
            "enc",
            "admission",
            "recipient",
            "issuer",
            "signature",
        ] {
            let mut corrupt = delivery.clone();
            corrupt["grant"][key] = json!("unexpected");
            assert!(
                backup
                    .storage_open(&context.to_string(), &corrupt.to_string())
                    .is_err()
            );
        }
        let mut local = context;
        local["location"] = json!("local");
        assert!(
            owner
                .storage_seal(&local.to_string(), &targets(&backup), text.into())
                .is_err()
        );
    }
}
