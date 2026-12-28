//! Device-only implementation of the published Daydream v1 envelope and message wire format.
//! No guest imports and no arbitrary signing or standalone key export operations.
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256 as X};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod consent;
pub use consent::Consent;
mod vault;
mod storage;
pub use storage::{StorageBody, StorageGrant, StoragePacket, StorageScope};
pub use vault::DeviceVault;
pub use vault::channel_identifier;
mod envelope;
mod message;

pub use envelope::{Envelope, OneTimeKeys, PreKey};
pub use message::{Chain, Message};
pub mod mls;
pub mod password_wrap;
pub mod sync_cipher;

type Key = Zeroizing<[u8; 32]>;
type Secret = <X as Kem>::PrivateKey;
type Public = <X as Kem>::PublicKey;
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    ResourceLimit,
    Random,
    Untrusted,
    Expired,
    MissingKey,
    Gap,
    Replay,
    Integrity,
}

fn require(ok: bool, err: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(err) }
}
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::Random)?;
    Ok(bytes)
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn encode(v: impl AsRef<[u8]>) -> String {
    STANDARD.encode(v)
}
fn decode<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut dst = [0; N];
    require(
        STANDARD
            .decode_slice(s, &mut dst)
            .map_err(|_| Error::Invalid)?
            == N,
        Error::Invalid,
    )?;
    Ok(dst)
}
fn bounded(s: &str, max: usize) -> Result<Vec<u8>> {
    require(s.len() <= max.div_ceil(3) * 4, Error::Invalid)?;
    let bytes = STANDARD.decode(s).map_err(|_| Error::Invalid)?;
    require(bytes.len() <= max, Error::Invalid)?;
    Ok(bytes)
}
// Each wire schema only has fixed ASCII field names and safe integers.
// None accepts guest-defined maps, duplicate properties or floating point.
fn input(domain: &[u8], record: &impl Serialize) -> Result<Vec<u8>> {
    let value = serde_json::to_value(record).map_err(|_| Error::Invalid)?;
    let mut out = domain.to_vec();
    serde_json::to_writer(&mut out, &value).map_err(|_| Error::Invalid)?;
    Ok(out)
}
fn dh(key: &[u8]) -> Result<Secret> {
    Secret::from_bytes(key).map_err(|_| Error::Invalid)
}
fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Device {
    pub instance_id: String,
    pub user_id: String,
    pub device_id: String,
    pub identity_sign_pub_key_base64: String,
    pub identity_dh_pub_key_base64: String,
    pub revoked_at: Option<String>,
}
impl Device {
    fn active(&self) -> Result<()> {
        require(
            self.revoked_at.is_none()
                && label(&self.instance_id)
                && label(&self.user_id)
                && label(&self.device_id),
            Error::Untrusted,
        )
    }
    fn verify(&self, signature: &str, bytes: &[u8]) -> Result<()> {
        self.active()?;
        let signer = VerifyingKey::from_bytes(&decode(&self.identity_sign_pub_key_base64)?)
            .map_err(|_| Error::Invalid)?;
        signer
            .verify_strict(bytes, &Signature::from_bytes(&decode(signature)?))
            .map_err(|_| Error::Integrity)
    }
    fn public(&self) -> Result<Public> {
        Public::from_bytes(&decode::<32>(&self.identity_dh_pub_key_base64)?)
            .map_err(|_| Error::Invalid)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    #[zeroize(skip)]
    pub device: Device,
    sign: Key,
    dh: Key,
}
impl Identity {
    pub fn generate(instance: &str, user: &str, device: &str) -> Result<Self> {
        Self::build(instance, user, device, random()?, random()?)
    }
    fn build(instance: &str, user: &str, device: &str, sign: Key, secret: Key) -> Result<Self> {
        let device = Device {
            instance_id: instance.into(),
            user_id: user.into(),
            device_id: device.into(),
            revoked_at: None,
            identity_sign_pub_key_base64: encode(
                SigningKey::from_bytes(&sign).verifying_key().to_bytes(),
            ),
            identity_dh_pub_key_base64: encode(X::sk_to_pk(&dh(secret.as_ref())?).to_bytes()),
        };
        device.active()?;
        Ok(Self {
            device,
            sign,
            dh: secret,
        })
    }
    fn sign(&self, bytes: &[u8]) -> String {
        encode(SigningKey::from_bytes(&self.sign).sign(bytes).to_bytes())
    }
}

#[cfg(test)]
mod tests;
