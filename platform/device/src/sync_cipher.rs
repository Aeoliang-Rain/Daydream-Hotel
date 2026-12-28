//! Per-privacy-object ephemeral key encryption for auto-synced cloud data.
//!
//! Security properties:
//! - Each privacy object (`object_id`, one database or one folder) has its own
//!   independent 256-bit ephemeral sync key (`key_version`).
//! - The server encrypts auto-synced items with that object's ephemeral key before
//!   pushing/syncing; the key is released to the client ONLY AFTER cloud privacy
//!   consent succeeds.
//! - One key NEVER decrypts items from another privacy object (enforced both by
//!   distinct random keys and by AAD binding to `(instance, actor, dream, object_id,
//!   key_version, item_id, revision)`).
//! - On revocation (or dream upgrade / declaration expansion), the server calls
//!   `rotate()` to mint a fresh key at `key_version + 1` and instructs the hotel
//!   local backend to discard the cached prior key immediately.
use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// The device surface accepts up to 1 MiB before sealing. Keep the same
// budget on server and restore paths, allowing one authentication tag.
pub(crate) const MAX_SYNC_ITEM_BYTES: usize = 1024 * 1024;
const TAG_BYTES: usize = 16;

const ITEM_AAD_DOMAIN: &[u8] = b"daydream-autosync-item-v1\0";
const KEY_WRAP_AAD_DOMAIN: &[u8] = b"daydream-autosync-keywrap-v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncItemScope {
    pub instance_id: String,
    pub user_id: String,
    pub dream_id: String,
    pub object_id: String,
    pub key_version: u64,
    pub item_id: String,
    pub revision: u64,
}

impl SyncItemScope {
    fn validate(&self) -> Result<()> {
        require(
            label(&self.instance_id)
                && label(&self.user_id)
                && label(&self.dream_id)
                && label(&self.object_id)
                && label(&self.item_id)
                && self.key_version > 0
                && self.revision > 0,
            Error::Invalid,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncCiphertext {
    pub format: String,
    pub scope: SyncItemScope,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl SyncCiphertext {
    /// Check envelope bounds and routing fields without decoding the body or
    /// requiring access to an object key (also used by the ciphertext cache).
    pub fn validate_for(&self, expected: &SyncItemScope) -> Result<()> {
        expected.validate()?;
        require(
            self.format == "daydream.autosync/1" && &self.scope == expected,
            Error::Untrusted,
        )?;
        decode::<12>(&self.nonce_b64)?;
        require(
            ((TAG_BYTES.div_ceil(3) * 4)..=((MAX_SYNC_ITEM_BYTES + TAG_BYTES).div_ceil(3) * 4))
                .contains(&self.ciphertext_b64.len())
                && self.ciphertext_b64.len().is_multiple_of(4),
            Error::Invalid,
        )
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncObjectKey {
    #[zeroize(skip)]
    pub object_id: String,
    #[zeroize(skip)]
    pub key_version: u64,
    key: [u8; 32],
}

impl std::fmt::Debug for SyncObjectKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncObjectKey")
            .field("object_id", &self.object_id)
            .field("key_version", &self.key_version)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SyncObjectKey {
    pub fn generate(object_id: &str, key_version: u64) -> Result<Self> {
        require(label(object_id) && key_version > 0, Error::Invalid)?;
        let raw = random::<32>()?;
        Ok(Self {
            object_id: object_id.into(),
            key_version,
            key: *raw,
        })
    }

    pub fn from_raw(object_id: &str, key_version: u64, key: [u8; 32]) -> Result<Self> {
        require(label(object_id) && key_version > 0, Error::Invalid)?;
        Ok(Self {
            object_id: object_id.into(),
            key_version,
            key,
        })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Mints a brand-new key for the same privacy object at `key_version + 1`.
    pub fn rotate(&self) -> Result<Self> {
        let next = self.key_version.checked_add(1).ok_or(Error::Invalid)?;
        Self::generate(&self.object_id, next)
    }

    pub fn seal_item(&self, scope: SyncItemScope, plaintext: &[u8]) -> Result<SyncCiphertext> {
        scope.validate()?;
        require(plaintext.len() <= MAX_SYNC_ITEM_BYTES, Error::Invalid)?;
        require(
            scope.object_id == self.object_id && scope.key_version == self.key_version,
            Error::Untrusted,
        )?;
        let nonce_bytes = random::<12>()?;
        let aad = input(ITEM_AAD_DOMAIN, &scope)?;
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| Error::Invalid)?;
        let ct = cipher
            .encrypt(
                &Nonce::from(*nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Invalid)?;
        Ok(SyncCiphertext {
            format: "daydream.autosync/1".into(),
            scope,
            nonce_b64: encode(*nonce_bytes),
            ciphertext_b64: encode(&ct),
        })
    }

    pub fn open_item(
        &self,
        packet: &SyncCiphertext,
        expected: &SyncItemScope,
    ) -> Result<Zeroizing<Vec<u8>>> {
        packet.validate_for(expected)?;
        require(
            expected.object_id == self.object_id && expected.key_version == self.key_version,
            Error::Untrusted,
        )?;
        let nonce = decode::<12>(&packet.nonce_b64)?;
        let ct = bounded(&packet.ciphertext_b64, MAX_SYNC_ITEM_BYTES + TAG_BYTES)?;
        require(ct.len() >= TAG_BYTES, Error::Invalid)?;
        let aad = input(ITEM_AAD_DOMAIN, expected)?;
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| Error::Invalid)?;
        let plain = cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload { msg: &ct, aad: &aad },
            )
            .map_err(|_| Error::Integrity)?;
        Ok(Zeroizing::new(plain))
    }
}

/// Server-side envelope wrapping of a `SyncObjectKey` under `HOTEL_SYNC_KEY`
/// so sync keys are never stored in plaintext inside PostgreSQL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WrappedSyncKey {
    pub object_id: String,
    pub key_version: u64,
    pub nonce_b64: String,
    pub wrapped_b64: String,
}

pub fn wrap_sync_key_at_rest(
    master_key: &[u8; 32],
    actor_id: &str,
    obj_key: &SyncObjectKey,
) -> Result<WrappedSyncKey> {
    require(label(actor_id), Error::Invalid)?;
    let nonce_bytes = random::<12>()?;
    let aad = input(
        KEY_WRAP_AAD_DOMAIN,
        &serde_json::json!({
            "actorId": actor_id,
            "objectId": obj_key.object_id,
            "keyVersion": obj_key.key_version,
        }),
    )?;
    let cipher = Aes256Gcm::new_from_slice(master_key).map_err(|_| Error::Invalid)?;
    let wrapped = cipher
        .encrypt(
            &Nonce::from(*nonce_bytes),
            Payload {
                msg: obj_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| Error::Invalid)?;
    Ok(WrappedSyncKey {
        object_id: obj_key.object_id.clone(),
        key_version: obj_key.key_version,
        nonce_b64: encode(*nonce_bytes),
        wrapped_b64: encode(&wrapped),
    })
}

pub fn unwrap_sync_key_at_rest(
    master_key: &[u8; 32],
    actor_id: &str,
    wrapped: &WrappedSyncKey,
) -> Result<SyncObjectKey> {
    require(label(actor_id) && label(&wrapped.object_id) && wrapped.key_version > 0, Error::Invalid)?;
    let nonce = decode::<12>(&wrapped.nonce_b64)?;
    let ct = bounded(&wrapped.wrapped_b64, 64)?;
    let aad = input(
        KEY_WRAP_AAD_DOMAIN,
        &serde_json::json!({
            "actorId": actor_id,
            "objectId": wrapped.object_id,
            "keyVersion": wrapped.key_version,
        }),
    )?;
    let cipher = Aes256Gcm::new_from_slice(master_key).map_err(|_| Error::Invalid)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(&Nonce::from(nonce), Payload { msg: &ct, aad: &aad })
            .map_err(|_| Error::Integrity)?,
    );
    require(plain.len() == 32, Error::Integrity)?;
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&plain);
    SyncObjectKey::from_raw(&wrapped.object_id, wrapped.key_version, raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_requires_the_requested_record_and_revision_and_bounds_the_body() {
        let scope = SyncItemScope {
            instance_id: "hotel".into(),
            user_id: "reader".into(),
            dream_id: "dream".into(),
            object_id: "diary".into(),
            key_version: 1,
            item_id: "page".into(),
            revision: 2,
        };
        let key = SyncObjectKey::generate("diary", 1).unwrap();
        let mut packet = key.seal_item(scope.clone(), b"latest").unwrap();
        for expected in [
            SyncItemScope {
                item_id: "other".into(),
                ..scope.clone()
            },
            SyncItemScope {
                revision: 1,
                ..scope.clone()
            },
            SyncItemScope {
                user_id: "other".into(),
                ..scope.clone()
            },
            SyncItemScope {
                dream_id: "other".into(),
                ..scope.clone()
            },
        ] {
            assert_eq!(
                key.open_item(&packet, &expected).unwrap_err(),
                Error::Untrusted
            );
        }
        assert_eq!(
            key.open_item(&packet, &scope).unwrap().as_slice(),
            b"latest"
        );
        packet.ciphertext_b64 = "A".repeat((MAX_SYNC_ITEM_BYTES + TAG_BYTES).div_ceil(3) * 4 + 4);
        assert_eq!(packet.validate_for(&scope), Err(Error::Invalid));
        assert_eq!(key.open_item(&packet, &scope).unwrap_err(), Error::Invalid);
    }

    #[test]
    fn enforces_per_object_key_isolation_and_post_revocation_rotation() {
        let diary_v1 = SyncObjectKey::generate("obj-diary", 1).unwrap();
        let health_v1 = SyncObjectKey::generate("obj-health", 1).unwrap();

        let diary_scope = SyncItemScope {
            instance_id: "inst-1".into(),
            user_id: "u1".into(),
            dream_id: "d1".into(),
            object_id: "obj-diary".into(),
            key_version: 1,
            item_id: "entry-1".into(),
            revision: 1,
        };
        let pkt = diary_v1.seal_item(diary_scope.clone(), b"dear diary").unwrap();
        assert_eq!(
            &*diary_v1.open_item(&pkt, &diary_scope).unwrap(),
            b"dear diary"
        );

        // Key for health object cannot decrypt diary object
        assert_eq!(
            health_v1.open_item(&pkt, &diary_scope).unwrap_err(),
            Error::Untrusted
        );

        // Rotate on revocation -> new items encrypted with v2 cannot be opened by revoked v1
        let diary_v2 = diary_v1.rotate().unwrap();
        assert_eq!(diary_v2.key_version, 2);
        let mut s2 = diary_scope;
        s2.key_version = 2;
        s2.revision = 2;
        let pkt2 = diary_v2.seal_item(s2.clone(), b"after revoke").unwrap();
        assert_eq!(
            diary_v1.open_item(&pkt2, &s2).unwrap_err(),
            Error::Untrusted
        );
        assert_eq!(&*diary_v2.open_item(&pkt2, &s2).unwrap(), b"after revoke");

        // Server-at-rest wrapping binds actor + object + version
        let master = [0x99u8; 32];
        let wrapped = wrap_sync_key_at_rest(&master, "u1", &diary_v2).unwrap();
        let restored = unwrap_sync_key_at_rest(&master, "u1", &wrapped).unwrap();
        assert_eq!(restored.as_bytes(), diary_v2.as_bytes());
        assert_eq!(
            unwrap_sync_key_at_rest(&master, "u2", &wrapped).unwrap_err(),
            Error::Integrity
        );
    }
}
