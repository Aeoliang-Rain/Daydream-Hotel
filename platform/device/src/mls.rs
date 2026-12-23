//! RFC 9420 Messaging Layer Security (MLS) device engine built on `mls-rs`.
//!
//! Architectural boundaries (RFC 9420 Delivery Service split):
//! - Control plane (KeyPackage distribution, group roster & strict linearizable
//!   Commit epoch arbitration) is hosted by the hotel platform Delivery Service.
//! - Cryptographic group state, TreeKEM secrets, and signing keys NEVER leave
//!   the trusted device vault (OS Keystore/DPAPI on native, isolated Worker on Web).
//! - Application ciphertext storage and routing belong to the dream author.
//!
//! Cipher suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (RFC 9420 Suite 1).
//! Compiles identically on native targets and `wasm32-unknown-unknown` without `unsafe`.
use super::*;
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, MlsMessage,
    client_builder::{MlsConfig, PaddingMode},
    crypto::{SignaturePublicKey, SignatureSecretKey},
    group::{Group, ReceivedMessage},
    identity::{
        SigningIdentity,
        basic::{BasicCredential, BasicIdentityProvider},
    },
    mls_rules::{CommitOptions, DefaultMlsRules, EncryptionOptions},
    storage_provider::in_memory::InMemoryPreSharedKeyStorage,
};
use mls_rs_core::{
    group::{EpochRecord, GroupState, GroupStateStorage},
    key_package::{KeyPackageData, KeyPackageStorage},
    time::MlsTime,
};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};
use zeroize::{Zeroize, Zeroizing};

pub const MLS_CIPHERSUITE: CipherSuite = CipherSuite::CURVE25519_AES128;
pub const MLS_CIPHERSUITE_ID: u16 = 1;

pub(crate) const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

const MAX_RETAINED_EPOCHS: usize = 0;
const MAX_LEGACY_RESTORE_EPOCHS: usize = 8;
const MAX_GROUPS: usize = 256;
const MAX_PACKAGES: usize = 1024;
const MAX_BATCH_PACKAGES: usize = 64;
const MAX_USED_PACKAGES: usize = 32768;
const MAX_PACKAGE_BYTES: usize = 65536;
const MAX_CONTROL_BYTES: usize = 262144;
const MAX_APPLICATION_BYTES: usize = 1024 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_AAD_BYTES: usize = 65536;
const MAX_EXPORT_CONTEXT: usize = 65536;
const MAX_SAFE_EPOCH: u64 = 9_007_199_254_740_991;

fn valid_gid(gid: &[u8]) -> Result<()> {
    require(!gid.is_empty() && gid.len() <= 128, Error::Invalid)
}

fn decode_bounded(s: &str, max: usize) -> Result<Vec<u8>> {
    let encoded_max = max.div_ceil(3).checked_mul(4).ok_or(Error::Invalid)?;
    require(!s.is_empty() && s.len() <= encoded_max, Error::Invalid)?;
    let bytes = STANDARD.decode(s).map_err(|_| Error::Invalid)?;
    require(
        !bytes.is_empty() && bytes.len() <= max && encode(&bytes) == s,
        Error::Invalid,
    )?;
    Ok(bytes)
}

fn read_message(s: &str, max: usize) -> Result<MlsMessage> {
    let bytes = decode_bounded(s, max)?;
    require(bytes.starts_with(&[0, 1]), Error::Invalid)?;
    let msg = MlsMessage::from_bytes(&bytes).map_err(|_| Error::Invalid)?;
    require(
        msg.to_bytes().map_err(|_| Error::Invalid)? == bytes,
        Error::Invalid,
    )?;
    Ok(msg)
}

fn check_message(
    msg: &MlsMessage,
    gid: &[u8],
    epoch: u64,
) -> Result<()> {
    require(
        msg.group_id() == Some(gid) && msg.epoch() == Some(epoch),
        Error::Integrity,
    )
}

fn next_epoch(epoch: u64) -> Result<u64> {
    let next = epoch.checked_add(1).ok_or(Error::Invalid)?;
    require(next <= MAX_SAFE_EPOCH, Error::Invalid)?;
    Ok(next)
}

fn package_reference(kp: &mls_rs::KeyPackage) -> Result<String> {
    require(kp.cipher_suite() == MLS_CIPHERSUITE, Error::Invalid)?;
    let provider = RustCryptoProvider::default();
    let cs = provider
        .cipher_suite_provider(MLS_CIPHERSUITE)
        .ok_or(Error::Invalid)?;
    let reference = kp.to_reference(&cs).map_err(|_| Error::Invalid)?;
    Ok(encode(&reference[..]))
}

fn credential_id(signing: &SigningIdentity) -> Result<MlsMemberIdentity> {
    let basic = signing.credential.as_basic().ok_or(Error::Untrusted)?;
    let id = MlsMemberIdentity::from_credential_bytes(&basic.identifier)?;
    require(
        id.to_credential_bytes()? == basic.identifier,
        Error::Untrusted,
    )?;
    Ok(id)
}

#[derive(Debug)]
pub struct StoreError;

impl mls_rs_core::error::IntoAnyError for StoreError {}

fn locked<T>(m: &Mutex<T>) -> std::result::Result<MutexGuard<'_, T>, StoreError> {
    m.lock().map_err(|_| StoreError)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
struct SecretText(String);

impl Drop for SecretText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Canonical identity encoded inside each MLS BasicCredential leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlsMemberIdentity {
    pub instance_id: String,
    pub user_id: String,
    pub device_id: String,
}

impl MlsMemberIdentity {
    pub fn validate(&self) -> Result<()> {
        require(
            label(&self.instance_id) && label(&self.user_id) && label(&self.device_id),
            Error::Untrusted,
        )
    }
    pub fn to_credential_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| Error::Invalid)
    }
    pub fn from_credential_bytes(bytes: &[u8]) -> Result<Self> {
        let id: Self = serde_json::from_slice(bytes).map_err(|_| Error::Untrusted)?;
        id.validate()?;
        Ok(id)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEpoch {
    id: u64,
    data_b64: SecretText,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGroupRecord {
    state_b64: SecretText,
    epochs: Vec<StoredEpoch>,
}

#[derive(Clone)]
struct GroupMemory {
    state_data: Zeroizing<Vec<u8>>,
    epochs: VecDeque<EpochRecord>,
}

#[derive(Clone, Default)]
pub struct SnapshotGroupStore {
    inner: Arc<Mutex<BTreeMap<Vec<u8>, GroupMemory>>>,
}

impl SnapshotGroupStore {
    fn fork(&self) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(
                locked(&self.inner).map_err(|_| Error::Integrity)?.clone(),
            )),
        })
    }

    fn contains(&self, gid: &[u8]) -> Result<bool> {
        Ok(locked(&self.inner)
            .map_err(|_| Error::Integrity)?
            .contains_key(gid))
    }

    fn ids(&self) -> Result<Vec<Vec<u8>>> {
        Ok(locked(&self.inner)
            .map_err(|_| Error::Integrity)?
            .keys()
            .cloned()
            .collect())
    }

    fn dump(&self) -> Result<BTreeMap<String, StoredGroupRecord>> {
        let guard = locked(&self.inner).map_err(|_| Error::Integrity)?;
        require(guard.len() <= MAX_GROUPS, Error::Invalid)?;

        Ok(guard
            .iter()
            .map(|(gid, mem)| {
                (
                    encode(gid),
                    StoredGroupRecord {
                        state_b64: SecretText(encode(&*mem.state_data)),
                        epochs: mem
                            .epochs
                            .iter()
                            .map(|ep| StoredEpoch {
                                id: ep.id,
                                data_b64: SecretText(encode(&*ep.data)),
                            })
                            .collect(),
                    },
                )
            })
            .collect())
    }

    fn restore(map: BTreeMap<String, StoredGroupRecord>) -> Result<Self> {
        require(map.len() <= MAX_GROUPS, Error::Invalid)?;
        let mut out = BTreeMap::new();

        for (encoded_gid, rec) in map {
            let gid = decode_bounded(&encoded_gid, 128)?;
            valid_gid(&gid)?;
            require(rec.epochs.len() <= MAX_LEGACY_RESTORE_EPOCHS, Error::Invalid)?;

            let state_data = Zeroizing::new(decode_bounded(
                &rec.state_b64.0,
                MAX_SNAPSHOT_BYTES,
            )?);

            let mut previous = None;

            for ep in rec.epochs {
                require(
                    ep.id <= MAX_SAFE_EPOCH
                        && previous.is_none_or(|id| id < ep.id),
                    Error::Invalid,
                )?;
                previous = Some(ep.id);
                let _ = Zeroizing::new(decode_bounded(&ep.data_b64.0, MAX_SNAPSHOT_BYTES)?);
            }

            // Drop any legacy retained prior-epoch secrets on load so upgrades
            // succeed cleanly and re-persisted snapshots retain 0 prior epochs.
            let epochs = VecDeque::new();

            require(
                out.insert(gid, GroupMemory { state_data, epochs }).is_none(),
                Error::Invalid,
            )?;
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(out)),
        })
    }

    fn delete_group(&self, gid: &[u8]) -> Result<()> {
        locked(&self.inner)
            .map_err(|_| Error::Integrity)?
            .remove(gid);
        Ok(())
    }
}

impl GroupStateStorage for SnapshotGroupStore {
    type Error = StoreError;

    fn state(
        &self,
        group_id: &[u8],
    ) -> std::result::Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        Ok(locked(&self.inner)?
            .get(group_id)
            .map(|g| g.state_data.clone()))
    }

    fn epoch(
        &self,
        group_id: &[u8],
        epoch_id: u64,
    ) -> std::result::Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        Ok(locked(&self.inner)?
            .get(group_id)
            .and_then(|g| g.epochs.iter().find(|e| e.id == epoch_id))
            .map(|e| e.data.clone()))
    }

    fn write(
        &mut self,
        state: GroupState,
        epoch_inserts: Vec<EpochRecord>,
        epoch_updates: Vec<EpochRecord>,
    ) -> std::result::Result<(), Self::Error> {
        let mut map = locked(&self.inner)?;

        if state.id.is_empty()
            || state.id.len() > 128
            || state.data.is_empty()
            || state.data.len() > MAX_SNAPSHOT_BYTES
            || (!map.contains_key(&state.id) && map.len() >= MAX_GROUPS)
        {
            return Err(StoreError);
        }

        let mut next = map.get(&state.id).cloned().unwrap_or(GroupMemory {
            state_data: Zeroizing::new(Vec::new()),
            epochs: VecDeque::new(),
        });

        next.state_data = state.data;

        for record in epoch_inserts {
            if record.data.is_empty()
                || record.data.len() > MAX_SNAPSHOT_BYTES
                || next.epochs.back().is_some_and(|e| e.id >= record.id)
            {
                return Err(StoreError);
            }
            next.epochs.push_back(record);
        }

        for record in epoch_updates {
            if record.data.is_empty() || record.data.len() > MAX_SNAPSHOT_BYTES {
                return Err(StoreError);
            }
            let existing = next
                .epochs
                .iter_mut()
                .find(|e| e.id == record.id)
                .ok_or(StoreError)?;
            *existing = record;
        }

        while next.epochs.len() > MAX_RETAINED_EPOCHS {
            next.epochs.pop_front();
        }

        map.insert(state.id, next);
        Ok(())
    }

    fn max_epoch_id(
        &self,
        group_id: &[u8],
    ) -> std::result::Result<Option<u64>, Self::Error> {
        Ok(locked(&self.inner)?
            .get(group_id)
            .and_then(|g| g.epochs.back().map(|e| e.id)))
    }
}

#[derive(Clone, Default)]
pub struct SnapshotKeyPackageStore {
    inner: Arc<Mutex<BTreeMap<Vec<u8>, KeyPackageData>>>,
}

impl SnapshotKeyPackageStore {
    fn fork(&self) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(
                locked(&self.inner).map_err(|_| Error::Integrity)?.clone(),
            )),
        })
    }

    fn prune_for_insert(&mut self, now_secs: u64, needed: usize) -> Result<()> {
        require(needed <= MAX_PACKAGES, Error::Invalid)?;
        let mut map = locked(&self.inner).map_err(|_| Error::Integrity)?;
        map.retain(|_, pkg| pkg.expiration > now_secs);
        let limit = MAX_PACKAGES - needed;
        while map.len() > limit {
            let oldest = map
                .iter()
                .min_by(|(id_a, pkg_a), (id_b, pkg_b)| {
                    pkg_a.expiration.cmp(&pkg_b.expiration).then_with(|| id_a.cmp(id_b))
                })
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    map.remove(&id);
                }
                None => break,
            }
        }
        Ok(())
    }

    fn dump(&self) -> Result<BTreeMap<String, KeyPackageData>> {
        let guard = locked(&self.inner).map_err(|_| Error::Integrity)?;
        require(guard.len() <= MAX_PACKAGES, Error::Invalid)?;
        Ok(guard
            .iter()
            .map(|(id, data)| (encode(id), data.clone()))
            .collect())
    }

    fn restore(
        map: BTreeMap<String, KeyPackageData>,
        identity: &MlsMemberIdentity,
        signing_public: &[u8],
    ) -> Result<Self> {
        use mls_rs::mls_rs_codec::MlsDecode;

        require(map.len() <= MAX_PACKAGES, Error::Invalid)?;
        let mut out = BTreeMap::new();

        for (encoded_id, data) in map {
            let id = decode_bounded(&encoded_id, 32)?;
            require(
                id.len() == 32
                    && data.init_key.len() == 32
                    && data.leaf_node_key.len() == 32
                    && !data.key_package_bytes.is_empty()
                    && data.key_package_bytes.len() <= MAX_PACKAGE_BYTES,
                Error::Invalid,
            )?;

            let mut input = data.key_package_bytes.as_slice();
            let kp = mls_rs::KeyPackage::mls_decode(&mut input)
                .map_err(|_| Error::Invalid)?;

            require(
                input.is_empty()
                    && package_reference(&kp)? == encoded_id
                    && credential_id(kp.signing_identity())? == *identity
                    && kp.signing_identity().signature_key.as_bytes() == signing_public
                    && kp.expiration()
                        .map_err(|_| Error::Invalid)?
                        .seconds_since_epoch()
                        == data.expiration,
                Error::Integrity,
            )?;

            require(out.insert(id, data).is_none(), Error::Invalid)?;
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(out)),
        })
    }
}

impl KeyPackageStorage for SnapshotKeyPackageStore {
    type Error = StoreError;

    fn delete(&mut self, id: &[u8]) -> std::result::Result<(), Self::Error> {
        locked(&self.inner)?.remove(id);
        Ok(())
    }

    fn insert(
        &mut self,
        id: Vec<u8>,
        pkg: KeyPackageData,
    ) -> std::result::Result<(), Self::Error> {
        let mut map = locked(&self.inner)?;

        if id.len() != 32 || map.len() >= MAX_PACKAGES || map.contains_key(&id) {
            return Err(StoreError);
        }

        map.insert(id, pkg);
        Ok(())
    }

    fn get(
        &self,
        id: &[u8],
    ) -> std::result::Result<Option<KeyPackageData>, Self::Error> {
        Ok(locked(&self.inner)?.get(id).cloned())
    }
}

fn unique_map<'de, D, V>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(std::marker::PhantomData<V>);

    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map with unique keys")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut input: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut output = BTreeMap::new();

            while let Some((key, value)) = input.next_entry::<String, V>()? {
                if output.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
            }

            Ok(output)
        }
    }

    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceSnapshot {
    format: String,
    ciphersuite: u16,
    identity: MlsMemberIdentity,
    signing_secret_b64: SecretText,
    signing_public_b64: String,

    #[serde(deserialize_with = "unique_map")]
    key_packages: BTreeMap<String, KeyPackageData>,

    #[serde(deserialize_with = "unique_map")]
    groups: BTreeMap<String, StoredGroupRecord>,

    #[serde(default, deserialize_with = "unique_map")]
    pending_commits: BTreeMap<String, MlsCommitBundle>,

    #[serde(default)]
    used_packages: Vec<String>,
}

struct SnapshotWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for SnapshotWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_SNAPSHOT_BYTES.saturating_sub(self.0.len()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MLS snapshot exceeds maximum size",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlsKeyPackageBundle {
    pub ciphersuite: u16,
    pub package_b64: String,
    pub digest_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlsGroupSummary {
    pub group_id_b64: String,
    pub epoch: u64,
    pub tree_hash_hex: String,
    pub members: Vec<MlsMemberIdentity>,
}

/// Output of a local Commit proposal before Delivery Service confirmation.
/// Callers MUST submit `commit_b64` to the hotel Delivery Service with
/// `expected_epoch`. On `200 OK`, call `apply_pending_commit(group_id)`.
/// On `409 MLS_EPOCH_CONFLICT`, call `clear_pending_commit(group_id)`,
/// process the winning commits via `process_commit`, and rebuild the proposal.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlsCommitBundle {
    pub group_id_b64: String,
    pub expected_epoch: u64,
    pub next_epoch: u64,
    pub commit_b64: String,
    pub welcome_b64: Option<String>,
    pub next_tree_hash_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlsDecryptedMessage {
    pub group_id_b64: String,
    pub epoch: u64,
    pub sender: MlsMemberIdentity,
    pub plaintext_b64: String,
    pub aad_b64: String,
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn build_client(
    identity: &MlsMemberIdentity,
    secret: Vec<u8>,
    public: Vec<u8>,
    group_store: SnapshotGroupStore,
    kp_store: SnapshotKeyPackageStore,
) -> Result<Client<impl MlsConfig + use<>>> {
    let cred = BasicCredential::new(identity.to_credential_bytes()?);
    let signing_identity =
        SigningIdentity::new(cred.into_credential(), SignaturePublicKey::from(public));
    Ok(Client::builder()
        .crypto_provider(RustCryptoProvider::default())
        .identity_provider(BasicIdentityProvider)
        .group_state_storage(group_store)
        .key_package_repo(kp_store)
        .psk_store(InMemoryPreSharedKeyStorage::default())
        .mls_rules(
            DefaultMlsRules::new()
                .with_encryption_options(EncryptionOptions::new(true, PaddingMode::StepFunction))
                .with_commit_options(CommitOptions::new().with_path_required(true)),
        )
        .signing_identity(signing_identity, SignatureSecretKey::from(secret), MLS_CIPHERSUITE)
        .build())
}


fn extract_members<C: MlsConfig>(group: &Group<C>) -> Result<Vec<MlsMemberIdentity>> {
    let mut out = Vec::new();
    let mut devices = BTreeSet::new();
    let mut signing_keys = BTreeSet::new();

    for member in group.roster().members_iter() {
        let id = credential_id(&member.signing_identity)?;

        require(
            devices.insert(id.device_id.clone())
                && signing_keys.insert(
                    member.signing_identity.signature_key.as_bytes().to_vec(),
                ),
            Error::Untrusted,
        )?;

        out.push(id);
    }

    require(!out.is_empty(), Error::Untrusted)?;
    Ok(out)
}

fn summarize<C: MlsConfig>(group: &Group<C>) -> Result<MlsGroupSummary> {
    let ctx = group.context();
    valid_gid(&ctx.group_id)?;

    require(
        group.cipher_suite() == MLS_CIPHERSUITE
            && ctx.epoch <= MAX_SAFE_EPOCH
            && ctx.tree_hash.len() == 32,
        Error::Integrity,
    )?;

    Ok(MlsGroupSummary {
        group_id_b64: encode(&ctx.group_id),
        epoch: ctx.epoch,
        tree_hash_hex: hex_bytes(&ctx.tree_hash),
        members: extract_members(group)?,
    })
}

pub struct MlsDevice {
    identity: MlsMemberIdentity,
    signing_secret: Zeroizing<Vec<u8>>,
    signing_public: Vec<u8>,
    group_store: SnapshotGroupStore,
    kp_store: SnapshotKeyPackageStore,

    // The actual pending secrets remain in mls-rs GroupState.
    // This map contains the corresponding public delivery artifacts.
    pending_commits: BTreeMap<String, MlsCommitBundle>,

    // RFC 9420 KeyPackage references, including discarded Add attempts.
    used_packages: BTreeSet<String>,
}

impl MlsDevice {
    pub fn generate(instance_id: &str, user_id: &str, device_id: &str) -> Result<Self> {
        let identity = MlsMemberIdentity {
            instance_id: instance_id.into(),
            user_id: user_id.into(),
            device_id: device_id.into(),
        };
        identity.validate()?;

        let provider = RustCryptoProvider::default();
        let cs = provider
            .cipher_suite_provider(MLS_CIPHERSUITE)
            .ok_or(Error::Invalid)?;

        let (secret, public) = cs.signature_key_generate().map_err(|_| Error::Random)?;

        Ok(Self {
            identity,
            signing_secret: Zeroizing::new(secret.as_bytes().to_vec()),
            signing_public: public.as_bytes().to_vec(),
            group_store: SnapshotGroupStore::default(),
            kp_store: SnapshotKeyPackageStore::default(),
            pending_commits: BTreeMap::new(),
            used_packages: BTreeSet::new(),
        })
    }

    pub fn identity(&self) -> &MlsMemberIdentity {
        &self.identity
    }

    fn client(&self) -> Result<Client<impl MlsConfig + use<>>> {
        build_client(
            &self.identity,
            self.signing_secret.to_vec(),
            self.signing_public.clone(),
            self.group_store.clone(),
            self.kp_store.clone(),
        )
    }

    fn fork(&self) -> Result<Self> {
        Ok(Self {
            identity: self.identity.clone(),
            signing_secret: self.signing_secret.clone(),
            signing_public: self.signing_public.clone(),
            group_store: self.group_store.fork()?,
            kp_store: self.kp_store.fork()?,
            pending_commits: self.pending_commits.clone(),
            used_packages: self.used_packages.clone(),
        })
    }

    // No operation publishes partially mutated state.
    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let mut next = self.fork()?;
        let output = operation(&mut next)?;

        // Reject mutations that cannot subsequently be persisted.
        drop(next.export_snapshot()?);

        *self = next;
        Ok(output)
    }

    fn check_group<C: MlsConfig>(
        &self,
        gid: &[u8],
        group: &Group<C>,
    ) -> Result<MlsGroupSummary> {
        valid_gid(gid)?;

        require(
            group.group_id() == gid && group.cipher_suite() == MLS_CIPHERSUITE,
            Error::Integrity,
        )?;

        let signer = group
            .current_member_signing_identity()
            .map_err(|_| Error::Untrusted)?;

        require(
            credential_id(signer)? == self.identity
                && signer.signature_key.as_bytes() == self.signing_public.as_slice(),
            Error::Untrusted,
        )?;

        let summary = summarize(group)?;

        require(
            summary.members.iter().all(|m| {
                m.instance_id == self.identity.instance_id
            }) && summary.members.contains(&self.identity),
            Error::Untrusted,
        )?;

        Ok(summary)
    }

    fn load(
        &self,
        gid: &[u8],
        allow_pending: bool,
    ) -> Result<Group<impl MlsConfig + use<>>> {
        valid_gid(gid)?;

        let group = self
            .client()?
            .load_group(gid)
            .map_err(|_| Error::MissingKey)?;

        self.check_group(gid, &group)?;

        let pending = self.pending_commits.contains_key(&encode(gid));

        require(
            pending == group.has_pending_commit(),
            Error::Integrity,
        )?;

        require(allow_pending || !pending, Error::Replay)?;
        Ok(group)
    }

    fn remember_package(&mut self, reference: String) -> Result<()> {
        require(
            self.used_packages.len() < MAX_USED_PACKAGES,
            Error::Invalid,
        )?;
        require(self.used_packages.insert(reference), Error::Replay)
    }

    pub fn export_snapshot(&self) -> Result<Zeroizing<String>> {
        require(
            self.pending_commits.len() <= MAX_GROUPS
                && self.used_packages.len() <= MAX_USED_PACKAGES,
            Error::Invalid,
        )?;

        let snap = DeviceSnapshot {
            format: "daydream.mls.device/1".into(),
            ciphersuite: MLS_CIPHERSUITE_ID,
            identity: self.identity.clone(),
            signing_secret_b64: SecretText(encode(&*self.signing_secret)),
            signing_public_b64: encode(&self.signing_public),
            key_packages: self.kp_store.dump()?,
            groups: self.group_store.dump()?,
            pending_commits: self.pending_commits.clone(),
            used_packages: self.used_packages.iter().cloned().collect(),
        };

        let mut writer = SnapshotWriter(Zeroizing::new(Vec::with_capacity(
            MAX_SNAPSHOT_BYTES,
        )));

        serde_json::to_writer(&mut writer, &snap).map_err(|_| Error::Invalid)?;

        let bytes = std::mem::take(&mut *writer.0);

        match String::from_utf8(bytes) {
            Ok(s) => Ok(Zeroizing::new(s)),
            Err(e) => {
                let mut bytes = e.into_bytes();
                bytes.zeroize();
                Err(Error::Invalid)
            }
        }
    }

    pub fn import_snapshot(json_str: &str) -> Result<Self> {
        require(
            !json_str.is_empty() && json_str.len() <= MAX_SNAPSHOT_BYTES,
            Error::Invalid,
        )?;

        let snap: DeviceSnapshot =
            serde_json::from_str(json_str).map_err(|_| Error::Invalid)?;

        require(
            snap.format == "daydream.mls.device/1"
                && snap.ciphersuite == MLS_CIPHERSUITE_ID
                && snap.pending_commits.len() <= MAX_GROUPS
                && snap.used_packages.len() <= MAX_USED_PACKAGES,
            Error::Invalid,
        )?;

        snap.identity.validate()?;

        let signing_secret = Zeroizing::new(decode_bounded(
            &snap.signing_secret_b64.0,
            64,
        )?);
        let signing_public = decode_bounded(&snap.signing_public_b64, 32)?;

        require(
            signing_secret.len() == 64 && signing_public.len() == 32,
            Error::Invalid,
        )?;

        let provider = RustCryptoProvider::default();
        let cs = provider
            .cipher_suite_provider(MLS_CIPHERSUITE)
            .ok_or(Error::Invalid)?;

        let derived = cs
            .signature_key_derive_public(&SignatureSecretKey::from(
                signing_secret.to_vec(),
            ))
            .map_err(|_| Error::Integrity)?;

        require(
            derived.as_bytes() == signing_public.as_slice(),
            Error::Integrity,
        )?;

        let mut used_packages = BTreeSet::new();

        for reference in snap.used_packages {
            require(
                decode_bounded(&reference, 32)?.len() == 32
                    && used_packages.insert(reference),
                Error::Invalid,
            )?;
        }

        for reference in snap.key_packages.keys() {
            require(!used_packages.contains(reference), Error::Replay)?;
        }

        let kp_store = SnapshotKeyPackageStore::restore(
            snap.key_packages,
            &snap.identity,
            &signing_public,
        )?;

        let device = Self {
            identity: snap.identity,
            signing_secret,
            signing_public,
            group_store: SnapshotGroupStore::restore(snap.groups)?,
            kp_store,
            pending_commits: snap.pending_commits,
            used_packages,
        };

        let ids = device.group_store.ids()?;

        for gid in &ids {
            let mut group = device.load(gid, true)?;
            let live_epoch = group.context().epoch;

            {
                let guard = locked(&device.group_store.inner)
                    .map_err(|_| Error::Integrity)?;

                let record = guard.get(gid).ok_or(Error::Integrity)?;

                require(
                    record.epochs.iter().all(|e| e.id < live_epoch),
                    Error::Integrity,
                )?;
            }

            if let Some(bundle) = device.pending_commits.get(&encode(gid)) {
                require(
                    bundle.group_id_b64 == encode(gid)
                        && bundle.expected_epoch == live_epoch
                        && bundle.next_epoch == next_epoch(live_epoch)?,
                    Error::Integrity,
                )?;

                let commit = read_message(&bundle.commit_b64, MAX_CONTROL_BYTES)?;
                check_message(&commit, gid, live_epoch)?;

                if let Some(welcome) = &bundle.welcome_b64 {
                    let msg = read_message(welcome, MAX_CONTROL_BYTES)?;
                    let refs = msg.welcome_key_package_references();

                    require(
                        msg.cipher_suite() == Some(MLS_CIPHERSUITE)
                            && refs.len() == 1
                            && device.used_packages.contains(&encode(&refs[0][..])),
                        Error::Integrity,
                    )?;
                }

                // Preview on the loaded in-memory group. Do not write it.
                group.apply_pending_commit().map_err(|_| Error::Integrity)?;
                let preview = device.check_group(gid, &group)?;

                require(
                    preview.epoch == bundle.next_epoch
                        && preview.tree_hash_hex == bundle.next_tree_hash_hex,
                    Error::Integrity,
                )?;
            }
        }

        for encoded_gid in device.pending_commits.keys() {
            let gid = decode_bounded(encoded_gid, 128)?;
            require(device.group_store.contains(&gid)?, Error::Integrity)?;
        }

        Ok(device)
    }

    pub fn generate_key_package(&mut self) -> Result<MlsKeyPackageBundle> {
        self.generate_key_packages(1)?
            .pop()
            .ok_or(Error::Invalid)
    }

    pub fn generate_key_packages(&mut self, count: usize) -> Result<Vec<MlsKeyPackageBundle>> {
        require((1..=MAX_BATCH_PACKAGES).contains(&count), Error::Invalid)?;
        let now_secs = MlsTime::now().seconds_since_epoch();

        self.transaction(|next| {
            next.kp_store.prune_for_insert(now_secs, count)?;
            let client = next.client()?;
            let mut bundles = Vec::with_capacity(count);

            for _ in 0..count {
                let msg = client
                    .generate_key_package_message(
                        Default::default(),
                        Default::default(),
                        None,
                    )
                    .map_err(|_| Error::Invalid)?;

                let kp = msg.as_key_package().ok_or(Error::Invalid)?;
                let reference = package_reference(kp)?;

                require(
                    !next.used_packages.contains(&reference)
                        && credential_id(kp.signing_identity())? == next.identity,
                    Error::Replay,
                )?;

                let bytes = msg.to_bytes().map_err(|_| Error::Invalid)?;

                require(
                    (64..=MAX_PACKAGE_BYTES).contains(&bytes.len()),
                    Error::Invalid,
                )?;

                bundles.push(MlsKeyPackageBundle {
                    ciphersuite: MLS_CIPHERSUITE_ID,
                    digest_sha256: hash(&bytes),
                    package_b64: encode(&bytes),
                });
            }

            Ok(bundles)
        })
    }

    pub fn create_group(&mut self, gid: &[u8]) -> Result<MlsGroupSummary> {
        valid_gid(gid)?;

        self.transaction(|next| {
            require(!next.group_store.contains(gid)?, Error::Replay)?;

            let mut group = next
                .client()?
                .create_group_with_id(
                    gid.to_vec(),
                    Default::default(),
                    Default::default(),
                    None,
                )
                .map_err(|_| Error::Invalid)?;

            let summary = next.check_group(gid, &group)?;
            require(summary.epoch == 0, Error::Integrity)?;

            group.write_to_storage().map_err(|_| Error::Integrity)?;
            Ok(summary)
        })
    }

    fn finish_commit<C: MlsConfig>(
        &mut self,
        gid: &[u8],
        mut group: Group<C>,
        out: mls_rs::group::CommitOutput,
        add_reference: Option<String>,
    ) -> Result<MlsCommitBundle> {
        let expected_epoch = group.context().epoch;
        let wanted_epoch = next_epoch(expected_epoch)?;

        require(
            group.has_pending_commit()
                && out.welcome_messages.len() == usize::from(add_reference.is_some()),
            Error::Integrity,
        )?;

        let bytes = out.commit_message.to_bytes().map_err(|_| Error::Invalid)?;

        require(
            (32..=MAX_CONTROL_BYTES).contains(&bytes.len()),
            Error::Invalid,
        )?;

        check_message(&out.commit_message, gid, expected_epoch)?;

        let welcome_b64 = match (out.welcome_messages.first(), add_reference) {
            (Some(w), Some(reference)) => {
                let refs = w.welcome_key_package_references();

                require(
                    w.cipher_suite() == Some(MLS_CIPHERSUITE)
                        && refs.len() == 1
                        && encode(&refs[0][..]) == reference,
                    Error::Integrity,
                )?;

                let bytes = w.to_bytes().map_err(|_| Error::Invalid)?;
                require(
                    (64..=MAX_CONTROL_BYTES).contains(&bytes.len()),
                    Error::Invalid,
                )?;

                self.remember_package(reference)?;
                Some(encode(&bytes))
            }
            (None, None) => None,
            _ => return Err(Error::Integrity),
        };

        // Persist the native mls-rs pending commit, including handshake
        // ratchet advancement, while remaining at the old application epoch.
        group.write_to_storage().map_err(|_| Error::Integrity)?;

        // Preview the next state without writing the applied state.
        group.apply_pending_commit().map_err(|_| Error::Integrity)?;
        let preview = self.check_group(gid, &group)?;

        require(preview.epoch == wanted_epoch, Error::Integrity)?;

        let bundle = MlsCommitBundle {
            group_id_b64: encode(gid),
            expected_epoch,
            next_epoch: wanted_epoch,
            commit_b64: encode(&bytes),
            welcome_b64,
            next_tree_hash_hex: preview.tree_hash_hex,
        };

        require(
            self.pending_commits.insert(encode(gid), bundle.clone()).is_none(),
            Error::Replay,
        )?;

        // Detect a dependency configuration which omits pending snapshots.
        let persisted = self.load(gid, true)?;
        require(
            persisted.has_pending_commit()
                && persisted.context().epoch == expected_epoch,
            Error::Integrity,
        )?;

        Ok(bundle)
    }

    pub fn prepare_add_member(
        &mut self,
        gid: &[u8],
        package_b64: &str,
    ) -> Result<MlsCommitBundle> {
        valid_gid(gid)?;

        self.transaction(|next| {
            let msg = read_message(package_b64, MAX_PACKAGE_BYTES)?;
            let kp = msg.as_key_package().ok_or(Error::Invalid)?;
            let reference = package_reference(kp)?;
            let target = credential_id(kp.signing_identity())?;

            require(
                target.instance_id == next.identity.instance_id
                    && target.device_id != next.identity.device_id,
                Error::Untrusted,
            )?;

            require(!next.used_packages.contains(&reference), Error::Replay)?;

            let mut group = next.load(gid, false)?;

            require(
                extract_members(&group)?
                    .iter()
                    .all(|m| m.device_id != target.device_id),
                Error::Replay,
            )?;

            let out = group
                .commit_builder()
                .add_member(msg)
                .map_err(|_| Error::Invalid)?
                .build()
                .map_err(|_| Error::Invalid)?;

            next.finish_commit(gid, group, out, Some(reference))
        })
    }

    pub fn prepare_remove_member(
        &mut self,
        gid: &[u8],
        target: &MlsMemberIdentity,
    ) -> Result<MlsCommitBundle> {
        valid_gid(gid)?;
        target.validate()?;

        require(
            target.instance_id == self.identity.instance_id
                && target.device_id != self.identity.device_id,
            Error::Untrusted,
        )?;

        self.transaction(|next| {
            let mut group = next.load(gid, false)?;

            let index = group
                .roster()
                .members_iter()
                .find(|m| credential_id(&m.signing_identity).as_ref() == Ok(target))
                .ok_or(Error::Untrusted)?
                .index;

            let out = group
                .commit_builder()
                .remove_member(index)
                .map_err(|_| Error::Invalid)?
                .build()
                .map_err(|_| Error::Invalid)?;

            next.finish_commit(gid, group, out, None)
        })
    }

    pub fn prepare_self_update(&mut self, gid: &[u8]) -> Result<MlsCommitBundle> {
        valid_gid(gid)?;

        self.transaction(|next| {
            let mut group = next.load(gid, false)?;

            let out = group
                .commit_builder()
                .build()
                .map_err(|_| Error::Invalid)?;

            next.finish_commit(gid, group, out, None)
        })
    }

    pub(crate) fn pending_bundle(&self, gid: &[u8]) -> Result<&MlsCommitBundle> {
        valid_gid(gid)?;
        self.pending_commits
            .get(&encode(gid))
            .ok_or(Error::MissingKey)
    }

    pub fn confirm_pending_commit(&mut self, gid: &[u8]) -> Result<MlsGroupSummary> {
        valid_gid(gid)?;

        self.transaction(|next| {
            let bundle = next.pending_bundle(gid)?.clone();
            let mut group = next.load(gid, true)?;

            require(
                group.has_pending_commit()
                    && group.context().epoch == bundle.expected_epoch
                    && next_epoch(bundle.expected_epoch)? == bundle.next_epoch,
                Error::Integrity,
            )?;

            group.apply_pending_commit().map_err(|_| Error::Integrity)?;

            let summary = next.check_group(gid, &group)?;

            require(
                summary.epoch == bundle.next_epoch
                    && summary.tree_hash_hex == bundle.next_tree_hash_hex,
                Error::Integrity,
            )?;

            group.write_to_storage().map_err(|_| Error::Integrity)?;
            next.pending_commits.remove(&encode(gid));

            let persisted = next.load(gid, false)?;

            require(
                persisted.context().epoch == summary.epoch
                    && hex_bytes(&persisted.context().tree_hash) == summary.tree_hash_hex,
                Error::Integrity,
            )?;

            Ok(summary)
        })
    }

    pub fn discard_pending_commit(&mut self, gid: &[u8]) -> Result<()> {
        valid_gid(gid)?;

        self.transaction(|next| {
            let expected = next.pending_bundle(gid)?.expected_epoch;
            let mut group = next.load(gid, true)?;

            require(
                group.has_pending_commit() && group.context().epoch == expected,
                Error::Integrity,
            )?;

            group.clear_pending_commit();
            group.write_to_storage().map_err(|_| Error::Integrity)?;
            next.pending_commits.remove(&encode(gid));

            let persisted = next.load(gid, false)?;
            require(persisted.context().epoch == expected, Error::Integrity)?;

            Ok(())
        })
    }

    pub fn join_from_welcome(&mut self, welcome: &str) -> Result<MlsGroupSummary> {
        self.transaction(|next| {
            let msg = read_message(welcome, MAX_CONTROL_BYTES)?;
            let refs = msg.welcome_key_package_references();

            require(
                msg.cipher_suite() == Some(MLS_CIPHERSUITE) && refs.len() == 1,
                Error::Invalid,
            )?;

            let reference = refs[0].to_vec();
            let encoded_ref = encode(&reference);

            require(
                !next.used_packages.contains(&encoded_ref)
                    && next.kp_store
                        .get(&reference)
                        .map_err(|_| Error::Integrity)?
                        .is_some(),
                Error::Replay,
            )?;

            let (mut group, _) = next
                .client()?
                .join_group(None, &msg, None)
                .map_err(|_| Error::Integrity)?;

            let gid = group.group_id().to_vec();
            valid_gid(&gid)?;

            require(!next.group_store.contains(&gid)?, Error::Replay)?;

            let summary = next.check_group(&gid, &group)?;
            require(summary.epoch > 0, Error::Integrity)?;

            group.write_to_storage().map_err(|_| Error::Integrity)?;

            // Explicit and idempotent, even when mls-rs already deleted it.
            next.kp_store
                .delete(&reference)
                .map_err(|_| Error::Integrity)?;

            next.remember_package(encoded_ref)?;

            Ok(summary)
        })
    }

    pub(crate) fn process_commit_or_leave(
        &mut self,
        gid: &[u8],
        commit_b64: &str,
        expected_tree_hash: Option<&str>,
    ) -> Result<Option<MlsGroupSummary>> {
        use mls_rs::group::{CommitEffect, proposal::Proposal};

        valid_gid(gid)?;

        self.transaction(|next| {
            let mut group = next.load(gid, false)?;
            let prior = group.context().epoch;
            let wanted = next_epoch(prior)?;
            let msg = read_message(commit_b64, MAX_CONTROL_BYTES)?;

            check_message(&msg, gid, prior)?;

            let ReceivedMessage::Commit(commit) = group
                .process_incoming_message(msg)
                .map_err(|_| Error::Integrity)?
            else {
                return Err(Error::Invalid);
            };

            require(!commit.is_external, Error::Untrusted)?;

            match commit.effect {
                CommitEffect::Removed { .. } => {
                    next.group_store.delete_group(gid)?;
                    next.pending_commits.remove(&encode(gid));
                    Ok(None)
                }

                CommitEffect::NewEpoch(epoch) => {
                    require(
                        epoch.epoch == wanted && group.context().epoch == wanted,
                        Error::Integrity,
                    )?;

                    let mut adds = 0usize;

                    for proposal in &epoch.applied_proposals {
                        if let Proposal::Add(add) = &proposal.proposal {
                            adds += 1;
                            require(adds <= 1, Error::Invalid)?;
                            next.remember_package(package_reference(add.key_package())?)?;
                        }
                    }

                    let summary = next.check_group(gid, &group)?;

                    if let Some(expected) = expected_tree_hash {
                        require(
                            expected.eq_ignore_ascii_case(&summary.tree_hash_hex),
                            Error::Integrity,
                        )?;
                    }

                    group.write_to_storage().map_err(|_| Error::Integrity)?;

                    Ok(Some(summary))
                }

                _ => Err(Error::Invalid),
            }
        })
    }

    pub fn process_commit(
        &mut self,
        gid: &[u8],
        commit_b64: &str,
    ) -> Result<MlsGroupSummary> {
        self.process_commit_or_leave(gid, commit_b64, None)?
            .ok_or(Error::Untrusted)
    }

    pub fn encrypt_application(
        &mut self,
        gid: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<String> {
        valid_gid(gid)?;

        require(
            plaintext.len() <= MAX_APPLICATION_BYTES && aad.len() <= MAX_AAD_BYTES,
            Error::Invalid,
        )?;

        self.transaction(|next| {
            let mut group = next.load(gid, false)?;

            let msg = group
                .encrypt_application_message(plaintext, aad.to_vec())
                .map_err(|_| Error::Invalid)?;

            check_message(&msg, gid, group.context().epoch)?;

            let bytes = msg.to_bytes().map_err(|_| Error::Invalid)?;
            require(bytes.len() <= MAX_CIPHERTEXT_BYTES, Error::Invalid)?;

            let ciphertext = encode(&bytes);

            group.write_to_storage().map_err(|_| Error::Integrity)?;

            Ok(ciphertext)
        })
    }

    pub fn decrypt_application(
        &mut self,
        gid: &[u8],
        ciphertext_b64: &str,
    ) -> Result<MlsDecryptedMessage> {
        valid_gid(gid)?;

        self.transaction(|next| {
            let mut group = next.load(gid, false)?;
            let epoch = group.context().epoch;

            let msg = read_message(ciphertext_b64, MAX_CIPHERTEXT_BYTES)?;

            // Deliberate current-epoch-only delivery policy.
            check_message(&msg, gid, epoch)?;

            let ReceivedMessage::ApplicationMessage(app) = group
                .process_incoming_message(msg)
                .map_err(|_| Error::Integrity)?
            else {
                return Err(Error::Invalid);
            };

            require(
                group.context().epoch == epoch
                    && app.data().len() <= MAX_APPLICATION_BYTES
                    && app.authenticated_data.len() <= MAX_AAD_BYTES,
                Error::Integrity,
            )?;

            let member = group
                .member_at_index(app.sender_index)
                .ok_or(Error::Untrusted)?;

            let sender = credential_id(&member.signing_identity)?;

            require(
                sender.instance_id == next.identity.instance_id,
                Error::Untrusted,
            )?;

            let output = MlsDecryptedMessage {
                group_id_b64: encode(gid),
                epoch,
                sender,
                plaintext_b64: encode(app.data()),
                aad_b64: encode(&app.authenticated_data),
            };

            group.write_to_storage().map_err(|_| Error::Integrity)?;

            Ok(output)
        })
    }

    pub fn export_secret(
        &self,
        gid: &[u8],
        label_bytes: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        valid_gid(gid)?;

        require(
            (1..=255).contains(&label_bytes.len())
                && context.len() <= MAX_EXPORT_CONTEXT
                && (16..=64).contains(&len),
            Error::Invalid,
        )?;

        let group = self.load(gid, false)?;

        let secret = group
            .export_secret(label_bytes, context, len)
            .map_err(|_| Error::Invalid)?;

        Ok(Zeroizing::new(secret.to_vec()))
    }

    pub fn group_summary(&self, gid: &[u8]) -> Result<MlsGroupSummary> {
        let group = self.load(gid, true)?;
        self.check_group(gid, &group)
    }

    pub fn leave_local(&mut self, gid: &[u8]) -> Result<()> {
        valid_gid(gid)?;

        self.transaction(|next| {
            require(next.group_store.contains(gid)?, Error::MissingKey)?;

            next.pending_commits.remove(&encode(gid));
            next.group_store.delete_group(gid)?;

            // Retain spent KeyPackage references across leave/rejoin.
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_device_mls_lifecycle_forward_secrecy_pcs_and_conflict_recovery() {
        let gid = b"daydream-room-v1-test-group";
        let mut alice_pc = MlsDevice::generate("hotel-1", "alice", "alice-pc").unwrap();
        let mut alice_phone = MlsDevice::generate("hotel-1", "alice", "alice-phone").unwrap();
        let mut bob_phone = MlsDevice::generate("hotel-1", "bob", "bob-phone").unwrap();
        let mut alice_tablet = MlsDevice::generate("hotel-1", "alice", "alice-tablet").unwrap();

        // 1. Alice PC creates group at epoch 0
        let g0 = alice_pc.create_group(gid).unwrap();
        assert_eq!(g0.epoch, 0);
        assert_eq!(g0.members.len(), 1);

        // 2. Add Alice Phone (epoch 0 -> 1)
        let kp_ap = alice_phone.generate_key_package().unwrap();
        let c1 = alice_pc.prepare_add_member(gid, &kp_ap.package_b64).unwrap();
        assert_eq!(c1.expected_epoch, 0);
        assert_eq!(c1.next_epoch, 1);
        let g1 = alice_pc.confirm_pending_commit(gid).unwrap();
        let g1_ap = alice_phone
            .join_from_welcome(c1.welcome_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(g1.epoch, 1);
        assert_eq!(g1.tree_hash_hex, g1_ap.tree_hash_hex);

        // 3. Add Bob Phone (epoch 1 -> 2)
        let kp_bp = bob_phone.generate_key_package().unwrap();
        let c2 = alice_pc.prepare_add_member(gid, &kp_bp.package_b64).unwrap();
        let g2 = alice_pc.confirm_pending_commit(gid).unwrap();
        let g2_ap = alice_phone.process_commit(gid, &c2.commit_b64).unwrap();
        let g2_bp = bob_phone
            .join_from_welcome(c2.welcome_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(g2.epoch, 2);
        assert_eq!(g2.tree_hash_hex, g2_ap.tree_hash_hex);
        assert_eq!(g2.tree_hash_hex, g2_bp.tree_hash_hex);
        assert_eq!(g2.members.len(), 3);

        // 4. Encrypted application message at epoch 2
        let ct_e2 = alice_pc
            .encrypt_application(gid, b"secret-epoch-2", b"room:1:msg:1")
            .unwrap();
        let dec_ap = alice_phone.decrypt_application(gid, &ct_e2).unwrap();
        let dec_bp = bob_phone.decrypt_application(gid, &ct_e2).unwrap();
        assert_eq!(STANDARD.decode(&dec_ap.plaintext_b64).unwrap(), b"secret-epoch-2");
        assert_eq!(STANDARD.decode(&dec_bp.plaintext_b64).unwrap(), b"secret-epoch-2");
        assert_eq!(dec_bp.sender.device_id, "alice-pc");
        assert_eq!(STANDARD.decode(&dec_bp.aad_b64).unwrap(), b"room:1:msg:1");

        // 5. Simulate concurrent Commit conflict at epoch 2:
        //    Bob proposes self-update AND Alice PC proposes adding Alice Tablet simultaneously.
        let kp_at = alice_tablet.generate_key_package().unwrap();
        let bob_winner = bob_phone.prepare_self_update(gid).unwrap();
        let _alice_loser = alice_pc.prepare_add_member(gid, &kp_at.package_b64).unwrap();
        // Delivery Service accepts Bob at epoch 2 -> 3, rejects Alice with 409!
        let g3_bp = bob_phone.confirm_pending_commit(gid).unwrap();
        alice_pc.discard_pending_commit(gid).unwrap();
        let g3_pc = alice_pc.process_commit(gid, &bob_winner.commit_b64).unwrap();
        let g3_ap = alice_phone.process_commit(gid, &bob_winner.commit_b64).unwrap();
        assert_eq!(g3_bp.epoch, 3);
        assert_eq!(g3_pc.tree_hash_hex, g3_bp.tree_hash_hex);
        assert_eq!(g3_ap.tree_hash_hex, g3_bp.tree_hash_hex);

        // 6. Now Alice retries adding Alice Tablet at epoch 3 -> 4 (S1.9 forward secrecy check)
        assert!(alice_pc.prepare_add_member(gid, &kp_at.package_b64).is_err());
        let fresh_kp_at = alice_tablet.generate_key_package().unwrap();
        let c4 = alice_pc.prepare_add_member(gid, &fresh_kp_at.package_b64).unwrap();
        assert_eq!(c4.expected_epoch, 3);
        let g4 = alice_pc.confirm_pending_commit(gid).unwrap();
        alice_phone.process_commit(gid, &c4.commit_b64).unwrap();
        bob_phone.process_commit(gid, &c4.commit_b64).unwrap();
        let g4_at = alice_tablet
            .join_from_welcome(c4.welcome_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(g4.epoch, 4);
        assert_eq!(g4_at.tree_hash_hex, g4.tree_hash_hex);
        // Alice Tablet CANNOT decrypt epoch 2 message!
        assert!(alice_tablet.decrypt_application(gid, &ct_e2).is_err());

        // 7. Remove Alice Phone (epoch 4 -> 5): Post-Compromise / removal secrecy
        let ap_id = alice_phone.identity().clone();
        let c5 = alice_pc.prepare_remove_member(gid, &ap_id).unwrap();
        let g5 = alice_pc.confirm_pending_commit(gid).unwrap();
        bob_phone.process_commit(gid, &c5.commit_b64).unwrap();
        alice_tablet.process_commit(gid, &c5.commit_b64).unwrap();
        assert_eq!(g5.epoch, 5);
        assert_eq!(g5.members.len(), 3);

        let ct_e5 = bob_phone
            .encrypt_application(gid, b"post-removal-secret", b"room:1:msg:2")
            .unwrap();
        let dec_at = alice_tablet.decrypt_application(gid, &ct_e5).unwrap();
        assert_eq!(STANDARD.decode(&dec_at.plaintext_b64).unwrap(), b"post-removal-secret");
        // Removed Alice Phone CANNOT decrypt epoch 5 message!
        assert!(alice_phone.decrypt_application(gid, &ct_e5).is_err());

        // 8. Export secret agreement across remaining members + snapshot persistence roundtrip
        let exp_pc = alice_pc.export_secret(gid, b"ddh-history", b"epoch-5", 32).unwrap();
        let exp_bp = bob_phone.export_secret(gid, b"ddh-history", b"epoch-5", 32).unwrap();
        assert_eq!(exp_pc, exp_bp);

        let snap = alice_tablet.export_snapshot().unwrap();
        let mut restored = MlsDevice::import_snapshot(&snap).unwrap();
        let ct_e5_b = alice_pc
            .encrypt_application(gid, b"after-restart", b"room:1:msg:3")
            .unwrap();
        let dec_restored = restored.decrypt_application(gid, &ct_e5_b).unwrap();
        assert_eq!(
            STANDARD.decode(&dec_restored.plaintext_b64).unwrap(),
            b"after-restart"
        );
    }

    #[test]
    fn pending_commit_survives_restart_without_rolling_back_another_group() {
        let mut a = MlsDevice::generate("hotel", "alice", "pc").unwrap();
        let mut b = MlsDevice::generate("hotel", "bob", "phone").unwrap();

        a.create_group(b"one").unwrap();
        a.create_group(b"two").unwrap();

        let kp = b.generate_key_package().unwrap();
        let add = a.prepare_add_member(b"one", &kp.package_b64).unwrap();

        a.prepare_self_update(b"two").unwrap();
        a.confirm_pending_commit(b"two").unwrap();

        let snapshot = a.export_snapshot().unwrap();
        let mut resumed = MlsDevice::import_snapshot(&snapshot).unwrap();

        assert_eq!(resumed.group_summary(b"one").unwrap().epoch, 0);
        assert_eq!(resumed.group_summary(b"two").unwrap().epoch, 1);

        assert!(resumed.encrypt_application(b"one", b"x", b"").is_err());

        resumed.confirm_pending_commit(b"one").unwrap();

        assert_eq!(resumed.group_summary(b"two").unwrap().epoch, 1);
        assert!(resumed.confirm_pending_commit(b"one").is_err());

        b.join_from_welcome(add.welcome_b64.as_deref().unwrap()).unwrap();

        assert!(b.join_from_welcome(add.welcome_b64.as_deref().unwrap()).is_err());
    }

    #[test]
    fn invalid_snapshots_and_group_ids_fail_closed() {
        let mut a = MlsDevice::generate("hotel", "alice", "pc").unwrap();

        assert!(a.create_group(b"").is_err());
        assert!(a.create_group(&[1; 129]).is_err());
        assert!(MlsDevice::import_snapshot("{").is_err());
        assert!(MlsDevice::import_snapshot(&"x".repeat(MAX_SNAPSHOT_BYTES + 1)).is_err());

        let snapshot = a.export_snapshot().unwrap();

        for (field, value) in [
            ("ciphersuite", serde_json::json!(2)),
            ("signingSecretB64", serde_json::json!("!!!")),
            ("signingPublicB64", serde_json::json!("AA==")),
            ("format", serde_json::json!("wrong")),
        ] {
            let mut parsed: serde_json::Value = serde_json::from_str(&snapshot).unwrap();
            parsed[field] = value;
            assert!(MlsDevice::import_snapshot(&parsed.to_string()).is_err());
        }
    }

    #[test]
    fn failed_confirmation_preserves_live_and_pending_state() {
        let mut a = MlsDevice::generate("hotel", "alice", "pc").unwrap();

        a.create_group(b"group").unwrap();
        a.prepare_self_update(b"group").unwrap();

        let key = encode(b"group");
        let original = a.pending_commits.get(&key).unwrap().clone();

        a.pending_commits.get_mut(&key).unwrap().next_tree_hash_hex = "00".repeat(32);

        assert!(a.confirm_pending_commit(b"group").is_err());
        assert_eq!(a.group_summary(b"group").unwrap().epoch, 0);
        assert!(a.pending_commits.contains_key(&key));

        a.pending_commits.insert(key, original);
        assert_eq!(a.confirm_pending_commit(b"group").unwrap().epoch, 1);
    }

    #[test]
    fn wrong_group_replay_and_removed_sender_are_rejected() {
        let mut a = MlsDevice::generate("hotel", "alice", "pc").unwrap();
        let mut b = MlsDevice::generate("hotel", "bob", "phone").unwrap();

        a.create_group(b"one").unwrap();
        a.create_group(b"two").unwrap();

        let kp = b.generate_key_package().unwrap();
        let add = a.prepare_add_member(b"one", &kp.package_b64).unwrap();
        a.confirm_pending_commit(b"one").unwrap();
        b.join_from_welcome(add.welcome_b64.as_deref().unwrap()).unwrap();

        let ct = b.encrypt_application(b"one", b"hello", b"aad").unwrap();

        assert!(a.decrypt_application(b"two", &ct).is_err());
        assert!(a.decrypt_application(b"one", "!!!").is_err());
        assert!(a.decrypt_application(b"one", &ct).is_ok());
        assert!(a.decrypt_application(b"one", &ct).is_err());

        let stale = b.encrypt_application(b"one", b"old", b"").unwrap();
        let remove = a.prepare_remove_member(b"one", b.identity()).unwrap();

        a.confirm_pending_commit(b"one").unwrap();

        assert!(a.decrypt_application(b"one", &stale).is_err());

        assert!(
            b.process_commit_or_leave(b"one", &remove.commit_b64, None)
                .unwrap()
                .is_none()
        );

        assert!(b.group_summary(b"one").is_err());
        assert!(b.encrypt_application(b"one", b"removed", b"").is_err());
    }

    #[test]
    fn key_package_pruning_prevents_cap_exhaustion_and_prior_epochs_are_not_retained() {
        let mut device = MlsDevice::generate("hotel", "alice", "pc").unwrap();
        // Fill the KeyPackage store to MAX_PACKAGES with expired entries.
        {
            let mut map = locked(&device.kp_store.inner).unwrap();
            for i in 0..MAX_PACKAGES {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                map.insert(
                    id.to_vec(),
                    KeyPackageData::new(vec![1; 16], vec![2; 32].into(), vec![3; 32].into(), 1),
                );
            }
            assert_eq!(map.len(), MAX_PACKAGES);
        }
        // 1025th generation prunes expired entries and succeeds.
        let fresh = device.generate_key_package().unwrap();
        assert_eq!(fresh.ciphersuite, MLS_CIPHERSUITE_ID);
        assert_eq!(locked(&device.kp_store.inner).unwrap().len(), 1);

        // Fill to MAX_PACKAGES with non-expired entries, then batch-generate 16:
        // oldest unused entries are evicted cleanly so cap is never wedged.
        let far_future = MlsTime::now().seconds_since_epoch().saturating_add(86_400);
        {
            let mut map = locked(&device.kp_store.inner).unwrap();
            for i in 0..(MAX_PACKAGES - 1) {
                let mut id = [0xAAu8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                map.insert(
                    id.to_vec(),
                    KeyPackageData::new(
                        vec![1; 16],
                        vec![2; 32].into(),
                        vec![3; 32].into(),
                        far_future + i as u64,
                    ),
                );
            }
            assert_eq!(map.len(), MAX_PACKAGES);
        }
        let batch = device.generate_key_packages(16).unwrap();
        assert_eq!(batch.len(), 16);
        assert_eq!(locked(&device.kp_store.inner).unwrap().len(), MAX_PACKAGES);

        // Advance 5 epochs and verify snapshot retains 0 prior-epoch secrets.
        let mut alice = MlsDevice::generate("hotel", "alice", "pc-epochs").unwrap();
        alice.create_group(b"epoch-test").unwrap();
        for expected in 1..=5 {
            alice.prepare_self_update(b"epoch-test").unwrap();
            let summary = alice.confirm_pending_commit(b"epoch-test").unwrap();
            assert_eq!(summary.epoch, expected);
        }
        let snap_str = alice.export_snapshot().unwrap();
        let snap: serde_json::Value = serde_json::from_str(&snap_str).unwrap();
        let group_entry = &snap["groups"][encode(b"epoch-test")];
        assert_eq!(group_entry["epochs"].as_array().unwrap().len(), 0);
        // Restoring from zero-prior-epoch snapshot still works cleanly.
        let restored = MlsDevice::import_snapshot(&snap_str).unwrap();
        assert_eq!(restored.group_summary(b"epoch-test").unwrap().epoch, 5);

        // Legacy pre-0.5.1 vault snapshot with 1..=8 retained prior epochs restores cleanly
        // and strips all prior epochs on re-export; >8 epochs is still rejected.
        let mut legacy_snap: serde_json::Value = serde_json::from_str(&snap_str).unwrap();
        let gid_key = encode(b"epoch-test");
        legacy_snap["groups"][&gid_key]["epochs"] = serde_json::json!([
            { "id": 3, "data_b64": encode(b"legacy-epoch-3") },
            { "id": 4, "data_b64": encode(b"legacy-epoch-4") }
        ]);
        let upgraded = MlsDevice::import_snapshot(&legacy_snap.to_string()).unwrap();
        assert_eq!(upgraded.group_summary(b"epoch-test").unwrap().epoch, 5);
        let upgraded_snap: serde_json::Value =
            serde_json::from_str(&upgraded.export_snapshot().unwrap()).unwrap();
        assert_eq!(
            upgraded_snap["groups"][&gid_key]["epochs"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        let mut too_many_epochs = legacy_snap.clone();
        too_many_epochs["groups"][&gid_key]["epochs"] = serde_json::Value::Array(
            (0..9u64)
                .map(|id| serde_json::json!({ "id": id, "data_b64": encode(b"legacy") }))
                .collect(),
        );
        assert!(MlsDevice::import_snapshot(&too_many_epochs.to_string()).is_err());
    }
}
