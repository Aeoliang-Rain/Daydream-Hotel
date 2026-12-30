//! Only the device backend loads this module. The SDK transports references, never the vault.
use super::*;
use super::mls::{MlsDevice, MlsMemberIdentity, MAX_SNAPSHOT_BYTES};
use super::password_wrap::{
    PasswordSealedPayload, PasswordWrapScope, PasswordWrappedKey,
    open_payload_with_password, seal_payload_with_password,
    unwrap_key_with_password, wrap_key_with_password,
};
use super::sync_cipher::{SyncCiphertext, SyncItemScope, SyncObjectKey};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::*;

#[path = "mail.rs"]
mod mail;
const DOMAIN: &[u8] = b"daydream-device-store-v1\0";
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MLS_TAG: &[u8; 8] = b"DDMLS001";
const MLS_HEADER: usize = MLS_TAG.len() + 4;
const MAX_RECORD: usize = MAX_BYTES + MLS_HEADER + MAX_SNAPSHOT_BYTES + 28;

fn parse<T: DeserializeOwned>(s: &str) -> Result<T> {
    require(s.len() <= 65536, Error::Invalid)?;
    serde_json::from_str(s).map_err(|_| Error::Invalid)
}
fn wire(v: &impl Serialize) -> Result<String> {
    serde_json::to_string(v).map_err(|_| Error::Invalid)
}
impl From<Error> for JsValue {
    fn from(e: Error) -> Self {
        JsValue::from_str(match e {
            Error::Invalid => "INVALID_RECORD",
            Error::OutboxFull => "OUTBOX_FULL",
            Error::ResourceLimit => "RECOVERY_RESOURCE_LIMIT",
            Error::Random => "RANDOM_UNAVAILABLE",
            Error::Untrusted => "UNTRUSTED_DEVICE",
            Error::Expired => "EXPIRED",
            Error::MissingKey => "MISSING_KEY",
            Error::Replay => "REPLAY",
            Error::Integrity => "INTEGRITY",
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    action: String,
    signer: String,
    target: Device,
    nonce: String,
    revision: String,
    expires: i64,
}
#[wasm_bindgen]
pub struct DeviceVault {
    pub(super) identity: Identity,
    mls: MlsDevice,
    mail: mail::Mail,
}

#[wasm_bindgen]
impl DeviceVault {
    #[wasm_bindgen(constructor)]
    pub fn new(instance: &str, user: &str, device: &str) -> Result<DeviceVault> {
        Self::init(Identity::generate(instance, user, device)?)
    }
    #[wasm_bindgen(js_name=publicIdentity)]
    pub fn public_identity(&self) -> Result<String> {
        wire(&self.identity.device)
    }

    // No arbitrary signing API. Reconstruct the fixed hotel trust statement here,
    // binding the exact target and action reviewed by the host.
    pub fn attest(&self, challenge: &str, action: &str, target: &str, now: i64) -> Result<String> {
        let proof: Challenge = parse(challenge)?;
        let approved: Device = parse(target)?;
        let owner = &self.identity.device;
        approved.active()?;
        require(
            proof.action == action
                && proof.signer == owner.device_id
                && proof.target == approved
                && approved.instance_id == owner.instance_id
                && approved.user_id == owner.user_id
                && proof.expires >= now
                && proof.expires <= now.saturating_add(125)
                && label(&proof.nonce)
                && label(&proof.revision),
            Error::Untrusted,
        )?;
        require(
            match action {
                "enroll" | "requestRecovery" => approved == *owner,
                "approve" => approved.device_id != owner.device_id,
                "revoke" => true,
                _ => false,
            },
            Error::Untrusted,
        )?;
        Ok(self
            .identity
            .sign(&input(b"daydream-chat-trust-v1\0", &proof)?))
    }
    pub fn permit(&self, challenge: &str, approved: &str, now: i64) -> Result<String> {
        let proof: Consent = parse(challenge)?;
        proof.sign(&self.identity, &parse::<consent::Scope>(approved)?, now)
    }
    // Store only locally under a separate device wrapping key. The host commits
    // each vault and its outbox together before it releases any ciphertext.
    pub fn protect(&self, mut wrapping: Vec<u8>) -> Result<Vec<u8>> {
        let cipher = storage_cipher(&mut wrapping)?;
        let snapshot = self.mls.export_snapshot()?;
        require(
            !snapshot.is_empty() && snapshot.len() <= MAX_SNAPSHOT_BYTES,
            Error::Invalid,
        )?;
        let base_len = self.length()?;
        let total = base_len
            .checked_add(MLS_HEADER)
            .and_then(|n| n.checked_add(snapshot.len()))
            .ok_or(Error::Invalid)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(total));
        buf.extend_from_slice(self.identity.sign.as_ref());
        buf.extend_from_slice(self.identity.dh.as_ref());
        self.mail.store(&mut buf);
        require(buf.len() <= MAX_BYTES, Error::Invalid)?;
        buf.extend_from_slice(MLS_TAG);
        buf.extend_from_slice(
            &u32::try_from(snapshot.len())
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
        buf.extend_from_slice(snapshot.as_bytes());
        require(buf.len() <= MAX_RECORD - 28, Error::Invalid)?;
        let nonce = *random::<12>()?;
        let mut out = nonce.to_vec();
        out.extend(
            cipher
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &buf,
                        aad: &input(DOMAIN, &self.identity.device)?,
                    },
                )
                .map_err(|_| Error::Integrity)?,
        );
        Ok(out)
    }
    pub fn resume(
        public_identity: &str,
        mut wrapping: Vec<u8>,
        record: &[u8],
    ) -> Result<DeviceVault> {
        let cipher = storage_cipher(&mut wrapping)?;
        let expected: Device = parse(public_identity)?;
        expected.active()?;
        require(
            (28..=MAX_RECORD).contains(&record.len()),
            Error::Invalid,
        )?;
        let (nonce, sealed) = record.split_at(12);
        let iv: [u8; 12] = nonce.try_into().map_err(|_| Error::Invalid)?;
        let bytes = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(iv),
                    Payload {
                        msg: sealed,
                        aad: &input(DOMAIN, &expected)?,
                    },
                )
                .map_err(|_| Error::Integrity)?,
        );
        let mut r = Reader(&bytes);
        let identity = Identity::build(
            &expected.instance_id,
            &expected.user_id,
            &expected.device_id,
            r.key()?,
            r.key()?,
        )?;
        require(expected == identity.device, Error::Integrity)?;
        let mut vault = Self::init(identity)?;
        vault.mail = mail::Mail::load(&mut r)?;
        let base_len = bytes.len().checked_sub(r.0.len()).ok_or(Error::Invalid)?;
        require(base_len <= MAX_BYTES, Error::Invalid)?;
        require(r.take::<8>()? == *MLS_TAG, Error::Invalid)?;
        let len = usize::try_from(r.num()?).map_err(|_| Error::Invalid)?;
        require(
            (1..=MAX_SNAPSHOT_BYTES).contains(&len) && r.0.len() == len,
            Error::Invalid,
        )?;
        let snapshot = std::str::from_utf8(r.0).map_err(|_| Error::Invalid)?;
        let mls = MlsDevice::import_snapshot(snapshot)?;
        let owner = &vault.identity.device;
        let identity = mls.identity();
        require(
            identity.instance_id == owner.instance_id
                && identity.user_id == owner.user_id
                && identity.device_id == owner.device_id,
            Error::Integrity,
        )?;
        vault.mls = mls;
        Ok(vault)
    }
}
impl DeviceVault {
    fn init(identity: Identity) -> Result<Self> {
        let owner = &identity.device;
        let mls = MlsDevice::generate(
            &owner.instance_id,
            &owner.user_id,
            &owner.device_id,
        )?;
        Ok(Self {
            identity,
            mls,
            mail: mail::Mail::default(),
        })
    }
    fn length(&self) -> Result<usize> {
        let n = 64 + self.mail.size();
        require(n <= MAX_BYTES, Error::Invalid)?;
        Ok(n)
    }
}
fn storage_cipher(wrapping: &mut [u8]) -> Result<Aes256Gcm> {
    let key = Aes256Gcm::new_from_slice(wrapping);
    wrapping.zeroize();
    key.map_err(|_| Error::Invalid)
}
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (data, rest) = self.0.split_first_chunk::<N>().ok_or(Error::Invalid)?;
        self.0 = rest;
        Ok(*data)
    }
    fn num(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take()?))
    }
    fn key(&mut self) -> Result<Key> {
        Ok(Zeroizing::new(self.take()?))
    }
}

fn mls_gid(encoded: &str) -> Result<Vec<u8>> {
    require(!encoded.is_empty() && encoded.len() <= 172, Error::Invalid)?;

    let gid = STANDARD.decode(encoded).map_err(|_| Error::Invalid)?;

    require(
        !gid.is_empty() && gid.len() <= 128 && encode(&gid) == encoded,
        Error::Invalid,
    )?;

    Ok(gid)
}

impl DeviceVault {
    fn password_scope(&self, scope: &str) -> Result<PasswordWrapScope> {
        let scope: PasswordWrapScope = parse(scope)?;
        let owner = &self.identity.device;

        require(
            scope.instance_id == owner.instance_id
                && scope.user_id == owner.user_id,
            Error::Untrusted,
        )?;

        Ok(scope)
    }

    fn join_scoped(
        &mut self,
        welcome: &str,
        group_id: &str,
        epoch: u64,
        dream: &str,
        managed: bool,
    ) -> Result<String> {
        let gid = mls_gid(group_id)?;
        let summary = self.mls.join_from_welcome_inner(
            welcome,
            Some((&gid, epoch)),
            Some((dream, managed)),
        )?;
        // The membership transaction has committed. Cached deliveries and
        // pending sends from an earlier membership cannot cross this boundary.
        self.mail.forget_group(group_id);
        wire(&summary)
    }

    fn check_pending_output(
        &self,
        gid: &[u8],
        commit_b64: &str,
    ) -> Result<()> {
        require(
            self.mls.pending_bundle(gid)?.commit_b64 == commit_b64,
            Error::Replay,
        )
    }
}

#[wasm_bindgen]
impl DeviceVault {
    #[wasm_bindgen(js_name = mlsGenerateKeyPackage)]
    pub fn mls_generate_key_package(&mut self) -> Result<String> {
        wire(&self.mls.generate_key_package()?)
    }

    #[wasm_bindgen(js_name = mlsGenerateKeyPackages)]
    pub fn mls_generate_key_packages(&mut self, count: u32) -> Result<String> {
        let count = usize::try_from(count).map_err(|_| Error::Invalid)?;
        require((1..=64).contains(&count), Error::Invalid)?;
        let packages = self.mls.generate_key_packages(count)?;
        wire(&serde_json::json!({ "packages": packages }))
    }

    #[wasm_bindgen(js_name = mlsRequireDream)]
    pub fn mls_require_dream(&self, gid: &str, dream: &str) -> Result<()> {
        self.mls.require_dream(&mls_gid(gid)?, dream)
    }

    #[wasm_bindgen(js_name = mlsRequireMode)]
    pub fn mls_require_mode(&self, gid: &str, managed: bool) -> Result<()> {
        self.mls.require_mode(&mls_gid(gid)?, managed)
    }

    #[wasm_bindgen(js_name = mlsCreateRoom)]
    pub fn mls_create_room(&mut self, gid: &str, dream: &str) -> Result<String> {
        wire(&self.mls.create_scoped(&mls_gid(gid)?, Some((dream, true)))?)
    }

    #[wasm_bindgen(js_name = mlsJoinRoom)]
    pub fn mls_join_room(
        &mut self,
        welcome: &str,
        gid: &str,
        epoch: u64,
        dream: &str,
    ) -> Result<String> {
        self.join_scoped(welcome, gid, epoch, dream, true)
    }

    #[wasm_bindgen(js_name = mlsCreateScoped)]
    pub fn mls_create_scoped(&mut self, gid: &str, dream: &str) -> Result<String> {
        wire(&self.mls.create_scoped(&mls_gid(gid)?, Some((dream, false)))?)
    }

    #[wasm_bindgen(js_name = mlsJoinScoped)]
    pub fn mls_join_scoped(
        &mut self,
        welcome: &str,
        gid: &str,
        epoch: u64,
        dream: &str,
    ) -> Result<String> {
        self.join_scoped(welcome, gid, epoch, dream, false)
    }

    #[wasm_bindgen(js_name = mlsCreateGroup)]
    pub fn mls_create_group(&mut self, group_id_b64: &str) -> Result<String> {
        wire(&self.mls.create_group(&mls_gid(group_id_b64)?)?)
    }

    #[wasm_bindgen(js_name = mlsPrepareAddMember)]
    pub fn mls_prepare_add_member(
        &mut self,
        group_id_b64: &str,
        package_b64: &str,
    ) -> Result<String> {
        wire(&self.mls.prepare_add_member(
            &mls_gid(group_id_b64)?,
            package_b64,
        )?)
    }

    #[wasm_bindgen(js_name = mlsPrepareRemoveMember)]
    pub fn mls_prepare_remove_member(
        &mut self,
        group_id_b64: &str,
        target: &str,
    ) -> Result<String> {
        let target: MlsMemberIdentity = parse(target)?;
        wire(&self.mls.prepare_remove_member(
            &mls_gid(group_id_b64)?,
            &target,
        )?)
    }

    #[wasm_bindgen(js_name = mlsPrepareSelfUpdate)]
    pub fn mls_prepare_self_update(
        &mut self,
        group_id_b64: &str,
    ) -> Result<String> {
        wire(&self.mls.prepare_self_update(&mls_gid(group_id_b64)?)?)
    }

    #[wasm_bindgen(js_name = mlsPendingMembership)]
    pub fn mls_pending_membership(
        &self,
        group_id_b64: &str,
        epoch: u64,
        tree_hash: &str,
    ) -> Result<String> {
        wire(&self.mls.pending_membership(&mls_gid(group_id_b64)?, epoch, tree_hash)?)
    }

    #[wasm_bindgen(js_name = mlsConfirmPendingCommit)]
    pub fn mls_confirm_pending_commit(
        &mut self,
        group_id_b64: &str,
        commit_b64: &str,
        accepted_epoch: u64,
        tree_hash: &str,
    ) -> Result<String> {
        let gid = mls_gid(group_id_b64)?;
        self.check_pending_output(&gid, commit_b64)?;

        let pending = self.mls.pending_bundle(&gid)?;

        require(
            pending.next_epoch == accepted_epoch
                && pending.next_tree_hash_hex.eq_ignore_ascii_case(tree_hash),
            Error::Integrity,
        )?;

        wire(&self.mls.confirm_pending_commit(&gid)?)
    }

    #[wasm_bindgen(js_name = mlsDiscardPendingCommit)]
    pub fn mls_discard_pending_commit(
        &mut self,
        group_id_b64: &str,
        commit_b64: &str,
    ) -> Result<()> {
        let gid = mls_gid(group_id_b64)?;
        self.check_pending_output(&gid, commit_b64)?;
        self.mls.discard_pending_commit(&gid)
    }

    #[wasm_bindgen(js_name = mlsJoinFromWelcome)]
    pub fn mls_join_from_welcome(
        &mut self,
        welcome_b64: &str,
        expected_group_id_b64: &str,
        expected_epoch: u64,
    ) -> Result<String> {
        let gid = mls_gid(expected_group_id_b64)?;
        let summary = self
            .mls
            .join_from_welcome_expected(welcome_b64, &gid, expected_epoch)?;
        wire(&summary)
    }

    #[wasm_bindgen(js_name = mlsProcessCommit)]
    pub fn mls_process_commit(
        &mut self,
        group_id_b64: &str,
        commit_b64: &str,
        tree_hash: &str,
    ) -> Result<String> {
        require(
            tree_hash.len() == 64
                && tree_hash.bytes().all(|b| b.is_ascii_hexdigit()),
            Error::Invalid,
        )?;

        let gid = mls_gid(group_id_b64)?;
        if let Ok(bundle) = self.mls.pending_bundle(&gid)
            && bundle.commit_b64 == commit_b64
        {
            // A lost submit response may be followed by the identical commit
            // in the authenticated catch-up page after restarting the device.
            return self.mls_confirm_pending_commit(
                group_id_b64, commit_b64, bundle.next_epoch, tree_hash,
            );
        }
        let group = self.mls.process_commit_or_leave(
            &gid,
            commit_b64,
            Some(tree_hash),
        )?;
        if group.is_none() {
            self.mail.forget_group(group_id_b64);
        }
        wire(&group)
    }

    #[wasm_bindgen(js_name = mlsEncryptApplication)]
    pub fn mls_encrypt_application(
        &mut self,
        group_id_b64: &str,
        plaintext: Vec<u8>,
        aad: &[u8],
    ) -> Result<String> {
        let plaintext = Zeroizing::new(plaintext);

        self.mls.encrypt_application(
            &mls_gid(group_id_b64)?,
            &plaintext,
            aad,
        )
    }

    #[wasm_bindgen(js_name = mlsDecryptApplication)]
    pub fn mls_decrypt_application(
        &mut self,
        group_id_b64: &str,
        ciphertext_b64: &str,
    ) -> Result<String> {
        let mut message = self.mls.decrypt_application(
            &mls_gid(group_id_b64)?,
            ciphertext_b64,
        )?;

        let result = wire(&message);
        message.plaintext_b64.zeroize();
        result
    }

    #[wasm_bindgen(js_name = mlsExportSecret)]
    pub fn mls_export_secret(
        &self,
        group_id_b64: &str,
        label_bytes: &[u8],
        context: &[u8],
        len: u32,
    ) -> Result<Vec<u8>> {
        require((16..=64).contains(&len), Error::Invalid)?;

        let secret = self.mls.export_secret(
            &mls_gid(group_id_b64)?,
            label_bytes,
            context,
            len as usize,
        )?;

        // Only the requested exporter result crosses the trusted Worker ABI.
        Ok(secret.to_vec())
    }

    #[wasm_bindgen(js_name = mlsGroupSummary)]
    pub fn mls_group_summary(&self, group_id_b64: &str) -> Result<String> {
        wire(&self.mls.group_summary(&mls_gid(group_id_b64)?)?)
    }

    #[wasm_bindgen(js_name = mlsLeaveLocal)]
    pub fn mls_leave_local(&mut self, group_id_b64: &str) -> Result<()> {
        self.mls.leave_local(&mls_gid(group_id_b64)?)?;
        self.mail.forget_group(group_id_b64);
        Ok(())
    }

    #[wasm_bindgen(js_name = passwordWrapKey)]
    pub fn password_wrap_key(
        &self,
        password: Vec<u8>,
        data_key: Vec<u8>,
        scope: &str,
    ) -> Result<String> {
        let password = Zeroizing::new(password);
        let data_key = Zeroizing::new(data_key);

        require(
            !password.is_empty() && password.len() <= 1024 && data_key.len() == 32,
            Error::Invalid,
        )?;

        let key: &[u8; 32] = data_key.as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?;

        wire(&wrap_key_with_password(
            &password,
            key,
            self.password_scope(scope)?,
        )?)
    }

    #[wasm_bindgen(js_name = passwordUnwrapKey)]
    pub fn password_unwrap_key(
        &self,
        password: Vec<u8>,
        wrapped: &str,
        scope: &str,
    ) -> Result<Vec<u8>> {
        let password = Zeroizing::new(password);

        require(
            !password.is_empty() && password.len() <= 1024,
            Error::Invalid,
        )?;

        let wrapped: PasswordWrappedKey = parse(wrapped)?;
        let scope = self.password_scope(scope)?;

        let key = unwrap_key_with_password(&password, &wrapped, &scope)?;

        Ok(key.to_vec())
    }

    #[wasm_bindgen(js_name = passwordSealPayload)]
    pub fn password_seal_payload(
        &self,
        password: Vec<u8>,
        scope: &str,
        plaintext: Vec<u8>,
    ) -> Result<String> {
        let password = Zeroizing::new(password);
        let plaintext = Zeroizing::new(plaintext);
        require(
            !password.is_empty() && password.len() <= 1024 && plaintext.len() <= 1_048_576,
            Error::Invalid,
        )?;
        wire(&seal_payload_with_password(
            &password,
            self.password_scope(scope)?,
            &plaintext,
        )?)
    }

    #[wasm_bindgen(js_name = passwordOpenPayload)]
    pub fn password_open_payload(
        &self,
        password: Vec<u8>,
        sealed: &str,
        scope: &str,
    ) -> Result<Vec<u8>> {
        let password = Zeroizing::new(password);
        require(
            !password.is_empty() && password.len() <= 1024 && sealed.len() <= 2_097_152,
            Error::Invalid,
        )?;
        let sealed: PasswordSealedPayload =
            serde_json::from_str(sealed).map_err(|_| Error::Invalid)?;
        let scope = self.password_scope(scope)?;
        let plain = open_payload_with_password(&password, &sealed, &scope)?;
        Ok(plain.to_vec())
    }

    #[wasm_bindgen(js_name = syncSealItem)]
    pub fn sync_seal_item(
        &self,
        key_bytes: Vec<u8>,
        scope: &str,
        plaintext: Vec<u8>,
    ) -> Result<String> {
        let key_bytes = Zeroizing::new(key_bytes);
        let plaintext = Zeroizing::new(plaintext);
        require(
            key_bytes.len() == 32 && plaintext.len() <= crate::sync_cipher::MAX_SYNC_ITEM_BYTES,
            Error::Invalid,
        )?;
        let scope: SyncItemScope = parse(scope)?;
        let owner = &self.identity.device;
        require(
            scope.instance_id == owner.instance_id && scope.user_id == owner.user_id,
            Error::Untrusted,
        )?;
        let sync_key = SyncObjectKey::from_raw(
            &scope.object_id,
            scope.key_version,
            key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        )?;
        let packet = sync_key.seal_item(scope, &plaintext)?;
        wire(&packet)
    }

    #[wasm_bindgen(js_name = syncOpenItem)]
    pub fn sync_open_item(
        &self,
        key_bytes: Vec<u8>,
        packet: &str,
        expected_scope: &str,
    ) -> Result<Vec<u8>> {
        let owner = &self.identity.device;
        open_sync_cache_packet(&owner.instance_id, &owner.user_id, key_bytes, packet, expected_scope)
    }
}

// The browser-local backend has its own authenticated account binding. It
// does not need an MLS identity or a second copy of the device vault to read
// cloud sync packets. The wire format and authentication stay in one library.
#[wasm_bindgen(js_name = openSyncCachePacket)]
pub fn open_sync_cache_packet(
    instance: &str,
    user: &str,
    key_bytes: Vec<u8>,
    packet: &str,
    expected_scope: &str,
) -> Result<Vec<u8>> {
    let key_bytes = Zeroizing::new(key_bytes);
    require(key_bytes.len() == 32 && packet.len() <= 2_796_204, Error::Invalid)?;
    let expected: SyncItemScope = parse(expected_scope)?;
    require(
        expected.instance_id == instance && expected.user_id == user,
        Error::Untrusted,
    )?;
    let packet: SyncCiphertext = serde_json::from_str(packet).map_err(|_| Error::Invalid)?;
    let sync_key = SyncObjectKey::from_raw(
        &expected.object_id,
        expected.key_version,
        key_bytes.as_slice().try_into().map_err(|_| Error::Invalid)?,
    )?;
    let plain = sync_key.open_item(&packet, &expected)?;
    Ok(plain.to_vec())
}

#[test]
fn scoped_reinvite_replaces_only_a_verified_membership_and_its_mail() {
    const DREAM: &str = "aaaa1111-1111-4111-8111-111111111111";
    const OTHER: &str = "bbbb2222-2222-4222-8222-222222222222";
    const ID: &str = "cccc3333-3333-4333-8333-333333333333";
    let gid = 1u128.to_be_bytes();
    let group = encode(gid);
    let other = encode(2u128.to_be_bytes());
    let join = |v: &mut DeviceVault, w: &str, epoch: u64, dream: &str, room: bool| {
        if room {
            v.mls_join_room(w, &group, epoch, dream)
        } else {
            v.mls_join_scoped(w, &group, epoch, dream)
        }
    };

    for room in [false, true] {
        let mut owner = MlsDevice::generate("hotel", "alice", "pc").unwrap();
        let mut member = DeviceVault::new("hotel", "bob", "phone").unwrap();
        let mut stranger = DeviceVault::new("hotel", "bob", "tablet").unwrap();
        owner.create_scoped(&gid, Some((DREAM, room))).unwrap();
        let unrelated = member.mls_create_scoped(&other, OTHER).unwrap();
        let invite = |owner: &mut MlsDevice, member: &mut DeviceVault| {
            let package = member.mls.generate_key_package().unwrap();
            let add = owner
                .prepare_add_member(&gid, &package.package_b64)
                .unwrap();
            owner.confirm_pending_commit(&gid).unwrap();
            add.welcome_b64.unwrap()
        };
        let initial = invite(&mut owner, &mut member);
        let before = join(&mut member, &initial, 1, DREAM, room).unwrap();
        let packet = if room {
            let aad = serde_json::json!([
                "daydream.delivery/1",
                "00000000-0000-0000-0000-000000000001",
                "room",
                ID,
                null,
                null
            ]);
            member.mls_queue_delivery(&group, ID, vec![42], aad.to_string().as_bytes(), None)
        } else {
            member.mls_prepare_delivery(&group, vec![42], b"mail")
        }
        .unwrap();
        let data: serde_json::Value = serde_json::from_str(&packet).unwrap();
        let ct = data["ciphertextB64"].as_str().unwrap();
        let cached = member.mls_open_delivery(&group, ct).unwrap();
        let pending = member.mls.prepare_self_update(&gid).unwrap();

        // The phone missed its removal, and still has the previous membership.
        owner
            .prepare_remove_member(&gid, member.mls.identity())
            .unwrap();
        owner.confirm_pending_commit(&gid).unwrap();
        let again = invite(&mut owner, &mut member);
        assert!(join(&mut stranger, &again, 3, DREAM, room).is_err());
        assert!(join(&mut member, &again, 3, OTHER, room).is_err());
        assert!(join(&mut member, &again, 3, DREAM, !room).is_err());
        assert!(join(&mut member, &again, 1, DREAM, room).is_err());
        assert!(join(&mut member, &initial, 3, DREAM, room).is_err());
        assert!(member.mls_join_from_welcome(&again, &group, 3).is_err());
        assert!(member.join_scoped(&again, &other, 3, OTHER, false).is_err());
        // An incorrect expected epoch fails after opening the fresh Welcome.
        // The original membership, pending send and new package must all survive.
        assert!(join(&mut member, &again, 4, DREAM, room).is_err());
        assert_eq!(member.mls_group_summary(&group).unwrap(), before);
        assert_eq!(
            member.mls.pending_bundle(&gid).unwrap().commit_b64,
            pending.commit_b64
        );
        assert_eq!(member.mls_open_delivery(&group, ct).unwrap(), cached);
        if room {
            assert_eq!(member.mls_pending_delivery(&group, ID).unwrap(), packet);
        }

        let joined = join(&mut member, &again, 3, DREAM, room).unwrap();
        assert_eq!(joined, wire(&owner.group_summary(&gid).unwrap()).unwrap());
        assert!(member.mls.pending_bundle(&gid).is_err());
        assert!(member.mls_open_delivery(&group, ct).is_err());
        if room {
            assert_eq!(member.mls_pending_delivery(&group, ID).unwrap(), "null");
        }
        assert!(join(&mut member, &again, 3, DREAM, room).is_err());
        assert!(join(&mut member, &again, 5, DREAM, room).is_err());
        assert_eq!(member.mls_group_summary(&group).unwrap(), joined);
        assert_eq!(member.mls_group_summary(&other).unwrap(), unrelated);
        member.mls_require_mode(&group, room).unwrap();
        member.mls_require_dream(&group, DREAM).unwrap();
    }
}
