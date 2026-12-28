//! Only the trusted host loads this module. The SDK transports references, never this object.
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
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;

#[path = "mail.rs"]
mod mail;
const DOMAIN: &[u8] = b"daydream-device-store-v1\0";
const MAX_KEYS: usize = 1024;
const MAX_CHAINS: usize = 256;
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
            Error::ResourceLimit => "RECOVERY_RESOURCE_LIMIT",
            Error::Random => "RANDOM_UNAVAILABLE",
            Error::Untrusted => "UNTRUSTED_DEVICE",
            Error::Expired => "PREKEY_EXPIRED",
            Error::MissingKey => "MISSING_KEY",
            Error::Gap => "RATCHET_GAP_EXCEEDED",
            Error::Replay => "REPLAY",
            Error::Integrity => "INTEGRITY",
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Context {
    app: String,
    session: String,
    epoch: String,
    roster: String,
}
pub fn channel_identifier(context: &str) -> Result<String> {
    parse::<Context>(context)?.identifier()
}
impl Context {
    // The entire tuple is authenticated as channelEpochId, even when two
    // local apps choose the same session and epoch labels.
    fn identifier(&self) -> Result<String> {
        for part in [&self.app, &self.session, &self.epoch, &self.roster] {
            require(label(part), Error::Invalid)?;
        }
        Ok(hash(&input(
            b"daydream-device-channel-v1\0",
            &[&self.app, &self.session, &self.epoch, &self.roster],
        )?))
    }
    fn index(&self, sender: &Device) -> Result<[u8; 32]> {
        Ok(Sha256::digest(input(
            b"daydream-device-sender-v1\0",
            &(&self.identifier()?, sender),
        )?)
        .into())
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
    keys: OneTimeKeys,
    last_prekey: u32,
    outgoing: BTreeMap<[u8; 32], Chain>,
    incoming: BTreeMap<[u8; 32], Chain>,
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
    pub fn issue(&mut self, now: i64) -> Result<String> {
        let id = self.last_prekey.checked_add(1).ok_or(Error::Invalid)?;
        let pk = self.keys.issue(&self.identity, id, now)?;
        self.last_prekey = id;
        wire(&pk)
    }
    pub fn grant(
        &mut self,
        context: &str,
        recipient: &str,
        prekey: &str,
        now: i64,
    ) -> Result<String> {
        let ctx: Context = parse(context)?;
        let idx = ctx.index(&self.identity.device)?;
        let d: Device = parse(recipient)?;
        let pk: PreKey = parse(prekey)?;
        require(
            d.device_id != self.identity.device.device_id,
            Error::Untrusted,
        )?;
        pk.verify(&d, now)?;
        require(
            self.outgoing.contains_key(&idx) || self.outgoing.len() < MAX_CHAINS,
            Error::Invalid,
        )?;
        if let std::collections::btree_map::Entry::Vacant(e) = self.outgoing.entry(idx) {
            e.insert(Chain::fresh()?);
        }
        let chain = self.outgoing.get(&idx).ok_or(Error::MissingKey)?;
        wire(&Envelope::seal(
            &self.identity,
            &d,
            &pk,
            &ctx.identifier()?,
            &ctx.roster,
            chain,
            now,
        )?)
    }
    pub fn accept(&mut self, context: &str, sender: &str, envelope: &str) -> Result<()> {
        let ctx: Context = parse(context)?;
        let sender: Device = parse(sender)?;
        let idx = ctx.index(&sender)?;
        require(!self.incoming.contains_key(&idx), Error::Replay)?;
        require(self.incoming.len() < MAX_CHAINS, Error::Invalid)?;
        let chain = self.keys.accept(
            &parse(envelope)?,
            &sender,
            &self.identity.device,
            &ctx.identifier()?,
            &ctx.roster,
        )?;
        self.incoming.insert(idx, chain);
        Ok(())
    }
    pub fn send(&mut self, context: &str, id: &str, text: String) -> Result<String> {
        let ctx: Context = parse(context)?;
        let chain = self
            .outgoing
            .get_mut(&ctx.index(&self.identity.device)?)
            .ok_or(Error::MissingKey)?;
        wire(&Message::seal(
            &self.identity,
            chain,
            &ctx.identifier()?,
            id,
            text,
        )?)
    }
    pub fn receive(&mut self, context: &str, sender: &str, message: &str) -> Result<String> {
        let ctx: Context = parse(context)?;
        let sender: Device = parse(sender)?;
        let chain = self
            .incoming
            .get_mut(&ctx.index(&sender)?)
            .ok_or(Error::MissingKey)?;
        let packet: Message = parse(message)?;
        let mut clear = packet.open(&sender, &ctx.identifier()?, chain)?;
        Ok(std::mem::take(&mut clear))
    }
    pub fn retire(&mut self, context: &str, sender: &str) -> Result<()> {
        let ctx: Context = parse(context)?;
        let sender: Device = parse(sender)?;
        self.outgoing.remove(&ctx.index(&self.identity.device)?);
        self.incoming.remove(&ctx.index(&sender)?);
        Ok(())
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
        let legacy = self.length()?;
        let total = legacy
            .checked_add(MLS_HEADER)
            .and_then(|n| n.checked_add(snapshot.len()))
            .ok_or(Error::Invalid)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(total));
        buf.extend_from_slice(self.identity.sign.as_ref());
        buf.extend_from_slice(self.identity.dh.as_ref());
        buf.extend(self.last_prekey.to_be_bytes());
        put_map(&mut buf, &self.keys.0);
        for chains in [&self.outgoing, &self.incoming] {
            buf.extend((chains.len() as u32).to_be_bytes());
            for (index, chain) in chains {
                buf.extend(index);
                buf.extend_from_slice(chain.key.as_ref());
                buf.extend(chain.step.to_be_bytes());
                put_map(&mut buf, &chain.skipped);
            }
        }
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
        vault.last_prekey = r.num()?;
        vault.keys.0 = r.map(MAX_KEYS, 1..=vault.last_prekey)?;
        for chains in [&mut vault.outgoing, &mut vault.incoming] {
            let count = r.num()? as usize;
            require(count <= MAX_CHAINS, Error::Invalid)?;
            for _ in 0..count {
                let idx = r.take()?;
                let mut chain = Chain::new(r.key()?, r.num()?);
                chain.skipped = r.map(256, chain.step.saturating_sub(257)..chain.step)?;
                require(chains.insert(idx, chain).is_none(), Error::Invalid)?;
            }
        }
        if !r.0.is_empty() {
            vault.mail = mail::Mail::load(&mut r)?;
        }
        let legacy_len = bytes.len()
            .checked_sub(r.0.len())
            .ok_or(Error::Invalid)?;
        require(legacy_len <= MAX_BYTES, Error::Invalid)?;
        if !r.0.is_empty() {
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
            r.0 = &[];
        }
        require(r.0.is_empty(), Error::Invalid)?;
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
            keys: OneTimeKeys::default(),
            last_prekey: 0,
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        })
    }
    fn length(&self) -> Result<usize> {
        let mut n = 80 + 36 * self.keys.0.len() + self.mail.size();
        for chain in self.incoming.values().chain(self.outgoing.values()) {
            n += 72 + 36 * chain.skipped.len();
        }
        require(n <= MAX_BYTES, Error::Invalid)?;
        Ok(n)
    }
}
fn storage_cipher(wrapping: &mut [u8]) -> Result<Aes256Gcm> {
    let key = Aes256Gcm::new_from_slice(wrapping);
    wrapping.zeroize();
    key.map_err(|_| Error::Invalid)
}
fn put_map(out: &mut Vec<u8>, map: &BTreeMap<u32, Key>) {
    out.extend((map.len() as u32).to_be_bytes());
    for (id, key) in map {
        out.extend(id.to_be_bytes());
        out.extend_from_slice(key.as_ref());
    }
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
    fn map(
        &mut self,
        max: usize,
        range: impl std::ops::RangeBounds<u32>,
    ) -> Result<BTreeMap<u32, Key>> {
        let n = self.num()? as usize;
        require(n <= max, Error::Invalid)?;
        let mut out = BTreeMap::new();
        for _ in 0..n {
            let id = self.num()?;
            require(
                range.contains(&id) && out.insert(id, self.key()?).is_none(),
                Error::Invalid,
            )?;
        }
        Ok(out)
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

    #[wasm_bindgen(js_name = mlsRecoverScope)]
    pub fn mls_recover_scope(
        &mut self,
        gid: &str,
        dream: &str,
        epoch: u64,
        tree: &str,
    ) -> Result<String> {
        wire(&self.mls.recover_scope(&mls_gid(gid)?, dream, epoch, tree)?)
    }

    #[wasm_bindgen(js_name = mlsCreateScoped)]
    pub fn mls_create_scoped(&mut self, gid: &str, dream: &str) -> Result<String> {
        wire(&self.mls.create_scoped(&mls_gid(gid)?, Some(dream))?)
    }

    #[wasm_bindgen(js_name = mlsJoinScoped)]
    pub fn mls_join_scoped(
        &mut self,
        welcome: &str,
        gid: &str,
        epoch: u64,
        dream: &str,
    ) -> Result<String> {
        let gid = mls_gid(gid)?;
        wire(
            &self
                .mls
                .join_from_welcome_inner(welcome, Some((&gid, epoch)), Some(dream))?,
        )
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

        wire(&self.mls.process_commit_or_leave(
            &mls_gid(group_id_b64)?,
            commit_b64,
            Some(tree_hash),
        )?)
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
        self.mls.leave_local(&mls_gid(group_id_b64)?)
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
        let key_bytes = Zeroizing::new(key_bytes);
        require(key_bytes.len() == 32 && packet.len() <= 2_796_204, Error::Invalid)?;
        let expected: SyncItemScope = parse(expected_scope)?;
        let owner = &self.identity.device;
        require(
            expected.instance_id == owner.instance_id && expected.user_id == owner.user_id,
            Error::Untrusted,
        )?;
        let packet: SyncCiphertext = serde_json::from_str(packet).map_err(|_| Error::Invalid)?;
        let sync_key = SyncObjectKey::from_raw(
            &expected.object_id,
            expected.key_version,
            key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        )?;
        let plain = sync_key.open_item(&packet, &expected)?;
        Ok(plain.to_vec())
    }
}
