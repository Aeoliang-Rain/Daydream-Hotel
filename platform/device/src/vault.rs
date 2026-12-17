//! Only the trusted host loads this module. The SDK transports references, never this object.
use super::*;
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
        Ok(Self::init(Identity::generate(instance, user, device)?))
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
        let mut buf = Zeroizing::new(Vec::with_capacity(self.length()?));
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
            (28..=MAX_BYTES + 28).contains(&record.len()),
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
        let mut vault = Self::init(identity);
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
        require(r.0.is_empty(), Error::Invalid)?;
        Ok(vault)
    }
}
impl DeviceVault {
    fn init(identity: Identity) -> Self {
        Self {
            identity,
            mail: mail::Mail::default(),
            keys: OneTimeKeys::default(),
            last_prekey: 0,
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        }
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
