use super::*;
use hpke::{OpModeR, OpModeS, aead::AesGcm256, kdf::HkdfSha256};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const PRE: &[u8] = b"daydream-chat-prekey-v1\0";
const INFO: &[u8] = b"daydream-chat-hpke-info-v1\0";
const AAD: &[u8] = b"daydream-chat-sk-aad-v1\0";
const SIGN: &[u8] = b"daydream-chat-sk-sig-v1\0";
const AGE: i64 = 31 * 86_400;

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreKey {
    pub pre_key_id: u32,
    pub pre_key_kind: String,
    pub pre_key_dh_pub_key_base64: String,
    pub issued_at: String,
    pub expires_at: String,
    pub pre_key_signature_base64: String,
}
impl PreKey {
    fn signed(&self, d: &Device) -> Result<Vec<u8>> {
        input(
            PRE,
            &json!({
              "deviceId":d.device_id,"userId":d.user_id,"instanceId":d.instance_id,
              "identityDhPubKeyBase64":d.identity_dh_pub_key_base64,
              "preKeyId":self.pre_key_id,"preKeyKind":self.pre_key_kind,
              "preKeyDhPubKeyBase64":self.pre_key_dh_pub_key_base64,
              "issuedAt":self.issued_at,"expiresAt":self.expires_at
            }),
        )
    }
    pub fn verify(&self, d: &Device, now: i64) -> Result<()> {
        let date = |s: &str| OffsetDateTime::parse(s, &Rfc3339).map_err(|_| Error::Invalid);
        let start = date(&self.issued_at)?;
        let end = date(&self.expires_at)?;
        let clock = OffsetDateTime::from_unix_timestamp(now).map_err(|_| Error::Invalid)?;
        require(
            start <= clock && clock < end && end - start <= time::Duration::seconds(AGE),
            Error::Expired,
        )?;
        require(
            self.pre_key_kind == "one_time" && self.pre_key_id > 0,
            Error::Invalid,
        )?;
        decode::<32>(&self.pre_key_dh_pub_key_base64)?;
        d.verify(&self.pre_key_signature_base64, &self.signed(d)?)
    }
}
impl Identity {
    pub(super) fn prekey(&self, id: u32, now: i64, secret: &Key) -> Result<PreKey> {
        self.device.active()?;
        let date = |s| {
            OffsetDateTime::from_unix_timestamp(s)
                .map_err(|_| Error::Invalid)?
                .format(&Rfc3339)
                .map_err(|_| Error::Invalid)
        };
        require(id > 0, Error::Invalid)?;
        let mut pk = PreKey {
            pre_key_id: id,
            pre_key_kind: "one_time".into(),
            pre_key_dh_pub_key_base64: encode(X::sk_to_pk(&dh(secret.as_ref())?).to_bytes()),
            issued_at: date(now)?,
            expires_at: date(now.checked_add(AGE).ok_or(Error::Invalid)?)?,
            pre_key_signature_base64: String::new(),
        };
        pk.pre_key_signature_base64 = self.sign(&pk.signed(&self.device)?);
        Ok(pk)
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Info {
    channel_epoch_id: String,
    instance_id: String,
    pre_key_kind: String,
    recipient_device_id: String,
    recipient_pre_key_id: u32,
    recipient_user_id: String,
    roster_version: String,
    sender_device_id: String,
    sender_user_id: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Envelope {
    #[serde(flatten)]
    info: Info,
    enc_base64: String,
    sealed_chain_key_sha256: String,
    sealed_chain_key_base64: String,
    pub(super) sender_signature_base64: String,
}
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Grant {
    chain_key_base64: String,
    channel_epoch_id: String,
    start_step: u32,
}
impl Info {
    fn aad(&self, enc: &str) -> Result<serde_json::Value> {
        let mut v = serde_json::to_value(self).map_err(|_| Error::Invalid)?;
        v["encBase64"] = enc.into();
        Ok(v)
    }
    fn matches(&self, s: &Device, r: &Device, epoch: &str, roster: &str) -> Result<()> {
        s.active()?;
        r.active()?;
        require(
            label(epoch)
                && label(roster)
                && self.channel_epoch_id == epoch
                && self.roster_version == roster
                && self.recipient_pre_key_id > 0
                && self.pre_key_kind == "one_time"
                && self.instance_id == s.instance_id
                && self.instance_id == r.instance_id
                && self.sender_user_id == s.user_id
                && self.sender_device_id == s.device_id
                && self.recipient_user_id == r.user_id
                && self.recipient_device_id == r.device_id,
            Error::Untrusted,
        )
    }
}
impl Envelope {
    fn signed(&self) -> Result<Vec<u8>> {
        let mut fields = self.info.aad(&self.enc_base64)?;
        fields["sealedChainKeySha256"] = self.sealed_chain_key_sha256.clone().into();
        input(SIGN, &fields)
    }
    pub fn seal(
        sender: &Identity,
        recipient: &Device,
        pk: &PreKey,
        epoch: &str,
        roster: &str,
        chain: &Chain,
        now: i64,
    ) -> Result<Self> {
        pk.verify(recipient, now)?;
        let s = &sender.device;
        let info = Info {
            channel_epoch_id: epoch.into(),
            instance_id: s.instance_id.clone(),
            pre_key_kind: "one_time".into(),
            recipient_device_id: recipient.device_id.clone(),
            recipient_pre_key_id: pk.pre_key_id,
            recipient_user_id: recipient.user_id.clone(),
            roster_version: roster.into(),
            sender_device_id: s.device_id.clone(),
            sender_user_id: s.user_id.clone(),
        };
        info.matches(s, recipient, epoch, roster)?;
        let sk = dh(sender.dh.as_ref())?;
        let target = Public::from_bytes(&decode::<32>(&pk.pre_key_dh_pub_key_base64)?)
            .map_err(|_| Error::Invalid)?;
        let mut rng = ChaCha20Rng::from_seed(*random()?);
        let (enc, mut ctx) = hpke::setup_sender::<AesGcm256, HkdfSha256, X, _>(
            &OpModeS::Auth((sk, s.public()?)),
            &target,
            &input(INFO, &info)?,
            &mut rng,
        )
        .map_err(|_| Error::Invalid)?;
        let enc_base64 = encode(enc.to_bytes());
        let grant = Grant {
            chain_key_base64: encode(chain.key.as_ref()),
            channel_epoch_id: epoch.into(),
            start_step: chain.step,
        };
        let clear = Zeroizing::new(serde_json::to_vec(&grant).map_err(|_| Error::Invalid)?);
        let sealed = ctx
            .seal(&clear, &input(AAD, &info.aad(&enc_base64)?)?)
            .map_err(|_| Error::Integrity)?;
        let mut packet = Self {
            info,
            enc_base64,
            sealed_chain_key_sha256: hash(&sealed),
            sealed_chain_key_base64: encode(sealed),
            sender_signature_base64: String::new(),
        };
        packet.sender_signature_base64 = sender.sign(&packet.signed()?);
        Ok(packet)
    }
    pub fn verify(
        &self,
        sender: &Device,
        recipient: &Device,
        epoch: &str,
        roster: &str,
    ) -> Result<()> {
        self.info.matches(sender, recipient, epoch, roster)?;
        decode::<32>(&self.enc_base64)?;
        let cipher = bounded(&self.sealed_chain_key_base64, 1024)?;
        require(
            hash(&cipher) == self.sealed_chain_key_sha256,
            Error::Integrity,
        )?;
        sender.verify(&self.sender_signature_base64, &self.signed()?)
    }
    pub fn prekey_id(&self) -> u32 {
        self.info.recipient_pre_key_id
    }
    fn open(&self, sender: &Device, sk: &Key) -> Result<Chain> {
        let enc = <X as Kem>::EncappedKey::from_bytes(&decode::<32>(&self.enc_base64)?)
            .map_err(|_| Error::Invalid)?;
        let mut ctx = hpke::setup_receiver::<AesGcm256, HkdfSha256, X>(
            &OpModeR::Auth(sender.public()?),
            &dh(sk.as_ref())?,
            &enc,
            &input(INFO, &self.info)?,
        )
        .map_err(|_| Error::Integrity)?;
        let bytes = Zeroizing::new(
            ctx.open(
                &bounded(&self.sealed_chain_key_base64, 1024)?,
                &input(AAD, &self.info.aad(&self.enc_base64)?)?,
            )
            .map_err(|_| Error::Integrity)?,
        );
        let grant: Grant = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        require(
            self.info.channel_epoch_id == grant.channel_epoch_id,
            Error::Integrity,
        )?;
        Ok(Chain::new(
            Zeroizing::new(decode(&grant.chain_key_base64)?),
            grant.start_step,
        ))
    }
}

#[derive(Default)]
pub struct OneTimeKeys(pub(super) std::collections::BTreeMap<u32, Key>);
impl OneTimeKeys {
    pub fn issue(&mut self, owner: &Identity, id: u32, now: i64) -> Result<PreKey> {
        require(
            !self.0.contains_key(&id) && self.0.len() < 1024,
            Error::Invalid,
        )?;
        let secret = random()?;
        let pk = owner.prekey(id, now, &secret)?;
        self.0.insert(id, secret);
        Ok(pk)
    }
    pub fn accept(
        &mut self,
        e: &Envelope,
        sender: &Device,
        recipient: &Device,
        epoch: &str,
        roster: &str,
    ) -> Result<Chain> {
        e.verify(sender, recipient, epoch, roster)?;
        let id = e.prekey_id();
        let chain = e.open(sender, self.0.get(&id).ok_or(Error::MissingKey)?)?;
        self.0.remove(&id);
        Ok(chain)
    }
}
