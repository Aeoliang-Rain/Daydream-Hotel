use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use serde_json::json;
use std::collections::BTreeMap;

const AAD: &[u8] = b"daydream-chat-e2ee-msg-v1\0";
const SIGN: &[u8] = b"daydream-chat-e2ee-sig-v1\0";
const WINDOW: u32 = 256;
const MAX: usize = 32768;

fn derive(chain: &Key, label: &[u8]) -> Result<Key> {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(chain.as_ref()).map_err(|_| Error::Invalid)?;
    mac.update(label);
    let mut raw = mac.finalize().into_bytes();
    let key = Zeroizing::new(raw.into());
    raw.zeroize();
    Ok(key)
}
#[derive(Clone)]
pub struct Chain {
    pub(super) key: Key,
    pub(super) step: u32,
    pub(super) skipped: BTreeMap<u32, Key>,
}
impl Chain {
    pub fn fresh() -> Result<Self> {
        Ok(Self::new(random()?, 0))
    }
    pub(super) fn new(key: Key, step: u32) -> Self {
        Self {
            key,
            step,
            skipped: BTreeMap::new(),
        }
    }
    pub fn position(&self) -> u32 {
        self.step
    }
    fn take(&mut self, target: u32) -> Result<Key> {
        if target < self.step {
            return self.skipped.remove(&target).ok_or(Error::Replay);
        }
        require(
            target - self.step <= WINDOW && target < u32::MAX,
            Error::Gap,
        )?;
        self.skipped.retain(|n, _| target - *n <= WINDOW);
        loop {
            let msg = derive(&self.key, b"daydream-chat-msg-key-v1\x01")?;
            self.key = derive(&self.key, b"daydream-chat-chain-next-v1\x02")?;
            let step = self.step;
            self.step += 1;
            if step == target {
                return Ok(msg);
            }
            self.skipped.insert(step, msg);
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Message {
    pub channel_epoch_id: String,
    pub sender_device_id: String,
    pub chain_step: u32,
    pub client_msg_id: String,
    pub envelope_kind: String,
    pub card_local_app_uuid: Option<String>,
    pub media_ids: Vec<String>,
    pub iv_base64: String,
    pub padded_ciphertext_base64: String,
    pub ciphertext_sha256: String,
    pub signature_base64: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Text {
    kind: String,
    markdown: String,
}
impl Text {
    fn pad(&self) -> Result<Zeroizing<Vec<u8>>> {
        require(
            matches!(self.kind.as_str(), "text" | "media") && self.markdown.len() <= 16384,
            Error::Invalid,
        )?;
        let mut plain = Zeroizing::new(Vec::with_capacity(MAX));
        plain.extend([0; 4]);
        serde_json::to_writer(&mut *plain, self).map_err(|_| Error::Invalid)?;
        let padded = plain.len().next_multiple_of(256);
        require(padded <= MAX, Error::Invalid)?;
        let size = (plain.len() - 4) as u32;
        plain[..4].copy_from_slice(&size.to_be_bytes());
        plain.resize(padded, 0);
        Ok(plain)
    }
    fn unpad(bytes: &[u8]) -> Result<Self> {
        require(
            !bytes.is_empty() && bytes.len() <= MAX && bytes.len().is_multiple_of(256),
            Error::Invalid,
        )?;
        let n = u32::from_be_bytes(bytes[0..4].try_into().map_err(|_| Error::Invalid)?) as usize;
        require(n <= bytes.len() - 4, Error::Invalid)?;
        let text: Self = serde_json::from_slice(&bytes[4..4 + n]).map_err(|_| Error::Invalid)?;
        require(text.pad()?.as_slice() == bytes, Error::Invalid)?;
        Ok(text)
    }
}
impl Message {
    fn aad(&self, d: &Device, epoch: &str) -> Result<serde_json::Value> {
        d.active()?;
        require(
            label(epoch)
                && self.channel_epoch_id == epoch
                && self.sender_device_id == d.device_id
                && label(&self.client_msg_id)
                && self.card_local_app_uuid.is_none()
                && match (self.envelope_kind.as_str(), self.media_ids.as_slice()) {
                    ("text", []) => true,
                    ("media", [file]) => label(file),
                    _ => false,
                },
            Error::Untrusted,
        )?;
        Ok(json!({
            "instanceId":d.instance_id,"senderUserId":d.user_id,"channelEpochId":self.channel_epoch_id,
            "senderDeviceId":self.sender_device_id,"chainStep":self.chain_step,"clientMsgId":self.client_msg_id,
            "envelopeKind":self.envelope_kind,"cardLocalAppUuid":self.card_local_app_uuid,"mediaIds":self.media_ids,
        }))
    }
    fn signed(&self, aad: &serde_json::Value) -> Result<Vec<u8>> {
        input(
            SIGN,
            &json!({"aad":aad,"ciphertextSha256":self.ciphertext_sha256,"ivBase64":self.iv_base64}),
        )
    }
    pub fn seal(
        owner: &Identity,
        chain: &mut Chain,
        epoch: &str,
        id: &str,
        markdown: String,
    ) -> Result<Self> {
        Self::encrypt(owner, chain, epoch, id, markdown, *random()?)
    }
    pub(super) fn encrypt(
        owner: &Identity,
        chain: &mut Chain,
        epoch: &str,
        id: &str,
        markdown: String,
        iv: [u8; 12],
    ) -> Result<Self> {
        Self::seal_payload(owner, chain, epoch, id, markdown, iv, None)
    }
    pub(super) fn seal_payload(
        owner: &Identity,
        chain: &mut Chain,
        epoch: &str,
        id: &str,
        markdown: String,
        iv: [u8; 12],
        file: Option<String>,
    ) -> Result<Self> {
        let kind = if file.is_some() { "media" } else { "text" };
        let plain = Text {
            kind: kind.into(),
            markdown,
        }
        .pad()?;
        let mut out = Self {
            channel_epoch_id: epoch.into(),
            sender_device_id: owner.device.device_id.clone(),
            chain_step: chain.step,
            client_msg_id: id.into(),
            envelope_kind: kind.into(),
            card_local_app_uuid: None,
            media_ids: file.into_iter().collect(),
            iv_base64: encode(iv),
            padded_ciphertext_base64: String::new(),
            ciphertext_sha256: String::new(),
            signature_base64: String::new(),
        };
        let aad = out.aad(&owner.device, epoch)?;
        let key = chain.take(out.chain_step)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        let encrypted = cipher
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: &plain,
                    aad: &input(AAD, &aad)?,
                },
            )
            .map_err(|_| Error::Integrity)?;
        out.ciphertext_sha256 = hash(&encrypted);
        out.padded_ciphertext_base64 = encode(encrypted);
        out.signature_base64 = owner.sign(&out.signed(&aad)?);
        Ok(out)
    }
    pub fn verify(&self, d: &Device, epoch: &str) -> Result<()> {
        self.verified(d, epoch).map(drop)
    }
    fn verified(&self, d: &Device, epoch: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        decode::<12>(&self.iv_base64)?;
        let aad = self.aad(d, epoch)?;
        let cipher = bounded(&self.padded_ciphertext_base64, MAX + 16)?;
        require(
            cipher.len() >= 272
                && cipher.len() % 256 == 16
                && self.ciphertext_sha256 == hash(&cipher),
            Error::Integrity,
        )?;
        d.verify(&self.signature_base64, &self.signed(&aad)?)?;
        Ok((cipher, input(AAD, &aad)?))
    }
    pub fn open(&self, d: &Device, epoch: &str, chain: &mut Chain) -> Result<Zeroizing<String>> {
        let (cipher, aad) = self.verified(d, epoch)?;
        let iv = Nonce::from(decode::<12>(&self.iv_base64)?);
        // Keep the last committed chain and skipped keys on failed authentication.
        let mut staged = chain.clone();
        let key = staged.take(self.chain_step)?;
        let aes = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        let bytes = Zeroizing::new(
            aes.decrypt(
                &iv,
                Payload {
                    msg: &cipher,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Integrity)?,
        );
        let mut text = Text::unpad(&bytes)?;
        require(text.kind == self.envelope_kind, Error::Integrity)?;
        *chain = staged;
        Ok(Zeroizing::new(std::mem::take(&mut text.markdown)))
    }
}
