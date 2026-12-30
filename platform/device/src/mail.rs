//! Work on a transient vault. Host must atomically commit protect() on
//! success before transmitting or acknowledging. Discard it on any error.
use super::*;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};

#[derive(Default)]
pub(super) struct Mail {
    cache: VecDeque<(String, [u8; 32], Zeroizing<String>)>,
    queued: BTreeMap<String, String>,
}
const CACHE_BYTES: usize = 1024 * 1024;
const OUTBOX_BYTES: usize = 1024 * 1024;
const MAX_PENDING: usize = 32;

// The delivery service rejects packets above 64 KiB. Reserve the maximum
// encoded size plus metadata before allowing the MLS state to advance.
const MAX_ENTRY: usize = 87_384 + 256;

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

fn room_id(group: &str) -> Result<String> {
    let raw = decode::<16>(group)?;
    require(encode(raw) == group, Error::Invalid)?;
    let hex = format!("{:032x}", u128::from_be_bytes(raw));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

impl Mail {
    pub(super) fn forget_group(&mut self, group: &str) {
        self.cache.retain(|(g, _, _)| g != group);
        let prefix = format!("{group}/");
        self.queued.retain(|k, _| !k.starts_with(&prefix));
    }
    fn retain_copy(&mut self, group: &str, key: [u8; 32], body: Zeroizing<String>) {
        self.cache.push_back((group.to_owned(), key, body));
        while self.cache.len() > 512 || self.cache_size() > CACHE_BYTES {
            self.cache.pop_front();
        }
    }
    fn cache_size(&self) -> usize {
        self.cache
            .iter()
            .map(|(g, _, x)| 40 + g.len() + x.len())
            .sum()
    }
    fn queue_size(&self) -> usize {
        self.queued.iter().map(|(k, v)| 8 + k.len() + v.len()).sum()
    }
    pub(super) fn size(&self) -> usize {
        8 + self.cache_size() + self.queue_size()
    }
    pub(super) fn store(&self, buf: &mut Vec<u8>) {
        fn bytes(buf: &mut Vec<u8>, s: &str) {
            buf.extend((s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        buf.extend((self.cache.len() as u32).to_be_bytes());
        for (group, hash, text) in &self.cache {
            bytes(buf, group);
            buf.extend(hash);
            bytes(buf, text)
        }
        buf.extend((self.queued.len() as u32).to_be_bytes());
        for (key, value) in &self.queued {
            bytes(buf, key);
            bytes(buf, value)
        }
    }
    pub(super) fn load(r: &mut Reader<'_>) -> Result<Self> {
        fn string(r: &mut Reader<'_>) -> Result<String> {
            let len = r.num()? as usize;
            let (v, next) = r.0.split_at_checked(len).ok_or(Error::Invalid)?;
            r.0 = next;
            std::str::from_utf8(v)
                .map(String::from)
                .map_err(|_| Error::Invalid)
        }
        let mut m = Self::default();
        let n = r.num()?;
        require(n <= 512, Error::Invalid)?;
        for _ in 0..n {
            let group = string(r)?;
            mls_gid(&group)?;
            m.cache
                .push_back((group, r.take()?, Zeroizing::new(string(r)?)));
        }
        let n = r.num()? as usize;
        require(n <= MAX_PENDING, Error::Invalid)?;
        for _ in 0..n {
            let key = string(r)?;
            let (group, id) = key.rsplit_once('/').ok_or(Error::Invalid)?;
            room_id(group)?;
            let data = string(r)?;
            require(
                uuid(id) && data.len() <= MAX_ENTRY && m.queued.insert(key, data).is_none(),
                Error::Invalid,
            )?;
        }
        require(
            m.cache_size() <= CACHE_BYTES && m.queue_size() <= OUTBOX_BYTES,
            Error::Invalid,
        )?;
        Ok(m)
    }
}

impl DeviceVault {
    fn room_key(&self, group: &str, id: &str) -> Result<String> {
        self.mls_require_mode(group, true)?;
        require(uuid(id), Error::Invalid)?;
        Ok(format!("{group}/{id}"))
    }

    // Both operations require an exact match. The host verifies the distinct
    // authority (confirmed receipt or confirmed local discard) before entry.
    fn remove_queued(&mut self, group: &str, id: &str, ciphertext: &str) -> Result<bool> {
        let key = self.room_key(group, id)?;
        let data = self.mail.queued.get(&key).ok_or(Error::MissingKey)?;
        let packet: serde_json::Value = serde_json::from_str(data).map_err(|_| Error::Invalid)?;
        require(packet["ciphertextB64"] == ciphertext, Error::Integrity)?;
        self.mail.queued.remove(&key);
        Ok(true)
    }
}

#[wasm_bindgen]
impl DeviceVault {
    /// One persisted MLS application message per room and id. A transport
    /// failure retries the exact same packet with mlsPendingDelivery.
    #[wasm_bindgen(js_name = mlsQueueDelivery)]
    pub fn mls_queue_delivery(
        &mut self,
        group_id_b64: &str,
        id: &str,
        plaintext: Vec<u8>,
        aad: &[u8],
        file_id: Option<String>,
    ) -> Result<String> {
        let mut plaintext = Zeroizing::new(plaintext);
        let key = self.room_key(group_id_b64, id)?;
        require(!self.mail.queued.contains_key(&key), Error::Replay)?;
        require(
            self.mail.queued.len() < MAX_PENDING
                && self.mail.queue_size() + 8 + key.len() + MAX_ENTRY <= OUTBOX_BYTES,
            Error::OutboxFull,
        )?;
        let mut coords = json!([
            "daydream.delivery/1",
            room_id(group_id_b64)?,
            "room",
            id,
            null,
            null
        ]);
        if let Some(file) = &file_id {
            require(uuid(file), Error::Invalid)?;
            coords
                .as_array_mut()
                .ok_or(Error::Invalid)?
                .push(json!(file));
        }
        require(aad == wire(&coords)?.as_bytes(), Error::Invalid)?;
        let raw = self.mls_prepare_delivery(group_id_b64, std::mem::take(&mut *plaintext), aad)?;
        let data = if let Some(file) = file_id {
            let mut packet: serde_json::Value =
                serde_json::from_str(&raw).map_err(|_| Error::Invalid)?;
            packet["fileId"] = json!(file);
            wire(&packet)?
        } else {
            raw
        };
        require(data.len() <= MAX_ENTRY, Error::Invalid)?;
        self.mail.queued.insert(key, data.clone());
        Ok(data)
    }

    /// Enumerate only this device's pending IDs in this managed room. The
    /// BTreeMap orders canonical UUIDs lexically, not by submission time.
    #[wasm_bindgen(js_name = mlsListPendingDeliveries)]
    pub fn mls_list_pending_deliveries(&self, group_id_b64: &str) -> Result<String> {
        self.mls_require_mode(group_id_b64, true)?;
        let prefix = format!("{group_id_b64}/");
        let mut items = Vec::new();
        for (key, data) in &self.mail.queued {
            let Some(id) = key.strip_prefix(&prefix) else {
                continue;
            };
            let packet: serde_json::Value =
                serde_json::from_str(data).map_err(|_| Error::Invalid)?;
            items.push(json!({"id": id, "attachment": packet.get("fileId").is_some()}));
        }
        wire(&items)
    }

    #[wasm_bindgen(js_name = mlsPendingDelivery)]
    pub fn mls_pending_delivery(&self, group_id_b64: &str, id: &str) -> Result<String> {
        let key = self.room_key(group_id_b64, id)?;
        Ok(self
            .mail
            .queued
            .get(&key)
            .cloned()
            .unwrap_or_else(|| "null".into()))
    }

    /// The caller checks the hotel receipt. A stale acknowledgment may never
    /// remove a different delivery, even with the same business identifier.
    #[wasm_bindgen(js_name = mlsSettleDelivery)]
    pub fn mls_settle_delivery(
        &mut self,
        group_id_b64: &str,
        id: &str,
        ciphertext: &str,
    ) -> Result<bool> {
        self.remove_queued(group_id_b64, id, ciphertext)
    }

    /// Stop retrying this packet locally. Success is not a delivery receipt
    /// and does not retract a packet the hotel may already have accepted.
    #[wasm_bindgen(js_name = mlsDiscardDelivery)]
    pub fn mls_discard_delivery(
        &mut self,
        group_id_b64: &str,
        id: &str,
        ciphertext: &str,
    ) -> Result<bool> {
        self.remove_queued(group_id_b64, id, ciphertext)
    }
}

// Reopening a delivered item is a read of an authenticated local copy, not
// a second MLS receive. Ordinary mlsDecryptApplication retains replay protection.
fn delivery_key(gid: &str, ciphertext: &str) -> Result<[u8; 32]> {
    require(ciphertext.len() <= 87_384, Error::Invalid)?;
    let bytes = input(b"daydream-cached-mls-delivery-v1\0", &(gid, ciphertext))?;
    Ok(Sha256::digest(bytes).into())
}

#[wasm_bindgen]
impl DeviceVault {
    #[wasm_bindgen(js_name = mlsPrepareDelivery)]
    pub fn mls_prepare_delivery(
        &mut self,
        group_id_b64: &str,
        plaintext: Vec<u8>,
        aad: &[u8],
    ) -> Result<String> {
        let plaintext = Zeroizing::new(plaintext);
        require(
            !plaintext.is_empty() && plaintext.len() <= 48 * 1024,
            Error::Invalid,
        )?;
        require(!aad.is_empty() && aad.len() <= 512, Error::Invalid)?;
        let gid = mls_gid(group_id_b64)?;
        let summary = self.mls.group_summary(&gid)?;
        let ciphertext = self.mls.encrypt_application(&gid, &plaintext, aad)?;
        let key = delivery_key(group_id_b64, &ciphertext)?;
        let mut message = crate::mls::MlsDecryptedMessage {
            group_id_b64: summary.group_id_b64,
            epoch: summary.epoch,
            sender: self.mls.identity().clone(),
            plaintext_b64: encode(&plaintext),
            aad_b64: encode(aad),
        };
        let encoded = wire(&message);
        message.plaintext_b64.zeroize();
        self.mail
            .retain_copy(group_id_b64, key, Zeroizing::new(encoded?));
        Ok(json!({"epoch":summary.epoch,"ciphertextB64":ciphertext}).to_string())
    }

    #[wasm_bindgen(js_name = mlsOpenDelivery)]
    pub fn mls_open_delivery(&mut self, group_id_b64: &str, ciphertext: &str) -> Result<String> {
        let gid = mls_gid(group_id_b64)?;
        self.mls.group_summary(&gid)?;
        let key = delivery_key(group_id_b64, ciphertext)?;
        if let Some((_, _, body)) = self
            .mail
            .cache
            .iter()
            .find(|(g, k, _)| g == group_id_b64 && *k == key)
        {
            return Ok(body.to_string());
        }
        let raw = self.mls_decrypt_application(group_id_b64, ciphertext)?;
        self.mail
            .retain_copy(group_id_b64, key, Zeroizing::new(raw.clone()));
        Ok(raw)
    }
}
