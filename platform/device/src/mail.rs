//! Work on a transient vault. Host must atomically commit protect() on
//! success before transmitting or acknowledging. Discard it on any error.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};

#[derive(Default)]
pub(super) struct Mail {
    cache: VecDeque<([u8; 32], Zeroizing<String>)>,
    queued: BTreeMap<String, String>,
}
const CACHE_BYTES: usize = 1024 * 1024;
const OUTBOX_BYTES: usize = 1024 * 1024;
const MAX_PENDING: usize = 32;

fn fingerprint(packet: &Message) -> Result<[u8; 32]> {
    Ok(Sha256::digest(input(b"daydream-cached-message-v1\0", packet)?).into())
}
impl Mail {
    fn cache(&mut self, packet: &Message, body: Zeroizing<String>) -> Result<()> {
        self.cache.push_back((fingerprint(packet)?, body));
        while self.cache.len() > 512 || self.cache_size() > CACHE_BYTES {
            self.cache.pop_front();
        }
        Ok(())
    }
    fn cache_size(&self) -> usize {
        self.cache.iter().map(|(_, x)| 36 + x.len()).sum()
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
        for (hash, text) in &self.cache {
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
            m.cache.push_back((r.take()?, Zeroizing::new(string(r)?)));
        }
        let n = r.num()? as usize;
        require(n <= MAX_PENDING, Error::Invalid)?;
        for _ in 0..n {
            let id = string(r)?;
            require(
                label(&id) && m.queued.insert(id, string(r)?).is_none(),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    device: Device,
    key: PreKey,
}

#[wasm_bindgen]
impl DeviceVault {
    /// Assemble a complete delivery before publishing any sender state.
    pub fn prepare(
        &mut self,
        context: &str,
        recipients: &str,
        message_id: &str,
        text: String,
        now: i64,
        file: Option<String>,
    ) -> Result<String> {
        let ctx: Context = parse(context)?;
        let idx = ctx.index(&self.identity.device)?;
        let body = Zeroizing::new(text);
        require(
            label(message_id)
                && self.mail.queued.len() < MAX_PENDING
                && !self.mail.queued.contains_key(message_id),
            Error::Invalid,
        )?;
        require(recipients.len() <= 256 * 1024, Error::Invalid)?;
        let peers: Vec<Recipient> = serde_json::from_str(recipients).map_err(|_| Error::Invalid)?;
        require(peers.len() <= 127, Error::Invalid)?;
        let mut grants = Vec::new();
        for peer in peers {
            let data = self.grant(context, &wire(&peer.device)?, &wire(&peer.key)?, now)?;
            grants.push(parse::<Envelope>(&data)?);
        }
        if !self.outgoing.contains_key(&idx) {
            require(self.outgoing.len() < MAX_CHAINS, Error::Invalid)?;
            self.outgoing.insert(idx, Chain::fresh()?);
        }
        let packet = Message::seal_payload(
            &self.identity,
            self.outgoing.get_mut(&idx).ok_or(Error::MissingKey)?,
            &ctx.identifier()?,
            message_id,
            body.to_string(),
            *random()?,
            file,
        )?;
        self.mail.cache(&packet, body)?;
        let delivery =
            wire(&json!({"context":parse::<Value>(context)?,"packet":packet,"grants":grants}))?;
        require(
            self.mail.queue_size() + 8 + message_id.len() + delivery.len() <= OUTBOX_BYTES,
            Error::Invalid,
        )?;
        self.mail
            .queued
            .insert(message_id.to_owned(), delivery.clone());
        Ok(delivery)
    }
    pub fn delivery(
        &mut self,
        context: &str,
        message_id: &str,
        acknowledge: bool,
    ) -> Result<String> {
        let s = self.mail.queued.get(message_id).ok_or(Error::MissingKey)?;
        let value: Value = serde_json::from_str(s).map_err(|_| Error::Invalid)?;
        require(
            value["context"] == parse::<Value>(context)?,
            Error::Untrusted,
        )?;
        if acknowledge {
            self.mail.queued.remove(message_id);
            Ok(String::new())
        } else {
            Ok(s.clone())
        }
    }
    pub fn reopen(
        &mut self,
        context: &str,
        sender: &str,
        envelope: &str,
        message: &str,
    ) -> Result<String> {
        let ctx: Context = parse(context)?;
        let source: Device = parse(sender)?;
        let packet: Message = parse(message)?;
        packet.verify(&source, &ctx.identifier()?)?;
        let expected = fingerprint(&packet)?;
        if let Some((_, value)) = self.mail.cache.iter().find(|(key, _)| *key == expected) {
            return Ok(value.to_string());
        }
        if source == self.identity.device {
            return Err(Error::MissingKey);
        }
        if !self.incoming.contains_key(&ctx.index(&source)?) {
            self.accept(context, sender, envelope)?;
        }
        let body = self.receive(context, sender, message)?;
        self.mail.cache(&packet, Zeroizing::new(body.clone()))?;
        Ok(body)
    }
}
