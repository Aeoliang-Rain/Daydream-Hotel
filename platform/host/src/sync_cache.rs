//! In-memory cache for per-privacy-object auto-sync keys (`V28` / `S3.12`).
//!
//! Lifetime guarantees:
//! - `Once`: never retained across calls; evicted on arrival or immediately returned as
//!   `Zeroizing<[u8; 32]>` for one-shot consumption and zeroized on drop.
//! - `Running`: bound to an exact active `run_id`; evicted and zeroized on `discard_run`,
//!   `discard_object`, `discard_dream`, `discard_all`, or cache drop.
//! - `Remember`: retained across runs for the exact `(instance, user, dream, local_digest,
//!   object_id, version)`; evicted and zeroized on `discard_object`, `local_digest` change,
//!   version rotation, `discard_dream`, `discard_all`, or cache drop.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use daydream_device::sync_cipher::{SyncCiphertext, SyncItemScope, SyncObjectKey};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
mod pages;
use pages::{Batch, Edition, Grant};
use zeroize::Zeroizing;

const MAX_SYNC_CACHE_ENTRIES: usize = 1024;
const MAX_SYNC_ONCE_ENTRIES: usize = 64;
const MAX_SYNC_PACKET_OBJECTS: usize = 64;
const MAX_SYNC_PACKET_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncKeyMode {
    Once,
    Running,
    Remember,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncKeyScope {
    pub instance: String,
    pub user: String,
    pub dream: String,
    pub local_digest: String,
    pub object_id: String,
}

impl SyncKeyScope {
    pub fn new(
        instance: impl Into<String>,
        user: impl Into<String>,
        dream: impl Into<String>,
        local_digest: impl Into<String>,
        object_id: impl Into<String>,
    ) -> Self {
        Self {
            instance: instance.into(),
            user: user.into(),
            dream: dream.into(),
            local_digest: local_digest.into(),
            object_id: object_id.into(),
        }
    }

    fn is_valid(&self) -> bool {
        valid_field(&self.instance)
            && valid_field(&self.user)
            && valid_field(&self.dream)
            && valid_field(&self.local_digest)
            && valid_field(&self.object_id)
    }

    fn same_object(&self, other: &Self) -> bool {
        self.instance == other.instance
            && self.user == other.user
            && self.dream == other.dream
            && self.object_id == other.object_id
    }
}

fn valid_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

struct CachedSyncKey {
    version: u64,
    resource: Option<String>,
    grant: Option<Grant>,
    mode: SyncKeyMode,
    run_id: Option<String>,
    seq: u64,
    key: Zeroizing<[u8; 32]>,
}

struct CachedOnceKey {
    version: u64,
    resource: Option<String>,
    grant: Option<Grant>,
    run_id: Option<String>,
    seq: u64,
    key: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SyncPacketKey {
    instance: String,
    user: String,
    dream: String,
    resource: String,
}

#[derive(Clone, Debug)]
struct CachedSyncObject {
    edition: Edition,
    kind: String,
    object_id: String,
    local_digests: BTreeSet<String>,
    key_version: u64,
    packets: Vec<SyncCiphertext>,
    approx_bytes: usize,
    seq: u64,
}

fn estimate_packet_bytes(pkt: &SyncCiphertext) -> usize {
    pkt.format.len()
        + pkt.nonce_b64.len()
        + pkt.ciphertext_b64.len()
        + pkt.scope.instance_id.len()
        + pkt.scope.user_id.len()
        + pkt.scope.dream_id.len()
        + pkt.scope.object_id.len()
        + pkt.scope.item_id.len()
        + 128
}

#[derive(Default)]
pub struct SyncKeyCache {
    entries: BTreeMap<SyncKeyScope, CachedSyncKey>,
    once_slots: BTreeMap<SyncKeyScope, CachedOnceKey>,
    packets: BTreeMap<SyncPacketKey, CachedSyncObject>,
    pending: BTreeMap<SyncPacketKey, Batch>,
    packet_bytes: usize,
    invalidations: u64,
    seq: u64,
}

impl std::fmt::Debug for SyncKeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncKeyCache")
            .field("entries", &self.entries.len())
            .field("once_slots", &self.once_slots.len())
            .field("packets", &self.packets.len())
            .field("packet_bytes", &self.packet_bytes)
            .finish()
    }
}

impl Drop for SyncKeyCache {
    fn drop(&mut self) {
        self.discard_all();
    }
}

impl SyncKeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn packet_object_count(&self) -> usize {
        self.packets.len()
    }

    pub fn packet_bytes_used(&self) -> usize {
        self.packet_bytes
    }

    pub(crate) fn revision(&self) -> u64 {
        self.invalidations
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn recompute_packet_bytes(&mut self) {
        self.packet_bytes = self
            .packets
            .values()
            .fold(0usize, |acc, obj| acc.saturating_add(obj.approx_bytes));
    }

    /// Inserts or consumes a 32-byte sync key according to `mode`.
    ///
    /// - Rejects invalid scopes, `version == 0`, missing/empty `run_id` for `Running`,
    ///   and version downgrades (`version < existing.version` for the same object).
    /// - Evicts and zeroizes any prior entry for the same `(instance, user, dream, object_id)`
    ///   (handling version bumps, `local_digest` upgrades, and mode changes).
    /// - `SyncKeyMode::Once` is never retained; returns `Some(key)` for immediate one-time use.
    pub fn put(
        &mut self,
        scope: SyncKeyScope,
        version: u64,
        mode: SyncKeyMode,
        run_id: Option<&str>,
        key: Zeroizing<[u8; 32]>,
    ) -> Option<Zeroizing<[u8; 32]>> {
        if !scope.is_valid() || version == 0 {
            return None;
        }
        let bound_run = match mode {
            SyncKeyMode::Running => {
                let run = run_id.filter(|r| valid_field(r))?;
                Some(run.to_owned())
            }
            SyncKeyMode::Once | SyncKeyMode::Remember => None,
        };
        // Reject version downgrades for the same privacy object.
        if self
            .entries
            .iter()
            .any(|(existing_scope, entry)| existing_scope.same_object(&scope) && entry.version > version)
            || self
                .once_slots
                .iter()
                .any(|(existing_scope, entry)| existing_scope.same_object(&scope) && entry.version > version)
        {
            return None;
        }
        // Evict any prior key for this object (old version, old local_digest, or replaced mode).
        self.entries
            .retain(|existing_scope, _| !existing_scope.same_object(&scope));
        self.once_slots
            .retain(|existing_scope, _| !existing_scope.same_object(&scope));
        if mode == SyncKeyMode::Once {
            return Some(key);
        }
        if self.entries.len() >= MAX_SYNC_CACHE_ENTRIES
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest);
        }
        let seq = self.next_seq();
        let stored = Zeroizing::new(*key);
        self.entries.insert(
            scope,
            CachedSyncKey {
                version,
                resource: None,
                grant: None,
                mode,
                run_id: bound_run,
                seq,
                key: stored,
            },
        );
        Some(key)
    }

    /// Stores a single-consume `Once` sync key bound to `(scope, run_id, version)` inside
    /// host memory so the raw key never crosses into the WebView renderer.
    pub fn put_once_slot(
        &mut self,
        scope: SyncKeyScope,
        version: u64,
        run_id: Option<&str>,
        key: Zeroizing<[u8; 32]>,
    ) -> bool {
        if !scope.is_valid() || version == 0 {
            return false;
        }
        let bound_run = match run_id {
            Some(r) => {
                if !valid_field(r) {
                    return false;
                }
                Some(r.to_owned())
            }
            None => None,
        };
        if self
            .entries
            .iter()
            .any(|(existing_scope, entry)| existing_scope.same_object(&scope) && entry.version > version)
            || self
                .once_slots
                .iter()
                .any(|(existing_scope, entry)| existing_scope.same_object(&scope) && entry.version > version)
        {
            return false;
        }
        self.entries
            .retain(|existing_scope, _| !existing_scope.same_object(&scope));
        self.once_slots
            .retain(|existing_scope, _| !existing_scope.same_object(&scope));
        if self.once_slots.len() >= MAX_SYNC_ONCE_ENTRIES
            && let Some(oldest) = self
                .once_slots
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone())
        {
            self.once_slots.remove(&oldest);
        }
        let seq = self.next_seq();
        self.once_slots.insert(
            scope,
            CachedOnceKey {
                version,
                resource: None,
                grant: None,
                run_id: bound_run,
                seq,
                key,
            },
        );
        true
    }

    /// Consumes (removes and zeroizes) a single-use `Once` slot bound to `(scope, run_id, version)`.
    pub fn take_once_object_key(
        &mut self,
        scope: &SyncKeyScope,
        version: u64,
        run_id: Option<&str>,
    ) -> Option<SyncObjectKey> {
        if version == 0 {
            return None;
        }
        let matches = self
            .once_slots
            .get(scope)
            .is_some_and(|slot| slot.version == version && slot.run_id.as_deref() == run_id);
        if !matches {
            return None;
        }
        let consumed = self.once_slots.remove(scope)?;
        SyncObjectKey::from_raw(&scope.object_id, version, *consumed.key).ok()
    }

    /// Consumes a `Once` sync key without retaining it in the cache.
    pub fn consume_once(
        &mut self,
        scope: &SyncKeyScope,
        version: u64,
        key: Zeroizing<[u8; 32]>,
    ) -> Option<Zeroizing<[u8; 32]>> {
        self.put(scope.clone(), version, SyncKeyMode::Once, None, key)
    }

    /// Retrieves a cached sync key ONLY when `(instance, user, dream, local_digest, object_id)`
    /// and `version` match exactly (and `run_id` matches for `Running` keys).
    pub fn get(
        &self,
        scope: &SyncKeyScope,
        version: u64,
        run_id: Option<&str>,
    ) -> Option<Zeroizing<[u8; 32]>> {
        if version == 0 {
            return None;
        }
        let entry = self.entries.get(scope)?;
        if entry.version != version {
            return None;
        }
        match entry.mode {
            SyncKeyMode::Once => None,
            SyncKeyMode::Running => {
                if run_id.is_some() && entry.run_id.as_deref() == run_id {
                    Some(Zeroizing::new(*entry.key))
                } else {
                    None
                }
            }
            SyncKeyMode::Remember => Some(Zeroizing::new(*entry.key)),
        }
    }

    /// Convenience helper returning a `SyncObjectKey` bound to `(object_id, version)`.
    pub fn get_object_key(
        &self,
        scope: &SyncKeyScope,
        version: u64,
        run_id: Option<&str>,
    ) -> Option<SyncObjectKey> {
        let raw = self.get(scope, version, run_id)?;
        SyncObjectKey::from_raw(&scope.object_id, version, *raw).ok()
    }

    /// Evicts and zeroizes all `Running` keys and `Once` slots bound to `run_id`. `Remember` keys survive.
    pub fn discard_run(&mut self, run_id: &str) -> usize {
        self.invalidations = self.invalidations.wrapping_add(1);
        let before = self.entries.len();
        self.entries.retain(|_, entry| {
            !(entry.mode == SyncKeyMode::Running && entry.run_id.as_deref() == Some(run_id))
        });
        self.once_slots
            .retain(|_, entry| entry.run_id.as_deref() != Some(run_id));
        before - self.entries.len()
    }

    /// Evicts and zeroizes all keys, once slots, and cached packets for the given
    /// `(instance, user, dream, object_id)` across every `local_digest`, `mode`, `run_id`, and `version`.
    pub fn discard_object(
        &mut self,
        instance: &str,
        user: &str,
        dream: &str,
        object_id: &str,
    ) -> usize {
        self.invalidations = self.invalidations.wrapping_add(1);
        let before = self.entries.len();
        self.entries.retain(|scope, _| {
            !(scope.instance == instance
                && scope.user == user
                && scope.dream == dream
                && scope.object_id == object_id)
        });
        self.once_slots.retain(|scope, _| {
            !(scope.instance == instance
                && scope.user == user
                && scope.dream == dream
                && scope.object_id == object_id)
        });
        self.pending.retain(|k, _| {
            !(k.instance == instance && k.user == user && k.dream == dream)
        });
        self.packets.retain(|k, obj| {
            !(k.instance == instance
                && k.user == user
                && k.dream == dream
                && obj.object_id == object_id)
        });
        self.recompute_packet_bytes();
        before - self.entries.len()
    }

    /// Evicts and zeroizes all keys, once slots, and cached packets matching
    /// `(instance, optional user, object_id)`, used when `forgetPrivacy` identifies the
    /// privacy object by UUID without repeating `dream`.
    pub fn discard_object_id(
        &mut self,
        instance: &str,
        user: Option<&str>,
        object_id: &str,
    ) -> usize {
        self.invalidations = self.invalidations.wrapping_add(1);
        let before = self.entries.len();
        self.entries.retain(|scope, _| {
            !(scope.instance == instance
                && scope.object_id == object_id
                && user.is_none_or(|u| scope.user == u))
        });
        self.once_slots.retain(|scope, _| {
            !(scope.instance == instance
                && scope.object_id == object_id
                && user.is_none_or(|u| scope.user == u))
        });
        self.pending.retain(|k, _| {
            !(k.instance == instance && user.is_none_or(|u| k.user == u))
        });
        self.packets.retain(|k, obj| {
            !(k.instance == instance
                && obj.object_id == object_id
                && user.is_none_or(|u| k.user == u))
        });
        self.recompute_packet_bytes();
        before - self.entries.len()
    }

    /// A record-policy denial may name a resource before we know its object
    /// UUID. Invalidate all of its grants, including in-flight replies. The
    /// encrypted copy alone cannot authorize an offline read.
    pub(crate) fn discard_resource(
        &mut self,
        instance: &str,
        user: &str,
        dream: &str,
        resource: &str,
    ) {
        self.invalidations = self.invalidations.wrapping_add(1);
        let keep = |key: &SyncKeyScope, name: Option<&str>| {
            key.instance != instance
                || key.user != user
                || key.dream != dream
                || name != Some(resource)
        };
        self.entries.retain(|k, e| keep(k, e.resource.as_deref()));
        self.once_slots.retain(|k, e| keep(k, e.resource.as_deref()));
        // A full pull may be reporting a paused resource on this very
        // page. The server binds its continuation to the policy revision.
        self.pending.retain(|k, _| {
            k.instance != instance || k.user != user || k.dream != dream || k.resource != resource
        });
    }

    /// Evicts and zeroizes all keys, once slots, and cached packets belonging to a revoked or withdrawn dream.
    pub fn discard_dream(&mut self, instance: &str, user: Option<&str>, dream: &str) -> usize {
        self.invalidations = self.invalidations.wrapping_add(1);
        let before = self.entries.len();
        self.entries.retain(|scope, _| {
            !(scope.instance == instance
                && scope.dream == dream
                && user.is_none_or(|u| scope.user == u))
        });
        self.once_slots.retain(|scope, _| {
            !(scope.instance == instance
                && scope.dream == dream
                && user.is_none_or(|u| scope.user == u))
        });
        self.pending.retain(|k, _| {
            !(k.instance == instance && k.dream == dream && user.is_none_or(|u| k.user == u))
        });
        self.packets.retain(|k, _| {
            !(k.instance == instance
                && k.dream == dream
                && user.is_none_or(|u| k.user == u))
        });
        self.recompute_packet_bytes();
        before - self.entries.len()
    }

    /// Evicts and zeroizes every cached sync key, once slot, and ciphertext packet.
    pub fn discard_all(&mut self) -> usize {
        self.invalidations = self.invalidations.wrapping_add(1);
        let count = self.entries.len();
        self.entries.clear();
        self.once_slots.clear();
        self.packets.clear();
        self.pending.clear();
        self.packet_bytes = 0;
        count
    }

    /// Exports only encrypted `SyncCiphertext` envelopes for offline/restart persistence
    /// (zero plaintext, zero keys).
    pub fn export_dream_packets(&self, instance: &str, user: &str, dream: &str) -> Value {
        let objects: Vec<Value> = self
            .packets
            .iter()
            .filter(|(k, _)| k.instance == instance && k.user == user && k.dream == dream)
            .map(|(k, v)| {
                json!({
                    "objectId": v.object_id,
                    "resource": k.resource,
                    "kind": v.kind,
                    "digest": v.edition.digest,
                    "epoch": v.edition.epoch,
                    "localDigests": v.local_digests,
                    "keyVersion": v.key_version,
                    "items": v.packets,
                })
            })
            .collect();
        json!({"objects": objects})
    }

    /// Opens cached server-sealed `SyncCiphertext` packets ONLY when the caller has
    /// an authorized `SyncObjectKey` matching the exact `(instance, user, dream,
    /// local_digest, object_id, key_version)` (cached in `SyncKeyCache`, consumed once
    /// from the host-only `Once` slot, or supplied directly in internal tests).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_cached_object(
        &mut self,
        instance: &str,
        user: &str,
        dream: &str,
        resource: &str,
        local_digest: &str,
        run_id: Option<&str>,
        once_key: Option<(u64, Zeroizing<[u8; 32]>)>,
    ) -> Result<Value, &'static str> {
        let pk = SyncPacketKey {
            instance: instance.to_owned(),
            user: user.to_owned(),
            dream: dream.to_owned(),
            resource: resource.to_owned(),
        };
        let next_seq = self.next_seq();
        let (object_id, cached_digest, key_version) = {
            let Some(cached) = self.packets.get_mut(&pk) else {
                return Err("SYNC_CACHE_EMPTY");
            };
            cached.seq = next_seq;
            (
                cached.object_id.clone(),
                cached.local_digests.clone(),
                cached.key_version,
            )
        };
        if !cached_digest.contains(local_digest) {
            return Err("SYNC_KEY_REQUIRED");
        }
        let scope = SyncKeyScope::new(instance, user, dream, local_digest, &object_id);
        // Bind the requested local resource to the name that received
        // consent, even if another cache slot references the same object.
        let authorized_resource = self
            .entries
            .get(&scope)
            .and_then(|entry| entry.resource.as_deref())
            .or_else(|| {
                self.once_slots
                    .get(&scope)
                    .and_then(|entry| entry.resource.as_deref())
            });
        if authorized_resource.is_some_and(|expected| expected != resource) {
            return Err("SYNC_KEY_REQUIRED");
        }
        let object_key = if let Some((ver, raw)) = once_key {
            if ver != key_version {
                return Err("SYNC_KEY_REQUIRED");
            }
            SyncObjectKey::from_raw(&object_id, ver, *raw).map_err(|_| "SYNC_KEY_REQUIRED")?
        } else if let Some(cached_key) = self.get_object_key(&scope, key_version, run_id) {
            cached_key
        } else if let Some(once_slot_key) = self.take_once_object_key(&scope, key_version, run_id) {
            once_slot_key
        } else {
            return Err("SYNC_KEY_REQUIRED");
        };
        let Some(cached) = self.packets.get(&pk) else {
            return Err("SYNC_CACHE_EMPTY");
        };
        let mut decrypted = Vec::with_capacity(cached.packets.len());
        for pkt in &cached.packets {
            // Item coordinates are discovered by the pull, not supplied by
            // the renderer. Rebind the object to the approved host context.
            let expected = SyncItemScope {
                instance_id: instance.to_owned(),
                user_id: user.to_owned(),
                dream_id: dream.to_owned(),
                object_id: object_key.object_id.clone(),
                key_version: object_key.key_version,
                item_id: pkt.scope.item_id.clone(),
                revision: pkt.scope.revision,
            };
            let plain = object_key
                .open_item(pkt, &expected)
                .map_err(|_| "SYNC_CIPHERTEXT_CORRUPT")?;
            let val: Value =
                serde_json::from_slice(&plain).map_err(|_| "SYNC_CIPHERTEXT_CORRUPT")?;
            decrypted.push(json!({
                "itemId": pkt.scope.item_id,
                "revision": pkt.scope.revision,
                "value": val,
            }));
        }
        Ok(json!({
            "objectId": object_id,
            "resource": resource,
            "keyVersion": key_version,
            "items": decrypted,
        }))
    }

    /// Processes host RPC traffic for `endPrivacyRun`, `forgetPrivacy` (`discardSyncKey`),
    /// and approved `privacyRead` responses carrying `syncKey`.
    pub(crate) fn observe_rpc(
        &mut self,
        instance: &str,
        user: Option<&str>,
        cmd: &str,
        data: &Value,
        value: &Value,
    ) {
        if cmd == "syncPull" {
            if let (Some(owner), Some(dream), Some(paused)) =
                (user, data["dream"].as_str(), value["paused"].as_array())
            {
                for item in paused {
                    if let Some(resource) = item["resource"].as_str() {
                        self.discard_resource(instance, owner, dream, resource);
                    }
                }
            }
            return;
        }
        if cmd == "endPrivacyRun" {
            if let Some(run_id) = data["run"].as_str() {
                self.discard_run(run_id);
            }
            return;
        }
        if cmd == "forgetPrivacy"
            || value["discardSyncKey"] == true
            || value["actionTaken"]["discardSyncKey"] == true
        {
            if let Some(object_id) = value["objectId"]
                .as_str()
                .or_else(|| value["actionTaken"]["objectId"].as_str())
                .or_else(|| data["object"].as_str())
            {
                if let (Some(u), Some(dream)) = (user, data["dream"].as_str()) {
                    self.discard_object(instance, u, dream, object_id);
                } else {
                    self.discard_object_id(instance, user, object_id);
                }
            } else {
                self.discard_all();
            }
            return;
        }
        if cmd == "privacyRead"
            && value["state"] == "approved"
            && let Some(sk) = value.get("syncKey").filter(|v| v.is_object())
        {
            let Some(u) = user else { return };
            let Some(dream) = data["dream"].as_str() else {
                return;
            };
            let Some(resource) = data["resource"].as_str().filter(|r| valid_field(r)) else {
                return;
            };
            let Some(local_digest) = sk["localDigest"].as_str() else { return };
            let Some(object_id) = sk["objectId"].as_str() else { return };
            let Some(grant) = Grant::verified(data, sk) else { return };
            let Some(version) = sk["version"].as_u64().filter(|&v| v > 0) else {
                return;
            };
            let Some(key_b64) = sk["keyB64"].as_str() else {
                return;
            };
            let Some(key) = decode_sync_key_b64(key_b64) else {
                return;
            };
            let mode = match sk["mode"].as_str() {
                Some("running") => SyncKeyMode::Running,
                Some("remember") => SyncKeyMode::Remember,
                Some("once") if data["operation"] == json!({"kind":"authorizeCacheRead"})
                    && value["value"] == json!({"authorized":true}) => SyncKeyMode::Once,
                _ => return,
            };
            let run_id = data["run"].as_str();
            let scope = SyncKeyScope::new(instance, u, dream, local_digest, object_id);
            if mode == SyncKeyMode::Once {
                if self.put_once_slot(scope.clone(), version, run_id, key)
                    && let Some(slot) = self.once_slots.get_mut(&scope)
                {
                    slot.resource = Some(resource.to_owned());
                    slot.grant = Some(grant);
                }
            } else if self
                .put(scope.clone(), version, mode, run_id, key)
                .is_some()
                && let Some(entry) = self.entries.get_mut(&scope)
            {
                entry.resource = Some(resource.to_owned());
                entry.grant = Some(grant);
            }
        }
    }
}

fn decode_sync_key_b64(raw: &str) -> Option<Zeroizing<[u8; 32]>> {
    if raw.len() > 48 {
        return None;
    }
    let mut buf = Zeroizing::new([0u8; 36]);
    let n = STANDARD.decode_slice(raw, buf.as_mut()).ok()?;
    if n != 32 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&buf[..32]);
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use daydream_device::{
        Error as DeviceError,
        sync_cipher::{SyncItemScope, SyncObjectKey},
    };
    use serde_json::json;

    fn sample_scope(object_id: &str, local_digest: &str) -> SyncKeyScope {
        SyncKeyScope::new("inst-1", "user-1", "dream-1", local_digest, object_id)
    }

    #[test]
    fn once_mode_is_never_retained_and_evicts_prior_entry() {
        let mut cache = SyncKeyCache::new();
        let scope = sample_scope("obj-diary", "digest-a");
        let k1 = Zeroizing::new([0x11u8; 32]);

        let consumed = cache
            .consume_once(&scope, 1, Zeroizing::new(*k1))
            .expect("once key should be returned for single-shot consumption");
        assert_eq!(*consumed, *k1);
        assert!(cache.is_empty());
        assert!(cache.get(&scope, 1, None).is_none());
        assert!(cache.get(&scope, 1, Some("run-1")).is_none());

        // If a prior Remember key existed at v1 and a Once key arrives at v2, the stale v1 key is evicted.
        assert!(cache
            .put(scope.clone(), 1, SyncKeyMode::Remember, None, Zeroizing::new(*k1))
            .is_some());
        assert_eq!(cache.len(), 1);
        let k2 = Zeroizing::new([0x22u8; 32]);
        let consumed2 = cache
            .put(scope.clone(), 2, SyncKeyMode::Once, Some("run-1"), Zeroizing::new(*k2))
            .unwrap();
        assert_eq!(*consumed2, *k2);
        assert!(cache.is_empty());
        assert!(cache.get(&scope, 1, None).is_none());
        assert!(cache.get(&scope, 2, None).is_none());
    }

    #[test]
    fn running_mode_is_bound_to_run_id_and_cleared_on_discard_run() {
        let mut cache = SyncKeyCache::new();
        let scope_a = sample_scope("obj-a", "digest-a");
        let scope_b = sample_scope("obj-b", "digest-a");
        let key_a = Zeroizing::new([0x33u8; 32]);
        let key_b = Zeroizing::new([0x44u8; 32]);

        // Running without a run_id is rejected.
        assert!(cache
            .put(scope_a.clone(), 1, SyncKeyMode::Running, None, Zeroizing::new(*key_a))
            .is_none());
        assert!(cache.is_empty());

        assert!(cache
            .put(
                scope_a.clone(),
                1,
                SyncKeyMode::Running,
                Some("run-1"),
                Zeroizing::new(*key_a),
            )
            .is_some());
        assert!(cache
            .put(
                scope_b.clone(),
                1,
                SyncKeyMode::Running,
                Some("run-2"),
                Zeroizing::new(*key_b),
            )
            .is_some());

        // Exact run_id match succeeds; wrong/missing run_id fails closed.
        assert_eq!(cache.get(&scope_a, 1, Some("run-1")).as_deref(), Some(&*key_a));
        assert!(cache.get(&scope_a, 1, Some("run-2")).is_none());
        assert!(cache.get(&scope_a, 1, None).is_none());

        // discard_run evicts only run-1, leaving run-2 intact.
        assert_eq!(cache.discard_run("run-1"), 1);
        assert!(cache.get(&scope_a, 1, Some("run-1")).is_none());
        assert_eq!(cache.get(&scope_b, 1, Some("run-2")).as_deref(), Some(&*key_b));
        assert_eq!(cache.discard_run("run-2"), 1);
        assert!(cache.is_empty());
    }

    #[test]
    fn remember_mode_survives_discard_run_and_clears_on_object_digest_version_and_all() {
        let mut cache = SyncKeyCache::new();
        let scope_v1 = sample_scope("obj-diary", "digest-1");
        let scope_other_digest = sample_scope("obj-diary", "digest-2");
        let scope_other_obj = sample_scope("obj-health", "digest-1");
        let k1 = Zeroizing::new([0x55u8; 32]);
        let k2 = Zeroizing::new([0x66u8; 32]);
        let k_health = Zeroizing::new([0x77u8; 32]);

        assert!(cache
            .put(
                scope_v1.clone(),
                1,
                SyncKeyMode::Remember,
                Some("run-1"),
                Zeroizing::new(*k1),
            )
            .is_some());
        assert!(cache
            .put(
                scope_other_obj.clone(),
                1,
                SyncKeyMode::Remember,
                None,
                Zeroizing::new(*k_health),
            )
            .is_some());

        // Remember survives discard_run across runs.
        assert_eq!(cache.discard_run("run-1"), 0);
        assert_eq!(cache.get(&scope_v1, 1, Some("run-99")).as_deref(), Some(&*k1));
        assert_eq!(cache.get(&scope_v1, 1, None).as_deref(), Some(&*k1));

        // Mismatched local_digest or version returns None (never falls back).
        assert!(cache.get(&scope_other_digest, 1, None).is_none());
        assert!(cache.get(&scope_v1, 2, None).is_none());

        // Version bump evicts v1 and rejects downgrade back to v1.
        assert!(cache
            .put(
                scope_v1.clone(),
                2,
                SyncKeyMode::Remember,
                None,
                Zeroizing::new(*k2),
            )
            .is_some());
        assert!(cache.get(&scope_v1, 1, None).is_none());
        assert_eq!(cache.get(&scope_v1, 2, None).as_deref(), Some(&*k2));
        assert!(cache
            .put(
                scope_v1.clone(),
                1,
                SyncKeyMode::Remember,
                None,
                Zeroizing::new(*k1),
            )
            .is_none());
        assert_eq!(cache.get(&scope_v1, 2, None).as_deref(), Some(&*k2));

        // local_digest upgrade for the same object evicts the older digest's key.
        let k3 = Zeroizing::new([0x88u8; 32]);
        assert!(cache
            .put(
                scope_other_digest.clone(),
                2,
                SyncKeyMode::Remember,
                None,
                Zeroizing::new(*k3),
            )
            .is_some());
        assert!(cache.get(&scope_v1, 2, None).is_none());
        assert_eq!(cache.get(&scope_other_digest, 2, None).as_deref(), Some(&*k3));

        // discard_object removes only obj-diary; obj-health remains until discard_all.
        assert_eq!(cache.discard_object("inst-1", "user-1", "dream-1", "obj-diary"), 1);
        assert!(cache.get(&scope_other_digest, 2, None).is_none());
        assert_eq!(cache.get(&scope_other_obj, 1, None).as_deref(), Some(&*k_health));

        assert_eq!(cache.discard_all(), 1);
        assert!(cache.is_empty());
        assert!(cache.get(&scope_other_obj, 1, None).is_none());
    }

    #[test]
    fn sync_object_key_roundtrip_cross_object_isolation_and_post_rotation_rejection() {
        let mut cache = SyncKeyCache::new();
        let diary_v1 = SyncObjectKey::generate("obj-diary", 1).unwrap();
        let health_v1 = SyncObjectKey::generate("obj-health", 1).unwrap();

        let diary_scope = sample_scope("obj-diary", "digest-1");
        let health_scope = sample_scope("obj-health", "digest-1");

        cache
            .put(
                diary_scope.clone(),
                diary_v1.key_version,
                SyncKeyMode::Remember,
                None,
                Zeroizing::new(*diary_v1.as_bytes()),
            )
            .unwrap();
        cache
            .put(
                health_scope.clone(),
                health_v1.key_version,
                SyncKeyMode::Running,
                Some("run-1"),
                Zeroizing::new(*health_v1.as_bytes()),
            )
            .unwrap();

        let item_scope_v1 = SyncItemScope {
            instance_id: "inst-1".into(),
            user_id: "user-1".into(),
            dream_id: "dream-1".into(),
            object_id: "obj-diary".into(),
            key_version: 1,
            item_id: "note-1".into(),
            revision: 1,
        };
        let packet_v1 = diary_v1
            .seal_item(item_scope_v1.clone(), b"private diary entry")
            .unwrap();

        // Cached diary key decrypts diary packet.
        let cached_diary_v1 = cache.get_object_key(&diary_scope, 1, None).unwrap();
        assert_eq!(
            &*cached_diary_v1
                .open_item(&packet_v1, &item_scope_v1)
                .unwrap(),
            b"private diary entry"
        );

        // Cached health key CANNOT decrypt diary packet (cross-object isolation).
        let cached_health_v1 = cache
            .get_object_key(&health_scope, 1, Some("run-1"))
            .unwrap();
        assert_eq!(
            cached_health_v1
                .open_item(&packet_v1, &item_scope_v1)
                .unwrap_err(),
            DeviceError::Untrusted
        );

        // Revocation rotates diary key to v2 and discards v1 from cache.
        let diary_v2 = diary_v1.rotate().unwrap();
        let mut item_scope_v2 = item_scope_v1;
        item_scope_v2.key_version = 2;
        item_scope_v2.revision = 2;
        let packet_v2 = diary_v2
            .seal_item(item_scope_v2.clone(), b"post-rotation entry")
            .unwrap();

        // Stale v1 key fails to open post-rotation v2 packet.
        assert_eq!(
            cached_diary_v1
                .open_item(&packet_v2, &item_scope_v2)
                .unwrap_err(),
            DeviceError::Untrusted
        );

        // Server discard + v2 release evicts v1 from cache and serves v2 cleanly.
        assert_eq!(cache.discard_object("inst-1", "user-1", "dream-1", "obj-diary"), 1);
        assert!(cache.get_object_key(&diary_scope, 1, None).is_none());

        cache
            .put(
                diary_scope.clone(),
                diary_v2.key_version,
                SyncKeyMode::Remember,
                None,
                Zeroizing::new(*diary_v2.as_bytes()),
            )
            .unwrap();
        assert!(cache.get_object_key(&diary_scope, 1, None).is_none());
        let cached_diary_v2 = cache.get_object_key(&diary_scope, 2, None).unwrap();
        assert_eq!(
            &*cached_diary_v2
                .open_item(&packet_v2, &item_scope_v2)
                .unwrap(),
            b"post-rotation entry"
        );
    }

    fn grant_expiry() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 3600
    }

    #[test]
    fn observe_rpc_hooks_privacy_read_end_run_and_forget_privacy() {
        let mut cache = SyncKeyCache::new();
        let k_running = [0xA1u8; 32];
        let k_remember = [0xB2u8; 32];
        let k_once = [0xC3u8; 32];

        // 1. An omitted mode never grants consent, even for one use.
        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "privacyRead",
            &json!({"dream":"d1","digest":"dig-1","epoch":1,"issuingModule":"bridge","request":"req","run":"run-1","resource":"res-once"}),
            &json!({
                "state":"approved",
                "value":{},
                "syncKey":{"issuingModule":"bridge","version":1,"localDigest":"dig-1","digest":"dig-1","epoch":1,"expires":grant_expiry(),"keyB64":STANDARD.encode(k_once),"objectId":"obj-once"}
            }),
        );
        assert!(cache.is_empty());

        // 2. privacyRead with running mode is cached for run-1 and cleared on endPrivacyRun.
        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "privacyRead",
            &json!({"dream":"d1","digest":"dig-1","epoch":1,"issuingModule":"bridge","request":"req","run":"run-1","resource":"res-run"}),
            &json!({
                "state":"approved",
                "value":{},
                "syncKey":{"issuingModule":"bridge","version":1,"localDigest":"dig-1","digest":"dig-1","epoch":1,"expires":grant_expiry(),"keyB64":STANDARD.encode(k_running),"objectId":"obj-run","mode":"running"}
            }),
        );
        // 3. privacyRead with remember mode survives endPrivacyRun and is evicted on forgetPrivacy.
        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "privacyRead",
            &json!({"dream":"d1","digest":"dig-1","epoch":1,"issuingModule":"bridge","request":"req","run":"run-1","resource":"res-rem"}),
            &json!({
                "state":"approved",
                "value":{},
                "syncKey":{"issuingModule":"bridge","version":1,"localDigest":"dig-1","digest":"dig-1","epoch":1,"expires":grant_expiry(),"keyB64":STANDARD.encode(k_remember),"objectId":"obj-rem","mode":"remember"}
            }),
        );
        let run_scope = SyncKeyScope::new("inst-1", "user-1", "d1", "dig-1", "obj-run");
        let rem_scope = SyncKeyScope::new("inst-1", "user-1", "d1", "dig-1", "obj-rem");
        assert_eq!(cache.get(&run_scope, 1, Some("run-1")).as_deref(), Some(&k_running));
        assert_eq!(cache.get(&rem_scope, 1, Some("run-1")).as_deref(), Some(&k_remember));

        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "endPrivacyRun",
            &json!({"dream":"d1","run":"run-1"}),
            &json!({"closed":true}),
        );
        assert!(cache.get(&run_scope, 1, Some("run-1")).is_none());
        assert_eq!(cache.get(&rem_scope, 1, None).as_deref(), Some(&k_remember));

        // forgetPrivacy carries only {"object": "..."} and server returns {"discardSyncKey": true}.
        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "forgetPrivacy",
            &json!({"object":"obj-rem"}),
            &json!({"cleared":true,"discardSyncKey":true,"syncKeyVersion":2}),
        );
        assert!(cache.get(&rem_scope, 1, None).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn sync_pull_store_and_open_cached_enforces_consent_isolation_tamper_and_rotation() {
        let mut cache = SyncKeyCache::new();
        let diary_v1 = SyncObjectKey::generate("obj-diary", 1).unwrap();
        let health_v1 = SyncObjectKey::generate("obj-health", 1).unwrap();
        let diary_pkt = diary_v1
            .seal_item(
                SyncItemScope {
                    instance_id: "inst-1".into(),
                    user_id: "user-1".into(),
                    dream_id: "dream-1".into(),
                    object_id: "obj-diary".into(),
                    key_version: 1,
                    item_id: "day1".into(),
                    revision: 1,
                },
                br#"{"kind":"record","value":"sunny-secret"}"#,
            )
            .unwrap();
        let health_pkt = health_v1
            .seal_item(
                SyncItemScope {
                    instance_id: "inst-1".into(),
                    user_id: "user-1".into(),
                    dream_id: "dream-1".into(),
                    object_id: "obj-health".into(),
                    key_version: 1,
                    item_id: "sleep1".into(),
                    revision: 1,
                },
                br#"{"kind":"record","value":"8h-sleep"}"#,
            )
            .unwrap();

        // Client B receives encrypted syncPull before any privacy consent (zero plaintext!).
        let pull_reply = json!({
            "epoch": 1,
            "digest":"pkg-1",
            "dream": "dream-1",
            "objects": [
                {"objectId": "obj-diary", "resource": "diary", "localDigests":["dig-1"], "kind":"database", "keyVersion": 1, "items": [diary_pkt]},
                {"objectId": "obj-health", "resource": "health", "localDigests":["dig-1"], "kind":"database", "keyVersion": 1, "items": [health_pkt]}
            ]
        });
        cache.accept_pull("inst-1", "user-1", &json!({"dream":"dream-1","epoch":1,"digest":"pkg-1","pullId":"pull"}), &pull_reply).unwrap();

        // Before consent, neither object can be decrypted.
        assert_eq!(
            cache.open_cached_object("inst-1", "user-1", "dream-1", "diary", "dig-1", Some("run-1"), None).unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );
        assert_eq!(
            cache.open_cached_object("inst-1", "user-1", "dream-1", "health", "dig-1", Some("run-1"), None).unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );

        // Consent approved ONLY for diary (running mode).
        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "privacyRead",
            &json!({"dream": "dream-1", "digest": "pkg-1", "epoch":1,"issuingModule":"bridge","request":"req","run": "run-1", "resource": "diary"}),
            &json!({
                "state": "approved",
                "value": {},
                "syncKey": {
                    "issuingModule":"bridge",
                    "objectId": "obj-diary",
                    "localDigest": "dig-1",
                    "digest":"pkg-1","epoch":1,"expires":grant_expiry(),
                    "mode": "running",
                    "version": 1,
                    "keyB64": STANDARD.encode(diary_v1.as_bytes()),
                }
            }),
        );
        let opened_diary = cache
            .open_cached_object("inst-1", "user-1", "dream-1", "diary", "dig-1", Some("run-1"), None)
            .unwrap();
        assert_eq!(opened_diary["items"][0]["value"]["value"], "sunny-secret");
        // Health remains unreadable even though diary was approved!
        assert_eq!(
            cache.open_cached_object("inst-1", "user-1", "dream-1", "health", "dig-1", Some("run-1"), None).unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );
        // Supplying diary key directly to open health fails ciphertext authentication!
        assert_eq!(
            cache.open_cached_object(
                "inst-1",
                "user-1",
                "dream-1",
                "health",
                "dig-1",
                Some("run-1"),
                Some((1, Zeroizing::new(*diary_v1.as_bytes()))),
            )
            .unwrap_err(),
            "SYNC_CIPHERTEXT_CORRUPT"
        );

        // Export encrypted packets (zero plaintext), simulate restart, tamper ciphertext -> SYNC_CIPHERTEXT_CORRUPT.
        let exported = cache.export_dream_packets("inst-1", "user-1", "dream-1");
        assert!(!exported.to_string().contains("sunny-secret"));
        let mut tampered_export = exported.clone();
        tampered_export["objects"][0]["items"][0]["ciphertextB64"] = json!(STANDARD.encode(b"invalid encrypted payload"));
        let mut restarted = SyncKeyCache::new();
        restarted.restore_pulled_objects("inst-1", "user-1", "dream-1", tampered_export["objects"].as_array().unwrap());
        assert_eq!(
            restarted.open_cached_object(
                "inst-1",
                "user-1",
                "dream-1",
                "diary",
                "dig-1",
                None,
                Some((1, Zeroizing::new(*diary_v1.as_bytes()))),
            )
            .unwrap_err(),
            "SYNC_CIPHERTEXT_CORRUPT"
        );

        // endPrivacyRun discards running key -> SYNC_KEY_REQUIRED again.
        cache.observe_rpc("inst-1", Some("user-1"), "endPrivacyRun", &json!({"dream": "dream-1", "run": "run-1"}), &json!({"closed": true}));
        assert_eq!(
            cache.open_cached_object("inst-1", "user-1", "dream-1", "diary", "dig-1", Some("run-1"), None).unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );
    }

    #[test]
    fn complete_snapshot_uses_one_grant_for_all_pages_and_never_reopens_it() {
        let mut cache = SyncKeyCache::new();
        let key = SyncObjectKey::generate("object", 7).unwrap();
        let packet = |i: usize| {
            let scope = SyncItemScope {
                instance_id: "instance".into(),
                user_id: "user".into(),
                dream_id: "dream".into(),
                object_id: "object".into(),
                key_version: 7,
                item_id: i.to_string(),
                revision: 1,
            };
            key.seal_item(scope, i.to_string().as_bytes()).unwrap()
        };
        let page = |first, last, next: Option<&str>| {
            json!({"dream":"dream", "digest":"package", "epoch":3, "nextCursor":next,
                "objects":[{"resource":"diary", "objectId":"object", "localDigests":["business","other"],
                "keyVersion":7, "kind":"database", "items":(first..last).map(packet).collect::<Vec<_>>()}]})
        };
        let data = json!({"dream":"dream","digest":"package","epoch":3,"resource":"diary",
            "issuingModule":"bridge","localDigest":"business","pullId":"pull","run":"one","request":"consent",
            "cacheRequest":"consent","operation":{"kind":"authorizeCacheRead"}});
        let approve = |cache: &mut SyncKeyCache, mode: &str| {
            cache.observe_rpc("instance", Some("user"), "privacyRead", &data,
                &json!({"state":"approved","value":{"authorized":true},"syncKey":{
                    "issuingModule":"bridge","localDigest":"business","objectId":"object","digest":"package","epoch":3,
                    "mode":mode,"version":7,"expires":grant_expiry(),"keyB64":STANDARD.encode(key.as_bytes())}}));
        };
        let pull = |cache: &mut SyncKeyCache, request: &Value, out: Value| {
            cache.accept_pull("instance","user",request,&out)
        };
        let read = |cache: &mut SyncKeyCache, request: &Value| {
            cache.read_authorized("instance","user",request)
        };
        let mut continuation = data.clone();
        continuation["cursor"] = json!("second");
        assert_eq!(pull(&mut cache, &data, page(0,128,Some("second"))), Ok(false));
        assert_eq!(read(&mut cache, &data), Err("SYNC_CACHE_EMPTY"));
        let mut wrong = continuation.clone();
        wrong["pullId"] = json!("other");
        assert_eq!(pull(&mut cache, &wrong, page(128,129,None)), Err("PRIVACY_CONTEXT_CHANGED"));
        assert_eq!(pull(&mut cache, &continuation, page(128,129,None)), Ok(true));
        assert_eq!(read(&mut cache, &data), Err("SYNC_KEY_REQUIRED"));
        approve(&mut cache,"once");
        for (attr, changed) in [("digest", json!("other")), ("epoch", json!(4)),
            ("run", json!("other")), ("issuingModule", json!("another")),
            ("localDigest", json!("other")), ("cacheRequest", json!("other"))] {
            let mut request = data.clone();
            request[attr] = changed;
            assert!(read(&mut cache, &request).is_err());
        }
        let result = read(&mut cache, &data).unwrap();
        assert_eq!(result["items"].as_array().unwrap().len(), 129);
        assert_eq!(result["items"][128]["value"], 128);
        assert_eq!(read(&mut cache, &data), Err("SYNC_KEY_REQUIRED"));
        // An interrupted, duplicated or mixing-key refresh cannot replace it.
        assert_eq!(pull(&mut cache, &data, page(0,1,Some("second"))), Ok(false));
        assert_eq!(pull(&mut cache, &continuation, page(0,1,None)), Err("SYNC_PULL_INCOMPLETE"));
        assert_eq!(pull(&mut cache, &data, page(0,1,Some("second"))), Ok(false));
        let mut rotated = page(0,0,None);
        rotated["objects"][0]["keyVersion"] = json!(8);
        assert_eq!(pull(&mut cache,&continuation,rotated), Err("PRIVACY_CONTEXT_CHANGED"));
        approve(&mut cache, "remember");
        assert_eq!(read(&mut cache,&data).unwrap()["items"].as_array().unwrap().len(), 129);
        // Losing table access invalidates the whole object's decryption
        // grant. Restoring the last ciphertext copy cannot reinstate it.
        let saved = cache.export_dream_packets("instance", "user", "dream");
        for mode in ["remember", "running", "once"] {
            approve(&mut cache, mode);
            let before = cache.revision();
            assert_eq!(pull(&mut cache, &data, page(0, 1, Some("second"))), Ok(false));
            cache.discard_resource("instance", "user", "dream", "diary");
            assert_ne!(cache.revision(), before);
            assert_eq!(read(&mut cache, &data), Err("SYNC_KEY_REQUIRED"));
            assert_eq!(pull(&mut cache, &continuation, page(1, 2, None)), Err("SYNC_PULL_INCOMPLETE"));
        }
        approve(&mut cache, "running");
        cache.observe_rpc("instance", Some("user"), "syncPull", &data,
            &json!({"paused":[{"resource":"other","error":"TABLE_MODE_DISABLED"}]}));
        assert!(read(&mut cache, &data).is_ok());
        cache.observe_rpc("instance", Some("user"), "syncPull", &data,
            &json!({"paused":[{"resource":"diary","error":"TABLE_MODE_DISABLED"}]}));
        assert_eq!(read(&mut cache, &data), Err("SYNC_KEY_REQUIRED"));
        approve(&mut cache, "remember");
        cache.observe_rpc("instance", Some("user"), "privacyRead", &data,
            &json!({"state":"approved","value":{},"objectId":"object","discardSyncKey":true,
                "syncPaused":"TABLE_MODE_DISABLED"}));
        cache.restore_pulled_objects("instance", "user", "dream", saved["objects"].as_array().unwrap());
        assert_eq!(read(&mut cache, &data), Err("SYNC_KEY_REQUIRED"));
        let mut upgraded = data.clone();
        upgraded["digest"] = json!("new-package");
        cache.transition("instance", "user", "open", &upgraded, &json!({"epoch":3}));
        assert_eq!(read(&mut cache,&data), Err("SYNC_CACHE_EMPTY"));
        assert_eq!(pull(&mut cache, &data, page(0,1,None)), Ok(true));
        assert_eq!(read(&mut cache,&data), Err("SYNC_KEY_REQUIRED"));
        approve(&mut cache, "running");
        cache.transition("instance", "user", "check", &data, &json!({"epoch":4}));
        assert_eq!(read(&mut cache,&data), Err("SYNC_CACHE_EMPTY"));
    }

    #[test]
    fn once_slot_is_single_consume_and_bound_to_run_and_version() {
        let mut cache = SyncKeyCache::new();
        let key_v1 = SyncObjectKey::generate("obj-once", 1).unwrap();
        let pkt = key_v1
            .seal_item(
                SyncItemScope {
                    instance_id: "inst-1".into(),
                    user_id: "user-1".into(),
                    dream_id: "dream-1".into(),
                    object_id: "obj-once".into(),
                    key_version: 1,
                    item_id: "i1".into(),
                    revision: 1,
                },
                br#"{"secret":"one-time"}"#,
            )
            .unwrap();
        cache.accept_pull(
            "inst-1", "user-1",
            &json!({"dream":"dream-1","epoch":1,"digest":"pkg-1","pullId":"pull"}),
            &json!({"dream":"dream-1","epoch":1,"digest":"pkg-1","objects":[{"objectId":"obj-once","resource":"diary","localDigests":["dig-1"],"kind":"database","keyVersion":1,"items":[pkt]}]}),
        ).unwrap();
        // Server approves once-mode privacyRead; host caches in Once slot (entries stays empty).
        cache.observe_rpc(
            "inst-1",
            Some("user-1"),
            "privacyRead",
            &json!({"dream":"dream-1","digest":"pkg-1","epoch":1,"issuingModule":"bridge","request":"req","run":"run-1","resource":"diary","operation":{"kind":"authorizeCacheRead"}}),
            &json!({
                "state":"approved","value":{"authorized":true},
                "syncKey": {
                    "issuingModule":"bridge",
                    "objectId": "obj-once",
                    "localDigest": "dig-1",
                    "digest":"pkg-1","epoch":1,"expires":grant_expiry(),
                    "mode": "once",
                    "version": 1,
                    "keyB64": STANDARD.encode(key_v1.as_bytes()),
                }
            }),
        );
        assert!(cache.is_empty());
        let mut renamed = cache.export_dream_packets("inst-1", "user-1", "dream-1");
        renamed["objects"][0]["resource"] = json!("different");
        cache.restore_pulled_objects(
            "inst-1",
            "user-1",
            "dream-1",
            renamed["objects"].as_array().unwrap(),
        );
        assert_eq!(
            cache
                .open_cached_object(
                    "inst-1",
                    "user-1",
                    "dream-1",
                    "different",
                    "dig-1",
                    Some("run-1"),
                    None
                )
                .unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );
        // Wrong run_id cannot consume the Once slot.
        assert_eq!(
            cache
                .open_cached_object("inst-1", "user-1", "dream-1", "diary", "dig-1", Some("run-other"), None)
                .unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );
        // Matching run_id consumes it cleanly ONCE.
        let opened = cache
            .open_cached_object("inst-1", "user-1", "dream-1", "diary", "dig-1", Some("run-1"), None)
            .unwrap();
        assert_eq!(opened["items"][0]["value"]["secret"], "one-time");
        // Second read immediately fails closed (Once slot was consumed and zeroized).
        assert_eq!(
            cache
                .open_cached_object("inst-1", "user-1", "dream-1", "diary", "dig-1", Some("run-1"), None)
                .unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );
    }

    #[test]
    fn updates_and_restores_keep_the_last_matching_sync_revision() {
        let mut cache = SyncKeyCache::new();
        let key = SyncObjectKey::generate("diary", 2).unwrap();
        let page = |revision: u64| {
            let scope = SyncItemScope {
                instance_id: "inst-1".into(),
                user_id: "user-1".into(),
                dream_id: "dream-1".into(),
                object_id: "diary".into(),
                key_version: 2,
                item_id: "one".into(),
                revision,
            };
            let item = key
                .seal_item(scope, &serde_json::to_vec(&revision).unwrap())
                .unwrap();
            json!({"dream":"dream-1", "epoch":2, "digest":"pkg-1","objects":[{
                "objectId":"diary", "resource":"notes", "localDigests":["edition"],
                "kind":"database","digest":"pkg-1","epoch":2,
                "keyVersion":2, "items":[item]
            }]})
        };
        let request = json!({"dream":"dream-1","epoch":2,"digest":"pkg-1","pullId":"pull","resource":"notes"});
        let store = |c: &mut SyncKeyCache, value: &Value| {
            c.accept_pull("inst-1", "user-1", &request, value)
        };
        let open = |c: &mut SyncKeyCache| {
            let opened = c
                .open_cached_object(
                    "inst-1",
                    "user-1",
                    "dream-1",
                    "notes",
                    "edition",
                    None,
                    Some((2, Zeroizing::new(*key.as_bytes()))),
                )
                .unwrap();
            opened["items"][0]["value"].clone()
        };
        assert_eq!(store(&mut cache, &page(1)), Ok(true));
        assert_eq!(open(&mut cache), 1);
        let current = page(2);
        assert_eq!(store(&mut cache, &current), Ok(true));
        assert_eq!(open(&mut cache), 2);
        assert!(store(&mut cache, &page(1)).is_err());
        for (path, value) in [
            ("/dream", json!("elsewhere")),
            ("/epoch", json!(1)),
            ("/objects/0/keyVersion", json!(1)),
            ("/objects/0/objectId", json!("other")),
            ("/objects/0/items/0/scope/userId", json!("other")),
            ("/objects/0/items/0/scope/dreamId", json!("elsewhere")),
            ("/objects/0/items/0/scope/keyVersion", json!(1)),
            ("/objects/0/items/0/ciphertextB64", json!("")),
        ] {
            let mut mismatched = page(3);
            *mismatched.pointer_mut(path).unwrap() = value;
            assert!(store(&mut cache, &mismatched).is_err());
        }
        let past = page(1);
        cache.restore_pulled_objects(
            "inst-1",
            "user-1",
            "dream-1",
            past["objects"].as_array().unwrap(),
        );
        let mut partial = page(4);
        partial["objects"][0]["items"]
            .as_array_mut()
            .unwrap()
            .push(json!({}));
        assert!(store(&mut cache, &partial).is_err());
        let saved = cache.export_dream_packets("inst-1", "user-1", "dream-1");
        assert_eq!(saved["objects"], current["objects"]);
        let mut restored = SyncKeyCache::new();
        restored.restore_pulled_objects(
            "inst-1",
            "user-1",
            "dream-1",
            saved["objects"].as_array().unwrap(),
        );
        assert_eq!(open(&mut restored), 2);
    }

    #[test]
    fn packets_cache_enforces_lru_cap_and_purges_on_discard_object_and_object_id() {
        let mut cache = SyncKeyCache::new();
        for idx in 0..70usize {
            let obj_id = format!("obj-{idx}");
            let res_id = format!("res-{idx}");
            let key = SyncObjectKey::generate(&obj_id, 1).unwrap();
            let pkt = key
                .seal_item(
                    SyncItemScope {
                        instance_id: "inst-1".into(),
                        user_id: "user-1".into(),
                        dream_id: "dream-1".into(),
                        object_id: obj_id.clone(),
                        key_version: 1,
                        item_id: "item".into(),
                        revision: 1,
                    },
                    br#"{"v":1}"#,
                )
                .unwrap();
            cache.accept_pull(
                "inst-1","user-1",
                &json!({"dream":"dream-1","epoch":1,"digest":"pkg-1","pullId":"pull","resource":res_id}),
                &json!({"dream":"dream-1","epoch":1,"digest":"pkg-1","objects":[{
                    "objectId": obj_id,
                    "resource": res_id,
                    "localDigests":["dig-1"],
                    "kind":"folder",
                    "keyVersion": 1,
                    "items": [pkt]
                }]}),
            ).unwrap();
        }
        assert_eq!(cache.packet_object_count(), MAX_SYNC_PACKET_OBJECTS);
        assert!(cache.packet_bytes_used() <= MAX_SYNC_PACKET_BYTES);
        // Oldest object (res-0) was evicted; newest (res-69) remains.
        assert_eq!(
            cache
                .open_cached_object("inst-1", "user-1", "dream-1", "res-0", "dig-1", None, None)
                .unwrap_err(),
            "SYNC_CACHE_EMPTY"
        );
        assert_eq!(
            cache
                .open_cached_object("inst-1", "user-1", "dream-1", "res-69", "dig-1", None, None)
                .unwrap_err(),
            "SYNC_KEY_REQUIRED"
        );

        // discard_object purges packets for obj-69.
        cache.discard_object("inst-1", "user-1", "dream-1", "obj-69");
        assert_eq!(
            cache
                .open_cached_object("inst-1", "user-1", "dream-1", "res-69", "dig-1", None, None)
                .unwrap_err(),
            "SYNC_CACHE_EMPTY"
        );
        // discard_object_id purges packets for obj-68.
        cache.discard_object_id("inst-1", Some("user-1"), "obj-68");
        assert_eq!(
            cache
                .open_cached_object("inst-1", "user-1", "dream-1", "res-68", "dig-1", None, None)
                .unwrap_err(),
            "SYNC_CACHE_EMPTY"
        );
        assert_eq!(cache.packet_object_count(), MAX_SYNC_PACKET_OBJECTS - 2);
    }
}
