//! Stage a complete, scoped snapshot before replacing any readable ciphertext.
//! Neither an interrupted pull nor an old saved snapshot can grant a read.
use super::*;

type Result<T> = std::result::Result<T, &'static str>;
const INCOMPLETE: &str = "SYNC_PULL_INCOMPLETE";
const CHANGED: &str = "PRIVACY_CONTEXT_CHANGED";
const LIMIT: &str = "SYNC_CACHE_LIMIT";
const NEED_KEY: &str = "SYNC_KEY_REQUIRED";

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().filter(|s| valid_field(s)).ok_or(INCOMPLETE)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Edition {
    pub(super) digest: String,
    pub(super) epoch: u64,
}

impl Edition {
    fn parse(v: &Value) -> Result<Self> {
        Ok(Self {
            digest: field(v, "digest")?.to_owned(),
            epoch: v["epoch"].as_u64().filter(|&n| n > 0).ok_or(CHANGED)?,
        })
    }
}

pub(super) struct Grant {
    edition: Edition,
    issuer: String,
    request: String,
    expires: u64,
    deadline: Instant,
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

impl Grant {
    pub(super) fn verified(data: &Value, sk: &Value) -> Option<Self> {
        let edition = Edition::parse(data).ok()?;
        if Edition::parse(sk).ok()? != edition {
            return None;
        }
        let issuer = field(data, "issuingModule").ok()?;
        if field(sk, "issuingModule").ok()? != issuer {
            return None;
        }
        let expires = sk["expires"].as_u64()?;
        let remaining = expires.checked_sub(now()?)?;
        if remaining == 0 || remaining > 3605 {
            return None;
        }
        field(data, "run").ok()?;
        Some(Self {
            edition,
            issuer: issuer.to_owned(),
            request: field(data, "request").ok()?.to_owned(),
            expires,
            deadline: Instant::now().checked_add(Duration::from_secs(remaining))?,
        })
    }

    fn live(&self) -> bool {
        Instant::now() < self.deadline && now().is_some_and(|t| t < self.expires)
    }
}

pub(super) struct Batch {
    id: String,
    edition: Edition,
    started: Instant,
    cursor: Option<String>,
    seen: BTreeSet<String>,
    bytes: usize,
    objects: BTreeMap<SyncPacketKey, CachedSyncObject>,
}

impl CachedSyncObject {
    fn parse(key: &SyncPacketKey, edition: &Edition, obj: &Value, restoring: bool) -> Result<Self> {
        let object_id = field(obj, "objectId")?.to_owned();
        let candidates = obj["localDigests"]
            .as_array()
            .filter(|list| !list.is_empty() && list.len() <= 64)
            .ok_or(INCOMPLETE)?;
        let mut local_digests = BTreeSet::<String>::new();
        for candidate in candidates {
            let digest = candidate
                .as_str()
                .filter(|s| valid_field(s))
                .ok_or(INCOMPLETE)?;
            if local_digests
                .last()
                .is_some_and(|prev| prev.as_str() >= digest)
            {
                return Err(INCOMPLETE);
            }
            local_digests.insert(digest.to_owned());
        }
        let key_version = obj["keyVersion"]
            .as_u64()
            .filter(|&n| n > 0)
            .ok_or(INCOMPLETE)?;
        let kind = field(obj, "kind")?;
        let page_size = match kind {
            "database" => 128,
            "folder" => 64,
            _ => return Err(INCOMPLETE),
        };
        let items = obj["items"].as_array().ok_or(INCOMPLETE)?;
        if items.len() > if restoring { 4096 } else { page_size } {
            return Err(LIMIT);
        }
        let mut packets = Vec::with_capacity(items.len());
        let mut seen = BTreeSet::new();
        let mut approx_bytes = object_id.len()
            + key.resource.len()
            + local_digests.iter().map(String::len).sum::<usize>()
            + 256;
        for item in items {
            let packet = SyncCiphertext::deserialize(item).map_err(|_| INCOMPLETE)?;
            let expected = SyncItemScope {
                instance_id: key.instance.clone(),
                user_id: key.user.clone(),
                dream_id: key.dream.clone(),
                object_id: object_id.clone(),
                key_version,
                item_id: packet.scope.item_id.clone(),
                revision: packet.scope.revision,
            };
            packet.validate_for(&expected).map_err(|_| INCOMPLETE)?;
            if !seen.insert(expected.item_id) {
                return Err(INCOMPLETE);
            }
            approx_bytes = approx_bytes.saturating_add(estimate_packet_bytes(&packet));
            if approx_bytes > MAX_SYNC_PACKET_BYTES {
                return Err(LIMIT);
            }
            packets.push(packet);
        }
        Ok(Self {
            edition: edition.clone(),
            kind: kind.to_owned(),
            object_id,
            local_digests,
            key_version,
            packets,
            approx_bytes,
            seq: 0,
        })
    }

    fn append(&mut self, part: Self) -> Result<()> {
        if self.object_id != part.object_id
            || self.kind != part.kind
            || self.local_digests != part.local_digests
            || self.key_version != part.key_version
            || self.edition != part.edition
        {
            return Err(CHANGED);
        }
        if self.packets.len() + part.packets.len() > 4096 {
            return Err(LIMIT);
        }
        let existing = self
            .packets
            .iter()
            .map(|p| &p.scope.item_id)
            .collect::<BTreeSet<_>>();
        if part
            .packets
            .iter()
            .any(|p| existing.contains(&p.scope.item_id))
        {
            return Err(INCOMPLETE);
        }
        self.approx_bytes = self.approx_bytes.saturating_add(part.approx_bytes);
        self.packets.extend(part.packets);
        Ok(())
    }

    fn replaces(&self, previous: &Self) -> bool {
        if self.edition.epoch != previous.edition.epoch {
            return self.edition.epoch > previous.edition.epoch;
        }
        if self.object_id != previous.object_id || self.key_version < previous.key_version {
            return false;
        }
        let revisions = self
            .packets
            .iter()
            .map(|p| (&p.scope.item_id, p.scope.revision))
            .collect::<BTreeMap<_, _>>();
        !previous.packets.iter().any(|old| {
            revisions
                .get(&old.scope.item_id)
                .is_some_and(|&r| r < old.scope.revision)
        })
    }
}

impl SyncPacketKey {
    fn new(instance: &str, user: &str, dream: &str, resource: &str) -> Self {
        Self {
            instance: instance.into(),
            user: user.into(),
            dream: dream.into(),
            resource: resource.into(),
        }
    }
}

impl SyncKeyCache {
    /// Keep ciphertext separate from the lifecycle of a frontend. A package
    /// replacement or rollback never reactivates a dormant earlier grant.
    pub(crate) fn transition(
        &mut self,
        instance: &str,
        user: &str,
        cmd: &str,
        data: &Value,
        reply: &Value,
    ) {
        let Some(dream) = data["dream"].as_str() else {
            return;
        };
        let reset_run = matches!(cmd, "startPrivacyRun" | "close");
        let edition = data["digest"]
            .as_str()
            .zip(reply["epoch"].as_u64().or_else(|| data["epoch"].as_u64()));
        let matches = |scope: &SyncKeyScope| {
            scope.instance == instance && scope.user == user && scope.dream == dream
        };
        let keep = |origin: &Edition| {
            edition.is_none_or(|(digest, epoch)| origin.digest == digest && origin.epoch == epoch)
        };
        self.entries.retain(|key, entry| {
            !matches(key)
                || ((!reset_run || entry.mode == SyncKeyMode::Remember)
                    && entry
                        .grant
                        .as_ref()
                        .is_some_and(|g| keep(&g.edition) && g.live()))
        });
        self.once_slots.retain(|key, entry| {
            !matches(key)
                || (!reset_run
                    && entry
                        .grant
                        .as_ref()
                        .is_some_and(|g| keep(&g.edition) && g.live()))
        });
        self.pending.retain(|key, batch| {
            key.instance != instance
                || key.user != user
                || key.dream != dream
                || (cmd != "close" && keep(&batch.edition))
        });
        self.packets.retain(|key, object| {
            key.instance != instance
                || key.user != user
                || key.dream != dream
                || keep(&object.edition)
        });
        self.recompute_packet_bytes();
    }

    // A host may have multiple dreams open. Staging is bounded separately
    // from the last usable copies, and stale continuations expire in memory.
    pub(crate) fn accept_pull(
        &mut self,
        instance: &str,
        user: &str,
        data: &Value,
        reply: &Value,
    ) -> Result<bool> {
        let dream = field(data, "dream")?;
        let resource = data
            .get("resource")
            .map(|_| field(data, "resource"))
            .transpose()?;
        let pull_id = field(data, "pullId")?;
        let scope = SyncPacketKey::new(instance, user, dream, resource.unwrap_or(""));
        let edition = Edition::parse(data)?;
        if reply["dream"] != dream || Edition::parse(reply)? != edition {
            return Err(CHANGED);
        }
        self.pending
            .retain(|_, batch| batch.started.elapsed() < Duration::from_secs(180));
        let mut batch = if data.get("cursor").is_some() {
            let cursor = field(data, "cursor")?;
            let saved = self.pending.get(&scope).ok_or(INCOMPLETE)?;
            if saved.id != pull_id
                || saved.edition != edition
                || saved.cursor.as_deref() != Some(cursor)
            {
                return Err(CHANGED);
            }
            self.pending.remove(&scope).ok_or(INCOMPLETE)?
        } else {
            self.pending.remove(&scope);
            Batch {
                id: pull_id.to_owned(),
                edition: edition.clone(),
                started: Instant::now(),
                cursor: None,
                seen: BTreeSet::new(),
                bytes: 0,
                objects: BTreeMap::new(),
            }
        };
        let objects = reply["objects"].as_array().ok_or(INCOMPLETE)?;
        if resource.is_some() && objects.len() != 1 {
            return Err(CHANGED);
        }
        let pending_bytes = self.pending.values().map(|b| b.bytes).sum::<usize>();
        for object in objects {
            let res = field(object, "resource")?;
            if resource.is_some_and(|selected| res != selected) {
                return Err(CHANGED);
            }
            let key = SyncPacketKey::new(instance, user, dream, res);
            let part = CachedSyncObject::parse(&key, &edition, object, false)?;
            batch.bytes = batch.bytes.saturating_add(part.approx_bytes);
            if pending_bytes.saturating_add(batch.bytes) > MAX_SYNC_PACKET_BYTES {
                return Err(LIMIT);
            }
            if let Some(prior) = batch.objects.get_mut(&key) {
                prior.append(part)?;
            } else {
                if batch.objects.len() >= MAX_SYNC_PACKET_OBJECTS {
                    return Err(LIMIT);
                }
                if batch
                    .objects
                    .values()
                    .any(|other| other.object_id == part.object_id)
                {
                    return Err(CHANGED);
                }
                batch.objects.insert(key, part);
            }
        }
        if !reply["nextCursor"].is_null() {
            let next = field(reply, "nextCursor")?;
            if !batch.seen.insert(next.to_owned()) {
                return Err(INCOMPLETE);
            }
            if batch.seen.len() >= 256 || self.pending.len() >= 8 {
                return Err(LIMIT);
            }
            batch.cursor = Some(next.to_owned());
            self.pending.insert(scope, batch);
            return Ok(false);
        }

        // Reject the complete batch before mutating any readable entry.
        if batch.objects.iter().any(|(key, object)| {
            self.packets
                .get(key)
                .is_some_and(|previous| !object.replaces(previous))
        }) {
            return Err(CHANGED);
        }
        if resource.is_none() {
            // Omitted resources have lost their grant. A successful complete
            // pull replaces only this account's cloud copy, never local work.
            let same_dream = |key: &SyncPacketKey| {
                key.instance == instance && key.user == user && key.dream == dream
            };
            if self
                .packets
                .iter()
                .any(|(k, v)| same_dream(k) && v.edition.epoch > edition.epoch)
            {
                return Err(CHANGED);
            }
            let omitted = |scope: &SyncKeyScope| {
                scope.instance == instance
                    && scope.user == user
                    && scope.dream == dream
                    && !batch
                        .objects
                        .values()
                        .any(|o| o.object_id == scope.object_id)
            };
            self.entries.retain(|key, _| !omitted(key));
            self.once_slots.retain(|key, _| !omitted(key));
            self.packets.retain(|key, _| !same_dream(key));
        } else {
            for key in batch.objects.keys() {
                self.packets.remove(key);
            }
        }
        self.recompute_packet_bytes();
        while self.packets.len() + batch.objects.len() > MAX_SYNC_PACKET_OBJECTS
            || self.packet_bytes + batch.bytes > MAX_SYNC_PACKET_BYTES
        {
            let oldest = self
                .packets
                .iter()
                .min_by_key(|(_, obj)| obj.seq)
                .map(|(key, _)| key.clone())
                .ok_or(LIMIT)?;
            if let Some(evicted) = self.packets.remove(&oldest) {
                self.packet_bytes = self.packet_bytes.saturating_sub(evicted.approx_bytes);
            }
        }
        for (key, mut object) in batch.objects {
            let stale = |scope: &SyncKeyScope, version: u64, grant: Option<&Grant>| {
                scope.instance == key.instance
                    && scope.user == key.user
                    && scope.dream == key.dream
                    && scope.object_id == object.object_id
                    && (!object.local_digests.contains(&scope.local_digest)
                        || version != object.key_version
                        || grant.is_none_or(|g| g.edition != object.edition || !g.live()))
            };
            self.entries
                .retain(|k, e| !stale(k, e.version, e.grant.as_ref()));
            self.once_slots
                .retain(|k, e| !stale(k, e.version, e.grant.as_ref()));
            object.seq = self.next_seq();
            self.packet_bytes += object.approx_bytes;
            self.packets.insert(key, object);
        }
        Ok(true)
    }

    pub(crate) fn restore_pulled_objects(
        &mut self,
        instance: &str,
        user: &str,
        dream: &str,
        objects: &[Value],
    ) {
        for object in objects {
            let (Ok(res), Ok(edition)) = (field(object, "resource"), Edition::parse(object)) else {
                continue;
            };
            let key = SyncPacketKey::new(instance, user, dream, res);
            if self.packets.contains_key(&key) || self.packets.len() >= MAX_SYNC_PACKET_OBJECTS {
                continue;
            }
            let Ok(mut parsed) = CachedSyncObject::parse(&key, &edition, object, true) else {
                continue;
            };
            if self.packet_bytes.saturating_add(parsed.approx_bytes) > MAX_SYNC_PACKET_BYTES {
                continue;
            }
            parsed.seq = self.next_seq();
            self.packet_bytes += parsed.approx_bytes;
            self.packets.insert(key, parsed);
        }
    }

    pub(crate) fn read_authorized(
        &mut self,
        instance: &str,
        user: &str,
        data: &Value,
    ) -> Result<Value> {
        let dream = field(data, "dream")?;
        let resource = field(data, "resource")?;
        let local = field(data, "localDigest")?;
        let edition = Edition::parse(data)?;
        let key = SyncPacketKey::new(instance, user, dream, resource);
        let object = self.packets.get(&key).ok_or("SYNC_CACHE_EMPTY")?;
        if !object.local_digests.contains(local) || object.edition != edition {
            return Err("SYNC_CACHE_EMPTY");
        }
        let scope = SyncKeyScope::new(instance, user, dream, local, &object.object_id);
        self.entries
            .retain(|_, e| e.grant.as_ref().is_some_and(Grant::live));
        self.once_slots
            .retain(|_, e| e.grant.as_ref().is_some_and(Grant::live));
        let grant = self
            .entries
            .get(&scope)
            .and_then(|row| row.grant.as_ref())
            .or_else(|| {
                self.once_slots
                    .get(&scope)
                    .and_then(|slot| slot.grant.as_ref())
                    .filter(|grant| data["cacheRequest"] == grant.request)
            })
            .ok_or(NEED_KEY)?;
        if grant.edition != edition || data["issuingModule"] != grant.issuer {
            return Err(NEED_KEY);
        }
        self.open_cached_object(
            instance,
            user,
            dream,
            resource,
            local,
            data["run"].as_str(),
            None,
        )
    }
}
