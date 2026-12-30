//! RFC 9420 MLS Delivery Service control plane + per-object auto-sync key store.
//!
//! Responsibilities:
//! 1. Atomic one-time KeyPackage publication and claiming (`FOR UPDATE SKIP LOCKED`).
//! 2. Linearizable MLS Commit arbitration: serializes concurrent commits per group
//!    via `SELECT ... FROM mls_group WHERE id=$1 FOR UPDATE`. A stale `expected_epoch`
//!    receives `409 MLS_EPOCH_CONFLICT` along with the missing commits so the losing
//!    device discards its staged commit, replays the winning commits, and retries.
//! 3. Welcome delivery to newly added devices and device revocation hygiene.
//! 4. Server-side envelope wrapping & rotation of per-privacy-object auto-sync keys.
use crate::{Fault, Res, digest, now};
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use daydream_device::{
    mls::MlsMemberIdentity,
    sync_cipher::{
        SyncObjectKey, WrappedSyncKey, unwrap_sync_key_at_rest, wrap_sync_key_at_rest,
    },
};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;

mod delivery;

pub(crate) use delivery::{envelope as delivery_packet, post_room};

pub const SCHEMA: &str = include_str!("schema.sql");

use std::collections::HashSet;

const MAX_SAFE_EPOCH: i64 = 9_007_199_254_740_991;
const MAX_ACTIVE_KP_PER_DREAM: i64 = 128;
const MAX_ACTIVE_KP_PER_DEVICE: i64 = 512;
const MAX_GROUPS_PER_OWNER_DREAM: i64 = 128;
const MAX_ACTIVE_MEMBERS_PER_GROUP: i64 = 256;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) struct MlsAccess<'a> {
    /// Set only by the room dispatcher after checking the device's live consent.
    /// The ordinary SDK path never takes this value from a request.
    pub room: Option<Uuid>,
    pub package: &'a str,
    pub uid: Uuid,
    pub app: Uuid,
    pub device: Uuid,
    pub open: bool,
    pub read: bool,
    pub send: bool,
    pub authorized_members: &'a HashSet<Uuid>,
}

impl MlsAccess<'_> {
    // Only the room dispatcher can authorize an enrolled owner device to
    // reconcile its reviewed roster. An explicit group uses its MLS roles.
    fn can_manage_members(&self, role: &str, room_owner: Option<Uuid>) -> Res<bool> {
        if self.room.is_none() {
            return Ok(matches!(role, "owner" | "admin"));
        }
        if !self.send || room_owner != Some(self.uid) {
            return Err(DENIED_MLS);
        }
        Ok(true)
    }

    fn owner_history_mode(&self) -> &'static str {
        if self.room.is_some() {
            "after_join"
        } else {
            "approved_history"
        }
    }
}

struct Wire<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Wire<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }
    fn exact(&mut self, n: usize) -> Res<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(BAD_MLS)?;
        if end > self.buf.len() {
            return Err(BAD_MLS);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.exact(1)?[0])
    }
    fn u16(&mut self) -> Res<u16> {
        let b = self.exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u64(&mut self) -> Res<u64> {
        let b = self.exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn varint(&mut self) -> Res<usize> {
        let b0 = self.u8()?;
        match b0 >> 6 {
            0 => Ok((b0 & 0x3f) as usize),
            1 => {
                let b1 = self.u8()?;
                let v = (((b0 & 0x3f) as u16) << 8) | (b1 as u16);
                if v < 64 {
                    return Err(BAD_MLS);
                }
                Ok(v as usize)
            }
            2 => {
                let rest = self.exact(3)?;
                let v = (((b0 & 0x3f) as u32) << 24)
                    | ((rest[0] as u32) << 16)
                    | ((rest[1] as u32) << 8)
                    | (rest[2] as u32);
                if v < 16384 {
                    return Err(BAD_MLS);
                }
                Ok(v as usize)
            }
            // RFC 9420 §2.1.2 forbids two-bit prefix 11 in MLS variable-length vectors.
            _ => Err(BAD_MLS),
        }
    }
    fn vec(&mut self) -> Res<&'a [u8]> {
        let len = self.varint()?;
        self.exact(len)
    }
}

fn push_varint(n: usize, out: &mut Vec<u8>) -> Res<()> {
    if n < 64 {
        out.push(n as u8);
    } else if n < 16384 {
        out.push(0x40 | ((n >> 8) as u8));
        out.push((n & 0xff) as u8);
    } else if n <= 0x3fff_ffff {
        out.push(0x80 | ((n >> 24) as u8));
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    } else {
        return Err(BAD_MLS);
    }
    Ok(())
}

fn verify_mls_sig(pub_key: &[u8], label: &[u8], content: &[u8], sig: &[u8]) -> Res<()> {
    if pub_key.len() != 32 || sig.len() != 64 {
        return Err(BAD_MLS);
    }
    let mut msg = Vec::with_capacity(label.len() + content.len() + 8);
    push_varint(label.len(), &mut msg)?;
    msg.extend_from_slice(label);
    push_varint(content.len(), &mut msg)?;
    msg.extend_from_slice(content);
    UnparsedPublicKey::new(&ED25519, pub_key)
        .verify(&msg, sig)
        .map_err(|_| BAD_MLS)
}

fn check_u16_list(bytes: &[u8], required: Option<u16>) -> Res<()> {
    if bytes.len() % 2 != 0 {
        return Err(BAD_MLS);
    }
    let mut found = required.is_none();
    for chunk in bytes.chunks_exact(2) {
        let val = u16::from_be_bytes([chunk[0], chunk[1]]);
        if required == Some(val) {
            found = true;
        }
    }
    if !found {
        return Err(BAD_MLS);
    }
    Ok(())
}

fn check_extensions(bytes: &[u8]) -> Res<()> {
    let mut w = Wire::new(bytes);
    while !w.is_empty() {
        let _ext_type = w.u16()?;
        let _ext_data = w.vec()?;
    }
    Ok(())
}

/// Validates RFC 9420 MLSMessage(KeyPackage) wire structure, BasicCredential binding,
/// Lifetime validity, and both Ed25519 signatures (LeafNodeTBS and KeyPackageTBS).
pub(crate) fn validate_key_package(
    bytes: &[u8],
    instance_id: Uuid,
    traveler_id: Uuid,
    device_id: Uuid,
    now_sec: u64,
) -> Res<()> {
    let mut w = Wire::new(bytes);
    if w.u16()? != 1 || w.u16()? != 5 {
        return Err(BAD_MLS);
    }
    let kp_tbs_start = w.pos;
    if w.u16()? != 1 || w.u16()? != 1 {
        return Err(BAD_MLS);
    }
    let init_key = w.vec()?;
    if init_key.len() != 32 {
        return Err(BAD_MLS);
    }
    let leaf_tbs_start = w.pos;
    let enc_key = w.vec()?;
    if enc_key.len() != 32 || enc_key == init_key {
        return Err(BAD_MLS);
    }
    let sig_key = w.vec()?;
    if sig_key.len() != 32 {
        return Err(BAD_MLS);
    }
    if w.u16()? != 1 {
        return Err(BAD_MLS);
    }
    let cred_bytes = w.vec()?;
    let identity = MlsMemberIdentity::from_credential_bytes(cred_bytes).map_err(|_| BAD_MLS)?;
    let canonical = identity.to_credential_bytes().map_err(|_| BAD_MLS)?;
    if canonical != cred_bytes
        || identity.instance_id != instance_id.to_string()
        || identity.user_id != traveler_id.to_string()
        || identity.device_id != device_id.to_string()
    {
        return Err(BAD_MLS);
    }
    check_u16_list(w.vec()?, Some(1))?; // versions
    check_u16_list(w.vec()?, Some(1))?; // ciphersuites
    check_u16_list(w.vec()?, None)?; // extensions
    check_u16_list(w.vec()?, None)?; // proposals
    check_u16_list(w.vec()?, Some(1))?; // credentials
    // LeafNodeSource::key_package == 1
    if w.u8()? != 1 {
        return Err(BAD_MLS);
    }
    let not_before = w.u64()?;
    let not_after = w.u64()?;
    if not_before >= not_after
        || not_before > now_sec.saturating_add(300)
        || not_after <= now_sec
    {
        return Err(BAD_MLS);
    }
    check_extensions(w.vec()?)?;
    let leaf_tbs_end = w.pos;
    let leaf_sig = w.vec()?;
    verify_mls_sig(
        sig_key,
        b"MLS 1.0 LeafNodeTBS",
        &bytes[leaf_tbs_start..leaf_tbs_end],
        leaf_sig,
    )?;
    check_extensions(w.vec()?)?;
    let kp_tbs_end = w.pos;
    let kp_sig = w.vec()?;
    verify_mls_sig(
        sig_key,
        b"MLS 1.0 KeyPackageTBS",
        &bytes[kp_tbs_start..kp_tbs_end],
        kp_sig,
    )?;
    if !w.is_empty() {
        return Err(BAD_MLS);
    }
    Ok(())
}

/// Validates RFC 9420 MLSMessage(PrivateMessage) for a Commit at `expected_epoch`.
/// Accepts both 16-byte raw UUID and 36-byte canonical UTF-8 UUID group_id encodings.
pub(crate) fn validate_commit_message(
    bytes: &[u8],
    group_id: Uuid,
    expected_epoch: i64,
) -> Res<()> {
    validate_private_message(bytes, group_id, expected_epoch, 3, None)
}

fn validate_private_message(
    bytes: &[u8],
    group_id: Uuid,
    expected_epoch: i64,
    content_type: u8,
    expected_aad: Option<&[u8]>,
) -> Res<()> {
    let expected_u64 = u64::try_from(expected_epoch).map_err(|_| BAD_MLS)?;
    let mut w = Wire::new(bytes);
    if w.u16()? != 1 || w.u16()? != 2 {
        return Err(BAD_MLS);
    }
    let gid = w.vec()?;
    let gid_text = group_id.to_string();
    if gid != group_id.as_bytes() && gid != gid_text.as_bytes() {
        return Err(BAD_MLS);
    }
    if w.u64()? != expected_u64 {
        return Err(BAD_MLS);
    }
    if w.u8()? != content_type {
        return Err(BAD_MLS);
    }
    let aad = w.vec()?;
    if aad.len() > 65536 || expected_aad.is_some_and(|expected| aad != expected) {
        return Err(BAD_MLS);
    }
    let sender_data = w.vec()?;
    if sender_data.len() < 16 {
        return Err(BAD_MLS);
    }
    let ciphertext = w.vec()?;
    if ciphertext.len() < 16 {
        return Err(BAD_MLS);
    }
    if !w.is_empty() {
        return Err(BAD_MLS);
    }
    Ok(())
}

/// Validates RFC 9420 MLSMessage(Welcome) wire structure and recipient count.
pub(crate) fn validate_welcome_message(bytes: &[u8], expected_recipients: usize) -> Res<()> {
    let mut w = Wire::new(bytes);
    if w.u16()? != 1 || w.u16()? != 3 {
        return Err(BAD_MLS);
    }
    if w.u16()? != 1 {
        return Err(BAD_MLS);
    }
    let secrets = w.vec()?;
    let mut sw = Wire::new(secrets);
    let mut count = 0usize;
    while !sw.is_empty() {
        let kp_ref = sw.vec()?;
        let kem_out = sw.vec()?;
        let ct = sw.vec()?;
        if kp_ref.len() != 32 || kem_out.len() != 32 || ct.len() < 16 {
            return Err(BAD_MLS);
        }
        count += 1;
    }
    if count != expected_recipients {
        return Err(BAD_MLS);
    }
    let group_info = w.vec()?;
    if group_info.len() < 16 || !w.is_empty() {
        return Err(BAD_MLS);
    }
    Ok(())
}

fn checked_b64(value: &str, min: usize, max: usize) -> Res<Vec<u8>> {
    if value.is_empty() || value.len() > max.div_ceil(3) * 4 {
        return Err(BAD_MLS);
    }

    let bytes = STANDARD.decode(value).map_err(|_| BAD_MLS)?;

    if !(min..=max).contains(&bytes.len()) || STANDARD.encode(&bytes) != value {
        return Err(BAD_MLS);
    }

    Ok(bytes)
}

fn valid_epoch(epoch: i64) -> Res<()> {
    if !(0..=MAX_SAFE_EPOCH).contains(&epoch) {
        return Err(BAD_MLS);
    }
    Ok(())
}

async fn trusted_device(
    t: &Transaction<'_>,
    uid: Uuid,
    device: Uuid,
) -> Res<()> {
    t.query_opt(
        "SELECT 1
         FROM device_identity
         WHERE id=$1 AND traveler_id=$2 AND state='trusted'
         FOR SHARE",
        &[&device, &uid],
    )
    .await?
    .ok_or(DENIED_MLS)?;

    Ok(())
}

async fn current_instance(t: &Transaction<'_>) -> Res<(Uuid, i64)> {
    let row = t
        .query_one("SELECT id, epoch FROM hotel_instance FOR SHARE", &[])
        .await?;

    Ok((row.get(0), row.get(1)))
}

async fn active_member(
    t: &Transaction<'_>,
    group: Uuid,
    access: &MlsAccess<'_>,
    exclusive: bool,
) -> Res<(i64, String)> {
    if !access.authorized_members.contains(&access.uid) {
        return Err(DENIED_MLS);
    }

    let sql = if exclusive {
        "SELECT m.joined_epoch, m.role
         FROM mls_group_member m
         JOIN device_identity d
           ON d.id=m.device_id AND d.traveler_id=m.traveler_id
         WHERE m.group_id=$1 AND m.device_id=$2
           AND m.traveler_id=$3
           AND m.removed_epoch IS NULL
           AND d.state='trusted'
         FOR SHARE OF m,d"
    } else {
        "SELECT m.joined_epoch, m.role
         FROM mls_group_member m
         JOIN device_identity d
           ON d.id=m.device_id AND d.traveler_id=m.traveler_id
         WHERE m.group_id=$1 AND m.device_id=$2
           AND m.traveler_id=$3
           AND m.removed_epoch IS NULL
           AND d.state='trusted'"
    };

    let row = t
        .query_opt(sql, &[&group, &access.device, &access.uid])
        .await?
        .ok_or(DENIED_MLS)?;

    Ok((row.get(0), row.get(1)))
}

/// The caller carries either a verified managed-room scope or explicit-group
/// authority. A route name alone is never used to distinguish the two.
fn check_group_scope(room: Option<Uuid>, group: Uuid, managed: bool) -> Res<()> {
    if room != managed.then_some(group) {
        return Err(DENIED_MLS);
    }
    Ok(())
}

async fn lock_group(
    t: &Transaction<'_>,
    group: Uuid,
    access: &MlsAccess<'_>,
    exclusive: bool,
) -> Res<(i64, i64, String, String)> {
    let (_, hotel_epoch) = current_instance(t).await?;

    let sql = if exclusive {
        "SELECT epoch, data_epoch, tree_hash,
                EXISTS (SELECT FROM secure_room r WHERE r.id=g.id) AS managed
         FROM mls_group g
         WHERE id=$1 AND dream_id=$2 AND ciphersuite=1
         FOR UPDATE"
    } else {
        "SELECT epoch, data_epoch, tree_hash,
                EXISTS (SELECT FROM secure_room r WHERE r.id=g.id) AS managed
         FROM mls_group g
         WHERE id=$1 AND dream_id=$2 AND ciphersuite=1"
    };

    let row = t
        .query_opt(sql, &[&group, &access.app])
        .await?
        .ok_or(DENIED_MLS)?;

    // This check also covers an explicit attempt to use a managed group
    // as the transport for a historical delivery from a different group.
    check_group_scope(access.room, group, row.get("managed"))?;

    let current: i64 = row.get(0);
    let data_epoch: i64 = row.get(1);
    let tree_hash: String = row.get(2);

    if data_epoch != hotel_epoch {
        return Err(Fault(409, "MLS_DATA_EPOCH_MISMATCH"));
    }

    valid_epoch(current)?;

    let (joined, role) = active_member(t, group, access, exclusive).await?;
    if access.room.is_some() && t.query_opt(
        "SELECT 1 FROM secure_room_device WHERE room=$1 AND device=$2 AND joined_epoch=$3",
        &[&group, &access.device, &joined],
    ).await?.is_none() {
        return Err(DENIED_MLS);
    }

    Ok((current, joined, role, tree_hash))
}

async fn lock_sync_object(
    t: &Transaction<'_>,
    actor: Uuid,
    object_id: Uuid,
) -> Res<()> {
    t.query_one(
        "SELECT pg_advisory_xact_lock(
            hashtextextended(
                'daydream.sync-key.v1:' || $1::uuid::text || ':' || $2::uuid::text,
                0
            )
         )",
        &[&actor, &object_id],
    )
    .await?;

    Ok(())
}
const BAD_MLS: Fault = Fault(400, "INVALID_MLS_REQUEST");
const DENIED_MLS: Fault = Fault(403, "MLS_ACCESS_DENIED");
const NO_KP: Fault = Fault(409, "MLS_KEY_PACKAGE_EXHAUSTED");

fn decode_sync_key(raw: &str, visit_raw: Option<&str>) -> Res<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Fault(503, "SYNC_KEY_UNCONFIGURED"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| Fault(503, "SYNC_KEY_INVALID"))?;
    if bytes.len() != 32 {
        return Err(Fault(503, "SYNC_KEY_INVALID"));
    }
    if let Some(visit) = visit_raw {
        let vt = visit.trim();
        if vt == trimmed
            || URL_SAFE_NO_PAD
                .decode(vt)
                .is_ok_and(|vb| vb.as_slice() == bytes.as_slice())
        {
            return Err(Fault(503, "SYNC_KEY_INVALID"));
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn configured_sync_key() -> Res<Option<[u8; 32]>> {
    let Ok(raw) = std::env::var("HOTEL_SYNC_KEY") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let visit = std::env::var("HOTEL_VISIT_KEY").ok();
    decode_sync_key(&raw, visit.as_deref()).map(Some)
}

pub fn sync_master_key() -> Res<[u8; 32]> {
    let raw = std::env::var("HOTEL_SYNC_KEY").map_err(|_| Fault(503, "SYNC_KEY_UNCONFIGURED"))?;
    let visit = std::env::var("HOTEL_VISIT_KEY").ok();
    decode_sync_key(&raw, visit.as_deref())
}

pub async fn prune(t: &Transaction<'_>) -> Res<()> {
    t.execute(
        "DELETE FROM mls_key_package
         WHERE expires_at <= clock_timestamp()
            OR (consumed_at IS NOT NULL AND consumed_at <= clock_timestamp() - interval '1 day')",
        &[],
    )
    .await?;
    t.execute(
        "DELETE FROM mls_welcome
         WHERE (consumed_at IS NOT NULL AND consumed_at <= clock_timestamp() - interval '1 day')
            OR (consumed_at IS NULL AND created_at <= clock_timestamp() - interval '30 days')",
        &[],
    )
    .await?;
    Ok(())
}

fn valid_tree_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Uploads a batch (1..=32) of fresh RFC 9420 KeyPackages for a trusted device scoped to one dream.
pub async fn publish_key_packages(
    t: &Transaction<'_>,
    instance_id: Uuid,
    dream_id: Uuid,
    traveler_id: Uuid,
    device_id: Uuid,
    packages_b64: &[String],
) -> Res<Value> {
    if packages_b64.is_empty() || packages_b64.len() > 32 {
        return Err(BAD_MLS);
    }
    let now_sec = now();
    let mut parsed = Vec::with_capacity(packages_b64.len());
    for b64 in packages_b64 {
        let bytes = checked_b64(b64, 64, 65536)?;
        validate_key_package(&bytes, instance_id, traveler_id, device_id, now_sec)?;
        let d = digest(&bytes);
        parsed.push((bytes, d));
    }
    let trusted = t
        .query_opt(
            "SELECT 1 FROM device_identity WHERE id=$1 AND traveler_id=$2 AND state='trusted' FOR UPDATE",
            &[&device_id, &traveler_id],
        )
        .await?;
    if trusted.is_none() {
        return Err(DENIED_MLS);
    }
    let existing_dream: i64 = t
        .query_one(
            "SELECT count(*) FROM mls_key_package
             WHERE device_id=$1 AND traveler_id=$2 AND instance_id=$3
               AND dream_id=$4
               AND consumed_at IS NULL AND expires_at>clock_timestamp()",
            &[&device_id, &traveler_id, &instance_id, &dream_id],
        )
        .await?
        .get(0);
    let existing_total: i64 = t
        .query_one(
            "SELECT count(*) FROM mls_key_package
             WHERE device_id=$1 AND traveler_id=$2 AND instance_id=$3
               AND consumed_at IS NULL AND expires_at>clock_timestamp()",
            &[&device_id, &traveler_id, &instance_id],
        )
        .await?
        .get(0);
    let batch = parsed.len() as i64;
    if existing_dream + batch > MAX_ACTIVE_KP_PER_DREAM
        || existing_total + batch > MAX_ACTIVE_KP_PER_DEVICE
    {
        return Err(Fault(429, "MLS_KEY_PACKAGE_LIMIT"));
    }
    let mut inserted = 0usize;
    for (bytes, d) in parsed {
        let n = t
            .execute(
                "INSERT INTO mls_key_package(instance_id,traveler_id,device_id,dream_id,ciphersuite,package_bytes,digest)
                 VALUES($1,$2,$3,$4,1,$5,$6) ON CONFLICT(digest) DO NOTHING",
                &[&instance_id, &traveler_id, &device_id, &dream_id, &bytes, &d],
            )
            .await?;
        inserted += n as usize;
    }
    let available: i64 = t
        .query_one(
            "SELECT count(*) FROM mls_key_package
             WHERE device_id=$1 AND traveler_id=$2 AND instance_id=$3
               AND dream_id=$4
               AND consumed_at IS NULL AND expires_at>clock_timestamp()",
            &[&device_id, &traveler_id, &instance_id, &dream_id],
        )
        .await?
        .get(0);
    Ok(json!({ "inserted": inserted, "available": available }))
}

pub(crate) async fn claim_key_package(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    target_device: Uuid,
) -> Res<Value> {
    let (instance, _) = current_instance(t).await?;

    let owner = t
        .query_opt(
            "SELECT traveler_id
             FROM device_identity
             WHERE id=$1 AND state='trusted'
             FOR SHARE",
            &[&target_device],
        )
        .await?
        .ok_or(DENIED_MLS)?
        .get::<_, Uuid>(0);

    if !access.authorized_members.contains(&access.uid) {
        return Err(DENIED_MLS);
    }
    if owner != access.uid {
        let owner_member = t
            .query_opt(
                "SELECT 1 FROM app_member m
                 JOIN traveler p ON p.id=m.account AND p.enabled
                 JOIN grants_v2 g ON g.traveler_id=p.id AND g.dream_id=m.dream AND g.cap='open'
                 WHERE m.dream=$1 AND m.account=$2
                   AND NOT EXISTS(SELECT 1 FROM legal_restriction WHERE account=m.account)
                 FOR SHARE OF m,p,g",
                &[&access.app, &owner],
            )
            .await?;
        if owner_member.is_none() {
            return Err(DENIED_MLS);
        }
    }

    let row = t
        .query_opt(
            "WITH picked AS (
                SELECT kp.id
                FROM mls_key_package kp
                WHERE kp.device_id=$1
                  AND kp.traveler_id=$2
                  AND kp.instance_id=$3
                  AND kp.dream_id=$4
                  AND kp.ciphersuite=1
                  AND kp.consumed_at IS NULL
                  AND kp.expires_at > clock_timestamp()
                ORDER BY kp.created_at, kp.id
                LIMIT 1
                FOR UPDATE OF kp SKIP LOCKED
             )
             UPDATE mls_key_package kp
             SET consumed_at=clock_timestamp()
             FROM picked
             WHERE kp.id=picked.id AND kp.consumed_at IS NULL
             RETURNING kp.id,kp.device_id,kp.traveler_id,
                       kp.ciphersuite,kp.package_bytes,kp.digest",
            &[&target_device, &owner, &instance, &access.app],
        )
        .await?
        .ok_or(NO_KP)?;

    let bytes: Vec<u8> = row.get(4);
    let recorded_digest: String = row.get(5);

    if digest(&bytes) != recorded_digest
        || validate_key_package(&bytes, instance, owner, target_device, now()).is_err()
    {
        return Err(Fault(500, "MLS_KEY_PACKAGE_CORRUPT"));
    }

    Ok(json!({
        "id": row.get::<_, Uuid>(0),
        "deviceId": row.get::<_, Uuid>(1),
        "travelerId": row.get::<_, Uuid>(2),
        "ciphersuite": row.get::<_, i32>(3),
        "packageB64": STANDARD.encode(&bytes),
        "digest": recorded_digest,
    }))
}

/// Register the authenticated creator at epoch zero under the checked group scope.
async fn create_group(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    group_id: Uuid,
    tree_hash: &str,
) -> Res<Value> {
    let managed = t
        .query_opt("SELECT 1 FROM secure_room WHERE id=$1", &[&group_id])
        .await?
        .is_some();
    check_group_scope(access.room, group_id, managed)?;
    let dream_id = access.app;
    let owner_id = access.uid;
    let owner_device = access.device;
    let owner_history = access.owner_history_mode();
    if !valid_tree_hash(tree_hash) {
        return Err(BAD_MLS);
    }
    let trusted = t
        .query_opt(
            "SELECT 1 FROM device_identity WHERE id=$1 AND traveler_id=$2 AND state='trusted' FOR SHARE",
            &[&owner_device, &owner_id],
        )
        .await?;
    if trusted.is_none() {
        return Err(DENIED_MLS);
    }
    t.query_one(
        "SELECT pg_advisory_xact_lock(
            hashtextextended('daydream.mls-group-cap.v1:' || $1::uuid::text || ':' || $2::uuid::text, 0)
         )",
        &[&dream_id, &owner_id],
    )
    .await?;
    let owned: i64 = t
        .query_one(
            "SELECT count(*) FROM mls_group WHERE dream_id=$1 AND owner_id=$2",
            &[&dream_id, &owner_id],
        )
        .await?
        .get(0);
    if owned >= MAX_GROUPS_PER_OWNER_DREAM {
        return Err(Fault(429, "MLS_GROUP_LIMIT"));
    }
    let data_epoch: i64 = t
        .query_one("SELECT epoch FROM hotel_instance FOR SHARE", &[])
        .await?
        .get(0);
    let inserted = t
        .execute(
            "INSERT INTO mls_group(id,dream_id,owner_id,ciphersuite,epoch,tree_hash,data_epoch)
             VALUES($1,$2,$3,1,0,$4,$5)
             ON CONFLICT(id) DO NOTHING",
            &[&group_id, &dream_id, &owner_id, &tree_hash, &data_epoch],
        )
        .await?;
    if inserted != 1 {
        return Err(Fault(409, "MLS_GROUP_EXISTS"));
    }
    t.execute(
        "INSERT INTO mls_group_member(group_id,traveler_id,device_id,role,history_mode,joined_epoch)
         VALUES($1,$2,$3,'owner',$4,0)",
        &[&group_id, &owner_id, &owner_device, &owner_history],
    )
    .await?;
    Ok(json!({
        "groupId": group_id,
        "epoch": 0,
        "treeHash": tree_hash,
    }))
}

/// Outcome of serialized Commit arbitration.
#[derive(Debug)]
pub enum CommitArbitration {
    Accepted {
        epoch: i64,
        tree_hash: String,
    },
    EpochConflict {
        current_epoch: i64,
        missing_commits: Vec<Value>,
        has_more: bool,
    },
}

/// Strict linearizable Commit submission for a group.
/// Acquires `FOR UPDATE` on `mls_group`. If `expected_epoch != current_epoch`,
/// returns `CommitArbitration::EpochConflict` containing all commits after `expected_epoch`
/// so the client can cleanly discard its staged commit, catch up, and retry.
pub(crate) async fn submit_commit(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    group_id: Uuid,
    expected_epoch: i64,
    commit_b64: &str,
    next_tree_hash: &str,
    added_devices: &[(Uuid, Uuid, &str)],
    removed_devices: &[Uuid],
    welcome_b64: Option<&str>,
) -> Res<CommitArbitration> {
    valid_epoch(expected_epoch)?;

    if !valid_tree_hash(next_tree_hash)
        || added_devices.len() > 1
        || removed_devices.len() > 256
        || welcome_b64.is_some() != (added_devices.len() == 1)
    {
        return Err(BAD_MLS);
    }

    let commit_bytes = checked_b64(commit_b64, 32, 262144)?;
    validate_commit_message(&commit_bytes, group_id, expected_epoch)?;

    let welcome = welcome_b64
        .map(|value| checked_b64(value, 64, 262144))
        .transpose()?;

    if let Some(bytes) = welcome.as_ref() {
        validate_welcome_message(bytes, added_devices.len())?;
    }

    let mut removed = HashSet::new();

    for &device in removed_devices {
        if device == access.device || !removed.insert(device) {
            return Err(BAD_MLS);
        }
    }

    for &(uid, device, history) in added_devices {
        if !matches!(
            history,
            "after_join" | "current_snapshot" | "approved_history"
        ) || removed.contains(&device)
            || device == access.device
        {
            return Err(BAD_MLS);
        }

        if !access.authorized_members.contains(&uid) {
            return Err(DENIED_MLS);
        }
    }

    // Lock ordering is identical for every submission.
    // First lock the hotel epoch and group, then inspect membership.
    let (current_epoch, joined_epoch, actor_role, _) =
        lock_group(t, group_id, access, true).await?;

    if current_epoch != expected_epoch {
        if !access.read && !(access.room.is_some() && access.send) {
            return Err(DENIED_MLS);
        }

        let (missing_commits, has_more) = commit_page(
            t,
            group_id,
            expected_epoch.max(joined_epoch),
        )
        .await?;

        return Ok(CommitArbitration::EpochConflict {
            current_epoch,
            missing_commits,
            has_more,
        });
    }

    // lock_group already verified active membership, device trust and the
    // matching enrollment epoch. Recheck the room owner under that lock.
    let room_owner = if access.room.is_some() {
        t.query_opt(
            "SELECT r.owner FROM secure_room r JOIN mls_group g
               ON g.id=r.id AND g.owner_id=r.owner AND g.dream_id=r.dream
                  AND g.data_epoch=r.data_epoch
             WHERE r.id=$1 AND r.dream=$2",
            &[&group_id, &access.app],
        )
        .await?
        .map(|row| row.get(0))
    } else {
        None
    };
    let is_privileged = access.can_manage_members(&actor_role, room_owner)?;
    for &(uid, _, history) in added_devices {
        if access.room.is_some() && history != "after_join" {
            return Err(DENIED_MLS);
        }
        // Linking one's own second device never confers historical access.
        if !is_privileged && (uid != access.uid || history != "after_join") {
            return Err(DENIED_MLS);
        }
    }

    let next_epoch = current_epoch
        .checked_add(1)
        .filter(|n| *n <= MAX_SAFE_EPOCH)
        .ok_or(Fault(409, "MLS_EPOCH_OVERFLOW"))?;

    if !added_devices.is_empty() {
        let active_count: i64 = t
            .query_one(
                "SELECT count(*) FROM mls_group_member WHERE group_id=$1 AND removed_epoch IS NULL",
                &[&group_id],
            )
            .await?
            .get(0);
        if active_count + added_devices.len() as i64 > MAX_ACTIVE_MEMBERS_PER_GROUP {
            return Err(Fault(429, "MLS_MEMBER_LIMIT"));
        }
    }

    for &(uid, device, _) in added_devices {
        trusted_device(t, uid, device).await?;

        if let Some(row) = t
            .query_opt(
                "SELECT traveler_id, removed_epoch
                 FROM mls_group_member
                 WHERE group_id=$1 AND device_id=$2
                 FOR UPDATE",
                &[&group_id, &device],
            )
            .await?
        {
            let prior_owner: Uuid = row.get(0);
            let removed_epoch: Option<i64> = row.get(1);

            if prior_owner != uid || removed_epoch.is_none() {
                return Err(BAD_MLS);
            }
        }
    }

    for device in removed_devices {
        let target = t
            .query_opt(
                "SELECT m.role, m.traveler_id, d.state
                 FROM mls_group_member m
                 JOIN device_identity d
                   ON d.id = m.device_id AND d.traveler_id = m.traveler_id
                 WHERE m.group_id=$1 AND m.device_id=$2 AND m.removed_epoch IS NULL
                 FOR UPDATE OF m",
                &[&group_id, device],
            )
            .await?
            .ok_or(BAD_MLS)?;
        let target_role: String = target.get(0);
        let target_traveler: Uuid = target.get(1);
        let target_state: String = target.get(2);
        // Any active member may evict a revoked device to restore PCS; removing
        // a trusted device enforces role hierarchy (never let non-owner evict owner).
        if target_state != "revoked" {
            if target_role == "owner"
                || (target_role == "admin" && actor_role != "owner")
                || (target_traveler != access.uid && !is_privileged)
            {
                return Err(DENIED_MLS);
            }
        }
    }

    t.execute(
        "INSERT INTO mls_commit_log(
            group_id,epoch,actor_device,commit_bytes,tree_hash
         ) VALUES($1,$2,$3,$4,$5)",
        &[
            &group_id,
            &next_epoch,
            &access.device,
            &commit_bytes,
            &next_tree_hash,
        ],
    )
    .await?;

    let updated = t
        .execute(
            "UPDATE mls_group
             SET epoch=$2,tree_hash=$3,updated_at=clock_timestamp()
             WHERE id=$1 AND epoch=$4",
            &[&group_id, &next_epoch, &next_tree_hash, &current_epoch],
        )
        .await?;

    if updated != 1 {
        return Err(Fault(409, "MLS_GROUP_CHANGED"));
    }

    for &(uid, device, history_mode) in added_devices {
        let changed = t
            .execute(
                "INSERT INTO mls_group_member(
                    group_id,traveler_id,device_id,role,history_mode,
                    joined_epoch,removed_epoch,history_package,join_kind
                 ) VALUES($1,$2,$3,'member',$4,$5,NULL,$6,
                     CASE WHEN EXISTS(SELECT 1 FROM mls_group_member
                        WHERE group_id=$1 AND traveler_id=$2 AND removed_epoch IS NULL)
                     THEN 'device' ELSE 'member' END)
                 ON CONFLICT(group_id,device_id) DO UPDATE
                 SET role='member',
                     history_mode=excluded.history_mode,
                     history_package=excluded.history_package,
                     join_kind=excluded.join_kind,
                     joined_epoch=excluded.joined_epoch,
                     removed_epoch=NULL
                 WHERE mls_group_member.removed_epoch IS NOT NULL
                   AND mls_group_member.traveler_id=excluded.traveler_id",
                &[&group_id, &uid, &device, &history_mode, &next_epoch, &access.package],
            )
            .await?;

        if changed != 1 {
            return Err(BAD_MLS);
        }

        let bytes = welcome.as_ref().ok_or(BAD_MLS)?;

        t.execute(
            "INSERT INTO mls_welcome(
                group_id,epoch,recipient_device,welcome_bytes
             ) VALUES($1,$2,$3,$4)",
            &[&group_id, &next_epoch, &device, bytes],
        )
        .await?;
    }

    for device in removed_devices {
        let changed = t
            .execute(
                "UPDATE mls_group_member
                 SET removed_epoch=$3
                 WHERE group_id=$1 AND device_id=$2
                   AND removed_epoch IS NULL",
                &[&group_id, device, &next_epoch],
            )
            .await?;

        if changed != 1 {
            return Err(BAD_MLS);
        }

        t.execute(
            "DELETE FROM mls_welcome
             WHERE group_id=$1 AND recipient_device=$2
               AND consumed_at IS NULL",
            &[&group_id, device],
        )
        .await?;
    }

    Ok(CommitArbitration::Accepted {
        epoch: next_epoch,
        tree_hash: next_tree_hash.into(),
    })
}

async fn group_revoked_devices(t: &Transaction<'_>, group_id: Uuid) -> Res<Vec<Uuid>> {
    let rows = t
        .query(
            "SELECT m.device_id
             FROM mls_group_member m
             JOIN device_identity d
               ON d.id = m.device_id AND d.traveler_id = m.traveler_id
             WHERE m.group_id=$1
               AND m.removed_epoch IS NULL
               AND d.state='revoked'
             ORDER BY m.device_id",
            &[&group_id],
        )
        .await?;
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

async fn commit_page(
    t: &Transaction<'_>,
    group_id: Uuid,
    after_epoch: i64,
) -> Res<(Vec<Value>, bool)> {
    let rows = t
        .query(
            "SELECT epoch,actor_device,commit_bytes,tree_hash
             FROM mls_commit_log
             WHERE group_id=$1 AND epoch>$2
             ORDER BY epoch ASC
             LIMIT 129",
            &[&group_id, &after_epoch],
        )
        .await?;

    let mut out = Vec::new();
    let mut used_bytes = 0usize;
    let mut has_more = false;
    for row in rows {
        if out.len() >= 128 {
            has_more = true;
            break;
        }
        let bytes: Vec<u8> = row.get(2);
        let item_bytes = bytes.len().div_ceil(3) * 4 + 256;
        if !out.is_empty() && used_bytes + item_bytes > MAX_PAGE_BYTES {
            has_more = true;
            break;
        }
        used_bytes += item_bytes;
        out.push(json!({
            "epoch": row.get::<_, i64>(0),
            "actorDevice": row.get::<_, Uuid>(1),
            "commitB64": STANDARD.encode(&bytes),
            "treeHash": row.get::<_, String>(3),
        }));
    }
    Ok((out, has_more))
}

pub(crate) async fn fetch_commits(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    group_id: Uuid,
    after_epoch: i64,
) -> Res<(Vec<Value>, bool, Vec<Uuid>)> {
    valid_epoch(after_epoch)?;

    let (_, joined_epoch, _, _) = lock_group(t, group_id, access, false).await?;

    let (commits, has_more) = commit_page(t, group_id, after_epoch.max(joined_epoch)).await?;
    let revoked = group_revoked_devices(t, group_id).await?;
    Ok((commits, has_more, revoked))
}

pub(crate) async fn group_status(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    group_id: Uuid,
) -> Res<Value> {
    let (epoch, _, _, tree_hash) = lock_group(t, group_id, access, false).await?;
    let revoked = group_revoked_devices(t, group_id).await?;
    Ok(json!({
        "groupId": group_id,
        "epoch": epoch,
        "treeHash": tree_hash,
        "revokedDeviceIds": revoked,
    }))
}

pub(crate) async fn fetch_welcomes(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
) -> Res<(Vec<Value>, bool)> {
    let (_, data_epoch) = current_instance(t).await?;

    let rows = t
        .query(
            "SELECT w.id,w.group_id,w.epoch,w.welcome_bytes
             FROM mls_welcome w
             JOIN mls_group g ON g.id=w.group_id
             JOIN mls_group_member m
               ON m.group_id=w.group_id
              AND m.device_id=w.recipient_device
             JOIN device_identity d
               ON d.id=m.device_id AND d.traveler_id=m.traveler_id
             WHERE w.recipient_device=$1
               AND m.traveler_id=$2
               AND g.dream_id=$3
               AND g.data_epoch=$4
               AND g.ciphersuite=1
               AND m.removed_epoch IS NULL
               AND m.joined_epoch=w.epoch
               AND (($5::uuid IS NULL AND NOT EXISTS (SELECT FROM secure_room r WHERE r.id=w.group_id))
                    OR (w.group_id=$5 AND EXISTS (
                        SELECT FROM secure_room_device rd WHERE rd.room=w.group_id
                          AND rd.device=w.recipient_device AND rd.joined_epoch=m.joined_epoch)))
               AND w.consumed_at IS NULL
               AND d.state='trusted'
             ORDER BY w.created_at,w.id
             LIMIT 65",
            &[&access.device, &access.uid, &access.app, &data_epoch, &access.room],
        )
        .await?;

    let mut out = Vec::new();
    let mut used_bytes = 0usize;
    let mut has_more = false;
    for row in rows {
        if out.len() >= 64 {
            has_more = true;
            break;
        }
        let bytes: Vec<u8> = row.get(3);
        let item_bytes = bytes.len().div_ceil(3) * 4 + 256;
        if !out.is_empty() && used_bytes + item_bytes > MAX_PAGE_BYTES {
            has_more = true;
            break;
        }
        used_bytes += item_bytes;
        out.push(json!({
            "id": row.get::<_, Uuid>(0),
            "groupId": row.get::<_, Uuid>(1),
            "epoch": row.get::<_, i64>(2),
            "welcomeB64": STANDARD.encode(&bytes),
        }));
    }
    Ok((out, has_more))
}

pub(crate) async fn ack_welcome(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    welcome_id: Uuid,
) -> Res<()> {
    let group_id: Uuid = t
        .query_opt(
            "SELECT group_id FROM mls_welcome
             WHERE id=$1 AND recipient_device=$2",
            &[&welcome_id, &access.device],
        )
        .await?
        .ok_or(DENIED_MLS)?
        .get(0);

    let (_, joined_epoch, _, _) = lock_group(t, group_id, access, false).await?;

    let count = t
        .execute(
            "UPDATE mls_welcome
             SET consumed_at=coalesce(consumed_at,clock_timestamp())
             WHERE id=$1 AND recipient_device=$2 AND group_id=$3
               AND epoch=$4",
            &[&welcome_id, &access.device, &group_id, &joined_epoch],
        )
        .await?;

    if count != 1 {
        return Err(DENIED_MLS);
    }

    Ok(())
}

/// Gets or creates the current active ephemeral auto-sync key for ONE privacy object.
/// Callers MUST ONLY release the returned raw key to the client AFTER cloud privacy consent passes.
async fn insert_sync_key(
    t: &Transaction<'_>,
    master_key: &[u8; 32],
    actor: Uuid,
    object_id: Uuid,
    version: i64,
) -> Res<SyncObjectKey> {
    let version_u64 = u64::try_from(version)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(Fault(500, "SYNC_KEY_VERSION_INVALID"))?;

    let fresh = SyncObjectKey::generate(&object_id.to_string(), version_u64)
        .map_err(|_| Fault(500, "SYNC_KEY_GEN_FAILED"))?;

    let wrapped = wrap_sync_key_at_rest(master_key, &actor.to_string(), &fresh)
        .map_err(|_| Fault(500, "SYNC_KEY_WRAP_FAILED"))?;

    t.execute(
        "INSERT INTO sync_object_key(
            actor,object_id,key_version,nonce_b64,wrapped_b64
         ) VALUES($1,$2,$3,$4,$5)",
        &[
            &actor,
            &object_id,
            &version,
            &wrapped.nonce_b64,
            &wrapped.wrapped_b64,
        ],
    )
    .await?;

    Ok(fresh)
}

async fn next_sync_version(
    t: &Transaction<'_>,
    actor: Uuid,
    object_id: Uuid,
) -> Res<i64> {
    let last: i64 = t
        .query_one(
            "SELECT coalesce(max(key_version),0)
             FROM sync_object_key
             WHERE actor=$1 AND object_id=$2",
            &[&actor, &object_id],
        )
        .await?
        .get(0);

    last.checked_add(1)
        .filter(|v| *v > 0)
        .ok_or(Fault(409, "SYNC_KEY_VERSION_OVERFLOW"))
}

pub async fn active_sync_key(
    t: &Transaction<'_>,
    master_key: &[u8; 32],
    actor: Uuid,
    object_id: Uuid,
) -> Res<SyncObjectKey> {
    lock_sync_object(t, actor, object_id).await?;

    let existing = t
        .query_opt(
            "SELECT key_version,nonce_b64,wrapped_b64
             FROM sync_object_key
             WHERE actor=$1 AND object_id=$2 AND revoked_at IS NULL
             FOR UPDATE",
            &[&actor, &object_id],
        )
        .await?;

    if let Some(row) = existing {
        let version: i64 = row.get(0);

        let key_version = u64::try_from(version)
            .ok()
            .filter(|n| *n > 0)
            .ok_or(Fault(500, "SYNC_KEY_CORRUPT"))?;

        let wrapped = WrappedSyncKey {
            object_id: object_id.to_string(),
            key_version,
            nonce_b64: row.get(1),
            wrapped_b64: row.get(2),
        };

        return unwrap_sync_key_at_rest(master_key, &actor.to_string(), &wrapped)
            .map_err(|_| Fault(500, "SYNC_KEY_CORRUPT"));
    }

    let version = next_sync_version(t, actor, object_id).await?;

    insert_sync_key(t, master_key, actor, object_id, version).await
}

pub async fn rotate_sync_key(
    t: &Transaction<'_>,
    master_key: &[u8; 32],
    actor: Uuid,
    object_id: Uuid,
) -> Res<u64> {
    lock_sync_object(t, actor, object_id).await?;

    let next_version = next_sync_version(t, actor, object_id).await?;

    t.execute(
        "UPDATE sync_object_key
         SET revoked_at=clock_timestamp()
         WHERE actor=$1 AND object_id=$2 AND revoked_at IS NULL",
        &[&actor, &object_id],
    )
    .await?;

    drop(insert_sync_key(
        t,
        master_key,
        actor,
        object_id,
        next_version,
    ).await?);

    Ok(next_version as u64)
}

pub(crate) fn is_mls_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "mlsPublishKeyPackages"
            | "mlsClaimKeyPackage"
            | "mlsCreateGroup"
            | "mlsSubmitCommit"
            | "mlsFetchCommits"
            | "mlsFetchWelcomes"
            | "mlsAckWelcome"
            | "mlsGroupStatus"
            | "mlsPostMessage"
            | "mlsPrepareHistory"
            | "mlsFetchMessages"
    )
}

#[derive(Debug)]
pub(crate) enum MlsRpcOutcome {
    Ok(Value),
    EpochConflict(Value),
}

fn rpc_uuid(body: &Value, name: &str) -> Res<Uuid> {
    let raw = body.get(name).and_then(Value::as_str).ok_or(BAD_MLS)?;
    let parsed = Uuid::parse_str(raw).map_err(|_| BAD_MLS)?;
    if parsed.is_nil() || parsed.to_string() != raw {
        return Err(BAD_MLS);
    }
    Ok(parsed)
}

fn rpc_text<'a>(body: &'a Value, name: &str) -> Res<&'a str> {
    body.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(BAD_MLS)
}

fn rpc_epoch(body: &Value, name: &str) -> Res<i64> {
    let epoch = body.get(name)
        .and_then(Value::as_i64)
        .ok_or(BAD_MLS)?;

    valid_epoch(epoch)?;
    Ok(epoch)
}

fn rpc_list<'a>(body: &'a Value, name: &str, max: usize) -> Res<&'a [Value]> {
    match body.get(name) {
        None => Ok(&[]),
        Some(Value::Array(items)) if items.len() <= max => Ok(items),
        _ => Err(BAD_MLS),
    }
}

fn authorize_rpc(
    layer: &Value,
    cmd: &str,
    body: &Value,
    access: &MlsAccess<'_>,
) -> Res<()> {
    let flags = layer["secure"].as_array().ok_or(DENIED_MLS)?;
    if layer.get("role").and_then(Value::as_str) != Some("local")
        || flags.is_empty()
        || !access.open
        || !access.authorized_members.contains(&access.uid)
    {
        return Err(DENIED_MLS);
    }
    let permits = |name: &str| flags.iter().any(|f| f.as_str() == Some(name));
    let allowed = match cmd {
        // Room content is only accessible through the separately authorized
        // send/list operations. A send ticket may sync control state only.
        "mlsPostMessage" | "mlsPrepareHistory" | "mlsFetchMessages" if access.room.is_some() => false,
        "mlsFetchCommits" | "mlsFetchWelcomes" | "mlsAckWelcome" if access.room.is_some() => {
            (access.read && permits("read")) || (access.send && permits("send"))
        }
        "mlsPublishKeyPackages" => {
            (access.read || access.send) && (permits("read") || permits("send"))
        }
        "mlsClaimKeyPackage" => access.send && permits("send") && permits("members"),
        "mlsCreateGroup" => access.send && permits("send"),
        "mlsSubmitCommit" => {
            let changes_members = body
                .get("addedDevices")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
                || body
                    .get("removedDevices")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
            access.send && permits("send") && (!changes_members || permits("members"))
        }
        "mlsPrepareHistory" | "mlsPostMessage" if cmd == "mlsPrepareHistory" || body.get("sourceId").is_some() => {
            access.read && access.send && permits("members") && permits("send") && permits("read")
        }
        "mlsPostMessage" => access.send && permits("send"),
        "mlsFetchMessages" | "mlsFetchCommits" | "mlsFetchWelcomes" | "mlsAckWelcome" => {
            access.read && permits("read")
        }
        "mlsGroupStatus" => {
            (access.read && permits("read")) || (access.send && permits("send"))
        }
        _ => return Err(BAD_MLS),
    };
    if !allowed {
        return Err(DENIED_MLS);
    }
    Ok(())
}

pub(crate) async fn handle_rpc(
    t: &deadpool_postgres::Transaction<'_>,
    layer: &Value,
    cmd: &str,
    body: &Value,
    access: &MlsAccess<'_>,
) -> Res<MlsRpcOutcome> {
    if !is_mls_command(cmd) || !body.is_object() {
        return Err(BAD_MLS);
    }

    authorize_rpc(layer, cmd, body, access)?;

    if body.get("deviceId").is_some() {
        let supplied = rpc_uuid(body, "deviceId")?;
        if supplied != access.device {
            return Err(DENIED_MLS);
        }
    }

    if body.get("dreamId").is_some() {
        let supplied = rpc_uuid(body, "dreamId")?;
        if supplied != access.app {
            return Err(DENIED_MLS);
        }
    }

    trusted_device(t, access.uid, access.device).await?;

    let output = match cmd {
        "mlsPostMessage" => delivery::post(t, access, body).await?.receipt,
        "mlsPrepareHistory" => delivery::prepare_history(t, access, body).await?,
        "mlsFetchMessages" => delivery::fetch(t, access, body).await?,
        "mlsPublishKeyPackages" => {
            let packages = rpc_list(body, "packagesB64", 32)?;

            if packages.is_empty() {
                return Err(BAD_MLS);
            }

            let packages = packages
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|s| !s.is_empty() && s.len() <= 87384)
                        .map(str::to_owned)
                        .ok_or(BAD_MLS)
                })
                .collect::<Res<Vec<_>>>()?;

            let (instance, _) = current_instance(t).await?;

            publish_key_packages(
                t,
                instance,
                access.app,
                access.uid,
                access.device,
                &packages,
            )
            .await?
        }

        "mlsClaimKeyPackage" => {
            claim_key_package(t, access, rpc_uuid(body, "targetDevice")?).await?
        }

        "mlsCreateGroup" => create_group(
            t,
            access,
            rpc_uuid(body, "groupId")?,
            rpc_text(body, "treeHash")?,
        )
        .await?,

        "mlsSubmitCommit" => {
            let added = rpc_list(body, "addedDevices", 1)?
                .iter()
                .map(|item| {
                    Ok((
                        rpc_uuid(item, "travelerId")?,
                        rpc_uuid(item, "deviceId")?,
                        rpc_text(item, "historyMode")?,
                    ))
                })
                .collect::<Res<Vec<_>>>()?;

            let removed = rpc_list(body, "removedDevices", 256)?
                .iter()
                .map(|item| {
                    let raw = item.as_str().ok_or(BAD_MLS)?;
                    let parsed = Uuid::parse_str(raw).map_err(|_| BAD_MLS)?;
                    if parsed.is_nil() || parsed.to_string() != raw {
                        return Err(BAD_MLS);
                    }
                    Ok(parsed)
                })
                .collect::<Res<Vec<_>>>()?;

            let welcome = match body.get("welcomeB64") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
                _ => return Err(BAD_MLS),
            };

            let outcome = submit_commit(
                t,
                access,
                rpc_uuid(body, "groupId")?,
                rpc_epoch(body, "expectedEpoch")?,
                rpc_text(body, "commitB64")?,
                rpc_text(body, "nextTreeHash")?,
                &added,
                &removed,
                welcome,
            )
            .await?;

            match outcome {
                CommitArbitration::Accepted { epoch, tree_hash } => {
                    json!({
                        "epoch": epoch,
                        "treeHash": tree_hash,
                    })
                }

                CommitArbitration::EpochConflict {
                    current_epoch,
                    missing_commits,
                    has_more,
                } => {
                    return Ok(MlsRpcOutcome::EpochConflict(json!({
                        "error": "MLS_EPOCH_CONFLICT",
                        "currentEpoch": current_epoch,
                        "missingCommits": missing_commits,
                        "hasMore": has_more,
                    })));
                }
            }
        }

        "mlsFetchCommits" => {
            let (commits, has_more, revoked) = fetch_commits(
                t,
                access,
                rpc_uuid(body, "groupId")?,
                rpc_epoch(body, "afterEpoch")?,
            )
            .await?;

            json!({
                "commits": commits,
                "hasMore": has_more,
                "revokedDeviceIds": revoked,
            })
        }

        "mlsGroupStatus" => {
            group_status(t, access, rpc_uuid(body, "groupId")?).await?
        }

        "mlsFetchWelcomes" => {
            let (welcomes, has_more) = fetch_welcomes(t, access).await?;
            json!({ "welcomes": welcomes, "hasMore": has_more })
        }

        "mlsAckWelcome" => {
            ack_welcome(t, access, rpc_uuid(body, "welcomeId")?).await?;
            json!({ "completed": true })
        }

        _ => return Err(BAD_MLS),
    };

    Ok(MlsRpcOutcome::Ok(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_room_group_authority_is_disjoint_from_explicit_groups() {
        let room = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert!(check_group_scope(None, other, false).is_ok());
        assert!(check_group_scope(Some(room), room, true).is_ok());
        assert!(check_group_scope(None, room, true).is_err());
        assert!(check_group_scope(Some(room), room, false).is_err());
        assert!(check_group_scope(Some(room), other, true).is_err());
        assert!(check_group_scope(Some(room), other, false).is_err());
    }

    #[test]
    fn managed_ownership_does_not_elevate_an_explicit_group_member() {
        let uid = Uuid::new_v4();
        let members = HashSet::from([uid]);
        let mut access = MlsAccess {
            room: Some(Uuid::new_v4()),
            package: "current-edition",
            uid,
            app: Uuid::new_v4(),
            device: Uuid::new_v4(),
            open: true,
            read: false,
            send: true,
            authorized_members: &members,
        };
        assert!(access.can_manage_members("member", Some(uid)).unwrap());
        assert!(access.can_manage_members("member", None).is_err());
        assert!(access.can_manage_members("owner", Some(Uuid::new_v4())).is_err());
        access.send = false;
        assert!(access.can_manage_members("member", Some(uid)).is_err());
        access.send = true;
        access.room = None;
        assert!(!access.can_manage_members("member", Some(uid)).unwrap());
        assert!(access.can_manage_members("owner", None).unwrap());
        assert!(access.can_manage_members("admin", None).unwrap());
    }

    #[test]
    fn managed_control_allows_sync_but_never_mailbox_or_history_rpc() {
        let uid = Uuid::new_v4();
        let members = HashSet::from([uid]);
        let mut access = MlsAccess {
            room: Some(Uuid::new_v4()),
            package: "current-edition",
            uid,
            app: Uuid::new_v4(),
            device: Uuid::new_v4(),
            open: true,
            read: false,
            send: true,
            authorized_members: &members,
        };
        assert_eq!(access.owner_history_mode(), "after_join");
        let layer = json!({"role":"local","secure":["send","read","members"]});
        let body = json!({});
        for cmd in ["mlsFetchCommits", "mlsFetchWelcomes", "mlsAckWelcome", "mlsGroupStatus"] {
            assert!(authorize_rpc(&layer, cmd, &body, &access).is_ok());
        }
        access.read = true;
        for cmd in ["mlsPostMessage", "mlsFetchMessages", "mlsPrepareHistory"] {
            assert!(authorize_rpc(&layer, cmd, &body, &access).is_err());
        }
        access.room = None;
        assert_eq!(access.owner_history_mode(), "approved_history");
        for cmd in ["mlsPostMessage", "mlsFetchMessages", "mlsPrepareHistory"] {
            assert!(authorize_rpc(&layer, cmd, &body, &access).is_ok());
        }
    }

    #[test]
    fn tree_hash_validation_rejects_short_or_non_hex() {
        assert!(valid_tree_hash(&"a".repeat(64)));
        assert!(!valid_tree_hash(&"a".repeat(63)));
        assert!(!valid_tree_hash(&"z".repeat(64)));
    }

    #[test]
    fn rpc_authorization_enforces_layer_flags_and_readonly_kp_publish() {
        let uid = Uuid::new_v4();
        let app = Uuid::new_v4();
        let device = Uuid::new_v4();
        let members: HashSet<Uuid> = [uid].into_iter().collect();
        let read_only_access = MlsAccess {
            room: None,
            package: "current-edition",
            uid,
            app,
            device,
            open: true,
            read: true,
            send: false,
            authorized_members: &members,
        };
        let send_only_access = MlsAccess {
            room: None,
            package: "current-edition",
            uid,
            app,
            device,
            open: true,
            read: false,
            send: true,
            authorized_members: &members,
        };
        let read_layer = json!({"role": "local", "secure": ["read"]});
        let send_layer = json!({"role": "local", "secure": ["send"]});
        let full_layer = json!({"role": "local", "secure": ["read", "send", "members"]});
        let frontend_layer = json!({"role": "frontend", "secure": ["read", "send", "members"]});
        let empty_body = json!({});

        // Read-only device + read-only local layer can publish KeyPackages and read, but cannot send/create/claim.
        assert!(authorize_rpc(&read_layer, "mlsPublishKeyPackages", &empty_body, &read_only_access).is_ok());
        assert!(authorize_rpc(&read_layer, "mlsFetchCommits", &empty_body, &read_only_access).is_ok());
        assert!(authorize_rpc(&read_layer, "mlsFetchWelcomes", &empty_body, &read_only_access).is_ok());
        assert!(authorize_rpc(&read_layer, "mlsAckWelcome", &empty_body, &read_only_access).is_ok());
        assert!(authorize_rpc(&read_layer, "mlsCreateGroup", &empty_body, &read_only_access).is_err());
        assert!(authorize_rpc(&read_layer, "mlsClaimKeyPackage", &empty_body, &read_only_access).is_err());
        assert!(authorize_rpc(&read_layer, "mlsSubmitCommit", &empty_body, &read_only_access).is_err());

        // Send-only layer without "members" allows createGroup and self-update commit, but rejects claim and add/remove commits.
        assert!(authorize_rpc(&send_layer, "mlsCreateGroup", &empty_body, &send_only_access).is_ok());
        assert!(authorize_rpc(&send_layer, "mlsPublishKeyPackages", &empty_body, &send_only_access).is_ok());
        assert!(authorize_rpc(&send_layer, "mlsSubmitCommit", &json!({"addedDevices": [], "removedDevices": []}), &send_only_access).is_ok());
        assert!(authorize_rpc(&send_layer, "mlsSubmitCommit", &json!({"addedDevices": [{}]}), &send_only_access).is_err());
        assert!(authorize_rpc(&send_layer, "mlsSubmitCommit", &json!({"removedDevices": [Uuid::new_v4()]}), &send_only_access).is_err());
        assert!(authorize_rpc(&send_layer, "mlsClaimKeyPackage", &empty_body, &send_only_access).is_err());
        assert!(authorize_rpc(&send_layer, "mlsFetchCommits", &empty_body, &send_only_access).is_err());

        // Full local layer with "members" allows claim and add/remove commits when access.send is true.
        assert!(authorize_rpc(&full_layer, "mlsClaimKeyPackage", &empty_body, &send_only_access).is_ok());
        assert!(authorize_rpc(&full_layer, "mlsSubmitCommit", &json!({"addedDevices": [{}]}), &send_only_access).is_ok());
        assert!(authorize_rpc(&full_layer, "mlsSubmitCommit", &json!({"removedDevices": [Uuid::new_v4()]}), &send_only_access).is_ok());

        // Frontend role is always rejected.
        assert!(authorize_rpc(&frontend_layer, "mlsPublishKeyPackages", &empty_body, &read_only_access).is_err());
        assert!(authorize_rpc(&frontend_layer, "mlsCreateGroup", &empty_body, &send_only_access).is_err());

        assert!(authorize_rpc(&read_layer, "mlsFetchMessages", &empty_body, &read_only_access).is_ok());
        assert!(authorize_rpc(&send_layer, "mlsPostMessage", &empty_body, &send_only_access).is_ok());
        assert!(authorize_rpc(&send_layer, "mlsPostMessage", &json!({"sourceId":"history"}), &send_only_access).is_err());
        assert!(authorize_rpc(&full_layer, "mlsPrepareHistory", &empty_body, &read_only_access).is_err());
        assert!(authorize_rpc(&frontend_layer, "mlsFetchMessages", &empty_body, &read_only_access).is_err());

        // mlsGroupStatus allows read or send layers, rejects frontend.
        assert!(authorize_rpc(&read_layer, "mlsGroupStatus", &empty_body, &read_only_access).is_ok());
        assert!(authorize_rpc(&send_layer, "mlsGroupStatus", &empty_body, &send_only_access).is_ok());
        assert!(authorize_rpc(&frontend_layer, "mlsGroupStatus", &empty_body, &read_only_access).is_err());
    }

    #[test]
    fn rfc9420_wire_validators_accept_real_mls_and_reject_forgeries() {
        use daydream_device::mls::MlsDevice;

        let instance = Uuid::new_v4();
        let alice_u = Uuid::new_v4();
        let alice_d = Uuid::new_v4();
        let bob_u = Uuid::new_v4();
        let bob_d = Uuid::new_v4();
        let mut alice = MlsDevice::generate(
            &instance.to_string(),
            &alice_u.to_string(),
            &alice_d.to_string(),
        )
        .unwrap();
        let mut bob = MlsDevice::generate(
            &instance.to_string(),
            &bob_u.to_string(),
            &bob_d.to_string(),
        )
        .unwrap();

        let kp_bundle = bob.generate_key_package().unwrap();
        let kp_bytes = STANDARD.decode(&kp_bundle.package_b64).unwrap();
        assert!(validate_key_package(&kp_bytes, instance, bob_u, bob_d, now()).is_ok());
        // Mismatched device or traveler credential rejected
        assert!(validate_key_package(&kp_bytes, instance, alice_u, bob_d, now()).is_err());
        assert!(validate_key_package(&kp_bytes, instance, bob_u, alice_d, now()).is_err());
        // Prefix-only zeros rejected
        let mut fake_kp = vec![0u8; 96];
        fake_kp[..8].copy_from_slice(&[0, 1, 0, 5, 0, 1, 0, 1]);
        assert!(validate_key_package(&fake_kp, instance, bob_u, bob_d, now()).is_err());
        // Tampered signature byte rejected
        let mut bad_sig = kp_bytes.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        assert!(validate_key_package(&bad_sig, instance, bob_u, bob_d, now()).is_err());

        // Test both 16-byte raw UUID and 36-byte string UUID group_ids
        for (raw_gid, use_bytes) in [(Uuid::new_v4(), true), (Uuid::new_v4(), false)] {
            let gid_vec = if use_bytes {
                raw_gid.as_bytes().to_vec()
            } else {
                raw_gid.to_string().into_bytes()
            };
            alice.create_group(&gid_vec).unwrap();
            let kp2 = bob.generate_key_package().unwrap();
            let commit_bundle = alice.prepare_add_member(&gid_vec, &kp2.package_b64).unwrap();
            let commit_bytes = STANDARD.decode(&commit_bundle.commit_b64).unwrap();
            let welcome_bytes = STANDARD
                .decode(commit_bundle.welcome_b64.as_ref().unwrap())
                .unwrap();
            assert!(validate_commit_message(&commit_bytes, raw_gid, 0).is_ok());
            assert!(validate_commit_message(&commit_bytes, raw_gid, 1).is_err());
            assert!(validate_commit_message(&commit_bytes, Uuid::new_v4(), 0).is_err());
            assert!(validate_welcome_message(&welcome_bytes, 1).is_ok());
            assert!(validate_welcome_message(&welcome_bytes, 0).is_err());
            assert!(validate_welcome_message(&welcome_bytes, 2).is_err());

            // Prefix-only commit/welcome rejected
            let mut fake_commit = vec![0u8; 64];
            fake_commit[..4].copy_from_slice(&[0, 1, 0, 2]);
            assert!(validate_commit_message(&fake_commit, raw_gid, 0).is_err());
            let mut fake_welcome = vec![0u8; 96];
            fake_welcome[..6].copy_from_slice(&[0, 1, 0, 3, 0, 1]);
            assert!(validate_welcome_message(&fake_welcome, 1).is_err());

            // Application ciphertext (content_type=1) must be rejected as Commit (content_type=3)
            alice.confirm_pending_commit(&gid_vec).unwrap();
            let app_ct_b64 = alice
                .encrypt_application(&gid_vec, b"hello", b"")
                .unwrap();
            let app_ct = STANDARD.decode(&app_ct_b64).unwrap();
            assert!(validate_commit_message(&app_ct, raw_gid, 1).is_err());
        }
    }

    #[test]
    fn sync_key_rejects_visit_key_reuse_and_missing_key() {
        let k1 = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let k2 = URL_SAFE_NO_PAD.encode([9u8; 32]);
        assert!(decode_sync_key(&k1, Some(&k2)).is_ok());
        assert!(decode_sync_key(&k1, Some(&k1)).is_err());
        assert!(decode_sync_key("", Some(&k2)).is_err());
        assert!(decode_sync_key("short", None).is_err());
    }
}
