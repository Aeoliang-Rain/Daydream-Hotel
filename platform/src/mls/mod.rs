//! RFC 9420 MLS Delivery Service control plane + per-object auto-sync key store.
//!
//! Responsibilities (DEC-CoreReviewer-5b5d3af9-012 & DEC-004 #7/#14):
//! 1. Atomic one-time KeyPackage publication and claiming (`FOR UPDATE SKIP LOCKED`).
//! 2. Linearizable MLS Commit arbitration: serializes concurrent commits per group
//!    via `SELECT ... FROM mls_group WHERE id=$1 FOR UPDATE`. A stale `expected_epoch`
//!    receives `409 MLS_EPOCH_CONFLICT` along with the missing commits so the losing
//!    device discards its staged commit, replays the winning commits, and retries.
//! 3. Welcome delivery to newly added devices and device revocation hygiene.
//! 4. Server-side envelope wrapping & rotation of per-privacy-object auto-sync keys.
use crate::{Fault, Res, digest};
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use daydream_device::sync_cipher::{
    SyncObjectKey, WrappedSyncKey, unwrap_sync_key_at_rest, wrap_sync_key_at_rest,
};
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;

pub const SCHEMA: &str = include_str!("schema.sql");

use std::collections::HashSet;

const MAX_SAFE_EPOCH: i64 = 9_007_199_254_740_991;

pub(crate) struct MlsAccess<'a> {
    pub uid: Uuid,
    pub app: Uuid,
    pub device: Uuid,
    pub open: bool,
    pub read: bool,
    pub send: bool,
    pub authorized_members: &'a HashSet<Uuid>,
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
) -> Res<i64> {
    if !access.authorized_members.contains(&access.uid) {
        return Err(DENIED_MLS);
    }

    let row = t
        .query_opt(
            "SELECT m.joined_epoch
             FROM mls_group_member m
             JOIN device_identity d
               ON d.id=m.device_id AND d.traveler_id=m.traveler_id
             WHERE m.group_id=$1 AND m.device_id=$2
               AND m.traveler_id=$3
               AND m.removed_epoch IS NULL
               AND d.state='trusted'
             FOR SHARE OF m,d",
            &[&group, &access.device, &access.uid],
        )
        .await?
        .ok_or(DENIED_MLS)?;

    Ok(row.get(0))
}

async fn lock_group(
    t: &Transaction<'_>,
    group: Uuid,
    access: &MlsAccess<'_>,
    exclusive: bool,
) -> Res<(i64, i64)> {
    let (_, hotel_epoch) = current_instance(t).await?;

    let sql = if exclusive {
        "SELECT epoch, data_epoch
         FROM mls_group
         WHERE id=$1 AND dream_id=$2 AND ciphersuite=1
         FOR UPDATE"
    } else {
        "SELECT epoch, data_epoch
         FROM mls_group
         WHERE id=$1 AND dream_id=$2 AND ciphersuite=1
         FOR SHARE"
    };

    let row = t
        .query_opt(sql, &[&group, &access.app])
        .await?
        .ok_or(DENIED_MLS)?;

    let current: i64 = row.get(0);
    let data_epoch: i64 = row.get(1);

    if data_epoch != hotel_epoch {
        return Err(Fault(409, "MLS_DATA_EPOCH_MISMATCH"));
    }

    valid_epoch(current)?;

    let joined = active_member(t, group, access).await?;

    Ok((current, joined))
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

pub fn sync_master_key() -> Res<[u8; 32]> {
    let raw = std::env::var("HOTEL_SYNC_KEY")
        .or_else(|_| std::env::var("HOTEL_VISIT_KEY"))
        .map_err(|_| Fault(503, "SYNC_KEY_UNCONFIGURED"))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| Fault(503, "SYNC_KEY_INVALID"))?;
    if bytes.len() != 32 {
        return Err(Fault(503, "SYNC_KEY_INVALID"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn valid_tree_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Uploads a batch (1..=32) of fresh RFC 9420 KeyPackages for a trusted device.
pub async fn publish_key_packages(
    t: &Transaction<'_>,
    instance_id: Uuid,
    traveler_id: Uuid,
    device_id: Uuid,
    packages_b64: &[String],
) -> Res<Value> {
    if packages_b64.is_empty() || packages_b64.len() > 32 {
        return Err(BAD_MLS);
    }
    let trusted = t
        .query_opt(
            "SELECT 1 FROM device_identity WHERE id=$1 AND traveler_id=$2 AND state='trusted' FOR SHARE",
            &[&device_id, &traveler_id],
        )
        .await?;
    if trusted.is_none() {
        return Err(DENIED_MLS);
    }
    let mut inserted = 0usize;
    for b64 in packages_b64 {
        let bytes = checked_b64(b64, 64, 65536)?;
        // MLS 1.0, WireFormat::KeyPackage, MLS 1.0, Suite 1.
        if !bytes.starts_with(&[0, 1, 0, 5, 0, 1, 0, 1]) {
            return Err(BAD_MLS);
        }
        let d = digest(&bytes);
        let n = t
            .execute(
                "INSERT INTO mls_key_package(instance_id,traveler_id,device_id,ciphersuite,package_bytes,digest)
                 VALUES($1,$2,$3,1,$4,$5) ON CONFLICT(digest) DO NOTHING",
                &[&instance_id, &traveler_id, &device_id, &bytes, &d],
            )
            .await?;
        inserted += n as usize;
    }
    let available: i64 = t
        .query_one(
            "SELECT count(*) FROM mls_key_package
             WHERE device_id=$1 AND traveler_id=$2 AND instance_id=$3
               AND consumed_at IS NULL AND expires_at>clock_timestamp()",
            &[&device_id, &traveler_id, &instance_id],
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

    if !access.authorized_members.contains(&access.uid)
        || !access.authorized_members.contains(&owner)
    {
        return Err(DENIED_MLS);
    }

    let row = t
        .query_opt(
            "WITH picked AS (
                SELECT kp.id
                FROM mls_key_package kp
                WHERE kp.device_id=$1
                  AND kp.traveler_id=$2
                  AND kp.instance_id=$3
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
            &[&target_device, &owner, &instance],
        )
        .await?
        .ok_or(NO_KP)?;

    let bytes: Vec<u8> = row.get(4);
    let recorded_digest: String = row.get(5);

    if digest(&bytes) != recorded_digest
        || !bytes.starts_with(&[0, 1, 0, 5, 0, 1, 0, 1])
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

/// Registers a new MLS group created by `owner_device` at epoch 0.
pub async fn create_group(
    t: &Transaction<'_>,
    dream_id: Uuid,
    owner_id: Uuid,
    owner_device: Uuid,
    group_id: Uuid,
    tree_hash: &str,
) -> Res<Value> {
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
    let data_epoch: i64 = t
        .query_one("SELECT epoch FROM hotel_instance FOR SHARE", &[])
        .await?
        .get(0);
    t.execute(
        "INSERT INTO mls_group(id,dream_id,owner_id,ciphersuite,epoch,tree_hash,data_epoch)
         VALUES($1,$2,$3,1,0,$4,$5)",
        &[&group_id, &dream_id, &owner_id, &tree_hash, &data_epoch],
    )
    .await?;
    t.execute(
        "INSERT INTO mls_group_member(group_id,traveler_id,device_id,role,history_mode,joined_epoch)
         VALUES($1,$2,$3,'owner','approved_history',0)",
        &[&group_id, &owner_id, &owner_device],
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

    if !commit_bytes.starts_with(&[0, 1, 0, 2]) {
        return Err(BAD_MLS);
    }

    let welcome = welcome_b64
        .map(|value| checked_b64(value, 64, 262144))
        .transpose()?;

    if welcome.as_ref().is_some_and(|bytes| {
        !bytes.starts_with(&[0, 1, 0, 3, 0, 1])
    }) {
        return Err(BAD_MLS);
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
    let (current_epoch, joined_epoch) =
        lock_group(t, group_id, access, true).await?;

    if current_epoch != expected_epoch {
        if !access.read {
            return Err(DENIED_MLS);
        }

        let missing_commits = commit_page(
            t,
            group_id,
            expected_epoch.max(joined_epoch),
        )
        .await?;

        return Ok(CommitArbitration::EpochConflict {
            current_epoch,
            missing_commits,
        });
    }

    let next_epoch = current_epoch
        .checked_add(1)
        .filter(|n| *n <= MAX_SAFE_EPOCH)
        .ok_or(Fault(409, "MLS_EPOCH_OVERFLOW"))?;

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
        t.query_opt(
            "SELECT 1 FROM mls_group_member
             WHERE group_id=$1 AND device_id=$2 AND removed_epoch IS NULL
             FOR UPDATE",
            &[&group_id, device],
        )
        .await?
        .ok_or(BAD_MLS)?;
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
                    joined_epoch,removed_epoch
                 ) VALUES($1,$2,$3,'member',$4,$5,NULL)
                 ON CONFLICT(group_id,device_id) DO UPDATE
                 SET role='member',
                     history_mode=excluded.history_mode,
                     joined_epoch=excluded.joined_epoch,
                     removed_epoch=NULL
                 WHERE mls_group_member.removed_epoch IS NOT NULL
                   AND mls_group_member.traveler_id=excluded.traveler_id",
                &[&group_id, &uid, &device, &history_mode, &next_epoch],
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

async fn commit_page(
    t: &Transaction<'_>,
    group_id: Uuid,
    after_epoch: i64,
) -> Res<Vec<Value>> {
    let rows = t
        .query(
            "SELECT epoch,actor_device,commit_bytes,tree_hash
             FROM mls_commit_log
             WHERE group_id=$1 AND epoch>$2
             ORDER BY epoch ASC
             LIMIT 128",
            &[&group_id, &after_epoch],
        )
        .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let bytes: Vec<u8> = row.get(2);

            json!({
                "epoch": row.get::<_, i64>(0),
                "actorDevice": row.get::<_, Uuid>(1),
                "commitB64": STANDARD.encode(&bytes),
                "treeHash": row.get::<_, String>(3),
            })
        })
        .collect())
}

pub(crate) async fn fetch_commits(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
    group_id: Uuid,
    after_epoch: i64,
) -> Res<Vec<Value>> {
    valid_epoch(after_epoch)?;

    let (_, joined_epoch) = lock_group(t, group_id, access, false).await?;

    commit_page(t, group_id, after_epoch.max(joined_epoch)).await
}

pub(crate) async fn fetch_welcomes(
    t: &Transaction<'_>,
    access: &MlsAccess<'_>,
) -> Res<Vec<Value>> {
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
               AND w.consumed_at IS NULL
               AND d.state='trusted'
             ORDER BY w.created_at,w.id
             LIMIT 64
             FOR SHARE OF g,m,d,w",
            &[&access.device, &access.uid, &access.app, &data_epoch],
        )
        .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let bytes: Vec<u8> = row.get(3);

            json!({
                "id": row.get::<_, Uuid>(0),
                "groupId": row.get::<_, Uuid>(1),
                "epoch": row.get::<_, i64>(2),
                "welcomeB64": STANDARD.encode(&bytes),
            })
        })
        .collect())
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

    let (_, joined_epoch) = lock_group(t, group_id, access, false).await?;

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
    )
}

#[derive(Debug)]
pub(crate) enum MlsRpcOutcome {
    Ok(Value),
    EpochConflict(Value),
}

fn rpc_uuid(body: &Value, name: &str) -> Res<Uuid> {
    body.get(name)
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .filter(|id| !id.is_nil())
        .ok_or(BAD_MLS)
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
        "mlsFetchCommits" | "mlsFetchWelcomes" | "mlsAckWelcome" => {
            access.read && permits("read")
        }
        _ => return Err(BAD_MLS),
    };
    if !allowed {
        return Err(DENIED_MLS);
    }
    Ok(())
}

pub(crate) async fn handle_rpc(
    t: &Transaction<'_>,
    layer: &Value,
    cmd: &str,
    body: &Value,
    access: &MlsAccess<'_>,
) -> Res<MlsRpcOutcome> {
    if !is_mls_command(cmd) || !body.is_object() {
        return Err(BAD_MLS);
    }

    authorize_rpc(layer, cmd, body, access)?;

    if let Some(device) = body.get("deviceId") {
        let supplied = device.as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or(BAD_MLS)?;

        if supplied != access.device {
            return Err(DENIED_MLS);
        }
    }

    if let Some(app) = body.get("dreamId") {
        let supplied = app.as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or(BAD_MLS)?;

        if supplied != access.app {
            return Err(DENIED_MLS);
        }
    }

    trusted_device(t, access.uid, access.device).await?;

    let output = match cmd {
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
                access.uid,
                access.device,
                &packages,
            )
            .await?
        }

        "mlsClaimKeyPackage" => {
            claim_key_package(t, access, rpc_uuid(body, "targetDevice")?).await?
        }

        "mlsCreateGroup" => {
            create_group(
                t,
                access.app,
                access.uid,
                access.device,
                rpc_uuid(body, "groupId")?,
                rpc_text(body, "treeHash")?,
            )
            .await?
        }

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
                    item.as_str()
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .filter(|id| !id.is_nil())
                        .ok_or(BAD_MLS)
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
                } => {
                    return Ok(MlsRpcOutcome::EpochConflict(json!({
                        "error": "MLS_EPOCH_CONFLICT",
                        "currentEpoch": current_epoch,
                        "missingCommits": missing_commits,
                    })));
                }
            }
        }

        "mlsFetchCommits" => {
            let commits = fetch_commits(
                t,
                access,
                rpc_uuid(body, "groupId")?,
                rpc_epoch(body, "afterEpoch")?,
            )
            .await?;

            json!({ "commits": commits })
        }

        "mlsFetchWelcomes" => {
            json!({ "welcomes": fetch_welcomes(t, access).await? })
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
            uid,
            app,
            device,
            open: true,
            read: true,
            send: false,
            authorized_members: &members,
        };
        let send_only_access = MlsAccess {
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
    }
}
