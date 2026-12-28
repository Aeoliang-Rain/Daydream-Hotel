//! Per-file XOR protection. Every stripe contains distinct immutable objects,
//! so duplicate chunks cannot cancel each other or consume multiple erasures.
use super::*;
use futures_util::stream::{self, StreamExt};
use std::collections::BTreeSet;
use tokio_postgres::Transaction;
use uuid::Uuid;
use volume::Volume;
const BAD: Fault = Fault(503, "FILE_CORRUPT");

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChunkRef {
    pub hash: String,
    pub object_key: String,
    pub bytes: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputedStripe {
    pub stripe: String,
    pub checksum: String,
    pub payload: Vec<u8>,
}

fn xor(parity: &mut Vec<u8>, bytes: &[u8]) {
    if parity.len() < bytes.len() {
        parity.resize(bytes.len(), 0)
    }
    for (a, b) in parity.iter_mut().zip(bytes) {
        *a ^= b
    }
}

fn stripe_signature(user: Uuid, app: Uuid, stripe: &[ChunkRef]) -> String {
    let mut signature = Sha256::new();
    signature.update(b"daydream/repair/1");
    signature.update(user.as_bytes());
    signature.update(app.as_bytes());
    for chunk in stripe {
        signature.update(chunk.hash.as_bytes());
        signature.update(chunk.bytes.to_be_bytes());
    }
    format!("{:x}", signature.finalize())
}

/// Computes XOR parity stripes completely OUTSIDE any PostgreSQL transaction using
/// bounded-concurrency chunk reads (4 in-flight) instead of serial in-transaction I/O.
pub async fn compute_stripes(
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    raw_chunks: &[ChunkRef],
) -> Res<Vec<ComputedStripe>> {
    let mut unique: Vec<ChunkRef> = raw_chunks.to_vec();
    unique.sort();
    unique.dedup();
    if unique.is_empty() {
        return Err(BAD);
    }
    let mut seen = BTreeSet::new();
    for c in &unique {
        if !seen.insert(c.hash.as_str()) {
            return Err(BAD);
        }
    }
    let mut out = Vec::with_capacity(unique.len().div_ceil(8));
    for stripe in unique.chunks(8) {
        let group = stripe_signature(user, app, stripe);
        let reads: Vec<Res<(i32, Vec<u8>)>> =
            stream::iter(stripe.to_vec().into_iter().map(|c| async move {
                let bytes = disk.read(&c.object_key, &c.hash).await?;
                Ok((c.bytes, bytes))
            }))
            .buffer_unordered(4)
            .collect()
            .await;
        let mut parity = Vec::new();
        for item in reads {
            let (expected_len, bytes) = item?;
            if bytes.len() != expected_len as usize {
                return Err(BAD);
            }
            xor(&mut parity, &bytes);
        }
        let checksum = digest(&parity);
        out.push(ComputedStripe {
            stripe: group,
            checksum,
            payload: parity,
        });
    }
    Ok(out)
}

// An equal stripe can already have been published by another file.
// Lock the winner before linking it and never replace different content.
async fn ensure_stripe(t: &Transaction<'_>, id: &str, checksum: &str, payload: &[u8]) -> Res<()> {
    let inserted = t
        .execute(
            "INSERT INTO repair_stripe VALUES($1,$2,$3) ON CONFLICT(stripe) DO NOTHING",
            &[&id, &checksum, &payload],
        )
        .await?;
    if inserted == 0
        && t.query_opt(
            "SELECT 1 FROM repair_stripe WHERE stripe=$1 AND checksum=$2 AND payload=$3 FOR SHARE",
            &[&id, &checksum, &payload],
        )
        .await?
        .is_none()
    {
        return Err(BAD);
    }
    Ok(())
}

/// Persists precomputed parity stripes inside a short PostgreSQL commit transaction.
/// Performs ZERO disk/S3 I/O while holding database locks.
pub async fn commit_stripes(
    t: &Transaction<'_>,
    file: Uuid,
    stripes: &[ComputedStripe],
) -> Res<()> {
    if stripes.is_empty() {
        return Err(BAD);
    }
    let mut ordered: Vec<_> = stripes.iter().collect();
    ordered.sort_by_key(|s| &s.stripe);
    for s in ordered {
        ensure_stripe(t, &s.stripe, &s.checksum, &s.payload).await?;
        t.execute(
            "INSERT INTO repair_link VALUES($1,$2) ON CONFLICT DO NOTHING",
            &[&file, &s.stripe],
        )
        .await?;
    }
    Ok(())
}

pub async fn protect(
    t: &Transaction<'_>,
    disk: &Volume,
    user: Uuid,
    app: Uuid,
    file: Uuid,
    check: bool,
) -> Res<u64> {
    let mut repairs = 0;
    let mut seen = BTreeSet::new();
    let keys=t.query("SELECT DISTINCT hash,object_key,bytes FROM attachment_chunk WHERE file_id=$1 ORDER BY hash,object_key,bytes",&[&file]).await?;
    if keys.is_empty() {
        return Err(BAD);
    }
    let refs: Vec<ChunkRef> = keys
        .iter()
        .map(|row| ChunkRef {
            hash: row.get(0),
            object_key: row.get(1),
            bytes: row.get(2),
        })
        .collect();
    for (stripe_idx, stripe) in refs.chunks(8).enumerate() {
        for chunk in stripe {
            if !seen.insert(chunk.hash.as_str()) {
                return Err(BAD);
            }
        }
        let group = stripe_signature(user, app, stripe);
        let read_results: Vec<(usize, Res<Vec<u8>>)> =
            stream::iter(stripe.to_vec().into_iter().enumerate().map(|(i, c)| async move {
                (i, disk.read(&c.object_key, &c.hash).await)
            }))
            .buffer_unordered(4)
            .collect()
            .await;
        let mut ordered: Vec<(usize, Res<Vec<u8>>)> = read_results;
        ordered.sort_unstable_by_key(|(i, _)| *i);
        let mut parity = Vec::new();
        let mut missing: Option<&ChunkRef> = None;
        for (i, res) in ordered {
            let chunk = &stripe[i];
            match res {
                Ok(bytes) if bytes.len() == chunk.bytes as usize => xor(&mut parity, &bytes),
                Err(Fault(503, "FILE_CORRUPT" | "CHUNK_MISSING")) if check && missing.is_none() => {
                    missing = Some(chunk)
                }
                Err(e) => return Err(e),
                _ => return Err(BAD),
            }
        }
        let _ = stripe_idx;
        let prior = t
            .query_opt(
                "SELECT checksum,payload FROM repair_stripe WHERE stripe=$1",
                &[&group],
            )
            .await?;
        if let Some(chunk) = missing {
            let saved = prior.ok_or(BAD)?;
            let b: &[u8] = saved.get(1);
            if digest(b) != saved.get::<_, &str>(0) {
                return Err(BAD);
            }
            xor(&mut parity, b);
            parity.truncate(chunk.bytes as usize);
            let hash = chunk.hash.as_str();
            let old = chunk.object_key.as_str();
            let base = files::key(user, app, hash);
            t.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,4))",
                &[&base],
            )
            .await?;
            if digest(&parity) != hash || reclamation::generation(t, &base).await? != old {
                return Err(BAD);
            }
            // Never overwrite a damaged object. All retained versions refer to the
            // same checksum. Publish the verified copy atomically for all of them.
            t.execute("INSERT INTO chunk_generation VALUES($1,gen_random_uuid()) ON CONFLICT(base_key) DO UPDATE SET nonce=excluded.nonce",&[&base]).await?;
            let new = reclamation::generation(t, &base).await?;
            disk.put(&new, hash, parity).await?;
            if disk.read(&new, hash).await?.len() != chunk.bytes as usize {
                return Err(BAD);
            }
            t.execute("INSERT INTO quarantine(old_object,file_id,checksum,replacement) VALUES($1,$2,$3,$4)",&[&old,&file,&hash,&new]).await?;
            t.execute("UPDATE attachment_chunk c SET object_key=$1 FROM attachment a WHERE c.file_id=a.id AND a.traveler_id=$2 AND a.dream_id=$3 AND c.hash=$4 AND c.object_key=$5",&[&new,&user,&app,&hash,&old]).await?;
            repairs += 1;
        } else {
            let h = digest(&parity);
            if let Some(row) = prior {
                let saved: &[u8] = row.get(1);
                if h != row.get::<_, &str>(0) || saved != parity {
                    if !check {
                        return Err(BAD);
                    }
                    t.execute(
                        "INSERT INTO damaged_material(source,label,content) VALUES('parity',$1,$2)",
                        &[&group, &saved],
                    )
                    .await?;
                    t.execute(
                        "UPDATE repair_stripe SET checksum=$1,payload=$2 WHERE stripe=$3",
                        &[&h, &parity, &group],
                    )
                    .await?;
                    repairs += 1;
                }
            } else {
                ensure_stripe(t, &group, &h, &parity).await?;
                if check {
                    repairs += 1
                }
            }
        }
        t.execute(
            "INSERT INTO repair_link VALUES($1,$2) ON CONFLICT DO NOTHING",
            &[&file, &group],
        )
        .await?;
    }
    Ok(repairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn varying_lengths() {
        let chunks: [&[u8]; 3] = [b"short", b"middle length", b"longer than the others"];
        for i in 0..chunks.len() {
            let mut parity = vec![];
            for x in chunks {
                xor(&mut parity, x)
            }
            for (j, x) in chunks.iter().enumerate() {
                if i != j {
                    xor(&mut parity, x)
                }
            }
            parity.truncate(chunks[i].len());
            assert_eq!(parity, chunks[i]);
        }
    }

    #[tokio::test]
    async fn compute_stripes_runs_out_of_tx_across_multiple_stripes_and_rejects_mismatches() {
        let instance = Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("ddh-prot-{instance}"));
        let disk = Volume::test_local(&root, instance);
        let user = Uuid::new_v4();
        let app = Uuid::new_v4();
        assert!(compute_stripes(&disk, user, app, &[]).await.is_err());

        // Write 10 distinct chunks -> must form 2 stripes (8 + 2) out-of-tx and recover any single erasure.
        let mut refs = Vec::new();
        let mut payloads = std::collections::HashMap::new();
        for i in 0..10u8 {
            let body: Vec<u8> = (0..(17 + i as usize * 13))
                .map(|j| (j as u8).wrapping_mul(31).wrapping_add(i))
                .collect();
            let h = digest(&body);
            let k = files::key(user, app, &h);
            disk.put(&k, &h, body.clone()).await.unwrap();
            refs.push(ChunkRef {
                hash: h.clone(),
                object_key: k,
                bytes: body.len() as i32,
            });
            payloads.insert(h, body);
        }
        let stripes = compute_stripes(&disk, user, app, &refs).await.unwrap();
        assert_eq!(stripes.len(), 2);

        let mut sorted = refs.clone();
        sorted.sort();
        for (stripe_group, computed) in sorted.chunks(8).zip(&stripes) {
            assert_eq!(computed.stripe, stripe_signature(user, app, stripe_group));
            assert_eq!(computed.checksum, digest(&computed.payload));
            for (erased_idx, target) in stripe_group.iter().enumerate() {
                let mut recovered = computed.payload.clone();
                for (j, other) in stripe_group.iter().enumerate() {
                    if j != erased_idx {
                        xor(&mut recovered, &payloads[&other.hash]);
                    }
                }
                recovered.truncate(target.bytes as usize);
                assert_eq!(recovered, payloads[&target.hash]);
            }
        }

        // Reject duplicate hash with distinct object_key.
        let dup = vec![
            refs[0].clone(),
            ChunkRef {
                hash: refs[0].hash.clone(),
                object_key: "f".repeat(64),
                bytes: refs[0].bytes,
            },
        ];
        assert!(compute_stripes(&disk, user, app, &dup).await.is_err());

        // Reject length mismatch against stored bytes.
        let mut bad_len = refs[0].clone();
        bad_len.bytes += 1;
        assert!(compute_stripes(&disk, user, app, &[bad_len]).await.is_err());

        std::fs::remove_dir_all(&root).unwrap();
    }
}
