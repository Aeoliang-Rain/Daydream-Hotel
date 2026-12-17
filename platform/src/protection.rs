//! Per-file XOR protection. Every stripe contains distinct immutable objects,
//! so duplicate chunks cannot cancel each other or consume multiple erasures.
use super::*;
use std::collections::BTreeSet;
use tokio_postgres::Transaction;
use uuid::Uuid;
use volume::Volume;
const BAD: Fault = Fault(503, "FILE_CORRUPT");

fn xor(parity: &mut Vec<u8>, bytes: &[u8]) {
    if parity.len() < bytes.len() {
        parity.resize(bytes.len(), 0)
    }
    for (a, b) in parity.iter_mut().zip(bytes) {
        *a ^= b
    }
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
    for stripe in keys.chunks(8) {
        let mut signature = Sha256::new();
        signature.update(b"daydream/repair/1");
        signature.update(user.as_bytes());
        signature.update(app.as_bytes());
        for row in stripe {
            let hash: &str = row.get(0);
            if !seen.insert(hash) {
                return Err(BAD);
            }
            signature.update(hash.as_bytes());
            signature.update(row.get::<_, i32>(2).to_be_bytes());
        }
        let group = format!("{:x}", signature.finalize());
        let mut parity = Vec::new();
        let mut missing = None;
        for row in stripe {
            match disk.read(row.get(1), row.get(0)).await {
                Ok(bytes) if bytes.len() == row.get::<_, i32>(2) as usize => {
                    xor(&mut parity, &bytes)
                }
                Err(Fault(503, "FILE_CORRUPT" | "CHUNK_MISSING")) if check && missing.is_none() => {
                    missing = Some(row)
                }
                Err(e) => return Err(e),
                _ => return Err(BAD),
            }
        }
        let prior = t
            .query_opt(
                "SELECT checksum,payload FROM repair_stripe WHERE stripe=$1",
                &[&group],
            )
            .await?;
        if let Some(row) = missing {
            let saved = prior.ok_or(BAD)?;
            let b: &[u8] = saved.get(1);
            if digest(b) != saved.get::<_, &str>(0) {
                return Err(BAD);
            }
            xor(&mut parity, b);
            parity.truncate(row.get::<_, i32>(2) as usize);
            let hash: &str = row.get(0);
            let old: &str = row.get(1);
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
            if disk.read(&new, hash).await?.len() != row.get::<_, i32>(2) as usize {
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
                t.execute(
                    "INSERT INTO repair_stripe VALUES($1,$2,$3)",
                    &[&group, &h, &parity],
                )
                .await?;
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
}
