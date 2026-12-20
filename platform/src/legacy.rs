//! Protocol 4 public libraries recorded publication on the catalog entry.
//! Only Forgejo set build_job.published. Verify the last active public release
//! before the protocol 5 schema is created. Never infer approval for older or
//! queued packages, or for a database that already uses generation 5.
use super::*;
use uuid::Uuid;

pub(crate) async fn migrate(db: &mut deadpool_postgres::Object) -> Res<()> {
    let tx = db.transaction().await?;
    tx.batch_execute("SELECT pg_advisory_xact_lock(208000)")
        .await?;
    let legacy: bool = tx
        .query_one(
            "SELECT to_regclass('program_grant') IS NULL
          AND to_regclass('hotel_instance') IS NOT NULL
          AND to_regclass('dream') IS NOT NULL
          AND to_regclass('edition') IS NOT NULL
          AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('build_job')
                   AND attname='published' AND NOT attisdropped)
          AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('build_job')
                   AND attname='source_guard' AND NOT attisdropped)
          AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('edition')
                   AND attname='signature' AND NOT attisdropped)",
            &[],
        )
        .await?
        .get(0);
    if legacy {
        let instance = required("HOTEL_ID")
            .parse::<Uuid>()
            .map_err(|_| Fault(400, "INSTANCE_MISMATCH"))?;
        if tx
            .query_opt(
                "SELECT 1 FROM hotel_instance WHERE id=$1 AND schema_version=1",
                &[&instance],
            )
            .await?
            .is_none()
        {
            return Err(Fault(409, "INSTANCE_MISMATCH"));
        }
        let key = builder::trust();
        let rows = tx
            .query(
                "SELECT b.id,d.id,b.digest
            FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
            JOIN build_job b ON b.dream_id=d.id AND b.digest=e.digest AND b.revision=e.revision
            WHERE EXISTS(SELECT 1 FROM hotel_instance WHERE id=$1 AND schema_version=1)
              AND d.source LIKE 'https://github.com/%' AND d.published IS NOT NULL
              AND NOT e.revoked AND e.until_time IS NULL AND e.sdk BETWEEN 1 AND 4
              AND e.manifest->>'format'='daydream.library/1' AND octet_length(e.signature)=64
              AND NOT b.published AND b.status='verified' AND b.source_guard IS NULL
            FOR UPDATE OF d,e,b",
                &[&instance],
            )
            .await?;
        // An absent trust anchor is an incomplete upgrade. Do not install
        // the new schema while a signed release remains to be checked.
        if !rows.is_empty() && key.is_none() {
            return Err(Fault(403, "LEGACY_BUILDER_KEY_REQUIRED"));
        }
        for row in rows {
            let job: Uuid = row.get(0);
            let app: Uuid = row.get(1);
            let hash: String = row.get(2);
            match builder::verify(&tx, key.as_deref(), instance, app, &hash).await {
                Ok(_) => {
                    tx.execute(
                        "UPDATE build_job SET published=true WHERE id=$1 AND NOT published",
                        &[&job],
                    )
                    .await?;
                }
                Err(Fault(400 | 409, _)) => continue,
                Err(e) => return Err(e),
            }
        }
    }
    // An interruption before schema.sql is harmless. Only jobs that are still
    // unpublished can be reconsidered. program_grant fences all later restarts.
    tx.commit().await?;
    Ok(())
}
