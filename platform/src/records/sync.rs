//! Private snapshots share the signed record contract and read budget. One
//! key opens an entire object, including ciphertext from an earlier pull.
use super::*;

pub(crate) const PAGE_SIZE: usize = 128;

pub(crate) async fn invalidate_disabled(t: &Transaction<'_>, modes: &[String]) -> Res<()> {
    // The policy update and key retirement commit together. Re-enabling a
    // mode may issue a new version, but cannot reopen a previous snapshot.
    t.execute(
        "UPDATE sync_object_key k SET revoked_at=clock_timestamp()
         FROM cloud_object o JOIN managed_contract c
           ON c.dream=o.dream AND c.resource=o.resource
         WHERE k.object_id=o.object_id AND k.revoked_at IS NULL
           AND o.kind='database' AND NOT o.encrypted AND NOT (c.modes <@ $1::text[])",
        &[&modes],
    )
    .await?;
    Ok(())
}

pub(crate) async fn policy_revision(t: &Transaction<'_>) -> Res<i64> {
    Ok(settings(t).await?.revision)
}

pub(crate) struct Snapshot<'a> {
    ctx: Context<'a>,
    collections: Vec<String>,
}

impl<'a> Snapshot<'a> {
    pub(crate) async fn check(
        t: &Transaction<'_>,
        (uid, app, epoch): (Uuid, Uuid, i64),
        manifest: &Value,
        data: &'a Value,
    ) -> Res<Self> {
        let ctx = context(t, uid, app, epoch, manifest, data).await?;
        let mut collections = Vec::new();
        if ctx.schema.kv {
            collections.push(String::new());
        }
        // This scope is indivisible. Filtering rows from a new page alone
        // would still let an old cache key expose a now-disabled table.
        for name in ctx.schema.tables.keys() {
            if !ctx.table(name)?.permission.can_read(true) {
                return Err(DENY);
            }
            collections.push(name.clone());
        }
        Ok(Self { ctx, collections })
    }

    // A dedicated cache read consumes one request only after consent. An
    // attached grant shares the already-metered direct record read.
    pub(crate) async fn authorize(self, t: &Transaction<'_>) -> Res<()> {
        self.ctx.lock(t, false).await?;
        self.ctx.meter(t, 1).await
    }

    pub(crate) async fn page(
        self,
        t: &Transaction<'_>,
        after: Option<Uuid>,
    ) -> Res<Vec<tokio_postgres::Row>> {
        let ctx = self.ctx;
        ctx.lock(t, false).await?;
        ctx.meter(t, 1).await?;
        t.batch_execute("SET LOCAL statement_timeout='1800ms'").await?;
        // A shared table may permit an explicit read of another member's
        // rows. Automatic sync remains restricted to the current owner.
        let rows = t
            .query(
                "SELECT m.id, m.collection, m.alias, j.change_id,
                        CASE WHEN encode(sha256(b.payload),'hex')=j.digest THEN b.payload
                             WHEN encode(sha256(b.replica),'hex')=j.digest THEN b.replica
                        END AS payload
                 FROM managed_item m
                 JOIN LATERAL (
                     SELECT change_id, digest FROM journal
                     WHERE traveler_id=m.owner AND dream_id=m.dream AND k=m.ledger
                     ORDER BY change_id DESC LIMIT 1
                 ) j ON j.digest IS NOT NULL
                 LEFT JOIN record_blob b ON b.digest=j.digest
                 WHERE m.owner=$1 AND m.dream=$2 AND m.resource=$3
                   AND m.collection=ANY($4::text[]) AND ($5::uuid IS NULL OR m.id>$5)
                 ORDER BY m.id LIMIT $6",
                &[
                    &ctx.actor,
                    &ctx.app,
                    &ctx.db,
                    &self.collections,
                    &after,
                    &(PAGE_SIZE as i64 + 1),
                ],
            )
            .await?;
        // A sync page can span several direct pages. Exclude the lookahead.
        let extra = rows.len().min(PAGE_SIZE).saturating_sub(1) / PAGE;
        if extra != 0 {
            ctx.meter(t, extra as i32).await?;
        }
        Ok(rows)
    }
}
