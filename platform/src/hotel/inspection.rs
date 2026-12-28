//! A preview owns no persistent task or exclusive recovery lock. Each batch
//! re-enters the ordinary live role and legal checks with a fresh transaction.
//! Dropping the request drops the cursor and returns any connection to the pool.
use super::*;
use tokio::sync::Semaphore;

// The smallest supported pool has eight connections. Keep room for ordinary
// commands and for a confirmed recovery even during multiple large reviews.
static SLOTS: Semaphore = Semaphore::const_new(2);

pub(super) async fn review(
    site: &Hotel,
    subject: &str,
    product: &str,
    envelope: &Value,
) -> Res<Value> {
    let _permit = SLOTS.try_acquire().map_err(|_| Fault(429, "BUSY"))?;
    let mut inspection = recovery::Inspection::default();
    loop {
        let mut db = site.db().await?;
        let t = db.transaction().await?;
        t.batch_execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='30s'")
            .await?;
        let actor =
            enrollment::actor(&t, site.enrollment.as_ref(), subject, envelope, false).await?;
        let uid: Uuid = actor.get(0);
        let operator = match product {
            "admin" if actor.get::<_, bool>(2) => true,
            "studio" if actor.get::<_, bool>(3) => false,
            _ => return Err(Fault(403, "WRONG_ROLE")),
        };
        control::lock(&t, false).await?;
        legal::gate(&t, uid, operator, envelope, "inspect").await?;
        let result = inspection
            .step(&site.volume, &t, uid, operator, &envelope["data"])
            .await?;
        t.commit().await?;
        drop(db);
        if let Some(result) = result {
            return Ok(result);
        }
        tokio::task::yield_now().await;
    }
}
