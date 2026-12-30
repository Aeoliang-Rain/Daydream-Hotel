//! The running hotel and the isolated takeover target use the same ordered
//! SQL, embedded in their own signed release. No input from a backup is run.
const HOTEL: &[&str] = &[
    include_str!("schema.sql"),
    include_str!("listing.sql"),
    include_str!("records/schema.sql"),
    include_str!("control/schema.sql"),
    include_str!("push/schema.sql"),
    include_str!("network/schema.sql"),
    include_str!("functions/schema.sql"),
    include_str!("legal/schema.sql"),
    include_str!("privacy/schema.sql"),
    include_str!("vault/schema.sql"),
    include_str!("recovery/schema.sql"),
    include_str!("studio_data/schema.sql"),
    crate::mls::SCHEMA,
];

pub async fn initialize(db: &tokio_postgres::Client) -> Result<(), tokio_postgres::Error> {
    for &section in HOTEL {
        db.batch_execute(section).await?;
    }
    Ok(())
}
