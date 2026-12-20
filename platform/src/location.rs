//! Authorize the requested mode and precision. The hotel never receives
//! coordinates, samples, accuracy radii, timestamps or device identifiers.
use super::*;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_postgres::Transaction;
use uuid::Uuid;
const BAD: Fault = Fault(400, "INVALID_LOCATION");
const DENY: Fault = Fault(403, "UNDECLARED_OPERATION");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declaration {
    layer: String,
    modes: Vec<String>,
    precision: Vec<String>,
    purpose: String,
}
fn declarations(m: &Value) -> Res<Vec<Declaration>> {
    let Some(raw) = m.get("location") else {
        return Ok(Vec::new());
    };
    let rows: Vec<Declaration> = serde_json::from_value(raw.clone()).map_err(|_| BAD)?;
    let mut layers = BTreeSet::new();
    if rows.len() > 10 {
        return Err(BAD);
    }
    for row in &rows {
        if m["layers"][&row.layer]["role"] != "frontend"
            || !layers.insert(&row.layer)
            || row.purpose.trim() != row.purpose
            || !(4..=160).contains(&row.purpose.chars().count())
            || row.purpose.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            || row.modes.is_empty()
            || row.precision.is_empty()
            || row.modes.iter().collect::<BTreeSet<_>>().len() != row.modes.len()
            || row.precision.iter().collect::<BTreeSet<_>>().len() != row.precision.len()
            || !row
                .modes
                .iter()
                .all(|s| matches!(s.as_str(), "once" | "foreground" | "background"))
            || !row
                .precision
                .iter()
                .all(|s| matches!(s.as_str(), "coarse" | "precise"))
        {
            return Err(BAD);
        }
    }
    Ok(rows)
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    declarations(m).map(drop)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    source: String,
    mode: String,
    precision: String,
}
pub(crate) async fn check(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    m: &Value,
    probe: &Value,
) -> Res<Value> {
    let req: Probe = serde_json::from_value(probe.clone()).map_err(|_| BAD)?;
    let row = declarations(m)?
        .into_iter()
        .find(|r| r.layer == req.source)
        .ok_or(DENY)?;
    if !row.modes.contains(&req.mode) || !row.precision.contains(&req.precision) {
        return Err(DENY);
    }
    let mode = match req.mode.as_str() {
        "once" => "locationOnce",
        "foreground" => "locationForeground",
        "background" => "locationBackground",
        _ => return Err(BAD),
    };
    let precision = match req.precision.as_str() {
        "coarse" => "locationCoarse",
        "precise" => "locationPrecise",
        _ => return Err(BAD),
    };
    control::allowed(t, uid, Some(app), mode).await?;
    control::allowed(t, uid, Some(app), precision).await?;
    let revision: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance", &[])
        .await?
        .get(0);
    let interval = control::runtime(t, uid, app)
        .await?
        .location_interval_ms
        .unwrap_or(1000);
    Ok(json!({"allowed":true,"revision":revision.to_string(),"locationIntervalMs":interval}))
}
