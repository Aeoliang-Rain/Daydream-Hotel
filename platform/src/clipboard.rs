//! Policy and signed scope only. Never transmit clipboard contents, file
//! handles, MIME parts or device paths to the hotel for a clipboard decision.
use super::*;
use serde_json::Value;
const BAD: Fault = Fault(400, "INVALID_CLIPBOARD");
const DENY: Fault = Fault(403, "UNDECLARED_OPERATION");
use serde::Deserialize;
use tokio_postgres::Transaction;
use uuid::Uuid;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declaration {
    layer: String,
    read: Vec<String>,
    write: Vec<String>,
}
fn declarations(m: &Value) -> Res<Vec<Declaration>> {
    let Some(raw) = m.get("clipboard") else {
        return Ok(Vec::new());
    };
    let entries: Vec<Declaration> = serde_json::from_value(raw.clone()).map_err(|_| BAD)?;
    let mut seen = std::collections::BTreeSet::new();
    if entries.len() > 10 {
        return Err(BAD);
    }
    for spec in &entries {
        if m["layers"][&spec.layer]["role"] != "frontend"
            || !seen.insert(&spec.layer)
            || spec.read.is_empty() && spec.write.is_empty()
        {
            return Err(BAD);
        }
        for types in [&spec.read, &spec.write] {
            if types.len() > 4
                || types
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != types.len()
                || types
                    .iter()
                    .any(|s| !matches!(s.as_str(), "text" | "rich" | "image" | "file"))
            {
                return Err(BAD);
            }
        }
    }
    Ok(entries)
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    declarations(m).map(drop)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    source: String,
    direction: String,
    format: String,
    bytes: u64,
}
pub(crate) async fn check(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    m: &Value,
    probe: &Value,
) -> Res<Value> {
    let req: Probe = serde_json::from_value(probe.clone()).map_err(|_| BAD)?;
    let declared = declarations(m)?
        .into_iter()
        .find(|r| r.layer == req.source)
        .ok_or(DENY)?;
    let (cap, types) = match req.direction.as_str() {
        "read" => ("clipboardRead", declared.read),
        "write" => ("clipboardWrite", declared.write),
        _ => return Err(BAD),
    };
    if !types.contains(&req.format) {
        return Err(Fault(403, "UNDECLARED_OPERATION"));
    }
    let suffix = match req.format.as_str() {
        "text" => "Text",
        "rich" => "Rich",
        "image" => "Image",
        "file" => "File",
        _ => return Err(DENY),
    };
    control::allowed(t, uid, Some(app), cap).await?;
    control::allowed(t, uid, Some(app), &format!("{cap}{suffix}")).await?;
    let revision: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance", &[])
        .await?
        .get(0);
    let bytes = control::runtime(t, uid, app)
        .await?
        .clipboard_bytes
        .unwrap_or(8388608);
    if req.bytes > bytes as u64 {
        return Err(Fault(413, "CLIPBOARD_LIMIT"));
    }
    Ok(json!({"allowed":true,"clipboardBytes":bytes,"revision":revision.to_string()}))
}
