//! Each deliberate tap contributes one step to the latest value, including
//! after another device has edited the row. Never accept a replacement count.
use daydream_guest::{Value, json, module};

fn advance(call: Value) -> Value {
    let current = &call["state"]["current"];
    if call["identity"]["name"] != "journey.advance"
        || call["identity"]["member"].as_str().is_none()
        || call["state"]["conflict"].as_bool().is_none()
        || current.as_object().is_none_or(|o| o.len() != 1)
    {
        return json!({"error":"WRITE_CONFLICT"});
    }
    match current["steps"].as_u64() {
        Some(n) if n < 1_000_000 => json!({"patch":{"steps":n+1}}),
        _ => json!({"error":"WRITE_CONFLICT"}),
    }
}

module!(advance);
