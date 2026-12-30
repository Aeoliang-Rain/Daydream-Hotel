use daydream_guest::{Value, json, module};
module!(dispatch);
pub fn dispatch(call: Value) -> Value {
    if let Some(phase) = call.get("phase") {
        if phase == "openState" {
            let action = &call["action"];
            return if call["resource"] == "entries"
                && matches!(call["source"].as_str(), Some("main" | "brief"))
                && action["version"] == 1
                && matches!(action["name"].as_str(), Some("notes.list" | "notes.append" | "notes.remove"))
            {
                daydream_guest::request_state("entries")
            } else {
                json!({"error":"UNSUPPORTED"})
            };
        }
        let intent = &call["intent"];
        if intent["name"] != "visit.checkIn" || intent["version"] != 1 || intent["input"] != json!({})
            || !matches!(call["source"].as_str(), Some("main" | "brief"))
        {
            return json!({"error":"UNSUPPORTED"});
        }
        // Only the travel journal package actually declares the issuer.
        // A standalone notebook has neither this intent nor a cloud dependency.
        return match phase.as_str() {
            Some("dispatch") => daydream_guest::issue("points.claim", 1, json!({})),
            Some("present") if call["call"]["name"] == "points.claim" => {
                daydream_guest::present_fields(&call, &["amount","balance","day","awarded"])
            }
            _ => json!({"error":"UNSUPPORTED"}),
        };
    }
    let mut rows = call["state"]["lines"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut notice = "";
    let input = &call["input"];
    let result = match call["name"].as_str() {
        Some("notes.list") => false,
        Some("notes.append") => {
            let text = input["text"].as_str().unwrap_or("").trim();
            if rows.len() >= 12 {
                notice = "便笺已满，请先整理。";
                false
            } else if text.is_empty()
                || text.chars().count() > 160
                || text.chars().any(char::is_control)
            {
                notice = "请输入 1 至 160 字的单行便笺。";
                false
            } else {
                rows.push(json!(text));
                true
            }
        }
        Some("notes.remove") => {
            let i = input["index"].as_u64().unwrap_or(u64::MAX);
            if input["revision"] != call["revision"] || i >= rows.len() as u64 {
                notice = "内容已变化，请核对后重试。";
                false
            } else {
                rows.remove(i as usize);
                true
            }
        }
        _ => return json!({"error":"UNSUPPORTED"}),
    };
    let mut reply = json!({"value":{"lines":rows,"notice":notice}});
    if result {
        reply["state"] = json!({"lines":rows});
    }
    reply
}
