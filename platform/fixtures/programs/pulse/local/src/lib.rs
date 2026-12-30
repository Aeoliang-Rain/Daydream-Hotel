use daydream_guest::{Value, json};

fn packet(call: Value) -> Value {
    if let Some(phase) = call.get("phase") {
        let intent = &call["intent"];
        if call["source"] != "main" || intent["version"] != 1 {
            return json!({"error":"UNSUPPORTED"});
        }
        return match (phase.as_str(),intent["name"].as_str()) {
            (Some("dispatch"), Some("meter.begin")) if intent["input"] == json!({}) => {
                daydream_guest::issue("capture.process", 1, json!({"device":"microphone","background":false}))
            }
            (Some("dispatch"), Some("meter.end")) if intent["input"]["session"].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128) => {
                daydream_guest::issue("capture.stop", 1, json!({"session":intent["input"]["session"]}))
            }
            (Some("present"), Some("meter.begin" | "meter.end")) => {
                daydream_guest::present_fields(&call, &["session","device","stopped","reason"])
            }
            _ => json!({"error":"UNSUPPORTED"}),
        };
    }
    let input = &call["input"];
    let count = call["state"]["packets"].as_u64().unwrap_or_default();
    if call["name"] != "meter.packet" || call["version"] != 1 || input["sequence"] != count {
        return json!({"error":"SEQUENCE"});
    }
    let s = input["bytesBase64"].as_str().unwrap_or_default();
    let plain = s.trim_end_matches('=');
    if !input["mime"]
        .as_str()
        .is_some_and(|s| s.starts_with("audio/"))
        || s.is_empty()
        || s.len() > 12288
        || s.len() % 4 != 0
        || s.len() - plain.len() > 2
        || !plain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return json!({"error":"MALFORMED"});
    }
    let size = (plain.len() * 3 / 4) as u64;
    let total = call["state"]["total"].as_u64().unwrap_or_default() + size;
    json!({"value":{"size":size,"packets":count+1,"total":total},"state":{"total":total,"packets":count+1}})
}
daydream_guest::module!(packet);
