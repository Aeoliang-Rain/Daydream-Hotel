use daydream_guest::{Value, json, module};
module!(dispatch);

pub fn dispatch(call: Value) -> Value {
    // A single no-padding base64url file is supplied by the host.
    // Report the decoded size without returning any of the actual bytes.
    match (call["name"].as_str(), call["input"]["file"].as_str()) {
        (Some("report.inspect"), Some(file)) => json!({"value":{"bytes":file.len()*3/4}}),
        _ => json!({"error":"UNSUPPORTED"}),
    }
}
