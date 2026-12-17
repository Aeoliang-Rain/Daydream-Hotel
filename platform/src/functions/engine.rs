//! The guest sees only an immutable invocation, with no ambient WASI imports.
//! All durable effects are checked and applied by the hotel after a clean exit.
use super::*;
use crate::device_runtime::Machine;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;

pub(crate) async fn execute(m: &Value, a: &Value, envelope: Value) -> Res<(Value, u64)> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let slot = SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault(429, "FUNCTION_BUSY"))?;
    let layer = &m["layers"][a["layer"].as_str().ok_or(BAD)?];
    let code = URL_SAFE_NO_PAD
        .decode(layer["body"].as_str().ok_or(BAD)?)
        .map_err(|_| BAD)?;
    if digest(&code) != layer["sha256"] {
        return Err(DENIED);
    }
    let memory = m["requirements"]["memoryMiB"].as_u64().ok_or(BAD)?;
    let timeout = Duration::from_millis(a["timeoutMs"].as_u64().ok_or(BAD)?.min(3000));
    // After a wall timeout, a bounded interpreter may still be unwinding.
    // Keep its slot occupied until it exits and never give it a DB handle.
    let job = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        Machine::compile(&code, memory)?.run(Some(&envelope))
    });
    let (output, used) = tokio::time::timeout(timeout, job)
        .await
        .map_err(|_| Fault(408, "FUNCTION_TIMEOUT"))?
        .map_err(|_| Fault(503, "FUNCTION_FAILED"))?
        .map_err(|code| Fault(422, code))?;
    // Merge guests return only a proposed patch. The public action receipt
    // is created by the records module after validation and a successful CAS.
    if a["cloud"]["operation"] == "merge" {
        if output == json!({"error":"WRITE_CONFLICT"}) {
            return Err(Fault(409, "WRITE_CONFLICT"));
        }
        if output.as_object().is_none_or(|o| o.len() != 1)
            || !output["patch"].is_object()
            || output.to_string().len() > 8192
        {
            return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
        }
        return Ok((output["patch"].clone(), used));
    }
    if output.as_object().is_none_or(|o| o.len() != 1)
        || !device_runtime::matches(&a["output"], &output["value"])
        || output.to_string().len() > 8192
    {
        return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
    }
    Ok((output["value"].clone(), used))
}
