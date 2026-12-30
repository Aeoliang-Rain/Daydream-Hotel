//! The guest sees only an immutable invocation, with no ambient WASI imports.
//! All durable effects are checked and applied by the hotel after a clean exit.
use super::*;
use crate::device_runtime::Machine;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;

const MAX_CACHED_MACHINES: usize = 64;
type MachineCacheKey = (String, String, u64);

fn machine_cache() -> &'static Mutex<VecDeque<(MachineCacheKey, Arc<Machine>)>> {
    static CACHE: OnceLock<Mutex<VecDeque<(MachineCacheKey, Arc<Machine>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_CACHED_MACHINES)))
}

fn cache_get(key: &MachineCacheKey) -> Option<Arc<Machine>> {
    let mut cache = machine_cache().lock().ok()?;
    let pos = cache.iter().position(|(k, _)| k == key)?;
    let (k, m) = cache.remove(pos)?;
    let out = m.clone();
    cache.push_back((k, m));
    Some(out)
}

fn cache_put(key: MachineCacheKey, machine: Arc<Machine>) {
    let Ok(mut cache) = machine_cache().lock() else {
        return;
    };
    if let Some(pos) = cache.iter().position(|(k, _)| k == &key) {
        cache.remove(pos);
    } else if cache.len() >= MAX_CACHED_MACHINES {
        cache.pop_front();
    }
    cache.push_back((key, machine));
}

pub(crate) async fn execute(m: &Value, a: &Value, envelope: Value) -> Res<(Value, u64)> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let slot = SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault(429, "FUNCTION_BUSY"))?;
    let layer = &m["layers"][a["layer"].as_str().ok_or(BAD)?];
    let body_b64 = layer["body"].as_str().ok_or(BAD)?;
    let expected_sha = layer["sha256"].as_str().ok_or(BAD)?;
    let memory = m["requirements"]["memoryMiB"].as_u64().ok_or(BAD)?;
    let timeout = Duration::from_millis(a["timeoutMs"].as_u64().ok_or(BAD)?.min(3000));
    let cache_key = (expected_sha.to_owned(), digest(body_b64.as_bytes()), memory);
    let cached = cache_get(&cache_key);
    let code = if cached.is_some() {
        None
    } else {
        let decoded = URL_SAFE_NO_PAD.decode(body_b64).map_err(|_| BAD)?;
        if digest(&decoded) != expected_sha {
            return Err(DENIED);
        }
        Some(decoded)
    };
    // After a wall timeout, a bounded interpreter may still be unwinding.
    // Keep its slot occupied until it exits and never give it a DB handle.
    let job = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let machine = match cached {
            Some(m) => m,
            None => {
                let compiled = Arc::new(Machine::compile(code.as_deref().unwrap_or(&[]), memory)?);
                cache_put(cache_key, compiled.clone());
                compiled
            }
        };
        machine.run(Some(&envelope))
    });
    let (output, used) = tokio::time::timeout(timeout, job)
        .await
        .map_err(|_| Fault(408, "FUNCTION_TIMEOUT"))?
        .map_err(|_| Fault(503, "FUNCTION_FAILED"))?
        .map_err(|code| Fault(422, code))?;
    checked_output(a, output, used)
}

fn checked_output(a: &Value, output: Value, used: u64) -> Res<(Value, u64)> {
    // A record action may decline the business request. Its guest cannot
    // supply an actor, a different table, an alternate verb or a revision.
    if matches!(a["cloud"]["operation"].as_str(), Some("record" | "merge"))
        && output == json!({"error":"BUSINESS_DENIED"})
    {
        return Err(Fault(403, "BUSINESS_DENIED"));
    }
    if a["cloud"]["operation"] == "record" && a["cloud"]["verb"] != "read" {
        if a["cloud"]["verb"] == "delete" {
            if output != json!({"delete":true}) {
                return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
            }
            return Ok((Value::Null, used));
        }
        if output.as_object().is_none_or(|o| o.len() != 1)
            || !output["values"].is_object()
            || output.to_string().len() > 8192
        {
            return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
        }
        return Ok((output["values"].clone(), used));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_can_only_propose_values_on_its_own_table() {
        let create = json!({"cloud":{"operation":"record","verb":"create"}});
        let values = json!({"title":"公告"});
        let result = checked_output(&create, json!({"values":values}), 10).unwrap();
        assert_eq!(result, (values.clone(), 10));
        for invalid in [
            json!({"delete":true}),
            json!({"values":values,"table":"staff"}),
            json!({"values":values,"operation":"delete"}),
            json!({"values":values,"id":"another-record"}),
            json!({"values":values,"actor":"editor"}),
            json!({"values":[]}),
        ] {
            assert_eq!(
                checked_output(&create, invalid, 10).unwrap_err().1,
                "FUNCTION_RESULT_DENIED"
            );
        }
        assert_eq!(
            checked_output(&create, json!({"error":"BUSINESS_DENIED"}), 10)
                .unwrap_err()
                .1,
            "BUSINESS_DENIED"
        );
    }

    #[test]
    fn delete_must_be_an_explicit_business_result() {
        let delete = json!({"cloud":{"operation":"record","verb":"delete"}});
        assert!(checked_output(&delete, json!({"delete":true}), 10).is_ok());
        assert!(checked_output(&delete, json!({"delete":false}), 10).is_err());
        assert!(checked_output(&delete, json!({"delete":true,"table":"posts"}), 10).is_err());
        assert!(checked_output(&delete, json!({"values":{}}), 10).is_err());
    }
}
