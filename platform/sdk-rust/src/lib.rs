//! Protocol 5 guest API. One invocation gets a fresh address space.
//! State explicitly returned by the module is retained by the host.
//! The module cannot keep handles into another call's memory.
pub use serde_json::{self, Value, json};
/// Authorize the private journal read for a specific validated local action.
/// A module may refuse this phase before the hotel asks for disclosure.
pub fn request_state(resource: &str) -> Value {
    json!({"stateRead":resource})
}

/// Issue one SDK call from a signed local module's dispatch phase.
/// The hotel binds the returned descriptor to this invocation and verifies
/// the exact operation, input, scope and currently active grants.
pub fn issue(name: &str, version: u32, input: Value) -> Value {
    json!({"call":{"name":name,"version":version,"input":input}})
}

/// Deliver only the selected reply fields to the frontend. An application may
/// instead return {"value":...} itself, including unmodified display text.
pub fn present_fields(call: &Value, fields: &[&str]) -> Value {
    let mut value = json!({});
    for key in fields.iter().copied().chain(["error"]) {
        if let Some(item) = call["value"].get(key) {
            value[key] = item.clone();
        }
    }
    json!({"value":value})
}

/// Return this descriptor from a session or stream step to ask the installed
/// host for one declared SDK call. The step is invoked again with a result
/// only after the host checks the current lease and the user has approved.
pub fn request_service(name: &str, input: Value) -> Value {
    json!({"service":{"name":name,"input":input}})
}

/// The host inserts this field at the top level. Guest arguments are nested
/// under `input` and cannot impersonate a completed service.
pub fn service_result(call: &Value) -> Option<&Value> {
    call.get("serviceResult")
}

#[macro_export]
macro_rules! module {
    ($handler:path) => {
        #[cfg(target_arch = "wasm32")]
        mod daydream_exports {
            use super::*;
            use std::cell::RefCell;
            thread_local! {
                static IO: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
            }
            #[unsafe(export_name = "ddh_input")]
            pub extern "C" fn input(len: u32) -> u32 {
                if len > 131072 {
                    return 0;
                }
                IO.with_borrow_mut(|v| {
                    v.resize(len as usize, 0);
                    v.as_mut_ptr() as u32
                })
            }
            #[unsafe(export_name = "ddh_invoke")]
            pub extern "C" fn invoke() -> u64 {
                IO.with_borrow_mut(|v| {
                    let Ok(request) = $crate::serde_json::from_slice::<$crate::Value>(v) else {
                        return 0;
                    };
                    let reply: $crate::Value = $handler(request);
                    let Ok(result) = $crate::serde_json::to_vec(&reply) else {
                        return 0;
                    };
                    if result.len() > 65536 {
                        return 0;
                    }
                    *v = result;
                    ((v.as_ptr() as u64) << 32) | v.len() as u64
                })
            }
        }
    };
}
