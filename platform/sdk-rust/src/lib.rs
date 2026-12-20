//! Protocol 5 guest API. One invocation gets a fresh address space.
//! State explicitly returned by the module is retained by the host.
//! The module cannot keep handles into another call's memory.
pub use serde_json::{self, Value, json};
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
