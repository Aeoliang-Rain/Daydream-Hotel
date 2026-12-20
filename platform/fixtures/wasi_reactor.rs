//! Compile only with the wasm32-wasip1 target in the compatibility workflow.
//! A reactor may return an SDK result. It must not acquire ambient WASI services.
#![no_std]
#![crate_type = "cdylib"]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(clock)]
#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn clock_res_get(clock: u32, resolution: *mut u64) -> u16;
}

#[unsafe(no_mangle)]
pub extern "C" fn ddh_input(len: u32) -> *mut u8 {
    static mut BUF: [u8; 2048] = [0; 2048];
    if len > 2048 {
        core::arch::wasm32::unreachable();
    }
    core::ptr::addr_of_mut!(BUF).cast()
}

#[unsafe(no_mangle)]
pub extern "C" fn ddh_invoke() -> u64 {
    #[cfg(clock)]
    {
        let mut resolution = 0;
        // The platform refuses the module at import validation, before this call.
        unsafe { clock_res_get(0, &mut resolution) };
    }
    let reply = br#"{"value":{"amount":10,"awarded":true,"balance":10,"day":"fixture"}}"#;
    ((reply.as_ptr() as u64) << 32) | reply.len() as u64
}
