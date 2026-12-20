use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JValue},
};
use std::sync::OnceLock;

static BRIDGE: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_SystemVerification_nativeBind(
    env: JNIEnv<'_>,
    class: JClass<'_>,
) {
    if let (Ok(vm), Ok(owner)) = (env.get_java_vm(), env.new_global_ref(class)) {
        let _ = BRIDGE.set((vm, owner));
    } else {
        let _ = env.exception_clear();
    }
}
fn query(op: i32, port: u16) -> u64 {
    let Some((vm, owner)) = BRIDGE.get() else {
        return 0;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return 0;
    };
    let class: &JClass = owner.as_obj().into();
    let result: jni::errors::Result<i64> = env.with_local_frame(4, |env| {
        env.call_static_method(
            class,
            "query",
            "(II)J",
            &[JValue::Int(op), JValue::Int(i32::from(port))],
        )?
        .j()
    });
    match result {
        Ok(code) => u64::try_from(code).unwrap_or(0),
        Err(_) => {
            let _ = env.exception_clear();
            0
        }
    }
}
pub(crate) fn epoch() -> u64 {
    query(0, 0)
}
pub(crate) fn available() -> bool {
    query(1, 0) == 1
}
pub(crate) fn foreground(port: u16) -> bool {
    query(2, port) == 1
}
pub(super) fn request(port: u16) -> bool {
    query(3, port) == 1
}
