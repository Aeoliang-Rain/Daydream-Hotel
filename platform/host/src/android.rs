use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::jstring,
};
use std::sync::OnceLock;
static ACTIVE: std::sync::Mutex<Option<tokio::task::AbortHandle>> = std::sync::Mutex::new(None);
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_HotelActivity_start(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    path: JString<'_>,
    product: JString<'_>,
) -> jstring {
    let Ok(root) = env.get_string(&path).map(String::from) else {
        return std::ptr::null_mut();
    };
    let Ok(name) = env.get_string(&product).map(String::from) else {
        return std::ptr::null_mut();
    };
    let rt = RUNTIME.get_or_init(|| tokio::runtime::Runtime::new().expect("runtime"));
    let Ok((url, server)) = rt.block_on(super::launch(root.into(), name)) else {
        return std::ptr::null_mut();
    };
    let task = rt.spawn(server);
    if let Some(old) = ACTIVE.lock().unwrap().replace(task.abort_handle()) {
        old.abort()
    }
    env.new_string(url)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_HotelActivity_stop(
    _: JNIEnv<'_>,
    _: JClass<'_>,
) {
    if let Some(old) = ACTIVE.lock().unwrap().take() {
        old.abort()
    }
}
