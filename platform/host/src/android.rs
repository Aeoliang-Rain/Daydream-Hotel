use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::jstring,
};
use std::sync::OnceLock;
static ACTIVE: std::sync::Mutex<Option<(tokio::task::AbortHandle, super::Shared)>> =
    std::sync::Mutex::new(None);
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn stop_active(
    rt: &tokio::runtime::Runtime,
    (handle, state): (tokio::task::AbortHandle, super::Shared),
) {
    let _ = rt.block_on(async {
        let revoke_target = {
            let mut guard = state.connection.lock().await;
            if let Some(c) = guard.as_mut() {
                c.sync_keys.discard_all();
                if let Some(staged) = c.staged.take() {
                    let _ = c
                        .choices
                        .cancel_local_confirmation(Some(staged.session.clone()));
                    Some((
                        c.http.clone(),
                        c.entry.clone(),
                        c.routing.clone(),
                        staged.session,
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((http, entry, routing, sid)) = revoke_target {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                super::revoke_cloud_session(&http, &entry, &routing, &sid),
            )
            .await;
        }
    });
    handle.abort();
}
// The activity already displayed the packaged notice before creating a WebView.
// This receipt is scoped to the active launch, never an account credential.
static NOTICE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
pub(super) fn launch_notice() -> Option<String> {
    NOTICE.lock().ok()?.clone()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_HotelActivity_start(
    mut env: JNIEnv<'_>,
    class: JClass<'_>,
    path: JString<'_>,
    product: JString<'_>,
    reviewed: JString<'_>,
) -> jstring {
    let Ok(receipt) = env.get_string(&reviewed).map(String::from) else {
        return std::ptr::null_mut();
    };
    if receipt.len() > 256 {
        return std::ptr::null_mut();
    }
    let Ok(root) = env.get_string(&path).map(String::from) else {
        return std::ptr::null_mut();
    };
    let Ok(name) = env.get_string(&product).map(String::from) else {
        return std::ptr::null_mut();
    };
    if init(&env, class, &root).is_err() {
        return std::ptr::null_mut();
    }
    let rt = RUNTIME.get_or_init(|| tokio::runtime::Runtime::new().expect("runtime"));
    #[cfg(all(target_os = "android", target_arch = "x86_64"))]
    if !matches!(
        rt.block_on(async { tokio::task::spawn_blocking(super::custody::emulator_check).await }),
        Ok(Ok(()))
    ) {
        return std::ptr::null_mut();
    }
    let Ok((url, state, server)) = rt.block_on(super::listener(root.into(), name)) else {
        return std::ptr::null_mut();
    };
    *NOTICE.lock().unwrap() = Some(receipt);
    let task = rt.spawn(server);
    if let Some(old) = ACTIVE
        .lock()
        .unwrap()
        .replace((task.abort_handle(), state))
    {
        stop_active(rt, old);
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
    *NOTICE.lock().unwrap() = None;
    if let Some(old) = ACTIVE.lock().unwrap().take() {
        if let Some(rt) = RUNTIME.get() {
            stop_active(rt, old);
        } else {
            old.0.abort();
        }
    }
}

use jni::{
    JavaVM,
    objects::{GlobalRef, JByteArray, JValue},
};
use std::path::PathBuf;
use zeroize::Zeroizing;

struct Application {
    vm: JavaVM,
    activity_class: GlobalRef,
    data: PathBuf,
}
static APP: OnceLock<Application> = OnceLock::new();

fn init(env: &JNIEnv<'_>, class: JClass<'_>, root: &str) -> Result<(), ()> {
    let data = std::path::Path::new(root).parent().ok_or(())?.to_owned();
    if !data.is_absolute() {
        return Err(());
    }
    let vm = env.get_java_vm().map_err(|_| ())?;
    let activity_class = env.new_global_ref(class).map_err(|_| ())?;
    let current = APP.get_or_init(|| Application {
        vm,
        activity_class,
        data: data.clone(),
    });
    if current.data != data {
        return Err(());
    }
    Ok(())
}
pub(super) fn storage_root() -> Result<PathBuf, ()> {
    Ok(APP.get().ok_or(())?.data.clone())
}
pub(super) fn crypt(label: &str, seal: bool, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    operate(label, if seal { 1 } else { 2 }, data)
}
pub(super) fn erase(label: &str) -> Result<(), ()> {
    operate(label, 3, &[]).map(drop)
}
pub(super) fn pin(title: &str, target: &str) -> Result<bool, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<bool> = env.with_local_frame(6, |env| {
        let title = env.new_string(title)?;
        let target = env.new_string(target)?;
        env.call_static_method(
            class,
            "pinDream",
            "(Ljava/lang/String;Ljava/lang/String;)Z",
            &[JValue::Object(&title), JValue::Object(&target)],
        )?
        .z()
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
pub(super) fn pending(ack: &str) -> Result<String, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<String> = env.with_local_frame(6, |env| {
        let ack = env.new_string(ack)?;
        let item = JString::from(
            env.call_static_method(
                class,
                "pendingDream",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&ack)],
            )?
            .l()?,
        );
        env.get_string(&item).map(String::from)
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
pub(super) fn reminder(ack: &str) -> Result<String, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<String> = env.with_local_frame(6, |env| {
        let ack = env.new_string(ack)?;
        let item = JString::from(
            env.call_static_method(
                class,
                "reminder",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&ack)],
            )?
            .l()?,
        );
        env.get_string(&item).map(String::from)
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
pub(super) fn login(url: &str, callback: u16, tunnel: bool) -> Result<(), ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<bool> = env.with_local_frame(4, |env| {
        let address = env.new_string(url)?;
        env.call_static_method(
            class,
            "openLogin",
            "(Ljava/lang/String;IZ)Z",
            &[
                JValue::Object(&address),
                JValue::Int(callback.into()),
                JValue::Bool(tunnel.into()),
            ],
        )?
        .z()
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.unwrap_or(false).then_some(()).ok_or(())
}
pub(super) fn privacy(url: &str, activation: &str, tunnel: u16) -> Result<(), ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<bool> = env.with_local_frame(6, |env| {
        let address = env.new_string(url)?;
        let proof = env.new_string(activation)?;
        env.call_static_method(
            class,
            "openApproval",
            "(Ljava/lang/String;Ljava/lang/String;I)Z",
            &[
                JValue::Object(&address),
                JValue::Object(&proof),
                JValue::Int(tunnel.into()),
            ],
        )?
        .z()
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.unwrap_or(false).then_some(()).ok_or(())
}
pub(super) fn choose_login(request_json: &str) -> Result<Option<String>, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<Option<String>> = env.with_local_frame(6, |env| {
        let req = env.new_string(request_json)?;
        let raw = env
            .call_static_method(
                class,
                "chooseForLoginJson",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&req)],
            )?
            .l()?;
        if raw.is_null() {
            return Ok(None);
        }
        let s = JString::from(raw);
        Ok(Some(env.get_string(&s).map(String::from)?))
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
pub(super) fn manage_local(request_json: &str) -> Result<Option<String>, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<Option<String>> = env.with_local_frame(6, |env| {
        let req = env.new_string(request_json)?;
        let raw = env
            .call_static_method(
                class,
                "manageLocalPermissionsJson",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&req)],
            )?
            .l()?;
        if raw.is_null() {
            return Ok(None);
        }
        let s = JString::from(raw);
        Ok(Some(env.get_string(&s).map(String::from)?))
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
pub(super) fn private(message: &str) -> Result<i32, ()> {
    match dialog(message, "chooseForRead")? {
        choice @ 0..=3 => Ok(choice),
        _ => Ok(0),
    }
}
pub(super) fn prompt_password(
    message: &str,
    create: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let method = if create {
        "promptPasswordForCreate"
    } else {
        "promptPasswordForUnlock"
    };
    let result: jni::errors::Result<Option<Zeroizing<Vec<u8>>>> = env.with_local_frame(6, |env| {
        let summary = env.new_string(message)?;
        let raw = env
            .call_static_method(
                class,
                method,
                "(Ljava/lang/String;)[B",
                &[JValue::Object(&summary)],
            )?
            .l()?;
        if raw.is_null() {
            return Ok(None);
        }
        let array = JByteArray::from(raw);
        let bytes = Zeroizing::new(env.convert_byte_array(&array)?);
        let zeros = vec![0i8; bytes.len()];
        let _ = env.set_byte_array_region(&array, 0, &zeros);
        Ok(Some(bytes))
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
fn dialog(message: &str, method: &str) -> Result<i32, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<i32> = env.with_local_frame(5, |env| {
        let summary = env.new_string(message)?;
        env.call_static_method(
            class,
            method,
            "(Ljava/lang/String;)I",
            &[JValue::Object(&summary)],
        )?
        .i()
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())
}
fn operate(label: &str, action: i32, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<_> = env.with_local_frame(8, |env| {
        let name = env.new_string(label)?;
        let input = env.byte_array_from_slice(data)?;
        let output = env
            .call_static_method(
                class,
                "deviceSeal",
                "(Ljava/lang/String;I[B)[B",
                &[
                    JValue::Object(&name),
                    JValue::Int(action),
                    JValue::Object(&input),
                ],
            )?
            .l()?;
        if output.is_null() {
            return Ok(None);
        }
        let result = JByteArray::from(output);
        let copy = Zeroizing::new(env.convert_byte_array(&result)?);
        if action == 2 {
            env.set_byte_array_region(&result, 0, &vec![0; copy.len()])?;
        }
        Ok(Some(copy))
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.map_err(|_| ())?.ok_or(())
}
