#[cfg(target_os = "android")]
use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::{jint, jlong, jstring},
};
#[cfg(target_os = "android")]
use std::sync::OnceLock;

#[path = "android_view.rs"]
mod android_view;
#[cfg(target_os = "android")]
pub(super) use android_view::open;

/// Monotonic generation guard shared by Android `HotelActivity.start` and `stop`.
/// Prevents a stale `onDestroy` `stop(old_gen)` or a slow `start(old_gen)` from
/// clobbering a newer Activity instance's runtime or notice receipt (`SEC-P2-4`).
pub(crate) struct RuntimeSlot<T> {
    latest_generation: u64,
    stopped_through: u64,
    active: Option<(u64, T)>,
    notice: Option<String>,
}

impl<T> Default for RuntimeSlot<T> {
    fn default() -> Self {
        Self {
            latest_generation: 0,
            stopped_through: 0,
            active: None,
            notice: None,
        }
    }
}

pub(crate) enum CommitStart<T> {
    Committed { displaced: Option<T> },
    Stale { abort: T },
}

impl<T> RuntimeSlot<T> {
    pub(crate) fn begin_start(&mut self, generation: u64) -> bool {
        if generation == 0 || generation <= self.latest_generation {
            return false;
        }
        self.latest_generation = generation;
        true
    }

    pub(crate) fn commit_start(
        &mut self,
        generation: u64,
        runtime: T,
        receipt: String,
    ) -> CommitStart<T> {
        if generation != self.latest_generation || generation <= self.stopped_through {
            return CommitStart::Stale { abort: runtime };
        }
        self.notice = Some(receipt);
        let displaced = self.active.replace((generation, runtime)).map(|(_, old)| old);
        CommitStart::Committed { displaced }
    }

    pub(crate) fn stop(&mut self, generation: u64) -> Option<T> {
        if generation == 0 || generation < self.latest_generation {
            return None;
        }
        self.latest_generation = self.latest_generation.max(generation);
        self.stopped_through = self.stopped_through.max(generation);
        self.notice = None;
        self.active.take().map(|(_, old)| old)
    }

    fn active_at(&self, generation: u64) -> Option<&T> {
        let (committed, active) = self.active.as_ref()?;
        (generation == self.latest_generation
            && generation == *committed
            && generation > self.stopped_through)
            .then_some(active)
    }

    pub(crate) fn notice(&self) -> Option<String> {
        self.notice.clone()
    }
}

#[cfg(target_os = "android")]
static SLOT: std::sync::Mutex<RuntimeSlot<(tokio::task::AbortHandle, super::Shared)>> =
    std::sync::Mutex::new(RuntimeSlot {
        latest_generation: 0,
        stopped_through: 0,
        active: None,
        notice: None,
    });
#[cfg(target_os = "android")]
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

#[cfg(target_os = "android")]
fn stop_active(
    rt: &tokio::runtime::Runtime,
    (handle, state): (tokio::task::AbortHandle, super::Shared),
) {
    android_view::retire_stale();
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
                    c.pending.take().map(|pending| {
                        (
                            c.http.clone(),
                            c.entry.clone(),
                            c.routing.clone(),
                            pending.credential,
                        )
                    })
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
#[cfg(target_os = "android")]
pub(super) fn launch_notice() -> Option<String> {
    SLOT.lock().ok()?.notice()
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_HotelActivity_start(
    mut env: JNIEnv<'_>,
    class: JClass<'_>,
    path: JString<'_>,
    product: JString<'_>,
    reviewed: JString<'_>,
    generation: jlong,
) -> jstring {
    let Ok(gen_id) = u64::try_from(generation) else {
        return std::ptr::null_mut();
    };
    if gen_id == 0 {
        return std::ptr::null_mut();
    }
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
    {
        let Ok(mut slot) = SLOT.lock() else {
            return std::ptr::null_mut();
        };
        if !slot.begin_start(gen_id) {
            return std::ptr::null_mut();
        }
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
    let task = rt.spawn(server);
    let commit = {
        let Ok(mut slot) = SLOT.lock() else {
            stop_active(rt, (task.abort_handle(), state));
            return std::ptr::null_mut();
        };
        slot.commit_start(gen_id, (task.abort_handle(), state), receipt)
    };
    match commit {
        CommitStart::Committed { displaced } => {
            if let Some(old) = displaced {
                stop_active(rt, old);
            }
            env.new_string(url)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut())
        }
        CommitStart::Stale { abort } => {
            stop_active(rt, abort);
            std::ptr::null_mut()
        }
    }
}

// Only an existing, fully bound login can continue to display its live window.
// This is not an automatic login. No saved profile or account identifier is read.
fn window_session(generation: u64, signed_in: bool, bound: bool, changing: bool) -> i64 {
    if signed_in && bound && !changing {
        i64::try_from(generation).unwrap_or_default()
    } else {
        0
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_HotelActivity_windowSession(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    generation: jlong,
    port: jint,
) -> jlong {
    // Called on the UI thread. Keep both guards for one consistent snapshot.
    // -1 requests a short retry. Zero means the old page cannot be reused.
    let (Ok(generation), Ok(port)) = (u64::try_from(generation), u16::try_from(port)) else {
        return 0;
    };
    let slot = match SLOT.try_lock() {
        Ok(slot) => slot,
        Err(std::sync::TryLockError::WouldBlock) => return -1,
        Err(std::sync::TryLockError::Poisoned(_)) => return 0,
    };
    let Some((task, state)) = slot.active_at(generation) else {
        return 0;
    };
    if state.port != port || task.is_finished() || state.product != "traveler" {
        return 0;
    }
    let Ok(guard) = state.connection.try_lock() else {
        return -1;
    };
    let Some(c) = guard.as_ref() else {
        return 0;
    };
    window_session(
        c.session_gen,
        c.session.is_some(),
        c.binding.owner.is_some(),
        c.pending.is_some() || c.staged.is_some(),
    )
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_HotelActivity_stop(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    generation: jlong,
) {
    let Ok(gen_id) = u64::try_from(generation) else {
        return;
    };
    let old = SLOT.lock().ok().and_then(|mut slot| slot.stop(gen_id));
    if let Some(old) = old {
        if let Some(rt) = RUNTIME.get() {
            stop_active(rt, old);
        } else {
            old.0.abort();
        }
    }
}

#[cfg(target_os = "android")]
mod jni_bridge {
use super::*;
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

pub(crate) fn init(env: &JNIEnv<'_>, class: JClass<'_>, root: &str) -> Result<(), ()> {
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
pub(crate) fn storage_root() -> Result<PathBuf, ()> {
    Ok(APP.get().ok_or(())?.data.clone())
}
pub(crate) fn crypt(label: &str, seal: bool, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    operate(label, if seal { 1 } else { 2 }, data)
}
pub(crate) fn erase(label: &str) -> Result<(), ()> {
    operate(label, 3, &[]).map(drop)
}
pub(crate) fn pin(title: &str, target: &str) -> Result<bool, ()> {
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
pub(crate) fn pending(ack: &str) -> Result<String, ()> {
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
pub(crate) fn reminder(ack: &str) -> Result<String, ()> {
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
pub(super) fn launch_window(id: &str, login: bool, attempt: u64) -> Result<(), ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<bool> = env.with_local_frame(4, |env| {
        let operation = env.new_string(id)?;
        env.call_static_method(
            class,
            "openProtected",
            "(Ljava/lang/String;ZJ)Z",
            &[
                JValue::Object(&operation),
                JValue::Bool(login.into()),
                JValue::Long(attempt as i64),
            ],
        )?
        .z()
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.unwrap_or(false).then_some(()).ok_or(())
}
pub(crate) fn privacy(url: &str) -> Result<(), ()> {
    let app = APP.get().ok_or(())?;
    let mut env = app.vm.attach_current_thread().map_err(|_| ())?;
    let class: &JClass = app.activity_class.as_obj().into();
    let result: jni::errors::Result<bool> = env.with_local_frame(6, |env| {
        let address = env.new_string(url)?;
        env.call_static_method(
            class,
            "openExternalApproval",
            "(Ljava/lang/String;)Z",
            &[JValue::Object(&address)],
        )?
        .z()
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.unwrap_or(false).then_some(()).ok_or(())
}
pub(crate) fn choose_login(request_json: &str) -> Result<Option<String>, ()> {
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
pub(crate) fn manage_local(request_json: &str) -> Result<Option<String>, ()> {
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
pub(crate) fn review_connection(message: &str) -> bool {
    let json = serde_json::json!({"summary":message}).to_string();
    dialog(&json, "reviewConnection") == Ok(1)
}
pub(crate) fn confirm_action(summary: &str) -> Result<bool, ()> {
    Ok(dialog(summary, "confirmAction")? == 1)
}
pub(crate) fn network_notice(message: &str) -> bool {
    matches!(dialog(message, "chooseForNetwork"), Ok(1))
}
pub(crate) fn private(message: &str) -> Result<i32, ()> {
    match dialog(message, "chooseForRead")? {
        choice @ 0..=3 => Ok(choice),
        _ => Ok(0),
    }
}
pub(crate) fn prompt_password(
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
}

#[cfg(target_os = "android")]
pub(super) use jni_bridge::{
    choose_login, confirm_action, crypt, erase, init, manage_local, network_notice, pending, pin, privacy, private, review_connection,
    prompt_password, reminder, storage_root,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_requires_one_committed_runtime_and_a_bound_login() {
        let mut slot = RuntimeSlot::<u16>::default();
        assert!(slot.begin_start(1));
        assert_eq!(slot.active_at(1), None);
        slot.commit_start(1, 8001, String::new());
        assert_eq!(slot.active_at(1), Some(&8001));
        assert!(slot.begin_start(2));
        assert_eq!(slot.active_at(1), None);
        assert_eq!(slot.active_at(2), None);
        slot.commit_start(2, 8002, String::new());
        assert_eq!(slot.stop(1), None);
        assert_eq!(slot.active_at(2), Some(&8002));
        assert_eq!(slot.stop(2), Some(8002));
        assert_eq!(slot.active_at(2), None);

        assert_eq!(window_session(7, true, true, false), 7);
        assert_eq!(window_session(7, false, true, false), 0);
        assert_eq!(window_session(7, true, false, false), 0);
        assert_eq!(window_session(7, true, true, true), 0);
        assert_eq!(window_session(0, true, true, false), 0);
        assert_eq!(window_session(u64::MAX, true, true, false), 0);
    }

    #[test]
    fn runtime_slot_generation_guard_blocks_stale_stop_and_stale_start() {
        let mut slot = RuntimeSlot::<&'static str>::default();

        // Reject generation 0.
        assert!(!slot.begin_start(0));
        assert_eq!(slot.stop(0), None);

        // Normal start(1) and commit(1).
        assert!(slot.begin_start(1));
        assert!(!slot.begin_start(1), "duplicate generation rejected");
        assert!(matches!(
            slot.commit_start(1, "rt-1", "receipt-1".into()),
            CommitStart::Committed { displaced: None }
        ));
        assert_eq!(slot.notice().as_deref(), Some("receipt-1"));

        // Activity recreated: start(2) takes over and displaces rt-1.
        assert!(slot.begin_start(2));
        assert!(matches!(
            slot.commit_start(2, "rt-2", "receipt-2".into()),
            CommitStart::Committed { displaced: Some("rt-1") }
        ));
        assert_eq!(slot.notice().as_deref(), Some("receipt-2"));

        // Stale onDestroy calls stop(1) AFTER start(2): MUST NOT stop rt-2 or clear receipt-2!
        assert_eq!(slot.stop(1), None);
        assert_eq!(slot.notice().as_deref(), Some("receipt-2"));

        // stop(2) stops rt-2 and clears notice.
        assert_eq!(slot.stop(2), Some("rt-2"));
        assert_eq!(slot.notice(), None);

        // Race: stop(3) arrives while start(3) is in flight before commit_start(3).
        assert!(slot.begin_start(3));
        assert_eq!(slot.stop(3), None);
        assert!(matches!(
            slot.commit_start(3, "rt-3", "receipt-3".into()),
            CommitStart::Stale { abort: "rt-3" }
        ));
        assert_eq!(slot.notice(), None);

        // Race: start(5) overtakes start(4) before start(4) commits.
        assert!(slot.begin_start(4));
        assert!(slot.begin_start(5));
        assert!(matches!(
            slot.commit_start(5, "rt-5", "receipt-5".into()),
            CommitStart::Committed { displaced: None }
        ));
        assert!(matches!(
            slot.commit_start(4, "rt-4", "receipt-4".into()),
            CommitStart::Stale { abort: "rt-4" }
        ));
        assert_eq!(slot.notice().as_deref(), Some("receipt-5"));
        assert_eq!(slot.stop(5), Some("rt-5"));
    }
}
