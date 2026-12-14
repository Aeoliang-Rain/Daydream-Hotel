use super::*;
use jni::{
    objects::{GlobalRef, JByteArray, JObject, JString, JValue},
    sys::{jboolean, jlong},
    JNIEnv, JavaVM,
};
use std::sync::OnceLock;
struct Android {
    vm: JavaVM,
    activity: GlobalRef,
    path: PathBuf,
}
impl Android {
    fn call(&self, op: &str, data: Value) -> Res<String> {
        let mut e = self.vm.attach_current_thread().map_err(|_| STORE)?;
        let msg = e
            .new_string(json!({"op":op,"data":data}).to_string())
            .map_err(|_| STORE)?;
        let output = e
            .call_method(
                &self.activity,
                "operation",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&msg)],
            )
            .map_err(|_| STORE)?
            .l()
            .map_err(|_| STORE)?;
        let s = JString::from(output);
        let result = e.get_string(&s).map_err(|_| STORE)?.into();
        Ok(result)
    }
}
impl Platform for Android {
    fn share_clock(&self) -> u64 {
        self.call("elapsed", Value::Null)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(u64::MAX)
    }
    fn cancel_read(&self, id: &str) {
        let _ = self.call("cancelShare", json!(id));
    }
    fn take_read(&self, id: &str) -> bool {
        self.call("takeShare", json!(id)).as_deref() == Ok("ok")
    }
    fn path(&self) -> PathBuf {
        self.path.clone()
    }
    fn read(&self, k: &str) -> Res<Option<String>> {
        let v = self.call("read", json!(k))?;
        Ok((!v.is_empty()).then_some(v))
    }
    fn write(&self, k: &str, v: Option<&str>) -> Res<()> {
        require(self.call("write", json!([k, v]))? == "ok")
    }
    fn edit(&self, k: &str) -> Res<Option<Header>> {
        serde_json::from_str(&self.call("edit", json!(k))?).map_err(|_| DENY)
    }
    fn launch(&self, url: &str) -> Res<()> {
        require(self.call("launch", json!(url))? == "ok")
    }
    fn confirm(&self, msg: &str) -> bool {
        self.call("confirm", json!(msg)).as_deref() == Ok("ok")
    }
    fn repo(&self, _: u64, _: &Profile, url: &str, header: Option<Header>) -> Res<()> {
        if header.is_some() {
            return Err("DESKTOP_REPOSITORY_REQUIRED");
        }
        self.launch(url)
    }
    fn app_link(&self) -> Res<String> {
        self.call("appLink", Value::Null)
    }
    fn post(&self, packet: Value, generation: u64) {
        let _ = self.call("reply", json!([generation, packet]));
    }
}
static CURRENT: Mutex<Option<(Arc<Host>, GlobalRef)>> = Mutex::new(None);
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| tokio::runtime::Runtime::new().unwrap())
}
fn host(env: &JNIEnv, a: &JObject) -> Option<Arc<Host>> {
    let current = CURRENT.lock().ok()?;
    let (host, activity) = current.as_ref()?;
    env.is_same_object(a, activity).ok()?.then(|| host.clone())
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_start(
    mut env: JNIEnv,
    a: JObject,
    p: JString,
) -> jboolean {
    let mut init = || -> Option<Arc<Host>> {
        let path: String = env.get_string(&p).ok()?.into();
        let platform = Android {
            path: path.into(),
            vm: env.get_java_vm().ok()?,
            activity: env.new_global_ref(&a).ok()?,
        };
        Host::new(Arc::new(platform)).ok()
    };
    let Some(h) = init() else { return 0 };
    let Ok(activity) = env.new_global_ref(&a) else {
        return 0;
    };
    let mut current = CURRENT.lock().unwrap();
    if current.is_some() {
        return 0;
    }
    *current = Some((h, activity));
    1
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_receive(
    mut env: JNIEnv,
    a: JObject,
    source: JString,
    main: jboolean,
    raw: JString,
) {
    let Some(h) = host(&env, &a) else { return };
    let (Ok(origin), Ok(text)) = (env.get_string(&source), env.get_string(&raw)) else {
        return;
    };
    let frame = Frame {
        main: main == 1,
        host: !a.is_null(),
        source: origin.into(),
    };
    runtime().spawn(h.dispatch(frame, text.into()));
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_generation(
    env: JNIEnv,
    a: JObject,
) -> jlong {
    host(&env, &a).map_or(0, |h| h.lock().generation as jlong)
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_callback(
    mut env: JNIEnv,
    a: JObject,
    data: JString,
) {
    if let (Some(h), Ok(uri)) = (host(&env, &a), env.get_string(&data)) {
        if let Some(send) = h.callback.lock().unwrap().take() {
            let _ = send.send(uri.into());
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_beginShare(
    mut env: JNIEnv,
    a: JObject,
    id: JString,
    g: jlong,
    mime: JString,
    deadline: jlong,
) -> jboolean {
    let Some(h) = host(&env, &a) else { return 0 };
    let (Ok(id), Ok(mime)) = (env.get_string(&id), env.get_string(&mime)) else {
        return 0;
    };
    let _guard = runtime().enter();
    h.begin_share(
        &String::from(id),
        g as u64,
        &String::from(mime),
        deadline as u64,
    )
    .is_ok() as jboolean
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_finishShare(
    mut env: JNIEnv,
    a: JObject,
    id: JString,
    data: JByteArray,
) {
    let Some(h) = host(&env, &a) else { return };
    let Ok(id) = env.get_string(&id) else { return };
    let id = String::from(id);
    if data.is_null() {
        h.lock().share_reads.remove(&id);
    } else {
        let _ = h.finish_share(&id, || env.convert_byte_array(data).map_err(|_| DENY));
    }
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_expireShares(env: JNIEnv, a: JObject) {
    if let Some(h) = host(&env, &a) {
        h.lock().prune();
    }
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_offline(env: JNIEnv, a: JObject) {
    if let Some(h) = host(&env, &a) {
        h.lock().clear_shares();
    }
}
#[no_mangle]
pub extern "system" fn Java_org_daydream_hotel_MainActivity_stop(env: JNIEnv, a: JObject) {
    let Some(old) = host(&env, &a) else {
        return;
    };
    let mut slot = CURRENT.lock().unwrap();
    if slot.as_ref().is_some_and(|(h, _)| Arc::ptr_eq(h, &old)) {
        let (h, _) = slot.take().unwrap();
        drop(slot);
        let _guard = runtime().enter();
        let _ = h.shutdown();
    }
}
