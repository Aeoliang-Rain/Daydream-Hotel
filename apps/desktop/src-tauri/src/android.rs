use super::*;
use crate::oidc_proxy;
use futures_util::FutureExt;
use jni::{
    objects::{GlobalRef, JByteArray, JObject, JString, JValue},
    sys::{jboolean, jlong},
    JNIEnv, JavaVM,
};
use std::sync::OnceLock;
use url::Url;
fn loopback_port(url: &str) -> Res<u16> {
    require(
        url.starts_with("http://127.0.0.1:")
            && !url.contains('\\')
            && !url.chars().any(|c| c.is_control() || c.is_whitespace()),
    )?;
    let parsed = Url::parse(url).map_err(|_| DENY)?;
    let port = parsed.port().ok_or(DENY)?;
    require(
        port >= 1024
            && parsed.scheme() == "http"
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.fragment().is_none()
            && parsed.path().len() > 1
            && parsed.origin().ascii_serialization() == format!("http://127.0.0.1:{port}"),
    )?;
    Ok(port)
}
#[derive(Clone)]
struct GitBase {
    scheme: String,
    host: String,
    port: u16,
    prefix: String,
}
impl GitBase {
    fn parse(raw: &str) -> Res<Self> {
        let url = transport::base_url(raw)?;
        let host = url.host_str().ok_or(DENY)?;
        let prefix = url.path().trim_end_matches('/').to_owned();
        require(prefix.is_empty() || prefix.starts_with('/'))?;
        Ok(Self {
            scheme: url.scheme().into(),
            host: host.into(),
            port: url.port_or_known_default().ok_or(DENY)?,
            prefix,
        })
    }
    fn allows(&self, raw: &str) -> bool {
        let Ok(url) = Url::parse(raw) else {
            return false;
        };
        let path = url.path();
        let lower = path.to_ascii_lowercase();
        url.scheme() == self.scheme
            && url.host_str() == Some(self.host.as_str())
            && url.port_or_known_default() == Some(self.port)
            && url.username().is_empty()
            && url.password().is_none()
            && !path.contains('\\')
            && !path.chars().any(|c| c.is_control() || c.is_whitespace())
            && !lower.contains("%2f")
            && !lower.contains("%5c")
            && !lower.contains("%2e")
            && (self.prefix.is_empty()
                || path == self.prefix
                || path.starts_with(&format!("{}/", self.prefix)))
    }
}
fn git_allowed(p: &Profile, raw: &str) -> Res<()> {
    let base = GitBase::parse(&p.services.git_origin)?;
    let others: Vec<_> = [&p.services.platform_origin, &p.services.auth_origin]
        .into_iter()
        .filter_map(|origin| GitBase::parse(origin).ok())
        .filter(|other| {
            other.scheme == base.scheme && other.host == base.host && other.port == base.port
        })
        .collect();
    require(
        base.allows(raw)
            && !others
                .iter()
                .any(|other| other.prefix.len() > base.prefix.len() && other.allows(raw)),
    )
}
fn git_excluded_bases(p: &Profile) -> Res<Vec<oidc_proxy::ExcludedBase>> {
    let base = GitBase::parse(&p.services.git_origin)?;
    let mut excluded = Vec::new();
    for origin in [&p.services.platform_origin, &p.services.auth_origin] {
        let Ok(other) = GitBase::parse(origin) else {
            continue;
        };
        if other.scheme == base.scheme
            && other.host == base.host
            && other.port == base.port
            && other.prefix.len() > base.prefix.len()
            && !other.prefix.is_empty()
        {
            excluded.push(oidc_proxy::ExcludedBase {
                prefix: other.prefix,
            });
        }
    }
    Ok(excluded)
}
fn git_target(base_origin: &str, raw: &str) -> Res<String> {
    let base = transport::base_url(base_origin)?;
    let url = Url::parse(raw).map_err(|_| DENY)?;
    require(
        url.scheme() == base.scheme()
            && url.host_str() == base.host_str()
            && url.port_or_known_default() == base.port_or_known_default()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
    )?;
    let prefix = base.path().trim_end_matches('/');
    let path = url.path();
    let suffix = if prefix.is_empty() {
        path.to_owned()
    } else if path == prefix {
        "/".to_owned()
    } else if let Some(rest) = path.strip_prefix(prefix) {
        require(rest.starts_with('/'))?;
        rest.to_owned()
    } else {
        return Err(DENY);
    };
    require(suffix.starts_with('/'))?;
    let target = match url.query() {
        Some(query) => format!("{suffix}?{query}"),
        None => suffix,
    };
    transport::route(base_origin, &target)?;
    Ok(target)
}
struct Android {
    vm: JavaVM,
    activity: GlobalRef,
    path: PathBuf,
    repos: Mutex<Vec<oidc_proxy::Handle>>,
    git_client: OnceLock<reqwest::Client>,
}
impl Android {
    fn git_client(&self) -> Res<reqwest::Client> {
        if let Some(client) = self.git_client.get() {
            return Ok(client.clone());
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|_| NET)?;
        let _ = self.git_client.set(client.clone());
        Ok(client)
    }
    fn stop_repos(&self) {
        let handles = match self.repos.lock() {
            Ok(mut repos) => std::mem::take(&mut *repos),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for handle in handles {
            handle.stop();
        }
    }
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
    fn cold_restore_allowed(&self) -> bool {
        true
    }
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
    fn pick_directory(&self, _default_dir: Option<&str>) -> Res<Option<String>> {
        Err("UNSUPPORTED")
    }
    fn launch(&self, url: &str, _on_exit: Arc<tokio::sync::Notify>) -> Res<()> {
        loopback_port(url)?;
        require(self.call("launch", json!(url))? == "ok")
    }
    fn confirm(&self, msg: &str) -> bool {
        self.call("confirm", json!(msg)).as_deref() == Ok("ok")
    }
    fn repo(
        &self,
        _: u64,
        p: &Profile,
        url: &str,
        headers: Vec<CustomHeader>,
        ticket: Option<&str>,
    ) -> Res<()> {
        git_allowed(p, url)?;
        let target = git_target(&p.services.git_origin, url)?;
        let excluded_bases = git_excluded_bases(p)?;
        let base = transport::base_url(&p.services.git_origin)?;
        let public_origin = base.origin().ascii_serialization();
        let client = self.git_client()?;
        let start_proxy = |ticket: Option<String>| -> Res<oidc_proxy::Handle> {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|_| NET)?;
            listener.set_nonblocking(true).map_err(|_| NET)?;
            let addr = listener.local_addr().map_err(|_| NET)?;
            require(addr.ip().is_loopback() && addr.port() >= 1024)?;
            let port = addr.port();
            let config = oidc_proxy::Config {
                redirect_uri: format!("http://127.0.0.1:{port}/oauth/callback"),
                start_target: target.clone(),
                auth_origin: p.services.git_origin.clone(),
                public_origin: public_origin.clone(),
                public_origins: vec![public_origin.clone()],
                state: random()?,
                issuer: String::new(),
                instance_id: p.instance_id.clone(),
                client: client.clone(),
                mode: oidc_proxy::ProxyMode::Repository,
                custom_headers: headers.clone(),
                excluded_bases: excluded_bases.clone(),
                forgejo_login_path: ticket
                    .as_ref()
                    .map(|_| "/_daydream/forgejo/login".to_owned()),
                window_ticket: ticket,
            };
            let started = {
                let _guard = runtime().enter();
                let listener = tokio::net::TcpListener::from_std(listener).map_err(|_| NET)?;
                oidc_proxy::start(listener, config).now_or_never()
            };
            let Some(started) = started else {
                return Err(NET);
            };
            let (handle, _) = started?;
            Ok(handle)
        };
        let mut handle = start_proxy(ticket.map(str::to_owned))?;
        if ticket.is_some()
            && tokio::task::block_in_place(|| runtime().block_on(handle.preflight_forgejo()))
                .is_err()
        {
            let _ = tokio::task::block_in_place(|| runtime().block_on(handle.shutdown()));
            handle = start_proxy(None)?;
        }
        let port = Url::parse(handle.entry_url())
            .ok()
            .and_then(|value| value.port())
            .ok_or(NET)?;
        let entry = handle.entry_url().to_owned();
        let origin = format!("http://127.0.0.1:{port}");
        {
            let mut repos = self.repos.lock().map_err(|_| STORE)?;
            for old in repos.drain(..) {
                old.stop();
            }
            repos.push(handle);
        }
        let result = self.call("repository", json!({"url": entry, "origin": origin}));
        if result.as_deref() != Ok("ok") {
            self.stop_repos();
        }
        require(result? == "ok")
    }
    fn close_repos(&self) {
        self.stop_repos();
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
            repos: Mutex::new(Vec::new()),
            git_client: OnceLock::new(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_with(git: &str, platform: &str, auth: &str) -> Profile {
        serde_json::from_value(serde_json::json!({
            "instanceId": "one",
            "displayName": "Example",
            "services": {
                "platformOrigin": platform,
                "gitOrigin": git,
                "authOrigin": auth
            },
            "oidcIssuerUrl": "https://app.example.test/auth/v1/",
            "catalogRootPublicKeys": []
        }))
        .unwrap()
    }

    #[test]
    fn loopback_launch_url_must_be_a_loopback_callback() {
        assert_eq!(
            loopback_port("http://127.0.0.1:43210/oauth/callback"),
            Ok(43210)
        );
        for invalid in [
            "https://127.0.0.1:43210/oauth/callback",
            "http://localhost:43210/oauth/callback",
            "http://127.0.0.1:80/oauth/callback",
            "http://127.0.0.1:43210/",
            "http://127.0.0.1:43210/oauth/callback#fragment",
            "http://user@127.0.0.1:43210/oauth/callback",
            "http://127.0.0.1:43210/oauth/ callback",
            "http://127.0.0.1:43210/oauth\\callback",
        ] {
            assert!(loopback_port(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn git_base_and_target_enforce_origin_and_prefix_boundaries() {
        let base = GitBase::parse("https://app.example.test/git/").unwrap();
        assert_eq!(base.prefix, "/git");
        assert!(base.allows("https://app.example.test/git/owner/repo.git"));
        assert!(base.allows("https://app.example.test/git"));
        assert!(!base.allows("https://app.example.test/gitx/owner/repo.git"));
        assert!(!base.allows("https://app.example.test/git/a%2fb"));
        assert!(!base.allows("https://app.example.test/git/a%2e"));
        assert!(!base.allows("https://app.example.test/git/a b"));
        assert!(!base.allows("https://user@app.example.test/git/repo"));
        assert!(!base.allows("https://other.example.test/git/repo"));

        assert_eq!(
            git_target(
                "https://app.example.test/git",
                "https://app.example.test/git/owner/repo.git?ref=main"
            ),
            Ok("/owner/repo.git?ref=main".into())
        );
        assert_eq!(
            git_target(
                "https://app.example.test/git",
                "https://app.example.test/git"
            ),
            Ok("/".into())
        );
        assert_eq!(
            git_target(
                "https://app.example.test",
                "https://app.example.test/owner/repo"
            ),
            Ok("/owner/repo".into())
        );
        assert!(git_target(
            "https://app.example.test/git",
            "https://app.example.test/gitx/repo"
        )
        .is_err());
        assert!(git_target(
            "https://app.example.test/git",
            "https://other.example.test/git/repo"
        )
        .is_err());
        assert!(git_target(
            "https://app.example.test/git",
            "https://app.example.test/git/repo#fragment"
        )
        .is_err());
    }

    #[test]
    fn git_route_excludes_more_specific_platform_and_auth_bases() {
        let profile = profile_with(
            "https://app.example.test",
            "https://app.example.test/platform",
            "https://app.example.test/auth/v1",
        );
        assert!(git_allowed(&profile, "https://app.example.test/git/repo").is_ok());
        assert!(git_allowed(&profile, "https://app.example.test/platform/x").is_err());
        assert!(git_allowed(&profile, "https://app.example.test/auth/v1/x").is_err());

        let excluded: Vec<String> = git_excluded_bases(&profile)
            .unwrap()
            .into_iter()
            .map(|base| base.prefix)
            .collect();
        assert_eq!(excluded, vec!["/platform", "/auth/v1"]);

        let separate = profile_with(
            "https://git.example.test",
            "https://app.example.test/platform",
            "https://auth.example.test/auth/v1",
        );
        assert!(git_allowed(&separate, "https://git.example.test/anything").is_ok());
        assert!(git_excluded_bases(&separate).unwrap().is_empty());
    }
}
