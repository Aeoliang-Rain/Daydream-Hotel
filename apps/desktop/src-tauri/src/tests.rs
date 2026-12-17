use super::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::Sha512;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
};

struct Harness {
    dir: PathBuf,
    events: Mutex<Vec<Value>>,
    storage: AtomicBool,
    launch_tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>,
    exit_notify: Mutex<Option<Arc<tokio::sync::Notify>>>,
    written: Mutex<HashMap<String, String>>,
    refuse_delete: AtomicBool,
    missing: Mutex<Option<String>>,
    picked: Mutex<Option<String>>,
    confirms: Mutex<Vec<String>>,
    opened: Mutex<Vec<u64>>,
    repo_headers: Mutex<Vec<Vec<CustomHeader>>>,
    live: AtomicBool,
    elapsed: std::sync::atomic::AtomicU64,
    offline: AtomicBool,
    cancelled: Mutex<Vec<String>>,
}
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
impl Platform for Harness {
    fn share_clock(&self) -> u64 {
        self.elapsed.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn take_read(&self, _: &str) -> bool {
        !self.offline.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn cancel_read(&self, id: &str) {
        self.cancelled.lock().unwrap().push(id.into());
    }
    fn path(&self) -> PathBuf {
        self.dir.clone()
    }
    fn read(&self, key: &str) -> Res<Option<String>> {
        if self.missing.lock().unwrap().as_deref() == Some(key) {
            return Err(STORE);
        }
        Ok(self.written.lock().unwrap().get(key).cloned())
    }
    fn write(&self, key: &str, value: Option<&str>) -> Res<()> {
        if let Some(value) = value {
            if !self.storage.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(STORE);
            }
            self.written
                .lock()
                .unwrap()
                .insert(key.to_owned(), value.to_owned());
        } else {
            if key.ends_with("-session")
                && self.refuse_delete.load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(STORE);
            }
            self.written.lock().unwrap().remove(key);
        }
        Ok(())
    }
    fn pick_directory(&self, _: Option<&str>) -> Res<Option<String>> {
        Ok(self.picked.lock().unwrap().take())
    }
    fn confirm(&self, message: &str) -> bool {
        self.confirms.lock().unwrap().push(message.to_owned());
        true
    }
    fn launch(&self, url: &str, on_exit: Arc<tokio::sync::Notify>) -> Res<()> {
        let parsed = Url::parse(url).map_err(|_| DENY)?;
        let token = parsed.path().strip_prefix('/').ok_or(DENY)?;
        require(
            parsed.scheme() == "http"
                && parsed.host_str() == Some("127.0.0.1")
                && parsed.port().is_some_and(|port| port >= 1024)
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none()
                && !token.is_empty()
                && !token.contains('/')
                && token.len() >= 32,
        )?;
        *self.exit_notify.lock().unwrap() = Some(on_exit);
        if let Some(tx) = self.launch_tx.lock().unwrap().as_ref() {
            let _ = tx.send(url.to_owned());
        }
        Ok(())
    }
    fn close_repos(&self) {
        self.live.store(false, std::sync::atomic::Ordering::SeqCst);
    }
    fn repo(
        &self,
        g: u64,
        _: &Profile,
        _: &str,
        headers: Vec<CustomHeader>,
        _: Option<&str>,
    ) -> Res<()> {
        self.opened.lock().unwrap().push(g);
        self.repo_headers.lock().unwrap().push(headers);
        self.live.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn post(&self, p: Value, _: u64) {
        self.events.lock().unwrap().push(p)
    }
}
fn harness() -> Arc<Harness> {
    Arc::new(Harness {
        dir: std::env::temp_dir().join(random().unwrap()),
        events: Default::default(),
        storage: Default::default(),
        launch_tx: Default::default(),
        exit_notify: Default::default(),
        written: Default::default(),
        refuse_delete: Default::default(),
        missing: Default::default(),
        picked: Default::default(),
        confirms: Default::default(),
        opened: Default::default(),
        repo_headers: Default::default(),
        live: Default::default(),
        elapsed: Default::default(),
        offline: Default::default(),
        cancelled: Default::default(),
    })
}
fn profile() -> Profile {
    let bytes = SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
    parse(json!({"instanceId":"one","displayName":"One","services":{"platformOrigin":"https://app.example.test","gitOrigin":"https://git.example.test","authOrigin":"https://auth.example.test"},"oidcIssuerUrl":"https://auth.example.test/auth/v1/","catalogRootPublicKeys":[{"kid":"one","publicKeyBase64":STANDARD.encode(bytes),"sha256Fingerprint":format!("{:x}",Sha256::digest(bytes))}]})).unwrap()
}
fn fixture() -> (Arc<Host>, Arc<Harness>) {
    let os = harness();
    let h = Host::new(os.clone()).unwrap();
    h.update(1, profile(), "profile_updated").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = Some(Session {
            user: "member".into(),
            epoch: "0".into(),
            token: "test-canary".into(),
        });
    }
    (h, os)
}
fn login_channel(os: &Harness) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    os.storage
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    *os.launch_tx.lock().unwrap() = Some(tx);
    rx
}
fn main_frame() -> Frame {
    Frame {
        main: true,
        host: true,
        source: "http://tauri.localhost/native.html".into(),
    }
}
fn message(h: &Host, method: &str, args: Value) -> Message {
    Message {
        id: "call".into(),
        method: method.into(),
        cap_token: Some(h.lock().cap.clone()),
        args: parse(args).unwrap(),
    }
}
#[tokio::test]
async fn channel_constants_match_build_feature() {
    let preview = cfg!(feature = "preview");
    assert_eq!(channel::IS_PREVIEW, preview);
    assert_eq!(
        channel::CHANNEL_NAME,
        if preview { "preview" } else { "stable" }
    );
    assert_eq!(
        channel::APP_NAME,
        if preview {
            "Daydream Hotel Preview"
        } else {
            "Daydream Hotel"
        }
    );
    assert_eq!(
        channel::APP_IDENTIFIER,
        if preview {
            "org.daydream.hotel.preview"
        } else {
            "org.daydream.hotel"
        }
    );
    assert_eq!(
        channel::AUTH_WINDOW_TITLE,
        if preview {
            "Daydream Hotel Preview · 成员登录"
        } else {
            "Daydream Hotel · 成员登录"
        }
    );
    assert_eq!(
        channel::REPO_WINDOW_TITLE,
        if preview {
            "Daydream Hotel Preview · 代码仓库"
        } else {
            "Daydream Hotel · 代码仓库"
        }
    );
    assert_eq!(
        channel::APP_VERSION,
        if preview {
            "1.4.0-preview.1"
        } else {
            env!("CARGO_PKG_VERSION")
        }
    );
    let (h, _) = fixture();
    let snapshot = h.lock().snapshot();
    assert_eq!(snapshot["channel"], channel::CHANNEL_NAME);
    assert_eq!(snapshot["appVersion"], channel::APP_VERSION);
    assert!(snapshot.get("migrationWarnings").is_none());
}

#[tokio::test]
async fn generation_table_and_origins() {
    let (h, os) = fixture();
    let mut cases = vec![
        ("saveInstanceProfile", json!([7, profile()])),
        ("probeInstance", json!([7, {"entryUrl":"https://app.example.test"}])),
        ("updateCatalogTrustPins", json!([7, "one", []])),
        ("pickDirectory", json!([7])),
        ("pickDirectory", json!([7, "C:\\work"])),
        ("cancelRepoOperation", json!([7, "task-1"])),
        ("cloneExistingMiniAppRepo", json!([7, "42", "C:\\work", "task-2"])),
        ("switchInstance", json!(["one", 7])),
        ("startOidcLogin", json!(["one", 7])),
        ("logout", json!([7])),
        ("apiRequest", json!([{"expectedGeneration":7}])),
        ("openChatSocket", json!([7, null])),
        ("sendChatSocket", json!(["s", 7, "{}"])),
        ("closeChatSocket", json!(["s", 7])),
        ("subscribeHostEvents", json!([7])),
        ("unsubscribeHostEvents", json!(["u", 7])),
        ("createAndCloneMiniAppRepo", json!([7, "app", ""])),
        ("createAndCloneMiniAppRepo", json!([7, "app", "", "task-3"])),
        ("enableLoopbackGitRelay", json!([7, "42", "read"])),
        ("openIsolatedRepoWindow", json!([7])),
        ("generateZeroSecretAiPrompt", json!([7, "wasi-worker"])),
        ("listPendingQuarantinedShares", json!([7])),
        ("inspectQuarantinedShare", json!(["q", 7])),
        (
            "claimQuarantinedShareBytes",
            json!(["q", "one", "member", 7]),
        ),
        ("discardQuarantinedShare", json!(["q", 7])),
    ];
    let good = main_frame();
    let bootstrap = message(&h, "getConnectionSnapshot", json!([]));
    cases.push(("getConnectionSnapshot", json!([])));
    for (name, args) in &cases {
        let mut m = message(&h, name, args.clone());
        for bad in [
            Frame {
                main: false,
                ..main_frame()
            },
            Frame {
                host: false,
                ..main_frame()
            },
            Frame {
                source: "https://git.example.test".into(),
                ..main_frame()
            },
            Frame {
                source: format!("{}?x", good.source),
                ..main_frame()
            },
        ] {
            assert!(h.lock().admit(&bad, &m).is_err(), "{name}");
        }
        assert_eq!(h.lock().admit(&good, &m), Ok(7), "{name}");
        m.cap_token = None;
        assert!(h.lock().admit(&good, &m).is_err(), "{name}");
    }
    for removed in [
        ("saveInstanceProfile", json!([7])),
        ("probeInstance", json!([7])),
        ("updateCatalogTrustPins", json!([7, "one"])),
        ("pickDirectory", json!([])),
        ("cancelRepoOperation", json!([7])),
        ("cloneExistingMiniAppRepo", json!([7, "42", "C:\\work"])),
        ("createAndCloneMiniAppRepo", json!([7, "app", "", "task", "extra"])),
    ] {
        let m = message(&h, removed.0, removed.1);
        assert!(h.lock().admit(&good, &m).is_err(), "{}", removed.0);
    }
    *os.picked.lock().unwrap() = Some("/tmp/picked".into());
    let picked = h
        .execute(7, &message(&h, "pickDirectory", json!([7])))
        .await
        .unwrap();
    assert_eq!(picked.0, 7);
    assert_eq!(picked.1, "/tmp/picked");
    let cancel = h
        .execute(7, &message(&h, "cancelRepoOperation", json!([7, "missing"])))
        .await
        .unwrap();
    assert_eq!(cancel, (7, Value::Null));
    let sub = h
        .execute(7, &message(&h, "subscribeHostEvents", json!([7])))
        .await
        .unwrap()
        .1;
    let snap = h.lock().invalidate(&*os, "logged_in");
    assert_eq!(snap["connectionGeneration"], 8);
    assert!(h.at(8).is_ok());
    let old = message(
        &h,
        "unsubscribeHostEvents",
        json!([sub["subscriptionId"], 7]),
    );
    assert!(h.execute(7, &old).await.is_err());
    assert_eq!(os.events.lock().unwrap()[0]["event"]["reason"], "logged_in");
    assert_eq!(os.events.lock().unwrap().len(), 1);
    for (name, args) in &cases[..cases.len() - 1] {
        let m = message(&h, name, args.clone());
        assert_eq!(h.lock().admit(&good, &m), Err(CHANGED), "{name}");
    }
    assert_eq!(h.execute(7, &bootstrap).await.unwrap().0, 8);
    assert_eq!(
        h.update(8, profile(), "switched").unwrap()["connectionGeneration"],
        9
    );
    assert_eq!(h.lock().check(8), Err(CHANGED));
    assert!(h.update(7, profile(), "switched").is_err());
    assert_eq!(h.lock().generation, 9);
    assert!(!snap.to_string().contains("test-canary"));
}
#[tokio::test]
async fn dispatch_commits_and_isolates() {
    let (h, os) = fixture();
    let cap = h.lock().cap.clone();
    let request = |name: &str, args: Value| {
        json!({"id":"a","method":name,"args":args,"capToken":cap}).to_string()
    };
    for (name, args, expected) in [
        ("saveInstanceProfile", json!([7, profile()]), 8),
        ("switchInstance", json!(["one", 8]), 9),
    ] {
        h.clone().dispatch(main_frame(), request(name, args)).await;
        let p = os.events.lock().unwrap().pop().unwrap();
        assert_eq!(p["result"]["connectionGeneration"], expected, "{name}");
    }
    h.clone().dispatch(main_frame(), request("logout", json!([7]))).await;
    let p = os.events.lock().unwrap().pop().unwrap();
    assert_eq!(p["error"], CHANGED);
    let m = message(&h, "startOidcLogin", json!(["one", 9]));
    assert_eq!(h.execute(9, &m).await, Err(STORE));
    h.lock()
        .profiles
        .entries
        .get_mut("one")
        .unwrap()
        .has_custom_headers
        .auth = true;
    assert_eq!(h.execute(9, &m).await, Err(STORE));
}
#[test]
fn topology_headers_and_paths() {
    let p = profile();
    p.validate().unwrap();
    let mut empty_catalog = p.clone();
    empty_catalog.catalog_root_public_keys.clear();
    empty_catalog.validate().unwrap();
    let mut bad_pin = p.clone();
    bad_pin.catalog_root_public_keys[0].sha256_fingerprint =
        bad_pin.catalog_root_public_keys[0].sha256_fingerprint.to_uppercase();
    assert!(bad_pin.validate().is_err());
    let mut bad_pin_len = p.clone();
    bad_pin_len.catalog_root_public_keys[0].public_key_base64 = STANDARD.encode([1u8; 31]);
    assert!(bad_pin_len.validate().is_err());
    let mut same_https = p.clone();
    same_https.services.platform_origin = "https://git.example.test:9443".into();
    same_https.validate().unwrap();
    let mut same_http = p.clone();
    same_http.services.platform_origin = "http://svc.example.test:8081".into();
    same_http.services.auth_origin = "http://svc.example.test:8082".into();
    same_http.services.git_origin = "http://svc.example.test:8083".into();
    same_http.oidc_issuer_url = "http://svc.example.test:8082/auth/v1/".into();
    same_http.validate().unwrap();
    let mut prefixed = p.clone();
    prefixed.services.platform_origin = "https://app.example.test/".into();
    prefixed.services.git_origin = "https://git.example.test/base".into();
    prefixed.validate().unwrap();
    let mut cross_origin = p.clone();
    cross_origin.services.auth_origin = "http://svc.example.test:8082/auth".into();
    cross_origin.oidc_issuer_url = "https://id.example.test/auth/v1/".into();
    cross_origin.validate().unwrap();
    for v in [
        "https://git.example.test.",
        "https://127.1",
        "https://[::1]",
        "https://localhost",
    ] {
        let mut good = p.clone();
        good.services.platform_origin = v.into();
        good.validate().unwrap();
    }
    for v in [
        "https://user@app.example.test",
        "ftp://app.example.test",
        "file:///etc/app",
    ] {
        let mut bad = p.clone();
        bad.services.platform_origin = v.into();
        assert!(bad.validate().is_err(), "{v}");
    }
    let mut no_slash = p.clone();
    no_slash.oidc_issuer_url.pop();
    no_slash.validate().unwrap();
    let send = |path: &str, k: &str| {
        parse::<transport::Request>(
            json!({"method":"GET","expectedGeneration":7,"path":path,"headers":{(k):"x"}}),
        )
        .unwrap()
        .validate(&p.services.platform_origin)
    };
    for k in [
        "Cookie",
        "Authorization",
        "Origin",
        "Referer",
        "Sec-Fetch-Mode",
        "Host",
        "Proxy-Authorization",
        "x-Daydream-Client",
        "Transfer-Encoding",
        "X-HTTP-Method-Override",
    ] {
        assert_eq!(send("/api/v1/auth/me", k), Err(transport::REQUEST_FORBIDDEN));
        assert!(transport::valid_custom_headers(&[CustomHeader {
            name: k.into(),
            value: "x".into()
        }])
        .is_err());
    }
    for path in [
        "/api/v1/auth/native/session",
        "/api/v1/forgejo/repos/42/git-credentials",
        "/api/v1/forgejo/git-credentials/read",
        "/api/v1/%61uth/native/session",
        "/api/v1/foo/../auth/native/session",
        "//other",
        "/api/v1/a\\b",
    ] {
        assert_eq!(send(path, "accept"), Err(transport::REQUEST_FORBIDDEN));
    }
    assert!(send("/api/v1/auth/me", "accept").is_ok());
    let mut custom = p.clone();
    custom.custom_headers.platform = vec![CustomHeader {
        name: "X-Gateway-Route".into(),
        value: "platform".into(),
    }];
    custom.custom_headers.auth = vec![CustomHeader {
        name: "CF-Access-Client-Id".into(),
        value: "client".into(),
    }];
    custom.validate().unwrap();
    let mut invalid_custom = custom.clone();
    invalid_custom.custom_headers.git = vec![CustomHeader {
        name: "X-Forwarded-Host".into(),
        value: "evil".into(),
    }];
    assert!(invalid_custom.validate().is_err());
    for k in ["new-miniapp", "wasi-worker"] {
        let text = git::prompt(k).unwrap().to_string();
        assert!(!text.contains("test-canary") && !text.contains("example.test"));
    }
}
#[test]
fn oidc_endpoints_route_to_fixed_auth_entry() {
    let issuer = Url::parse("https://id.example.test/auth/v1/").unwrap();
    let entry = "https://edge.example.test:9443";
    let discovery = json!({
        "authorization_endpoint": "https://id.example.test/auth/v1/authorize",
        "token_endpoint": "https://id.example.test/auth/v1/token",
        "jwks_uri": "https://id.example.test/auth/v1/keys"
    });
    for (key, suffix) in [
        ("authorization_endpoint", "authorize"),
        ("token_endpoint", "token"),
        ("jwks_uri", "keys"),
    ] {
        let (declared, actual) =
            oidc::resolve_endpoint(&discovery, key, &issuer, entry).unwrap();
        assert_eq!(
            declared.as_str(),
            format!("https://id.example.test/auth/v1/{suffix}")
        );
        assert_eq!(
            actual.as_str(),
            format!("https://edge.example.test:9443/auth/v1/{suffix}")
        );
    }
    let local_entry = json!({
        "token_endpoint": "https://edge.example.test:9443/auth/v1/token"
    });
    let (_, actual) =
        oidc::resolve_endpoint(&local_entry, "token_endpoint", &issuer, entry).unwrap();
    assert_eq!(actual.as_str(), "https://edge.example.test:9443/auth/v1/token");
    for bad in [
        json!({"token_endpoint":"https://evil.example.test/auth/v1/token"}),
        json!({"token_endpoint":"https://id.example.test/other/token"}),
        json!({"token_endpoint":"https://id.example.test/auth/v1/token?x=1"}),
        json!({"token_endpoint":"https://id.example.test/auth/v1/token#x"}),
        json!({"token_endpoint":"https://user@id.example.test/auth/v1/token"}),
        json!({"token_endpoint":"https://id.example.test/auth/v1/%74oken"}),
        json!({"token_endpoint":"https://id.example.test/auth/v1/../token"}),
        json!({}),
    ] {
        assert!(oidc::resolve_endpoint(&bad, "token_endpoint", &issuer, entry).is_err());
    }
}
#[tokio::test]
async fn shares_one_shot_replay_and_boundaries() {
    let (h, os) = fixture();
    let id = h
        .quarantine(7, "image/png", vec![1; 10 * 1024 * 1024])
        .unwrap();
    assert!(h
        .quarantine(7, "image/png", vec![1; 10 * 1024 * 1024 + 1])
        .is_err());
    let claim = |user: &str| {
        message(
            &h,
            "claimQuarantinedShareBytes",
            json!([id, "one", user, 7]),
        )
    };

    assert_eq!(
        h.execute(7, &claim("member")).await.unwrap().1["ticket"]["byteLength"],
        10485760
    );
    assert!(h.execute(7, &claim("member")).await.is_err());
    assert!(h.lock().shares.is_empty());
    assert!(h.lock().queue.is_empty());
    for _ in 0..8 {
        h.quarantine(7, "image/webp", vec![1]).unwrap();
    }
    assert!(h.quarantine(7, "image/webp", vec![1]).is_err());
    {
        let mut s = h.lock();
        s.invalidate(&*os, "revoked");
        assert!(s.queue.is_empty() && s.shares.is_empty());
    }
    assert!(h.quarantine(7, "image/png", vec![1]).is_err());
    assert_eq!(std::fs::read_dir(os.path()).unwrap().count(), 1);
}
#[tokio::test]
async fn socket_overflow_and_old_events() {
    let (h, os) = fixture();
    let mut s = h.lock();
    s.emit(&*os, json!({"generation":6,"socketId":"x"}));
    assert!(s.queue.is_empty());
    for _ in 0..257 {
        s.emit(
            &*os,
            json!({"generation":7,"socketId":"x","payloadJson":"{}"}),
        )
    }
    assert_eq!(s.queue.len(), 1);
    assert_eq!(s.queue[0]["code"], 1009);
    s.invalidate(&*os, "revoked");
    assert!(s.queue.is_empty());
}
#[tokio::test]
async fn seven_step_proofs_and_revocation() {
    let (h, os) = fixture();
    let p = profile();
    let (a, ua) = oidc::listen().await.unwrap();
    let (b, ub) = oidc::listen().await.unwrap();
    assert_ne!(ua, ub);
    drop((a, b));
    let tx = oidc::Transaction::new("one".into(), 7, ua.clone()).unwrap();
    let mut s = h.lock();
    s.tx = Some(tx.clone());
    assert!(tx.consume(&mut s, &format!("{ub}?state=x&code=y")).is_err());
    assert!(s.tx.is_none());
    let key = SigningKey::from_bytes(&[7; 32]);
    let keys = json!({"keys":[{"kty":"OKP","kid":"one","crv":"Ed25519","x":B64.encode(key.verifying_key().to_bytes())}]});
    let sign = |payload: Value| {
        let msg = format!(
            "{}.{}",
            B64.encode(br#"{"alg":"EdDSA","kid":"one"}"#),
            B64.encode(payload.to_string())
        );
        format!(
            "{}.{}",
            msg,
            B64.encode(key.sign(msg.as_bytes()).to_bytes())
        )
    };
    let issuer = &p.oidc_issuer_url;
    let issue = |nonce: &str, iat: i64| {
        let mut claims = json!({"sub":"member","iss":issuer,"aud":"daydream-native","iat":iat,"exp":now()+200,"nonce":nonce});
        let access = sign(claims.clone());
        claims["at_hash"] = json!(B64.encode(&Sha512::digest(&access)[..32]));
        (sign(claims), access)
    };
    let boundary = now();
    let a = issue("a", boundary - 1);
    let b = issue("b", boundary);
    let future = sign(json!({
        "iss":issuer, "sub":"member", "aud":"daydream-native", "iat":boundary,
        "exp":boundary+120, "nbf":boundary+60, "nonce":"a"
    }));
    assert_eq!(
        oidc::verify(&future, &a.1, &keys, issuer, "a"),
        Err("LOGIN_CLOCK_SKEW")
    );
    oidc::verify(&a.0, &a.1, &keys, issuer, "a").unwrap();
    assert!(oidc::verify(&a.0, &b.1, &keys, issuer, "a").is_err());
    assert!(oidc::verify(&a.0, &a.1, &keys, issuer.trim_end_matches('/'), "a").is_err());
    assert!(oidc::verify(&a.0, &a.1, &keys, issuer, "b").is_err());
    let mut consumed = std::collections::HashSet::new();
    let digest = Sha256::digest(&a.0);
    assert!(consumed.insert(digest));
    assert!(!consumed.insert(digest));
    assert_eq!(s.session.as_ref().unwrap().epoch, "0");
    let repo:git::Repo=parse(json!({"immutableRepoId":"42","owner":"alice","repoName":"hello-app","defaultBranch":"main","cloneUrlHttps":"https://git.example.test/alice/hello-app.git"})).unwrap();
    repo.validate(&p, "hello-app").unwrap();
    s.repos.insert("42".into(), repo);
    let valid = packet("refs/heads/feat/init");
    git::refs(&valid, "refs/heads/feat/").unwrap();
    assert!(git::refs(&packet("refs/heads/main"), "refs/heads/feat/").is_err());
    s.session = None;
    s.invalidate(&*os, "revoked");
    assert!(s.repos.is_empty() && s.session.is_none() && s.check(7).is_err());
    let fresh = |pair: &(String, String), nonce: &str, active: bool| {
        oidc::verify(&pair.0, &pair.1, &keys, issuer, nonce).unwrap();
        let payload: Value =
            serde_json::from_slice(&B64.decode(pair.0.split('.').nth(1).unwrap()).unwrap())
                .unwrap();
        active && payload["iat"].as_i64().unwrap() > boundary
    };
    assert!(!fresh(&b, "b", true));
    let c = issue("c", boundary + 1);
    assert!(!fresh(&c, "c", false));
    assert!(fresh(&c, "c", true));
}
fn packet(name: &str) -> Vec<u8> {
    let line = format!(
        "{} {} {name}\0report-status\n",
        "0".repeat(40),
        "1".repeat(40)
    );
    format!("{:04x}{line}0000", 4 + line.len()).into_bytes()
}
fn packet_with(old: &str, new: &str, name: &str) -> Vec<u8> {
    let line = format!("{old} {new} {name}\0report-status\n");
    format!("{:04x}{line}0000", 4 + line.len()).into_bytes()
}
fn packets(commands: &[(&str, &str, &str)]) -> Vec<u8> {
    let mut body = String::new();
    for (old, new, name) in commands {
        let line = format!("{old} {new} {name}\n");
        body.push_str(&format!("{:04x}{line}", 4 + line.len()));
    }
    body.push_str("0000");
    body.into_bytes()
}
#[test]
fn refs_main_scope_and_deletion_protection() {
    let zero = "0".repeat(40);
    let one = "1".repeat(40);
    let two = "2".repeat(40);
    git::refs(
        &packet_with(&zero, &one, "refs/heads/main"),
        "refs/heads/main",
    )
    .unwrap();
    git::refs(
        &packet_with(&one, &two, "refs/heads/main"),
        "refs/heads/main",
    )
    .unwrap();
    assert!(git::refs(
        &packet_with(&one, &two, "refs/heads/main-evil"),
        "refs/heads/main"
    )
    .is_err());
    assert!(git::refs(
        &packet_with(&one, &zero, "refs/heads/main"),
        "refs/heads/main"
    )
    .is_err());
    assert!(git::refs(
        &packet_with(&one, &two, "refs/heads/feat/x"),
        "refs/heads/main"
    )
    .is_err());
}
#[test]
fn refs_enforces_strict_semver_release_tags() {
    let zero = "0".repeat(40);
    let one = "1".repeat(40);
    let two = "2".repeat(40);
    for name in [
        "refs/tags/v1.0.0",
        "refs/tags/v1.2.3-rc.1",
        "refs/tags/v0.0.1-alpha.0",
    ] {
        git::refs(&packet_with(&zero, &one, name), "refs/tags/v").unwrap();
    }
    assert!(git::refs(
        &packet_with(&one, &two, "refs/tags/v1.0.0"),
        "refs/tags/v"
    )
    .is_err());
    assert!(git::refs(
        &packet_with(&one, &zero, "refs/tags/v1.0.0"),
        "refs/tags/v"
    )
    .is_err());
    assert!(git::refs(
        &packet_with(&zero, &zero, "refs/tags/v1.0.0"),
        "refs/tags/v"
    )
    .is_err());
    for name in [
        "refs/tags/v01.0.0",
        "refs/tags/v1.0.0-.foo",
        "refs/tags/v1.0.0-foo.",
        "refs/tags/v1.0.0-01",
        "refs/tags/vbad",
        "refs/tags/v1.0",
        "refs/tags/v1.0.0+build",
    ] {
        assert!(
            git::refs(&packet_with(&zero, &one, name), "refs/tags/v").is_err(),
            "{name}"
        );
    }
    assert!(git::refs(
        &packet_with(&zero, &one, "refs/tags/v1.0.0"),
        "refs/heads/feat/"
    )
    .is_err());
    assert!(git::refs(
        &packet_with(&one, &two, "refs/heads/main"),
        "refs/tags/v"
    )
    .is_err());
}
#[test]
fn refs_reject_duplicates_mixed_oids_and_unsafe_segments() {
    let zero40 = "0".repeat(40);
    let zero64 = "0".repeat(64);
    let one40 = "1".repeat(40);
    let one64 = "1".repeat(64);
    let two40 = "2".repeat(40);
    let duplicate = packets(&[
        (zero40.as_str(), one40.as_str(), "refs/heads/feat/a"),
        (zero40.as_str(), two40.as_str(), "refs/heads/feat/a"),
    ]);
    assert!(git::refs(&duplicate, "refs/heads/feat/").is_err());
    let mixed = packets(&[(zero40.as_str(), one64.as_str(), "refs/heads/feat/a")]);
    assert!(git::refs(&mixed, "refs/heads/feat/").is_err());
    let multi = packets(&[
        (zero40.as_str(), one40.as_str(), "refs/heads/feat/a"),
        (zero40.as_str(), two40.as_str(), "refs/heads/feat/b"),
    ]);
    git::refs(&multi, "refs/heads/feat/").unwrap();
    git::refs(
        &packet_with(&zero64, &one64, "refs/heads/feat/a"),
        "refs/heads/feat/",
    )
    .unwrap();
    for name in [
        "refs/heads/feat/.hidden",
        "refs/heads/feat/foo.",
        "refs/heads/feat/foo.lock",
        "refs/heads/feat/a..b",
        "refs/heads/feat//a",
    ] {
        assert!(
            git::refs(&packet_with(&zero40, &one40, name), "refs/heads/feat/").is_err(),
            "{name}"
        );
    }
    assert!(git::refs(
        &packet_with(&zero40, &one40, "refs/heads/feat/a"),
        "refs/heads/"
    )
    .is_err());
    assert!(git::refs(
        &packet_with(&zero40, &one40, "refs/heads/feat/a"),
        "refs/tags/"
    )
    .is_err());
}
#[tokio::test]
async fn relay_requires_exact_write_scope() {
    let (h, _os) = fixture();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let repo: git::Repo = parse(json!({
        "immutableRepoId": "42",
        "owner": "alice",
        "repoName": "hello-app",
        "defaultBranch": "main",
        "cloneUrlHttps": "https://git.example.test/alice/hello-app.git"
    }))
    .unwrap();
    {
        let mut s = h.lock();
        s.profiles
            .entries
            .get_mut("one")
            .unwrap()
            .services
            .platform_origin = format!("http://127.0.0.1:{port}");
        s.repos.insert("42".into(), repo);
    }
    for broad in ["refs/heads/", "refs/tags/"] {
        assert_eq!(h.relay(7, "42", "write", Some(broad)).await, Err(DENY));
    }
    let server = std::thread::spawn(move || {
        for (expected, credential) in [
            ("refs/heads/main", "cred-main"),
            ("refs/tags/v", "cred-tags"),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let req = read_test_request(&mut stream);
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/v1/forgejo/repos/42/git-credentials");
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["allowedRefPrefix"], expected);
            let response = json!({
                "ok": true,
                "data": {
                    "credentialId": credential,
                    "instanceId": "one",
                    "immutableRepoId": "42",
                    "gitSmartHttpOrigin": "https://git.example.test",
                    "mode": "write",
                    "allowedRefPrefix": expected,
                    "boundUserEpoch": "0",
                    "httpBasicUsername": "member",
                    "ephemeralSecret": "synthetic-git",
                    "expiresAt": iso(now() + 300).unwrap()
                }
            })
            .to_string();
            write_test_response(&mut stream, "200 OK", "application/json", &[], &response);
        }
    });
    for prefix in ["refs/heads/main", "refs/tags/v"] {
        let result = h.relay(7, "42", "write", Some(prefix)).await.unwrap();
        assert!(result["loopbackUrl"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:"));
        let lease = {
            let mut s = h.lock();
            s.relay.take().unwrap()
        };
        lease.stop();
        tokio::time::timeout(Duration::from_secs(5), async {
            while h.lock().relay.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
    server.join().unwrap();
}
#[tokio::test]
async fn loopback_rejects_browser_wrong_repo_and_branch() {
    let l = git::exclusive().unwrap();
    let addr = l.local_addr().unwrap();
    assert!(std::net::TcpListener::bind(addr).is_err());
    for (hdr, path, branch, ok) in [
        ("", "42", "feat/init", true),
        ("Origin: null\r\n", "42", "feat/init", false),
        ("Sec-Fetch-Mode: cors\r\n", "42", "feat/init", false),
        ("", "43", "feat/init", false),
        ("", "42", "main", false),
        ("", "42", "feat/../main", false),
    ] {
        let body = packet(&format!("refs/heads/{branch}"));
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s = l.accept().await.unwrap().0;
        let raw=format!("POST /once/{path}.git/git-receive-pack HTTP/1.1\r\nHost: {addr}\r\n{hdr}Content-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",body.len());
        use tokio::io::AsyncWriteExt;
        c.write_all(raw.as_bytes()).await.unwrap();
        c.write_all(&body).await.unwrap();
        assert_eq!(
            git::incoming(
                &mut s,
                &addr.to_string(),
                "/once/42.git",
                Some("refs/heads/feat/")
            )
            .await
            .is_ok(),
            ok
        );
    }
}
#[test]
fn in_process_checkout_has_no_credentials() {
    let (h, os) = fixture();
    let dir = os.path().join("origin");
    std::fs::create_dir(&dir).unwrap();
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap()
            .status
            .success())
    };
    git(&["init", "--object-format=sha1", "-b", "main"]);
    std::fs::write(dir.join("readme"), "ok").unwrap();
    git(&["add", "readme"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "-m",
        "initial",
    ]);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/test.git", l.local_addr().unwrap());
    // A fixture implements only the server half of the Git Smart HTTP protocol.
    let server = std::thread::spawn(move || {
        for adv in [true, false] {
            let (mut c, _) = l.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut headers = vec![];
            while !headers.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                c.read_exact(&mut b).unwrap();
                headers.push(b[0]);
            }
            let headers = String::from_utf8(headers).unwrap().to_lowercase();
            assert!(headers.contains("authorization: basic test-canary"));
            let mut cmd = Command::new("git");
            cmd.args(["upload-pack", "--stateless-rpc"]);
            if adv {
                cmd.arg("--advertise-refs");
            }
            let mut child = cmd
                .arg(&dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            if !adv {
                let size = headers
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut b = vec![0; size];
                c.read_exact(&mut b).unwrap();
                child.stdin.take().unwrap().write_all(&b).unwrap();
            }
            let mut data = if adv {
                b"001e# service=git-upload-pack\n0000".to_vec()
            } else {
                vec![]
            };
            data.extend(child.wait_with_output().unwrap().stdout);
            let kind = if adv { "advertisement" } else { "result" };
            write!(c,"HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-{kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",data.len()).unwrap();
            c.write_all(&data).unwrap();
        }
    });
    let out = os.path().join("clone");
    git::checkout(
        &url,
        &out,
        "main",
        "Basic test-canary".into(),
        (h, 7),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(std::fs::read_to_string(out.join("readme")).unwrap(), "ok");
    assert!(!std::fs::read_to_string(out.join(".git/config"))
        .unwrap()
        .contains("test-canary"));
}

#[cfg(target_os = "linux")]
fn tls_fixture(
    timeout: Duration,
) -> (
    Arc<Host>,
    Arc<Harness>,
    Profile,
    Arc<rustls::ServerConfig>,
    std::net::TcpListener,
) {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

    let (_, os) = fixture();
    let base = os.path();
    let output = Command::new("openssl")
        .current_dir(&base)
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-x509",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=app.example.test",
            "-addext",
            "subjectAltName=DNS:app.example.test,DNS:git.example.test,DNS:auth.example.test",
            "-addext",
            "basicConstraints=CA:FALSE",
            "-keyout",
            "test.pem",
            "-outform",
            "der",
            "-out",
            "test.der",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let der = Command::new("openssl")
        .current_dir(&base)
        .args([
            "pkcs8", "-topk8", "-nocrypt", "-in", "test.pem", "-outform", "der",
        ])
        .output()
        .unwrap();
    let cert = std::fs::read(base.join("test.der")).unwrap();
    #[allow(deprecated)]
    let config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.clone())],
                PrivatePkcs8KeyDer::from(der.stdout).into(),
            )
            .unwrap(),
    );
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let client = || {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .resolve("app.example.test", addr)
            .resolve("git.example.test", addr)
            .resolve("auth.example.test", addr)
            .build()
            .unwrap()
    };
    let mut h = Host::new(os.clone()).unwrap();
    let net = &mut Arc::get_mut(&mut h).unwrap().net;
    net.platform = client();
    net.git = client();
    net.auth = client();
    let mut p = profile();
    p.services.platform_origin = format!("https://app.example.test:{}", addr.port());
    p.services.git_origin = format!("https://git.example.test:{}", addr.port());

    p.services.auth_origin = format!("https://auth.example.test:{}", addr.port());
    p.oidc_issuer_url = format!("{}/auth/v1/", p.services.auth_origin);
    (h, os, p, config, l)
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn tls_gateway_credentials_revoke_and_proxy() {
    let (h, os, p, config, l) = tls_fixture(Duration::from_secs(8));
    let origin = p.services.git_origin.clone();
    let issuer = p.oidc_issuer_url.clone();
    let issuer_origin = Url::parse(&issuer).unwrap().origin().ascii_serialization();
    let session_key = p.key("session");
    let mut launch_rx = login_channel(&os);
    h.update(1, p, "switched").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.subscriptions.push("first".into());
    }
    let server_issuer = issuer.clone();
    let server = std::thread::spawn(move || {
        let issuer = server_issuer;
        let public_origin = Url::parse(&issuer).unwrap().origin().ascii_serialization();
        let key = SigningKey::from_bytes(&[11; 32]);
        let sign = |payload: Value| {
            let raw = format!(
                "{}.{}",
                B64.encode(br#"{"alg":"EdDSA","kid":"one"}"#),
                B64.encode(payload.to_string())
            );
            format!(
                "{}.{}",
                raw,
                B64.encode(key.sign(raw.as_bytes()).to_bytes())
            )
        };
        let mut pair = Value::Null;
        let mut authorize_query: HashMap<String, String> = HashMap::new();
        for step in [
            "discovery",
            "authorize",
            "asset",
            "login",
            "token",
            "jwks",
            "exchange",
            "me",
            "private",
            "create",
            "read",
            "delete-read",
            "write",
            "advertise",
            "push",
            "delete-write",
            "revoked",
        ] {
            let (socket, _) = l.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(config.clone()).unwrap(),
                socket,
            );
            let mut buf = vec![];
            while !buf.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                tls.read_exact(&mut b).unwrap();
                buf.push(b[0]);
            }
            let raw_head = String::from_utf8(buf).unwrap();
            let head = raw_head.to_lowercase();
            let mut lines = raw_head.split("\r\n");
            let request_line = lines.next().unwrap().to_owned();
            let request_target = request_line.split(' ').nth(1).unwrap().to_owned();
            let mut request_headers: HashMap<String, String> = HashMap::new();
            for line in lines.filter(|line| !line.is_empty()) {
                let (name, value) = line.split_once(':').unwrap();
                request_headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
            }
            let mut body = vec![
                0;
                request_headers
                    .get("content-length")
                    .and_then(|value| value.parse::<usize>().ok())
                    .unwrap_or(0)
            ];
            tls.read_exact(&mut body).unwrap();
            assert!(!head.contains("dh_auth_session"));
            let proxy_step = matches!(step, "authorize" | "asset" | "login");
            if proxy_step {
                assert!(head.contains("host: auth.example.test"));
                assert!(!head.contains("x-daydream-client:"));
                if step == "authorize" {
                    assert!(!request_headers.contains_key("cookie"));
                } else {
                    assert!(request_headers
                        .get("cookie")
                        .is_some_and(|value| value.contains("rauthy_session=tls-upstream")));
                }
                if step == "asset" {
                    assert!(request_headers
                        .get("referer")
                        .is_some_and(|value| value.starts_with(public_origin.as_str())));
                }
                if step == "login" {
                    assert_eq!(
                        request_headers.get("origin").map(String::as_str),
                        Some(public_origin.as_str())
                    );
                    assert!(request_headers
                        .get("content-type")
                        .is_some_and(|value| value.starts_with("application/x-www-form-urlencoded")));
                    assert!(request_headers
                        .get("referer")
                        .is_some_and(|value| value.starts_with(public_origin.as_str())));
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(&body).into_owned().collect();
                    assert_eq!(form.get("csrf").map(String::as_str), Some("tls-csrf"));
                    assert_eq!(form.get("email").map(String::as_str), Some("member"));
                }
            } else {
                assert!(
                    !head.contains("cookie:")
                        && !head.contains("origin:")
                        && !head.contains("referer:")
                        && !head.contains("sec-fetch-")
                );
                if matches!(step, "discovery" | "token" | "jwks") {
                    assert!(head.contains("host: auth.example.test"));
                    assert!(
                        !head.contains("authorization:") && !head.contains("x-daydream-client:")
                    );
                } else if step == "exchange" {
                    assert!(head.starts_with("post /api/v1/auth/native/session "));
                    assert!(
                        head.contains("host: app.example.test")
                            && head.contains("x-daydream-client: native-rust/2")
                    );
                    assert!(!head.contains("authorization:"));
                } else if matches!(step, "advertise" | "push") {
                    assert!(
                        !head.contains("synthetic-session")
                            && head.contains("authorization: basic ")
                            && head.contains("host: git.example.test")
                    );
                } else {
                    assert!(
                        head.contains("authorization: bearer synthetic-session")
                            && head.contains("x-daydream-client: native-rust/2")
                            && head.contains("host: app.example.test")
                    );
                }
            }
            let (status, content_type, extra_headers, response) = match step {
                "discovery" => {
                    assert!(
                        head.starts_with("get /auth/v1/.well-known/openid-configuration ")
                    );
                    (
                        "200 OK",
                        "application/json",
                        Vec::<(String, String)>::new(),
                        json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}authorize"),"token_endpoint":format!("{issuer}token"),"jwks_uri":format!("{issuer}keys")}).to_string(),
                    )
                }
                "authorize" => {
                    assert!(head.starts_with("get /auth/v1/authorize?"));
                    let query_text = request_target.split_once('?').unwrap().1;
                    authorize_query = url::form_urlencoded::parse(query_text.as_bytes())
                        .into_owned()
                        .collect();
                    assert_eq!(authorize_query["client_id"], "daydream-native");
                    assert_eq!(authorize_query["response_type"], "code");
                    assert_eq!(authorize_query["scope"], "openid profile");
                    assert_eq!(authorize_query["code_challenge_method"], "S256");
                    assert!(!authorize_query.contains_key("code_verifier"));
                    let redirect = Url::parse(&authorize_query["redirect_uri"]).unwrap();
                    assert_eq!(redirect.scheme(), "http");
                    assert_eq!(redirect.host_str(), Some("127.0.0.1"));
                    assert_eq!(redirect.path(), "/oauth/callback");
                    assert!(redirect.port().unwrap() >= 1024);
                    let page = format!(
                        "<form method=\"post\" action=\"{issuer}login?next=1\"><input name=\"csrf\" value=\"tls-csrf\"></form><script src=\"{issuer}static/app.js?v=1\"></script>"
                    );
                    (
                        "200 OK",
                        "text/html; charset=utf-8",
                        vec![(
                            "Set-Cookie".into(),
                            "rauthy_session=tls-upstream; Path=/; HttpOnly; Secure; SameSite=Lax"
                                .into(),
                        )],
                        page,
                    )
                }
                "asset" => {
                    assert!(head.starts_with("get /auth/v1/static/app.js?v=1 "));
                    (
                        "200 OK",
                        "application/javascript",
                        Vec::new(),
                        format!("fetch(\"{issuer}authorize?step=2\");"),
                    )
                }
                "login" => {
                    assert!(head.starts_with("post /auth/v1/login?next=1 "));
                    let location = format!(
                        "{}?code=once&state={}",
                        authorize_query["redirect_uri"], authorize_query["state"]
                    );
                    (
                        "302 Found",
                        "text/plain",
                        vec![("Location".into(), location)],
                        String::new(),
                    )
                }
                "token" => {
                    assert!(head.starts_with("post /auth/v1/token "));
                    let params: HashMap<String, String> =
                        url::form_urlencoded::parse(&body).into_owned().collect();
                    assert_eq!(params["grant_type"], "authorization_code");
                    assert_eq!(params["client_id"], "daydream-native");
                    assert_eq!(params["code"], "once");
                    assert_eq!(params["redirect_uri"], authorize_query["redirect_uri"]);
                    assert_eq!(
                        B64.encode(Sha256::digest(params["code_verifier"].as_bytes())),
                        authorize_query["code_challenge"]
                    );
                    let mut claims = json!({"iss":issuer,"iat":now(),"exp":now()+120,"sub":"member","aud":"daydream-native"});
                    // A real issuer can be ahead of the client by a second or two.
                    claims["nbf"] = json!(now() + 2);
                    let access = sign(claims.clone());
                    claims["nonce"] = json!(authorize_query["nonce"]);
                    claims["at_hash"] = json!(B64.encode(&Sha512::digest(&access)[..32]));
                    pair = json!({"id_token":sign(claims),"access_token":access});
                    (
                        "200 OK",
                        "application/json",
                        Vec::new(),
                        pair.to_string(),
                    )
                }
                "jwks" => (
                    "200 OK",
                    "application/json",
                    Vec::new(),
                    json!({"keys":[{"kty":"OKP","kid":"one","crv":"Ed25519","x":B64.encode(key.verifying_key().to_bytes())}]}).to_string(),
                ),
                "exchange" => {
                    let proof: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(
                        proof,
                        json!({"instanceId":"one","idToken":pair["id_token"],"accessToken":pair["access_token"]})
                    );
                    (
                        "200 OK",
                        "application/json",
                        Vec::new(),
                        json!({"ok":true,"data":{"user":{"instanceId":"one","userId":"member","status":"active","authzRevocationEpoch":"0"},"nativeSessionToken":"synthetic-session"}}).to_string(),
                    )
                }
                "me" => (
                    "200 OK",
                    "application/json",
                    Vec::new(),
                    json!({"ok":true,"data":{"userId":"member","authzRevocationEpoch":"0"}}).to_string(),
                ),
                "private" => (
                    "200 OK",
                    "application/json",
                    Vec::new(),
                    json!({"ok":true,"data":{"nativeSessionToken":"synthetic-session"}}).to_string(),
                ),
                "create" => (
                    "200 OK",
                    "application/json",
                    Vec::new(),
                    json!({"immutableRepoId":"42","owner":"alice","repoName":"hello-app","cloneUrlHttps":format!("{origin}/alice/hello-app.git"),"defaultBranch":"main"}).to_string(),
                ),
                "read" | "write" => {
                    assert!(head.starts_with("post /api/v1/forgejo/repos/42/git-credentials "));
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let ttl = if step == "read" { 300 } else { 900 };
                    assert_eq!(v["mode"], step);
                    assert_eq!(v["ttlSeconds"], ttl);
                    (
                        "200 OK",
                        "application/json",
                        Vec::new(),
                        json!({"instanceId":"one","immutableRepoId":"42","gitSmartHttpOrigin":origin,"mode":step,"credentialId":step,"allowedRefPrefix":v["allowedRefPrefix"],"boundUserEpoch":"0","httpBasicUsername":"member","ephemeralSecret":"synthetic-git","expiresAt":iso(now()+ttl).unwrap()}).to_string(),
                    )
                }
                "delete-write" | "delete-read" => {
                    assert!(head.starts_with(&format!(
                        "delete /api/v1/forgejo/git-credentials/{} ",
                        &step[7..]
                    )));
                    (
                        "200 OK",
                        "application/json",
                        Vec::new(),
                        json!({"ok":true}).to_string(),
                    )
                }
                "advertise" => {
                    assert!(head.starts_with(
                        "get /alice/hello-app.git/info/refs?service=git-receive-pack "
                    ));
                    (
                        "200 OK",
                        "application/json",
                        Vec::new(),
                        json!(true).to_string(),
                    )
                }
                "push" => {
                    assert!(head.starts_with("post /alice/hello-app.git/git-receive-pack "));
                    git::refs(&body, "refs/heads/feat/").unwrap();
                    (
                        "200 OK",
                        "application/json",
                        Vec::new(),
                        json!(true).to_string(),
                    )
                }
                _ => (
                    "200 OK",
                    "application/json",
                    Vec::new(),
                    json!({"ok":false}).to_string(),
                ),
            };
            let status = if step == "revoked" {
                "401 Unauthorized"
            } else {
                status
            };
            let extra: String = extra_headers
                .into_iter()
                .map(|(name, value)| format!("{name}: {value}\r\n"))
                .collect();
            write!(
                tls,
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra}Set-Cookie: hidden=synthetic-session\r\nX-Private: synthetic-session\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
            tls.flush().unwrap();
        }
    });
    let login =
        json!({"method":"startOidcLogin","id":"login","capToken":h.lock().cap,"args":["one",7]});
    let host = h.clone();
    let login_task = tokio::spawn(async move {
        host.dispatch(main_frame(), login.to_string()).await;
    });
    let browser_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let entry = tokio::time::timeout(Duration::from_secs(5), launch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let entry_url = Url::parse(&entry).unwrap();
    assert_eq!(entry_url.scheme(), "http");
    assert_eq!(entry_url.host_str(), Some("127.0.0.1"));
    assert_eq!(entry_url.query(), None);
    let proxy_port = entry_url.port().unwrap();
    assert!(proxy_port >= 1024);
    assert!(entry_url.path().trim_start_matches('/').len() >= 32);
    let r = browser_http.get(entry.as_str()).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let set_cookie = r.headers().get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(set_cookie.starts_with("dh_auth_session="));
    assert!(
        set_cookie.contains("Path=/")
            && set_cookie.contains("HttpOnly")
            && set_cookie.contains("SameSite=Lax")
    );
    let local_cookie = set_cookie.split(';').next().unwrap().to_owned();
    let local_origin = format!("http://127.0.0.1:{proxy_port}");
    let authorize_local =
        Url::parse(r.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    assert_eq!(authorize_local.origin().ascii_serialization(), local_origin);
    assert_eq!(authorize_local.path(), "/auth/v1/authorize");
    let query: HashMap<String, String> = authorize_local.query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], "daydream-native");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["scope"], "openid profile");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        query["redirect_uri"],
        format!("{local_origin}/oauth/callback")
    );
    assert!(!query.contains_key("code_verifier"));
    assert!(
        query["state"].len() >= 32
            && query["nonce"].len() >= 32
            && query["code_challenge"].len() >= 32
    );
    let local_authorize = authorize_local.as_str().to_owned();
    let replay = browser_http.get(entry.as_str()).send().await.unwrap();
    assert_eq!(replay.status().as_u16(), 403);
    assert!(replay.headers().get("set-cookie").is_none());
    let r = browser_http
        .get(local_authorize.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r
        .headers()
        .get("content-type")
        .is_some_and(|v| v.to_str().unwrap().starts_with("text/html")));
    assert!(r.headers().get("set-cookie").is_none());
    assert!(r.headers().get("x-private").is_none());
    let html = r.text().await.unwrap();
    assert!(html.contains(&local_origin) && !html.contains(&issuer_origin));
    let attr = |text: &str, name: &str| -> String {
        let marker = format!("{name}=\"");
        let start = text.find(&marker).unwrap() + marker.len();
        let rest = &text[start..];
        rest[..rest.find('"').unwrap()].to_owned()
    };
    let action = attr(&html, "action");
    let script = attr(&html, "src");
    assert!(
        action.starts_with(&local_origin)
            && action.ends_with("/auth/v1/login?next=1")
            && !action.contains(&issuer_origin)
    );
    assert!(script.starts_with(&local_origin) && !script.contains(&issuer_origin));
    let r = browser_http
        .get(script.as_str())
        .header("cookie", &local_cookie)
        .header("referer", &local_authorize)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r
        .headers()
        .get("content-type")
        .is_some_and(|v| v.to_str().unwrap().contains("javascript")));
    assert!(r.headers().get("set-cookie").is_none());
    let js = r.text().await.unwrap();
    assert!(js.contains(&local_origin) && !js.contains(&issuer_origin));
    let r = browser_http
        .post(action.as_str())
        .header("cookie", &local_cookie)
        .header("origin", &local_origin)
        .header("referer", &local_authorize)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("csrf=tls-csrf&email=member&password=test-only")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 302);
    assert!(r.headers().get("set-cookie").is_none());
    let callback =
        Url::parse(r.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    assert_eq!(callback.origin().ascii_serialization(), local_origin);
    assert_eq!(callback.path(), "/oauth/callback");
    let callback_query: HashMap<String, String> = callback.query_pairs().into_owned().collect();
    assert_eq!(callback_query["code"], "once");
    assert_eq!(callback_query["state"], query["state"]);
    let r = browser_http
        .get(callback.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers().get("set-cookie").is_none());
    let complete = r.text().await.unwrap();
    assert!(complete.contains("正在登录"));
    assert!(!complete.contains("登录完成"));
    assert!(
        !complete.contains("once")
            && !complete.contains(&query["state"])
            && !complete.contains("code=")
    );
    let replay = browser_http
        .get(callback.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await;
    assert!(replay.is_err() || replay.unwrap().status().as_u16() >= 400);
    tokio::time::timeout(Duration::from_secs(10), login_task)
        .await
        .unwrap()
        .unwrap();
    {
        let events = os.events.lock().unwrap();
        assert_eq!(
            events.len(),
            2,
            "expected one notification before the login reply"
        );
        assert_eq!(events[0]["event"]["reason"], "logged_in");
        assert_eq!(events[0]["event"]["oldGeneration"], 7);
        assert_eq!(events[0]["event"]["newSnapshot"], events[1]["result"]);
        assert_eq!(events[1]["result"]["connectionGeneration"], 8);
        assert!(!json!(*events).to_string().contains("synthetic-session"));
        assert!(os
            .read(&session_key)
            .unwrap()
            .unwrap()
            .contains("synthetic-session"));
    }
    let req =
        || parse(json!({"expectedGeneration":8,"method":"GET","path":"/api/v1/auth/me"})).unwrap();
    let safe = h.proxy(8, req()).await.unwrap();
    assert_eq!(safe["headers"], json!({"content-type":"application/json"}));
    assert!(h.proxy(8, req()).await.is_err());
    let api = h.api(8).unwrap();
    let repo: git::Repo = parse(
        api.call(
            "POST",
            "/api/v1/forgejo/repos",
            Some(json!({"slug":"hello-app"})),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let (read, _) = h.issue(8, &repo, false, None).await.unwrap();
    read.revoke().await.unwrap();
    {
        let mut s = h.lock();
        s.readers.remove("read");
        s.repos.insert("42".into(), repo);
    }
    let relay = h
        .relay(8, "42", "write", Some("refs/heads/feat/"))
        .await
        .unwrap();
    assert!(os
        .confirms
        .lock()
        .unwrap()
        .iter()
        .any(|message| message.contains("写操作")));
    let url = relay["loopbackUrl"].as_str().unwrap();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let info = format!("{url}/info/refs?service=git-receive-pack");
    assert_eq!(
        http.get(&info)
            .header("sec-fetch-mode", "cors")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(http.get(&info).send().await.unwrap().status(), 200);
    for (branch, status) in [("main", 403), ("feat/valid", 200)] {
        let r = http
            .post(format!("{url}/git-receive-pack"))
            .header("content-type", "application/x-git-receive-pack-request")
            .body(packet(&format!("refs/heads/{branch}")))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status);
    }
    tokio::time::timeout(Duration::from_secs(8), async {
        while h.lock().relay.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(http.get(info).send().await.is_err());
    assert_eq!(h.proxy(8, req()).await, Err("AUTH_REQUIRED"));
    assert_eq!(h.lock().generation, 9);
    assert!(os.read(&session_key).unwrap().is_none());
    assert!(h.lock().session.is_none());
    server.join().unwrap();
}

struct TestRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}
fn read_test_request(stream: &mut std::net::TcpStream) -> TestRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        assert!(buf.len() <= 64 * 1024);
    };
    let head = String::from_utf8(buf[..header_end].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap().to_owned();
    let target = parts.next().unwrap().to_owned();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').unwrap();
        assert!(!headers.contains_key(&name.to_ascii_lowercase()));
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let len = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0);
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(len);
    TestRequest {
        method,
        target,
        headers,
        body,
    }
}
fn write_test_response(
    stream: &mut std::net::TcpStream,
    status: &str,
    content_type: &str,
    extra: &[(String, String)],
    body: &str,
) {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n");
    for (name, value) in extra {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!(
        "Set-Cookie: hidden=plain-upstream\r\nX-Private: plain-upstream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    stream.write_all(out.as_bytes()).unwrap();
    stream.flush().unwrap();
}

#[tokio::test]
async fn http_same_domain_login_isolates_credentials_and_auth_header() {
    let (mut h, os) = fixture();
    let platform_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let auth_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let _git_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let platform_port = platform_l.local_addr().unwrap().port();
    let auth_port = auth_l.local_addr().unwrap().port();
    let git_port = _git_l.local_addr().unwrap().port();
    let resolve_client = |port: u16| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .resolve(
                "svc.example.test",
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            )
            .build()
            .unwrap()
    };
    {
        let net = &mut Arc::get_mut(&mut h).unwrap().net;
        net.platform = resolve_client(platform_port);
        net.auth = resolve_client(auth_port);
        net.git = resolve_client(git_port);
    }
    let mut p = profile();
    p.services.platform_origin = format!("http://svc.example.test:{platform_port}");
    p.services.auth_origin = format!("http://svc.example.test:{auth_port}");
    p.services.git_origin = format!("http://svc.example.test:{git_port}");
    p.oidc_issuer_url = format!("{}/auth/v1/", p.services.auth_origin);
    let issuer = p.oidc_issuer_url.clone();
    let issuer_origin = Url::parse(&issuer).unwrap().origin().ascii_serialization();
    let header_name = "X-Gateway-Route";
    let header_value = "auth";
    let header_key = header_name.to_ascii_lowercase();
    let platform_header_name = "X-Gateway-Key";
    let platform_header_value = "platform-canary";
    let platform_header_key = platform_header_name.to_ascii_lowercase();
    p.custom_headers.platform = vec![CustomHeader {
        name: platform_header_name.into(),
        value: platform_header_value.into(),
    }];
    p.custom_headers.auth = vec![CustomHeader {
        name: header_name.into(),
        value: header_value.into(),
    }];
    let session_key = p.key("session");
    let mut launch_rx = login_channel(&os);
    h.update(7, p, "switched").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = None;
    }
    let auth_issuer = issuer.clone();
    let auth_host = format!("svc.example.test:{auth_port}");
    let auth_header_key = header_key.clone();
    let auth_header_value = header_value.to_owned();
    let auth_platform_header_key = platform_header_key.clone();
    let auth_server = std::thread::spawn(move || {
        let key = SigningKey::from_bytes(&[13; 32]);
        let sign = |payload: Value| {
            let raw = format!(
                "{}.{}",
                B64.encode(br#"{"alg":"EdDSA","kid":"one"}"#),
                B64.encode(payload.to_string())
            );
            format!(
                "{}.{}",
                raw,
                B64.encode(key.sign(raw.as_bytes()).to_bytes())
            )
        };
        let mut auth_query: HashMap<String, String> = HashMap::new();
        let issuer_origin = Url::parse(&auth_issuer).unwrap().origin().ascii_serialization();
        for step in [
            "discovery",
            "authorize",
            "asset",
            "login",
            "token",
            "jwks",
        ] {
            let (mut stream, _) = auth_l.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let req = read_test_request(&mut stream);
            assert_eq!(
                req.headers.get(&auth_header_key).map(String::as_str),
                Some(auth_header_value.as_str())
            );
            assert!(!req.headers.contains_key(&auth_platform_header_key));
            assert_eq!(
                req.headers.get("host").map(String::as_str),
                Some(auth_host.as_str())
            );
            assert!(!req
                .headers
                .get("cookie")
                .is_some_and(|value| value.contains("dh_auth_session")));
            match step {
                "discovery" => {
                    assert_eq!(req.method, "GET");
                    assert_eq!(req.target, "/auth/v1/.well-known/openid-configuration");
                    assert!(!req.headers.contains_key("cookie"));
                    let body = json!({
                        "issuer": auth_issuer,
                        "authorization_endpoint": format!("{auth_issuer}authorize"),
                        "token_endpoint": format!("{auth_issuer}token"),
                        "jwks_uri": format!("{auth_issuer}keys")
                    })
                    .to_string();
                    write_test_response(&mut stream, "200 OK", "application/json", &[], &body);
                }
                "authorize" => {
                    assert_eq!(req.method, "GET");
                    assert!(req.target.starts_with("/auth/v1/authorize?"));
                    assert!(!req.headers.contains_key("cookie"));
                    let query = req.target.split_once('?').unwrap().1;
                    auth_query = url::form_urlencoded::parse(query.as_bytes())
                        .into_owned()
                        .collect();
                    assert_eq!(auth_query["client_id"], "daydream-native");
                    assert_eq!(auth_query["response_type"], "code");
                    assert_eq!(auth_query["scope"], "openid profile");
                    assert_eq!(auth_query["code_challenge_method"], "S256");
                    assert!(!auth_query.contains_key("code_verifier"));
                    assert!(auth_query["state"].len() >= 32);
                    assert!(auth_query["nonce"].len() >= 32);
                    let redirect = Url::parse(&auth_query["redirect_uri"]).unwrap();
                    assert_eq!(redirect.scheme(), "http");
                    assert_eq!(redirect.host_str(), Some("127.0.0.1"));
                    assert_eq!(redirect.path(), "/oauth/callback");
                    assert!(redirect.port().unwrap() >= 1024);
                    let body = format!(
                        "<form method=\"post\" action=\"{auth_issuer}authorize?next=1\"><input type=\"hidden\" name=\"csrf_token\" value=\"plain-csrf\"></form><script src=\"{auth_issuer}static/app.js?v=9\"></script>"
                    );
                    write_test_response(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        &[
                            (
                                "Set-Cookie".into(),
                                "rauthy_session=plain-upstream; Path=/; HttpOnly; SameSite=Lax"
                                    .into(),
                            ),
                            (
                                "Content-Security-Policy".into(),
                                format!(
                                    "default-src 'self' {issuer_origin}; form-action {issuer_origin}"
                                ),
                            ),
                        ],
                        &body,
                    );
                }
                "asset" => {
                    assert_eq!(req.method, "GET");
                    assert_eq!(req.target, "/auth/v1/static/app.js?v=9");
                    assert!(req
                        .headers
                        .get("cookie")
                        .is_some_and(|value| value.contains("rauthy_session=plain-upstream")));
                    assert!(req
                        .headers
                        .get("referer")
                        .is_some_and(|value| value.starts_with(issuer_origin.as_str())));
                    let body = format!("fetch(\"{auth_issuer}authorize?next=1\");");
                    write_test_response(
                        &mut stream,
                        "200 OK",
                        "application/javascript",
                        &[],
                        &body,
                    );
                }
                "login" => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.target, "/auth/v1/authorize?next=1");
                    assert!(req
                        .headers
                        .get("content-type")
                        .is_some_and(|value| value.starts_with("application/x-www-form-urlencoded")));
                    assert_eq!(
                        req.headers.get("origin").map(String::as_str),
                        Some(issuer_origin.as_str())
                    );
                    assert!(req
                        .headers
                        .get("referer")
                        .is_some_and(|value| value.starts_with(issuer_origin.as_str())));
                    assert!(req
                        .headers
                        .get("cookie")
                        .is_some_and(|value| value.contains("rauthy_session=plain-upstream")));
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(&req.body).into_owned().collect();
                    assert_eq!(
                        form.get("csrf_token").map(String::as_str),
                        Some("plain-csrf")
                    );
                    assert_eq!(form.get("email").map(String::as_str), Some("member"));
                    assert_eq!(form.get("password").map(String::as_str), Some("test-only"));
                    let location = format!(
                        "{}?code=once&state={}",
                        auth_query["redirect_uri"], auth_query["state"]
                    );
                    write_test_response(
                        &mut stream,
                        "302 Found",
                        "text/plain",
                        &[("Location".into(), location)],
                        "",
                    );
                }
                "token" => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.target, "/auth/v1/token");
                    assert!(
                        !req.headers.contains_key("cookie")
                            && !req.headers.contains_key("origin")
                            && !req.headers.contains_key("referer")
                    );
                    let params: HashMap<String, String> =
                        url::form_urlencoded::parse(&req.body).into_owned().collect();
                    assert_eq!(params["grant_type"], "authorization_code");
                    assert_eq!(params["client_id"], "daydream-native");
                    assert_eq!(params["code"], "once");
                    assert_eq!(params["redirect_uri"], auth_query["redirect_uri"]);
                    assert_eq!(
                        B64.encode(Sha256::digest(params["code_verifier"].as_bytes())),
                        auth_query["code_challenge"]
                    );
                    let mut claims = json!({"iss":auth_issuer,"iat":now(),"exp":now()+120,"sub":"member","aud":"daydream-native"});
                    let access = sign(claims.clone());
                    claims["nonce"] = json!(auth_query["nonce"]);
                    claims["at_hash"] = json!(B64.encode(&Sha512::digest(&access)[..32]));
                    let pair = json!({"id_token":sign(claims),"access_token":access});
                    write_test_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &[],
                        &pair.to_string(),
                    );
                }
                "jwks" => {
                    assert_eq!(req.method, "GET");
                    assert_eq!(req.target, "/auth/v1/keys");
                    assert!(
                        !req.headers.contains_key("cookie")
                            && !req.headers.contains_key("origin")
                            && !req.headers.contains_key("referer")
                    );
                    let body = json!({"keys":[{"kty":"OKP","kid":"one","crv":"Ed25519","x":B64.encode(key.verifying_key().to_bytes())}]}).to_string();
                    write_test_response(&mut stream, "200 OK", "application/json", &[], &body);
                }
                _ => unreachable!(),
            }
        }
    });
    let platform_host = format!("svc.example.test:{platform_port}");
    let platform_custom_key = platform_header_key.clone();
    let platform_custom_value = platform_header_value.to_owned();
    let platform_auth_key = header_key.clone();
    let platform_server = std::thread::spawn(move || {
        let (mut stream, _) = platform_l.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let req = read_test_request(&mut stream);
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/api/v1/auth/native/session");
        assert_eq!(
            req.headers.get("host").map(String::as_str),
            Some(platform_host.as_str())
        );
        assert_eq!(
            req.headers.get("x-daydream-client").map(String::as_str),
            Some("native-rust/2")
        );
        assert!(!req.headers.contains_key("authorization"));
        assert_eq!(
            req.headers.get(&platform_custom_key).map(String::as_str),
            Some(platform_custom_value.as_str())
        );
        assert!(!req.headers.contains_key(&platform_auth_key));
        assert!(!req.headers.contains_key("cookie"));
        let proof: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(proof["instanceId"], "one");
        assert!(proof["idToken"]
            .as_str()
            .is_some_and(|value| value.matches('.').count() == 2));
        assert!(proof["accessToken"]
            .as_str()
            .is_some_and(|value| value.matches('.').count() == 2));
        let body = json!({"ok":true,"data":{"user":{"instanceId":"one","userId":"member","status":"active","authzRevocationEpoch":"0"},"nativeSessionToken":"plain-native-session"}}).to_string();
        write_test_response(&mut stream, "200 OK", "application/json", &[], &body);
    });
    let host = h.clone();
    let login_task = tokio::spawn(async move { host.login(7, "one").await });
    let browser_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let entry = tokio::time::timeout(Duration::from_secs(5), launch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let entry_url = Url::parse(&entry).unwrap();
    assert_eq!(entry_url.scheme(), "http");
    assert_eq!(entry_url.host_str(), Some("127.0.0.1"));
    assert_eq!(entry_url.query(), None);
    let proxy_port = entry_url.port().unwrap();
    assert!(proxy_port >= 1024);
    assert!(entry_url.path().trim_start_matches('/').len() >= 32);
    let mut raw = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    let bad_host = format!(
        "GET {} HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        entry_url.path()
    );
    tokio::io::AsyncWriteExt::write_all(&mut raw, bad_host.as_bytes())
        .await
        .unwrap();
    let mut raw_reply = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut raw, &mut raw_reply)
        .await
        .unwrap();
    assert!(String::from_utf8(raw_reply)
        .unwrap()
        .starts_with("HTTP/1.1 403 "));
    let r = browser_http.get(entry.as_str()).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let set_cookie = r.headers().get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(set_cookie.starts_with("dh_auth_session="));
    assert!(
        set_cookie.contains("Path=/")
            && set_cookie.contains("HttpOnly")
            && set_cookie.contains("SameSite=Lax")
    );
    let local_cookie = set_cookie.split(';').next().unwrap().to_owned();
    let local_origin = format!("http://127.0.0.1:{proxy_port}");
    let authorize_local =
        Url::parse(r.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    assert_eq!(authorize_local.origin().ascii_serialization(), local_origin);
    assert_eq!(authorize_local.path(), "/auth/v1/authorize");
    let query: HashMap<String, String> = authorize_local.query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], "daydream-native");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["scope"], "openid profile");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        query["redirect_uri"],
        format!("{local_origin}/oauth/callback")
    );
    assert!(!query.contains_key("code_verifier"));
    let local_authorize = authorize_local.as_str().to_owned();
    let replay = browser_http.get(entry.as_str()).send().await.unwrap();
    assert_eq!(replay.status().as_u16(), 403);
    assert!(replay.headers().get("set-cookie").is_none());
    let r = browser_http
        .get(local_authorize.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r
        .headers()
        .get("content-type")
        .is_some_and(|value| value.to_str().unwrap().starts_with("text/html")));
    assert!(r.headers().get("set-cookie").is_none());
    assert!(r.headers().get("x-private").is_none());
    let csp = r
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains(&local_origin) && !csp.contains(&issuer_origin));
    let html = r.text().await.unwrap();
    assert!(html.contains(&local_origin) && !html.contains(&issuer_origin));
    assert!(!html.contains("plain-upstream"));
    let attr = |text: &str, name: &str| -> String {
        let marker = format!("{name}=\"");
        let start = text.find(&marker).unwrap() + marker.len();
        let rest = &text[start..];
        rest[..rest.find('"').unwrap()].to_owned()
    };
    let action = attr(&html, "action");
    let script = attr(&html, "src");
    assert!(action.starts_with(&local_origin) && !action.contains(&issuer_origin));
    assert!(script.starts_with(&local_origin) && !script.contains(&issuer_origin));
    let r = browser_http
        .get(script.as_str())
        .header("cookie", &local_cookie)
        .header("referer", &local_authorize)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r
        .headers()
        .get("content-type")
        .is_some_and(|value| value.to_str().unwrap().contains("javascript")));
    assert!(r.headers().get("set-cookie").is_none());
    let js = r.text().await.unwrap();
    assert!(js.contains(&local_origin) && !js.contains(&issuer_origin));
    let r = browser_http
        .post(action.as_str())
        .header("cookie", &local_cookie)
        .header("origin", &local_origin)
        .header("referer", &local_authorize)
        .header("content-type", "application/x-www-form-urlencoded; charset=UTF-8")
        .body("csrf_token=plain-csrf&email=member&password=test-only")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 302);
    assert!(r.headers().get("set-cookie").is_none());
    let callback =
        Url::parse(r.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    assert_eq!(callback.origin().ascii_serialization(), local_origin);
    assert_eq!(callback.path(), "/oauth/callback");
    let callback_query: HashMap<String, String> = callback.query_pairs().into_owned().collect();
    assert_eq!(callback_query["code"], "once");
    assert_eq!(callback_query["state"], query["state"]);
    let r = browser_http
        .get(callback.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers().get("set-cookie").is_none());
    assert!(r.headers().get("x-private").is_none());
    let complete = r.text().await.unwrap();
    assert!(complete.contains("正在登录"));
    assert!(!complete.contains("登录完成"));
    assert!(
        !complete.contains("once")
            && !complete.contains(&query["state"])
            && !complete.contains("code=")
            && !complete.contains("plain-upstream")
    );
    let snapshot = tokio::time::timeout(Duration::from_secs(10), login_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot["authenticatedUserId"], "member");
    assert_eq!(
        snapshot["profile"]["customHeaders"]["platform"][0]["value"],
        platform_header_value
    );
    assert_eq!(snapshot["profile"]["customHeaders"]["auth"][0]["value"], header_value);
    assert_eq!(snapshot["profile"]["hasCustomHeaders"]["platform"], true);
    assert_eq!(snapshot["profile"]["hasCustomHeaders"]["auth"], true);
    let platform_value_lower = platform_header_value.to_ascii_lowercase();
    assert!(!json!(*os.events.lock().unwrap())
        .to_string()
        .contains("plain-native-session"));
    let stored = os.read(&session_key).unwrap().unwrap();
    let stored_lower = stored.to_ascii_lowercase();
    assert!(
        stored.contains("plain-native-session")
            && !stored_lower.contains(header_key.as_str())
            && !stored_lower.contains(platform_header_key.as_str())
            && !stored_lower.contains(platform_value_lower.as_str())
    );
    let profiles_json = std::fs::read_to_string(os.path().join("profiles.json")).unwrap();
    assert!(profiles_json.contains(platform_header_value) && profiles_json.contains(header_value));
    assert!(!profiles_json.contains("plain-native-session"));
    assert!(h
        .lock()
        .session
        .as_ref()
        .is_some_and(|session| session.token == "plain-native-session"));
    assert!(browser_http
        .get(local_authorize.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await
        .is_err());
    auth_server.join().unwrap();
    platform_server.join().unwrap();
}

#[tokio::test]
async fn switching_instance_stops_login_proxy_and_destroys_session() {
    let (mut h, os) = fixture();
    let auth_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let _platform_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let _git_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let platform_port = _platform_l.local_addr().unwrap().port();
    let auth_port = auth_l.local_addr().unwrap().port();
    let git_port = _git_l.local_addr().unwrap().port();
    let auth_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .resolve(
            "svc.example.test",
            std::net::SocketAddr::from(([127, 0, 0, 1], auth_port)),
        )
        .build()
        .unwrap();
    Arc::get_mut(&mut h).unwrap().net.auth = auth_client;
    let mut p = profile();
    p.services.platform_origin = format!("http://svc.example.test:{platform_port}");
    p.services.auth_origin = format!("http://svc.example.test:{auth_port}");
    p.services.git_origin = format!("http://svc.example.test:{git_port}");
    p.oidc_issuer_url = format!("{}/auth/v1/", p.services.auth_origin);
    let issuer = p.oidc_issuer_url.clone();
    let mut launch_rx = login_channel(&os);
    h.update(7, p.clone(), "switched").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = None;
    }
    let auth_server = std::thread::spawn(move || {
        let expected_host = format!("svc.example.test:{auth_port}");
        for step in ["discovery", "authorize"] {
            let (mut stream, _) = auth_l.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let req = read_test_request(&mut stream);
            assert_eq!(
                req.headers.get("host").map(String::as_str),
                Some(expected_host.as_str())
            );
            if step == "discovery" {
                assert_eq!(req.target, "/auth/v1/.well-known/openid-configuration");
                let body = json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}authorize"),
                    "token_endpoint": format!("{issuer}token"),
                    "jwks_uri": format!("{issuer}keys")
                })
                .to_string();
                write_test_response(&mut stream, "200 OK", "application/json", &[], &body);
            } else {
                assert!(req.target.starts_with("/auth/v1/authorize?"));
                let body = "<form method=\"post\" action=\"/auth/v1/authorize\"><input name=\"csrf\" value=\"cancel\"></form>";
                write_test_response(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    &[],
                    body,
                );
            }
        }
    });
    let host = h.clone();
    let login_task = tokio::spawn(async move { host.login(7, "one").await });
    let browser_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let entry = tokio::time::timeout(Duration::from_secs(5), launch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let entry_url = Url::parse(&entry).unwrap();
    let proxy_port = entry_url.port().unwrap();
    let r = browser_http.get(entry.as_str()).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let set_cookie = r.headers().get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Lax"));
    let local_cookie = set_cookie.split(';').next().unwrap().to_owned();
    let authorize_local =
        Url::parse(r.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let r = browser_http
        .get(authorize_local.as_str())
        .header("cookie", &local_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let mut other = p;
    other.instance_id = "two".into();
    h.update(7, other, "switched").unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), login_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, Err(CHANGED));
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(h.lock().tx.is_none());
    assert!(h.lock().session.is_none());
    auth_server.join().unwrap();
}

fn raw_response(
    status: &str,
    content_type: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(content_type) = content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn write_raw(stream: &mut std::net::TcpStream, bytes: &[u8]) {
    stream.write_all(bytes).unwrap();
    stream.flush().unwrap();
}

fn serve_http<F>(
    listener: std::net::TcpListener,
    count: usize,
    handler: F,
) -> std::thread::JoinHandle<()>
where
    F: Fn(TestRequest, &mut std::net::TcpStream) + Send + 'static,
{
    std::thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let req = read_test_request(&mut stream);
            handler(req, &mut stream);
        }
    })
}

fn proxy_fixture(port: u16, timeout: Duration) -> (Arc<Host>, Arc<Harness>) {
    let os = harness();
    let mut h = Host::new(os.clone()).unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let mut p = profile();
    p.services.platform_origin = origin.clone();
    p.services.git_origin = origin.clone();
    p.services.auth_origin = origin.clone();
    p.oidc_issuer_url = format!("{origin}/auth/v1/");
    p.custom_headers.platform = vec![CustomHeader {
        name: "X-Gateway-Route".into(),
        value: "platform".into(),
    }];
    h.update(1, p, "profile_updated").unwrap();
    Arc::get_mut(&mut h).unwrap().net.platform = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = Some(Session {
            user: "member".into(),
            epoch: "0".into(),
            token: "test-canary".into(),
        });
    }
    (h, os)
}

fn proxy_request(method: &str, path: &str) -> transport::Request {
    parse(json!({"expectedGeneration":7,"method":method,"path":path})).unwrap()
}

#[tokio::test]
async fn proxy_protocol_rules_catalog_media_headers_and_errors() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (h, _os) = proxy_fixture(port, Duration::from_secs(10));
    let uuid = "00000000-0000-4000-8000-000000000000";
    let hash_a = "a".repeat(64);
    let hash_b = "b".repeat(64);
    let manifest = format!("/api/v1/catalog/packages/{uuid}/{hash_a}");
    let asset = format!("{manifest}/assets/{hash_b}");
    let chat = format!("/api/v1/chat/media/{uuid}/original");
    let file = format!("/api/v1/files/{uuid}");
    let manifest_for_server = manifest.clone();
    let asset_for_server = asset.clone();
    let chat_for_server = chat.clone();
    let file_for_server = file.clone();
    let catalog_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let chat_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let file_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c_calls = catalog_calls.clone();
    let m_calls = chat_calls.clone();
    let f_calls = file_calls.clone();
    let server = serve_http(listener, 14, move |req, stream| {
        assert_eq!(
            req.headers.get("x-gateway-route").map(String::as_str),
            Some("platform")
        );
        assert_eq!(
            req.headers.get("x-daydream-client").map(String::as_str),
            Some("native-rust/2")
        );
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer test-canary")
        );
        match req.target.as_str() {
            "/api/v1/catalog" => match c_calls.fetch_add(1, AtomicOrdering::SeqCst) {
                0 => write_raw(
                    stream,
                    &raw_response("204 No Content", None, &[], b""),
                ),
                1 => {
                    let body = b"{ \"z\": 1,\n  \"route\": \"platform\" }";
                    write_raw(
                        stream,
                        &raw_response(
                            "200 OK",
                            Some("application/json; charset=utf-8"),
                            &[],
                            body,
                        ),
                    );
                }
                _ => {
                    let body = br#"{"ok":true,"data":{"note":"test-canary"}}"#;
                    write_raw(
                        stream,
                        &raw_response("200 OK", Some("application/json"), &[], body),
                    );
                }
            },
            target if target == manifest_for_server.as_str() => {
                let body = b"{\n  \"payload\": {\"x\": 1}\n}";
                write_raw(
                    stream,
                    &raw_response("200 OK", Some("application/json"), &[], body),
                );
            }
            target if target == asset_for_server.as_str() => {
                write_raw(
                    stream,
                    &raw_response(
                        "200 OK",
                        Some("application/octet-stream"),
                        &[],
                        &[0, 159, 146, 150, 255],
                    ),
                );
            }
            target if target == chat_for_server.as_str() => match m_calls.fetch_add(1, AtomicOrdering::SeqCst) {
                0 => write_raw(
                    stream,
                    &raw_response(
                        "200 OK",
                        Some("application/octet-stream"),
                        &[],
                        &[1, 2, 3],
                    ),
                ),
                _ => write_raw(
                    stream,
                    &raw_response("200 OK", Some("text/html"), &[], b"<p>x</p>"),
                ),
            },
            target if target == file_for_server.as_str() => match f_calls.fetch_add(1, AtomicOrdering::SeqCst) {
                0 => write_raw(
                    stream,
                    &raw_response(
                        "200 OK",
                        Some("image/webp"),
                        &[("X-Daydream-File", uuid)],
                        b"webp",
                    ),
                ),
                1 => write_raw(
                    stream,
                    &raw_response("200 OK", Some("image/webp"), &[], b"webp"),
                ),
                _ => write_raw(
                    stream,
                    &raw_response(
                        "200 OK",
                        Some("text/html"),
                        &[("X-Daydream-File", uuid)],
                        b"<p>x</p>",
                    ),
                ),
            },
            "/api/v1/meta/source/archive" => write_raw(
                stream,
                &raw_response(
                    "200 OK",
                    Some("application/octet-stream"),
                    &[],
                    b"archive",
                ),
            ),
            "/api/v1/redirect" => write_raw(
                stream,
                &raw_response(
                    "302 Found",
                    Some("text/plain"),
                    &[("Location", "https://example.test/other")],
                    b"",
                ),
            ),
            "/api/v1/other" => {
                write_raw(stream, &raw_response("204 No Content", None, &[], b""))
            }
            "/api/v1/chat/media/upload" => {
                assert_eq!(
                    req.headers.get("x-daydream-idempotency-key").map(String::as_str),
                    Some("key_1")
                );
                assert_eq!(
                    req.headers.get("x-daydream-media-declare").map(String::as_str),
                    Some("orig=100;thumb=20")
                );
                assert_eq!(
                    req.headers.get("content-type").map(String::as_str),
                    Some("application/octet-stream")
                );
                assert_eq!(req.method, "POST");
                assert_eq!(req.body, vec![1, 2, 3]);
                let body = br#"{"ok":true,"data":{"mediaId":"m1"}}"#;
                write_raw(
                    stream,
                    &raw_response("200 OK", Some("application/json"), &[], body),
                );
            }
            other => panic!("unexpected target {other}"),
        }
    });
    let empty = h.proxy(7, proxy_request("GET", "/api/v1/catalog")).await.unwrap();
    assert_eq!(empty["status"], 204);
    assert_eq!(empty["bodyBase64"], "");
    let catalog = h.proxy(7, proxy_request("GET", "/api/v1/catalog")).await.unwrap();
    let expected_catalog = b"{ \"z\": 1,\n  \"route\": \"platform\" }";
    assert_eq!(
        STANDARD.decode(catalog["bodyBase64"].as_str().unwrap()).unwrap(),
        expected_catalog.as_slice()
    );
    let package = h.proxy(7, proxy_request("GET", &manifest)).await.unwrap();
    assert_eq!(
        STANDARD.decode(package["bodyBase64"].as_str().unwrap())
            .unwrap()
            .as_slice(),
        b"{\n  \"payload\": {\"x\": 1}\n}"
    );
    let asset_result = h.proxy(7, proxy_request("GET", &asset)).await.unwrap();
    assert_eq!(
        STANDARD.decode(asset_result["bodyBase64"].as_str().unwrap()).unwrap(),
        vec![0u8, 159, 146, 150, 255]
    );
    let chat_result = h.proxy(7, proxy_request("GET", &chat)).await.unwrap();
    assert_eq!(
        STANDARD.decode(chat_result["bodyBase64"].as_str().unwrap()).unwrap(),
        vec![1u8, 2, 3]
    );
    let file_result = h.proxy(7, proxy_request("GET", &file)).await.unwrap();
    assert_eq!(
        STANDARD.decode(file_result["bodyBase64"].as_str().unwrap())
            .unwrap()
            .as_slice(),
        b"webp"
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", &file)).await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", &file)).await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", "/api/v1/meta/source/archive"))
            .await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", "/api/v1/redirect")).await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", "/api/v1/other")).await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", "/api/v1/catalog")).await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        h.proxy(7, proxy_request("GET", &chat)).await,
        Err(transport::PROTOCOL_VIOLATION)
    );
    let upload = parse::<transport::Request>(json!({
        "expectedGeneration":7,
        "method":"POST",
        "path":"/api/v1/chat/media/upload",
        "headers":{
            "content-type":"application/octet-stream",
            "x-daydream-idempotency-key":"key_1",
            "x-daydream-media-declare":"orig=100;thumb=20"
        },
        "bodyBase64": STANDARD.encode([1u8,2,3])
    }))
    .unwrap();
    let uploaded = h.proxy(7, upload).await.unwrap();
    assert_eq!(uploaded["status"], 200);
    assert_eq!(
        serde_json::from_slice::<Value>(
            &STANDARD.decode(uploaded["bodyBase64"].as_str().unwrap()).unwrap()
        )
        .unwrap()["data"]["mediaId"],
        "m1"
    );
    let forbidden = parse::<transport::Request>(json!({
        "expectedGeneration":7,
        "method":"GET",
        "path":"/api/v1/auth/me",
        "headers":{"cookie":"x"}
    }))
    .unwrap();
    assert_eq!(h.proxy(7, forbidden).await, Err(transport::REQUEST_FORBIDDEN));
    let bad_upload_header = parse::<transport::Request>(json!({
        "expectedGeneration":7,
        "method":"POST",
        "path":"/api/v1/chat/media/upload",
        "headers":{"x-daydream-idempotency-key":"bad value"}
    }))
    .unwrap();
    assert_eq!(
        h.proxy(7, bad_upload_header).await,
        Err(transport::REQUEST_FORBIDDEN)
    );
    let bad_base64 = parse::<transport::Request>(json!({
        "expectedGeneration":7,
        "method":"POST",
        "path":"/api/v1/chat/messages",
        "bodyBase64":"!!!"
    }))
    .unwrap();
    assert_eq!(h.proxy(7, bad_base64).await, Err(transport::PROTOCOL_VIOLATION));
    server.join().unwrap();
}

#[tokio::test]
async fn proxy_timeout_and_payload_too_large() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (h, _os) = proxy_fixture(port, Duration::from_millis(120));
    let server = serve_http(listener, 1, |_req, stream| {
        std::thread::sleep(Duration::from_millis(400));
        let _ = stream.write_all(&raw_response(
            "200 OK",
            Some("application/json"),
            &[],
            b"{}",
        ));
        let _ = stream.flush();
    });
    assert_eq!(
        h.proxy(7, proxy_request("GET", "/api/v1/slow")).await,
        Err(transport::TIMEOUT)
    );
    server.join().unwrap();

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (h, _os) = proxy_fixture(port, Duration::from_secs(5));
    let server = serve_http(listener, 1, |_req, stream| {
        write_raw(
            stream,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 30000000\r\nConnection: close\r\n\r\n",
        );
        std::thread::sleep(Duration::from_millis(100));
    });
    assert_eq!(
        h.proxy(7, proxy_request("GET", "/api/v1/big")).await,
        Err(transport::PAYLOAD_TOO_LARGE)
    );
    server.join().unwrap();
}

#[tokio::test]
async fn probe_instance_same_origin_and_service_headers() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let entry = format!("http://127.0.0.1:{port}");
    let server_entry = entry.clone();
    let key = SigningKey::from_bytes(&[21; 32]);
    let bytes = key.verifying_key().to_bytes();
    let pin = json!({
        "kid":"root-1",
        "publicKeyBase64":STANDARD.encode(bytes),
        "sha256Fingerprint":format!("{:x}",Sha256::digest(bytes))
    });
    let server = serve_http(listener, 3, move |req, stream| match req.target.as_str() {
        "/api/v1/auth/instance" => {
            assert_eq!(req.headers.get("x-platform-key").map(String::as_str), Some("platform"));
            assert_eq!(
                req.headers.get("x-daydream-client").map(String::as_str),
                Some("native-rust/2")
            );
            assert!(!req.headers.contains_key("x-auth-key"));
            assert!(!req.headers.contains_key("x-git-key"));
            assert!(!req.headers.contains_key("cookie"));
            assert!(!req.headers.contains_key("authorization"));
            let body = json!({
                "ok": true,
                "data": {
                    "instanceId": "one",
                    "services": {
                        "platformOrigin": server_entry,
                        "gitOrigin": server_entry,
                        "authOrigin": server_entry
                    },
                    "oidcIssuerUrl": format!("{server_entry}/auth/v1/"),
                    "registrationPolicy": "invite",
                    "catalog": {"enabled": true, "rootPublicKey": pin}
                }
            })
            .to_string();
            write_raw(
                stream,
                &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
            );
        }
        "/auth/v1/.well-known/openid-configuration" => {
            assert_eq!(req.headers.get("x-auth-key").map(String::as_str), Some("auth"));
            assert!(!req.headers.contains_key("x-platform-key"));
            assert!(!req.headers.contains_key("x-git-key"));
            assert!(!req.headers.contains_key("x-daydream-client"));
            let body = json!({"issuer": format!("{server_entry}/auth/v1/")}).to_string();
            write_raw(
                stream,
                &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
            );
        }
        "/" => {
            assert_eq!(req.headers.get("x-git-key").map(String::as_str), Some("git"));
            assert!(!req.headers.contains_key("x-platform-key"));
            assert!(!req.headers.contains_key("x-auth-key"));
            assert!(!req.headers.contains_key("x-daydream-client"));
            write_raw(
                stream,
                &raw_response("200 OK", Some("text/html"), &[], b"<html>git</html>"),
            );
        }
        other => panic!("unexpected probe target {other}"),
    });
    let (h, _os) = fixture();
    let request: probe::InstanceProbeRequest = parse(json!({
        "entryUrl": entry,
        "checkServices": true,
        "customHeaders": {
            "platform": [{"name":"X-Platform-Key","value":"platform"}],
            "auth": [{"name":"X-Auth-Key","value":"auth"}],
            "git": [{"name":"X-Git-Key","value":"git"}]
        }
    }))
    .unwrap();
    let result = json!(h.probe_instance(7, request).await.unwrap());
    assert_eq!(result["ok"], true);
    assert_eq!(result["instanceId"], "one");
    assert_eq!(result["registrationPolicy"], "invite");
    assert_eq!(result["checks"]["platform"]["status"], "ok");
    assert_eq!(result["checks"]["auth"]["status"], "ok");
    assert_eq!(result["checks"]["git"]["status"], "ok");
    assert_eq!(result["catalog"]["enabled"], true);
    assert_eq!(result["catalog"]["rootPublicKey"]["kid"], "root-1");
    assert_eq!(
        result["discoveredServices"]["gitOrigin"].as_str(),
        Some(entry.as_str())
    );
    assert!(!result.to_string().contains("test-canary"));
    server.join().unwrap();

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let entry = format!("http://127.0.0.1:{port}");
    let server_entry = entry.clone();
    let listener2 = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    listener2.set_nonblocking(true).unwrap();
    let external = format!("http://127.0.0.1:{port2}");
    let external_server = external.clone();
    let server = serve_http(listener, 1, move |req, stream| {
        assert_eq!(req.target, "/api/v1/auth/instance");
        assert_eq!(
            req.headers.get("x-platform-key").map(String::as_str),
            Some("platform")
        );
        let body = json!({
            "ok": true,
            "data": {
                "instanceId": "one",
                "services": {
                    "platformOrigin": server_entry,
                    "gitOrigin": external_server,
                    "authOrigin": external_server
                },
                "oidcIssuerUrl": format!("{external_server}/auth/v1/"),
                "catalog": {"enabled": false}
            }
        })
        .to_string();
        write_raw(
            stream,
            &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
        );
    });
    let (h, _os) = fixture();
    let request: probe::InstanceProbeRequest = parse(json!({
        "entryUrl": entry,
        "checkServices": true,
        "customHeaders": {
            "platform": [{"name":"X-Platform-Key","value":"platform"}],
            "auth": [{"name":"X-Auth-Key","value":"auth"}],
            "git": [{"name":"X-Git-Key","value":"git"}]
        }
    }))
    .unwrap();
    let result = json!(h.probe_instance(7, request).await.unwrap());
    assert_eq!(result["ok"], true);
    assert_eq!(result["checks"]["platform"]["status"], "ok");
    assert_eq!(result["checks"]["auth"]["status"], "unprobed_external_origin");
    assert_eq!(result["checks"]["git"]["status"], "unprobed_external_origin");
    assert_eq!(
        result["discoveredServices"]["gitOrigin"].as_str(),
        Some(external.as_str())
    );
    assert!(listener2.accept().is_err());
    server.join().unwrap();

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let entry = format!("http://127.0.0.1:{port}");
    let server_entry = entry.clone();
    let server = serve_http(listener, 1, move |_, stream| {
        let body = json!({
            "ok": true,
            "data": {
                "instanceId": "one",
                "services": {
                    "platformOrigin": server_entry,
                    "gitOrigin": server_entry,
                    "authOrigin": server_entry
                },
                "oidcIssuerUrl": format!("{server_entry}/auth/v1/"),
                "catalog": {"enabled": false},
                "echo": "test-canary"
            }
        })
        .to_string();
        write_raw(
            stream,
            &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
        );
    });
    let (h, _os) = fixture();
    let request: probe::InstanceProbeRequest = parse(json!({"entryUrl": entry})).unwrap();
    let result = json!(h.probe_instance(7, request).await.unwrap());
    assert_eq!(result["ok"], false);
    assert_eq!(result["checks"]["platform"]["status"], "invalid_payload");
    assert!(!result.to_string().contains("test-canary"));
    server.join().unwrap();
}

#[tokio::test]
async fn probe_failure_keeps_previous_discovery_record() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let entry = format!("http://127.0.0.1:{port}");
    let issuer = format!("{entry}/auth/v1/");
    let key = SigningKey::from_bytes(&[22; 32]);
    let bytes = key.verifying_key().to_bytes();
    let pin = json!({
        "kid": "root-1",
        "publicKeyBase64": STANDARD.encode(bytes),
        "sha256Fingerprint": format!("{:x}", Sha256::digest(bytes))
    });
    let server_entry = entry.clone();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server_hits = hits.clone();
    let server = serve_http(listener, 2, move |req, stream| {
        assert_eq!(req.target, "/api/v1/auth/instance");
        if server_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            write_raw(
                stream,
                &raw_response(
                    "500 Internal Server Error",
                    Some("application/json"),
                    &[],
                    b"{}",
                ),
            );
            return;
        }
        let body = json!({
            "ok": true,
            "data": {
                "instanceId": "one",
                "services": {
                    "platformOrigin": server_entry.clone(),
                    "gitOrigin": server_entry.clone(),
                    "authOrigin": server_entry.clone()
                },
                "oidcIssuerUrl": format!("{server_entry}/auth/v1/"),
                "registrationPolicy": "invite",
                "catalog": {"enabled": true, "rootPublicKey": pin},
                "customHeaders": {
                    "platform": [{"name": "X-Platform-Key", "value": "platform"}]
                }
            }
        })
        .to_string();
        write_raw(
            stream,
            &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
        );
    });
    let (h, _os) = fixture();
    let services: Services = parse(json!({
        "platformOrigin": entry.clone(),
        "gitOrigin": entry.clone(),
        "authOrigin": entry.clone()
    }))
    .unwrap();
    let binding = binding_key("one", &services, &issuer);
    let old_auth = VerifiedGroup {
        origin: entry.clone(),
        headers: vec![CustomHeader {
            name: "X-Auth-Old".into(),
            value: "auth".into(),
        }],
    };
    let old_git = VerifiedGroup {
        origin: entry.clone(),
        headers: vec![CustomHeader {
            name: "X-Git-Old".into(),
            value: "git".into(),
        }],
    };
    h.record_verified_services(
        7,
        &binding,
        VerifiedServices {
            platform: None,
            auth: Some(old_auth.clone()),
            git: Some(old_git.clone()),
        },
    )
    .unwrap();

    let request: probe::InstanceProbeRequest = parse(json!({
        "entryUrl": entry,
        "checkServices": false,
        "customHeaders": {
            "platform": [{"name": "X-Platform-Key", "value": "platform"}]
        }
    }))
    .unwrap();
    let result = json!(h.probe_instance(7, request).await.unwrap());
    assert_eq!(result["ok"], true);
    assert_eq!(
        result["discoveredCustomHeaders"]["platform"][0]["value"],
        "platform"
    );
    let expected = VerifiedServices {
        platform: Some(VerifiedGroup {
            origin: entry.clone(),
            headers: vec![CustomHeader {
                name: "X-Platform-Key".into(),
                value: "platform".into(),
            }],
        }),
        auth: Some(old_auth),
        git: Some(old_git),
    };
    assert!(h.discoveries_for(7, &binding).unwrap() == expected);

    let request: probe::InstanceProbeRequest = parse(json!({
        "entryUrl": entry,
        "checkServices": false
    }))
    .unwrap();
    let failed = json!(h.probe_instance(7, request).await.unwrap());
    assert_eq!(failed["ok"], false);
    assert_eq!(failed["checks"]["platform"]["status"], "gateway_rejected");
    assert!(h.discoveries_for(7, &binding).unwrap() == expected);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    server.join().unwrap();
}

fn forge_proxy_config(
    upstream_origin: &str,
    ticket: Option<&str>,
    login_path: Option<&str>,
) -> oidc_proxy::Config {
    oidc_proxy::Config {
        redirect_uri: "http://127.0.0.1:1/oauth/callback".into(),
        start_target: "/repo".into(),
        auth_origin: upstream_origin.into(),
        public_origin: upstream_origin.into(),
        public_origins: vec![upstream_origin.into()],
        state: "unused".into(),
        issuer: String::new(),
        instance_id: "one".into(),
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
        mode: oidc_proxy::ProxyMode::Repository,
        custom_headers: vec![CustomHeader {
            name: "X-Git-Key".into(),
            value: "git".into(),
        }],
        excluded_bases: vec![oidc_proxy::ExcludedBase {
            prefix: "/auth".into(),
        }],
        window_ticket: ticket.map(|value| value.to_owned()),
        forgejo_login_path: login_path.map(|value| value.to_owned()),
    }
}

async fn start_forge_proxy(config: oidc_proxy::Config) -> oidc_proxy::Handle {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    oidc_proxy::start(listener, config).await.unwrap().0
}

#[tokio::test]
async fn forge_proxy_preflight_sets_cookie_and_verifies_settings() {
    let upstream = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let upstream_origin = format!("http://127.0.0.1:{port}");
    let server = serve_http(upstream, 2, move |req, stream| match req.target.as_str() {
        "/_daydream/forgejo/login" => {
            assert_eq!(req.method, "GET");
            assert_eq!(
                req.headers
                    .get("x-forgejo-login-ticket")
                    .map(String::as_str),
                Some("ticket-abc")
            );
            assert_eq!(
                req.headers.get("x-git-key").map(String::as_str),
                Some("git")
            );
            write_raw(
                stream,
                &raw_response(
                    "303 See Other",
                    Some("text/html"),
                    &[
                        ("Location", "/"),
                        ("Set-Cookie", "forge=session; Path=/; HttpOnly"),
                    ],
                    b"",
                ),
            );
        }
        "/user/settings" => {
            assert_eq!(req.method, "GET");
            assert!(req
                .headers
                .get("cookie")
                .is_some_and(|value| value.contains("forge=session")));
            assert_eq!(
                req.headers.get("x-git-key").map(String::as_str),
                Some("git")
            );
            write_raw(
                stream,
                &raw_response(
                    "200 OK",
                    Some("text/html; charset=utf-8"),
                    &[],
                    b"<html><body>Account settings</body></html>",
                ),
            );
        }
        other => panic!("unexpected preflight target {other}"),
    });
    let handle = start_forge_proxy(forge_proxy_config(
        &upstream_origin,
        Some("ticket-abc"),
        Some("/_daydream/forgejo/login"),
    ))
    .await;
    handle.preflight_forgejo().await.unwrap();
    handle.shutdown().await;
    server.join().unwrap();
}

async fn expect_preflight_failure(
    login_status: &'static str,
    login_headers: &'static [(&'static str, &'static str)],
    login_body: &'static [u8],
    verify_body: Option<&'static [u8]>,
) -> Res<()> {
    let upstream = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let upstream_origin = format!("http://127.0.0.1:{port}");
    let requests = if verify_body.is_some() { 2 } else { 1 };
    let server = serve_http(upstream, requests, move |req, stream| {
        if req.target == "/_daydream/forgejo/login" {
            write_raw(
                stream,
                &raw_response(login_status, Some("text/html"), login_headers, login_body),
            );
        } else if req.target == "/user/settings" {
            write_raw(
                stream,
                &raw_response(
                    "200 OK",
                    Some("text/html"),
                    &[],
                    verify_body.expect("verify body"),
                ),
            );
        } else {
            panic!("unexpected preflight target {}", req.target);
        }
    });
    let handle = start_forge_proxy(forge_proxy_config(
        &upstream_origin,
        Some("ticket-abc"),
        Some("/_daydream/forgejo/login"),
    ))
    .await;
    let result = handle.preflight_forgejo().await;
    handle.shutdown().await;
    server.join().unwrap();
    result
}

#[tokio::test]
async fn forge_proxy_preflight_rejects_incomplete_login() {
    assert_eq!(
        expect_preflight_failure("200 OK", &[], b"<html></html>", None).await,
        Err("FORGE_AUTOLOGIN_FAILED")
    );
    assert_eq!(
        expect_preflight_failure("303 See Other", &[], b"", None).await,
        Err("FORGE_AUTOLOGIN_FAILED")
    );
    let cookie: &'static [(&'static str, &'static str)] =
        &[("Set-Cookie", "forge=session; Path=/; HttpOnly")];
    assert_eq!(
        expect_preflight_failure(
            "303 See Other",
            cookie,
            b"",
            Some(&b"<form><input name=\"password\"></form>"[..])
        )
        .await,
        Err("FORGE_AUTOLOGIN_FAILED")
    );
}

#[tokio::test]
async fn forge_proxy_start_requires_valid_ticket_configuration() {
    const LOGIN: &str = "/_daydream/forgejo/login";
    for (ticket, path) in [
        (Some(""), Some(LOGIN)),
        (Some("ticket"), Some("/wrong")),
        (Some("ticket"), None),
        (None, Some(LOGIN)),
        (Some("bad\nticket"), Some(LOGIN)),
    ] {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let result = oidc_proxy::start(
            listener,
            forge_proxy_config("http://127.0.0.1:1", ticket, path),
        )
        .await;
        assert!(
            result.is_err(),
            "ticket={ticket:?} path={path:?} should be rejected"
        );
    }
}

#[tokio::test]
async fn update_catalog_trust_pins_keeps_session_and_emits_reason() {
    let (h, os) = fixture();
    let subscription = h
        .execute(7, &message(&h, "subscribeHostEvents", json!([7])))
        .await
        .unwrap()
        .1;
    os.events.lock().unwrap().clear();
    let key = SigningKey::from_bytes(&[31; 32]);
    let bytes = key.verifying_key().to_bytes();
    let pins = json!([{
        "kid":"next",
        "publicKeyBase64":STANDARD.encode(bytes),
        "sha256Fingerprint":format!("{:x}",Sha256::digest(bytes))
    }]);
    let updated = h
        .execute(
            7,
            &message(&h, "updateCatalogTrustPins", json!([7, "one", pins])),
        )
        .await
        .unwrap();
    assert_eq!(updated.0, 8);
    assert_eq!(updated.1["connectionGeneration"], 8);
    assert_eq!(updated.1["authenticatedUserId"], "member");
    assert_eq!(
        updated.1["profile"]["catalogRootPublicKeys"][0]["kid"],
        "next"
    );
    assert_eq!(h.lock().session.as_ref().unwrap().token, "test-canary");
    assert!(!updated.1.to_string().contains("test-canary"));
    let events = os.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0]["event"];
    assert_eq!(events[0]["subscriptionId"], subscription["subscriptionId"]);
    assert_eq!(event["kind"], "connection_invalidated");
    assert_eq!(event["reason"], "catalog_trust_updated");
    assert_eq!(event["oldGeneration"], 7);
    assert_eq!(event["newSnapshot"]["connectionGeneration"], 8);
    assert_eq!(event["newSnapshot"]["authenticatedUserId"], "member");
    drop(events);
    let stored = std::fs::read_to_string(os.path().join("profiles.json")).unwrap();
    assert!(stored.contains("\"next\""));
    let invalid = h
        .execute(
            8,
            &message(
                &h,
                "updateCatalogTrustPins",
                json!([8, "one", [{
                    "kid":"bad",
                    "publicKeyBase64":STANDARD.encode(bytes),
                    "sha256Fingerprint":"A".repeat(64)
                }]]),
            ),
        )
        .await;
    assert_eq!(invalid, Err(DENY));
    assert_eq!(h.lock().generation, 8);
    assert_eq!(h.lock().session.as_ref().unwrap().token, "test-canary");
    let wrong_instance = h
        .execute(
            8,
            &message(&h, "updateCatalogTrustPins", json!([8, "two", []])),
        )
        .await;
    assert_eq!(wrong_instance, Err(DENY));
    let empty = h
        .execute(
            8,
            &message(&h, "updateCatalogTrustPins", json!([8, "one", []])),
        )
        .await
        .unwrap();
    assert_eq!(empty.1["profile"]["catalogRootPublicKeys"], json!([]));
    assert_eq!(h.lock().session.as_ref().unwrap().token, "test-canary");
}

#[tokio::test]
async fn oidc_login_exit_and_discovery_error_codes() {
    let (h, os) = fixture();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let issuer = format!("{origin}/auth/v1/");
    let server_issuer = issuer.clone();
    let server = serve_http(listener, 1, move |req, stream| {
        assert_eq!(req.target, "/auth/v1/.well-known/openid-configuration");
        let body = json!({
            "issuer": server_issuer,
            "authorization_endpoint": format!("{server_issuer}authorize"),
            "token_endpoint": format!("{server_issuer}token"),
            "jwks_uri": format!("{server_issuer}keys")
        })
        .to_string();
        write_raw(
            stream,
            &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
        );
    });
    let mut p = profile();
    p.services.platform_origin = origin.clone();
    p.services.git_origin = origin.clone();
    p.services.auth_origin = origin.clone();
    p.oidc_issuer_url = issuer;
    let mut launch_rx = login_channel(&os);
    h.update(7, p.clone(), "switched").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = None;
    }
    let host = h.clone();
    let login_task = tokio::spawn(async move { host.login(7, "one").await });
    let _entry = tokio::time::timeout(Duration::from_secs(5), launch_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let notify = os.exit_notify.lock().unwrap().clone().unwrap();
    notify.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(3), login_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, Err("LOGIN_CANCELLED"));
    assert!(h.lock().tx.is_none());
    assert!(h.lock().session.is_none());
    server.join().unwrap();

    let (h, os) = fixture();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let issuer = format!("{origin}/auth/v1/");
    let server = serve_http(listener, 1, |_req, stream| {
        let body = br#"{"error":"upstream"}"#;
        write_raw(
            stream,
            &raw_response("503 Service Unavailable", Some("application/json"), &[], body),
        );
    });
    let mut p = profile();
    p.services.platform_origin = origin.clone();
    p.services.git_origin = origin.clone();
    p.services.auth_origin = origin;
    p.oidc_issuer_url = issuer;
    os.storage.store(true, AtomicOrdering::SeqCst);
    h.update(7, p, "switched").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = None;
    }
    let result = h.login(7, "one").await;
    assert_eq!(result, Err("OIDC_DISCOVERY_FAILED"));
    server.join().unwrap();
}

#[tokio::test]
async fn oidc_proxy_repository_mode_sliding_methods_exclusion_nosniff_and_download() {
    let upstream = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_origin = format!("http://127.0.0.1:{upstream_port}");
    let server = serve_http(upstream, 270, move |req, stream| {
        assert_eq!(
            req.headers.get("x-git-key").map(String::as_str),
            Some("git")
        );
        assert!(!req.headers.contains_key("x-platform-key"));
        let path = req.target.split('?').next().unwrap_or("");
        match path {
            "/repo" => write_raw(
                stream,
                &raw_response(
                    "200 OK",
                    Some("text/html"),
                    &[("Set-Cookie", "forge=session; Path=/; HttpOnly")],
                    b"<html>repo</html>",
                ),
            ),
            "/repo/loop" => write_raw(
                stream,
                &raw_response("200 OK", Some("text/plain"), &[], b"loop"),
            ),
            "/repo/method" => {
                assert!(
                    matches!(req.method.as_str(), "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"),
                    "{}",
                    req.method
                );
                if matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                    assert_eq!(req.body.as_slice(), b"abc");
                }
                write_raw(
                    stream,
                    &raw_response("200 OK", Some("text/plain"), &[], b""),
                );
            }
            "/repo/nosniff" => {
                let mut response = raw_response("200 OK", Some("text/html"), &[], b"ok");
                // Duplicate equivalent nosniff values must be merged by the proxy.
                let text = String::from_utf8(response).unwrap();
                let text = text.replace(
                    "\r\n\r\n",
                    "\r\nX-Content-Type-Options: NOSNIFF\r\nX-Content-Type-Options:  nosniff \r\n\r\n",
                );
                response = text.into_bytes();
                write_raw(stream, &response);
            }
            "/repo/bad-nosniff" => {
                let mut response = raw_response("200 OK", Some("text/html"), &[], b"bad");
                let text = String::from_utf8(response).unwrap();
                let text = text.replace(
                    "\r\n\r\n",
                    "\r\nX-Content-Type-Options: nosniff\r\nX-Content-Type-Options: sniff\r\n\r\n",
                );
                response = text.into_bytes();
                write_raw(stream, &response);
            }
            "/repo/ext" => write_raw(
                stream,
                &raw_response(
                    "302 Found",
                    Some("text/plain"),
                    &[("Location", "https://external.invalid/outside")],
                    b"",
                ),
            ),
            "/repo/archive.zip" => {
                assert_eq!(req.target, "/repo/archive.zip?x=1");
                assert!(req
                    .headers
                    .get("cookie")
                    .is_some_and(|value| value.contains("forge=session")));
                write_raw(
                    stream,
                    &raw_response(
                        "200 OK",
                        Some("application/octet-stream"),
                        &[],
                        b"archive-bytes",
                    ),
                );
            }
            other => panic!("unexpected upstream path {other}"),
        }
    });
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let config = oidc_proxy::Config {
        redirect_uri: "http://127.0.0.1:1/oauth/callback".into(),
        start_target: "/repo".into(),
        auth_origin: upstream_origin.clone(),
        public_origin: upstream_origin.clone(),
        public_origins: vec![upstream_origin],
        state: "unused".into(),
        issuer: String::new(),
        instance_id: "one".into(),
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
        mode: oidc_proxy::ProxyMode::Repository,
        custom_headers: vec![CustomHeader {
            name: "X-Git-Key".into(),
            value: "git".into(),
        }],
        excluded_bases: vec![oidc_proxy::ExcludedBase {
            prefix: "/auth".into(),
        }],
        window_ticket: None,
        forgejo_login_path: None,
    };
    let (handle, _callback) = oidc_proxy::start(listener, config).await.unwrap();
    let entry = handle.entry_url().to_owned();
    let entry_url = Url::parse(&entry).unwrap();
    let local_origin = format!("http://127.0.0.1:{}", entry_url.port().unwrap());
    let browser = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let unauthorized = browser.get(format!("{local_origin}/repo")).send().await.unwrap();
    assert_eq!(unauthorized.status().as_u16(), 403);
    assert!(unauthorized.text().await.unwrap().contains("访问被拒绝"));
    let entry_response = browser.get(entry.as_str()).send().await.unwrap();
    assert_eq!(entry_response.status().as_u16(), 303);
    let cookie = entry_response
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let entry_again = browser.get(entry.as_str()).send().await.unwrap();
    assert_eq!(entry_again.status().as_u16(), 403);
    let repo_response = browser
        .get(format!("{local_origin}/repo"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(repo_response.status().as_u16(), 200);
    assert!(repo_response.headers().get("set-cookie").is_none());
    assert_eq!(repo_response.text().await.unwrap(), "<html>repo</html>");
    for _ in 0..260 {
        let response = browser
            .get(format!("{local_origin}/repo/loop"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(response.text().await.unwrap(), "loop");
    }
    for method in ["HEAD", "POST", "PUT", "PATCH", "DELETE"] {
        let builder = match method {
            "HEAD" => browser.head(format!("{local_origin}/repo/method")),
            "POST" => browser
                .post(format!("{local_origin}/repo/method"))
                .header("content-type", "text/plain")
                .body("abc"),
            "PUT" => browser
                .put(format!("{local_origin}/repo/method"))
                .header("content-type", "text/plain")
                .body("abc"),
            "PATCH" => browser
                .patch(format!("{local_origin}/repo/method"))
                .header("content-type", "text/plain")
                .body("abc"),
            _ => browser
                .delete(format!("{local_origin}/repo/method"))
                .header("content-type", "text/plain")
                .body("abc"),
        };
        let response = builder
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200, "{method}");
    }
    let nosniff = browser
        .get(format!("{local_origin}/repo/nosniff"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(nosniff.status().as_u16(), 200);
    let values: Vec<&str> = nosniff
        .headers()
        .get_all("x-content-type-options")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(values, vec!["nosniff"]);
    assert_eq!(nosniff.text().await.unwrap(), "ok");
    let bad_nosniff = browser
        .get(format!("{local_origin}/repo/bad-nosniff"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_nosniff.status().as_u16(), 502);
    let body = bad_nosniff.text().await.unwrap();
    assert!(body.contains("上游服务不可用"));
    assert!(body.contains("<!doctype html>"));
    let external = browser
        .get(format!("{local_origin}/repo/ext"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(external.status().as_u16(), 502);
    let body = external.text().await.unwrap();
    assert!(body.contains("上游服务不可用"));
    assert!(body.contains("<!doctype html>"));
    let sibling = browser
        .get(format!("{local_origin}/auth/probe"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(sibling.status().as_u16(), 403);
    let body = sibling.text().await.unwrap();
    assert!(body.contains("访问被拒绝"));
    assert!(body.contains("<!doctype html>"));
    let downloaded = handle
        .download_bytes("/repo/archive.zip?x=1")
        .await
        .unwrap();
    assert_eq!(downloaded.as_slice(), b"archive-bytes");
    assert_eq!(handle.download_bytes("/auth/secret").await, Err(DENY));
    handle.shutdown().await;
    server.join().unwrap();
}

fn spawn_repo_api(
    listener: std::net::TcpListener,
    git_port: u16,
    credential_id: &'static str,
) -> std::thread::JoinHandle<()> {
    let clone_url = format!("http://127.0.0.1:{git_port}/alice/hello-app.git");
    let smart_origin = format!("http://127.0.0.1:{git_port}");
    let delete_target = format!("/api/v1/forgejo/git-credentials/{credential_id}");
    serve_http(listener, 3, move |req, stream| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer test-canary")
        );
        assert_eq!(
            req.headers.get("x-daydream-client").map(String::as_str),
            Some("native-rust/2")
        );
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/api/v1/forgejo/repos") => {
                let body = json!({
                    "ok": true,
                    "data": [{
                        "immutableRepoId": "42",
                        "slug": "hello-app",
                        "owner": "alice",
                        "repoName": "hello-app",
                        "cloneUrlHttps": clone_url,
                        "defaultBranch": "main"
                    }]
                })
                .to_string();
                write_raw(
                    stream,
                    &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
                );
            }
            ("POST", "/api/v1/forgejo/repos/42/git-credentials") => {
                let issued: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(issued["mode"], "read");
                assert_eq!(issued["ttlSeconds"], 300);
                let body = json!({
                    "instanceId": "one",
                    "immutableRepoId": "42",
                    "gitSmartHttpOrigin": smart_origin,
                    "mode": "read",
                    "credentialId": credential_id,
                    "allowedRefPrefix": null,
                    "boundUserEpoch": "0",
                    "httpBasicUsername": "member",
                    "ephemeralSecret": "synthetic-git",
                    "expiresAt": iso(now() + 300).unwrap()
                })
                .to_string();
                write_raw(
                    stream,
                    &raw_response("200 OK", Some("application/json"), &[], body.as_bytes()),
                );
            }
            ("DELETE", target) if target == delete_target.as_str() => {
                write_raw(
                    stream,
                    &raw_response("200 OK", Some("application/json"), &[], br#"{"ok":true}"#),
                );
            }
            other => panic!("unexpected API request {other:?}"),
        }
    })
}

fn configure_local_host(h: &Arc<Host>, api_port: u16, git_port: u16) -> Profile {
    let api_origin = format!("http://127.0.0.1:{api_port}");
    let git_origin = format!("http://127.0.0.1:{git_port}");
    let mut p = profile();
    p.services.platform_origin = api_origin.clone();
    p.services.git_origin = git_origin;
    p.services.auth_origin = api_origin.clone();
    p.oidc_issuer_url = format!("{api_origin}/auth/v1/");
    p.custom_headers.git = vec![CustomHeader {
        name: "X-Gateway-Route".into(),
        value: "git".into(),
    }];
    h.update(1, p.clone(), "profile_updated").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.session = Some(Session {
            user: "member".into(),
            epoch: "0".into(),
            token: "test-canary".into(),
        });
    }
    p
}

#[tokio::test]
async fn git_clone_existing_fills_repos_and_revokes_credential() {
    let os = harness();
    let h = Host::new(os.clone()).unwrap();
    let api_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let git_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let api_port = api_l.local_addr().unwrap().port();
    let git_port = git_l.local_addr().unwrap().port();
    configure_local_host(&h, api_port, git_port);
    let origin_dir = os.path().join("origin");
    std::fs::create_dir(&origin_dir).unwrap();
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .current_dir(&origin_dir)
            .args(args)
            .output()
            .unwrap()
            .status
            .success())
    };
    git(&["init", "--object-format=sha1", "-b", "main"]);
    std::fs::write(origin_dir.join("readme"), "ok").unwrap();
    git(&["add", "readme"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "-m",
        "initial",
    ]);
    let api_server = spawn_repo_api(api_l, git_port, "cred-read");
    let git_server = std::thread::spawn(move || {
        for adv in [true, false] {
            let (mut c, _) = git_l.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut headers = vec![];
            while !headers.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                c.read_exact(&mut b).unwrap();
                headers.push(b[0]);
            }
            let headers = String::from_utf8(headers).unwrap().to_lowercase();
            assert!(headers.contains("authorization: basic "));
            assert!(headers.contains("x-gateway-route: git"));
            assert!(!headers.contains("x-platform-key"));
            let mut cmd = Command::new("git");
            cmd.args(["upload-pack", "--stateless-rpc"]);
            if adv {
                cmd.arg("--advertise-refs");
            }
            let mut child = cmd
                .arg(&origin_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            if !adv {
                let size = headers
                    .lines()
                    .find_map(|value| value.strip_prefix("content-length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut b = vec![0; size];
                c.read_exact(&mut b).unwrap();
                child.stdin.take().unwrap().write_all(&b).unwrap();
            }
            let mut data = if adv {
                b"001e# service=git-upload-pack\n0000".to_vec()
            } else {
                vec![]
            };
            data.extend(child.wait_with_output().unwrap().stdout);
            let kind = if adv { "advertisement" } else { "result" };
            write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-{kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            )
            .unwrap();
            c.write_all(&data).unwrap();
        }
    });
    let parent = os.path().join("clones");
    std::fs::create_dir_all(&parent).unwrap();
    let _sub = h
        .execute(7, &message(&h, "subscribeHostEvents", json!([7])))
        .await
        .unwrap()
        .1;
    os.events.lock().unwrap().clear();
    let result = h
        .clone_existing_repo(7, "42", parent.to_str().unwrap(), "task-clone")
        .await
        .unwrap();
    assert_eq!(result["immutableRepoId"], "42");
    let worktree = PathBuf::from(result["worktreePath"].as_str().unwrap());
    assert_eq!(std::fs::read_to_string(worktree.join("readme")).unwrap(), "ok");
    assert!(h.lock().repos.contains_key("42"));
    assert!(h.lock().repo_tasks.is_empty());
    let progress: Vec<Value> = os
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|packet| packet["event"]["kind"] == "repo_op_progress")
        .map(|packet| packet["event"].clone())
        .collect();
    let stages: Vec<String> = progress
        .iter()
        .filter_map(|event| event["stage"].as_str().map(str::to_owned))
        .collect();
    for stage in [
        "provisioning",
        "issuing_credential",
        "cloning",
        "revoking_credential",
        "done",
    ] {
        assert!(stages.iter().any(|value| value == stage), "{stage}");
    }
    assert!(progress
        .iter()
        .all(|event| event["taskId"] == "task-clone" && event["generation"] == 7));
    assert!(progress.iter().any(|event| event["immutableRepoId"] == "42"));
    api_server.join().unwrap();
    git_server.join().unwrap();
}

#[tokio::test]
async fn git_cancel_repo_operation_marks_cancelled_and_revokes_credential() {
    let os = harness();
    let h = Host::new(os.clone()).unwrap();
    let api_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let git_l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let api_port = api_l.local_addr().unwrap().port();
    let git_port = git_l.local_addr().unwrap().port();
    git_l.set_nonblocking(true).unwrap();
    configure_local_host(&h, api_port, git_port);
    let api_server = spawn_repo_api(api_l, git_port, "cred-cancel");
    let stop_git = Arc::new(AtomicBool::new(false));
    let stop_thread = stop_git.clone();
    let git_server = std::thread::spawn(move || {
        while !stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
            match git_l.accept() {
                Ok((stream, _)) => {
                    std::thread::sleep(Duration::from_millis(150));
                    drop(stream);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    let parent = os.path().join("clones-cancel");
    std::fs::create_dir_all(&parent).unwrap();
    let _sub = h
        .execute(7, &message(&h, "subscribeHostEvents", json!([7])))
        .await
        .unwrap()
        .1;
    os.events.lock().unwrap().clear();
    let parent_text = parent.to_str().unwrap().to_owned();
    let host = h.clone();
    let clone_task = tokio::spawn(async move {
        host.clone_existing_repo(7, "42", &parent_text, "task-cancel")
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let seen = os.events.lock().unwrap().iter().any(|packet| {
                packet["event"]["kind"] == "repo_op_progress"
                    && packet["event"]["stage"] == "cloning"
            });
            if seen {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    h.execute(
        7,
        &message(&h, "cancelRepoOperation", json!([7, "task-cancel"])),
    )
    .await
    .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), clone_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, Err("CANCELLED"));
    let progress: Vec<Value> = os
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|packet| packet["event"]["kind"] == "repo_op_progress")
        .map(|packet| packet["event"].clone())
        .collect();
    assert!(progress
        .iter()
        .any(|event| event["stage"] == "cancelled"));
    assert!(progress
        .iter()
        .any(|event| event["stage"] == "revoking_credential"));
    assert!(h.lock().repo_tasks.is_empty());
    stop_git.store(true, std::sync::atomic::Ordering::SeqCst);
    api_server.join().unwrap();
    git_server.join().unwrap();
}

mod recovery;
