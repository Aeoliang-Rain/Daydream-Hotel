use super::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::Sha512;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};
struct Harness {
    dir: PathBuf,
    events: Mutex<Vec<Value>>,
    storage: AtomicBool,
    launch_tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>,
    written: Mutex<HashMap<String, String>>,
    refuse_delete: AtomicBool,
    missing: Mutex<Option<String>>,
    edit: Mutex<Option<Header>>,
    pause_git: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    opened: Mutex<Vec<u64>>,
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
        let result = self.written.lock().unwrap().get(key).cloned();
        if key.ends_with("-git") {
            let barrier = self.pause_git.lock().unwrap().take();
            if let Some((tx, rx)) = barrier {
                tx.send(()).unwrap();
                rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
        }
        Ok(result)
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
    fn edit(&self, _: &str) -> Res<Option<Header>> {
        Ok(self.edit.lock().unwrap().take())
    }
    fn confirm(&self, _: &str) -> bool {
        true
    }
    fn launch(&self, url: &str) -> Res<()> {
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
        if let Some(tx) = self.launch_tx.lock().unwrap().as_ref() {
            let _ = tx.send(url.to_owned());
        }
        Ok(())
    }
    fn close_repos(&self) {
        self.live.store(false, std::sync::atomic::Ordering::SeqCst);
    }
    fn repo(&self, g: u64, _: &Profile, _: &str, h: Option<Header>) -> Res<()> {
        self.opened.lock().unwrap().push(g);
        assert!(h.is_some());
        self.live.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn post(&self, p: Value, _: u64) {
        self.events.lock().unwrap().push(p)
    }
}
fn profile() -> Profile {
    let bytes = SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
    parse(json!({"instanceId":"one","displayName":"One","services":{"platformOrigin":"https://app.example.test","gitOrigin":"https://git.example.test","authOrigin":"https://auth.example.test"},"oidcIssuerUrl":"https://auth.example.test/auth/v1/","catalogRootPublicKeys":[{"kid":"one","publicKeyBase64":STANDARD.encode(bytes),"sha256Fingerprint":format!("{:x}",Sha256::digest(bytes))}]})).unwrap()
}
fn fixture() -> (Arc<Host>, Arc<Harness>) {
    let os = Arc::new(Harness {
        dir: std::env::temp_dir().join(random().unwrap()),
        events: Default::default(),
        storage: Default::default(),
        launch_tx: Default::default(),
        written: Default::default(),
        refuse_delete: Default::default(),
        missing: Default::default(),
        edit: Default::default(),
        pause_git: Default::default(),
        opened: Default::default(),
        live: Default::default(),
        elapsed: Default::default(),
        offline: Default::default(),
        cancelled: Default::default(),
    });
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
async fn generation_table_and_origins() {
    let (h, os) = fixture();
    let mut cases = vec![
        ("saveInstanceProfile", json!([7, profile()])),
        ("openNativeSecretHeaderEditor", json!([7, "one", "git"])),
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
            assert!(h.lock().admit(&bad, &m).is_err());
        }
        assert_eq!(h.lock().admit(&good, &m), Ok(7));
        m.cap_token = None;
        assert!(h.lock().admit(&good, &m).is_err());
    }
    let editor = message(&h, "openNativeSecretHeaderEditor", json!([7, "one", "git"]));
    assert_eq!(h.execute(7, &editor).await.unwrap().0, 7);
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
    for (name, args) in &cases[..19] {
        let m = message(&h, name, args.clone());
        assert_eq!(h.lock().admit(&good, &m), Err(CHANGED));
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
        (
            "openNativeSecretHeaderEditor",
            json!([7, "one", "platform"]),
            7,
        ),
        ("saveInstanceProfile", json!([7, profile()]), 8),
        ("switchInstance", json!(["one", 8]), 9),
        ("logout", json!([7]), 0),
    ] {
        h.clone().dispatch(main_frame(), request(name, args)).await;
        let p = os.events.lock().unwrap().pop().unwrap();
        if expected == 0 {
            assert_eq!(p["error"], CHANGED)
        } else {
            assert_eq!(p["result"]["connectionGeneration"], expected)
        }
    }
    let m = message(&h, "startOidcLogin", json!(["one", 9]));
    assert_eq!(h.execute(9, &m).await, Err(STORE));
    h.lock()
        .profiles
        .entries
        .get_mut("one")
        .unwrap()
        .has_custom_headers
        .insert("auth".into(), true);
    assert_eq!(h.execute(9, &m).await, Err(STORE));
}
#[test]
fn topology_headers_and_paths() {
    let p = profile();
    p.validate().unwrap();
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
        assert!(send("/api/v1/auth/me", k).is_err());
        assert!(transport::valid_custom(&Header(k.into(), "x".into())).is_err());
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
        assert!(send(path, "accept").is_err());
    }
    assert!(send("/api/v1/auth/me", "accept").is_ok());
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
    assert!(complete.to_lowercase().contains("complete"));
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
    assert_eq!(h.proxy(8, req()).await, Err(CHANGED));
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
    let session_key = p.key("session");
    {
        let mut written = os.written.lock().unwrap();
        written.insert(
            p.key("platform"),
            json!([platform_header_name, platform_header_value]).to_string(),
        );
        written.insert(
            p.key("auth"),
            json!([header_name, header_value]).to_string(),
        );
    }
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
                                "rauthy_session=plain-upstream; Path=/; HttpOnly; Secure; SameSite=Lax"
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
    assert!(complete.to_lowercase().contains("complete"));
    assert!(
        !complete.contains("once")
            && !complete.contains(&query["state"])
            && !complete.contains("code=")
            && !complete.contains(header_name)
            && !complete.contains(header_value)
            && !complete.contains(platform_header_name)
            && !complete.contains(platform_header_value)
            && !complete.contains("plain-upstream")
    );
    let snapshot = tokio::time::timeout(Duration::from_secs(10), login_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot["authenticatedUserId"], "member");
    let platform_value_lower = platform_header_value.to_ascii_lowercase();
    assert!(os
        .events
        .lock()
        .unwrap()
        .iter()
        .all(|event| {
            let text = event.to_string().to_ascii_lowercase();
            !text.contains(header_key.as_str())
                && !text.contains(platform_header_key.as_str())
                && !text.contains(platform_value_lower.as_str())
        }));
    let stored = os.read(&session_key).unwrap().unwrap();
    let stored_lower = stored.to_ascii_lowercase();
    assert!(
        stored.contains("plain-native-session")
            && !stored_lower.contains(header_key.as_str())
            && !stored_lower.contains(platform_header_key.as_str())
            && !stored_lower.contains(platform_value_lower.as_str())
    );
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

mod recovery;
