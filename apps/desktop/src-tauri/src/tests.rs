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
    browser: Mutex<Option<std::sync::mpsc::Sender<HashMap<String, String>>>>,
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
            if self.browser.lock().unwrap().is_none() {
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
        let url = Url::parse(url).unwrap();
        assert_eq!(url.domain(), Some("auth.example.test"));
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["client_id"], "daydream-native");
        assert_eq!(query["code_challenge_method"], "S256");
        assert!(!query.contains_key("code_verifier"));
        let redirect = Url::parse(&query["redirect_uri"]).unwrap();
        assert_eq!(redirect.host_str(), Some("127.0.0.1"));
        assert_eq!(redirect.path(), "/oauth/callback");
        assert!(redirect.port().unwrap() >= 1024);
        let mut stream =
            std::net::TcpStream::connect(("127.0.0.1", redirect.port().unwrap())).unwrap();
        write!(
            stream,
            "GET /oauth/callback?code=once&state={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            query["state"],
            redirect.port().unwrap()
        )
        .unwrap();
        self.browser
            .lock()
            .unwrap()
            .as_ref()
            .expect("unexpected browser")
            .send(query)
            .unwrap();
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
        browser: Default::default(),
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
    assert_eq!(h.execute(9, &m).await, Err("EXTERNAL_BROWSER_INCOMPATIBLE"));
}
#[test]
fn topology_headers_and_paths() {
    let p = profile();
    p.validate().unwrap();
    for v in [
        "https://git.example.test:9443",
        "https://git.example.test.",
        "https://user@app.example.test",
        "https://app.example.test/",
        "http://http.test",
        "https://127.1",
        "https://[::1]",
        "https://localhost",
    ] {
        let mut bad = p.clone();
        bad.services.platform_origin = v.into();
        assert!(bad.validate().is_err(), "{v}");
    }
    let mut bad = p.clone();
    bad.oidc_issuer_url.pop();
    assert!(bad.validate().is_err());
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
    let session_key = p.key("session");
    let (send, receive) = std::sync::mpsc::channel();
    *os.browser.lock().unwrap() = Some(send);
    h.update(1, p, "switched").unwrap();
    {
        let mut s = h.lock();
        s.generation = 7;
        s.issued = true;
        s.subscriptions.push("first".into());
    }
    let server = std::thread::spawn(move || {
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
        for step in [
            "discovery",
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
            let head = String::from_utf8(buf).unwrap().to_lowercase();
            assert!(
                !head.contains("cookie:")
                    && !head.contains("origin:")
                    && !head.contains("referer:")
            );
            assert!(!head.contains("sec-fetch-"));
            if matches!(step, "discovery" | "token" | "jwks") {
                assert!(head.contains("host: auth.example.test"));
                assert!(!head.contains("authorization:") && !head.contains("x-daydream-client:"));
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
            let mut body = vec![
                0;
                head.lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap()
            ];
            tls.read_exact(&mut body).unwrap();
            let response=match step{
 "discovery"=>{
    assert!(head.starts_with("get /auth/v1/.well-known/openid-configuration "));
    json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}authorize"),"token_endpoint":format!("{issuer}token"),"jwks_uri":format!("{issuer}keys")})
 }
 "token"=>{
    assert!(head.starts_with("post /auth/v1/token "));
    let params:HashMap<String,String>=url::form_urlencoded::parse(&body).into_owned().collect();
    let query=receive.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(params["code"],"once");
    assert_eq!(params["redirect_uri"],query["redirect_uri"]);
    assert_eq!(B64.encode(Sha256::digest(params["code_verifier"].as_bytes())),query["code_challenge"]);
    let mut claims=json!({"iss":issuer,"iat":now(),"exp":now()+120,"sub":"member","aud":"daydream-native"});
    let access=sign(claims.clone());
    claims["nonce"]=json!(query["nonce"]);
    claims["at_hash"]=json!(B64.encode(&Sha512::digest(&access)[..32]));
    pair=json!({"id_token":sign(claims),"access_token":access});
    pair.clone()
 }
 "jwks"=>json!({"keys":[{"kty":"OKP","kid":"one","crv":"Ed25519","x":B64.encode(key.verifying_key().to_bytes())}]}),
 "exchange"=>{
    let proof:Value=serde_json::from_slice(&body).unwrap();
    assert_eq!(proof,json!({"instanceId":"one","idToken":pair["id_token"],"accessToken":pair["access_token"]}));
    json!({"ok":true,"data":{"user":{"instanceId":"one","userId":"member","status":"active","authzRevocationEpoch":"0"},"nativeSessionToken":"synthetic-session"}})
 }
 "me"=>json!({"ok":true,"data":{"userId":"member","authzRevocationEpoch":"0"}}),
 "private"=>json!({"ok":true,"data":{"nativeSessionToken":"synthetic-session"}}),
 "create"=>json!({"immutableRepoId":"42","owner":"alice","repoName":"hello-app","cloneUrlHttps":format!("{origin}/alice/hello-app.git"),"defaultBranch":"main"}),
 "read"|"write"=>{
 assert!(head.starts_with("post /api/v1/forgejo/repos/42/git-credentials "));
 let v:Value=serde_json::from_slice(&body).unwrap();
 let ttl=if step=="read"{300}else{900};assert_eq!(v["mode"],step);assert_eq!(v["ttlSeconds"],ttl);
 json!({"instanceId":"one","immutableRepoId":"42","gitSmartHttpOrigin":origin,"mode":step,"credentialId":step,"allowedRefPrefix":v["allowedRefPrefix"],"boundUserEpoch":"0","httpBasicUsername":"member","ephemeralSecret":"synthetic-git","expiresAt":iso(now()+ttl).unwrap()})
 }
 "delete-write"|"delete-read"=>{assert!(head.starts_with(&format!("delete /api/v1/forgejo/git-credentials/{} ",&step[7..])));json!({"ok":true})}
 "advertise"=>{assert!(head.starts_with("get /alice/hello-app.git/info/refs?service=git-receive-pack "));json!(true)}
 "push"=>{assert!(head.starts_with("post /alice/hello-app.git/git-receive-pack "));git::refs(&body,"refs/heads/feat/").unwrap();json!(true)}
 _=>json!({"ok":false})
 }.to_string();
            let status = if step == "revoked" {
                "401 Unauthorized"
            } else {
                "200 OK"
            };
            write!(tls,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nSet-Cookie: hidden=synthetic-session\r\nX-Private: synthetic-session\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).unwrap();
            tls.flush().unwrap();
        }
    });
    let login =
        json!({"method":"startOidcLogin","id":"login","capToken":h.lock().cap,"args":["one",7]});
    tokio::time::timeout(
        Duration::from_secs(10),
        h.clone().dispatch(main_frame(), login.to_string()),
    )
    .await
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

mod recovery;
