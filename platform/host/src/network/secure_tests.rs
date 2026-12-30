use super::*;
use std::{fs, path::PathBuf, process::Command, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    },
};
use tokio_tungstenite::Connector;
use uuid::Uuid;

/// The disposable CA lives only in the private test directory and in
/// these two clients. No process-wide proxy or trust store changes.
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        if self.0.parent() == std::env::temp_dir().canonicalize().ok().as_deref()
            && self
                .0
                .file_name()
                .and_then(|p| p.to_str())
                .is_some_and(|p| p.starts_with("weather-tls-"))
            && self.0.canonicalize().ok().as_ref() == Some(&self.0)
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
fn tls() -> (TlsAcceptor, reqwest::ClientBuilder, Connector) {
    let created = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("weather-tls-{}", Uuid::new_v4()));
    fs::create_dir(&created).unwrap();
    let dir = Temp(created);
    let run = |args: &[&str]| {
        let mut cmd = Command::new("openssl");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let result = cmd.current_dir(&dir.0).args(args).output().unwrap();
        assert!(result.status.success(), "OpenSSL test setup failed");
    };
    fs::write(
        dir.0.join("openssl.cnf"),
        "[req]\ndistinguished_name=subject\n[subject]\n",
    )
    .unwrap();
    run(&[
        "req",
        "-config",
        "openssl.cnf",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=Test Authority",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        "ca.key",
        "-out",
        "root.crt",
    ]);
    run(&[
        "req",
        "-config",
        "openssl.cnf",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-new",
        "-subj",
        "/CN=Test endpoint",
        "-keyout",
        "leaf.key",
        "-out",
        "leaf.req",
    ]);
    fs::write(dir.0.join("ext"),"subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n").unwrap();
    run(&[
        "x509",
        "-req",
        "-in",
        "leaf.req",
        "-CA",
        "root.crt",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "ext",
        "-outform",
        "DER",
        "-out",
        "leaf.der",
    ]);
    run(&[
        "x509", "-in", "root.crt", "-outform", "DER", "-out", "root.der",
    ]);
    run(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        "leaf.key",
        "-outform",
        "DER",
        "-out",
        "leaf.key.der",
    ]);
    let read = |f: &str| fs::read(dir.0.join(f)).unwrap();
    let leaf = CertificateDer::from(read("leaf.der"));
    let key = PrivatePkcs8KeyDer::from(read("leaf.key.der"));
    // Match the TLS backend selected by the native reqwest build. This CA
    // is never installed in a system or process-wide trust store.
    #[allow(
        deprecated,
        reason = "the loopback test must exercise the native ring backend"
    )]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key.into())
        .unwrap();
    let ca = read("root.der");
    let http = Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(&ca).unwrap());
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(ca)).unwrap();
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    (
        TlsAcceptor::from(Arc::new(server)),
        http,
        Connector::Rustls(Arc::new(tls)),
    )
}
#[tokio::test]
async fn https_then_secure_socket() {
    let (accept, http, connector) = tls();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut io = accept.accept(l.accept().await.unwrap().0).await.unwrap();
        let mut request = [0u8; 1024];
        let mut n = 0;
        while !request[..n].ends_with(b"\r\n\r\n") {
            let m = io.read(&mut request[n..]).await.unwrap();
            assert!(m > 0);
            n += m;
        }
        let header = std::str::from_utf8(&request[..n])
            .unwrap()
            .to_ascii_lowercase();
        assert!(header.starts_with("get /weather "));
        assert!(
            ![
                "authorization",
                "cookie",
                "x-hotel",
                "x-dream",
                "x-route",
                "x-miniapp"
            ]
            .iter()
            .any(|w| header.contains(w))
        );
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfine")
            .await
            .unwrap();
        io.shutdown().await.unwrap();
        let io = accept.accept(l.accept().await.unwrap().0).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(io).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Text("query".into())
        );
        ws.send(Message::Text("answer".into())).await.unwrap();
    });
    let route = |scheme: &str, mode: &str| {
        json!({"url":format!("{scheme}://127.0.0.1:{port}/weather"),
        "zone":"netLocal","cleartext":false,"method":"GET","protocol":mode})
    };
    let mut req = Transport::connect(
        &route("https", "request"),
        String::new(),
        0,
        "https://192.0.2.1",
        http,
        None,
        &super::super::environment::Link::testing(),
    )
    .await
    .unwrap();
    let (data, n) = req.read().await.unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(data["chunk"].as_str().unwrap())
            .unwrap(),
        b"fine"
    );
    assert_eq!(n, 4);
    let mut ws = Transport::connect(
        &route("wss", "socket"),
        String::new(),
        0,
        "https://192.0.2.1",
        Client::builder(),
        Some(connector),
        &super::super::environment::Link::testing(),
    )
    .await
    .unwrap();
    ws.write("query".into(), false).await.unwrap();
    assert_eq!(ws.read().await.unwrap().0["text"], "answer");
    task.await.unwrap();
}
