#![forbid(unsafe_code)]
mod channel_server;
#[path = "../device_runtime.rs"]
mod device_runtime;
#[path = "../device_worker.rs"]
mod device_worker;
pub mod devices;
mod files;
mod forge;
mod functions;
mod network;
mod privacy;
mod program;
mod push;
mod members;
mod clipboard;
mod background;
mod capture;
mod location;
mod protection;
mod reclamation;
mod recovery;
mod records;
pub mod seals;
pub mod mls;
mod secure;
mod vault;
#[path = "../tls_channel.rs"]
mod tls_channel;
mod visit;
pub mod volume;
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};
pub mod builder;
pub mod client;
mod control;
pub mod history;
pub mod hotel;
mod legacy;
pub mod identity;
pub mod policy;
// Never infer wire compatibility from the software version or the SDK package.
pub const PROTOCOL: i32 = 5;
pub const LIBRARY_PROTOCOLS: &[i32] = &[4, 3, 2, 1];
pub const LIBRARY_MANIFEST: i32 = 1;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD: &str = match option_env!("HOTEL_REVISION") {
    Some(v) => v,
    None => "local",
};
pub const CHANNEL: &str = match option_env!("HOTEL_CHANNEL") {
    Some(v) => v,
    None => "local",
};
#[derive(Debug)]
pub struct Fault(pub u16, pub &'static str);
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        (
            StatusCode::from_u16(self.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(json!({"error":self.1})),
        )
            .into_response()
    }
}
pub type Res<T> = Result<T, Fault>;
impl From<tokio_postgres::Error> for Fault {
    fn from(e: tokio_postgres::Error) -> Self {
        if let Some(db) = e.as_db_error() {
            match db.code().code() {
                "23505" | "23503" | "40001" | "40P01" => return Fault(409, "CONFLICT"),
                code => eprintln!("database error code {code}"),
            }
        }
        Fault(503, "DATABASE_UNAVAILABLE")
    }
}
impl From<reqwest::Error> for Fault {
    fn from(_: reqwest::Error) -> Self {
        Fault(502, "UPSTREAM_UNAVAILABLE")
    }
}
pub fn required(k: &str) -> String {
    env::var(k)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| panic!("missing setting {k}"))
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
pub fn secret() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut out = [0u8; 32];
    SystemRandom::new().fill(&mut out).expect("entropy");
    URL_SAFE_NO_PAD.encode(out)
}
pub fn check(h: &HeaderMap, name: &str, expected: &str) -> Res<()> {
    use subtle::ConstantTimeEq;
    let valid = h
        .get(name)
        .is_some_and(|v| v.as_bytes().ct_eq(expected.as_bytes()).into());
    if valid {
        Ok(())
    } else {
        Err(Fault(403, "DENIED"))
    }
}
pub fn web_url(s: &str) -> Res<url::Url> {
    let u = url::Url::parse(s).map_err(|_| Fault(400, "INVALID_URL"))?;
    let local = matches!(u.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if !(u.scheme() == "https" || (local && u.scheme() == "http"))
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.cannot_be_a_base()
    {
        return Err(Fault(400, "INVALID_URL"));
    }
    Ok(u)
}
pub async fn serve(router: axum::Router, default: &str) {
    use tower_http::{set_header::SetResponseHeaderLayer, timeout::TimeoutLayer};
    let host: std::net::SocketAddr = env::var("HOTEL_BIND")
        .unwrap_or_else(|_| default.to_string())
        .parse()
        .expect("HOTEL_BIND");
    assert!(host.ip().is_loopback(), "use a trusted TLS reverse proxy");
    let listener = tokio::net::TcpListener::bind(host).await.expect("bind");
    let router = router
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(25),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::REFERRER_POLICY,
            axum::http::HeaderValue::from_static("no-referrer"),
        ));
    println!(
        "Daydream Hotel {VERSION} {CHANNEL} {BUILD} listening on {}",
        listener.local_addr().unwrap()
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            #[cfg(unix)]
            {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .unwrap();
                tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        })
        .await
        .expect("server");
}
