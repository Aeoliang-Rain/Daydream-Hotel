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
    collections::HashMap,
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
/// Constant-time equality for opaque secrets, tokens, digests, nonces, and CSRF/context values.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}
pub fn check(h: &HeaderMap, name: &str, expected: &str) -> Res<()> {
    let valid = h
        .get(name)
        .is_some_and(|v| ct_eq_bytes(v.as_bytes(), expected.as_bytes()));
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
#[derive(Clone, Copy)]
pub(crate) struct PeerAddr(pub SocketAddr);

/// Extracts the effective client IP for rate limiting.
/// Trusts `X-Real-IP` ONLY when the TCP peer is loopback (trusted reverse proxy).
/// Never trusts raw `X-Forwarded-For`.
pub(crate) fn client_ip(peer: Option<PeerAddr>, h: &HeaderMap) -> IpAddr {
    let peer_ip = peer.map(|p| p.0.ip());
    if peer_ip.is_none_or(|ip| ip.is_loopback())
        && let Some(raw) = h.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Ok(parsed) = raw.trim().parse::<IpAddr>()
    {
        return parsed;
    }
    peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

const RATE_KEYS: usize = 4096;
const RATE_FALLBACK: usize = 256;

struct RateState {
    exact: HashMap<u64, (Instant, u32)>,
    // A full table must not close admission to every new caller. Share a fixed
    // overflow budget, without evicting active counters or scanning per request.
    overflow: Box<[(Instant, u32)]>,
    total: (Instant, u32),
    swept: Instant,
}

pub(crate) struct RateLimiter {
    limit: u32,
    window: Duration,
    state: Mutex<RateState>,
}
impl RateLimiter {
    pub(crate) fn new(limit: u32, window: Duration) -> Self {
        let now = Instant::now();
        Self {
            limit,
            window,
            state: Mutex::new(RateState {
                exact: HashMap::new(),
                overflow: vec![(now, 0); RATE_FALLBACK].into_boxed_slice(),
                total: (now, 0),
                swept: now,
            }),
        }
    }

    pub(crate) fn allow(&self, ip: IpAddr) -> bool {
        self.admit((0u8, ip), Instant::now())
    }

    // Only for a server-resolved login owner, never a request-supplied name.
    pub(crate) fn allow_owner(&self, account: &str) -> bool {
        self.admit((1u8, account), Instant::now())
    }

    fn admit(&self, key: impl std::hash::Hash, now: Instant) -> bool {
        use std::hash::BuildHasher;
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if now.duration_since(state.total.0) >= self.window {
            state.total = (now, 0);
        }
        if state.total.1 >= self.limit.saturating_mul(RATE_KEYS as u32) {
            return false;
        }
        if state.exact.len() >= RATE_KEYS && now.duration_since(state.swept) >= self.window / 8 {
            state
                .exact
                .retain(|_, (start, _)| now.duration_since(*start) < self.window);
            state.swept = now;
        }
        let hash = state.exact.hasher().hash_one(key);
        let entry = if state.exact.len() < RATE_KEYS || state.exact.contains_key(&hash) {
            state.exact.entry(hash).or_insert((now, 0))
        } else {
            &mut state.overflow[hash as usize % RATE_FALLBACK]
        };
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }
        entry.1 += 1;
        state.total.1 += 1;
        true
    }
    pub(crate) fn prune(&self) {
        if let Ok(mut state) = self.state.lock() {
            let now = Instant::now();
            state
                .exact
                .retain(|_, (start, _)| now.duration_since(*start) < self.window);
            state.swept = now;
        }
    }
}

pub(crate) async fn serve_listener(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    max_connections: usize,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::{
        rt::{TokioIo, TokioTimer},
        service::TowerToHyperService,
    };

    let slots = Arc::new(tokio::sync::Semaphore::new(max_connections));
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            _ = &mut shutdown => break,
            res = listener.accept() => res,
        };
        let Ok((stream, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let app = router.clone().layer(axum::Extension(PeerAddr(peer)));
        tokio::spawn(async move {
            let _permit = permit;
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(65536)
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
                .with_upgrades()
                .await;
        });
    }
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
    serve_listener(listener, router, 1024, async {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    })
    .await;
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;
    #[test]
    fn client_ip_ignores_x_forwarded_for_and_trusts_x_real_ip_only_from_loopback() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        let loop_peer = Some(PeerAddr("127.0.0.1:5000".parse().unwrap()));
        assert_eq!(client_ip(loop_peer, &h), IpAddr::V4(Ipv4Addr::LOCALHOST));

        h.insert("x-real-ip", "198.51.100.42".parse().unwrap());
        assert_eq!(client_ip(loop_peer, &h), "198.51.100.42".parse::<IpAddr>().unwrap());

        let remote_peer = Some(PeerAddr("192.0.2.7:5000".parse().unwrap()));
        assert_eq!(client_ip(remote_peer, &h), "192.0.2.7".parse::<IpAddr>().unwrap());
    }
    #[test]
    fn saturated_limits_keep_active_quotas_and_admit_new_callers() {
        let limiter = RateLimiter::new(3, Duration::from_secs(60));
        let start = Instant::now();
        for key in 0..RATE_KEYS {
            assert!(limiter.admit(key, start));
        }
        for key in [0usize, RATE_KEYS] {
            let spent = usize::from(key == 0);
            for _ in spent..3 {
                assert!(limiter.admit(key, start));
            }
            assert!(!limiter.admit(key, start));
        }
        assert_eq!(limiter.state.lock().unwrap().exact.len(), RATE_KEYS);
        assert!(limiter.admit(RATE_KEYS, start + Duration::from_secs(61)));
        assert_eq!(limiter.state.lock().unwrap().exact.len(), 1);
    }
    #[test]
    fn trusted_login_owners_have_independent_limits() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        assert!(limiter.allow_owner("one"));
        assert!(!limiter.allow_owner("one"));
        assert!(limiter.allow_owner("two"));
        assert!(limiter.allow(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    #[test]
    fn shared_network_owners_enter_concurrently_and_recover_next_window() {
        let owners = ["alice", "bob", "carol", "dave"];
        let network: IpAddr = "192.0.2.8".parse().unwrap();
        let window = Duration::from_secs(60);
        let limiter = RateLimiter::new(owners.len() as u32, window);
        let ready = std::sync::Barrier::new(owners.len());

        let outcomes = std::thread::scope(|scope| {
            let mut calls = Vec::new();
            for owner in owners {
                let ready = &ready;
                let limiter = &limiter;
                calls.push(scope.spawn(move || {
                    ready.wait();
                    let start = Instant::now();
                    let allowed = limiter.allow(network) && limiter.allow_owner(owner);
                    (allowed, start.elapsed())
                }));
            }
            calls
                .into_iter()
                .map(|call| call.join().unwrap())
                .collect::<Vec<_>>()
        });
        let refused = outcomes.iter().filter(|(allowed, _)| !allowed).count();
        let longest = outcomes.iter().map(|(_, elapsed)| elapsed).max().unwrap();
        eprintln!(
            "shared network: {} owners, {refused} refused, max local admission {longest:?}",
            owners.len()
        );
        assert_eq!(refused, 0);
        assert!(!limiter.allow(network));
        assert!(limiter.allow_owner(owners[0]));

        // Advance the test clock without holding a real connection open.
        let next = Instant::now() + window;
        for owner in owners {
            assert!(limiter.admit((0u8, network), next));
            assert!(limiter.admit((1u8, owner), next));
        }
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.exact.len(), owners.len() + 1);
        assert_eq!(state.total.1, (owners.len() * 2) as u32);
    }
    #[test]
    fn rate_limiter_enforces_per_ip_window() {
        let rl = RateLimiter::new(2, Duration::from_secs(60));
        let ip_a: IpAddr = "198.51.100.1".parse().unwrap();
        let ip_b: IpAddr = "198.51.100.2".parse().unwrap();
        assert!(rl.allow(ip_a));
        assert!(rl.allow(ip_a));
        assert!(!rl.allow(ip_a));
        assert!(rl.allow(ip_b));
    }
    #[test]
    fn constant_time_helpers_match_exact_bytes_and_strings() {
        assert!(ct_eq_bytes(b"secret-token", b"secret-token"));
        assert!(!ct_eq_bytes(b"secret-token", b"secret-tokeN"));
        assert!(!ct_eq_bytes(b"secret-token", b"secret-token2"));
        assert!(ct_eq_bytes(b"", b""));
        assert!(ct_eq_str("abc123", "abc123"));
        assert!(!ct_eq_str("abc123", "abc124"));
        assert!(!ct_eq_str("abc123", "abc12"));
        let mut h = HeaderMap::new();
        h.insert("x-test-secret", "val-123".parse().unwrap());
        assert!(check(&h, "x-test-secret", "val-123").is_ok());
        assert!(check(&h, "x-test-secret", "val-124").is_err());
        assert!(check(&h, "x-missing", "val-123").is_err());
    }
}
