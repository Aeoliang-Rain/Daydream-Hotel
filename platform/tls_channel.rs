//! One account's browser-to-identity TLS stream. No target address or plaintext
//! is carried in the outer protocol. Both hops have fixed HTTP routes.
use axum::http::{HeaderMap, StatusCode, Version, header};
use hyper_util::rt::TokioIo;
use std::{sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

pub const PROTOCOL: &str = "ddh-identity-tls-v1";

pub struct Window {
    slots: Arc<Semaphore>,
    end: watch::Sender<()>,
}

impl Window {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::with_limit(8)
    }
    pub fn with_limit(limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit.max(1))),
            end: watch::channel(()).0,
        }
    }
    pub fn acquire(&self, ttl: Duration) -> Option<Lease> {
        Some(Lease {
            _slot: self.slots.clone().try_acquire_owned().ok()?,
            end: self.end.subscribe(),
            deadline: tokio::time::Instant::now() + ttl.min(Duration::from_secs(300)),
        })
    }
}
pub struct Lease {
    _slot: OwnedSemaphorePermit,
    end: watch::Receiver<()>,
    deadline: tokio::time::Instant,
}
impl Lease {
    pub async fn run<T>(mut self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            _=self.end.changed()=>None,
            _=tokio::time::sleep_until(self.deadline)=>None,
            value=work=>Some(value)
        }
    }
}

pub(crate) fn accepts(h: &HeaderMap) -> bool {
    h.get_all(header::UPGRADE).iter().count() == 1
        && h.get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(PROTOCOL.as_bytes()))
        && h.get_all(header::CONNECTION).iter().any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
}

pub async fn open(req: reqwest::RequestBuilder) -> Option<reqwest::Upgraded> {
    let r = req
        .version(Version::HTTP_11)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, PROTOCOL)
        .send()
        .await
        .ok()?;
    if r.status() != StatusCode::SWITCHING_PROTOCOLS || !accepts(r.headers()) {
        return None;
    }
    r.upgrade().await.ok()
}

pub fn relay(lease: Lease, incoming: hyper::upgrade::OnUpgrade, mut outgoing: reqwest::Upgraded) {
    tokio::spawn(lease.run(async move {
        if let Ok(stream) = incoming.await {
            let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(stream), &mut outgoing).await;
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bounded_and_revoked_on_drop() {
        let w = Window::new();
        let mut open: Vec<_> = (0..8)
            .map(|_| w.acquire(Duration::from_secs(300)).unwrap())
            .collect();
        assert!(w.acquire(Duration::from_secs(30)).is_none());
        drop(open.pop());
        let slot = w.acquire(Duration::from_secs(30)).unwrap();
        assert_eq!(slot.run(async { 3 }).await, Some(3));
        let slot = w.acquire(Duration::from_secs(30)).unwrap();
        drop(w);
        assert_eq!(slot.run(async { 7 }).await, None);
    }

    #[tokio::test]
    async fn custom_limit_enforces_exact_concurrency_bound() {
        let w = Window::with_limit(6);
        let mut open: Vec<_> = (0..6)
            .map(|_| w.acquire(Duration::from_secs(30)).unwrap())
            .collect();
        assert!(w.acquire(Duration::from_secs(30)).is_none());
        drop(open.pop());
        let replacement = w.acquire(Duration::from_secs(30)).unwrap();
        assert_eq!(replacement.run(async { 42 }).await, Some(42));
        let held = w.acquire(Duration::from_secs(30)).unwrap();
        drop(w);
        assert_eq!(held.run(async { 99 }).await, None);
    }
}
