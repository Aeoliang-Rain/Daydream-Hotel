//! Revocation belongs to the product process. A disconnected request must
//! neither cancel it nor cause a later attempt to use a different route.
use super::*;
use std::sync::{Weak, atomic::AtomicBool};
use tokio::sync::{Semaphore, watch};

const LIMIT: usize = 1024;
const MAX_RECEIPTS: usize = 32_768;
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(super) struct Receipt(watch::Receiver<Option<bool>>);

impl Receipt {
    fn ready(done: bool) -> Self {
        Self(watch::channel(Some(done)).1)
    }

    // Report the first attempt. A later logout with the same opaque receipt
    // can observe completion without starting another retry chain.
    pub(super) async fn confirmed(mut self) -> bool {
        if self.0.borrow_and_update().is_none() {
            let _ = tokio::time::timeout(TIMEOUT, self.0.changed()).await;
        }
        *self.0.borrow() == Some(true)
    }
}

pub(super) struct Registry {
    callbacks: Mutex<HashMap<String, bool>>,
    receipts: Mutex<HashMap<String, (u64, Receipt)>>,
    queue: Arc<Semaphore>,
    workers: Semaphore,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            callbacks: Mutex::default(),
            receipts: Mutex::default(),
            queue: Arc::new(Semaphore::new(256)),
            workers: Semaphore::new(16),
        }
    }
}

impl Registry {
    pub(super) fn prune(&self) {
        let t = now();
        self.receipts
            .lock()
            .unwrap()
            .retain(|_, (until, r)| *until > t && *r.0.borrow() != Some(true));
    }

    pub(super) fn status(&self, key: &str) -> Option<Receipt> {
        self.receipts
            .lock()
            .unwrap()
            .get(key)
            .filter(|(until, _)| *until > now())
            .map(|(_, r)| r.clone())
    }

    pub(super) fn cancel_callback(&self, key: &str) -> Option<Receipt> {
        let mut callbacks = self.callbacks.lock().unwrap();
        let cancelled = callbacks.get_mut(key)?;
        *cancelled = true;
        Some(Receipt::ready(false))
    }
}

enum Job {
    Ticket(String, Option<Arc<web::Route>>),
    Visit(Session),
}

#[derive(PartialEq, Eq, Debug)]
enum ResultKind {
    Confirmed,
    Temporary,
    Rejected,
}

fn classify(status: u16, body: &Value) -> ResultKind {
    match status {
        200 if body["closed"] == true => ResultKind::Confirmed,
        408 | 429 | 500 | 502..=504 => ResultKind::Temporary,
        409 if body["error"] == "CONFLICT" => ResultKind::Temporary,
        _ => ResultKind::Rejected,
    }
}

impl Job {
    async fn send(&self, site: &Site) -> ResultKind {
        let Ok(_permit) = site.retirements.workers.acquire().await else {
            return ResultKind::Rejected;
        };
        match self {
            Self::Ticket(handle, route) => {
                // Ignore and discard all login proofs. Never repeat a callback.
                if site.retire_on(handle, route.as_ref()).await.is_some() {
                    ResultKind::Confirmed
                } else {
                    ResultKind::Temporary
                }
            }
            Self::Visit(auth) => {
                let reply = site
                    .send_with_timeout(auth, "endCloudLogin", Value::Null, None, false, TIMEOUT)
                    .await;
                let response = match reply {
                    Ok(r) => r,
                    Err(Fault(code, _)) => return classify(code, &Value::Null),
                };
                let status = response.status().as_u16();
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                    .unwrap_or_default();
                classify(status, &body)
            }
        }
    }
}

fn schedule(site: &Shared, job: Job, keys: &[String], expires: u64) -> Receipt {
    let (signal, state) = watch::channel(None);
    let receipt = Receipt(state);
    {
        let mut records = site.retirements.receipts.lock().unwrap();
        let t = now();
        if let Some((_, prior)) = keys
            .iter()
            .filter_map(|k| records.get(k))
            .find(|(until, _)| *until > t)
        {
            return prior.clone();
        }
        // Retain only digests and completion signals, never credentials.
        if records.len() + keys.len() <= MAX_RECEIPTS {
            for key in keys {
                records.insert(key.clone(), (expires.max(t + 30), receipt.clone()));
            }
        }
    }
    let Ok(slot) = site.retirements.queue.clone().try_acquire_owned() else {
        signal.send_replace(Some(false));
        return receipt;
    };
    let site = site.clone();
    tokio::spawn(async move {
        let _slot = slot;
        for delay in [0, 350, 1500] {
            if delay != 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                if expires <= now() {
                    break;
                }
            }
            let result = tokio::time::timeout(TIMEOUT, job.send(&site))
                .await
                .unwrap_or(ResultKind::Temporary);
            signal.send_replace(Some(result == ResultKind::Confirmed));
            if result != ResultKind::Temporary {
                break;
            }
        }
    });
    receipt
}

pub(super) fn ticket(
    site: &Shared,
    handle: String,
    route: Option<Arc<web::Route>>,
    expires: u64,
) -> Receipt {
    let key = digest(handle.as_bytes());
    schedule(site, Job::Ticket(handle, route), &[key], expires)
}

pub(super) fn visit(site: &Shared, prior: Session, keys: &[String]) -> Receipt {
    prior.community.close();
    if let Some(info) = &prior.interaction {
        info.close();
    }
    prior.push_wake.send_modify(|n| *n = n.wrapping_add(1));
    if site.product != "traveler" && prior.interaction.is_none() && prior.operation.is_none() {
        return Receipt::ready(true);
    }
    let expires = prior.expires;
    schedule(site, Job::Visit(prior), keys, expires)
}

// Removal from the pending map and entry into this registry share the pending
// lock. Logout can therefore also invalidate a callback awaiting its upstream.
pub(super) struct Callback {
    site: Shared,
    key: String,
    native: bool,
    ticket: Option<(String, Option<Arc<web::Route>>, u64)>,
}

impl Callback {
    pub(super) fn start(site: &Shared, handle: &str, pending: &Pending) -> Res<Self> {
        let key = digest(handle.as_bytes());
        if !pending.web {
            let mut callbacks = site.retirements.callbacks.lock().unwrap();
            if callbacks.len() >= LIMIT {
                return Err(Fault(429, "BUSY"));
            }
            callbacks.insert(key.clone(), false);
        }
        Ok(Self {
            site: site.clone(),
            key,
            native: !pending.web,
            ticket: Some((
                handle.to_owned(),
                pending.web_route.clone(),
                pending.expires,
            )),
        })
    }

    pub(super) fn finished(&mut self) {
        self.ticket = None;
    }

    pub(super) fn check(&self) -> Res<()> {
        if self.native
            && self
                .site
                .retirements
                .callbacks
                .lock()
                .unwrap()
                .get(&self.key)
                != Some(&false)
        {
            return Err(Fault(401, "LOGIN_EXPIRED"));
        }
        Ok(())
    }
}

impl Drop for Callback {
    fn drop(&mut self) {
        if let Some((handle, route, expires)) = self.ticket.take() {
            ticket(&self.site, handle, route, expires);
        }
        if self.native {
            self.site
                .retirements
                .callbacks
                .lock()
                .unwrap()
                .remove(&self.key);
        }
    }
}

// Owned by exactly one preview or stage. Dropping a future, evicting a stale
// stage, and rejecting an activation all have the same cleanup semantics.
pub(super) struct Guard {
    site: Weak<Site>,
    auth: Session,
    keys: Vec<String>,
    requested: AtomicBool,
    released: AtomicBool,
}

impl Guard {
    pub(super) fn new(site: &Shared, auth: &Session, handle: &str) -> Self {
        Self {
            site: Arc::downgrade(site),
            auth: auth.clone(),
            keys: vec![digest(handle.as_bytes())],
            requested: AtomicBool::new(false),
            released: AtomicBool::new(false),
        }
    }

    pub(super) fn remember(&mut self, id: String) {
        self.keys.push(id);
    }

    pub(super) fn matches(&self, id: &str) -> bool {
        self.keys.iter().any(|k| k == id)
    }

    pub(super) fn activating(&self) {
        self.requested.store(true, Ordering::Release);
    }

    pub(super) fn disarm(&self) {
        self.released.store(true, Ordering::Release);
    }

    pub(super) fn cancel(&self) -> Receipt {
        if self.released.swap(true, Ordering::AcqRel) {
            return Receipt::ready(false);
        }
        let Some(site) = self.site.upgrade() else {
            return Receipt::ready(false);
        };
        let mut auth = self.auth.clone();
        if !self.requested.load(Ordering::Acquire) {
            auth.interaction = None;
            if auth.operation.is_none() {
                return Receipt::ready(true);
            }
        }
        visit(&site, auth, &self.keys)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_closed_login_is_a_successful_retirement() {
        assert_eq!(
            classify(200, &json!({"closed":true})),
            ResultKind::Confirmed
        );
        for code in [200, 202, 204, 301, 401, 403, 409] {
            assert_eq!(classify(code, &json!({})), ResultKind::Rejected);
        }
        for code in [408, 429, 500, 502, 503, 504] {
            assert_eq!(classify(code, &Value::Null), ResultKind::Temporary);
        }
        assert_eq!(
            classify(409, &json!({"error":"CONFLICT"})),
            ResultKind::Temporary
        );
    }

    #[tokio::test]
    async fn pending_receipt_reports_completion_only_for_the_original_attempt() {
        let registry = Registry::default();
        let (signal, state) = watch::channel(Some(false));
        registry
            .receipts
            .lock()
            .unwrap()
            .insert("attempt".into(), (now() + 60, Receipt(state)));
        assert!(registry.status("different").is_none());
        assert!(!registry.status("attempt").unwrap().confirmed().await);
        signal.send_replace(Some(true));
        assert!(registry.status("attempt").unwrap().confirmed().await);
        registry.prune();
        assert!(registry.status("attempt").is_none());
    }
}
