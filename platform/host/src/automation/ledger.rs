//! Durable grants and delivery receipts for one device, saved profile, and
//! hotel login. No tool secret, guest output, screenshots or jobs on disk.
use super::*;
use profiles::offline::Vault;
use serde::{Deserialize, Serialize};
const YEAR: u64 = 365 * 86400;
const FILE: &str = "automation-v1";
pub(super) struct Store {
    vault: Vault,
    login: String,
}
pub(super) struct Receipt {
    verifier: String,
    request: String,
    until: Instant,
    state: String,
}
#[derive(Serialize, Deserialize)]
struct Record {
    pairing: String,
    verifier: String,
    caller: String,
    scope: Scope,
    expires: u64,
    paused: bool,
    limit: usize,
    recent: Vec<u64>,
    seen: BTreeMap<String, String>,
}
#[derive(Serialize, Deserialize)]
struct Ledger {
    login: String,
    at: u64,
    views_paused: bool,
    tools: Vec<Record>,
}
fn storage() -> Fault {
    fail(StatusCode::SERVICE_UNAVAILABLE, "GRANT_STORAGE_UNAVAILABLE")
}
impl Hub {
    pub(crate) fn prepare_restore(
        &self,
        profile: &profiles::Binding,
        cookie: &str,
    ) -> Option<(Vault, String)> {
        if self.store.is_some() || !profile.keeps_login() {
            return None;
        }
        let vault = profile.vault()?;
        let login = hash(cookie.as_bytes());
        Some((vault, login))
    }
    pub(crate) fn apply_restored(
        &mut self,
        vault: Vault,
        login: String,
        loaded: std::result::Result<Option<Value>, &'static str>,
    ) {
        if self.store.is_some() {
            return;
        }
        match loaded {
            Ok(Some(value)) => {
                let Ok(ledger) = serde_json::from_value::<Ledger>(value) else {
                    self.storage_error = true;
                    return;
                };
                if ledger.login == login && !self.import(ledger, seconds()) {
                    self.storage_error = true;
                    return;
                }
            }
            Ok(None) => {}
            Err(_) => {
                self.storage_error = true;
                return;
            }
        }
        self.store = Some(Store { vault, login });
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn restore(&mut self, profile: &profiles::Binding, cookie: &str) {
        if let Some((vault, login)) = self.prepare_restore(profile, cookie) {
            let loaded = vault.load(FILE);
            self.apply_restored(vault, login, loaded);
        }
    }
    fn import(&mut self, ledger: Ledger, now: u64) -> bool {
        if ledger.at > now || ledger.tools.len() > 2 {
            return false;
        }
        let mut verified = BTreeMap::new();
        for mut row in ledger.tools {
            if row.expires <= now {
                continue;
            }
            if row.expires - now > YEAR
                || !(1..=60).contains(&row.limit)
                || row.seen.len() > 4096
                || row.recent.len() > row.limit
                || row.verifier.len() != 43
                || Uuid::parse_str(&row.pairing).is_err()
                || row
                    .scope
                    .actions
                    .values()
                    .any(|a| a["sideEffect"] == "write" || !safe_contract(a))
                || verified.contains_key(&row.pairing)
            {
                return false;
            }
            // Persist the request before dispatch. Unfinished work is never
            // reissued after an interruption, even for idempotent actions.
            for state in row.seen.values_mut() {
                if state == "pending" {
                    *state = "unknown".into()
                }
            }
            let base = Instant::now();
            let times = row
                .recent
                .into_iter()
                .filter(|at| now.saturating_sub(*at) <= 60)
                .map(|at| {
                    base.checked_sub(Duration::from_secs(
                        now.saturating_sub(at).saturating_sub(1),
                    ))
                    .unwrap_or(base)
                })
                .collect();
            verified.insert(
                row.pairing,
                Tool {
                    label: row.caller,
                    until: base + Duration::from_secs(row.expires - now),
                    key: row.verifier,
                    grant: Some(Grant {
                        live: Arc::new(AtomicBool::new(!row.paused)),
                        paused: row.paused,
                        once: false,
                        expires: Some(row.expires),
                        frequency: row.limit,
                        times,
                        scope: row.scope,
                        seen: row.seen,
                        inflight: None,
                    }),
                },
            );
        }
        self.tools.extend(verified);
        self.views_paused = ledger.views_paused;
        true
    }
    pub(super) fn durable(&self, key: &str) -> bool {
        self.tools
            .get(key)
            .and_then(|t| t.grant.as_ref())
            .is_some_and(|g| g.expires.is_some())
    }
    fn snapshot(&self, login: String, now: u64) -> Ledger {
        let tools = self
            .tools
            .iter()
            .filter_map(|(k, t)| {
                let g = t.grant.as_ref()?;
                let expires = g.expires?;
                if expires <= now || t.until <= Instant::now() {
                    return None;
                }
                let recent = g
                    .times
                    .iter()
                    .filter_map(|at| {
                        let elapsed = at.elapsed().as_secs();
                        (elapsed < 60).then(|| now.saturating_sub(elapsed))
                    })
                    .collect();
                Some(Record {
                    pairing: k.clone(),
                    verifier: t.key.clone(),
                    caller: t.label.clone(),
                    scope: g.scope.clone(),
                    expires,
                    paused: g.paused,
                    limit: g.frequency,
                    recent,
                    seen: g.seen.clone(),
                })
            })
            .collect();
        Ledger {
            login,
            at: now,
            tools,
            views_paused: self.views_paused,
        }
    }
    pub(super) fn prepare_sync(&self) -> Outcome<(Vault, Arc<tokio::sync::Mutex<()>>, Value)> {
        let store = self.store.as_ref().ok_or_else(storage)?;
        let ledger = self.snapshot(store.login.clone(), seconds());
        let data = serde_json::to_value(ledger).map_err(|_| storage())?;
        Ok((store.vault.clone(), self.ledger_io.clone(), data))
    }
    pub(super) fn mark_storage_error(&mut self) {
        self.storage_error = true;
        for tool in self.tools.values_mut() {
            if let Some(g) = &mut tool.grant
                && g.expires.is_some()
            {
                g.live.store(false, Ordering::Release);
                g.paused = true;
            }
        }
    }
    pub(super) fn clear_storage_error(&mut self) {
        self.storage_error = false;
    }
    pub(super) fn sync(&mut self) -> Outcome<()> {
        let (vault, _, data) = self.prepare_sync()?;
        if vault.save_grants(FILE, data).is_err() {
            self.mark_storage_error();
            return Err(storage());
        }
        self.clear_storage_error();
        Ok(())
    }
}
pub(super) async fn sync_ledger(
    s: &Shared,
    session_gen: u64,
    io: Arc<tokio::sync::Mutex<()>>,
) -> Outcome<()> {
    // Serialize all ledger disk writes per account without holding `s.connection.lock()`.
    // Re-snapshot AFTER acquiring `io` so a delayed writer can never overwrite a later revoke.
    let _io_guard = io.lock().await;
    let (vault, data) = {
        let lock = s.connection.lock().await;
        let Some(c) = lock.as_ref().filter(|c| c.session_gen == session_gen) else {
            return Err(stale());
        };
        let (vault, _, data) = c.automation.prepare_sync()?;
        (vault, data)
    };
    let saved = tokio::task::spawn_blocking(move || vault.save_grants(FILE, data))
        .await
        .unwrap_or(Err("LOCAL_STORAGE_UNAVAILABLE"));
    let mut lock = s.connection.lock().await;
    if let Some(c) = lock.as_mut().filter(|c| c.session_gen == session_gen) {
        if saved.is_err() {
            c.automation.mark_storage_error();
            return Err(storage());
        }
        c.automation.clear_storage_error();
    }
    if saved.is_err() {
        return Err(storage());
    }
    Ok(())
}
impl Hub {
    pub(super) fn remember(&mut self, key: &str, request: &str, state: &str) {
        let Some(t) = self.tools.get(key) else { return };
        if self.receipts.len() >= 64 {
            self.receipts.pop_front();
        }
        self.receipts.push_back(Receipt {
            verifier: t.key.clone(),
            request: request.to_string(),
            until: Instant::now() + Duration::from_secs(600),
            state: state.into(),
        });
    }
    pub(super) fn receipt(&mut self, h: &HeaderMap, request: &str) -> Outcome<Value> {
        let key = verifier(h)?;
        self.receipts.retain(|r| r.until > Instant::now());
        if let Some(r) = self.receipts.iter().find(|r| {
            bool::from(key.as_bytes().ct_eq(r.verifier.as_bytes())) && r.request == request
        }) {
            return Ok(json!({"state":r.state}));
        }
        let k = self.identity(h)?;
        let state = self
            .tools
            .get(&k)
            .and_then(|t| t.grant.as_ref())
            .and_then(|g| g.seen.get(request))
            .ok_or_else(denied)?;
        Ok(json!({"state":state}))
    }
}
pub(super) fn verifier(h: &HeaderMap) -> Outcome<String> {
    let auth = h
        .get(header::AUTHORIZATION)
        .and_then(|a| a.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| s.len() == 48 && s.starts_with("dhr1_"))
        .ok_or_else(denied)?;
    Ok(hash(auth.as_bytes()))
}
