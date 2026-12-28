//! Native Windows administrator transfer module. No hotel credentials travel
//! through SSH. A fresh local ticket is required after disconnect or restart.
use crate::{Outcome, Shared, check, fail};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "transfer_job.rs"]
mod job;
#[path = "transfer_local.rs"]
mod local;
#[cfg(test)]
#[path = "transfer_tests.rs"]
mod tests;
#[path = "transfer_wire.rs"]
mod wire;
use local::*;
use wire::{Index, Link, Ticket};

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "INVALID_TRANSFER_TICKET";
const DENIED: &str = "TRANSFER_FORBIDDEN";
const CANCELLED: &str = "TRANSFER_CANCELLED";
const EXPIRED: &str = "TRANSFER_DISABLED_OR_EXPIRED";
const SSH: &str = "SSH_CONNECTION_FAILED";
const IO: &str = "TRANSFER_IO";
const BAD: &str = "TRANSFER_INTEGRITY";
const SPACE: &str = "INSUFFICIENT_SPACE";
const INDEX_LIMIT: usize = 64 * 1024 * 1024;
const BLOCK_LIMIT: usize = 1024 * 1024 + 33;
fn ensure(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn valid_id(id: &str) -> bool {
    id.parse::<Uuid>()
        .is_ok_and(|v| !v.is_nil() && v.to_string() == id)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn digest(raw: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, raw);
    d.as_ref().try_into().expect("sha256")
}
fn hash(raw: &[u8]) -> String {
    digest(raw).iter().map(|n| format!("{n:02x}")).collect()
}

#[derive(Default)]
struct Selection {
    ticket: Option<Arc<Ticket>>,
    folder: Option<PathBuf>,
    archive: Option<PathBuf>,
    archive_digest: Option<String>,
    authority: Vec<u8>,
    instance: String,
}
struct Panel {
    owner: Option<(String, String)>,
    context: String,
    local: Weak<crate::Local>,
    /// Serializes native UI and transfer setup without holding a mutex across awaits.
    control: AtomicU8,
    running: std::sync::atomic::AtomicBool,
    settings: Mutex<Selection>,
    progress: Mutex<Value>,
}
const ACTIVE: u8 = 0;
const PAUSE: u8 = 1;
const STOP: u8 = 2;
const BUSY: &str = "TRANSFER_BUSY";
impl Panel {
    fn active(&self) -> Result<()> {
        let s = self.local.upgrade().ok_or(DENIED)?;
        let access = s.access.lock().map_err(|_| DENIED)?;
        ensure(hash(access.ticket.as_bytes()) == self.context, DENIED)
    }
    fn progress(&self, mut v: Value) {
        if let Ok(mut p) = self.progress.lock() {
            if matches!(
                v["phase"].as_str(),
                Some("checking" | "downloading" | "paused" | "saved" | "failed")
            ) && p["need"].is_number()
            {
                v["need"] = p["need"].clone();
                v["free"] = p["free"].clone();
            }
            *p = v;
        }
    }
    fn adjust(&self, phase: &str, done: u64, total: u64) {
        self.progress(json!({"phase":phase,"done":done,"total":total}));
    }
    fn selection(&self) -> Result<std::sync::MutexGuard<'_, Selection>> {
        self.settings.lock().map_err(|_| IO)
    }
    fn status(&self) -> Result<Value> {
        let mut v = self.progress.lock().map_err(|_| IO)?.clone();
        v["busy"] = json!(self.running.load(Ordering::Acquire));
        Ok(v)
    }
    fn begin(&self) -> Result<()> {
        self.running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .map_err(|_| BUSY)?;
        self.control.store(ACTIVE, Ordering::Release);
        Ok(())
    }
    fn stop(&self) {
        self.running.store(false, Ordering::Release);
    }
    fn choose(&self, action: &str, keep: usize) -> Result<Value> {
        self.active()?;
        match action {
            "identity" => Ok(json!({"device":B64.encode(device()?.public_key().as_ref())})),
            "ticket" => {
                let path = choose("选择本次任务的授权文件", false)?;
                let raw = Zeroizing::new(read(&path, 16384)?);
                let t: Ticket = serde_json::from_slice(&raw).map_err(|_| INVALID)?;
                t.validate(&device()?, self.owner.as_ref())?;
                let summary = t.summary()?;
                let mut s = self.selection()?;
                s.authority = t.authority()?;
                s.instance = t.instance.clone();
                s.archive = None;
                s.archive_digest = None;
                s.ticket = Some(Arc::new(t));
                self.progress(json!({"phase":"ready"}));
                Ok(summary)
            }
            "folder" => {
                let p = choose("选择备份目录，每代副本单独保存", true)?;
                let available = free(&p)?;
                self.selection()?.folder = Some(p.clone());
                Ok(json!({"folder":p,"free":available}))
            }
            "import" => {
                let folder = choose("选择要导入或恢复的整包目录", true)?;
                let mut s = self.selection()?;
                let authority = if s.ticket.is_none() {
                    let key = choose("选择独立保管的源签名公钥 source.pub", false)?;
                    ensure(!key.starts_with(&folder), INVALID)?;
                    let raw = read(&key, 32)?;
                    ensure(raw.len() == 32, INVALID)?;
                    raw
                } else {
                    s.authority.clone()
                };
                let (i, raw) = catalog(&folder, &authority)?;
                if let Some(t) = &s.ticket {
                    ensure(
                        t.instance == i.instance
                            && (t.action != "restore" || t.package == i.package),
                        BAD,
                    )?;
                }
                let digest = hash(&raw);
                s.instance = i.instance.clone();
                s.archive = Some(folder.clone());
                s.archive_digest = Some(digest.clone());
                s.authority = authority;
                self.progress(json!({"phase":"selected"}));
                Ok(json!({"archive":folder,"summary":i.summary(),"digest":digest}))
            }
            "history" => {
                let s = self.selection()?;
                let p = s.folder.as_ref().ok_or(IO)?;
                ensure(!s.authority.is_empty(), INVALID)?;
                let mut list = history(p, &s.authority, &s.instance)?;
                let total = list.len();
                list.truncate(128);
                for (n, item) in list.iter_mut().enumerate() {
                    item["protected"] = json!(n < keep);
                }
                Ok(json!({"list":list,"total":total,"free":free(p)?}))
            }
            "reset" => {
                *self.selection()? = Selection::default();
                self.progress(json!({"phase":"idle"}));
                Ok(json!({}))
            }
            _ => Err(INVALID),
        }
    }
}
struct Release(Arc<Panel>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.stop();
    }
}
async fn dispatch(p: Arc<Panel>, input: Value) -> Result<Value> {
    let action = input["action"].as_str().ok_or(INVALID)?;
    match action {
        "pause" | "cancel" if p.running.load(Ordering::Acquire) => {
            p.control.fetch_max(
                if action == "cancel" { STOP } else { PAUSE },
                Ordering::AcqRel,
            );
            return p.status();
        }
        "status" => return p.status(),
        _ => {}
    }
    p.begin()?;
    let lease = Release(p.clone());
    let action = action.to_owned();
    if matches!(action.as_str(), "start" | "cancel" | "verify") {
        let proof = input["fingerprint"].as_str().unwrap_or("").to_owned();
        let package = input["package"].as_str().map(str::to_owned);
        let expected = input["digest"].as_str().map(str::to_owned);
        let prep_panel = p.clone();
        let prep_action = action.clone();
        let job = tokio::task::spawn_blocking(move || {
            job::Job::prepare(
                &prep_panel,
                &prep_action,
                &proof,
                package.as_deref(),
                expected,
            )
        })
        .await
        .map_err(|_| IO)??;
        p.progress(json!({"phase":"confirm"}));
        let worker = p.clone();
        tokio::spawn(async move {
            let p = worker;
            let _lease = lease;
            let result = job.run(&p).await;
            match result {
                Ok(v) => p.progress(v),
                Err("PAUSED") => p.progress(json!({"phase":"paused"})),
                Err(CANCELLED) => p.progress(json!({"phase":"cancelled"})),
                Err(e) => p.progress(json!({"phase":"failed","error":e})),
            }
        });
        return p.status();
    }
    let keep = input["keep"].as_u64().unwrap_or(3).clamp(1, 128) as usize;
    // A thread with its own COM apartment avoids using the Tokio worker's COM
    // state, which other modules may have already initialized differently.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("backup-picker".to_owned())
        .spawn(move || {
            let out = p.choose(&action, keep);
            drop(lease);
            let _ = tx.send(out);
        })
        .map_err(|_| IO)?;
    rx.await.map_err(|_| IO)?
}
fn panel(s: &Shared, owner: Option<(String, String)>) -> Result<Arc<Panel>> {
    static CURRENT: OnceLock<Mutex<Option<Arc<Panel>>>> = OnceLock::new();
    let context = hash(s.access.lock().map_err(|_| DENIED)?.ticket.as_bytes());
    let mut guard = CURRENT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| IO)?;
    if let Some(p) = &*guard {
        if p.owner == owner && p.context == context {
            return Ok(p.clone());
        }
        p.control.store(PAUSE, Ordering::Release);
    }
    let p = Arc::new(Panel {
        owner,
        context,
        local: Arc::downgrade(s),
        control: AtomicU8::new(ACTIVE),
        running: false.into(),
        settings: Mutex::new(Selection::default()),
        progress: Mutex::new(json!({"phase":"idle"})),
    });
    *guard = Some(p.clone());
    Ok(p)
}
pub(super) async fn handle(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    if s.product != "admin" {
        return Err(fail(StatusCode::FORBIDDEN, DENIED));
    }
    let owner = {
        let guard = s.connection.lock().await;
        check(&s, &h)?;
        if let Some(c) = guard.as_ref().filter(|v| v.session.is_some()) {
            c.binding.verify(&h)?;
            Some((
                c.instance.clone(),
                c.binding.owner.clone().ok_or_else(crate::signed_out)?,
            ))
        } else {
            None
        }
    };
    let refusal = |e| fail(StatusCode::CONFLICT, e);
    let p = panel(&s, owner).map_err(refusal)?;
    let response = dispatch(p, v).await.map_err(refusal)?;
    check(&s, &h)?;
    Ok(Json(response))
}
