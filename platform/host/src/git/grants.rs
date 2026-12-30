//! Local approvals are attached to one verified native account. The
//! encrypted Studio profile never contains the tool secret itself.
use super::*;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;
#[derive(Default)]
pub(crate) struct Book {
    grants: Vec<Grant>,
    pending: Option<Probe>,
    history: Vec<Value>,
}
struct Probe {
    id: String,
    owner: String,
    repository: String,
    until: u64,
    peer: Option<peer::Identity>,
}
impl Probe {
    fn matches(&self, id: &str, owner: &str, repo: &str) -> bool {
        self.id == id && self.owner == owner && self.repository == repo && self.until > now()
    }
}
#[derive(Serialize, Deserialize)]
struct Grant {
    id: String,
    verifier: String,
    tool: String,
    identity: peer::Identity,
    scope: Value,
    binding: Value,
    until: Option<u64>,
    once: bool,
    last: u64,
    #[serde(skip)]
    handshake: Option<(String, u64, (u32, u64))>,
    #[serde(skip)]
    used: bool,
    #[serde(skip)]
    active: Arc<AtomicBool>,
}
pub(super) struct Slot(Arc<AtomicBool>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
impl Grant {
    fn live(&self) -> bool {
        self.until.is_none_or(|until| until > now())
    }
    fn show(&self) -> Value {
        json!({"id":self.id,"tool":self.tool,"identity":self.identity,"scope":self.scope,"binding":self.binding,
      "until":self.until,"once":self.once,"last":self.last,"used":self.used})
    }
    fn take(&mut self, op: &str, session: (u32, u64)) -> Outcome<Slot> {
        let write = ["branches", "tags"]
            .iter()
            .any(|k| self.scope[k].as_array().is_some_and(|v| !v.is_empty()));
        if !self.live()
            || self.used
            || (op.starts_with("write") && !write)
            || self.active.swap(true, Ordering::AcqRel)
        {
            return Err(denied());
        }
        let guard = Slot(self.active.clone());
        if self.once {
            if let Some((prefix, time, start)) = &self.handshake {
                if op != prefix || *time <= now() || *start != session {
                    return Err(denied());
                }
                self.used = true;
            } else if let Some(prefix) = op.strip_suffix("Info") {
                self.handshake = Some((prefix.to_string(), now() + 90, session));
            } else {
                return Err(denied());
            }
        }
        self.last = now();
        Ok(guard)
    }
}
impl Book {
    pub(crate) fn restore(data: Option<Value>) -> Self {
        let Some(data) = data else {
            return Self::default();
        };
        let Some(at) = data["at"].as_u64() else {
            return Self::default();
        };
        let Ok(mut rows) = serde_json::from_value::<Vec<Grant>>(data["rows"].clone()) else {
            return Self::default();
        };
        if at > now() || rows.len() > 32 {
            return Self::default();
        }
        rows.retain(|g| !g.once && g.live() && g.last <= at && g.verifier.len() == 64);
        Self {
            grants: rows,
            pending: None,
            history: data["history"]
                .as_array()
                .cloned()
                .filter(|rows| rows.len() <= 64)
                .unwrap_or_default(),
        }
    }
    pub(crate) fn snapshot(&self) -> Outcome<Value> {
        let rows = self
            .grants
            .iter()
            .filter(|v| v.live() && !v.once)
            .collect::<Vec<_>>();
        Ok(json!({"at":now(),"rows":rows,"history":self.history}))
    }
    pub(super) fn list(&mut self, keep: bool) -> Value {
        let probe = self.pending.as_ref().filter(|p| p.until > now()).map(
            |p| json!({"id":p.id,"repository":p.repository,"until":p.until,"identity":p.peer}),
        );
        json!({"persistent":keep,"probe":probe,"history":self.history,
            "items":self.grants.iter().filter(|g| g.live()).map(Grant::show).collect::<Vec<_>>()})
    }
    pub(super) fn revoke(&mut self, d: &Value) -> Outcome<()> {
        let id = d["id"]
            .as_str()
            .ok_or_else(bad)?
            .parse::<Uuid>()
            .map_err(|_| bad())?
            .to_string();
        if let Some(at) = self.grants.iter().position(|g| g.id == id) {
            let g = self.grants.remove(at);
            self.record(&g, "revoked");
        }
        Ok(())
    }
    fn record(&mut self, grant: &Grant, action: &str) {
        self.history
            .insert(0, json!({"at":now(),"action":action,"access":grant.show()}));
        self.history.truncate(64);
    }
    pub(super) fn prepare(&mut self, repo: &str, owner: &str) -> Outcome<Value> {
        let parts: Vec<_> = repo.split('/').collect();
        if parts.len() != 2
            || repo.ends_with(".git")
            || !parts.iter().all(|s| {
                !s.is_empty()
                    && s.len() <= 100
                    && !matches!(*s, "." | "..")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
        {
            return Err(bad());
        }
        let id = Uuid::new_v4().to_string();
        self.pending = Some(Probe {
            id: id.clone(),
            repository: repo.to_string(),
            owner: owner.to_string(),
            until: now() + 180,
            peer: None,
        });
        Ok(json!({"id":id}))
    }
    pub(super) fn expects(&self, id: &str, owner: &str, repo: &str) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.matches(id, owner, repo) && p.peer.is_none())
    }
    pub(super) fn observe(
        &mut self,
        id: &str,
        owner: &str,
        repo: &str,
        identity: peer::Identity,
    ) -> Outcome<()> {
        if !self.expects(id, owner, repo) {
            return Err(denied());
        }
        self.pending.as_mut().ok_or_else(denied)?.peer = Some(identity);
        Ok(())
    }
    pub(super) fn approved_peer(&self, d: &Value, owner: &str) -> Outcome<&peer::Identity> {
        let id = d["probe"].as_str().ok_or_else(bad)?;
        let repo = d["scope"]["repository"].as_str().ok_or_else(bad)?;
        self.pending
            .as_ref()
            .filter(|p| p.matches(id, owner, repo))
            .and_then(|p| p.peer.as_ref())
            .ok_or_else(denied)
    }
    pub(super) fn grant(&mut self, d: &Value, hash: String, id: String) -> Outcome<Value> {
        let scope = &d["scope"];
        let binding = &d["binding"];
        if (scope["branches"]
            .as_array()
            .is_some_and(|v| v.contains(&binding["primary"]))
            && d["primaryConfirmed"] != true)
            || (scope["tags"].as_array().is_some_and(|v| !v.is_empty())
                && d["tagsConfirmed"] != true)
        {
            return Err(denied());
        }
        let owner = binding["traveler"].as_str().ok_or_else(denied)?;
        let identity = self.approved_peer(d, owner)?.clone();
        let tool = d["tool"]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 100 && !s.chars().any(char::is_control))
            .ok_or_else(bad)?
            .to_owned();
        let (once, until) = match d["lifetime"].as_str() {
            Some("once") => (true, Some(now() + 86400)),
            Some("ongoing") => (false, None),
            Some("timed") | None => (
                false,
                Some(
                    now()
                        + match d.get("hours") {
                            Some(x) => x
                                .as_u64()
                                .filter(|v| (1..=8760).contains(v))
                                .ok_or_else(bad)?,
                            None => 24,
                        } * 3600,
                ),
            ),
            _ => return Err(bad()),
        };
        self.grants
            .retain(|g| g.live() && (!g.used || g.active.load(Ordering::Acquire)));
        if self.grants.len() >= 32 {
            return Err(denied());
        }
        let grant = Grant {
            id,
            tool,
            identity,
            scope: scope.clone(),
            binding: binding.clone(),
            verifier: hash,
            until,
            once,
            handshake: None,
            used: false,
            last: 0,
            active: Default::default(),
        };
        let out = grant.show();
        self.record(&grant, "granted");
        self.grants.push(grant);
        self.pending = None;
        Ok(out)
    }
    pub(super) fn recognizes(&self, hash: &str, repository: &str, owner: &str) -> bool {
        self.grants.iter().any(|g| {
            bool::from(g.verifier.as_bytes().ct_eq(hash.as_bytes()))
                && g.scope["repository"] == repository
                && g.binding["traveler"] == owner
                && g.live()
                && !g.used
        })
    }
    pub(super) fn start(
        &mut self,
        hash: &str,
        repository: &str,
        op: &str,
        owner: &str,
        peer: &peer::Peer,
    ) -> Outcome<(Value, Slot, String)> {
        let grant = self
            .grants
            .iter_mut()
            .find(|g| {
                bool::from(g.verifier.as_bytes().ct_eq(hash.as_bytes()))
                    && g.scope["repository"] == repository
                    && g.binding["traveler"] == owner
                    && g.identity == peer.identity
            })
            .ok_or_else(denied)?;
        let slot = grant.take(op, peer.session)?;
        let value = json!({"op":op,"scope":grant.scope,"binding":grant.binding,"id":grant.id,"until":grant.until});
        Ok((value, slot, grant.id.clone()))
    }
    pub(super) fn valid(&self, id: &str, owner: &str, peer: &peer::Peer) -> bool {
        self.grants.iter().any(|g| {
            g.id == id && g.live() && g.binding["traveler"] == owner && g.identity == peer.identity
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn client(browser: &str, pid: u32) -> peer::Peer {
        peer::Peer {
            identity: peer::Identity {
                executables: vec![format!("{browser}.exe")],
                digest: verifier(browser.as_bytes()),
            },
            session: (pid, 1),
        }
    }
    fn sample(book: &mut Book) -> Value {
        let id = book.prepare("owner/repo", "alice").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        book.observe(&id, "alice", "owner/repo", client("git", 1).identity)
            .unwrap();
        json!({"tool":"Test","probe":id,"scope":{"repository":"owner/repo","tags":[],"branches":[]},"binding":{"primary":"main","traveler":"alice"}})
    }
    #[test]
    fn single_transfer_no_parallel_or_replay() {
        let mut book = Book::default();
        let mut d = sample(&mut book);
        d["lifetime"] = json!("once");
        let hash = "a".repeat(64);
        book.grant(&d, hash.clone(), Uuid::new_v4().to_string())
            .unwrap();
        let start = book
            .start(&hash, "owner/repo", "readInfo", "alice", &client("git", 2))
            .unwrap();
        assert!(
            book.start(&hash, "owner/repo", "read", "alice", &client("git", 2))
                .is_err()
        );
        drop(start);
        assert!(
            book.start(&hash, "owner/repo", "read", "alice", &client("git", 3))
                .is_err()
        );
        assert!(
            book.start(&hash, "owner/repo", "write", "alice", &client("git", 2))
                .is_err()
        );
        drop(
            book.start(&hash, "owner/repo", "read", "alice", &client("git", 2))
                .unwrap(),
        );
        assert!(
            book.start(&hash, "owner/repo", "readInfo", "alice", &client("git", 2))
                .is_err()
        );
        assert!(
            book.snapshot().unwrap()["rows"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn resume_same_grant_with_original_deadline() {
        let mut book = Book::default();
        let mut d = sample(&mut book);
        let hash = "a".repeat(64);
        let soon = now() + 86400;
        let g = book
            .grant(&d, hash.clone(), Uuid::new_v4().to_string())
            .unwrap();
        assert!((soon..=soon + 1).contains(&g["until"].as_u64().unwrap()));
        d = sample(&mut book);
        d["lifetime"] = json!("ongoing");
        let other = "b".repeat(64);
        let permanent = book
            .grant(&d, other.clone(), Uuid::new_v4().to_string())
            .unwrap();
        let mut restored = Book::restore(Some(book.snapshot().unwrap()));
        assert_eq!(restored.list(true)["items"][0], g);
        assert!(
            restored
                .start(&hash, "owner/repo", "read", "alice", &client("git", 2))
                .is_ok()
        );
        restored.revoke(&permanent).unwrap();
        let mut again = Book::restore(Some(restored.snapshot().unwrap()));
        assert!(
            again
                .start(&other, "owner/repo", "read", "alice", &client("git", 2))
                .is_err()
        );
        let mut expired = again.snapshot().unwrap();
        expired["rows"][0]["until"] = json!(now());
        assert!(
            Book::restore(Some(expired))
                .start(&hash, "owner/repo", "read", "alice", &client("git", 2))
                .is_err()
        )
    }
    #[test]
    fn approved_tool_account_repository_and_end_of_life_are_distinct() {
        let mut book = Book::default();
        let mut d = sample(&mut book);
        d["scope"]["branches"] = json!(["topic"]);
        let hash = "a".repeat(64);
        let grant = book
            .grant(&d, hash.clone(), Uuid::new_v4().to_string())
            .unwrap();
        assert!(
            book.grant(&d, hash.clone(), Uuid::new_v4().to_string())
                .is_err()
        );
        let mut restored = Book::restore(Some(book.snapshot().unwrap()));
        for (owner, repo, tool) in [
            ("bob", "owner/repo", "git"),
            ("alice", "other/repo", "git"),
            ("alice", "owner/repo", "editor"),
        ] {
            assert!(
                restored
                    .start(&hash, repo, "writeInfo", owner, &client(tool, 7))
                    .is_err()
            );
        }
        let mut changed = client("git", 2);
        changed.identity.digest = "0".repeat(64);
        assert!(
            restored
                .start(&hash, "owner/repo", "writeInfo", "alice", &changed)
                .is_err()
        );
        let tool = client("git", 9);
        let (request, _slot, id) = restored
            .start(&hash, "owner/repo", "writeInfo", "alice", &tool)
            .unwrap();
        assert_eq!(request["scope"]["branches"], json!(["topic"]));
        assert!(!request.to_string().contains("git.exe"));
        assert!(restored.valid(&id, "alice", &tool));
        restored.revoke(&grant).unwrap();
        assert!(!restored.valid(&id, "alice", &tool));
        assert_eq!(restored.list(true)["history"][0]["action"], "revoked");
    }
    #[test]
    fn probe_is_ephemeral_and_bound_to_login_and_repository() {
        let mut book = Book::default();
        let probe = book.prepare("owner/repo", "alice").unwrap();
        let id = probe["id"].as_str().unwrap();
        assert!(!book.expects(id, "other", "owner/repo"));
        assert!(!book.expects(id, "alice", "owner/other"));
        assert!(book.expects(id, "alice", "owner/repo"));
        assert!(!Book::restore(Some(book.snapshot().unwrap())).expects(id, "alice", "owner/repo"));
        book.observe(id, "alice", "owner/repo", client("git", 1).identity)
            .unwrap();
        assert!(
            book.observe(id, "alice", "owner/repo", client("editor", 2).identity)
                .is_err()
        );
        book.pending.as_mut().unwrap().until = now();
        let d = json!({"probe":id,"scope":{"repository":"owner/repo"}});
        assert!(book.approved_peer(&d, "alice").is_err());
    }
    #[test]
    fn primary_and_tag_need_separate_approvals() {
        let mut book = Book::default();
        let mut d = sample(&mut book);
        d["scope"]["branches"] = json!(["main"]);
        d["scope"]["tags"] = json!(["release"]);
        let issue =
            |b: &mut Book, d: &Value| b.grant(d, "f".repeat(64), Uuid::new_v4().to_string());
        assert!(issue(&mut book, &d).is_err());
        d["primaryConfirmed"] = json!(true);
        assert!(issue(&mut book, &d).is_err());
        d["tagsConfirmed"] = json!(true);
        assert!(issue(&mut book, &d).is_ok());
    }
}
