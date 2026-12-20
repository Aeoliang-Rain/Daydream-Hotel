//! Local approvals are attached to one verified native account. The
//! encrypted Studio profile never contains the tool secret itself.
use super::*;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;
#[derive(Default)]
pub(crate) struct Book(Vec<Grant>);
#[derive(Serialize, Deserialize)]
struct Grant {
    id: String,
    verifier: String,
    tool: String,
    scope: Value,
    binding: Value,
    until: Option<u64>,
    once: bool,
    last: u64,
    #[serde(skip)]
    handshake: Option<(String, u64)>,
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
        json!({"id":self.id,"tool":self.tool,"scope":self.scope,"binding":self.binding,
      "until":self.until,"once":self.once,"last":self.last,"used":self.used})
    }
    fn take(&mut self, op: &str) -> Outcome<Slot> {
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
            if let Some((prefix, time)) = &self.handshake {
                if op != prefix || *time <= now() {
                    return Err(denied());
                }
                self.used = true;
            } else if let Some(prefix) = op.strip_suffix("Info") {
                self.handshake = Some((prefix.to_string(), now() + 90));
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
        Self(rows)
    }
    pub(crate) fn snapshot(&self) -> Outcome<Value> {
        let rows = self
            .0
            .iter()
            .filter(|v| v.live() && !v.once)
            .collect::<Vec<_>>();
        Ok(json!({"at":now(),"rows":rows}))
    }
    pub(super) fn list(&mut self, keep: bool) -> Value {
        self.0.retain(Grant::live);
        json!({"persistent":keep,"items":self.0.iter().map(Grant::show).collect::<Vec<_>>()})
    }
    pub(super) fn revoke(&mut self, d: &Value) -> Outcome<()> {
        let id = d["id"]
            .as_str()
            .ok_or_else(bad)?
            .parse::<Uuid>()
            .map_err(|_| bad())?
            .to_string();
        self.0.retain(|v| v.id != id);
        Ok(())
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
        self.0
            .retain(|g| g.live() && (!g.used || g.active.load(Ordering::Acquire)));
        if self.0.len() >= 32 {
            return Err(denied());
        }
        let grant = Grant {
            id,
            tool,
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
        self.0.push(grant);
        Ok(out)
    }
    pub(super) fn start(
        &mut self,
        hash: &str,
        repository: &str,
        op: &str,
    ) -> Outcome<(Value, Slot, String)> {
        let grant = self
            .0
            .iter_mut()
            .find(|g| {
                bool::from(g.verifier.as_bytes().ct_eq(hash.as_bytes()))
                    && g.scope["repository"] == repository
            })
            .ok_or_else(denied)?;
        let slot = grant.take(op)?;
        let value = json!({"op":op,"scope":grant.scope,"binding":grant.binding,"id":grant.id,"until":grant.until});
        Ok((value, slot, grant.id.clone()))
    }
    pub(super) fn valid(&self, id: &str) -> bool {
        self.0.iter().any(|g| g.id == id && g.live())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Value {
        json!({"tool":"Test","scope":{"repository":"owner/repo","tags":[],"branches":[]},"binding":{"primary":"main"}})
    }
    #[test]
    fn single_transfer_no_parallel_or_replay() {
        let mut book = Book::default();
        let mut d = sample();
        d["lifetime"] = json!("once");
        let hash = "a".repeat(64);
        book.grant(&d, hash.clone(), Uuid::new_v4().to_string())
            .unwrap();
        let start = book.start(&hash, "owner/repo", "readInfo").unwrap();
        assert!(book.start(&hash, "owner/repo", "read").is_err());
        drop(start);
        assert!(book.start(&hash, "owner/repo", "write").is_err());
        drop(book.start(&hash, "owner/repo", "read").unwrap());
        assert!(book.start(&hash, "owner/repo", "readInfo").is_err());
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
        let mut d = sample();
        let hash = "a".repeat(64);
        let soon = now() + 86400;
        let g = book
            .grant(&d, hash.clone(), Uuid::new_v4().to_string())
            .unwrap();
        assert!((soon..=soon + 1).contains(&g["until"].as_u64().unwrap()));
        d["lifetime"] = json!("ongoing");
        let other = "b".repeat(64);
        let permanent = book
            .grant(&d, other.clone(), Uuid::new_v4().to_string())
            .unwrap();
        let mut restored = Book::restore(Some(book.snapshot().unwrap()));
        assert_eq!(restored.list(true)["items"][0], g);
        assert!(restored.start(&hash, "owner/repo", "read").is_ok());
        restored.revoke(&permanent).unwrap();
        let mut again = Book::restore(Some(restored.snapshot().unwrap()));
        assert!(again.start(&other, "owner/repo", "read").is_err());
        let mut expired = again.snapshot().unwrap();
        expired["rows"][0]["until"] = json!(now());
        assert!(
            Book::restore(Some(expired))
                .start(&hash, "owner/repo", "read")
                .is_err()
        )
    }
}
