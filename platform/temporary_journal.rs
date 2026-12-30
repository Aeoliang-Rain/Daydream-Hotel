//! Compatibility sites have no access to a device vault or filesystem.
//! A creator can explicitly permit a temporary *ordinary* session ledger.
//! Persistent, private or offline data never falls back to this store.
use super::*;

const MAX_KEYS: usize = 256;
const MAX_BYTES: usize = 4 * 1024 * 1024;
#[derive(Default)]
struct Temporary(Mutex<BTreeMap<String, (u64, Vec<u8>)>>);

impl Journal for Temporary {
    fn validate_package(&self, p: &Value) -> Result<()> {
        if local_objects::available(p) {
            return Err("LOCAL_STORAGE_UNAVAILABLE");
        }
        if let Some(id) = p["requirements"]["localState"].as_str()
            && (p["requirements"]["temporaryState"] != true
                || p["requirements"]["offline"] != "online"
                || !p["resources"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| {
                        r["id"] == id
                            && r["classification"] == "ordinary"
                            && r["location"] == "local"
                            && r["access"] == "owner"
                            && r["kind"] == "database"
                            && r["encrypted"] == false
                    })
                }))
        {
            return Err("PERSISTENT_STATE_REQUIRED");
        }
        Ok(())
    }
    fn read(&self, key: &str) -> Result<(u64, Value)> {
        let map = self.0.lock().map_err(|_| CLOSED)?;
        match map.get(key) {
            None => Ok((0, json!({}))),
            Some((rev, bytes)) => Ok((*rev, serde_json::from_slice(bytes).map_err(|_| INVALID)?)),
        }
    }
    fn commit(&self, key: &str, previous: u64, value: &Value) -> Result<()> {
        self.commit_checked(key, previous, value, &|| true)
    }
    fn commit_checked(
        &self,
        key: &str,
        previous: u64,
        value: &Value,
        valid: &dyn Fn() -> bool,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| INVALID)?;
        let mut map = self.0.lock().map_err(|_| CLOSED)?;
        let prior = map.get(key);
        if prior.map_or(0, |v| v.0) != previous {
            return Err("LOCAL_WRITE_CONFLICT");
        }
        let total: usize = map.values().map(|v| v.1.len()).sum();
        if key.len() != 64
            || bytes.len() > 65536
            || (map.len() >= MAX_KEYS && prior.is_none())
            || total - prior.map_or(0, |v| v.1.len()) + bytes.len() > MAX_BYTES
        {
            return Err("QUOTA_EXCEEDED");
        }
        let revision = previous.checked_add(1).ok_or(LIMIT)?;
        if !valid() {
            return Err(DENIED);
        }
        map.insert(key.to_owned(), (revision, bytes));
        Ok(())
    }
}
impl Sessions {
    /// Scoped to a single authenticated context. Replacing the context drops
    /// its store. Device clients always supply their own durable journal.
    pub(crate) fn for_site(web: bool, budget: Arc<Budget>) -> Self {
        let mut sessions = Self::with_budget(budget);
        if web {
            sessions.1 = Some(Arc::new(Temporary::default()))
        }
        sessions
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn temporary_ledger_is_opt_in_and_never_a_profile_fallback() {
        let a = Temporary::default();
        let b = Temporary::default();
        let mut p: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/notes/dream.json")).unwrap();
        assert_eq!(a.validate_package(&p), Err("PERSISTENT_STATE_REQUIRED"));
        p["requirements"]["temporaryState"] = json!(true);
        p["requirements"]["offline"] = json!("online");
        assert_eq!(a.validate_package(&p), Ok(()));
        p["requirements"]["offline"] = json!("verified");
        assert!(a.validate_package(&p).is_err());
        p["requirements"]["offline"] = json!("online");
        p["resources"][0]["classification"] = json!("private");
        assert!(a.validate_package(&p).is_err());
        let id = digest(b"session");
        a.commit(&id, 0, &json!({"count":3})).unwrap();
        assert_eq!(a.read(&id).unwrap(), (1, json!({"count":3})));
        assert_eq!(b.read(&id).unwrap(), (0, json!({})));
        assert_eq!(a.commit(&id, 0, &json!({})), Err("LOCAL_WRITE_CONFLICT"));
        assert_eq!(a.commit_checked(&id, 1, &json!({}), &|| false), Err(DENIED));
        assert_eq!(
            a.commit(&id, 1, &json!("x".repeat(65537))),
            Err("QUOTA_EXCEEDED")
        );
        assert_eq!(a.read(&id).unwrap(), (1, json!({"count":3})));
    }
}
