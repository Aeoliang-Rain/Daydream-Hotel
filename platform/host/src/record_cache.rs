//! Explicit, expiring copies of the traveler's own ordinary cloud KV entries.
//! A restart offline cannot renew either lease. Reconnection clears snapshots
//! before checking the package. Only a new hotel read can repopulate a key.
use super::*;

const MISS: &str = "CACHE_MISS";
const LIMIT: usize = 256 * 1024;
fn object_key(q: &Value) -> Result<String> {
    let op = &q["operation"];
    let key = field(op, "key")?;
    if op["kind"] != "cacheGet"
        || op.as_object().map(|o| o.len()) != Some(2)
        || key.is_empty()
        || key.len() > 96
        || key.starts_with('@')
        || key.chars().any(char::is_control)
    {
        return Err(INVALID);
    }
    Ok(sha(&serde_json::to_vec(&json!([
        field(q, "resource")?,
        key
    ]))
    .map_err(|_| INVALID)?))
}
fn live(meta: &Value, time: u64) -> bool {
    let (Some(at), Some(end)) = (meta["updatedAt"].as_u64(), meta["validUntil"].as_u64()) else {
        return false;
    };
    meta["source"] == "hotel"
        && at <= time.saturating_add(30)
        && end > time
        && end > at
        && end - at <= 3600
}
impl Vault {
    fn scope_cache(&self, q: &Value) -> Result<String> {
        let app = id(q)?;
        let p = self.read_package(&app)?;
        if q["sdk"] != 5
            || q["manifestVersion"] != 1
            || q["protocolVersion"] != 5
            || q["epoch"] != p["epoch"]
            || q["digest"] != p["digest"]
            || q["version"] != p["result"]["version"]
            || !p["result"]["resources"].as_array().is_some_and(|rows| {
                rows.iter().any(|r| {
                    r["id"] == q["resource"]
                        && r["kind"] == "database"
                        && r["location"] == "cloud"
                        && r["classification"] == "ordinary"
                        && r["encrypted"] != true
                        && r["access"] == "owner"
                        && r["schema"]["kv"] == true
                })
            })
        {
            return Err("CACHE_DENIED");
        }
        Ok(app)
    }
    pub(super) fn erase_cache(&self, app: &str) -> Result<()> {
        self.forget(&format!("snapshot-{app}"))
    }
    pub(super) fn cache_io(&self, q: &Value, response: Option<Value>) -> Result<Value> {
        let app = self.scope_cache(q)?;
        let name = format!("snapshot-{app}");
        let clear = q["operation"] == json!({"kind":"cacheClear"});
        let time = now();
        let mut rows = self.load(&name)?.unwrap_or_else(|| json!({}));
        let entries = rows.as_object_mut().ok_or(INVALID)?;
        entries.retain(|_, r| {
            r["digest"] == q["digest"]
                && r["epoch"] == q["epoch"]
                && live(&r["reply"]["cache"], time)
        });
        if clear {
            entries.retain(|_, r| r["resource"] != q["resource"]);
            if entries.is_empty() {
                self.erase_cache(&app)?;
            } else {
                self.save(&name, rows)?;
            }
            return Ok(json!({"cleared":true}));
        }
        let k = object_key(q)?;
        let Some(reply) = response else {
            let mut local = entries.get(&k).ok_or(MISS)?["reply"].clone();
            local["cache"]["source"] = json!("device");
            return Ok(local);
        };
        if !live(&reply["cache"], time) || reply.get("value").is_none() {
            return Err(INVALID);
        }
        if reply["revision"].is_string() {
            entries.insert(k,json!({"reply":reply,"resource":q["resource"],"epoch":q["epoch"],"digest":q["digest"]}));
        } else {
            entries.remove(&k);
        }
        if entries.len() > 256 || serde_json::to_vec(entries).map_err(|_| INVALID)?.len() > LIMIT {
            self.erase_cache(&app)?;
            return Err("CACHE_LIMIT");
        }
        if entries.is_empty() {
            self.erase_cache(&app)?;
        } else {
            self.save_grants(&name, rows)?;
        }
        Ok(reply)
    }
}
pub(crate) async fn read(binding: &Binding, q: Value, reply: Option<Value>) -> Outcome<Value> {
    if !binding.can_disconnect() {
        return Err(fail(StatusCode::CONFLICT, "CACHE_DISABLED"));
    }
    let v = binding.vault().ok_or_else(unavailable)?;
    blocking(move || v.cache_io(&q, reply)).await
}
pub(crate) async fn invalidate(binding: &Binding, q: &Value) -> Outcome<()> {
    if let (Some(v), Ok(app)) = (binding.vault(), id(q)) {
        blocking(move || {
            v.erase_cache(&app)?;
            Ok(Value::Null)
        })
        .await?;
    }
    Ok(())
}
