//! The OS sees only a random, device-local claim. Strict UUIDv8 tickets are
//! disjoint from the platform's UUIDv4 dream identifiers. An ordinary shortcut
//! is never a valid ticket or a source of release, category or account data.
use super::*;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

pub(super) fn token() -> Uuid {
    let mut b = *Uuid::new_v4().as_bytes();
    b[6] = (b[6] & 15) | 0x80;
    Uuid::from_bytes(b)
}
pub(super) fn parse_ticket(s: &str) -> Option<Uuid> {
    let ticket = s.parse::<Uuid>().ok()?;
    (ticket.to_string() == s
        && ticket.as_bytes()[6] >> 4 == 8
        && ticket.as_bytes()[8] & 0xc0 == 0x80)
        .then_some(ticket)
}
struct Store {
    root: PathBuf,
    key: String,
}
fn key(channel: &str) -> String {
    let label = format!("daydream/notification/1/{channel}");
    ring::digest::digest(&ring::digest::SHA256, label.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
impl Store {
    fn local() -> Result<Self, ()> {
        let channel = preferences::channel()?;
        let root = preferences::root()?.join("notification-v1").join(channel);
        Ok(Self {
            root,
            key: key(channel),
        })
    }
    fn save(&self, job: &mut Value, scope: Value) -> Result<PathBuf, ()> {
        let ticket = token();
        let account = scope["account"].as_str().ok_or(())?.to_owned();
        let at = job["at"].as_u64().unwrap_or_else(stamp);
        let name = format!(
            "{ticket}.{}.{}.{}.{}.{}.{}.{}",
            at.checked_add(86400).ok_or(())?,
            job["owner"].as_str().ok_or(())?,
            job["app"].as_str().ok_or(())?,
            job["category"].as_str().ok_or(())?,
            job["kind"].as_str().ok_or(())?,
            job["basis"].as_str().ok_or(())?,
            job["id"].as_str().ok_or(())?
        );
        let meta = json!({"name":name,"at":at,"scope":scope});
        let data = custody::protect(&self.key, true, meta.to_string().as_bytes())?;
        if data.len() > 16384 {
            return Err(());
        }
        fs::create_dir_all(&self.root).map_err(|_| ())?;
        if self.clean(None)? >= 8192 {
            return Err(());
        }
        let path = self.root.join(name);
        let mut file = File::create_new(&path).map_err(|_| ())?;
        let ok = file.write_all(&data).and_then(|_| file.sync_all()).is_ok();
        drop(file);
        if !ok {
            let _ = fs::remove_file(path);
            return Err(());
        }
        job["target"] = json!(target(&account, ticket));
        Ok(path)
    }
    fn clean(&self, job: Option<&Value>) -> Result<usize, ()> {
        self.scan(job, true).map(|(count, _)| count)
    }
    fn scan(&self, job: Option<&Value>, delete: bool) -> Result<(usize, Vec<String>), ()> {
        let mut count = 0;
        let mut ids = vec![];
        let entries = match fs::read_dir(&self.root) {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, ids)),
            Err(_) => return Err(()),
        };
        for entry in entries {
            let item = entry.map_err(|_| ())?;
            if !item.file_type().is_ok_and(|f| f.is_file()) {
                continue;
            }
            let name = item.file_name();
            let Some(name) = name.to_str() else { continue };
            let parts: Vec<_> = name.split('.').collect();
            let [ticket, expires, account, app, category, kind, basis, id] = parts.as_slice() else {
                continue;
            };
            if parse_ticket(ticket).is_none() {
                continue;
            }
            let selected = job.is_some_and(|j| matches_scope(j, &json!({
                "owner": account, "app": app, "category": category,
                "kind":kind, "basis":basis, "id":id
            })));
            if selected { ids.push((*id).to_owned()); }
            if delete && (selected || expires.parse::<u64>().is_ok_and(|ts| ts <= stamp())) {
                if let Err(e) = fs::remove_file(item.path())
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(());
                }
            } else {
                count += 1;
            }
        }
        Ok((count,ids))
    }
    fn load(&self, ticket: Uuid, consume_for: Option<(&str, &str)>) -> Option<Value> {
        let start = format!("{ticket}.");
        let file = fs::read_dir(&self.root).ok()?.flatten().find(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&start))
        })?;
        if !file.file_type().ok()?.is_file() {
            return None;
        }
        let mut data = Vec::new();
        File::open(file.path())
            .ok()?
            .take(16385)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() > 16384 {
            return None;
        }
        let mut meta: Value =
            serde_json::from_slice(&custody::protect(&self.key, false, &data).ok()?).ok()?;
        let due = meta["at"].as_u64()?;
        if meta["name"].as_str()? != file.file_name().to_str()?
            || due > stamp()
            || stamp() >= due.checked_add(86400)?
        {
            return None;
        }
        let scope = meta["scope"].take();
        if let Some((account, entry)) = consume_for {
            if scope["account"] != account || scope["entry"] != entry {
                return None;
            }
            // Windows can report success to two concurrent DeleteFile calls.
            // Lock the ticket across processes and move it out of the redeemable
            // namespace first. A stale reader must still rename the original.
            let claim = File::open(file.path()).ok()?;
            claim.try_lock().ok()?;
            let spent = self.root.join(format!("spent-{}", Uuid::new_v4()));
            fs::rename(file.path(), &spent).ok()?;
            drop(claim);
            discard(&spent);
        }
        Some(scope)
    }
}

pub(super) fn register(job: &mut Value) -> Result<Option<PathBuf>, ()> {
    if matches!(job["op"].as_str(), Some("cancel" | "clear" | "listScheduled")) {
        // Resolve opaque IDs before touching the OS, then retire the claims
        // only once the device accepted cleanup. Failed cleanup can be retried.
        let (_, ids) = Store::local()?.scan(Some(job), false)?;
        job["ids"] = json!(ids);
    }
    if let Some(scope) = job.as_object_mut().and_then(|m| m.remove("_activation")) {
        return Store::local()?.save(job, scope).map(Some);
    }
    Ok(None)
}
pub(super) fn retire(job: &Value) -> Result<(), ()> {
    if matches!(job["op"].as_str(), Some("cancel" | "clear")) {
        Store::local()?.clean(Some(job))?;
    }
    Ok(())
}
pub(super) fn discard(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(windows)]
pub fn notification_target(value: &str) -> Option<String> {
    let token = parse_ticket(value)?;
    let scope = Store::local().ok()?.load(token, None)?;
    Some(target(scope["account"].as_str()?, token))
}
pub(super) async fn redeem_parts(
    http: crate::AccountHttp,
    entry: String,
    routing: String,
    cookie: String,
    account: String,
    disconnected: bool,
    v: &Value,
) -> Outcome<Json<Value>> {
    let denied = || fail(StatusCode::FORBIDDEN, "NOTIFICATION_EXPIRED");
    let ticket = v["ticket"]
        .as_str()
        .and_then(parse_ticket)
        .ok_or_else(denied)?;
    if disconnected {
        return Err(denied());
    }
    let entry_for_load = entry.clone();
    let scope = tokio::task::spawn_blocking(move || {
        Store::local().ok()?.load(ticket, Some((&account, &entry_for_load)))
    })
    .await
    .map_err(|_| upstream())?
    .ok_or_else(denied)?;
    verify_parts(&http, &entry, &routing, &cookie, scope).await
}
#[cfg(test)]
pub(super) async fn verify(c: &Connection, cookie: &str, scope: Value) -> Outcome<Json<Value>> {
    verify_parts(&c.http, &c.entry, &c.routing, cookie, scope).await
}
pub(super) async fn verify_parts(
    http: &crate::AccountHttp,
    entry: &str,
    routing: &str,
    cookie: &str,
    scope: Value,
) -> Outcome<Json<Value>> {
    let mut item = scope["item"].clone();
    let kind = scope["kind"].as_str().ok_or_else(bad)?;
    let wake = kind == "wake";
    let (command, data) = if wake {
        ("pushInbox", json!({"op":"click","id":item["id"]}))
    } else {
        ("notifications", scope["query"].clone())
    };
    let response = http
        .post(format!("{entry}/client/rpc"))
        .header(header::COOKIE, combine(routing, cookie)?)
        .header("origin", entry)
        .header("x-daydream", "4")
        .json(&json!({"command":command,"data":data}))
        .send()
        .await
        .map_err(|_| upstream())?;
    let denied = || fail(StatusCode::FORBIDDEN, "NOTIFICATION_DENIED");
    if !response.status().is_success() {
        return Err(denied());
    }
    let reply = parse(response).await?;
    if wake && reply != item || !wake && reply[kind] != "AUTHORIZED" {
        return Err(denied());
    }
    if !wake {
        item["id"] = json!("");
    }
    Ok(Json(item))
}

#[cfg(all(windows, test))]
mod tests {
    use super::*;
    #[test]
    fn claims_are_opaque_one_time_device_bound_and_separate_from_shortcuts() {
        let root = std::env::temp_dir().join(format!("ddh-notifications-{}", Uuid::new_v4()));
        let store = Store {
            root: root.clone(),
            key: key("qa"),
        };
        let other = Store {
            root: root.clone(),
            key: key("preview"),
        };
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let hotel = Uuid::new_v4().to_string();
        let account = json!([hotel, a.to_string()]).to_string();
        let sibling = json!([hotel, b.to_string()]).to_string();
        let entry = "https://hotel.invalid";
        let app = Uuid::new_v4();
        let issue = |user: &str, at: u64| {
            let mut job = json!({"owner":compact(user),"app":compact(&app.to_string()),"category":compact("timer"),
                "kind":"scheduled","basis":"once","id":"a-test-id","at":at});
            let scope = json!({"account":user,"entry":entry,"item":{"dream":app.to_string(),"category":"timer","digest":"a".repeat(64),"epoch":1}});
            let path = store.save(&mut job, scope.clone()).unwrap();
            let cipher = fs::read(&path).unwrap();
            assert!(!cipher.windows(user.len()).any(|w| w == user.as_bytes()));
            let target = job["target"].as_str().unwrap();
            assert!(crate::shortcut::valid_target(target));
            assert!(!target.contains(&app.to_string()));
            let ticket = parse_ticket(target.split_once('.').unwrap().0).unwrap();
            assert!(parse_ticket(&app.to_string()).is_none());
            (ticket, scope, path)
        };
        let (one, scope, path) = issue(&account, stamp());
        let (two, _, _) = issue(&sibling, stamp());
        assert_eq!(store.load(one, None), Some(scope.clone()));
        assert!(other.load(one, None).is_none());
        assert!(store.load(one, Some((&sibling, entry))).is_none());
        assert!(
            store
                .load(one, Some((&account, "https://other.invalid")))
                .is_none()
        );
        assert_eq!(store.load(one, Some((&account, entry))), Some(scope));
        assert!(store.load(one, None).is_none());
        assert!(!path.exists());
        let (other_kind, _, _) = issue(&account, stamp());
        let filter = json!({"op":"clear","owner":compact(&account),"app":compact(&app.to_string()),
            "category":compact("timer"),"kinds":["instant"]});
        store.clean(Some(&filter)).unwrap();
        assert!(store.load(other_kind,None).is_some());
        let mut other = filter.clone();
        other["kinds"]=json!(["scheduled"]);
        other["category"]=json!(compact("bills"));
        store.clean(Some(&other)).unwrap();
        assert!(store.load(other_kind,None).is_some());
        other["category"]=json!(compact("timer"));
        other["basis"]=json!("login");
        store.clean(Some(&other)).unwrap();
        assert!(store.load(other_kind,None).is_some());
        other["basis"]=json!("once");
        store.clean(Some(&other)).unwrap();
        assert!(store.load(other_kind,None).is_none());
        let (future, _, _) = issue(&account, stamp() + 3600);
        assert!(store.load(future, None).is_none());
        let (expired, _, _) = issue(&account, stamp() - 86401);
        assert!(store.load(expired, None).is_none());
        store
            .clean(Some(&json!({"op":"clear","owner":compact(&account)})))
            .unwrap();
        assert!(store.load(future, None).is_none());
        assert!(store.load(two, Some((&sibling, entry))).is_some());
        for _ in 0..24 {
            let (race, _, _) = issue(&account, stamp());
            let gate = std::sync::Barrier::new(4);
            std::thread::scope(|s| {
                let claims: Vec<_> = (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            gate.wait();
                            store.load(race, Some((&account, entry))).is_some()
                        })
                    })
                    .collect();
                let winners = claims
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .filter(|x| *x)
                    .count();
                assert_eq!(winners, 1);
                assert!(store.load(race, None).is_none());
            });
        }
        fs::remove_dir(root).unwrap();
    }
}
