//! System reminders belong to an account and an application, not to a web
//! document. The only visible text is a source identifier, never guest data.
use super::*;
use uuid::Uuid;
use std::sync::{OnceLock, Weak, atomic::{AtomicBool, Ordering}};
mod activation;
#[cfg(windows)]
pub use activation::notification_target;
#[cfg(windows)]
mod background;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use background::{Background, background};
const UNAVAILABLE: &str = "SYSTEM_NOTIFICATION_UNAVAILABLE";
fn compact(data: &str) -> String {
    URL_SAFE_NO_PAD
        .encode(&ring::digest::digest(&ring::digest::SHA256, data.as_bytes()).as_ref()[..12])
}
fn owner(c: &Connection) -> Outcome<String> {
    let user = c.binding.owner.as_deref().ok_or_else(signed_out)?;
    Ok(json!([c.instance, user]).to_string())
}
fn target(owner: &str, app: Uuid) -> String {
    let hash: String = ring::digest::digest(&ring::digest::SHA256, owner.as_bytes())
        .as_ref()
        .iter()
        .map(|n| format!("{n:02x}"))
        .collect();
    format!("{app}.{hash}")
}
fn matches_scope(filter: &Value, item: &Value) -> bool {
    filter["owner"] == item["owner"]
        && ["app","category","basis","id"].iter().all(|key| filter[*key].is_null() || filter[*key] == item[*key])
        && filter.get("kinds").is_none_or(|v| v.as_array().is_some_and(|kinds| kinds.contains(&item["kind"])))
}

// Network consent and OS registration are separated by an await. Serialize
// the final hand-off with logout/revocation and mark matching in-flight work.
struct Pending {
    scope: Value,
    live: AtomicBool,
}
fn pending() -> &'static std::sync::Mutex<Vec<Weak<Pending>>> {
    static ROWS: OnceLock<std::sync::Mutex<Vec<Weak<Pending>>>> = OnceLock::new();
    ROWS.get_or_init(Default::default)
}
fn begin(scope: &Value) -> Outcome<Arc<Pending>> {
    let mut rows = pending().lock().map_err(|_| upstream())?;
    rows.retain(|r| r.strong_count() > 0);
    if rows.len() >= 128 { return Err(fail(StatusCode::TOO_MANY_REQUESTS, "NOTIFICATION_LIMIT")); }
    let row = Arc::new(Pending { scope: scope.clone(), live: AtomicBool::new(true) });
    rows.push(Arc::downgrade(&row));
    Ok(row)
}
fn retire(filter: &Value) -> Outcome<()> {
    let mut rows = pending().lock().map_err(|_| upstream())?;
    rows.retain(|w| {
        let Some(row) = w.upgrade() else { return false };
        if !matches_scope(filter, &row.scope) { return true; }
        row.live.store(false, Ordering::Release);
        false
    });
    Ok(())
}
fn category(raw: &Value) -> Outcome<String> {
    let name = raw.as_str().filter(|s| !s.is_empty() && s.len() <= 36
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))).ok_or_else(bad)?;
    Ok(compact(name))
}

pub(super) async fn clear_login(c: &Connection) -> Outcome<()> {
    device(json!({"op":"clear", "owner":compact(&owner(c)?), "basis":"login"})).await.map(drop)
}

pub(super) async fn clear_category(c: &Connection, data: &Value, kinds: &Value) -> Outcome<()> {
    let app = data["dream"].as_str().and_then(|s| s.parse::<Uuid>().ok()).ok_or_else(bad)?;
    if kinds.as_array().is_none_or(|m| m.is_empty() || m.len()>3 ||
        m.iter().any(|k| !matches!(k.as_str(), Some("instant"|"scheduled"|"remote")))) {
        return Err(bad());
    }
    device(json!({"op":"clear","owner":compact(&owner(c)?),"app":compact(&app.to_string()),
        "category":category(&data["category"])?,"kinds":kinds})).await.map(drop)
}

async fn device(mut job: Value) -> Outcome<Json<Value>> {
    if matches!(job["op"].as_str(),Some("cancel"|"clear")) { retire(&job)?; }
    tokio::task::spawn_blocking(move || {
        static DEVICE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = DEVICE.lock().map_err(|_| upstream())?;
        let claim =
            activation::register(&mut job).map_err(|_| fail(StatusCode::CONFLICT, UNAVAILABLE))?;
        #[cfg(windows)]
        let result = windows::apply(&job);
        #[cfg(target_os = "android")]
        let result = android::reminder(&job.to_string())
            .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|_| ()));
        if let Some(path) = claim
            && !result.as_ref().is_ok_and(|r| r.is_object())
        {
            activation::discard(&path);
        }
        if result.as_ref().is_ok_and(|r| r.is_object()) {
            activation::retire(&job).map_err(|_| fail(StatusCode::CONFLICT, UNAVAILABLE))?;
        }
        result
            .ok()
            .filter(|v| v.is_object())
            .map(Json)
            .ok_or_else(|| fail(StatusCode::CONFLICT, UNAVAILABLE))
    })
    .await
    .map_err(|_| upstream())?
}
pub(super) async fn clear(c: &Connection, dream: Option<&Value>) -> Outcome<()> {
    let mut job = json!({"op":"clear","owner":compact(&owner(c)?)});
    if let Some(v) = dream {
        job["app"] = json!(compact(
            &v.as_str()
                .ok_or_else(bad)?
                .parse::<Uuid>()
                .map_err(|_| bad())?
                .to_string()
        ))
    }
    device(job).await.map(drop)
}
fn stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(super) async fn handle(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let op = v["op"].as_str().ok_or_else(bad)?.to_owned();
    if op == "redeem" {
        let (http, entry, routing, cookie, account, disconnected) = {
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock
                .as_ref()
                .filter(|c| s.product == "traveler" && c.session.is_some())
                .ok_or_else(signed_out)?;
            c.binding.services.require(crate::Service::Delivery)?;
            c.binding.verify(&h)?;
            (
                c.http.clone(),
                c.entry.clone(),
                c.routing.clone(),
                c.session.clone().ok_or_else(signed_out)?,
                owner(c)?,
                c.disconnected,
            )
        };
        return activation::redeem_parts(http, entry, routing, cookie, account, disconnected, &v)
            .await;
    }
    if matches!(op.as_str(), "permission" | "status") {
        let automatic = {
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock
                .as_ref()
                .filter(|c| s.product == "traveler" && c.session.is_some())
                .ok_or_else(signed_out)?;
            c.binding.verify(&h)?;
            c.choices
                .allows_local_permission(login_policy::LoginPermission::Notifications)
        };
        let mut resp = device(json!({"op": op})).await?;
        if op == "status"
            && let Some(obj) = resp.0.as_object_mut()
        {
            obj.insert("automaticDevice".into(), json!(automatic));
        }
        return Ok(resp);
    }
    let app = v["dream"]
        .as_str()
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or_else(bad)?;
    // Only the settings, revoke and logout handlers may clear a collection.
    // Guest cancellation is restricted to the specific selected plan.
    if matches!(op.as_str(), "listScheduled" | "cancel") {
        let mut job = {
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock
                .as_ref()
                .filter(|c| s.product == "traveler" && c.session.is_some())
                .ok_or_else(signed_out)?;
            c.binding.verify(&h)?;
            let mut operation = v.clone();
            c.runs.verify_business("notifications", &mut operation)
                .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
            let mut query = json!({"owner":compact(&owner(c)?),"app":compact(&app.to_string()),"op":op});
            if let Some(key) = v.get("category") {
                query["category"] = json!(category(key)?);
            }
            query
        };
        if op == "cancel" {
            let id = v["id"]
                .as_str()
                .filter(|s| {
                    s.len() == 12
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                })
                .ok_or_else(bad)?;
            job["id"] = json!(id);
        }
        return device(job).await;
    }
    let (request, mut job, account, user, entry, instance, session_gen, pending) = {
        let lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock
            .as_ref()
            .filter(|c| s.product == "traveler" && c.session.is_some())
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        let account = owner(c)?;
        let user = c.binding.owner.as_deref().ok_or_else(signed_out)?.to_owned();
        let mut job = json!({"owner":compact(&account),"app":compact(&app.to_string()),"op":op});
        let mut data = v.clone();
        let command = match op.as_str() {
            "instant" | "scheduled" => {
                if v["decision"] == "login" &&
                    !c.choices.allows_local_permission(login_policy::LoginPermission::Notifications)
                {
                    return Err(fail(StatusCode::FORBIDDEN, "LOCAL_PERMISSION_DENIED"));
                }
                data["request"].as_str().and_then(|s| s.parse::<Uuid>().ok()).ok_or_else(bad)?;
                if op == "scheduled" {
                    let at = v["at"]
                        .as_u64()
                        .filter(|&n| n >= stamp() + 10 && n <= stamp() + 86400 * 365)
                        .ok_or_else(bad)?;
                    job["at"] = json!(at)
                }
                data["kind"] = json!(op);
                data["op"] = json!("send");
                c.runs.verify_business("notifications", &mut data)
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
                "notifications"
            }
            "wake" => {
                data = json!({"op":"click","id":v["id"]});
                "pushInbox"
            }
            _ => return Err(bad()),
        };
        job["category"] = json!(category(&v["category"])?);
        job["kind"] = if op == "wake" { json!("remote") } else { json!(op) };
        job["basis"] = json!(v["decision"].as_str().unwrap_or("saved"));
        let pending = begin(&job)?;
        let cookie = c.session.as_ref().ok_or_else(signed_out)?;
        c.binding.services.require(crate::Service::Delivery)?;
        let request = c
            .http
            .post(format!("{}/client/rpc", c.entry))
            .header(header::COOKIE, combine(&c.routing, cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .json(&json!({"command":command,"data":data}));
        (
            request,
            job,
            account,
            user,
            c.entry.clone(),
            c.instance.clone(),
            c.session_gen,
            pending,
        )
    };
    let response = request.send().await.map_err(|_| upstream())?;
    if !response.status().is_success() {
        return Err(fail(StatusCode::FORBIDDEN, "NOTIFICATION_DENIED"));
    }
    let value = parse(response).await?;
    let valid = if op == "wake" {
        value["dream"] == v["dream"]
            && value["epoch"] == v["epoch"]
            && value["digest"] == v["digest"]
            && value["category"] == v["category"]
            && value["id"] == v["id"]
    } else {
        value["authorized"] == true && value["request"] == v["request"]
            && value["basis"] == job["basis"] && value["category"]["id"] == v["category"]
    };
    if !valid {
        return Err(fail(StatusCode::FORBIDDEN, "NOTIFICATION_DENIED"));
    }
    {
        let lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock
            .as_ref()
            .filter(|c| c.session_gen == session_gen && c.session.is_some())
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if !pending.live.load(Ordering::Acquire)
            || (job["basis"] == "login" && !c.choices.allows_local_permission(login_policy::LoginPermission::Notifications)) {
            return Err(fail(StatusCode::FORBIDDEN, "NOTIFICATION_DENIED"));
        }
        let item = if op == "wake" { &value } else { &v };
        complete_job_parts(&account, &user, &entry, &instance, app, &mut job, item);
        // Logout and category revocation take the same account lock.
        device(job).await
    }
}
fn complete_job_parts(
    account: &str,
    user: &str,
    entry: &str,
    instance: &str,
    app: Uuid,
    job: &mut Value,
    item: &Value,
) {
    let mut query = json!({"op":"status"});
    for field in [
        "dream",
        "digest",
        "epoch",
        "version",
        "sdk",
        "protocolVersion",
        "hostSdkVersion",
        "manifestVersion",
        "category",
        "source",
        "receipt",
    ] {
        if let Some(v) = item.get(field) {
            query[field] = v.clone();
        }
    }
    let notice = json!({"dream":app.to_string(),"digest":item["digest"],"epoch":item["epoch"],"category":item["category"],"id":item["id"]});
    job["category"] = json!(compact(item["category"].as_str().unwrap_or_default()));
    job["kind"] = if job["op"] == "wake" { json!("remote") } else { job["op"].clone() };
    if job["basis"].is_null() { job["basis"] = json!("saved"); }
    job["_activation"] =
        json!({"account":account,"entry":entry,"kind":job["op"],"query":query,"item":notice});
    job["id"] = json!(&compact(&Uuid::new_v4().to_string())[..12]);
    job["origin"] = json!(format!(
        "{} · {} · {}",
        instance.chars().take(8).collect::<String>(),
        user.chars().take(8).collect::<String>(),
        &app.to_string()[..8]
    ));
}
#[cfg(windows)]
fn complete_job(c: &Connection, app: Uuid, mut job: Value, item: &Value) -> Outcome<Value> {
    let account = owner(c)?;
    let user = c.binding.owner.as_deref().ok_or_else(signed_out)?;
    complete_job_parts(&account, user, &c.entry, &c.instance, app, &mut job, item);
    Ok(job)
}

#[cfg(test)]
mod permission_tests {
    use super::*;
    use crate::login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

    fn test_host_with_policy(policy: Option<UnifiedLoginPolicy>) -> (Shared, HeaderMap) {
        let access = Access::new("restore");
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: "http://127.0.0.1:1".into(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(Uuid::new_v4().to_string());
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:43210"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&binding.generation).unwrap(),
        );
        let mut choices = choices::Choices::default();
        if let Some(p) = policy {
            choices.apply_unified_policy(p);
        }
        let c = Connection {
            disconnected: false,
            choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            #[cfg(windows)]
            surfaces: None,
            http: crate::AccountHttp::fixture("http://127.0.0.1:1"),
            entry: "http://127.0.0.1:1".into(),
            routing: String::new(),
            instance: Uuid::new_v4().to_string(),
            pending: None,
            staged: None,
            login_revision: 1,
            session: Some("hotel=local".into()),
            modes: vec![],
            legal: Value::Null,
            session_gen: 1,
            verified_custody: None,
            custody_cache: Default::default(),
        };
        (
            Arc::new(Local {
                access: std::sync::Mutex::new(access),
                port: 43210,
                product: "traveler".into(),
                connection: Mutex::new(Some(c)),
            }),
            h,
        )
    }

    #[test]
    fn in_flight_revocation_respects_account_dream_category_kind_and_basis() {
        let scope=json!({"owner":compact(&Uuid::new_v4().to_string()),"app":"clock",
            "category":"timer","kind":"scheduled","basis":"login"});
        let target=begin(&scope).unwrap();
        let mut independent=Vec::new();
        for (field,value) in [("app","other"),("owner","other"),("category","bills"),("kind","instant"),("basis","once")] {
            let mut next=scope.clone();
            next[field]=json!(value);
            independent.push(begin(&next).unwrap());
        }
        retire(&json!({"owner":scope["owner"],"app":"clock","category":"timer","kinds":["scheduled"],"basis":"login"})).unwrap();
        assert!(!target.live.load(Ordering::Acquire));
        assert!(independent.iter().all(|row|row.live.load(Ordering::Acquire)));
        retire(&json!({"owner":scope["owner"],"basis":"login"})).unwrap();
        for (i,row) in independent.iter().enumerate() {
            assert_eq!(row.live.load(Ordering::Acquire),matches!(i,1|4));
        }
        retire(&json!({"owner":scope["owner"]})).unwrap();
        assert!(!independent[4].live.load(Ordering::Acquire));
        assert!(independent[1].live.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn notification_preapproval_does_not_block_a_new_explicit_single_request() {
        // A synthetic hotel rejects every final delivery. This exercises
        // authentication and forwarding without touching the real OS inbox.
        let (tx,mut rx)=tokio::sync::mpsc::channel::<Value>(4);
        let mock=Router::new().route("/client/rpc",post(move |Json(v):Json<Value>| {
            let tx=tx.clone();
            async move {
                tx.send(v).await.unwrap();
                StatusCode::FORBIDDEN
            }
        }));
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry=format!("http://{}",listener.local_addr().unwrap());
        let server=tokio::spawn(async move {let _=axum::serve(listener,mock).await;});
        let mut policy=UnifiedLoginPolicy::from_preset(LoginPreset::Script,"traveler").unwrap();
        policy.set_local_permission(LoginPermission::Notifications,false).unwrap();
        let (host,headers)=test_host_with_policy(Some(policy));
        let runs={
            let mut lock=host.connection.lock().await;
            let c=lock.as_mut().unwrap();
            c.http = crate::AccountHttp::fixture(&entry);
            c.entry=entry;
            c.runs.clone()
        };
        let mut req=json!({"op":"instant","dream":Uuid::new_v4().to_string(),
            "category":"timer","version":"0.1.0","digest":"a".repeat(64),
            "epoch":1,"sdk":5,"protocolVersion":5,"manifestVersion":1,
            "hostSdkVersion":"0.7.0","source":"main","decision":"login",
            "request":Uuid::new_v4().to_string(),"receipt":Uuid::new_v4().to_string()});
        for (index,(decision,forward)) in [("login",false),("once",true),("login",true),("login",false),("once",true)]
            .into_iter().enumerate() {
            if index==2 {
                let mut lock=host.connection.lock().await;
                let c=lock.as_mut().unwrap();
                let mut enabled=UnifiedLoginPolicy::from_preset(LoginPreset::Script,"traveler").unwrap();
                enabled.set_local_permission(LoginPermission::Notifications,true).unwrap();
                c.choices.apply_unified_policy(enabled);
            }
            if index==3 {
                let mut lock=host.connection.lock().await;
                let c=lock.as_mut().unwrap();
                assert!(c.choices.close("notifications"));
                assert!(!c.choices.allows_local_permission(LoginPermission::Notifications));
                for other in [LoginPermission::BackgroundRun,LoginPermission::ForegroundCamera,
                    LoginPermission::ForegroundMicrophone,LoginPermission::SingleLocation,LoginPermission::ClipboardWrite] {
                    assert!(c.choices.allows_local_permission(other));
                }
            }
            req["decision"]=json!(decision);
            req["request"]=json!(Uuid::new_v4());
            runs.forget(&req["dream"]);
            let issued=device_runtime::business::test_business(&runs,&req,"notifications.send",json!({"category":"timer"})).await.unwrap();
            req["dreamCall"]=issued["ticket"].clone();
            if index==1 {
                let mut no_ticket=req.clone();
                no_ticket.as_object_mut().unwrap().remove("dreamCall");
                let err=handle(State(host.clone()),headers.clone(),Json(no_ticket)).await.unwrap_err();
                assert_eq!(err.0,StatusCode::FORBIDDEN);
                assert!(rx.try_recv().is_err());
            }
            let err=handle(State(host.clone()),headers.clone(),Json(req.clone())).await.unwrap_err();
            assert_eq!(err.0,StatusCode::FORBIDDEN);
            if forward {
                assert_eq!(err.1.0["error"],"NOTIFICATION_DENIED");
                let forwarded=rx.try_recv().unwrap();
                assert_eq!(forwarded["data"]["op"],"send");
                assert_eq!(forwarded["data"]["kind"],"instant");
                assert_eq!(forwarded["data"]["request"],req["request"]);
                assert!(forwarded["data"].get("dreamCall").is_none());
            } else {
                assert_eq!(err.1.0["error"],"LOCAL_PERMISSION_DENIED");
                assert!(rx.try_recv().is_err());
            }
        }
        server.abort();
    }
}
