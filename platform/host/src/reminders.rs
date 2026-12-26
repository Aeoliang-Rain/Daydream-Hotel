//! System reminders belong to an account and an application, not to a web
//! document. The only visible text is a source identifier, never guest data.
use super::*;
use uuid::Uuid;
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
async fn device(mut job: Value) -> Outcome<Json<Value>> {
    tokio::task::spawn_blocking(move || {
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
    if op == "clear" {
        let job = {
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock
                .as_ref()
                .filter(|c| s.product == "traveler" && c.session.is_some())
                .ok_or_else(signed_out)?;
            c.binding.verify(&h)?;
            json!({"op":"clear","owner":compact(&owner(c)?),"app":compact(&app.to_string())})
        };
        let _ = device(job).await?;
        return Ok(Json(json!({"cleared":true})));
    }
    if matches!(op.as_str(), "listScheduled" | "cancel") {
        let mut job = {
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock
                .as_ref()
                .filter(|c| s.product == "traveler" && c.session.is_some())
                .ok_or_else(signed_out)?;
            c.binding.verify(&h)?;
            json!({"owner":compact(&owner(c)?),"app":compact(&app.to_string()),"op":op})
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
    let (request, mut job, account, user, entry, instance, session_gen) = {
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
                if !c
                    .choices
                    .allows_local_permission(login_policy::LoginPermission::Notifications)
                {
                    return Err(fail(StatusCode::FORBIDDEN, "LOCAL_PERMISSION_DENIED"));
                }
                if op == "scheduled" {
                    let at = v["at"]
                        .as_u64()
                        .filter(|&n| n >= stamp() + 10 && n <= stamp() + 86400 * 365)
                        .ok_or_else(bad)?;
                    job["at"] = json!(at)
                }
                data["kind"] = json!(op);
                data["op"] = json!("send");
                data["request"] = json!(Uuid::new_v4().to_string());
                "notifications"
            }
            "wake" => {
                data = json!({"op":"click","id":v["id"]});
                "pushInbox"
            }
            _ => return Err(bad()),
        };
        let cookie = c.session.as_ref().ok_or_else(signed_out)?;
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
    } else {
        value["authorized"] == true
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
    }
    let item = if op == "wake" { &value } else { &v };
    complete_job_parts(&account, &user, &entry, &instance, app, &mut job, item);
    device(job).await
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
    ] {
        if let Some(v) = item.get(field) {
            query[field] = v.clone();
        }
    }
    let notice = json!({"dream":app.to_string(),"digest":item["digest"],"epoch":item["epoch"],"category":item["category"],"id":item["id"]});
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
            entry: "http://127.0.0.1:1".into(),
            routing: String::new(),
            instance: Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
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

    #[tokio::test]
    async fn notifications_gate_denies_without_permission_and_blocks_after_single_revoke() {
        let dream = Uuid::new_v4().to_string();
        let req = json!({
            "op": "instant",
            "dream": dream,
            "category": "timer",
            "version": "1.0.0",
            "digest": "a".repeat(64),
            "epoch": 1,
            "sdk": 5,
            "protocolVersion": 5,
            "manifestVersion": 1,
            "hostSdkVersion": "0.5.1",
            "source": "main",
        });

        // 1. Personal preset (notifications OFF) -> rejected with 403 LOCAL_PERMISSION_DENIED.
        let personal = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        let (host, headers) = test_host_with_policy(Some(personal));
        let err = handle(State(host), headers, Json(req.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1.0["error"], "LOCAL_PERMISSION_DENIED");

        // 2. Script preset (notifications ON) -> passes gate (reaches hotel upstream call).
        let script = UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
        let (host, headers) = test_host_with_policy(Some(script));
        let err = handle(State(host.clone()), headers.clone(), Json(req.clone()))
            .await
            .unwrap_err();
        // Fails at unreachable test hotel (502), proving the local permission gate allowed it through.
        assert_ne!(err.1.0["error"], "LOCAL_PERMISSION_DENIED");

        // 3. Single-item revoke of notifications -> immediately blocked with 403 while other 5 remain ON.
        {
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().unwrap();
            assert!(c.choices.close("notifications"));
            assert!(!c.choices.allows_local_permission(LoginPermission::Notifications));
            for other in [
                LoginPermission::BackgroundRun,
                LoginPermission::ForegroundCamera,
                LoginPermission::ForegroundMicrophone,
                LoginPermission::SingleLocation,
                LoginPermission::ClipboardWrite,
            ] {
                assert!(c.choices.allows_local_permission(other));
            }
        }
        let err = handle(State(host), headers, Json(req)).await.unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1.0["error"], "LOCAL_PERMISSION_DENIED");
    }
}
