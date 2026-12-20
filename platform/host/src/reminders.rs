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
    let lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock
        .as_ref()
        .filter(|c| s.product == "traveler" && c.session.is_some())
        .ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    let op = v["op"].as_str().ok_or_else(bad)?;
    if op == "redeem" {
        return activation::redeem(c, &v).await;
    }
    if matches!(op, "permission" | "status") {
        return device(json!({"op":op})).await;
    }
    let account = owner(c)?;
    let app = v["dream"]
        .as_str()
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or_else(bad)?;
    let mut job = json!({"owner":compact(&account),"app":compact(&app.to_string()),"op":op});
    if op == "clear" {
        clear(c, Some(&v["dream"])).await?;
        return Ok(Json(json!({"cleared":true})));
    }
    if matches!(op, "listScheduled" | "cancel") {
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
    let mut data = v.clone();
    let command = match op {
        "instant" | "scheduled" => {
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
    let response = c
        .http
        .post(format!("{}/client/rpc", c.entry))
        .header(header::COOKIE, combine(&c.routing, cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&json!({"command":command,"data":data}))
        .send()
        .await
        .map_err(|_| upstream())?;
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
    device(complete_job(
        c,
        app,
        job,
        if op == "wake" { &value } else { &v },
    )?)
    .await
}
fn complete_job(c: &Connection, app: Uuid, mut job: Value, item: &Value) -> Outcome<Value> {
    let account = owner(c)?;
    let user = c.binding.owner.as_deref().ok_or_else(signed_out)?;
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
        json!({"account":account,"entry":c.entry,"kind":job["op"],"query":query,"item":notice});
    job["id"] = json!(&compact(&Uuid::new_v4().to_string())[..12]);
    job["origin"] = json!(format!(
        "{} · {} · {}",
        c.instance.chars().take(8).collect::<String>(),
        user.chars().take(8).collect::<String>(),
        &app.to_string()[..8]
    ));
    Ok(job)
}
