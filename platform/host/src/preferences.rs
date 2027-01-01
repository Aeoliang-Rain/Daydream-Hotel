//! Non-secret, application-scoped settings. Keep these independent of the
//! lifetime of a loopback listener, a browser profile and a hotel account.
use super::*;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};
use uuid::Uuid;

pub(super) fn root() -> Result<PathBuf, ()> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or(())?
        .join("DaydreamHotel");
    #[cfg(target_os = "android")]
    let base = crate::android::storage_root()?;
    if !base.is_absolute() {
        return Err(());
    }
    Ok(base)
}
pub(super) fn channel() -> Result<&'static str, ()> {
    #[cfg(windows)]
    {
        let dir = std::env::current_exe().map_err(|_| ())?;
        let file = dir.parent().ok_or(())?.join("BUILD");
        let build = fs::read_to_string(file).map_err(|_| ())?;
        let version = build.lines().nth(1).ok_or(())?;
        if version == env!("CARGO_PKG_VERSION") {
            Ok("stable")
        } else if version == concat!(env!("CARGO_PKG_VERSION"), "-preview") {
            Ok("preview")
        } else {
            Err(())
        }
    }
    // Android isolates data and Keystore by package ID.
    #[cfg(target_os = "android")]
    {
        Ok("application")
    }
}
fn settings(root: &Path, product: &str, change: &Value) -> Result<Value, ()> {
    // "yes" in the earlier notice-021 file cannot identify the reviewed text.
    let notice = format!("ddh.{product}.notice");
    let fields: [(&str, &str, &[&str]); 3] = [
        (&notice, "notice", &[]),
        ("ddh.motion", "motion", &["play", "pause", "off"]),
        ("ddh.tone", "tone", &["day", "night"]),
    ];
    let valid = |value: &str, file: &str, allowed: &[&str]| {
        if file != "notice" {
            return allowed.contains(&value);
        }
        if value.len() > 256 {
            return false;
        }
        let Ok(data) = serde_json::from_str::<Value>(value) else {
            return false;
        };
        data.as_object().is_some_and(|o| o.len() == 5)
            && data["app"] == product
            && (data["version"] == env!("CARGO_PKG_VERSION")
                || data["version"] == concat!(env!("CARGO_PKG_VERSION"), "-preview"))
            && data["status"] == "acknowledged"
            && data["at"].as_u64().is_some_and(|v| v > 0 && v <= 8_640_000_000_000_000)
            && data["digest"].as_str().is_some_and(|s| {
                s.len() == 64 && s.bytes().all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
            })
            // Require canonical compact JSON to exclude duplicate / hidden fields.
            && serde_json::to_string(&data).is_ok_and(|s| s == value)
    };
    if let Some(name) = change.get("name") {
        let (_, file, allowed) = fields.iter().find(|(n, _, _)| name == *n).ok_or(())?;
        if (*file == "notice" && *change == json!({"name":notice,"action":"forgetNotice"}))
            || (*file == "tone" && *change == json!({"name":"ddh.tone","action":"forgetTone"}))
        {
            match fs::remove_file(root.join(file)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(()),
            }
            return Ok(json!({"removed":true}));
        }
        let value = change["value"]
            .as_str()
            .filter(|s| valid(s, file, allowed))
            .ok_or(())?;
        fs::create_dir_all(root).map_err(|_| ())?;
        let temp = root.join(Uuid::new_v4().to_string());
        let mut handle = File::create_new(&temp).map_err(|_| ())?;
        let result = (|| {
            handle.write_all(value.as_bytes())?;
            handle.sync_all()?;
            drop(handle);
            fs::rename(&temp, root.join(file))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
            return Err(());
        }
        return Ok(json!({"saved":true}));
    }
    let mut out = json!({});
    for (name, file, allowed) in fields {
        if let Ok(handle) = File::open(root.join(file)) {
            let mut value = String::new();
            if handle.take(257).read_to_string(&mut value).is_ok() && valid(&value, file, allowed) {
                out[name] = json!(value);
            }
        }
    }
    #[cfg(target_os = "android")]
    if let Some(receipt) = super::android::launch_notice()
        && valid(&receipt, "notice", &[])
    {
        out["launchNotice"] = json!(receipt);
    }
    Ok(out)
}
#[cfg(windows)]
pub(super) fn effective_dark_mode(product: &str) -> bool {
    if let (Ok(base), Ok(ch)) = (root(), channel())
        && let Ok(raw) = fs::read_to_string(base.join("preferences").join(ch).join(product).join("tone"))
    {
        match raw.trim() {
            "night" => return true,
            "day" => return false,
            _ => {}
        }
    }
    crate::system_verification::system_prefers_dark()
}
pub(super) async fn handle(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(change): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    #[cfg(windows)]
    let tone_changed = change.get("name").and_then(Value::as_str) == Some("ddh.tone");
    let state = s.clone();
    let result = tokio::task::spawn_blocking(move || {
        let path = root()?
            .join("preferences")
            .join(channel()?)
            .join(&state.product);
        settings(&path, &state.product, &change)
    })
    .await
    .unwrap_or(Err(()))
    .map(Json)
    .map_err(|_| fail(StatusCode::BAD_REQUEST, "PREFERENCES_UNAVAILABLE"))?;
    #[cfg(windows)]
    if tone_changed {
        let dark = effective_dark_mode(&s.product);
        let _ = crate::system_verification::apply_titlebar_theme(s.port, dark);
        crate::desktop::theme_changed();
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persist_only_allowed_choices() {
        let dir = std::env::temp_dir().join(format!("ddh-preferences-{}", Uuid::new_v4()));
        let read = |change| settings(&dir, "admin", &change);
        assert_eq!(read(json!({})).unwrap(), json!({}));
        for (name, v) in [
            ("../outside", "yes"),
            (
                concat!("ddh.traveler.notice.", env!("CARGO_PKG_VERSION")),
                "yes",
            ),
            ("ddh.motion", "abc"),
        ] {
            assert!(read(json!({"name":name,"value":v})).is_err());
        }
        fs::create_dir(&dir).unwrap();
        for v in ["play", "pause", "off"] {
            read(json!({"name":"ddh.motion","value":v})).unwrap();
            assert_eq!(read(json!({})).unwrap()["ddh.motion"], v);
        }
        let notice = "ddh.admin.notice";
        let record = json!({"app":"admin","at":1734508800000_u64,"digest":"a".repeat(64),"status":"acknowledged","version":env!("CARGO_PKG_VERSION")});
        let value = record.to_string();
        for (key, v) in [
            ("app", json!("traveler")),
            ("status", json!("declined")),
            ("version", json!("wrong")),
            ("digest", json!("a".repeat(63))),
            ("at", json!(-1)),
            ("extra", json!("unexpected")),
        ] {
            let mut wrong = record.clone();
            wrong[key] = v;
            assert!(read(json!({"name":notice,"value":wrong.to_string()})).is_err());
        }
        assert!(read(json!({"name":notice,"value":"yes"})).is_err());
        read(json!({"name":notice,"value":value})).unwrap();
        assert_eq!(read(json!({})).unwrap()[notice], value);
        read(json!({"name":"ddh.tone","value":"night"})).unwrap();
        assert!(read(json!({"name":"ddh.tone","action":"forgetNotice"})).is_err());
        assert!(read(json!({"name":"ddh.traveler.notice","action":"forgetNotice"})).is_err());
        read(json!({"name":notice,"action":"forgetNotice"})).unwrap();
        let kept = read(json!({})).unwrap();
        assert!(kept.get(notice).is_none());
        assert_eq!(kept["ddh.tone"], "night");
        assert!(read(json!({"name":notice,"action":"forgetTone"})).is_err());
        read(json!({"name":"ddh.tone","action":"forgetTone"})).unwrap();
        assert!(read(json!({})).unwrap().get("ddh.tone").is_none());
        assert!(settings(&dir, "traveler", &json!({})).unwrap()["ddh.traveler.notice"].is_null());
        fs::write(dir.join("notice"), format!("{value}{}", " ".repeat(300))).unwrap();
        assert!(read(json!({})).unwrap()[notice].is_null());
        fs::remove_file(dir.join("notice")).unwrap();
        fs::remove_file(dir.join("motion")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
