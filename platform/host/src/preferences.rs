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
    let notice = format!("ddh.{product}.notice.0.2.1");
    let fields: [(&str, &str, &[&str]); 3] = [
        (&notice, "notice-021", &["yes"]),
        ("ddh.motion", "motion", &["play", "pause", "off"]),
        ("ddh.tone", "tone", &["day", "night"]),
    ];
    if let Some(name) = change.get("name") {
        let (_, file, allowed) = fields.iter().find(|(n, _, _)| name == *n).ok_or(())?;
        let value = change["value"]
            .as_str()
            .filter(|s| allowed.contains(s))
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
            if handle.take(32).read_to_string(&mut value).is_ok()
                && allowed.contains(&value.as_str())
            {
                out[name] = json!(value);
            }
        }
    }
    Ok(out)
}
pub(super) async fn handle(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(change): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    tokio::task::spawn_blocking(move || {
        let path = root()?
            .join("preferences")
            .join(channel()?)
            .join(&s.product);
        settings(&path, &s.product, &change)
    })
    .await
    .unwrap_or(Err(()))
    .map(Json)
    .map_err(|_| fail(StatusCode::BAD_REQUEST, "PREFERENCES_UNAVAILABLE"))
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
            ("ddh.traveler.notice.0.2.1", "yes"),
            ("ddh.motion", "abc"),
        ] {
            assert!(read(json!({"name":name,"value":v})).is_err());
        }
        fs::create_dir(&dir).unwrap();
        for v in ["play", "pause", "off"] {
            read(json!({"name":"ddh.motion","value":v})).unwrap();
            assert_eq!(read(json!({})).unwrap()["ddh.motion"], v);
        }
        read(json!({"name":"ddh.admin.notice.0.2.1","value":"yes"})).unwrap();
        assert_eq!(read(json!({})).unwrap()["ddh.admin.notice.0.2.1"], "yes");
        fs::remove_file(dir.join("notice-021")).unwrap();
        fs::remove_file(dir.join("motion")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
