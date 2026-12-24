#![cfg_attr(windows, windows_subsystem = "windows")]
#[cfg(not(windows))]
use std::{path::PathBuf, process::Command};
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let dir = std::env::current_exe()?.parent().unwrap().to_owned();
    let config = std::fs::read_to_string(dir.join("product.txt"))?;
    #[cfg(windows)]
    let target = target_arg(
        &std::env::args().skip(1).collect::<Vec<_>>(),
        config.trim(),
        std::env::current_exe()?
            .file_stem()
            .is_some_and(|s| s.to_string_lossy().ends_with("-preview")),
    )?;
    #[cfg(windows)]
    if !std::env::args().any(|v| v == "--smoke") {
        return daydream_native::desktop::run(dir, config.trim().to_owned(), target).await;
    }
    let (url, server) = daydream_native::launch(dir.join("web"), config.trim().to_owned()).await?;
    if std::env::args().any(|s| s == "--smoke") {
        let origin = url.split("/#").next().unwrap();
        let task = tokio::spawn(server);
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let page = http.get(origin).send().await.unwrap();
        assert!(page.status().is_success());
        assert!(
            !page.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("unsafe-eval")
        );
        for file in ["worker.js", "device.js", "device_bg.wasm"] {
            let asset = http
                .get(format!("{origin}/device/{file}"))
                .send()
                .await
                .unwrap();
            assert!(asset.status().is_success());
            let policy = asset.headers()["content-security-policy"].to_str().unwrap();
            assert_eq!(policy.contains("'wasm-unsafe-eval'"), file == "worker.js");
            if file == "device_bg.wasm" {
                assert_eq!(asset.headers()["content-type"], "application/wasm");
            }
            assert!(!asset.bytes().await.unwrap().is_empty());
        }
        assert_eq!(
            http.post(format!("{origin}/client/logout"))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        task.abort();
        return Ok(());
    }
    #[cfg(windows)]
    return Ok(());
    #[cfg(not(windows))]
    {
        let edge = ["ProgramFiles(x86)", "ProgramFiles"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|s| PathBuf::from(s).join("Microsoft/Edge/Application/msedge.exe"))
            .find(|f| f.is_file())
            .ok_or_else(|| std::io::Error::other("Microsoft Edge required"))?;
        let profile = std::env::temp_dir().join(format!("daydream-{}", uuid::Uuid::new_v4()));
        daydream_native::create_private_temp_dir(&profile)?;
        let mut child = Command::new(edge)
            .arg(format!("--app={url}"))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-features=Translate,msEdgeSidebarV2,EdgeCollections")
            .arg("--disable-translate")
            .arg("--lang=zh-CN")
            .arg("--disable-extensions")
            .arg("--disable-background-networking")
            .arg("--disable-sync")
            .arg("--window-size=1280,840")
            .arg(format!("--user-data-dir={}", profile.display()))
            .spawn()?;
        let outcome = tokio::select! {
            result = server => result,
            _ = tokio::task::spawn_blocking(move || child.wait()) => Ok(()),
        };
        for attempt in 0..10 {
            if !profile
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !m.is_symlink())
                || std::fs::remove_dir_all(&profile).is_ok()
            {
                break;
            }
            if attempt + 1 < 10 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        outcome
    }
}

#[cfg(windows)]
fn target_arg(args: &[String], product: &str, preview: bool) -> std::io::Result<Option<String>> {
    parse_activation(args, product, preview, daydream_native::notification_target)
}
#[cfg(windows)]
fn parse_activation(
    args: &[String],
    product: &str,
    preview: bool,
    resolve: impl FnOnce(&str) -> Option<String>,
) -> std::io::Result<Option<String>> {
    let invalid = || std::io::Error::other("Invalid shortcut");
    let target = match args {
        [option, id] if option == "--open-dream" && id.as_bytes().get(14) != Some(&b'8') => {
            id.clone()
        }
        [option, uri] if option == "--notification" && product == "traveler" => {
            let prefix = if preview {
                "daydream-hotel-preview://notice/"
            } else {
                "daydream-hotel://notice/"
            };
            let token = uri.strip_prefix(prefix).ok_or_else(invalid)?;
            let parsed = token.parse::<uuid::Uuid>().map_err(|_| invalid())?;
            if parsed.to_string() != token
                || parsed.as_bytes()[6] >> 4 != 8
                || parsed.as_bytes()[8] & 0xc0 != 0x80
            {
                return Err(invalid());
            }
            resolve(token).ok_or_else(invalid)?
        }
        _ if args
            .iter()
            .any(|x| matches!(x.as_str(), "--open-dream" | "--notification")) =>
        {
            return Err(invalid());
        }
        _ => return Ok(None),
    };
    if product != "traveler" || !daydream_native::shortcut::valid_target(&target) {
        return Err(invalid());
    }
    Ok(Some(target))
}

#[cfg(all(test, windows))]
#[test]
fn activation_is_bound_to_product_channel_and_canonical_target() {
    let ticket = "25c1675b-dcc6-8b7d-acbe-f080bc8c4f84";
    let target = format!("{ticket}.{}", "d".repeat(64));
    let resolve = |value: &str| (value == ticket).then(|| target.clone());
    for preview in [false, true] {
        let scheme = if preview {
            "daydream-hotel-preview"
        } else {
            "daydream-hotel"
        };
        let raw = format!("{scheme}://notice/{ticket}");
        let args = ["--notification".into(), raw.clone()];
        assert_eq!(
            parse_activation(&args, "traveler", preview, resolve)
                .unwrap()
                .as_deref(),
            Some(target.as_str())
        );
        assert!(parse_activation(&args, "traveler", !preview, resolve).is_err());
        assert!(
            parse_activation(
                &["--open-dream".into(), target.clone()],
                "traveler",
                preview,
                resolve
            )
            .is_err()
        );
        for product in ["studio", "admin"] {
            assert!(target_arg(&args, product, preview).is_err());
        }
        for v in [
            format!("{raw}?next=/"),
            format!("{raw}/"),
            format!("{raw}#extra"),
            format!("{raw}%20"),
            raw.to_uppercase(),
            "https://example.invalid".into(),
        ] {
            assert!(target_arg(&["--notification".into(), v], "traveler", preview).is_err());
        }
        assert!(
            target_arg(
                &["--notification".into(), raw, "--smoke".into()],
                "traveler",
                preview
            )
            .is_err()
        );
    }
}
