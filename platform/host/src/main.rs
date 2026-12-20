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
        let mut child = Command::new(edge)
            .arg(format!("--app={url}"))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--inprivate")
            .arg(format!("--user-data-dir={}", profile.display()))
            .spawn()?;
        tokio::select! {result=server=>result,_=tokio::task::spawn_blocking(move||child.wait())=>Ok(())}
    }
}

#[cfg(windows)]
fn target_arg(args: &[String], product: &str, preview: bool) -> std::io::Result<Option<String>> {
    let invalid = || std::io::Error::other("Invalid shortcut");
    let value = match args {
        [option, id] if option == "--open-dream" => id.as_str(),
        [option, uri] if option == "--notification" => {
            let prefix = if preview {
                "daydream-hotel-preview://open/"
            } else {
                "daydream-hotel://open/"
            };
            uri.strip_prefix(prefix).ok_or_else(invalid)?
        }
        _ if args
            .iter()
            .any(|x| matches!(x.as_str(), "--open-dream" | "--notification")) =>
        {
            return Err(invalid());
        }
        _ => return Ok(None),
    };
    if product != "traveler" || !daydream_native::shortcut::valid_target(value) {
        return Err(invalid());
    }
    Ok(Some(value.to_owned()))
}

#[cfg(all(test, windows))]
#[test]
fn activation_is_bound_to_product_channel_and_canonical_target() {
    let target = format!("{}.{}", uuid::Uuid::new_v4(), "d".repeat(64));
    for preview in [false, true] {
        let scheme = if preview {
            "daydream-hotel-preview"
        } else {
            "daydream-hotel"
        };
        let raw = format!("{scheme}://open/{target}");
        let args = ["--notification".into(), raw.clone()];
        assert_eq!(
            target_arg(&args, "traveler", preview).unwrap().as_deref(),
            Some(target.as_str())
        );
        assert!(target_arg(&args, "traveler", !preview).is_err());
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
