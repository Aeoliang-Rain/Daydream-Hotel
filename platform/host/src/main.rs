#![cfg_attr(windows, windows_subsystem = "windows")]
use std::{path::PathBuf, process::Command};
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let dir = std::env::current_exe()?.parent().unwrap().to_owned();
    let config = std::fs::read_to_string(dir.join("product.txt"))?;
    #[cfg(windows)]
    let target = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [option, id]
            if option == "--open-dream"
                && config.trim() == "traveler"
                && daydream_native::shortcut::valid_target(id) =>
        {
            if daydream_native::shortcut::focus_existing(id) {
                return Ok(());
            }
            Some(id.clone())
        }
        args if args.iter().any(|x| x == "--open-dream") => {
            return Err(std::io::Error::other("Invalid shortcut"));
        }
        _ => None,
    };
    let (url, server) = daydream_native::launch(dir.join("web"), config.trim().to_owned()).await?;
    #[cfg(windows)]
    let url = target.map(|t| format!("{url}&open={t}")).unwrap_or(url);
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
