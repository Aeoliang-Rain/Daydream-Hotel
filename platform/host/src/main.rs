#![cfg_attr(windows, windows_subsystem = "windows")]
use std::{path::PathBuf, process::Command};
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let dir = std::env::current_exe()?.parent().unwrap().to_owned();
    let config = std::fs::read_to_string(dir.join("product.txt"))?;
    let (url, server) = daydream_native::launch(dir.join("web"), config.trim().to_owned()).await?;
    if std::env::args().any(|s| s == "--smoke") {
        let origin = url.split("/#").next().unwrap();
        let task = tokio::spawn(server);
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(http.get(origin).send().await.unwrap().status().is_success());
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
