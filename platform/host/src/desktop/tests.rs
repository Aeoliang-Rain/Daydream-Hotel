use super::*;

#[test]
fn cold_window_uses_only_the_books_default_and_does_not_force_sign_in() {
    let mut book = json!({"profiles":[
        {"id":"first", "default":true, "saved":false},
        {"id":"second", "default":false, "saved":true}
    ]});
    assert_eq!(initial_profile(&book).as_deref(), Some("first"));
    book["profiles"][0]["default"] = json!(false);
    book["profiles"][1]["default"] = json!(true);
    assert_eq!(initial_profile(&book).as_deref(), Some("second"));
    assert_eq!(initial_profile(&json!({"profiles":[]})), None);
    assert_eq!(initial_profile(&Value::Null), None);
}

#[test]
fn last_window_prompts_until_a_choice_is_remembered_and_again_after_reset() {
    assert_eq!(remembered_exit(&json!({})), None);
    assert_eq!(remembered_exit(&json!({"exit":"stay"})), Some(false));
    assert_eq!(remembered_exit(&json!({"exit":"quit"})), Some(true));
    assert_eq!(remembered_exit(&json!({"exit":"ask"})), None);
    assert_eq!(remembered_exit(&json!({"exit":true})), None);
}

#[test]
fn shortcut_binds_the_exact_hotel_and_traveler() {
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let list = json!({"profiles":[{"instance":"alpha","user":first.to_string(),"id":"1"},
 {"instance":"beta","user":first.to_string(),"id":"2"},{"instance":"alpha","user":second.to_string(),"id":"3"}]});
    let pick = |hotel, user| format!("{}.{}", Uuid::new_v4(), shortcut::tag(hotel, user));
    assert_eq!(
        shortcut_account(&list, &pick("alpha", first)).as_deref(),
        Some("1")
    );
    assert_eq!(
        shortcut_account(&list, &pick("beta", first)).as_deref(),
        Some("2")
    );
    assert_eq!(
        shortcut_account(&list, &pick("alpha", second)).as_deref(),
        Some("3")
    );
    assert_eq!(shortcut_account(&list, &pick("beta", second)), None);
    assert_eq!(shortcut_account(&list, "file:///"), None);
}
#[test]
fn startup_recovery_requires_an_early_failed_unactivated_exit() {
    use std::os::windows::process::ExitStatusExt;
    use std::process::ExitStatus;
    let mut access = Access::new("restore");
    let failed = Some(ExitStatus::from_raw(1));
    assert!(should_retry_start(&access, failed));
    assert!(!should_retry_start(&access, Some(ExitStatus::from_raw(0))));
    assert!(!should_retry_start(&access, None));
    access.born -= Duration::from_secs(11);
    assert!(!should_retry_start(&access, failed));
    access.born = std::time::Instant::now();
    access.boot = None;
    assert!(!should_retry_start(&access, failed));
}

#[tokio::test]
async fn background_window_waits_for_a_registered_renderer() {
    let dir = std::env::temp_dir().join(format!("ddh-window-state-{}", Uuid::new_v4()));
    let web = dir.join("web");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(
        web.join("index.html"),
        r#"<html data-product="traveler"></html>"#,
    )
    .unwrap();
    let mut win = Window::new(&dir, "traveler", None, false).await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let origin = format!("http://127.0.0.1:{}", win.local.port);
    for _ in 0..2 {
        let headers = ticket_headers(&win.local);
        let info = client
            .get(format!("{origin}/client/info"))
            .send()
            .await
            .unwrap();
        assert_eq!(info.status(), StatusCode::FORBIDDEN);
        let operation = client
            .post(format!("{origin}/client/rpc"))
            .headers(headers)
            .json(&json!({"command":"me","data":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(operation.status(), StatusCode::FORBIDDEN);
        assert!(!win.hide().await);
    }
    drop(win);
    std::fs::remove_file(web.join("index.html")).unwrap();
    std::fs::remove_dir(web).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

// The child is this test binary, blocked on a private pipe until registration.
// No browser, desktop UI, application profiles or external network are involved.
#[tokio::test]
async fn registered_renderer_round_trip_and_profile_cleanup() {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;

    const CHILD: &str = "DDH_TEST_RENDERER_PROFILE";
    let root = std::env::temp_dir();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    if let Ok(id) = std::env::var(CHILD) {
        let scratch = root.join(format!("daydream-{}", Uuid::parse_str(&id).unwrap()));
        assert!(is_ephemeral_profile(&scratch));
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        let (port, boot): (u16, String) = serde_json::from_str(&line).unwrap();
        let origin = format!("http://127.0.0.1:{port}");
        let activation = client
            .post(format!("{origin}/client/activate"))
            .header("origin", &origin)
            .header("x-native-session", boot)
            .send()
            .await
            .unwrap();
        assert_eq!(activation.status(), StatusCode::OK);
        let activated: Value = activation.json().await.unwrap();
        assert_eq!(activated["initial"], "restore");
        let info = client
            .get(format!("{origin}/client/info"))
            .header("sec-fetch-site", "same-origin")
            .send()
            .await
            .unwrap();
        assert_eq!(info.status(), StatusCode::OK);
        assert_eq!(info.json::<Value>().await.unwrap()["authenticated"], false);
        let business = client
            .post(format!("{origin}/client/rpc"))
            .header("origin", &origin)
            .header("x-native-session", activated["session"].as_str().unwrap())
            .json(&json!({"command":"me","data":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(business.status(), StatusCode::UNAUTHORIZED);
        std::fs::write(scratch.join("ready"), []).unwrap();
        line.clear();
        std::io::stdin().read_line(&mut line).unwrap();
        match line.trim() {
            "failed" => std::process::exit(7),
            "normal" => {
                // A sibling may have been shown and closed in the meantime.
                let final_info = client
                    .get(format!("{origin}/client/info"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(final_info.status(), StatusCode::OK);
            }
            _ => {}
        }
        return;
    }

    async fn attach(win: &mut Window) -> (PathBuf, Arc<SpawnedBrowser>, std::process::ChildStdin) {
        let id = Uuid::new_v4();
        let scratch = std::env::temp_dir().join(format!("daydream-{id}"));
        crate::create_private_temp_dir(&scratch).unwrap();
        win.scratch = Some(scratch.clone());
        let bootstrap = scratch.join("bootstrap.html");
        std::fs::write(&bootstrap, "fixture").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "desktop::tests::registered_renderer_round_trip_and_profile_cleanup",
            ])
            .creation_flags(CREATE_NO_WINDOW.0)
            .env(CHILD, id.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let child = win.visible.insert(child);
        let renderer = Arc::new(SpawnedBrowser::from_child(child).unwrap());
        assert!(renderer.job_handle().is_some());
        win.browser = Some(renderer.clone());
        let access = Access::new("restore");
        let launch = serde_json::to_string(&(win.local.port, &access.boot)).unwrap();
        crate::arm_desktop_window(&win.local, access, renderer.clone(), bootstrap.clone());
        let mut pipe = child.stdin.take().unwrap();
        writeln!(pipe, "{launch}").unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !scratch.join("ready").is_file() || bootstrap.exists() {
                assert!(win.visible(), "fixture renderer exited before activation");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        (scratch, renderer, pipe)
    }

    async fn wait_for_exit(renderer: &SpawnedBrowser) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while renderer.is_alive() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }

    async fn wait_for_cleanup(scratch: &Path) {
        // Cleanup may retry briefly while Windows releases profile handles.
        tokio::time::timeout(Duration::from_secs(3), async {
            while scratch.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }

    let dir = root.join(format!("ddh-window-test-{}", Uuid::new_v4()));
    let web = dir.join("web");
    std::fs::create_dir_all(&web).unwrap();
    let index = web.join("index.html");
    let page = r#"<html data-product="traveler"></html>"#;
    std::fs::write(&index, page).unwrap();
    let mut win = Window::new(&dir, "traveler", None, false).await.unwrap();
    let origin = format!("http://127.0.0.1:{}", win.local.port);
    let info = || client.get(format!("{origin}/client/info")).send();
    let mut sibling = Window::new(&dir, "traveler", None, false).await.unwrap();
    let (sibling_profile, sibling_renderer, mut sibling_pipe) = attach(&mut sibling).await;
    assert_ne!(win.local.port, sibling.local.port);
    for mode in ["normal", "failed", "hide", "release"] {
        assert_eq!(info().await.unwrap().status(), StatusCode::FORBIDDEN);
        let (scratch, renderer, mut pipe) = attach(&mut win).await;
        // The listener is live, but the parent is not the registered renderer.
        assert_eq!(info().await.unwrap().status(), StatusCode::FORBIDDEN);
        match mode {
            "hide" => assert!(!win.hide().await),
            "release" => win.release().await,
            _ => writeln!(pipe, "{mode}").unwrap(),
        }
        wait_for_exit(&renderer).await;
        if matches!(mode, "normal" | "failed") {
            let status = win.visible.as_mut().unwrap().wait().unwrap();
            assert_eq!(status.code(), Some(if mode == "normal" { 0 } else { 7 }));
        }
        win.detach_renderer();
        assert_eq!(info().await.unwrap().status(), StatusCode::FORBIDDEN);
        wait_for_cleanup(&scratch).await;
        assert!(sibling_renderer.is_alive());
        assert!(sibling_profile.join("ready").is_file());
        assert_eq!(std::fs::read_to_string(&index).unwrap(), page);
    }
    writeln!(sibling_pipe, "normal").unwrap();
    wait_for_exit(&sibling_renderer).await;
    assert!(sibling.visible.as_mut().unwrap().wait().unwrap().success());
    sibling.detach_renderer();
    wait_for_cleanup(&sibling_profile).await;
    drop(sibling);

    // The completion card remains usable after the window closes. A late
    // cancellation with no pending login cannot create a new account session.
    let done = client
        .get(format!("{origin}/client/callback/done"))
        .send()
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(done.headers()["cache-control"], "no-store");
    let late = client
        .get(format!(
            "{origin}/client/callback?error=access_denied&state=cancelled"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(late.status(), StatusCode::BAD_REQUEST);
    assert!(win.local.connection.lock().await.is_none());
    drop(win);
    std::fs::remove_file(index).unwrap();
    std::fs::remove_dir(web).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn two_windows_do_not_accept_a_previous_or_sibling_ticket() {
    let dir = std::env::temp_dir().join(format!("ddh-test-{}", Uuid::new_v4()));
    let web = dir.join("web");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(
        web.join("index.html"),
        r#"<html data-product="traveler"></html>"#,
    )
    .unwrap();
    // Exercise ticket isolation on two independent listeners. Real desktop
    // listeners also require a live renderer; that gate is tested separately.
    let (_, a, serve_a) = listener(web.clone(), "traveler".to_owned()).await.unwrap();
    let (_, b, serve_b) = listener(web.clone(), "traveler".to_owned()).await.unwrap();
    let task_a = tokio::spawn(serve_a);
    let task_b = tokio::spawn(serve_b);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let post = |s: &Local, path: &str, secret: &str| {
        let origin = format!("http://127.0.0.1:{}", s.port);
        client
            .post(format!("{origin}/client/{path}"))
            .header("origin", origin)
            .header("x-native-session", secret)
            .json(&json!({}))
            .send()
    };
    let boot = rotate(&a, "restore");
    let second = rotate(&b, "manager");
    assert_eq!(post(&b, "activate", &boot).await.unwrap().status(), 403);
    let one: Value = post(&a, "activate", &boot)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(one["initial"], "restore");
    assert_eq!(post(&a, "activate", &boot).await.unwrap().status(), 401);
    let two: Value = post(&b, "activate", &second)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(two["initial"], "manager");
    assert_ne!(one["session"], two["session"]);
    let old = one["session"].as_str().unwrap();
    assert_eq!(post(&b, "accounts", old).await.unwrap().status(), 403);
    rotate(&a, "live");
    assert_eq!(post(&a, "accounts", old).await.unwrap().status(), 403);
    task_a.abort();
    task_b.abort();
    std::fs::remove_file(web.join("index.html")).unwrap();
    std::fs::remove_dir(web).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
#[ignore = "Requires an interactive Windows shell. Run explicitly on the desktop acceptance host."]
async fn explorer_tray_receives_only_public_activation_requests() {
    let name = format!("HotelQA.{}", Uuid::new_v4());
    let (tx, mut rx) = mpsc::channel(8);
    assert!(TX.set(tx).is_ok());
    let _icon = tray::spawn(
        name.clone(),
        "白日梦酒店 · 通知区验收".into(),
        &std::env::temp_dir().join(&name),
    )
    .unwrap();
    assert!(tray::signal(&name, None));
    assert!(matches!(rx.recv().await, Some(Event::Manager)));
    let target = format!("{}.{}", Uuid::new_v4(), shortcut::tag("QA", Uuid::new_v4()));
    assert!(tray::signal(&name, Some(&target)));
    assert!(matches!(rx.recv().await,Some(Event::Shortcut(v)) if v==target));
    assert!(!tray::signal(&name, Some("not-a-target")));
    assert!(rx.try_recv().is_err());
}

#[test]
fn shortcut_requests_stay_ordered_and_private_to_the_current_window() {
    let a = 11001;
    let b = 11002;
    let id = Uuid::new_v4();
    let first = format!("{}.{}", Uuid::new_v4(), shortcut::tag("QA", id));
    let second = format!("{}.{}", Uuid::new_v4(), shortcut::tag("QA", id));
    assert!(enqueue_shortcut(a, "invalid").is_err());
    assert!(take_shortcut(a).is_none());
    enqueue_shortcut(a, &first).unwrap();
    enqueue_shortcut(a, &second).unwrap();
    enqueue_shortcut(b, &second).unwrap();
    assert_eq!(take_shortcut(a).as_ref(), Some(&first));
    assert_eq!(take_shortcut(a).as_ref(), Some(&second));
    assert!(take_shortcut(a).is_none());
    assert_eq!(take_shortcut(b).as_ref(), Some(&second));
    for _ in 0..32 {
        enqueue_shortcut(a, &first).unwrap();
    }
    assert!(enqueue_shortcut(a, &second).is_err());
    clear_shortcuts(a);
    assert!(take_shortcut(a).is_none());
}

#[tokio::test]
async fn sec_p0_3_tray_hide_clears_active_task_but_preserves_privacy_login_guard() {
    let dir = std::env::temp_dir().join(format!("ddh-hide-privacy-{}", Uuid::new_v4()));
    let web = dir.join("web");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(
        web.join("index.html"),
        r#"<html data-product="traveler"></html>"#,
    )
    .unwrap();
    let mut win = Window::new(&dir, "traveler", None, false).await.unwrap();
    let mut hdrs = axum::http::HeaderMap::new();
    let guard_val = "g".repeat(43);
    hdrs.insert(crate::approval::GUARD, guard_val.parse().unwrap());
    let mut session = crate::approval::Session::receive(
        crate::approval::Login {
            revision: 1,
            internal: true,
            origin: "https://approval.example".into(),
        },
        &hdrs,
    )
    .unwrap();
    session.install_test_active(Uuid::new_v4(), false);
    assert!(
        session.has_active(),
        "active approval task must be present before tray hide"
    );
    let mut binding = crate::profiles::Binding::new(
        crate::profiles::Route {
            entry: "https://hotel.example".into(),
            proxy: String::new(),
            headers: Default::default(),
        },
        &json!({}),
    )
    .unwrap();
    binding.policy.background = true;
    binding.owner = Some("traveler-1".into());
    {
        let mut conn = win.local.connection.lock().await;
        *conn = Some(crate::Connection {
            disconnected: false,
            choices: crate::choices::Choices::default(),
            privacy: Some(session),
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            surfaces: None,
            http: crate::AccountHttp::fixture("https://hotel.example"),
            entry: "https://hotel.example".into(),
            routing: String::new(),
            instance: Uuid::new_v4().to_string(),
            pending: None,
            staged: None,
            login_revision: 1,
            session: Some("session-cookie".into()),
            modes: vec!["internal".into()],
            legal: json!({}),
            session_gen: 1,
            verified_custody: None,
            custody_cache: Arc::new(Mutex::new(crate::custody::VaultSessionCache::default())),
        });
    }
    assert!(win.hide().await, "background-enabled session stays alive on tray hide");
    {
        let conn = win.local.connection.lock().await;
        let privacy = conn
            .as_ref()
            .unwrap()
            .privacy
            .as_ref()
            .expect("privacy guard must survive tray hide");
        assert!(!privacy.has_active());
        assert_eq!(privacy.guard.as_bytes(), guard_val.as_bytes());
    }
    drop(win);
    let _ = std::fs::remove_dir_all(&dir);
}
