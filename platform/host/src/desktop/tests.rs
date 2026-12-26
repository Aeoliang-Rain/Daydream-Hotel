use super::*;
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
    let a = Window::new(&dir, "traveler", None, false).await.unwrap();
    let b = Window::new(&dir, "traveler", None, true).await.unwrap();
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
    let boot = rotate(&a.local, "restore");
    let second = rotate(&b.local, "manager");
    assert_eq!(
        post(&b.local, "activate", &boot).await.unwrap().status(),
        403
    );
    let one: Value = post(&a.local, "activate", &boot)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(one["initial"], "restore");
    assert_eq!(
        post(&a.local, "activate", &boot).await.unwrap().status(),
        401
    );
    let two: Value = post(&b.local, "activate", &second)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(two["initial"], "manager");
    assert_ne!(one["session"], two["session"]);
    let old = one["session"].as_str().unwrap();
    assert_eq!(post(&b.local, "accounts", old).await.unwrap().status(), 403);
    rotate(&a.local, "live");
    assert_eq!(post(&a.local, "accounts", old).await.unwrap().status(), 403);
    drop(a);
    drop(b);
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
            internal: true,
            tunnel: true,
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
            entry: "https://hotel.example".into(),
            routing: String::new(),
            instance: Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: true,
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
