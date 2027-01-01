use super::*;
use std::sync::atomic::AtomicUsize;
#[tokio::test]
async fn native_job_outlives_its_window_but_not_a_withdrawn_grant() {
    const LEASE: &str = "de1968fb-0296-4924-97b0-9b1f1c8b9a9d";
    let steps = Arc::new(AtomicUsize::new(0));
    let count = steps.clone();
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry = format!("http://{}", up.local_addr().unwrap());
    let service=Router::new().route("/client/rpc",post(move|h:HeaderMap,Json(b):Json<Value>|{
   let count=count.clone();
   let tx=tx.clone();
   async move {
       assert_eq!(h[header::COOKIE],"hotel=local");
       assert!(!h.contains_key(header::AUTHORIZATION));
       if b["command"]=="backgroundSettings"{
          assert_eq!(b["data"]["op"],"stop");
          tx.send("ended").await.unwrap();
          return Json(json!({"ok":true})).into_response();
       }
       assert_eq!(b["command"],"backgroundRun");
       let probe=&b["data"]["backgroundProbe"];
       assert!(b["data"].get("input").is_none()&&probe.get("input").is_none()&&probe.get("value").is_none());
       assert!(!b.to_string().contains("private draft"));
       assert!(b["data"].get("dreamCall").is_none() && b["data"].get("session").is_none());
       if probe["op"]=="review" {
           return Json(json!({"state":"CURRENT","epoch":9,"result":{"review":"reviewed"}})).into_response();
       }
       if probe["op"]=="start" {
           assert_eq!(probe["review"],"reviewed");
           return Json(json!({"state":"CURRENT","epoch":9,"result":{"id":LEASE}})).into_response();
       }
       assert_eq!(probe["id"],LEASE);
       if probe["op"]=="step"{
         let current=count.fetch_add(1,Ordering::SeqCst);
         assert_eq!(probe["step"],current);
       }else{
         assert_eq!(probe["op"],"finish");
         if probe["step"]==1{return StatusCode::FORBIDDEN.into_response();}
         tx.send("first").await.unwrap();
       }
       Json(json!({"state":"CURRENT","epoch":9,"result":{"intervalMs":1000},
         "computeLimits":{"computeSlots":8,"computeMemoryMiB":16,"computeBuffer":262144,"computeTimeMs":30000,"computeIdleMs":300000,"computeInput":16384,"computeOutput":65536}})).into_response()
   }
 }));
    let issuer = tokio::spawn(async move { axum::serve(up, service).await.unwrap() });
    let native = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = native.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let access = Access::new("restore");
    let mut binding = profiles::Binding::new(
        profiles::Route {
            entry: entry.clone(),
            proxy: String::new(),
            headers: Default::default(),
        },
        &json!({}),
    )
    .unwrap();
    binding.owner = Some(id());
    binding.policy.background = true;
    let mut h = HeaderMap::new();
    for (name, value) in [
        ("origin", &origin),
        ("x-native-session", &access.ticket),
        ("x-daydream-context", &binding.generation),
    ] {
        h.insert(name, HeaderValue::from_str(value).unwrap());
    }
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let app = id();
    let runs = device_runtime::Sessions::default();
    let mut package: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/programs/notes/dream.json")).unwrap();
    package["requirements"]
        .as_object_mut()
        .unwrap()
        .remove("localState");
    package["resources"] = json!([]);
    let target = json!({"source":"main","module":"notebook","mode":"limited","version":1,"action":"notes.append"});
    package["background"] = json!([target]);
    package["background"][0]["purpose"] = json!("Write transient session state");
    let mut reply = json!({"result":package,"epoch":9});
    let mut data = json!({"op":"start","id":LEASE,"dream":app,"version":package["version"],"digest":"b".repeat(64),"epoch":9,"target":target,"input":{"text":"private draft"}});
    runs.accepted("open", &manifest(&data).unwrap(), &mut reply)
        .await
        .unwrap();
    data["session"] = reply["local"]["session"].clone();
    data["owner"] = reply["local"]["owner"].clone();
    data["method"] = json!("attach");
    data["frontend"] = json!("main");
    data["channel"] = runs.call(data.clone()).await.unwrap()["channel"].clone();
    data["hostSdkVersion"] = manifest(&data).unwrap()["hostSdkVersion"].clone();
    let ticket = runs.test_hosted_ticket(&data, Some(&data["input"])).unwrap();
    let status_ticket = runs.test_hosted_ticket(&data, None).unwrap();
    let mut choices = choices::Choices::default();
    choices.apply_unified_policy(
        crate::login_policy::UnifiedLoginPolicy::from_preset(
            crate::login_policy::LoginPreset::Script,
            "traveler",
        )
        .unwrap(),
    );
    let c = Connection {
        disconnected: false,
        choices,
        privacy: None,
        visit: None,
        runs,
        network: Default::default(),
        sync_keys: Default::default(),
        automation: Default::default(),
        binding,
        surfaces: None,
        http: crate::AccountHttp::fixture(&entry),
        entry,
        routing: String::new(),
        instance: id(),
        pending: None,
        staged: None,
        login_revision: 1,
        session: Some("hotel=local".into()),
        modes: vec![],
        legal: Value::Null,
        session_gen: 1,
        verified_custody: None,
        custody_cache: Default::default(),
    };
    let local = Arc::new(Local {
        access: std::sync::Mutex::new(access),
        port,
        product: "traveler".into(),
        connection: Mutex::new(Some(c)),
    });
    let router = Router::new()
        .route("/client/background", post(manage))
        .route("/client/rpc", post(crate::call))
        .with_state(local.clone());
    let host = tokio::spawn(async move { axum::serve(native, router).await.unwrap() });
    let call = |args: &Value| {
        http.post(format!("{origin}/client/background"))
            .headers(h.clone())
            .json(args)
            .send()
    };
    let probe = |op: &str, review: Option<&str>| {
        let mut d = manifest(&data).unwrap();
        d["epoch"] = data["epoch"].clone();
        d["dreamCall"] = json!(ticket);
        d["backgroundProbe"] = target.clone();
        d["backgroundProbe"]["op"] = json!(op);
        if let Some(review) = review {
            d["backgroundProbe"]["review"] = json!(review);
        }
        http.post(format!("{origin}/client/rpc"))
            .headers(h.clone())
            .json(&json!({"command":"backgroundRun","data":d}))
            .send()
    };
    let forbidden = StatusCode::FORBIDDEN;
    assert_eq!(call(&data).await.unwrap().status(), forbidden);
    let mut start = data.clone();
    start["dreamCall"] = json!(ticket);
    assert_eq!(call(&start).await.unwrap().status(), forbidden);
    assert_eq!(probe("start", Some("reviewed")).await.unwrap().status(), forbidden);
    assert_eq!(probe("review", None).await.unwrap().status(), StatusCode::OK);
    assert_eq!(probe("start", Some("wrong")).await.unwrap().status(), forbidden);
    assert_eq!(probe("start", Some("reviewed")).await.unwrap().status(), StatusCode::OK);
    let mut changed = start.clone();
    changed["input"]["text"] = json!("different draft");
    assert_eq!(call(&changed).await.unwrap().status(), forbidden);
    changed = start.clone();
    changed["id"] = json!(id());
    assert_eq!(call(&changed).await.unwrap().status(), forbidden);
    assert_eq!(call(&start).await.unwrap().status(), StatusCode::OK);

    let mut status = data.clone();
    status["op"] = json!("status");
    assert_eq!(call(&status).await.unwrap().status(), forbidden);
    status["dreamCall"] = json!(status_ticket);
    assert_eq!(call(&status).await.unwrap().status(), StatusCode::OK);
    assert_eq!(call(&status).await.unwrap().status(), forbidden);
    assert!(call(&json!({"op":"stop","dream":app,"id":id()})).await.unwrap().status().is_client_error());
    assert!(call(&json!({"op":"stop","dream":id(),"id":LEASE})).await.unwrap().status().is_client_error());
    assert_eq!(call(&json!({"op":"list"})).await.unwrap().status(), StatusCode::OK);
    let mut obsolete = h.clone();
    obsolete.remove("x-daydream-context");
    for command in [json!({"op":"list"}), json!({"op":"stop","dream":app,"id":LEASE})] {
        assert!(http.post(format!("{origin}/client/background")).headers(obsolete.clone())
            .json(&command).send().await.unwrap().status().is_client_error());
    }
    async fn next_event(rx: &mut tokio::sync::mpsc::Receiver<&'static str>) -> &'static str {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }
    assert_eq!(next_event(&mut rx).await, "first");
    {
        let mut guard = local.connection.lock().await;
        let c = guard.as_mut().unwrap();
        c.runs.end_window();
        c.automation.end_views();
    }
    assert_ne!(call(&start).await.unwrap().status(), StatusCode::OK);
    assert_eq!(next_event(&mut rx).await, "ended");
    assert_eq!(steps.load(Ordering::SeqCst), 2);
    let guard = local.connection.lock().await;
    assert!(!guard.as_ref().unwrap().automation.jobs.contains(&app));
    host.abort();
    issuer.abort();
}

#[tokio::test]
async fn background_run_permission_gate_denies_without_perm_and_stops_on_single_revoke() {
    use crate::login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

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
    binding.owner = Some(id());
    binding.policy.background = true;

    let mut h = HeaderMap::new();
    h.insert("origin", HeaderValue::from_static("http://127.0.0.1:43212"));
    h.insert(
        "x-native-session",
        HeaderValue::from_str(&access.ticket).unwrap(),
    );
    h.insert(
        "x-daydream-context",
        HeaderValue::from_str(&binding.generation).unwrap(),
    );

    // 1. Personal preset (BackgroundRun OFF) -> available reports keep=false.
    let mut choices = choices::Choices::default();
    choices.apply_unified_policy(
        UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap(),
    );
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
        surfaces: None,
        http: crate::AccountHttp::fixture("http://127.0.0.1:1"),
        entry: "http://127.0.0.1:1".into(),
        routing: String::new(),
        instance: id(),
        pending: None,
        staged: None,
        login_revision: 1,
        session: Some("hotel=local".into()),
        modes: vec![],
        legal: Value::Null,
        session_gen: 1,
        verified_custody: None,
        custody_cache: Default::default(),
    };
    let local = Arc::new(Local {
        access: std::sync::Mutex::new(access),
        port: 43212,
        product: "traveler".into(),
        connection: Mutex::new(Some(c)),
    });
    let avail = manage(
        State(local.clone()),
        h.clone(),
        Json(json!({"op": "available"})),
    )
    .await
    .unwrap();
    assert_eq!(avail.0["keep"], false);

    // 2. Script preset (BackgroundRun ON) -> available reports keep=true.
    {
        let mut guard = local.connection.lock().await;
        let c = guard.as_mut().unwrap();
        c.choices.apply_unified_policy(
            UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
        );
    }
    let avail = manage(
        State(local.clone()),
        h.clone(),
        Json(json!({"op": "available"})),
    )
    .await
    .unwrap();
    assert_eq!(avail.0["keep"], true);

    // 3. Single-item revoke of backgroundRun -> immediately keep=false while other 5 Script perms stay ON.
    {
        let mut guard = local.connection.lock().await;
        let c = guard.as_mut().unwrap();
        assert!(c.choices.close("backgroundRun"));
        assert!(!c.choices.allows_local_permission(LoginPermission::BackgroundRun));
        for other in [
            LoginPermission::Notifications,
            LoginPermission::ForegroundCamera,
            LoginPermission::ForegroundMicrophone,
            LoginPermission::SingleLocation,
            LoginPermission::ClipboardWrite,
        ] {
            assert!(c.choices.allows_local_permission(other));
        }
    }
    let avail = manage(State(local), h, Json(json!({"op": "available"})))
        .await
        .unwrap();
    assert_eq!(avail.0["keep"], false);
}
