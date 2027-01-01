use super::*;
fn credentials(value: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {value}")).unwrap(),
    );
    h
}
fn scope(app: &str) -> Scope {
    Scope {
        object: None,
        binding: json!({"dream":app,"epoch":9}),
        views: vec!["read".into()],
        actions: BTreeMap::from([(
            "music.pause".into(),
            json!({"version":1,"boundInput":{"id":4}}),
        )]),
    }
}
#[test]
fn scoped_grants_have_finite_lifetimes_and_a_private_ledger() {
    let mut hub = Hub::default();
    let p = hub.pair(&json!({"caller":"studio CLI"})).unwrap();
    let secret = p["credential"].as_str().unwrap();
    let code = hub.identity(&credentials(secret)).unwrap();
    assert_eq!(p["pairing"], code);
    assert!(hub.identity(&credentials(&code)).is_err());
    assert!(
        hub.identity(&credentials(&secret.replace("dhr1", "git1")))
            .is_err()
    );
    assert!(!hub.status().to_string().contains(secret));
    let app = id();
    let input = json!({"request":id(),"kind":"invoke","name":"music.pause","version":1,"input":{"id":4},"dream":app});
    assert!(hub.prepare(&code, &input, id()).is_err());
    let approval = json!({"id":code,"duration":"timed","seconds":240,"perMinute":2});
    let mut write = scope(&app);
    write.actions.get_mut("music.pause").unwrap()["sideEffect"] = json!("write");
    assert!(hub.approve(&approval, write).is_err());
    for key in [
        "api_key",
        "session",
        "secret",
        "userToken",
        "private-key",
        "Password",
    ] {
        assert!(!safe_contract(
            &json!({"input":{},"output":{(key):"string"}})
        ));
    }
    hub.approve(&approval, scope(&app)).unwrap();
    assert!(hub.approve(&approval, scope(&app)).is_err());
    for (field, v) in [
        ("dream", json!(id())),
        ("input", json!({"id":5})),
        ("version", json!(2)),
        ("kind", json!("control")),
        ("name", json!("music.export")),
    ] {
        let mut bad = input.clone();
        bad[field] = v;
        assert!(hub.prepare(&code, &bad, id()).is_err());
    }
    let a = hub.prepare(&code, &input, id()).unwrap();
    assert!(hub.prepare(&code, &input, id()).is_err());
    hub.restrict(&code, "pause").unwrap();
    hub.restrict(&code, "resume").unwrap();
    assert!(hub.finish(&a, true).is_err());
    assert!(hub.prepare(&code, &input, id()).is_err());
    let next = json!({"request":id(),"kind":"read","input":{},"dream":app});
    let a = hub.prepare(&code, &next, id()).unwrap();
    hub.set_views_paused(true);
    assert_eq!(hub.status()["viewsPaused"], true);
    assert_eq!(
        hub.prepare(&code, &next, id()).err().unwrap().0,
        StatusCode::FORBIDDEN
    );
    hub.set_views_paused(false);
    assert!(!hub.view_valid(&a));
    assert!(hub.finish(&a, true).is_err());
    let mut third = next.clone();
    third["request"] = json!(id());
    assert_eq!(
        hub.prepare(&code, &third, id()).err().unwrap().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    hub.tools.get_mut(&code).unwrap().until = Instant::now();
    assert!(hub.identity(&credentials(secret)).is_err());
    assert!(view_list(&json!(["control"])).is_err());
    assert!(view_list(&json!(["point"])).is_err());
    assert!(view_list(&json!(["read", "control", "visual", "point"])).is_ok());
}

struct RunningHost {
    origin: String,
    http: reqwest::Client,
    h: HeaderMap,
    input: Value,
    allowed: Arc<AtomicBool>,
    approved: Arc<AtomicBool>,
    servers: [tokio::task::JoinHandle<()>; 2],
}
impl Drop for RunningHost {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
    }
}

#[derive(Default)]
struct TestJournal(std::sync::Mutex<BTreeMap<String,(u64, Value)>>);
impl device_runtime::Journal for TestJournal {
    fn read(&self, key: &str) -> std::result::Result<(u64, Value), &'static str> {
        Ok(self.0.lock().unwrap().get(key).cloned().unwrap_or((0, json!({}))))
    }
    fn commit(&self, key: &str, previous: u64, value: &Value) -> std::result::Result<(), &'static str> {
        let mut entries = self.0.lock().unwrap();
        if entries.get(key).map_or(0, |(revision,_)| *revision) != previous {
            return Err("LOCAL_WRITE_CONFLICT");
        }
        entries.insert(key.to_owned(),(previous+1, value.clone()));
        Ok(())
    }
}

async fn serve_package(package: Value) -> RunningHost {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry = format!("http://{}", up.local_addr().unwrap());
    let allowed = Arc::new(AtomicBool::new(true));
    let ok = allowed.clone();
    let service = Router::new().route(
        "/client/rpc",
        post(move |h: HeaderMap, Json(body): Json<Value>| {
            let live = ok.load(Ordering::Acquire);
            async move {
                assert_eq!(h[header::COOKIE], "hotel=local");
                assert!(!h.contains_key(header::AUTHORIZATION));
                assert_eq!(body["command"], "check");
                assert_eq!(body["data"]["validationOnly"], true);
                let cap = &body["data"]["delegationProbe"]["cap"];
                Json(json!({"state":"CURRENT","epoch":9,"result":{"cap":cap,"allowed":live}}))
            }
        }),
    );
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
    let input =
        json!({"op":"inspect","dream":app,"version":package["version"],"digest":"b".repeat(64)});
    let approved = Arc::new(AtomicBool::new(true));
    let mut runs = device_runtime::Sessions::default();
    runs.bind(Arc::new(TestJournal::default()));
    let mut reply = json!({"result":package,"epoch":9});
    runs.accepted("open", &manifest(&input).unwrap(), &mut reply)
        .await
        .unwrap();
    let c = Connection {
        disconnected: false,
        choices: Default::default(),
        privacy: None,
        visit: None,
        runs,
        network: Default::default(),
        sync_keys: Default::default(),
        automation: Hub { test_confirmation: Some(approved.clone()), ..Default::default() },
        binding,
        #[cfg(windows)]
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
        legal: serde_json::Value::Null,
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
        .route("/agent/v1", post(client))
        .route("/client/automation", post(console))
        .with_state(local);
    let host = tokio::spawn(async move { axum::serve(native, router).await.unwrap() });

    RunningHost {
        origin,
        http,
        h,
        input,
        allowed,
        approved,
        servers: [host, issuer],
    }
}

#[tokio::test]
async fn one_shot_outbox_rechecks_exact_recipient_and_commits_once() {
    // Run the real notes WASM with its declared ordinary journal. The tool
    // can invoke the granted action, never address the journal directly.
    let mut package: Value =
        serde_json::from_slice(include_bytes!("../../../fixtures/programs/notes/dream.json")).unwrap();
    assert_eq!(package["requirements"]["localState"], "entries");
    for action in package["actions"].as_array_mut().unwrap() {
        if matches!(action["name"].as_str(), Some("notes.list" | "notes.append")) {
            action["audience"] = json!(["ui", "ai"]);
        }
    }
    let host = serve_package(package).await;
    let call = || host.http.post(format!("{}/agent/v1", host.origin));
    let admin = || {
        host.http
            .post(format!("{}/client/automation", host.origin))
            .headers(host.h.clone())
    };
    let draft = "draft:report";
    let to_a = "outbox:甲:report";
    for (step, (name, input, expected)) in [
        ("notes.append", json!({"text":draft}), json!([draft])),
        ("notes.append", json!({"text":to_a}), json!([draft, to_a])),
        ("notes.list", json!({}), json!([draft, to_a])),
    ]
    .into_iter()
    .enumerate()
    {
        if step > 0 {
            // The broker admits a new pairing at most once every two seconds.
            tokio::time::sleep(Duration::from_millis(2010)).await;
        }
        let pairing: Value = call()
            .json(&json!({"op":"pair","caller":"outbox test"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(pairing["pairing"].is_string());
        let tool = || call().bearer_auth(pairing["credential"].as_str().unwrap());
        let mut grant = host.input.clone();
        grant["op"] = json!("requestGrant");
        grant["id"] = pairing["pairing"].clone();
        grant["duration"] = json!("once");
        grant["epoch"] = json!(9);
        grant["perMinute"] = json!(1);
        grant["actions"] = json!([{"name":name,"version":1,"input":input}]);
        grant["views"] = json!([]);
        if step == 0 {
            let mut business_answer = grant.clone();
            business_answer["op"] = json!("approve");
            assert!(!admin().json(&business_answer).send().await.unwrap().status().is_success());
            host.approved.store(false, Ordering::Release);
            let denied = admin().json(&grant).send().await.unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            let status: Value = admin().json(&json!({"op":"list"})).send().await.unwrap().json().await.unwrap();
            assert!(status["tools"][0]["approval"].is_null());
            host.approved.store(true, Ordering::Release);
        }
        let response = admin().json(&grant).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let req = json!({"op":"invoke","kind":"invoke","request":id(),"dream":grant["dream"],"name":name,"version":1,"input":input});
        for (field, value) in [
            ("input", json!({"text":"outbox:乙:report"})),
            ("input", json!({"text":"outbox:甲:other"})),
            ("name", json!("notes.remove")),
            ("kind", json!("open")),
            ("kind", json!("control")),
            ("kind", json!("visual")),
            ("kind", json!("point")),
            ("dream", json!(id())),
            (
                "input",
                if input["text"] == draft {
                    json!({"text":to_a})
                } else {
                    json!({"text":draft})
                },
            ),
        ] {
            let mut denied = req.clone();
            denied[field] = value;
            assert_eq!(
                tool().json(&denied).send().await.unwrap().status(),
                StatusCode::FORBIDDEN,
                "{field}"
            );
        }
        let (a, b) = tokio::join!(tool().json(&req).send(), tool().json(&req).send());
        let (a, b) = (a.unwrap(), b.unwrap());
        let (ok, duplicate) = if a.status().is_success() {
            (a, b)
        } else {
            (b, a)
        };
        assert!(matches!(
            duplicate.status(),
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS | StatusCode::CONFLICT
        ));
        let result: Value = ok.json().await.unwrap();
        assert_eq!(result["value"]["lines"], expected, "{result}");
        let receipt: Value = tool()
            .json(&json!({"op":"status","request":req["request"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(receipt, json!({"state":"completed"}));
        assert_eq!(
            tool().json(&req).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let mut retry = req.clone();
        retry["request"] = json!(id());
        assert_eq!(
            tool().json(&retry).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
    let status = admin().json(&json!({"op":"list"})).send().await.unwrap();
    assert!(status.status().is_success());
    let audit = status.text().await.unwrap();
    assert!(!audit.contains("report"));
}

#[tokio::test]
async fn real_requests_invoke_audio_module_and_recheck_public_results() {
    let radio: Value =
        serde_json::from_slice(include_bytes!("../../../fixtures/programs/radio/dream.json")).unwrap();
    let rig = serve_package(radio).await;
    let RunningHost {
        origin,
        http,
        h,
        allowed,
        ..
    } = &rig;
    let input = rig.input.clone();
    let app = &rig.input["dream"];
    let external = || http.post(format!("{origin}/agent/v1"));
    let admin = || {
        http.post(format!("{origin}/client/automation"))
            .headers(h.clone())
    };
    let pair = json!({"op":"pair","caller":"CLI"});
    for key in [
        "origin",
        "sec-fetch-mode",
        "cookie",
        "referer",
        "x-native-session",
        "forwarded",
    ] {
        assert_eq!(
            external()
                .header(key, "refused")
                .json(&pair)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let p: Value = external()
        .json(&pair)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = p["credential"].as_str().unwrap();
    let tool = || external().bearer_auth(key);
    let discover = json!({"op":"discover"});
    assert_eq!(
        tool().json(&discover).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.post(format!("{origin}/client/automation"))
            .bearer_auth(key)
            .json(&input)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let resp: Value = admin()
        .json(&input)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["epoch"], 9);
    assert!(
        resp["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "music.pause")
    );
    let mut grant = input;
    grant["op"] = json!("requestGrant");
    grant["epoch"] = json!(9);
    grant["id"] = p["pairing"].clone();
    grant["duration"] = json!("timed");
    grant["seconds"] = json!(240);
    grant["perMinute"] = json!(10);
    grant["actions"] = json!([{"name":"music.pause","version":1,"input":{}}]);
    grant["views"] = json!(["read"]);
    assert!(
        admin()
            .json(&grant)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let scoped: Value = tool()
        .json(&discover)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scoped["actions"].as_array().unwrap().len(), 1);
    assert_eq!(scoped["actions"][0]["schema"], json!({}));
    assert_eq!(scoped["actions"][0]["permission"], "media.control");
    assert_eq!(scoped["viewsPaused"], false);
    assert!(!scoped.to_string().contains("export"));
    let mut req = json!({"op":"invoke","request":id(),"name":"music.export","kind":"invoke","dream":app,"version":1,"input":{}});
    assert_eq!(
        tool().json(&req).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    req["name"] = json!("music.pause");
    let response: Value = tool()
        .json(&req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(response.get("value").is_some(), "{response}");
    assert_eq!(
        tool().json(&req).send().await.unwrap().status(),
        StatusCode::CONFLICT
    );
    let job = tokio::spawn(
        tool()
            .json(&json!({"op":"invoke","request":id(),"kind":"read","input":{},"dream":app}))
            .send(),
    );
    let task = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let data: Value = admin()
                .json(&json!({"op":"takeView"}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if data["task"].is_object() {
                break data["task"].clone();
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        admin()
            .json(&json!({"op":"validateView","id":task["id"]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    allowed.store(false, Ordering::Release);
    assert_eq!(admin().json(&json!({"op":"answerView","id":task["id"],"status":"ok","value":{"text":"no release"}})).send().await.unwrap().status(),StatusCode::FORBIDDEN);
    assert_eq!(job.await.unwrap().unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(
        tool().json(&discover).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(
        admin()
            .json(&json!({"op":"revoke","id":p["pairing"]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    allowed.store(true, Ordering::Release);
    assert_eq!(
        tool().json(&discover).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[test]
fn one_call_expires_but_receipt_is_bound_to_request_and_secret() {
    let mut hub = Hub::default();
    let p = hub.pair(&json!({"caller":"one"})).unwrap();
    let auth = credentials(p["credential"].as_str().unwrap());
    let app = id();
    let k = hub.identity(&auth).unwrap();
    let q = json!({"request":id(),"kind":"invoke","name":"music.pause","version":1,"input":{"id":4},"dream":app});
    hub.approve(
        &json!({"duration":"once","id":k,"perMinute":1}),
        scope(&app),
    )
    .unwrap();
    let granted = hub.prepare(&k, &q, id()).unwrap();
    let req = granted.request.clone();
    hub.finish(&granted, true).unwrap();
    assert!(hub.identity(&auth).is_err());
    assert!(hub.prepare(&k, &q, id()).is_err());
    assert_eq!(
        hub.receipt(&auth, &req).unwrap(),
        json!({"state":"completed"})
    );
    assert!(
        hub.receipt(&credentials(&format!("dhr1_{}", "a".repeat(43))), &req)
            .is_err()
    );
    assert!(hub.receipt(&auth, &id()).is_err());
    hub.receipts.clear();
    assert!(hub.receipt(&auth, &req).is_err());
}
#[test]
fn cancelled_or_unconfirmed_work_is_not_resubmitted() {
    let mut hub = Hub::default();
    let p = hub.pair(&json!({"caller":"cancel"})).unwrap();
    let auth = credentials(p["credential"].as_str().unwrap());
    let app = id();
    let k = hub.identity(&auth).unwrap();
    let q = json!({"request":id(),"kind":"invoke","name":"music.pause","version":1,"input":{"id":4},"dream":app});
    assert!(
        hub.approve(
            &json!({"duration":"persistent","id":k,"perMinute":10}),
            scope(&app)
        )
        .is_err()
    );
    hub.approve(
        &json!({"duration":"timed","seconds":2,"id":k,"perMinute":10}),
        scope(&app),
    )
    .unwrap();
    let mut granted = hub.prepare(&k, &q, id()).unwrap();
    let req = granted.request.clone();
    granted.until = Instant::now();
    assert!(hub.finish(&granted, false).is_err());
    assert_eq!(hub.receipt(&auth, &req).unwrap()["state"], "unknown");
    assert!(hub.prepare(&k, &q, id()).is_err());
    let mut next = q;
    next["request"] = json!(id());
    let action = hub.prepare(&k, &next, id()).unwrap();
    hub.restrict(&k, "cancel").unwrap();
    assert!(!action.lease.load(Ordering::Acquire));
    assert!(hub.finish(&action, true).is_err());
    assert!(hub.prepare(&k, &next, id()).is_err());
    std::thread::sleep(Duration::from_millis(2100));
    assert!(hub.identity(&auth).is_err());
}

#[test]
fn object_reads_stay_bound_to_one_input_request_and_identity() {
    let mut hub = Hub::default();
    let pair = hub.pair(&json!({"caller":"Reader"})).unwrap();
    let code = pair["pairing"].as_str().unwrap();
    let app = id();
    let input = json!({"resource":"letters","mode":"search","query":"first","object":id()});
    let mut g = scope(&app);
    g.views.clear();
    g.actions.clear();
    g.object = Some(json!({"selection":input}));
    hub.approve(
        &json!({"id":code,"duration":"timed","seconds":200,"perMinute":6}),
        g,
    )
    .unwrap();
    hub.detached = true;
    let cmd = json!({"kind":"object","request":id(),"dream":app,"input":input});
    for (k, v) in [
        ("mode", "get"),
        ("query", "other"),
        ("object", &id()),
        ("resource", "diary"),
    ] {
        let mut bad = cmd.clone();
        bad["input"][k] = json!(v);
        assert!(hub.prepare(code, &bad, id()).is_err());
    }
    let a = hub.prepare(code, &cmd, id()).unwrap();
    assert!(hub.prepare(code, &cmd, id()).is_err());
    let (tx, mut rx) = oneshot::channel();
    hub.pending_reads.insert(
        code.into(),
        object::Pending {
            id: id(),
            start: tx,
            until: a.until,
        },
    );
    hub.restrict(code, "cancel").unwrap();
    assert!(!a.lease.load(Ordering::Acquire));
    assert!(hub.pending_reads.is_empty());
    assert!(rx.try_recv().is_err());
    assert!(hub.finish(&a, true).is_err());
    assert!(hub.prepare(code, &cmd, id()).is_err());
    assert!(!hub.status()["history"].to_string().contains("first"));
}
