use super::*;
#[path = "business_mls_tests.rs"]
mod messaging;
#[path = "business_room_tests.rs"]
mod rooms;

struct Blank;
impl Journal for Blank {
    fn read(&self, _: &str) -> Result<(u64, Value)> {
        Ok((0, json!({})))
    }
    fn commit(&self, _: &str, _: u64, _: &Value) -> Result<()> {
        Err(DENIED)
    }
}
fn identity() -> Value {
    json!({"dream":key(),"epoch":3,"digest":"current","version":"0.1.0","sdk":5,
        "manifestVersion":1,"protocolVersion":5,"hostSdkVersion":"0.5.1"})
}
async fn open(runs: &Sessions, mut ctx: Value, program: Value, frontend: &str) -> Result<Value> {
    let mut response = json!({"result":program,"epoch":ctx["epoch"]});
    runs.accepted("open", &ctx, &mut response).await?;
    ctx["owner"] = response["local"]["owner"].clone();
    ctx["session"] = response["local"]["session"].clone();
    ctx["frontend"] = json!(frontend);
    ctx["method"] = json!("attach");
    ctx["channel"] = runs.call(ctx.clone()).await?["channel"].clone();
    Ok(ctx)
}
async fn dispatch(runs: &Sessions, ctx: &Value, name: &str, input: Value) -> Result<Value> {
    let mut req = ctx.clone();
    req["method"] = json!("dispatch");
    req["intent"] = json!({"name":name,"version":1,"input":input});
    req["request"] = json!(key());
    runs.call(req).await
}
async fn present(runs: &Sessions, ctx: &Value, tx: &Value, value: Value) -> Result<Value> {
    let mut req = ctx.clone();
    req["method"] = json!("present");
    req["ticket"] = tx["ticket"].clone();
    req["value"] = value;
    runs.call(req).await.map(|mut v| v["value"].take())
}
#[tokio::test]
async fn js_and_wasm_issue_exact_cloud_calls_and_choose_display() {
    for (bytes, module) in [
        (
            include_bytes!("fixtures/programs/points/dream.json").as_slice(),
            "bridge",
        ),
        (
            include_bytes!("fixtures/programs/relay/dream.json").as_slice(),
            "notebook",
        ),
    ] {
        let package: Value = serde_json::from_slice(bytes).unwrap();
        let runs = Sessions(
            Default::default(),
            Some(Arc::new(Blank)),
            Default::default(),
        );
        let ctx = open(&runs, identity(), package, "main").await.unwrap();
        let mut cloud = ctx.clone();
        cloud["source"] = json!("main");
        cloud["actionVersion"] = json!(1);
        cloud["name"] = json!("points.claim");
        cloud["input"] = json!({});
        cloud["request"] = json!(key());
        cloud["module"] = json!(module);
        assert_eq!(
            runs.verify_business("callFunction", &mut cloud),
            Err("LOCAL_BACKEND_REQUIRED")
        );
        assert_eq!(
            dispatch(&runs, &ctx, "points.claim", json!({}))
                .await
                .unwrap_err(),
            "LOCAL_BACKEND_REQUIRED"
        );
        if module == "notebook" {
            // The selected module and the dependency edge still exist. The
            // actual module refuses this input without issuing any request.
            assert_eq!(
                dispatch(&runs, &ctx, "visit.checkIn", json!({"page":"other"}))
                    .await
                    .unwrap_err(),
                DENIED
            );
        }
        let tx = dispatch(&runs, &ctx, "visit.checkIn", json!({}))
            .await
            .unwrap();
        assert_eq!(tx["module"], module);
        assert_eq!(
            tx["call"],
            json!({"name":"points.claim","version":1,"input":{}})
        );
        cloud["dreamCall"] = tx["ticket"].clone();
        for (k, v) in [
            ("source", json!("other")),
            ("digest", json!("old")),
            ("epoch", json!(4)),
            ("actionVersion", json!(2)),
            ("name", json!("points.grant")),
            ("input", json!({"award":20})),
        ] {
            let mut wrong = cloud.clone();
            wrong[k] = v;
            assert!(
                runs.verify_business("callFunction", &mut wrong).is_err(),
                "{k}"
            );
        }
        let other = Sessions::default();
        assert!(
            other
                .verify_business("callFunction", &mut cloud.clone())
                .is_err()
        );
        let mut wire = cloud.clone();
        runs.verify_business("callFunction", &mut wire).unwrap();
        assert!(wire.get("dreamCall").is_none());
        assert_eq!(
            runs.verify_business("callFunction", &mut cloud),
            Err(DENIED)
        );
        let value = json!({"balance":10,"amount":10,"day":"2026-01-01","awarded":true});
        let mut raw = value.clone();
        raw["internal"] = json!(42);
        assert_eq!(present(&runs, &ctx, &tx, raw).await.unwrap(), value);
        assert!(present(&runs, &ctx, &tx, Value::Null).await.is_err());
        let tx = dispatch(&runs, &ctx, "visit.checkIn", json!({}))
            .await
            .unwrap();
        cloud["dreamCall"] = tx["ticket"].clone();
        runs.call(ctx.clone()).await.unwrap();
        assert!(runs.verify_business("callFunction", &mut cloud).is_err());
    }
}

#[tokio::test]
async fn signed_record_request_is_fixed_per_resource_and_revoked_with_the_run() {
    let runs = Sessions::default();
    let identity = identity();
    let op = json!({"kind":"kvGet","key":"balance"});
    let tx = test_business(
        &runs,
        &identity,
        "records.request",
        json!({"resource":"notebook","operation":op}),
    )
    .await
    .unwrap();
    let mut request = identity.clone();
    request["dreamCall"] = tx["ticket"].clone();
    request["resource"] = json!("notebook");
    request["operation"] = op;
    let mut wrong = request.clone();
    wrong["resource"] = json!("history");
    assert!(runs.verify_business("records", &mut wrong).is_err());
    wrong = request.clone();
    wrong["operation"]["key"] = json!("other");
    assert!(runs.verify_business("records", &mut wrong).is_err());
    runs.verify_business("records", &mut request.clone())
        .unwrap();
    assert!(
        runs.verify_business("records", &mut request.clone())
            .is_err()
    );
    let mut context = identity.clone();
    context["channel"] = tx["channel"].clone();
    context["session"] = tx["session"].clone();
    let stale = dispatch(&runs, &context, "sample.business", json!({}))
        .await
        .unwrap();
    request["dreamCall"] = stale["ticket"].clone();
    {
        let run = runs.0.lock().unwrap()[identity["dream"].as_str().unwrap()]
            .run
            .clone();
        run.lock()
            .unwrap()
            .business
            .active
            .get_mut(stale["ticket"].as_str().unwrap())
            .unwrap()
            .created = Instant::now() - TTL;
    }
    assert!(
        runs.verify_business("records", &mut request.clone())
            .is_err()
    );
    let revoked = dispatch(&runs, &context, "sample.business", json!({}))
        .await
        .unwrap();
    request["dreamCall"] = revoked["ticket"].clone();
    runs.forget(&identity["dream"]);
    assert!(runs.verify_business("records", &mut request).is_err());
}

#[tokio::test]
async fn status_matches_the_signed_device_without_creating_a_continuation() {
    let mut package: Value =
        serde_json::from_slice(include_bytes!("fixtures/programs/pulse/dream.json")).unwrap();
    let policy = json!({"routes":[
        {"intent":"probe.meter","operation":"capture.status","input":{"device":"microphone","background":false},"display":"all"},
        {"intent":"probe.camera","operation":"capture.status","input":{"device":"camera","background":false},"display":"all"},
        {"intent":"probe.location","operation":"location.status","input":{"mode":"once","precision":"coarse"},"display":"all"},
        {"intent":"probe.clipboard","operation":"clipboard.status","input":{"format":"text","direction":"read"},"display":"all"}
    ]});
    let code = include_str!("sdk/bin/local-policy.js.in")
        .trim()
        .replace("__POLICY__", &policy.to_string());
    package["layers"]["main"]["requires"]["viewer"] = json!(1);
    package["layers"]["viewer"] = json!({
        "kind":"js","role":"local","requires":{},"interface":1,
        "sha256":digest(code.as_bytes()),"body":URL_SAFE_NO_PAD.encode(code)
    });
    package["capture"].as_array_mut().unwrap().push(json!({
        "layer":"main","device":"camera","background":false,"purpose":"Check camera availability"
    }));
    package["location"] = json!([{"layer":"main","modes":["once"],"precision":["coarse"],"purpose":"Show nearby places"}]);
    package["clipboard"] = json!([{"layer":"main","read":["text"],"write":["text"]}]);
    let runs = Sessions::default();
    let ctx = open(&runs, identity(), package, "main").await.unwrap();
    for (name, field, probe) in [
        ("probe.meter", "captureProbe", json!({"source":"main","device":"microphone","background":false,"processor":"meter"})),
        ("probe.camera", "captureProbe", json!({"source":"main","device":"camera","background":false})),
        ("probe.location", "locationProbe", json!({"source":"main","mode":"once","precision":"coarse"})),
        ("probe.clipboard", "clipboardProbe", json!({"source":"main","direction":"read","format":"text","bytes":0})),
    ] {
        let issued = dispatch(&runs, &ctx, name, json!({})).await.unwrap();
        let mut request = ctx.clone();
        request["validationOnly"] = json!(true);
        request["dreamCall"] = issued["ticket"].clone();
        request[field] = probe;
        let mut wrong = request.clone();
        wrong["startDevice"] = json!(key());
        assert_eq!(runs.verify_business("check", &mut wrong), Err(DENIED));
        if field == "captureProbe" {
            let mut wrong = request.clone();
            wrong[field]["processor"] = json!("other");
            assert_eq!(runs.verify_business("check", &mut wrong), Err(DENIED));
            if name == "probe.meter" {
                let mut missing = request.clone();
                missing[field].as_object_mut().unwrap().remove("processor");
                assert_eq!(runs.verify_business("check", &mut missing), Err(DENIED));
            }
        } else if field == "clipboardProbe" {
            let mut wrong = request.clone();
            wrong[field]["direction"] = json!("write");
            assert_eq!(runs.verify_business("check", &mut wrong), Err(DENIED));
        }
        runs.verify_business("check", &mut request.clone()).unwrap();
        assert_eq!(runs.verify_business("check", &mut request), Err(DENIED));
    }
}

#[test]
fn opaque_clipboard_release_has_no_format_scope() {
    let handle = json!({"handle":"temporary-image"});
    assert_eq!(scope_for("clipboard.release", &handle), "");
    assert_ne!(scope_for("clipboard.release", &handle), "image");
    assert_eq!(scope_for("clipboard.read", &json!({"format":"image"})), "image");
}

#[tokio::test]
async fn pulse_must_request_the_exact_processor_before_capture() {
    let package: Value =
        serde_json::from_slice(include_bytes!("fixtures/programs/pulse/dream.json")).unwrap();
    let runs = Sessions::default();
    let ctx = open(&runs, identity(), package.clone(), "main")
        .await
        .unwrap();
    let mut check = ctx.clone();
    check["captureProbe"] =
        json!({"device":"microphone","processor":"meter","source":"main","background":false});
    assert_eq!(
        runs.verify_business("check", &mut check),
        Err("LOCAL_BACKEND_REQUIRED")
    );
    assert!(
        dispatch(&runs, &ctx, "meter.begin", json!({"device":"microphone"}))
            .await
            .is_err()
    );
    let issued = dispatch(&runs, &ctx, "meter.begin", json!({}))
        .await
        .unwrap();
    assert_eq!(issued["module"], "meter");
    assert_eq!(
        issued["call"],
        json!({"name":"capture.process","version":1,"input":{"device":"microphone","background":false}})
    );
    check["validationOnly"] = json!(true);
    check["dreamCall"] = issued["ticket"].clone();
    check["startDevice"] = json!(key());
    let mut wrong = check.clone();
    wrong["captureProbe"]["processor"] = json!("other");
    assert!(runs.verify_business("check", &mut wrong).is_err());
    let mut load = ctx.clone();
    load["method"] = json!("compute");
    load["operation"] = json!("compute.load");
    load["input"] = json!({"mode":"session","module":"meter"});
    load["processing"] = check["captureProbe"].clone();
    load["dreamCall"] = issued["ticket"].clone();
    assert!(runs.verify_business("local", &mut load.clone()).is_err());
    runs.verify_business("check", &mut check).unwrap();
    assert!(check.get("startDevice").is_none());
    runs.verify_business("local", &mut load.clone()).unwrap();
    assert!(runs.verify_business("local", &mut load).is_err());
}

#[tokio::test]
async fn public_target_controls_its_own_ledger_and_exposes_only_summary() {
    let runs = Sessions::for_site(true, Arc::new(Budget::default()));
    let from = open(
        &runs,
        identity(),
        serde_json::from_slice(include_bytes!("fixtures/programs/conductor/dream.json")).unwrap(),
        "main",
    )
    .await
    .unwrap();
    let target = open(
        &runs,
        identity(),
        serde_json::from_slice(include_bytes!("fixtures/programs/report/dream.json")).unwrap(),
        "ledger",
    )
    .await
    .unwrap();
    let mut sample = target.clone();
    sample["method"] = json!("invoke");
    sample["request"] = json!(key());
    sample["input"] = json!({});
    sample["name"] = json!("report.sample");
    sample["version"] = json!(1);
    assert_eq!(
        runs.call(sample).await.unwrap()["value"],
        json!({"loaded":true})
    );
    let mut source = from.clone();
    source["layer"] = json!("main");
    let spec = json!({"name":"report.month","layer":"summary","version":1,"kind":"invoke","permission":"compute","timeoutMs":1000,
                     "input":{"month":"integer"},"output":{"count":"integer","total":"integer"}});
    let approved = json!({"op":"approve","name":"report.month","version":1,"from":source,"to":target,"seconds":60,"spec":spec});
    let checked = json!({"state":"CURRENT","epoch":3,"result":{"spec":spec,"allowed":true,"cap":"dreamInvoke","rate":5,"maxFile":128}});
    let grant = runs
        .peer_call(
            &approved,
            runs.peer_probe(&approved).unwrap(),
            checked.clone(),
        )
        .await
        .unwrap();
    let mut q = json!({"op":"invoke","id":grant["id"],"from":source,"input":{"month":12}});
    assert_eq!(
        runs.verify_business("peer", &mut q),
        Err("LOCAL_BACKEND_REQUIRED")
    );
    let tx = dispatch(
        &runs,
        &from,
        "assistant.summary",
        json!({"id":grant["id"],"month":11}),
    )
    .await
    .unwrap();
    assert_eq!(tx["call"]["input"]["input"], json!({"month":12}));
    q["dreamCall"] = tx["ticket"].clone();
    let mut wrong = q.clone();
    wrong["input"]["month"] = json!(11);
    assert_eq!(runs.verify_business("peer", &mut wrong), Err(DENIED));
    runs.verify_business("peer", &mut q).unwrap();
    let reply = runs
        .peer_call(&q, runs.peer_probe(&q).unwrap(), checked)
        .await
        .unwrap();
    let shown = present(&runs, &from, &tx, reply).await.unwrap();
    assert_eq!(shown, json!({"value":{"count":2,"total":25}}));
    let actor = runs
        .exposed(target["dream"].as_str().unwrap(), "dream")
        .unwrap();
    assert!(
        !actor["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "report.sample")
    );
}

#[tokio::test]
async fn continuous_events_are_scoped_to_a_module_choice() {
    for (bytes, intent, input, fields) in [
        (
            include_bytes!("fixtures/programs/location/dream.json").as_slice(),
            "journey.foreground",
            json!({"display":"all"}),
            json!(["intervalMs"]),
        ),
        (
            include_bytes!("fixtures/programs/capture/dream.json").as_slice(),
            "share.camera",
            json!({"background":false,"display":"all"}),
            json!(["device", "session"]),
        ),
    ] {
        let package: Value = serde_json::from_slice(bytes).unwrap();
        let runs = Sessions::default();
        let ctx = open(&runs, identity(), package, "main").await.unwrap();
        let tx = dispatch(&runs, &ctx, intent, input).await.unwrap();
        assert_eq!(tx["events"], fields);
        assert!(tx["call"]["input"].get("display").is_none());
    }
}

#[tokio::test]
async fn a_cache_read_and_its_prompt_use_the_issuing_module() {
    let runs = Sessions::default();
    let mut data = identity();
    let tx = test_business(
        &runs,
        &data,
        "records.request",
        json!({"resource":"journal","operation":{"kind":"syncCachedRead"}}),
    )
    .await
    .unwrap();
    data["dreamCall"] = tx["ticket"].clone();
    data["resource"] = json!("journal");
    data["issuingModule"] = json!("forged");
    data["localDigest"] = tx["moduleDigest"].clone();
    let mut wrong = data.clone();
    wrong["localDigest"] = json!("changed");
    assert!(runs.verify_business("syncCachedRead", &mut wrong).is_err());
    let mut initial = data.clone();
    runs.verify_business("syncCachedRead", &mut initial)
        .unwrap();
    assert_eq!(initial["issuingModule"], "bridge");
    assert!(initial.get("dreamCall").is_none());
    let mut prompt = data.clone();
    prompt["operation"] = json!({"kind":"authorizeCacheRead"});
    prompt["request"] = json!(key());
    runs.verify_business("privacyRead", &mut prompt).unwrap();
    assert_eq!(prompt["issuingModule"], "bridge");
    data["cacheRequest"] = json!(key());
    assert!(
        runs.verify_business("syncCachedRead", &mut data.clone())
            .is_err()
    );
    data["cacheRequest"] = prompt["request"].clone();
    let mut follow = data.clone();
    runs.verify_business("syncCachedRead", &mut follow).unwrap();
    assert_eq!(follow["issuingModule"], "bridge");
    assert!(runs.verify_business("syncCachedRead", &mut data).is_err());
}
#[test]
fn the_issuing_module_needs_each_messaging_flag() {
   assert!(!secure_allowed(&json!(["read"]),"mls.post",&json!({})));
   assert!(!secure_allowed(&json!(["read","send"]),"mls.shareHistory",&json!({})));
   assert!(secure_allowed(&json!(["read","send","members"]),"mls.shareHistory",&json!({})));
   assert!(!secure_allowed(&json!(["read"]),"sessions.open",&json!({"access":"send"})));
   assert!(secure_allowed(&json!(["send"]),"sessions.open",&json!({"access":"send"})));
}
