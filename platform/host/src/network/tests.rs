use super::*;
use axum::{
    Router,
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use std::sync::atomic::AtomicUsize;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

fn route(port: u16, kind: &str, path: &str) -> Value {
    let scheme = if kind == "socket" { "ws" } else { "http" };
    json!({"url":format!("{scheme}://127.0.0.1:{port}/{path}"),"zone":"netLocal","cleartext":true,
      "protocol":kind,"method":if kind=="stream"{"POST"}else{"GET"}})
}
async fn serve(router: Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    port
}
#[test]
fn invalid_payloads_fail_before_confirmation_or_metering() {
    let mut request = route(12345, "request", "echo");
    assert_eq!(
        transport::validate_initial(&request, "payload"),
        Err(INVALID)
    );
    request["method"] = json!("POST");
    assert_eq!(transport::validate_initial(&request, "payload"), Ok(()));
    assert_eq!(
        transport::validate_initial(&request, &"x".repeat(16385)),
        Err(LIMIT)
    );
    request["protocol"] = json!("stream");
    assert_eq!(
        transport::validate_initial(&request, "payload"),
        Err(INVALID)
    );
    request["method"] = json!("DELETE");
    assert_eq!(transport::required_permissions(&request), Err(INVALID));
}

#[tokio::test]
async fn isolate_destination_stream_and_deny_redirects() {
    let redirected = Arc::new(AtomicUsize::new(0));
    let hits = redirected.clone();
    let port = serve(
        Router::new()
            .route(
                "/echo",
                post(|headers: HeaderMap, s: String| async move {
                    for h in [
                        "authorization",
                        "cookie",
                        "origin",
                        "x-hotel-key",
                        "x-daydream",
                        "x-miniapp-id",
                        "proxy-authorization",
                    ] {
                        assert!(!headers.contains_key(h));
                    }
                    s
                }),
            )
            .route(
                "/redirect",
                get(|| async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/forbidden")]) }),
            )
            .route(
                "/forbidden",
                get(move || async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "forbidden"
                }),
            ),
    )
    .await;
    let open = |kind: &'static str, path: &'static str| async move {
        Transport::open(
            &route(port, kind, path),
            String::new(),
            0,
            "https://192.0.2.1",
        )
        .await
    };
    let mut stream = open("stream", "echo").await.unwrap();
    stream.write("hello".into(), false).await.unwrap();
    stream.write(" world".into(), true).await.unwrap();
    let mut output = Vec::new();
    loop {
        let (packet, bytes) = stream.read().await.unwrap();
        if packet["done"] == true {
            break;
        }
        let b = URL_SAFE_NO_PAD
            .decode(packet["chunk"].as_str().unwrap())
            .unwrap();
        assert_eq!(bytes, b.len());
        output.extend(b);
    }
    assert_eq!(output, b"hello world");
    assert!(matches!(
        open("request", "redirect").await,
        Err("NETWORK_REDIRECT_DENIED")
    ));
    assert_eq!(redirected.load(Ordering::SeqCst), 0);
    assert!(matches!(
        Transport::open(
            &route(port, "request", "forbidden"),
            String::new(),
            port,
            "https://192.0.2.1"
        )
        .await,
        Err(DENY)
    ));
    let mut secure = route(port, "request", "forbidden");
    secure["url"] = json!(format!("https://127.0.0.1:{port}/forbidden"));
    secure["cleartext"] = json!(false);
    assert!(
        Transport::open(&secure, String::new(), 0, "https://192.0.2.1")
            .await
            .is_err()
    );
    assert_eq!(redirected.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn socket_messages() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let input = ws.next().await.unwrap().unwrap();
        assert_eq!(input, Message::Text("cloud".into()));
        ws.send(Message::Text("rain".into())).await.unwrap();
    });
    let mut wire = Transport::open(
        &route(port, "socket", "weather"),
        String::new(),
        0,
        "https://192.0.2.1",
    )
    .await
    .unwrap();
    wire.write("cloud".into(), false).await.unwrap();
    let (result, size) = wire.read().await.unwrap();
    assert_eq!(result["text"], "rain");
    assert_eq!(size, 4);
    task.await.unwrap();
}
#[tokio::test]
async fn revoke_before_delivery_and_watchdog() {
    let port = serve(Router::new().route(
        "/events",
        get(|h: HeaderMap| async move {
            assert!(!h.contains_key("cookie"));
            assert!(!h.contains_key("x-route"));
            assert!(!h.contains_key("authorization"));
            assert_eq!(h["accept"], "text/event-stream");
            (
                [("content-type", "text/event-stream; charset=utf-8")],
                "data: preview\n\n",
            )
        }),
    ))
    .await;
    let active = Arc::new(AtomicBool::new(true));
    let enabled = active.clone();
    let gate = serve(Router::new().route(
        "/client/rpc",
        post(move |h: HeaderMap, Json(v): Json<Value>| {
            let allowed = enabled.load(Ordering::SeqCst);
            async move {
                assert!(h.contains_key("cookie"));
                assert!(h.contains_key("x-route"));
                if !allowed {
                    return (StatusCode::FORBIDDEN, Json(json!({"error":"DENIED"})));
                }
                if v["data"]["op"] == "claim" {
                    (StatusCode::OK, Json(route(port, "sse", "events")))
                } else {
                    (StatusCode::OK, Json(json!({})))
                }
            }
        }),
    ))
    .await;
    let mut headers = HeaderMap::new();
    headers.insert("x-route", HeaderValue::from_static("example"));
    let session = Sessions::default();
    let pool = &session.state;
    let all_perms = NetworkPerms {
        lan_and_localhost: true,
        plaintext: true,
        outbound: true,
    };
    let mut sockets = Vec::new();
    for _ in 0..2 {
        let id = Uuid::new_v4();
        let slot = Slot::new(Gate {
            #[cfg(any(windows, target_os = "android"))]
            services: profiles::trust::Services::initial("https://example.invalid"),
            cookie: HeaderValue::from_static("example=session"),
            endpoint: format!("http://localhost:{gate}"),
            http: crate::AccountHttp::new(
                &format!("http://localhost:{gate}"),
                reqwest::Client::builder().no_proxy(),
                headers.clone(),
            ).unwrap(),
            probe: json!({}),
        });
        pool.active.lock().unwrap().insert(id, slot.clone());
        slot.io("open", &json!({}), 0, pool, id, all_perms)
            .await
            .unwrap();
        sockets.push((id, slot));
    }
    let (id, slot) = &sockets[0];
    let delivered = slot
        .io("read", &json!({}), 0, pool, *id, all_perms)
        .await
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(delivered["chunk"].as_str().unwrap())
            .unwrap(),
        b"data: preview\n\n"
    );
    active.store(false, Ordering::SeqCst);
    let (id, slot) = &sockets[1];
    assert!(
        slot.io("read", &json!({}), 0, pool, *id, all_perms)
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(7), async {
        while !pool.active.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn same_address_after_link_change_drops_old_bytes_and_needs_a_new_grant() {
    // A deterministic OS notification drives the production monitor and
    // transport. Both connections use exactly the same real loopback endpoint.
    let port = serve(Router::new().route(
        "/events",
        get(|| async { ([("content-type", "text/event-stream")], "data: local\n\n") }),
    ))
    .await;
    let released = Arc::new(AtomicUsize::new(0));
    let events = released.clone();
    let gate = serve(Router::new().route(
        "/client/rpc",
        post(move |Json(v): Json<Value>| {
            if v["command"] == "releaseNetwork" {
                events.fetch_add(1, Ordering::SeqCst);
            }
            async move {
                Json(if v["data"]["op"] == "claim" {
                    route(port, "sse", "events")
                } else {
                    json!({})
                })
            }
        }),
    ))
    .await;
    let sessions = Sessions::default();
    let pool = &sessions.state;
    let perms = NetworkPerms {
        outbound: false,
        lan_and_localhost: true,
        plaintext: true,
    };
    let (changes, initial) = watch::channel(Some(Uuid::new_v4()));
    let open = |receiver| {
        let id = Uuid::new_v4();
        let slot = Slot::bind(
            Gate {
                cookie: HeaderValue::from_static("example=session"),
                #[cfg(any(windows, target_os = "android"))]
                services: profiles::trust::Services::initial("https://example.invalid"),
                http: crate::AccountHttp::fixture(&format!("http://localhost:{gate}")),
                endpoint: format!("http://localhost:{gate}"),

                probe: json!({}),
            },
            None,
            environment::Link::from(receiver).unwrap(),
        );
        pool.active.lock().unwrap().insert(id, slot.clone());
        (id, slot)
    };
    let (old_id, old) = open(initial);
    old.io("open", &json!({}), 0, pool, old_id, perms)
        .await
        .unwrap();
    changes.send_replace(Some(Uuid::new_v4()));
    assert_eq!(
        old.io("read", &json!({}), 0, pool, old_id, perms).await,
        Err(environment::CHANGED)
    );
    tokio::time::timeout(Duration::from_secs(4), async {
        while released.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!pool.active.lock().unwrap().contains_key(&old_id));
    // A canceled open must release even if the login already removed
    // its local registration and no watchdog was started.
    let (pending_id, pending) = open(changes.subscribe());
    pool.active.lock().unwrap().remove(&pending_id);
    drop(Opening {
        pool,
        id: pending_id,
        slot: pending.clone(),
        armed: true,
    });
    tokio::time::timeout(Duration::from_secs(4), async {
        while released.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    pending.release().await;
    assert_eq!(released.load(Ordering::SeqCst), 2);
    let (id, current) = open(changes.subscribe());
    assert_ne!(current.link.id(), old.link.id());
    current
        .io("open", &json!({}), 0, pool, id, perms)
        .await
        .unwrap();
    let frame = current
        .io("read", &json!({}), 0, pool, id, perms)
        .await
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(frame["chunk"].as_str().unwrap())
            .unwrap(),
        b"data: local\n\n"
    );
    sessions.withdraw(None);
}

#[tokio::test]
async fn network_permissions_gate_lan_plaintext_outbound_and_revoke_selectively() {
    use crate::login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

    // 1. Verify required_permissions mapping for all 3 network local permissions.
    let public_https = json!({
        "url": "https://service.example/data",
        "zone": "netPublic",
        "cleartext": false,
        "protocol": "request",
        "method": "GET"
    });
    assert_eq!(
        transport::required_permissions(&public_https).unwrap(),
        vec![LoginPermission::OutboundNetwork]
    );
    let public_http = json!({
        "url": "http://service.example/data",
        "zone": "netPublic",
        "cleartext": true,
        "protocol": "request",
        "method": "GET"
    });
    assert_eq!(
        transport::required_permissions(&public_http).unwrap(),
        vec![
            LoginPermission::OutboundNetwork,
            LoginPermission::PlaintextNetwork
        ]
    );
    let lan_https = json!({
        "url": "https://192.168.10.20/data",
        "zone": "netLan",
        "cleartext": false,
        "protocol": "request",
        "method": "GET"
    });
    assert_eq!(
        transport::required_permissions(&lan_https).unwrap(),
        vec![LoginPermission::LanAndLocalhost]
    );

    // 2. Live loopback HTTP stream requires BOTH LanAndLocalhost AND PlaintextNetwork.
    let port = serve(Router::new().route("/ping", get(|| async { "pong" }))).await;
    let local_http_route = route(port, "request", "ping");
    assert_eq!(
        transport::required_permissions(&local_http_route).unwrap(),
        vec![
            LoginPermission::LanAndLocalhost,
            LoginPermission::PlaintextNetwork
        ]
    );

    // Script preset has NONE of the 3 high-risk network perms -> denied.
    let mut choices = crate::choices::Choices::default();
    choices.apply_unified_policy(
        UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
    );
    assert!(matches!(
        Transport::open_authorized(
            &local_http_route,
            String::new(),
            0,
            "https://192.0.2.1",
            &environment::Link::testing(),
            |p| choices.allows_local_permission(p)
        )
        .await,
        Err("LOCAL_PERMISSION_DENIED")
    ));
    assert!(matches!(
        Transport::open_authorized(
            &public_https,
            String::new(),
            0,
            "https://192.0.2.1",
            &environment::Link::testing(),
            |p| choices.allows_local_permission(p)
        )
        .await,
        Err("LOCAL_PERMISSION_DENIED")
    ));

    // Grant ONLY LanAndLocalhost (still missing PlaintextNetwork) -> plaintext localhost still denied!
    let mut only_lan = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
    only_lan
        .set_local_permission(LoginPermission::LanAndLocalhost, true)
        .unwrap();
    choices.apply_unified_policy(only_lan);
    assert!(matches!(
        Transport::open_authorized(
            &local_http_route,
            String::new(),
            0,
            "https://192.0.2.1",
            &environment::Link::testing(),
            |p| choices.allows_local_permission(p)
        )
        .await,
        Err("LOCAL_PERMISSION_DENIED")
    ));

    // Grant LanAndLocalhost + PlaintextNetwork -> loopback HTTP opens and reads "pong"!
    let mut lan_plain = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
    lan_plain
        .set_local_permission(LoginPermission::LanAndLocalhost, true)
        .unwrap();
    lan_plain
        .set_local_permission(LoginPermission::PlaintextNetwork, true)
        .unwrap();
    choices.apply_unified_policy(lan_plain);
    let mut wire = Transport::open_authorized(
        &local_http_route,
        String::new(),
        0,
        "https://192.0.2.1",
        &environment::Link::testing(),
        |p| choices.allows_local_permission(p),
    )
    .await
    .unwrap();
    let (chunk, _) = wire.read().await.unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(chunk["chunk"].as_str().unwrap())
            .unwrap(),
        b"pong"
    );

    // 3. Selective withdrawal: revoking PlaintextNetwork kills plaintext slot without stopping TLS-only Outbound slot.
    let sessions = Sessions::default();
    let make_slot = |reqs: Vec<LoginPermission>| {
        let slot = Slot::new(Gate {
            #[cfg(any(windows, target_os = "android"))]
            services: profiles::trust::Services::initial("https://example.invalid"),
            endpoint: "https://example.invalid".into(),
            cookie: HeaderValue::from_static("test"),
            http: crate::AccountHttp::fixture("https://example.invalid"),
            probe: json!({}),
        });
        *slot.required.lock().unwrap() = reqs;
        sessions
            .state
            .active
            .lock()
            .unwrap()
            .insert(Uuid::new_v4(), slot.clone());
        slot
    };
    let independently_approved = make_slot(vec![]);
    let s_plain_lan = make_slot(vec![
        LoginPermission::LanAndLocalhost,
        LoginPermission::PlaintextNetwork,
    ]);
    let s_tls_outbound = make_slot(vec![LoginPermission::OutboundNetwork]);
    let s_tls_lan = make_slot(vec![LoginPermission::LanAndLocalhost]);

    sessions.withdraw_permission(LoginPermission::PlaintextNetwork);
    assert!(*s_plain_lan.stop.borrow());
    assert!(!*s_tls_outbound.stop.borrow());
    assert!(!*s_tls_lan.stop.borrow());

    sessions.withdraw_permission(LoginPermission::OutboundNetwork);
    assert!(*s_tls_outbound.stop.borrow());
    assert!(!*s_tls_lan.stop.borrow());

    sessions.withdraw_permission(LoginPermission::LanAndLocalhost);
    assert!(*s_tls_lan.stop.borrow());
    let from_preset = make_slot(vec![LoginPermission::OutboundNetwork]);
    sessions.withdraw_presets();
    assert!(*from_preset.stop.borrow());
    assert!(!*independently_approved.stop.borrow());
    sessions.withdraw(None);
    assert!(*independently_approved.stop.borrow());
    assert!(sessions.state.active.lock().unwrap().is_empty());
}

#[tokio::test]
async fn endpoint_blocks_resolved_hotel_loopback_aliases_and_sibling_local_ports() {
    // 1. Hotel on https://localhost:<p1> -> targeting http://127.0.0.1:<p1>, http://[::1]:<p1>,
    // or http://127.0.0.2:<p1> MUST return Err(DENY).
    let hotel_port = 19443u16;
    let hotel_origin = format!("https://localhost:{hotel_port}");
    for target_url in [
        format!("http://127.0.0.1:{hotel_port}/api"),
        format!("http://[::1]:{hotel_port}/api"),
        format!("http://127.0.0.2:{hotel_port}/api"),
    ] {
        let u = Url::parse(&target_url).unwrap();
        assert_eq!(
            transport::endpoint(&u, "netLocal", 0, &hotel_origin)
                .await
                .unwrap_err(),
            DENY,
            "expected DENY for {target_url} against {hotel_origin}"
        );
    }

    // 2. Sibling active local host / modal ports registered in the shared set MUST be blocked.
    let sibling_port = 19444u16;
    let guard = crate::register_local_port(sibling_port);
    let sibling_url = Url::parse(&format!("http://127.0.0.1:{sibling_port}/client/rpc")).unwrap();
    assert_eq!(
        transport::endpoint(&sibling_url, "netLocal", 19445, "https://192.0.2.1")
            .await
            .unwrap_err(),
        DENY
    );
    drop(guard);
    assert!(
        transport::endpoint(&sibling_url, "netLocal", 19445, "https://192.0.2.1")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn origin_resolution_must_succeed_before_resolving_the_destination() {
    use std::cell::Cell;
    let target = Url::parse("http://127.0.0.1:19821/api").unwrap();
    let hotel = "https://hotel.test";
    let lookups = Cell::new(0);
    for state in ["normal", "unavailable", "empty", "recovered"] {
        let result = transport::endpoint_with(&target, "netLocal", 0, hotel, async |name, port| {
            if name == "hotel.test" {
                assert_eq!(port, 443);
                match state {
                    "unavailable" => Err(FAILED),
                    "empty" => Ok(vec![]),
                    _ => Ok(vec!["192.0.2.1:443".parse().unwrap()]),
                }
            } else {
                assert_eq!((name, port), ("127.0.0.1", 19821));
                lookups.set(lookups.get() + 1);
                Ok(vec!["127.0.0.1:19821".parse().unwrap()])
            }
        })
        .await;
        if matches!(state, "normal" | "recovered") {
            assert_eq!(result.unwrap().port(), 19821);
        } else {
            assert_eq!(result, Err(FAILED));
            assert_eq!(lookups.get(), 1);
        }
    }
    assert_eq!(lookups.get(), 2);
}
