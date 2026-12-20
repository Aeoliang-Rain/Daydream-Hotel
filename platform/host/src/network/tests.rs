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
            "https://hotel.test",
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
            "https://hotel.test"
        )
        .await,
        Err(DENY)
    ));
    let mut secure = route(port, "request", "forbidden");
    secure["url"] = json!(format!("https://127.0.0.1:{port}/forbidden"));
    secure["cleartext"] = json!(false);
    assert!(
        Transport::open(&secure, String::new(), 0, "https://hotel.test")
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
        "https://hotel.test",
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
    let mut sockets = Vec::new();
    for _ in 0..2 {
        let id = Uuid::new_v4();
        let slot = Slot::new(Gate {
            cookie: HeaderValue::from_static("example=session"),
            endpoint: format!("http://localhost:{gate}"),
            http: reqwest::Client::builder()
                .no_proxy()
                .default_headers(headers.clone())
                .build()
                .unwrap(),
            probe: json!({}),
        });
        pool.active.lock().unwrap().insert(id, slot.clone());
        slot.io("open", &json!({}), 0, pool, id).await.unwrap();
        sockets.push((id, slot));
    }
    let (id, slot) = &sockets[0];
    let delivered = slot.io("read", &json!({}), 0, pool, *id).await.unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(delivered["chunk"].as_str().unwrap())
            .unwrap(),
        b"data: preview\n\n"
    );
    active.store(false, Ordering::SeqCst);
    let (id, slot) = &sockets[1];
    assert!(slot.io("read", &json!({}), 0, pool, *id).await.is_err());
    tokio::time::timeout(Duration::from_secs(7), async {
        while !pool.active.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}
