//! Shared by the Web and native Rust clients. The upgrade carries no token.
//! A single-use ticket comes from the regular authenticated POST. There are
//! no guest commands on this channel. Writes still use the regular RPC.
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

type Query = Box<dyn Fn(Value) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> + Send>;
struct Listener {
    expires: Instant,
    site: String,
    query: Query,
}
static TICKETS: LazyLock<Mutex<HashMap<Uuid, Listener>>> = LazyLock::new(Default::default);
static HANDSHAKE_SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(64)));
static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1024)));
pub fn register<F, Fut>(site: String, query: F) -> Option<Value>
where
    F: Fn(Value) -> Fut + Send + 'static,
    Fut: Future<Output = Option<Value>> + Send + 'static,
{
    let mut map = TICKETS.lock().ok()?;
    let now = Instant::now();
    map.retain(|_, v| v.expires > now);
    if map.len() >= 1024 {
        return None;
    }
    let key = Uuid::new_v4();
    map.insert(
        key,
        Listener {
            expires: now + Duration::from_secs(10),
            site,
            query: Box::new(move |data| Box::pin(query(data))),
        },
    );
    drop(map);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(11)).await;
        if let Ok(mut map) = TICKETS.lock() {
            map.remove(&key);
        }
    });
    Some(json!({"ticket":key.to_string()}))
}

#[allow(dead_code)]
pub fn upgrade(origin: String, h: HeaderMap, ws: WebSocketUpgrade) -> Response {
    upgrade_with_guard(origin, h, ws, None)
}

#[allow(dead_code)]
pub fn upgrade_with_guard(
    origin: String,
    h: HeaderMap,
    ws: WebSocketUpgrade,
    permits: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
) -> Response {
    if h.get("origin").and_then(|v| v.to_str().ok()) != Some(origin.as_str()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(handshake) = HANDSHAKE_SLOTS.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    ws.max_message_size(128)
        .max_frame_size(128)
        .on_upgrade(move |socket| async move {
            let (_session, pending) = permits.unzip();
            let _ = deliver(socket, origin, (handshake, pending)).await;
        })
}

async fn deliver(
    mut socket: WebSocket,
    origin: String,
    handshake: (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>),
) -> Option<()> {
    let first = tokio::time::timeout(Duration::from_secs(4), socket.recv())
        .await
        .ok()??
        .ok()?;
    let Message::Text(text) = first else {
        return None;
    };
    let ticket = Uuid::parse_str(&text).ok()?;
    let lease = TICKETS.lock().ok()?.remove(&ticket)?;
    drop(handshake);
    if lease.site != origin || lease.expires <= Instant::now() {
        return None;
    }
    let _slot = SLOTS.clone().try_acquire_owned().ok()?;
    let mut next = json!({});
    let mut prior = Value::Null;
    loop {
        let pending = (lease.query)(next);
        tokio::pin!(pending);
        let answer = loop {
            tokio::select! {
                msg=socket.recv()=>match msg?.ok()? {
                    Message::Ping(_)|Message::Pong(_)=>continue,
                    _=>return None,
                },
                result=&mut pending=> break result?,
            }
        };
        let rows = answer["rows"].as_array()?;
        let now = answer["now"].as_u64()?;
        let wait = rows
            .iter()
            .filter_map(|r| r["deadline"].as_u64())
            .filter(|&n| n > now)
            .map(|n| (n - now).min(6) * 1000)
            .min()
            .unwrap_or(6000);
        next = json!({"cursor":answer["cursor"].as_str()?,"waitMs":wait});
        if prior != answer["rows"] {
            prior = answer["rows"].clone();
            let text = prior.to_string();
            if text.len() > 32768 {
                return None;
            }
            tokio::time::timeout(
                Duration::from_secs(3),
                socket.send(Message::Text(text.into())),
            )
            .await
            .ok()?
            .ok()?;
        }
        // Coalesce quick changes. A disconnect cancels the in-flight read.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
