//! A small WebSocket adapter used only by the community document. It has
//! no access to application IPC, cookies, raw network connections or other
//! windows. The remote hop is an ordinary, verified WebSocket upgrade.
use super::*;
use axum::{
    body::Bytes,
    http::{HeaderMap, Request, Response, header},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{Mutex as AsyncMutex, mpsc as pipe};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;
use zeroize::Zeroizing;

const PREFIX: &str = "/.daydream-community/socket/";
type Input = Request<Zeroizing<Vec<u8>>>;
type Answer = std::result::Result<Response<Bytes>, ()>;

pub(super) fn matches(req: &Input) -> bool {
    req.uri().path().starts_with(PREFIX)
}

pub(super) fn install(view: &View, web: &ICoreWebView2, deadline: Instant) -> Result<()> {
    use webview2_com::AddScriptToExecuteOnDocumentCreatedCompletedHandler as Added;
    if view.kind() != Kind::Community {
        return Err(denied());
    }
    let (tx, rx) = mpsc::channel();
    let script = HSTRING::from(include_str!("community-socket.js"));
    // SAFETY: only static source is installed. No external URL or user
    // content is interpolated, and no host object is exposed.
    unsafe {
        web.AddScriptToExecuteOnDocumentCreated(
            &script,
            &Added::create(Box::new(move |result, _| {
                let _ = tx.send(result);
                Ok(())
            })),
        )?;
    }
    wait(view, deadline, rx)
}

struct End {
    send: pipe::Sender<Message>,
    recv: AsyncMutex<pipe::Receiver<Message>>,
}

#[derive(Clone, Default)]
pub(super) struct Connections(Arc<Mutex<HashMap<Uuid, Arc<End>>>>);

fn output(kind: &'static str, value: Bytes) -> Answer {
    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-frame-kind", kind)
        .body(value)
        .map_err(|_| ())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    url: String,
    protocols: Vec<String>,
}

impl Connections {
    pub(super) async fn dispatch(&self, view: &View, req: Input) -> Answer {
        let origin = view.url().origin().ascii_serialization();
        if !view.active()
            || view.kind() != Kind::Community
            || req.method() != "POST"
            || req.uri().query().is_some()
            || req.body().len() > 1024 * 1024
            || !req
                .headers()
                .get(header::ORIGIN)
                .is_some_and(|v| v == origin.as_str())
            || !req
                .headers()
                .get("x-community-socket")
                .is_some_and(|v| v == "1")
        {
            return Err(());
        }
        let cmd = req.uri().path().strip_prefix(PREFIX).ok_or(())?;
        if cmd == "open" {
            if req.body().len() > 8192 || self.0.lock().map_err(|_| ())?.len() >= 4 {
                return Err(());
            }
            let input: Open = serde_json::from_slice(req.body()).map_err(|_| ())?;
            let u = url::Url::parse(&input.url).map_err(|_| ())?;
            let mut h = HeaderMap::new();
            if !input.protocols.is_empty() {
                if input.protocols.iter().any(|v| {
                    v.is_empty()
                        || !v
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
                }) {
                    return Err(());
                }
                h.insert(
                    header::SEC_WEBSOCKET_PROTOCOL,
                    input.protocols.join(", ").parse().map_err(|_| ())?,
                );
            }
            let (mut socket, protocol) = view.socket(&u, &h).await?;
            let id = Uuid::new_v4();
            let (send, mut write) = pipe::channel(4);
            let (read, recv) = pipe::channel(4);
            {
                let mut live = self.0.lock().map_err(|_| ())?;
                if live.len() >= 4 || !view.active() {
                    return Err(());
                }
                live.insert(
                    id,
                    Arc::new(End {
                        send,
                        recv: AsyncMutex::new(recv),
                    }),
                );
            }
            let scope = view.clone();
            let owner = Arc::downgrade(&self.0);
            view.runtime().spawn(async move{
                let transfer=async {
                    loop {
                        tokio::select! {
                            msg=write.recv()=>match msg {
                                Some(Message::Close(_))|None=>{let _=socket.close(None).await;break;}
                                Some(m)=>if socket.send(m).await.is_err(){break;}
                            },
                            incoming=socket.next()=>match incoming {
                                Some(Ok(m@(Message::Text(_)|Message::Binary(_))))=>{
                                    if read.send(m).await.is_err(){break;}
                                }
                                Some(Ok(Message::Ping(_)))=>{if socket.flush().await.is_err(){break;}}
                                Some(Ok(Message::Pong(_)))=>{},
                                _=>break,
                            }
                        }
                    }
                };
                tokio::select! { biased;
                    _=scope.closed()=>{},
                    _=transfer=>{},
                }
                if let Some(all)=owner.upgrade() && let Ok(mut map)=all.lock() {map.remove(&id);}
            });
            let body = serde_json::to_vec(
                &serde_json::json!({"id":id,"protocol":protocol.unwrap_or_default()}),
            )
            .map_err(|_| ())?;
            return output("open", body.into());
        }
        let (cmd, raw) = cmd.split_once('/').ok_or(())?;
        let id = raw.parse().map_err(|_| ())?;
        let end = self.0.lock().map_err(|_| ())?.get(&id).cloned().ok_or(())?;
        match cmd {
            "read" if req.body().is_empty() => {
                let mut rx = end.recv.try_lock().map_err(|_| ())?;
                tokio::select! {
                    _=view.closed()=>Err(()),
                    reply=tokio::time::timeout(Duration::from_secs(20),rx.recv())=>match reply{
                        Ok(Some(Message::Text(s)))=>output("text",Bytes::copy_from_slice(s.as_bytes())),
                        Ok(Some(Message::Binary(b)))=>output("binary",b),
                        Err(_)=>output("idle",Bytes::new()),
                        _=>output("close",Bytes::new())
                    }
                }
            }
            "text" | "binary" | "close" => {
                let message = match cmd {
                    "text" => {
                        Message::text(std::str::from_utf8(req.body()).map_err(|_| ())?.to_owned())
                    }
                    "binary" => Message::Binary(Bytes::copy_from_slice(req.body())),
                    _ => Message::Close(None),
                };
                end.send.try_send(message).map_err(|_| ())?;
                output("sent", Bytes::new())
            }
            _ => Err(()),
        }
    }
}
