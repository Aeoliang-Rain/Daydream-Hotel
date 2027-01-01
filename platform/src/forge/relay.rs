//! Transport shared by Studio and its private hotel handler. Keep the same
//! admission checks alive after returning response headers, including when
//! the browser is waiting on an idle event stream or a WebSocket.
use super::web::BLOCK;
use super::*;
use axum::{
    body::{Body, Bytes, to_bytes},
    extract::Request,
    http::{HeaderValue, Method, StatusCode, Version},
};
use futures_util::{StreamExt, stream};
use hyper_util::rt::TokioIo;
use reqwest::RequestBuilder;

const HEAD: usize = 64 * 1024;
const DOWNLOAD: usize = 64 * 1024 * 1024;
const SIZE: Fault = Fault(413, "COMMUNITY_LIMIT");
pub(crate) const WINDOW: &str = "x-hotel-window";

pub(crate) fn single<'a>(h: &'a HeaderMap, name: &str) -> Res<&'a HeaderValue> {
    if h.get_all(name).iter().count() != 1 {
        return Err(BLOCK);
    }
    h.get(name).ok_or(BLOCK)
}

pub(crate) fn private(value: &str) -> Res<HeaderValue> {
    let mut header = HeaderValue::from_str(value).map_err(|_| BLOCK)?;
    header.set_sensitive(true);
    Ok(header)
}

pub(crate) async fn decode(request: Request) -> Res<Request> {
    let h = request.headers();
    if request.method() != Method::POST
        || h.contains_key(header::UPGRADE)
        || h.contains_key(header::CONTENT_ENCODING)
        || h.contains_key(WINDOW)
        || single(h, "content-type")? != interaction::MEDIA
    {
        return Err(BLOCK);
    }
    let bytes = to_bytes(request.into_body(), git::LIMIT + HEAD)
        .await
        .map_err(|_| SIZE)?;
    interaction::decode_request(bytes).ok_or(BLOCK)
}

pub(crate) async fn payload(request: Request) -> Res<Bytes> {
    let read = matches!(*request.method(), Method::GET | Method::HEAD);
    to_bytes(request.into_body(), if read { 0 } else { git::LIMIT })
        .await
        .map_err(|_| if read { BLOCK } else { SIZE })
}

// Encode just the metadata with the shared codec. Never buffer the entire
// object or wait for an EventSource response to finish before forwarding it.
pub(crate) async fn frame(response: Response) -> Res<Response> {
    let (head, body) = response.into_parts();
    let metadata = interaction::encode_response(Response::from_parts(head, Body::empty()), 0)
        .await
        .ok_or(BLOCK)?;
    let (mut parts, prefix) = metadata.into_parts();
    let bytes = to_bytes(prefix, HEAD).await.map_err(|_| BLOCK)?;
    parts.headers.remove(header::CONTENT_LENGTH);
    let data = stream::once(async { Ok(bytes) }).chain(body.into_data_stream());
    Ok(Response::from_parts(parts, Body::from_stream(data)))
}

pub(crate) async fn unframe(mut response: reqwest::Response) -> Res<Response> {
    if response.status() != StatusCode::OK
        || single(response.headers(), "content-type")? != interaction::MEDIA
        || response.headers().contains_key(header::CONTENT_ENCODING)
        || response.headers().contains_key(header::SET_COOKIE)
    {
        return Err(BLOCK);
    }
    let mut prefix = Vec::new();
    let first = loop {
        let bytes = response.chunk().await?.ok_or(BLOCK)?;
        let newline = bytes.iter().position(|&b| b == b'\n');
        let count = newline.map_or(bytes.len(), |n| n + 1);
        if count > HEAD - prefix.len() {
            return Err(BLOCK);
        }
        prefix.extend_from_slice(&bytes[..count]);
        if newline.is_some() {
            break bytes.slice(count..);
        }
    };
    let (parts, _) = interaction::decode_response(prefix.into())
        .ok_or(BLOCK)?
        .into_parts();
    let data =
        stream::iter((!first.is_empty()).then_some(Ok(first))).chain(response.bytes_stream());
    Ok(Response::from_parts(parts, Body::from_stream(data)))
}

fn websocket(h: &HeaderMap) -> Res<()> {
    if !single(h, "upgrade")?
        .as_bytes()
        .eq_ignore_ascii_case(b"websocket")
        || !single(h, "connection")?.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        })
    {
        return Err(BLOCK);
    }
    Ok(())
}

pub(crate) struct Socket {
    incoming: hyper::upgrade::OnUpgrade,
    key: HeaderValue,
    protocol: Option<HeaderValue>,
}

impl Socket {
    pub(crate) fn take(request: &mut Request) -> Res<Self> {
        let h = request.headers();
        websocket(h)?;
        let key = single(h, "sec-websocket-key")?.clone();
        if request.method() != Method::GET
            || single(h, "sec-websocket-version")? != "13"
            || key.len() != 24
            || !STANDARD.decode(key.as_bytes()).is_ok_and(|v| v.len() == 16)
        {
            return Err(BLOCK);
        }
        let protocol = if h.contains_key(header::SEC_WEBSOCKET_PROTOCOL) {
            let name = single(h, "sec-websocket-protocol")?;
            if name.len() > 1024
                || name.to_str().map_err(|_| BLOCK)?.split(',').any(|p| {
                    p.trim().is_empty()
                        || !p.trim().bytes().all(|c| {
                            c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(&c) || c == 96
                        })
                })
            {
                return Err(BLOCK);
            }
            Some(name.clone())
        } else {
            None
        };
        Ok(Self {
            incoming: hyper::upgrade::on(request),
            key,
            protocol,
        })
    }

    pub(crate) async fn decode(mut request: Request, max_header: usize) -> Res<(Self, Request)> {
        let socket = Self::take(&mut request)?;
        let header = single(request.headers(), WINDOW)?;
        if header.len() > max_header {
            return Err(BLOCK);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(header.as_bytes())
            .map_err(|_| BLOCK)?;
        let inner = interaction::decode_request(bytes.into()).ok_or(BLOCK)?;
        payload(request).await?;
        if inner.method() != Method::GET {
            return Err(BLOCK);
        }
        Ok((socket, inner))
    }

    pub(crate) fn attach(&self, out: RequestBuilder) -> RequestBuilder {
        let mut out = out
            .version(Version::HTTP_11)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, &self.key);
        if let Some(protocol) = &self.protocol {
            out = out.header(header::SEC_WEBSOCKET_PROTOCOL, protocol);
        }
        out
    }

    // Both hops terminate only the HTTP upgrade. No extension is negotiated,
    // and the WebSocket stream itself remains between the browser and Forgejo.
    pub(crate) async fn finish(self, res: reqwest::Response) -> Res<Transfer> {
        let h = res.headers();
        websocket(h)?;
        if res.status() != StatusCode::SWITCHING_PROTOCOLS
            || h.contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
        {
            return Err(BLOCK);
        }
        let accepted = single(h, "sec-websocket-accept")?;
        let mut source = self.key.as_bytes().to_vec();
        source.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &source);
        if accepted.as_bytes() != STANDARD.encode(digest).as_bytes() {
            return Err(BLOCK);
        }
        let mut reply = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_ACCEPT, accepted);
        if h.contains_key(header::SEC_WEBSOCKET_PROTOCOL) {
            let selected = single(h, "sec-websocket-protocol")?;
            let offered = self
                .protocol
                .as_ref()
                .ok_or(BLOCK)?
                .to_str()
                .map_err(|_| BLOCK)?;
            if !offered
                .split(',')
                .any(|p| p.trim().as_bytes() == selected.as_bytes())
            {
                return Err(BLOCK);
            }
            reply = reply.header(header::SEC_WEBSOCKET_PROTOCOL, selected);
        }
        Ok(Transfer {
            response: reply.body(Body::empty()).map_err(|_| BLOCK)?,
            upgraded: Some((self.incoming, res.upgrade().await.map_err(|_| BLOCK)?)),
        })
    }
}

pub(crate) struct Transfer {
    response: Response,
    upgraded: Option<(hyper::upgrade::OnUpgrade, reqwest::Upgraded)>,
}
impl Transfer {
    pub(crate) fn http(response: Response) -> Self {
        Self {
            response,
            upgraded: None,
        }
    }
}

pub(crate) async fn monitored(
    retired: impl Future<Output = ()> + Send + 'static,
    request: impl Future<Output = Res<Transfer>>,
) -> Res<Response> {
    let mut retired = Box::pin(retired);
    let transfer = tokio::select! {
        biased;
        _ = &mut retired => return Err(BLOCK),
        result = request => result?,
    };
    if let Some((incoming, mut outgoing)) = transfer.upgraded {
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = retired => {},
                _ = async {
                    if let Ok(raw) = incoming.await {
                        let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(raw), &mut outgoing).await;
                    }
                } => {}
            }
        });
        return Ok(transfer.response);
    }
    let (parts, body) = transfer.response.into_parts();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    tokio::spawn(async move {
        let pump = async {
            let mut source = body.into_data_stream();
            let mut left = DOWNLOAD + HEAD;
            while let Some(chunk) = source.next().await {
                let Ok(bytes) = chunk else { return false };
                if bytes.len() > left {
                    return false;
                }
                left -= bytes.len();
                if tx.send(Ok(bytes)).await.is_err() {
                    break;
                }
            }
            true
        };
        let complete = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = retired => false,
            result = pump => result,
        };
        if !complete {
            let _ = tx
                .send(Err(std::io::Error::other("community stream closed")))
                .await;
        }
    });
    let stream = stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|chunk| (chunk, rx))
    });
    Ok(Response::from_parts(parts, Body::from_stream(stream)))
}
