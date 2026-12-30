//! Third-party only. No ambient proxy, cookies, custom authorization,
//! browser origin, hotel request headers, package metadata or redirects.
use super::{
    CLOSED, DENY, Duration, FAILED, INVALID, LIMIT, Result, URL_SAFE_NO_PAD, Url, Value, json,
    target,
};
use base64::Engine;
use futures_util::{SinkExt, StreamExt, stream};
use reqwest::{Client, Response};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
};
use tokio::{net::TcpStream, sync::mpsc, task::JoinHandle};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
struct Download {
    response: Response,
    bytes: VecDeque<u8>,
}
impl Download {
    fn new(response: Response, sse: bool) -> Result<Self> {
        if response.status().is_redirection() {
            return Err("NETWORK_REDIRECT_DENIED");
        }
        if sse
            && (!response.status().is_success()
                || !response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| {
                        v.split(';')
                            .next()
                            .is_some_and(|s| s.trim().eq_ignore_ascii_case("text/event-stream"))
                    }))
        {
            return Err("NETWORK_SSE_TYPE");
        }
        Ok(Self {
            response,
            bytes: VecDeque::new(),
        })
    }
    async fn read(&mut self) -> Result<(Value, usize)> {
        let status = self.response.status().as_u16();
        while self.bytes.is_empty() {
            let Some(bytes) = self.response.chunk().await.map_err(|_| FAILED)? else {
                return Ok((json!({"done":true,"status":status}), 0));
            };
            if bytes.len() > 65536 {
                return Err(LIMIT);
            }
            self.bytes.extend(bytes.iter().copied());
        }
        let bytes: Vec<u8> = self.bytes.drain(..self.bytes.len().min(8192)).collect();
        Ok((
            json!({"chunk":URL_SAFE_NO_PAD.encode(&bytes),"status":status}),
            bytes.len(),
        ))
    }
}
struct Upload {
    writer: Option<mpsc::Sender<Vec<u8>>>,
    sending: JoinHandle<reqwest::Result<Response>>,
}
impl Drop for Upload {
    fn drop(&mut self) {
        self.sending.abort();
    }
}
enum Pipe {
    Receive(Download),
    Send(Upload),
    Socket(Box<WebSocketStream<MaybeTlsStream<TcpStream>>>),
}
pub(super) struct Transport(Pipe);

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub(super) async fn endpoint(u: &Url, zone: &str, port: u16, hotel: &str) -> Result<SocketAddr> {
    endpoint_with(u, zone, port, hotel, resolve).await
}

async fn resolve(name: &str, port: u16) -> Result<Vec<SocketAddr>> {
    Ok(tokio::net::lookup_host((name, port))
        .await
        .map_err(|_| FAILED)?
        .collect())
}

pub(super) async fn endpoint_with(
    u: &Url,
    zone: &str,
    port: u16,
    hotel: &str,
    lookup: impl AsyncFn(&str, u16) -> Result<Vec<SocketAddr>>,
) -> Result<SocketAddr> {
    let name = u.host_str().ok_or(INVALID)?.trim_matches(['[', ']']);
    let dest = u.port_or_known_default().ok_or(INVALID)?;
    let origin = Url::parse(hotel).map_err(|_| DENY)?;
    let origin_host = origin.host_str().ok_or(DENY)?.trim_matches(['[', ']']);
    let origin_port = origin.port_or_known_default();
    if origin_host.eq_ignore_ascii_case(name)
        || (zone == "netLocal" && (dest == port || crate::is_active_local_port(dest)))
    {
        return Err(DENY);
    }
    let mut hotel_ips: Vec<IpAddr> = Vec::new();
    if let Ok(literal) = origin_host.parse::<IpAddr>() {
        hotel_ips.push(canonical_ip(literal));
    } else {
        // A missing origin address set cannot authorize any destination.
        // Retry resolution on the next request, without changing login state.
        for sa in lookup(origin_host, origin_port.unwrap_or(443)).await? {
            let ip = canonical_ip(sa.ip());
            if !hotel_ips.contains(&ip) {
                hotel_ips.push(ip);
            }
        }
    }
    if hotel_ips.is_empty() {
        return Err(FAILED);
    }
    let hotel_is_loopback = origin_host.eq_ignore_ascii_case("localhost")
        || hotel_ips.iter().any(|ip| ip.is_loopback());
    let resolved = lookup(name, dest).await?;
    let next = *resolved.first().ok_or(FAILED)?;
    for sa in &resolved {
        let ip = canonical_ip(sa.ip());
        if target::zone(sa.ip()) != Some(zone) {
            return Err(DENY);
        }
        if hotel_is_loopback && ip.is_loopback() && origin_port == Some(dest) {
            return Err(DENY);
        }
        if !hotel_is_loopback && hotel_ips.contains(&ip) {
            return Err(DENY);
        }
    }
    Ok(next)
}
pub(super) fn validate_initial(route: &Value, data: &str) -> Result<()> {
    if data.len() > 16384 {
        return Err(LIMIT);
    }
    if !data.is_empty() && (route["protocol"] != "request" || route["method"] != "POST") {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) fn required_permissions(
    route: &Value,
) -> Result<Vec<crate::login_policy::LoginPermission>> {
    let protocol = route["protocol"].as_str().ok_or(INVALID)?;
    match (protocol, route["method"].as_str()) {
        ("request" | "stream", Some("GET" | "POST")) | ("sse" | "socket", Some("GET")) => {}
        _ => return Err(INVALID),
    }
    let socket = protocol == "socket";
    let (url, zone) = target::address(route["url"].as_str().ok_or(INVALID)?, socket).ok_or(DENY)?;
    let cleartext = matches!(url.scheme(), "ws" | "http");
    if route["zone"] != zone || route["cleartext"] != cleartext {
        return Err(DENY);
    }
    let mut perms = Vec::with_capacity(2);
    match zone {
        "netLocal" | "netLan" => perms.push(crate::login_policy::LoginPermission::LanAndLocalhost),
        "netPublic" => perms.push(crate::login_policy::LoginPermission::OutboundNetwork),
        _ => return Err(DENY),
    }
    if cleartext {
        perms.push(crate::login_policy::LoginPermission::PlaintextNetwork);
    }
    Ok(perms)
}

impl Transport {
    #[cfg(test)]
    pub(super) async fn open(route: &Value, data: String, port: u16, hotel: &str) -> Result<Self> {
        Self::connect(
            route,
            data,
            port,
            hotel,
            Client::builder(),
            None,
            &super::environment::Link::testing(),
        )
        .await
    }
    pub(super) async fn open_authorized<F>(
        route: &Value,
        data: String,
        port: u16,
        hotel: &str,
        link: &super::environment::Link,
        allows: F,
    ) -> Result<Self>
    where
        F: Fn(crate::login_policy::LoginPermission) -> bool,
    {
        for perm in required_permissions(route)? {
            if !allows(perm) {
                return Err("LOCAL_PERMISSION_DENIED");
            }
        }
        Self::connect(route, data, port, hotel, Client::builder(), None, link).await
    }
    async fn connect(
        route: &Value,
        data: String,
        port: u16,
        hotel: &str,
        builder: reqwest::ClientBuilder,
        connector: Option<tokio_tungstenite::Connector>,
        link: &super::environment::Link,
    ) -> Result<Self> {
        let protocol = route["protocol"].as_str().ok_or(INVALID)?;
        let post = route["method"] == "POST";
        validate_initial(route, &data)?;
        let socket = protocol == "socket";
        let (url, zone) =
            target::address(route["url"].as_str().ok_or(INVALID)?, socket).ok_or(DENY)?;
        if route["zone"] != zone || route["cleartext"] != matches!(url.scheme(), "ws" | "http") {
            return Err(DENY);
        }
        let dest = endpoint(&url, zone, port, hotel).await?;
        link.check()?;
        if socket {
            let tcp = TcpStream::connect(dest).await.map_err(|_| FAILED)?;
            link.check()?;
            let config = WebSocketConfig::default()
                .max_message_size(Some(16384))
                .max_frame_size(Some(16384));
            // client_async_tls performs one handshake. Never follow
            // redirects or retry with a less restrictive protocol.
            let (ws, _) = client_async_tls_with_config(url.as_str(), tcp, Some(config), connector)
                .await
                .map_err(|_| FAILED)?;
            return Ok(Self(Pipe::Socket(Box::new(ws))));
        }
        let mut cfg = builder
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .http1_only();
        if let Some(domain) = url.domain() {
            cfg = cfg.resolve(domain, dest);
        }
        let client = cfg.build().map_err(|_| FAILED)?;
        let request = if post {
            let request = client
                .post(url)
                .header("content-type", "text/plain; charset=utf-8");
            if protocol == "stream" {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
                let body = stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|b| (Ok::<_, std::io::Error>(b), rx))
                });
                link.check()?;
                let sending = tokio::spawn(request.body(reqwest::Body::wrap_stream(body)).send());
                return Ok(Self(Pipe::Send(Upload {
                    writer: Some(tx),
                    sending,
                })));
            }
            request.body(data)
        } else if protocol == "sse" {
            client.get(url).header("accept", "text/event-stream")
        } else {
            client.get(url)
        };
        link.check()?;
        let response = request.send().await.map_err(|_| FAILED)?;
        Ok(Self(Pipe::Receive(Download::new(
            response,
            protocol == "sse",
        )?)))
    }
    pub(super) fn check_write(&self, finish: bool) -> Result<()> {
        match &self.0 {
            Pipe::Socket(_) if !finish => Ok(()),
            Pipe::Send(upload) if upload.writer.is_some() => Ok(()),
            Pipe::Send(_) => Err(CLOSED),
            _ => Err(INVALID),
        }
    }
    pub(super) async fn write(&mut self, data: String, finish: bool) -> Result<()> {
        self.check_write(finish)?;
        match &mut self.0 {
            Pipe::Socket(ws) if !finish => ws
                .send(Message::Text(data.into()))
                .await
                .map_err(|_| FAILED),
            Pipe::Send(p) => {
                if !data.is_empty() {
                    p.writer
                        .as_ref()
                        .ok_or(CLOSED)?
                        .send(data.into_bytes())
                        .await
                        .map_err(|_| FAILED)?;
                }
                if finish {
                    p.writer.take();
                }
                Ok(())
            }
            _ => Err(INVALID),
        }
    }
    pub(super) async fn read(&mut self) -> Result<(Value, usize)> {
        if let Pipe::Send(p) = &mut self.0 {
            if p.writer.is_some() {
                return Err(INVALID);
            }
            let response = (&mut p.sending)
                .await
                .map_err(|_| FAILED)?
                .map_err(|_| FAILED)?;
            self.0 = Pipe::Receive(Download::new(response, false)?);
        }
        match &mut self.0 {
            Pipe::Receive(p) => p.read().await,
            Pipe::Socket(ws) => loop {
                let Some(msg) = ws.next().await else {
                    return Ok((json!({"done":true}), 0));
                };
                match msg.map_err(|_| FAILED)? {
                    Message::Text(text) => return Ok((json!({"text":text.as_str()}), text.len())),
                    Message::Close(_) => return Ok((json!({"done":true}), 0)),
                    Message::Ping(_) | Message::Pong(_) => continue,
                    _ => return Err("NETWORK_TEXT_ONLY"),
                }
            },
            _ => Err(INVALID),
        }
    }
}

#[cfg(test)]
#[path = "secure_tests.rs"]
mod tests;
