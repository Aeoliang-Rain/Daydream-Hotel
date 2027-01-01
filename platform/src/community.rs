//! Studio authenticates the product session and keeps a cookie jar for each
//! community window. The hotel independently checks membership, access and
//! the fixed Forgejo destination. Neither browser receives upstream cookies.
use super::*;
use crate::forge::{
    relay::{self, Socket, Transfer},
    web as ui,
};
use axum::{extract::Request, http::Method};
use reqwest::cookie::{CookieStore, Jar};

const REJECT: Fault = Fault(403, "COMMUNITY_DENIED");
const LIMIT: Fault = Fault(429, "COMMUNITY_LIMIT");
const PROOF: &str = "x-hotel-community";
const TTL: u64 = 1800;

pub(super) struct Windows {
    traffic: interaction::Window,
    entries: Mutex<HashMap<String, Arc<Window>>>,
}
struct Window {
    origin: String,
    expires: u64,
    traffic: interaction::Window,
    jar: Jar,
}
impl Default for Windows {
    fn default() -> Self {
        Self {
            traffic: interaction::Window::with_limit(24),
            entries: Default::default(),
        }
    }
}
impl Windows {
    pub(super) fn close(&self) {
        self.traffic.close();
        self.entries.lock().unwrap().clear();
    }
    pub(super) fn lease(&self, deadline: u64) -> Res<interaction::Lease> {
        self.traffic
            .acquire(Duration::from_secs(deadline.saturating_sub(now())))
            .ok_or(LIMIT)
    }
    fn find(&self, key: &str) -> Res<Arc<Window>> {
        self.entries
            .lock()
            .unwrap()
            .get(key)
            .filter(|w| w.expires > now())
            .cloned()
            .ok_or(REJECT)
    }
}

pub(super) fn hotel(
    s: &Site,
    session: &Session,
    origin: Option<&str>,
    method: Method,
) -> Res<reqwest::RequestBuilder> {
    let cloud = if let Some(info) = &session.interaction {
        let binding = privacy::login_binding(
            &json!({"privacySession":info.envelope,"pushSession":session.push}),
        );
        Some((
            info.envelope["operation"]
                .as_str()
                .ok_or(REJECT)?
                .to_owned(),
            binding,
            info.envelope["revision"].as_i64().ok_or(REJECT)?,
        ))
    } else {
        None
    };
    let ticket = ui::Ticket {
        subject: session.subject.clone(),
        instance: s.instance,
        login: session.push,
        legal: session.legal_sequence,
        cloud,
        expires: session.expires.min(now() + 3600),
        web: session.web_route.is_some(),
        origin: origin.map(str::to_owned),
    };
    let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&ticket).map_err(|_| REJECT)?);
    Ok(s.http
        .request(method, format!("{}/private/forge-ui", s.upstream))
        .header("x-hotel-key", relay::private(&s.key)?)
        .header(PROOF, relay::private(&encoded)?))
}

fn live(s: &Site, request: &Request, socket: bool) -> Res<(String, Session)> {
    let h = request.headers();
    if s.product != "studio"
        || request.uri().query().is_some()
        || h.contains_key(header::AUTHORIZATION)
        || h.contains_key(header::PROXY_AUTHORIZATION)
        || h.contains_key(header::CONTENT_ENCODING)
        || h.contains_key(header::UPGRADE) != socket
        || h.contains_key(relay::WINDOW) != socket
        || h.keys().any(|k| k.as_str().starts_with("sec-fetch-"))
    {
        return Err(REJECT);
    }
    s.source(h)?;
    let id = digest(cookie(h, &s.name("session"))?.as_bytes());
    let session = git::live(s, &id)?;
    Ok((id, session))
}
fn proof(h: &HeaderMap) -> Res<String> {
    let v = relay::single(h, PROOF)?;
    if v.len() != 43 {
        return Err(REJECT);
    }
    Ok(digest(v.as_bytes()))
}

pub(super) async fn route(State(s): State<Shared>, request: Request) -> Res<Response> {
    let (id, session) = live(&s, &request, false)?;
    if request.headers().contains_key(PROOF) {
        return Err(REJECT);
    }
    relay::payload(request).await?;
    let res = hotel(&s, &session, None, Method::GET)?.send().await?;
    if res.status() != 200 {
        return Err(REJECT);
    }
    let value: Value = res.json().await?;
    let origin = value["origin"].as_str().ok_or(REJECT)?;
    ui::valid_origin(origin)?;
    for url in [&s.origin, &s.issuer, &s.authorize, &s.token] {
        if web_url(url)?.origin().ascii_serialization() == origin {
            return Err(REJECT);
        }
    }
    if git::live(&s, &id)?.push != session.push {
        return Err(REJECT);
    }
    let time = now();
    let expires = session.expires.min(time + TTL);
    let raw = secret();
    let mut windows = session.community.entries.lock().unwrap();
    windows.retain(|_, w| w.expires > time);
    if windows.len() >= 8 {
        return Err(LIMIT);
    }
    windows.insert(
        digest(raw.as_bytes()),
        Arc::new(Window {
            origin: origin.to_owned(),
            expires,
            traffic: interaction::Window::with_limit(16),
            jar: Jar::default(),
        }),
    );
    identity::protected_json(
        json!({"origin":origin,"remaining":expires.saturating_sub(time),"communityProof":raw}),
    )
}
pub(super) async fn disconnect(State(s): State<Shared>, request: Request) -> Res<Response> {
    let (_, session) = live(&s, &request, false)?;
    let key = proof(request.headers())?;
    if !axum::body::to_bytes(request.into_body(), 0)
        .await
        .map_err(|_| REJECT)?
        .is_empty()
    {
        return Err(REJECT);
    }
    let removed = session
        .community
        .entries
        .lock()
        .unwrap()
        .remove(&key)
        .ok_or(REJECT)?;
    removed.traffic.close();
    Ok(StatusCode::NO_CONTENT.into_response())
}
pub(super) async fn interact(State(s): State<Shared>, request: Request) -> Res<Response> {
    serve_window(s, request, false).await
}
pub(super) async fn socket(State(s): State<Shared>, request: Request) -> Res<Response> {
    serve_window(s, request, true).await
}
async fn serve_window(s: Shared, request: Request, socket: bool) -> Res<Response> {
    let (id, session) = live(&s, &request, socket)?;
    let key = proof(request.headers())?;
    let w = session.community.find(&key)?;
    let (socket, inner) = if socket {
        let (ws, inner) = Socket::decode(request, 16 * 1024).await?;
        (Some(ws), inner)
    } else {
        (None, relay::decode(request).await?)
    };
    let traffic = session.community.lease(w.expires)?;
    let slot = w
        .traffic
        .acquire(Duration::from_secs(w.expires.saturating_sub(now())))
        .ok_or(LIMIT)?;
    let valid = move |site: &Site| -> Res<()> {
        let current = git::live(site, &id)?;
        if current.push != session.push {
            return Err(REJECT);
        }
        current.community.find(&key)?;
        Ok(())
    };
    valid(&s)?;
    let active = valid.clone();
    let site = s.clone();
    let monitor = async move {
        traffic
            .run(slot.run(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if active(&site).is_err() {
                        return;
                    }
                }
            }))
            .await;
    };
    relay::monitored(monitor, async {
        let transfer = forward(&s, &session, &w.origin, &w.jar, inner, socket, true).await?;
        valid(&s)?;
        Ok(transfer)
    })
    .await
}

// A browser-facing community grant and a native view use disjoint jars and
// lifetimes. Only the authenticated hop to the hotel is shared.
pub(super) async fn forward(
    s: &Site,
    session: &Session,
    origin: &str,
    jar: &Jar,
    mut inner: Request,
    socket: Option<Socket>,
    native: bool,
) -> Res<Transfer> {
    let url = ui::target(origin, &inner, socket.is_some(), false)?;
    if let Some(cookies) = jar.cookies(&url) {
        if cookies.len() > 8192 {
            return Err(REJECT);
        }
        inner.headers_mut().insert(header::COOKIE, cookies);
    }
    let path = inner.uri().path_and_query().ok_or(REJECT)?.to_string();
    let method = inner.method().clone();
    let headers = inner.headers().clone();
    let body = relay::payload(inner).await?;
    let frame =
        interaction::encode_request(method.as_str(), &path, &headers, &body).ok_or(REJECT)?;
    if let Some(socket) = socket {
        let window = URL_SAFE_NO_PAD.encode(frame);
        if window.len() > 32 * 1024 {
            return Err(REJECT);
        }
        let req = socket.attach(
            hotel(s, session, Some(origin), Method::GET)?
                .header(relay::WINDOW, relay::private(&window)?),
        );
        return socket
            .finish(web::execute(s, session.web_route.as_ref(), req).await?)
            .await;
    }
    let req = hotel(s, session, Some(origin), Method::POST)?
        .header(header::CONTENT_TYPE, interaction::MEDIA)
        .body(axum::body::Bytes::from_owner(zeroize::Zeroizing::new(
            frame,
        )));
    let mut reply = relay::unframe(web::execute(s, session.web_route.as_ref(), req).await?).await?;
    let h = reply.headers_mut();
    if let Some(location) = h.get(header::LOCATION) {
        ui::location(origin, &url, location.to_str().map_err(|_| REJECT)?)?;
    }
    if h.get_all(header::SET_COOKIE)
        .iter()
        .any(|v| !v.to_str().is_ok_and(ui::cookie_allowed))
    {
        return Err(REJECT);
    }
    jar.set_cookies(&mut h.get_all(header::SET_COOKIE).iter(), &url);
    h.remove(header::SET_COOKIE);
    if native {
        reply = relay::frame(reply).await?;
    }
    Ok(Transfer::http(reply))
}
