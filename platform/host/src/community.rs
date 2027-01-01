//! A distinct in-app view for one Forgejo login. Its Rust account route
//! never gives a product session or a Git tool token to the document.
use super::*;
const DENIED: &str = "COMMUNITY_DENIED";
fn blocked() -> (StatusCode, Json<Value>) {
    fail(StatusCode::FORBIDDEN, DENIED)
}

pub(super) struct Window {
    target: protected::Window,
    proof: HeaderValue,
}
use axum::http::Method;
const PROOF: &str = "x-hotel-community";
fn method(c: &Connection, method: Method, suffix: &str) -> Outcome<reqwest::RequestBuilder> {
    c.binding.services.require(crate::Service::Repository)?;
    let cookie = c.session.as_deref().ok_or_else(signed_out)?;
    Ok(c.http
        .request(method, format!("{}/client/{suffix}", c.entry))
        .header(header::ORIGIN, &c.entry)
        .header("x-daydream", "4")
        .header(header::COOKIE, combine(&c.routing, cookie)?))
}
fn disconnect(c: &Connection, proof: &HeaderValue) -> Outcome<reqwest::RequestBuilder> {
    Ok(method(c, Method::DELETE, "forge-ui")?.header(PROOF, proof.clone()))
}
fn request(c: &Connection) -> Outcome<reqwest::RequestBuilder> {
    if c.disconnected
        || c.binding.owner.is_none()
        || c.privacy
            .as_ref()
            .is_some_and(approval::Session::has_active)
        || c.pending.is_some()
    {
        return Err(blocked());
    }
    method(c, Method::GET, "forge-ui")
}
pub(super) fn local_path(url: &Url) -> bool {
    let p = url.path().trim_end_matches('/').to_ascii_lowercase();
    !p.contains("//")
        && !p.contains('\\')
        && !p.contains("%2f")
        && !p.contains("%5c")
        && !p.contains("%2e")
        && !p.contains("%25")
        && !p.ends_with(".git")
        && !p.contains(".git/")
        && !p.ends_with("/info/refs")
        && !p.ends_with("/git-upload-pack")
        && !p.ends_with("/git-receive-pack")
        && !p.contains("/info/lfs")
        && !matches!(p.as_str(), "/v2" | "/.daydream-community")
        && !p.starts_with("/v2/")
}
pub(super) fn request_header(name: &str) -> bool {
    matches!(
        name,
        "accept-language"
            | "referer"
            | "user-agent"
            | "range"
            | "if-range"
            | "if-none-match"
            | "if-modified-since"
            | "x-csrf-token"
            | "x-csrf"
            | "x-requested-with"
            | "sec-fetch-site"
            | "sec-fetch-mode"
            | "sec-fetch-dest"
            | "sec-fetch-user"
    )
}
pub(super) fn prepare(
    c: &Connection,
    view: &protected::View,
    socket: bool,
) -> Result<(reqwest::RequestBuilder, interaction::Lease), ()> {
    let window = c.binding.community.as_ref().ok_or(())?;
    let lease = window.target.lease(view).ok_or(())?;
    let req = if socket {
        method(c, Method::GET, "forge-socket")
    } else {
        method(c, Method::POST, "forge-ui")
    }
    .map_err(|_| ())?
    .header(PROOF, window.proof.clone());
    Ok((req, lease))
}

pub(super) async fn socket(
    s: &Shared,
    view: &protected::View,
    url: &Url,
    headers: &HeaderMap,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<reqwest::Upgraded>,
        Option<String>,
    ),
    (),
> {
    use base64::Engine;
    use tokio_tungstenite::tungstenite::{
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    };
    let mut https = url.clone();
    if url.scheme() != "wss"
        || url.fragment().is_some()
        || https.set_scheme("https").is_err()
        || !view.allows(&https)
        || headers.keys().any(|k| k != header::SEC_WEBSOCKET_PROTOCOL)
        || headers
            .get_all(header::SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .count()
            > 1
    {
        return Err(());
    }
    let (mut req, lease) = {
        let guard = s.connection.lock().await;
        prepare(view.connection(&guard)?, view, true)?
    };
    let mut inner = HeaderMap::new();
    inner.insert(
        header::ORIGIN,
        HeaderValue::from_str(&https.origin().ascii_serialization()).map_err(|_| ())?,
    );
    let path = &https[url::Position::BeforePath..];
    let packet = interaction::encode_request("GET", path, &inner, &[]).ok_or(())?;
    let key = generate_key();
    let expected = derive_accept_key(key.as_bytes());
    let protocol = header::SEC_WEBSOCKET_PROTOCOL;
    if let Some(v) = headers.get(&protocol) {
        req = req.header(&protocol, v);
    }
    let req = req
        .version(axum::http::Version::HTTP_11)
        .header(
            "x-hotel-window",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(packet),
        )
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, key)
        .timeout(Duration::from_secs(15));
    let res = lease.run(req.send()).await.ok_or(())?.map_err(|_| ())?;
    let h = res.headers();
    if !view.active()
        || res.status() != StatusCode::SWITCHING_PROTOCOLS
        || h.contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
        || h.get_all(header::SEC_WEBSOCKET_ACCEPT).iter().count() != 1
        || !h
            .get(header::SEC_WEBSOCKET_ACCEPT)
            .is_some_and(|v| v == expected.as_str())
        || !h
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        || !h
            .get(header::CONNECTION)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"upgrade"))
        || h.get_all(&protocol).iter().count() > 1
    {
        return Err(());
    }
    let chosen = if let Some(v) = h.get(&protocol) {
        let p = v.to_str().map_err(|_| ())?;
        if !headers
            .get(&protocol)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|x| x.trim() == p))
        {
            return Err(());
        }
        Some(p.to_owned())
    } else {
        None
    };
    let stream = res.upgrade().await.map_err(|_| ())?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(1024 * 1024))
        .max_frame_size(Some(1024 * 1024));
    Ok((
        tokio_tungstenite::WebSocketStream::from_raw_socket(stream, Role::Client, Some(config))
            .await,
        chosen,
    ))
}
pub(super) async fn launch(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(data): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    if s.product != "studio" {
        return Err(blocked());
    }
    let (req, entry, session_gen) = {
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if data["action"] == "disconnect" {
            if let Some(w) = c.binding.community.take() {
                w.target.view().close();
            }
            return Ok(Json(json!({"opened":false})));
        }
        if data["action"] != "open" {
            return Err(blocked());
        }
        (request(c)?, c.entry.clone(), c.session_gen)
    };
    let response = req.send().await.map_err(|_| upstream())?;
    if response.status() != 200 {
        return Err(blocked());
    }
    let info = parse(response).await?;
    let origin = info["origin"].as_str().ok_or_else(blocked)?;
    let url = Url::parse(origin).map_err(|_| blocked())?;
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != origin
        || url.domain().is_none()
        || origin == entry
    {
        return Err(blocked());
    }
    let ttl = info["remaining"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(blocked)?
        .min(1800);
    let end = tokio::time::Instant::now() + Duration::from_secs(ttl);
    let proof = info["communityProof"]
        .as_str()
        .filter(|v| opaque_token(v))
        .and_then(sensitive_header)
        .ok_or_else(blocked)?;
    let window = Arc::new(Window {
        target: protected::Window::new(&s, url, protected::Kind::Community, session_gen, end),
        proof,
    });
    let view = window.target.view();
    let revoke = {
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock
            .as_mut()
            .filter(|c| c.session_gen == session_gen)
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        drop(request(c)?);
        let revoke = disconnect(c, &window.proof)?;
        c.binding.community = Some(window);
        revoke
    };
    let weak = Arc::downgrade(&s);
    let watch = view.clone();
    tokio::spawn(async move {
        watch.closed().await;
        if let Some(s) = weak.upgrade()
            && let Some(c) = s.connection.lock().await.as_mut()
            && c.binding
                .community
                .as_ref()
                .is_some_and(|w| w.target.owns(&watch))
        {
            c.binding.community = None;
        }
        let _ = revoke.timeout(Duration::from_secs(5)).send().await;
    });
    let launch = view.clone();
    if !matches!(
        tokio::task::spawn_blocking(move || protected::open(launch)).await,
        Ok(Ok(()))
    ) {
        view.close();
        return Err(blocked());
    }
    Ok(Json(json!({"opened":true})))
}
