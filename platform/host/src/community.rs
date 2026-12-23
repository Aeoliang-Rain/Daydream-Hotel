//! Isolated Edge profile using the existing loopback listener. Neither
//! cookies from the hotel nor tool grants enter this browser profile.
use super::*;
const DENIED: &str = "COMMUNITY_DENIED";
fn blocked() -> (StatusCode, Json<Value>) {
    fail(StatusCode::FORBIDDEN, DENIED)
}

pub(super) struct Window {
    target: BrowserChannel,
    end: tokio::time::Instant,
    _live: tokio::sync::oneshot::Sender<()>,
}
fn request(c: &Connection) -> Outcome<reqwest::RequestBuilder> {
    if c.disconnected || c.binding.owner.is_none() || c.privacy.is_some() || c.pending.is_some() {
        return Err(blocked());
    }
    let cookie = c.session.as_deref().ok_or_else(signed_out)?;
    Ok(c.http
        .get(format!("{}/client/forge-ui", c.entry))
        .header(header::ORIGIN, &c.entry)
        .header("x-daydream", "4")
        .header(header::COOKIE, combine(&c.routing, cookie)?))
}
impl Window {
    pub(super) fn proxy(
        &self,
        c: &Connection,
        req: &axum::extract::Request,
        local_port: u16,
    ) -> Outcome<(
        reqwest::RequestBuilder,
        tls_channel::Lease,
        Option<tokio::sync::OwnedSemaphorePermit>,
    )> {
        if self.target.accepts_peer(req, local_port).is_err()
            || req.headers().contains_key(header::PROXY_AUTHORIZATION)
            || req.headers().contains_key(header::AUTHORIZATION)
            || req.headers().contains_key(header::COOKIE)
        {
            return Err(blocked());
        }
        let remain = self
            .end
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(blocked)?;
        let (lease, extra) = self.target.acquire_lease(remain).ok_or_else(blocked)?;
        Ok((request(c)?, lease, extra))
    }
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
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    if data["action"] == "disconnect" {
        c.binding.community = None;
        return Ok(Json(json!({"opened":false})));
    }
    if data["action"] != "open" {
        return Err(blocked());
    }
    let response = request(c)?.send().await.map_err(|_| upstream())?;
    if response.status() != 200 {
        return Err(blocked());
    }
    let info = parse(response).await?;
    let origin = info["origin"].as_str().ok_or_else(blocked)?;
    let url = Url::parse(origin).map_err(|_| blocked())?;
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != origin
        || url.domain().is_none()
        || origin == c.entry
    {
        return Err(blocked());
    }
    let ttl = info["remaining"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(blocked)?
        .min(1800);
    let end = tokio::time::Instant::now() + Duration::from_secs(ttl);
    let (keep, revoked) = tokio::sync::oneshot::channel();
    let mut target = BrowserChannel::new(&url).ok_or_else(blocked)?;
    let (done, exit) = tokio::sync::oneshot::channel();
    let browser = open_profile(&url, true, s.port, Some(done))?;
    target.attach_browser(browser);
    let window = Arc::new(Window {
        _live: keep,
        target,
        end,
    });
    c.binding.community = Some(window.clone());
    drop(lock);
    let current = Arc::downgrade(&window);
    tokio::spawn(async move {
        tokio::select! {_=revoked=>return,_=exit=>{},_=tokio::time::sleep_until(end)=>{}}
        if let Some(w) = current.upgrade()
            && let Some(c) = s.connection.lock().await.as_mut()
            && c.binding
                .community
                .as_ref()
                .is_some_and(|v| Arc::ptr_eq(v, &w))
        {
            c.binding.community = None;
        }
    });
    Ok(Json(json!({"opened":true})))
}
