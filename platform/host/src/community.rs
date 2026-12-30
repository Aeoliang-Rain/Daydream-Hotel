//! Isolated Edge profile using the existing loopback listener. Neither
//! cookies from the hotel nor tool grants enter this browser profile.
use super::*;
const DENIED: &str = "COMMUNITY_DENIED";
fn blocked() -> (StatusCode, Json<Value>) {
    fail(StatusCode::FORBIDDEN, DENIED)
}

pub(super) struct Window {
    target: Arc<BrowserChannel>,
    end: tokio::time::Instant,
    _live: tokio::sync::oneshot::Sender<()>,
}
fn request(c: &Connection) -> Outcome<reqwest::RequestBuilder> {
    if c.disconnected
        || c.binding.owner.is_none()
        || c.privacy.as_ref().is_some_and(approval::Session::has_active)
        || c.pending.is_some()
    {
        return Err(blocked());
    }
    c.binding.services.require(crate::Service::Repository)?;
    let cookie = c.session.as_deref().ok_or_else(signed_out)?;
    Ok(c.http
        .get(format!("{}/client/forge-ui", c.entry))
        .header(header::ORIGIN, &c.entry)
        .header("x-daydream", "4")
        .header(header::COOKIE, combine(&c.routing, cookie)?))
}
impl Window {
    pub(super) fn accepts_target(&self, req: &axum::extract::Request) -> bool {
        self.end > tokio::time::Instant::now() && self.target.accepts(req)
    }

    pub(super) fn prepare_proxy(
        &self,
        c: &Connection,
        req: &axum::extract::Request,
    ) -> Outcome<(reqwest::RequestBuilder, Arc<BrowserChannel>, Duration)> {
        if !self.target.accepts(req)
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
        Ok((request(c)?, self.target.clone(), remain))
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
    let (req, entry, session_gen) = {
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
    let (keep, revoked) = tokio::sync::oneshot::channel();
    let mut target = BrowserChannel::new(&url).ok_or_else(blocked)?;
    let (done, exit) = tokio::sync::oneshot::channel();
    let launch_url = url.clone();
    let port = s.port;
    let browser = tokio::task::spawn_blocking(move || {
        open_profile(&launch_url, ProfileMode::Community, port, Some(done))
    })
    .await
    .map_err(|_| upstream())??;
    target.attach_browser(browser.clone());
    let window = Arc::new(Window {
        _live: keep,
        target: Arc::new(target),
        end,
    });
    {
        let mut lock = s.connection.lock().await;
        if check(&s, &h).is_err() {
            browser.close();
            return Err(fail(StatusCode::FORBIDDEN, "UNTRUSTED_CALLER"));
        }
        let Some(c) = lock.as_mut() else {
            browser.close();
            return Err(signed_out());
        };
        if c.session_gen != session_gen
            || c.binding.verify(&h).is_err()
            || request(c).is_err()
        {
            browser.close();
            return Err(blocked());
        }
        c.binding.community = Some(window.clone());
        if browser.start().is_err() {
            c.binding.community = None;
            browser.close();
            return Err(blocked());
        }
    }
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
