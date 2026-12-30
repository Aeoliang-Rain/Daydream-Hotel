use super::*;
use crate::privacy::{GUARD, PROMPT};

// An internal native WebView has no access to the Edge/Android identity
// profile. In tunnel mode PUBLIC_ORIGIN is the *outer* API ingress, not a
// browser business frontend. Admission here also requires the gateway's
// signed interactive receipt below. It is issued only on the TLS stream
// bound to this login (identity::matches_scope), then verified by the hotel.
// Never infer a bound login from the client's privacy transport header.
fn bound_native_login(enabled: bool, p: &Pending) -> bool {
    enabled && !p.web && p.method == "internal" && p.tunnel.is_some()
}

#[derive(Clone)]
pub(super) struct Interactive {
    pub envelope: Value,
    guard: Option<String>,
    window: Arc<tls_channel::Window>,
}
impl Interactive {
    pub(super) fn create(
        s: &Site,
        pending: &Pending,
        h: &HeaderMap,
        code: &str,
        exp: u64,
        receipt: Option<String>,
        r: &mut Response,
    ) -> Res<Option<Self>> {
        let Some(proof) = receipt else {
            return Ok(None);
        };
        if !matches!(s.product, "traveler" | "studio" | "admin")
        {
            return Ok(None);
        }
        let (stamp, proof) = proof
            .split_once('.')
            .ok_or(Fault(403, "PRIVACY_LOGIN_REQUIRED"))?;
        let issued = stamp
            .parse::<u64>()
            .map_err(|_| Fault(403, "PRIVACY_LOGIN_REQUIRED"))?;
        if now().abs_diff(issued) > 120 {
            return Ok(None);
        }
        let operation = visit::operation(s.instance, s.product, &pending.nonce, code);
        let origin = web_url(&s.authorize)?.origin().ascii_serialization();
        if !origin.starts_with("https://")
            || (origin == s.origin && !bound_native_login(s.tunnel, pending)
                && !(pending.web && pending.web_isolation.is_some()
                    && s.web.isolated() && web::verify_isolation(h,pending.web_isolation.as_deref()).is_ok()))
        {
            return Ok(None);
        }
        let guard = if pending.web {
            None
        } else {
            let raw = secret();
            let mut header =
                HeaderValue::from_str(&raw).map_err(|_| Fault(403, "PRIVACY_LOGIN_REQUIRED"))?;
            header.set_sensitive(true);
            r.headers_mut().insert(GUARD, header);
            Some(digest(raw.as_bytes()))
        };
        let tunnel = bound_native_login(s.tunnel, pending);
        let envelope = json!({"operation":operation,"proof":proof,"issued":issued,"expires":exp.min(issued+3600),"origin":origin,"web":pending.web,"client":pending.client,
            "transport":if tunnel{"tunnel"}else{"direct"},"mode":pending.method,"revision":pending.policy_revision});
        Ok(Some(Self {
            guard,
            envelope,
            window: Arc::new(tls_channel::Window::new()),
        }))
    }
    pub(super) fn authenticated(&self, h: &HeaderMap) -> bool {
        self.guard.as_ref().is_none_or(|g| {
            h.get(GUARD)
                .is_some_and(|v| ct_eq_str(&digest(v.as_bytes()), g))
        })
    }
}

pub(super) async fn tunnel(
    State(s): State<Shared>,
    mut request: axum::extract::Request,
) -> Res<Response> {
    s.require_native(NativeService::Identity)?;
    let denied = || Fault(403, "PRIVACY_LOGIN_REQUIRED");
    if !matches!(s.product, "traveler" | "studio" | "admin")
        || !channel_server::requested(&request)
    {
        return Err(denied());
    }
    let h = request.headers();
    s.source(h)?;
    let prompt: Uuid = h
        .get(PROMPT)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(denied)?;
    let id = digest(cookie(h, &s.name("session"))?.as_bytes());
    let info = {
        let mut sessions = s.sessions.lock().unwrap();
        let browser = sessions.get_mut(&id).ok_or_else(denied)?;
        if browser.web || !browser.expire() {
            return Err(denied());
        }
        let info = browser
            .active
            .as_ref()
            .and_then(|a| a.auth.interaction.clone())
            .ok_or_else(denied)?;
        if !info.authenticated(h)
            || info.envelope["mode"] != "internal"
            || info.envelope["transport"] != "tunnel"
        {
            return Err(denied());
        }
        info
    };
    let (modes, rev) = active_methods(&s).await?;
    if !modes.iter().any(|m| m == "internal") || info.envelope["revision"] != rev {
        return Err(denied());
    }
    let base = &s.identity;
    let outgoing = s.http.get(format!("{base}/private/privacy-tunnel"))
    .header("x-identity-key", &s.identity_key)
    .header(
        "x-hotel-operation",
        info.envelope["operation"].as_str().ok_or_else(denied)?,
    )
    .header(PROMPT, prompt.to_string());
    let lease = info
        .window
        .acquire(Duration::from_secs(180))
        .ok_or(Fault(429, "PRIVACY_LIMIT"))?;
    let reply = outgoing
        .version(axum::http::Version::HTTP_11)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, tls_channel::PROTOCOL)
        .send()
        .await
        .map_err(|_| Fault(502, "GATEWAY_UNAVAILABLE"))?;
    if reply.status() == StatusCode::SWITCHING_PROTOCOLS
        && tls_channel::accepts(reply.headers())
    {
        let out = reply
            .upgrade()
            .await
            .map_err(|_| Fault(502, "GATEWAY_UNAVAILABLE"))?;
        tls_channel::relay(lease, hyper::upgrade::on(&mut request), out);
        return Ok(channel_server::switching());
    }
    if reply.status() == StatusCode::SERVICE_UNAVAILABLE {
        let body = reply.json::<Value>().await.unwrap_or_default();
        return match body["error"].as_str() {
            Some("PRIVACY_HOTEL_ENTRY_UNCONFIGURED") => {
                Err(Fault(503, "PRIVACY_HOTEL_ENTRY_UNCONFIGURED"))
            }
            Some("IDENTITY_TLS_NOT_CONFIGURED") => {
                Err(Fault(503, "IDENTITY_TLS_NOT_CONFIGURED"))
            }
            _ => Err(Fault(503, "GATEWAY_UNAVAILABLE")),
        };
    }
    Err(Fault(502, "GATEWAY_UNAVAILABLE"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ingress_is_only_for_gated_internal_native_login() {
        let mut p = Pending {
            web_route: None,
            web_isolation: None,
            web_profile: None,
            legal: Value::Null,
            enrollment: false,
            tunnel: Some(tls_channel::Window::new()),
            browser: None,
            web: false,
            client: "native".into(),
            redirect: String::new(),
            expires: 0,
            state: String::new(),
            nonce: String::new(),
            verifier: String::new(),
            method: "internal".into(),
            policy_revision: 0,
        };
        assert!(bound_native_login(true, &p));
        assert!(!bound_native_login(false, &p));
        p.web = true;
        assert!(!bound_native_login(true, &p));
        p.web = false;
        p.method = "external".into();
        assert!(!bound_native_login(true, &p));
        p.method = "internal".into();
        p.tunnel = None;
        assert!(!bound_native_login(true, &p));
        assert!(!bound_native_login(false, &p));
    }

    #[test]
    fn interactive_authenticated_enforces_constant_time_guard() {
        let token = "secret-native-guard-token";
        let guarded = Interactive {
            envelope: Value::Null,
            guard: Some(digest(token.as_bytes())),
            window: Arc::new(tls_channel::Window::new()),
        };
        let mut h = HeaderMap::new();
        assert!(!guarded.authenticated(&h));
        h.insert(GUARD, HeaderValue::from_static("wrong-token"));
        assert!(!guarded.authenticated(&h));
        h.insert(GUARD, HeaderValue::from_static(token));
        assert!(guarded.authenticated(&h));

        let web = Interactive {
            envelope: Value::Null,
            guard: None,
            window: Arc::new(tls_channel::Window::new()),
        };
        assert!(web.authenticated(&HeaderMap::new()));
    }
}
