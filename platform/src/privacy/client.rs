use super::*;
use crate::privacy::{GUARD, PROMPT};

// An in-app approval is tied to the login proof, never to an origin alone.
fn bound_native_login(p: &Pending) -> bool {
    !p.web && p.method == "internal" && p.native.is_some()
}

#[derive(Clone)]
pub(super) struct Interactive {
    pub envelope: Value,
    guard: Option<String>,
    window: Arc<interaction::Window>,
}
impl Interactive {
    pub(super) fn close(&self) {
        self.window.close();
    }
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
        if !matches!(s.product, "traveler" | "studio" | "admin") {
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
            || (origin == s.origin
                && !bound_native_login(pending)
                && !(pending.web
                    && pending.web_isolation.is_some()
                    && s.web.isolated()
                    && web::verify_isolation(h, pending.web_isolation.as_deref()).is_ok()))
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
        let envelope = json!({"operation":operation,"proof":proof,"issued":issued,"expires":exp.min(issued+3600),"origin":origin,"web":pending.web,"client":pending.client,
            "mode":pending.method,"revision":pending.policy_revision});
        Ok(Some(Self {
            guard,
            envelope,
            window: Arc::new(interaction::Window::new()),
        }))
    }
    pub(super) fn authenticated(&self, h: &HeaderMap) -> bool {
        self.guard.as_ref().is_none_or(|g| {
            h.get_all(GUARD).iter().count() == 1
                && h.get(GUARD)
                    .is_some_and(|v| ct_eq_str(&digest(v.as_bytes()), g))
        })
    }
}

pub(super) async fn interact(
    State(s): State<Shared>,
    request: axum::extract::Request,
) -> Res<Response> {
    s.require_native(NativeService::Identity)?;
    let denied = || Fault(403, "PRIVACY_LOGIN_REQUIRED");
    if !matches!(s.product, "traveler" | "studio" | "admin") || request.uri().query().is_some() {
        return Err(denied());
    }
    let h = request.headers();
    s.source(h)?;
    native_request(h)?;
    identity::interaction_headers(h)?;
    if h.get_all(PROMPT).iter().count() != 1 {
        return Err(denied());
    }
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
            || info.envelope["web"] != false
            || info.envelope["expires"]
                .as_u64()
                .is_none_or(|expires| expires <= now())
        {
            return Err(denied());
        }
        info
    };
    if !s.interaction_rate.allow_owner(&id) {
        return Err(Fault(429, "PRIVACY_LIMIT"));
    }
    let lease = info
        .window
        .acquire(Duration::from_secs(30))
        .ok_or(Fault(429, "PRIVACY_LIMIT"))?;
    lease
        .run(async {
            let (modes, rev) = active_methods(&s).await?;
            if !modes.iter().any(|m| m == "internal") || info.envelope["revision"] != rev {
                return Err(denied());
            }
            let body = identity::read_interaction(request.into_body()).await?;
            identity::approval_request(
                info.envelope["origin"].as_str().ok_or_else(denied)?,
                body.clone(),
                prompt,
            )?;
            let mut key = HeaderValue::from_str(&s.identity_key).map_err(|_| denied())?;
            let mut op =
                HeaderValue::from_str(info.envelope["operation"].as_str().ok_or_else(denied)?)
                    .map_err(|_| denied())?;
            key.set_sensitive(true);
            op.set_sensitive(true);
            let outgoing = s
                .http
                .post(format!("{}/private/privacy", s.identity))
                .header("x-identity-key", key)
                .header("x-hotel-operation", op)
                .header(PROMPT, prompt.to_string());
            identity::post_private(outgoing, body).await
        })
        .await
        .ok_or_else(denied)?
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
            native: Some(NativeInteraction::new(&secret())),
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
        assert!(bound_native_login(&p));
        p.web = true;
        assert!(!bound_native_login(&p));
        p.web = false;
        p.method = "external".into();
        assert!(!bound_native_login(&p));
        p.method = "internal".into();
        p.native = None;
        assert!(!bound_native_login(&p));
    }

    #[test]
    fn interactive_authenticated_enforces_constant_time_guard() {
        let token = "secret-native-guard-token";
        let guarded = Interactive {
            envelope: Value::Null,
            guard: Some(digest(token.as_bytes())),
            window: Arc::new(interaction::Window::new()),
        };
        let mut h = HeaderMap::new();
        assert!(!guarded.authenticated(&h));
        h.insert(GUARD, HeaderValue::from_static("wrong-token"));
        assert!(!guarded.authenticated(&h));
        h.insert(GUARD, HeaderValue::from_static(token));
        assert!(guarded.authenticated(&h));
        h.append(GUARD, HeaderValue::from_static(token));
        assert!(!guarded.authenticated(&h));

        let web = Interactive {
            envelope: Value::Null,
            guard: None,
            window: Arc::new(interaction::Window::new()),
        };
        assert!(web.authenticated(&HeaderMap::new()));
    }
}
