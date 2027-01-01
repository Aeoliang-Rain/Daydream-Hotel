//! The browser navigates only to the provider selected in the hotel UI.
//! Rauthy owns the provider registration, state, cookies and account mapping.
//! This window holds a separate verifier and never forwards a raw provider page.
use super::*;

pub(super) const PATH: &str = "/auth/v1/hotel/federation";
pub(super) const CALLBACK: &str = "/auth/v1/providers/callback";
const LIST: &str = "/auth/v1/providers/minimal";

#[derive(Deserialize)]
struct Provider {
    id: String,
    name: String,
    hide_login: bool,
}

impl Provider {
    fn available(&self) -> bool {
        !self.hide_login && !self.id.is_empty() && self.id.len() <= 128
            && self.id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && !self.name.trim().is_empty() && self.name.len() <= 256
            && !self.name.chars().any(char::is_control)
    }

    fn atproto(&self) -> bool {
        self.name == "ATProto"
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Action {
    Begin {
        provider: String,
        handle: Option<String>,
        pow: String,
        consent: Option<String>,
        manage: Option<bool>,
        preset: Option<String>,
        #[serde(rename = "cloudAllowed")]
        cloud_allowed: Option<Vec<String>>,
    },
    Finish { id: String },
    Cancel { id: String },
}

struct Returned {
    code: String,
    state: String,
    issuer: Option<String>,
}

pub(super) struct Pending {
    id: String,
    provider: Provider,
    origin: String,
    state: Option<String>,
    actor: Option<(String, String)>,
    verifier: String,
    xsrf: String,
    returned: Option<Returned>,
    cancelled: bool,
    until: u64,
}

fn can_navigate(l: &Login) -> bool {
    l.isolation.is_none() && l.native.is_none() && (l.web || l.mode == "external")
}

async fn providers(g: &Gateway, l: &Login, h: &HeaderMap) -> Res<Vec<Provider>> {
    let r = send(g, l, Method::GET, LIST, h, None, None).await?;
    if r.status() != StatusCode::OK {
        return Err(unavailable());
    }
    let mut rows: Vec<Provider> = serde_json::from_slice(&limited(r, 131072).await?)
        .map_err(|_| unavailable())?;
    if rows.len() > 256 { return Err(unavailable()); }
    let mut ids = std::collections::HashSet::new();
    if rows.iter().any(|v| !ids.insert(&v.id)) { return Err(unavailable()); }
    rows.retain(Provider::available);
    Ok(rows)
}

pub(super) async fn list(
    g: &Gateway, l: &Login, h: &HeaderMap, ui: &Screen,
) -> Res<Option<Response>> {
    if ui.federation.is_some() || (ui.csrf.is_none() && ui.account.is_none()) {
        return Err(deny());
    }
    if !can_navigate(l) {
        return Ok(answer(StatusCode::OK, "restricted"));
    }
    let choices = providers(g, l, h).await?.into_iter()
        .map(|p| json!({"id":p.id,"name":p.name,"handle":p.atproto()}))
        .collect::<Vec<_>>();
    Ok(Some(Json(json!({"result":"providers","choices":choices})).into_response()))
}

fn one(url: &url::Url, name: &str) -> Res<String> {
    let mut found = url.query_pairs().filter(|(k, _)| k == name);
    let v = found.next().ok_or_else(deny)?.1;
    if found.next().is_some() || v.is_empty() || v.len() > 4096 || v.chars().any(char::is_control) {
        return Err(deny());
    }
    Ok(v.into_owned())
}

fn state(url: &url::Url) -> Res<String> {
    let value = one(url, "state")?;
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(deny());
    }
    Ok(value)
}

fn secure(url: &url::Url) -> bool {
    url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
        && url.fragment().is_none() && url.domain().is_some_and(|name|
            name.contains('.') && !name.ends_with(".localhost") && !name.ends_with(".local"))
}

// A normal provider gets an explicit state and callback URI. ATProto uses a
// pushed authorization request; the private callback cookie and Rauthy must
// still validate the returned state and issuer before the flow can finish.
fn destination(
    origin: &str, raw: &str, atproto: bool, challenge: &str,
) -> Res<(url::Url, Option<String>)> {
    if raw.len() > 8192 || raw.contains(['\\', '\r', '\n']) {
        return Err(deny());
    }
    let url = url::Url::parse(raw).map_err(|_| deny())?;
    if !secure(&url) || url.origin().ascii_serialization() == origin {
        return Err(deny());
    }
    let client = one(&url, "client_id")?;
    if atproto {
        if client != format!("{origin}/auth/v1/atproto/client_metadata")
            || one(&url, "request_uri")?.is_empty()
        {
            return Err(deny());
        }
        return Ok((url, None));
    }
    if one(&url, "redirect_uri")? != format!("{origin}{CALLBACK}")
        || one(&url, "response_type")? != "code"
        || (url.query_pairs().any(|(k, _)| k == "code_challenge" || k == "code_challenge_method")
            && (one(&url, "code_challenge")? != challenge || one(&url, "code_challenge_method")? != "S256"))
    {
        return Err(deny());
    }
    let expected = state(&url)?;
    Ok((url, Some(expected)))
}

pub(super) fn capture(l: &Login, ui: &mut Screen, url: &url::Url) -> Res<Option<Response>> {
    let pending = ui.federation.as_mut().filter(|v|
        can_navigate(l) && !v.cancelled && v.returned.is_none() && v.until > now()
    ).ok_or_else(deny)?;
    let actual = state(url)?;
    if url.as_str().len() > 8192 || pending.state.as_deref().is_some_and(|s| !ct_eq_str(s, &actual)) {
        return Err(deny());
    }
    if url.query_pairs().any(|(k, _)| k == "error") {
        if url.query_pairs().any(|(k, _)| k == "code") { return Err(deny()); }
        pending.cancelled = true;
    } else {
        let issuer = if pending.provider.atproto() {
            let issuer = one(url, "iss")?;
            if !secure(&url::Url::parse(&issuer).map_err(|_| deny())?) { return Err(deny()); }
            Some(issuer)
        } else {
            None
        };
        pending.returned = Some(Returned { code: one(url, "code")?, state: actual, issuer });
    }
    // Remove the upstream authorization code from the address bar before
    // rendering anything. GET is never enough to log in or bind an account.
    Ok(Some(Redirect::to(&l.authorize).into_response()))
}

pub(super) fn resume(l: &Login, ui: &Screen) -> Res<Option<Response>> {
    let pending = ui.federation.as_ref().ok_or_else(deny)?;
    let ready = pending.returned.is_some() && pending.until > now();
    Ok(Some(Json(json!({
        "result":"federation","id":pending.id,"name":pending.provider.name,
        "origin":pending.origin,"ready":ready,"manage":ui.manage,
        "link":pending.actor.as_ref().map(|(_, email)|email),
        "preset":ui.preset,"cloudAllowed":ui.cloud_allowed,
        "client":l.product,"visit":visit_details(l),
        "remaining":pending.until.saturating_sub(now())
    })).into_response()))
}

pub(super) async fn run(
    g: &Gateway, l: &Login, h: &HeaderMap, ui: &mut Screen, body: &[u8],
) -> Res<Option<Response>> {
    if !can_navigate(l) {
        return Err(deny());
    }
    let action: Action = serde_json::from_slice(body).map_err(|_| deny())?;
    match action {
        Action::Cancel { id } => {
            if ui.federation.as_ref().is_none_or(|v| v.id != id) { return Err(deny()); }
            ui.federation = None;
            return Ok(answer(StatusCode::OK, "cancelled"));
        }
        Action::Finish { id } => return finish(g, l, h, ui, id).await,
        Action::Begin { provider, handle, pow, consent, manage, preset, cloud_allowed } => {
            if ui.federation.is_some() || ui.terms.is_some() || pow.is_empty() || pow.len() > 4096 {
                return Err(deny());
            }
            ui.reset = None;
            ui.revoke = None;
            ui.passwordless = false;
            let (mut data, enrollment) = login_request(g, l)?;
            let linking = ui.account.is_some();
            if linking && (manage.is_some() || consent.is_some() || preset.is_some() || cloud_allowed.is_some()) {
                return Err(deny());
            }
            let subject = format!("provider:{}", digest(json!([provider, handle, manage]).to_string().as_bytes()));
            ui.factor.attach(&mut data, &subject, consent.as_deref())?;
            set_choices(l, ui, linking || manage == Some(true), preset.as_deref(), cloud_allowed.as_deref(), false)?;
            let (csrf, actor) = if let Some(account) = ui.account.as_mut() {
                let (csrf, actor, email) = security::link_actor(g, l, h, account, None).await?;
                (csrf, Some((actor, email)))
            } else {
                (ui.csrf.clone().ok_or_else(deny)?, None)
            };
            let selected = providers(g, l, h).await?.into_iter()
                .find(|p| p.id == provider).ok_or_else(deny)?;
            if selected.atproto() != handle.is_some()
                || handle.as_ref().is_some_and(|s| s.is_empty() || s.len() > 512 || s.chars().any(char::is_control))
            {
                return Err(deny());
            }
            let verifier = secret();
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            data["provider_id"] = json!(provider);
            data["pkce_challenge"] = json!(challenge);
            data["pow"] = json!(pow);
            if let Some(handle) = handle { data["handle"] = json!(handle); }
            let path = if linking {
                format!("/auth/v1/providers/{provider}/link")
            } else {
                "/auth/v1/providers/login".into()
            };
            if l.expires <= now() { return Err(deny()); }
            let r = send(g, l, Method::POST, &path, h, Some(data), Some(&csrf)).await?;
            if !linking && r.status() == StatusCode::BAD_REQUEST {
                return login_result(g, l, h, ui, r, Some(subject), enrollment).await;
            }
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                return Ok(answer(r.status(), "limited"));
            }
            if r.status() != StatusCode::ACCEPTED || l.expires <= now() {
                return Err(deny());
            }
            let location = r.headers().get(header::LOCATION)
                .and_then(|v| v.to_str().ok()).ok_or_else(deny)?;
            let (target, state) = destination(&g.origin, location, selected.atproto(), &challenge)?;
            let origin = target.origin().ascii_serialization();
            if origin == g.private || g.web_callbacks.values().any(|cb|
                cb.strip_prefix(&origin).is_some_and(|s| s.starts_with('/')))
            {
                return Err(deny());
            }
            let xsrf = String::from_utf8(limited(r, 128).await?).map_err(|_| unavailable())?;
            if xsrf.len() != 32 || !xsrf.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(unavailable());
            }
            let id = uuid::Uuid::new_v4().simple().to_string();
            let result = json!({"result":"depart","id":id,"name":selected.name,"target":target.as_str()});
            ui.federation = Some(Pending {
                id, provider: selected, origin, state, actor, verifier, xsrf,
                returned: None, cancelled: false, until: l.expires,
            });
            Ok(Some(Json(result).into_response()))
        }
    }
}

async fn finish(
    g: &Gateway, l: &Login, h: &HeaderMap, ui: &mut Screen, id: String,
) -> Res<Option<Response>> {
    let pending = ui.federation.take()
        .filter(|p| p.id == id && p.until > now() && !p.cancelled).ok_or_else(deny)?;
    let returned = pending.returned.ok_or_else(deny)?;
    let csrf = match (ui.account.as_mut(), pending.actor.as_ref()) {
        (Some(account), Some((expected, _))) => {
            let (csrf, actual, _) = security::link_actor(g, l, h, account, None).await?;
            if &actual != expected { return Err(deny()); }
            csrf
        }
        (None, None) => ui.csrf.clone().ok_or_else(deny)?,
        _ => return Err(deny()),
    };
    if pending.until <= now() { return Err(deny()); }
    let body = json!({
        "state":returned.state,"code":returned.code,"xsrf_token":pending.xsrf,
        "pkce_verifier":pending.verifier,"iss_atproto":returned.issuer
    });
    let r = send(g, l, Method::POST, CALLBACK, h, Some(body), Some(&csrf)).await?;
    if let Some((expected, _)) = pending.actor {
        if r.status() != StatusCode::NO_CONTENT || l.expires <= now() { return Err(deny()); }
        let account = ui.account.as_mut().ok_or_else(deny)?;
        let (_, actual, _) = security::link_actor(g, l, h, account, Some(&pending.provider.id)).await?;
        if actual != expected { return Err(deny()); }
        return Ok(answer(StatusCode::OK, "linked"));
    }
    // The provider's callback is single-use. Never replay it after a changed
    // consent document or treat an upstream assertion as admin verification.
    login_result(g, l, h, ui, r, None, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_state_and_fixed_callback_survive_the_provider_round_trip() {
        let origin = "https://login.example.test";
        let state = "A".repeat(32);
        let query = format!("?response_type=code&client_id=registered&state={state}&redirect_uri={origin}{CALLBACK}");
        let raw = format!("https://identity.example.test/authorize{query}");
        assert_eq!(destination(origin, &raw, false, "").unwrap().1.unwrap(), state);
        for invalid in [
            format!("{raw}&state={state}"),
            format!("{raw}&code_challenge=other&code_challenge_method=S256"),
            format!("{origin}{query}"),
            raw.replace("login.example", "unrelated.example"),
            raw.replace("https://identity", "http://identity"),
            raw.replace("https://identity", "https://user@identity"),
            format!("{raw}#fragment"),
        ] {
            assert!(destination(origin, &invalid, false, "").is_err());
        }
    }
}
