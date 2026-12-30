//! New-user key enrollment and second-factor recovery use the provider's
//! email binding, reset cookie and private CSRF token, never an RPC user ID.
use super::*;
use serde_json::Value;

pub(super) const PATH: &str = "/auth/v1/hotel/recovery";

pub(super) const MAIL_REVOKE: &str = "/auth/v1/hotel/revoke-mail";

pub(super) struct MailRevoke {
    ticket: String,
    until: u64,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeDecision {
    id: String,
    confirm: bool,
}

fn revoke_link(origin: &str, link: &str) -> Option<(String, std::net::IpAddr)> {
    let raw = link.trim().strip_prefix(origin)?.strip_prefix("/auth/v1/users/")?;
    let (user, rest) = raw.split_once("/revoke/")?;
    let (code, query) = rest.split_once('?')?;
    if !(16..=64).contains(&user.len()) || code.len() != 48
        || !user.bytes().chain(code.bytes()).all(|c| c.is_ascii_alphanumeric())
        || !query.starts_with("ip=") || query.contains(['&', '#', '?'])
    {
        return None;
    }
    let (_, v) = url::form_urlencoded::parse(query.as_bytes()).next()?;
    let ip = v.parse::<std::net::IpAddr>().ok()?;
    Some((format!("/auth/v1/users/{user}/revoke/{code}?ip={ip}"), ip))
}

// The issuer's GET has side effects. Never follow a link while previewing it.
pub(super) fn preview_revoke(
    g: &Gateway, l: &Login, ui: &mut Screen, link: &str,
) -> Option<Response> {
    let (path, ip) = revoke_link(&g.origin, link)?;
    let ticket = uuid::Uuid::new_v4().simple().to_string();
    let until = l.expires.min(now() + 60);
    ui.revoke = Some(MailRevoke { ticket: ticket.clone(), until, path });
    Some(Json(json!({
        "result":"reviewMail","id":ticket,"address":ip,"remaining":until.saturating_sub(now())
    })).into_response())
}

pub(super) async fn decide_revoke(
    g: &Gateway, l: &Login, h: &HeaderMap, ui: &mut Screen, body: &[u8],
) -> Res<Option<Response>> {
    let review = ui.revoke.take().ok_or_else(deny)?;
    let input: RevokeDecision = serde_json::from_slice(body).map_err(|_| deny())?;
    if input.id != review.ticket || review.until <= now() {
        return Err(deny());
    }
    if !input.confirm {
        return Ok(answer(StatusCode::OK, "cancelled"));
    }
    let r = send(g, l, Method::GET, &review.path, h, None, None).await?;
    if r.status() != StatusCode::OK || !r.headers().get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(';').next() == Some("text/html"))
    {
        return Err(unavailable());
    }
    // Rauthy 0.38.3 also returns HTTP 200 with an error page on bad codes.
    // Do not render, parse localized HTML, or report confirmed revocation.
    Ok(answer(StatusCode::OK, "revocationSubmitted"))
}

pub(super) struct Challenge {
    ticket: String,
    until: u64,
    stage: Stage,
}

enum Stage {
    Register(String),
    Verify(String),
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Action {
    Register { name: String },
    Verify {},
    Finish { ticket: String, credential: Value },
}

pub(super) fn email_path(origin: &str, link: &str) -> Option<String> {
    let raw = link.trim().strip_prefix(origin)?.strip_prefix("/auth/v1/users/")?;
    let (user, token) = raw.split_once("/email_confirm/")?;
    if !(16..=64).contains(&user.len()) || token.len() != 64
        || !user.bytes().chain(token.bytes()).all(|b| b.is_ascii_alphanumeric())
    { return None; }
    Some(format!("/auth/v1/users/{user}/email_confirm/{token}"))
}

async fn call(
    g: &Gateway, l: &Login, h: &HeaderMap, reset: &Reset, action: &str, body: Value,
) -> Res<Value> {
    let base = reset.endpoint.strip_suffix("/reset").ok_or_else(deny)?;
    let path = format!("{base}/webauthn/{action}");
    let reply = send(g, l, Method::POST, &path, h, Some(body), Some(&reset.token)).await?;
    if reply.status() == StatusCode::TOO_MANY_REQUESTS {
        return Err(Fault(429, "IDENTITY_LIMITED"));
    }
    if !reply.status().is_success() || l.expires <= now() {
        return Err(deny());
    }
    if action == "register/finish" {
        if reply.status() != StatusCode::CREATED { return Err(deny()); }
        return Ok(Value::Null);
    }
    serde_json::from_slice(&limited(reply, 65536).await?).map_err(|_| unavailable())
}

fn code(answer: &Value) -> Res<String> {
    answer["code"].as_str().filter(|s| !s.is_empty() && s.len() <= 256)
        .map(str::to_owned).ok_or_else(unavailable)
}

pub(super) async fn run(
    g: &Gateway, l: &Login, h: &HeaderMap, body: &[u8], ui: &mut Screen,
) -> Res<Option<Response>> {
    let reset = ui.reset.as_mut().ok_or_else(deny)?;
    let pending = reset.challenge.take();
    reset.mfa = None;
    let action: Action = serde_json::from_slice(body).map_err(|_| deny())?;
    let (options, stage, kind) = match action {
        Action::Register { name } => {
            let name = name.trim();
            if !reset.can_register || name.is_empty() || name.chars().count() > 32
                || name.chars().any(char::is_control)
            { return Err(deny()); }
            let result = call(g, l, h, reset, "register/start", json!({
                "passkey_name":name,"magic_link_id":reset.magic_link_id,"allow_rk":true
            })).await?;
            (result["publicKey"].clone(), Stage::Register(name.into()), "registerKey")
        }
        Action::Verify {} => {
            let result = call(g, l, h, reset, "auth/start", json!({"purpose":"PasswordReset"})).await?;
            (result["rcr"]["publicKey"].clone(), Stage::Verify(code(&result)?), "confirmKey")
        }
        Action::Finish { ticket, credential } => {
            let previous = pending.filter(|p| p.ticket == ticket && p.until > now()).ok_or_else(deny)?;
            if credential["type"] != "public-key" || !credential["response"].is_object() {
                return Err(deny());
            }
            match previous.stage {
                Stage::Register(name) => {
                    call(g,l,h,reset,"register/finish",json!({
                        "passkey_name":name,"magic_link_id":reset.magic_link_id,
                        "allow_rk_hint":true,"data":credential
                    })).await?;
                    ui.reset = None;
                    return Ok(answer(StatusCode::CREATED, "enrolled"));
                }
                Stage::Verify(challenge) => {
                    let result = call(g,l,h,reset,"auth/finish",
                        json!({"code":challenge,"data":credential})).await?;
                    reset.mfa = Some(code(&result)?);
                    return Ok(answer(StatusCode::OK, "confirmed"));
                }
            }
        }
    };
    if !options.is_object() { return Err(unavailable()); }
    let ticket = uuid::Uuid::new_v4().simple().to_string();
    reset.challenge = Some(Challenge {
        ticket: ticket.clone(), until: l.expires.min(now() + 90), stage,
    });
    Ok(Some(Json(json!({"result":kind,"ticket":ticket,"options":options})).into_response()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn revoke_link_has_exact_origin_code_and_single_ip() {
        let origin = "https://login.example.test";
        let prefix = format!("{origin}/auth/v1/users/{}/revoke/{}", "u".repeat(24), "k".repeat(48));
        for ip in ["192.0.2.10", "2001:db8::1", "2001%3Adb8%3A%3A1"] {
            let (path, _) = super::revoke_link(origin, &format!("{prefix}?ip={ip}")).unwrap();
            assert!(path.starts_with("/auth/v1/users/"));
        }
        for suffix in ["", "?ip=bad", "?ip=192.0.2.10&ip=192.0.2.11", "?ip=::1#", "1?ip=::1", "?x=::1"] {
            assert!(super::revoke_link(origin, &format!("{prefix}{suffix}")).is_none());
        }
        assert!(super::revoke_link("https://other.example.test", &format!("{prefix}?ip=::1")).is_none());
    }
    #[test]
    fn confirmation_link_keeps_the_trusted_origin() {
        let origin = "https://identity.example.test";
        let path = format!("/auth/v1/users/{}/email_confirm/{}", "u".repeat(20), "x".repeat(64));
        let clean = format!("{origin}{path}");
        assert_eq!(super::email_path(origin, &clean), Some(path.clone()));
        for link in [format!("{origin}.other{path}"), format!("{clean}?id=2"),format!("{clean}#fragment")] {
            assert!(super::email_path(origin, &link).is_none());
        }
    }
}
