//! Private authentication origin. Nothing on this origin is served to the
//! business application. Session identifiers and CSRF values stay in Rust.
use super::*;
#[path = "factor.rs"]
mod factor;
#[path = "federation.rs"]
mod federation;
#[path = "registration.rs"]
mod registration;
#[path = "recovery.rs"]
mod recovery;
#[path = "terms.rs"]
mod terms;
#[path = "security.rs"]
mod security;
pub(super) const ROOT: &str = "/auth/v1/hotel/";
const POW: &str = "/auth/v1/pow";
const REGISTRATION: &str = "/auth/v1/hotel/registration";
const RESET: &str = "/auth/v1/hotel/reset";
const CONFIRM: &str = "/auth/v1/hotel/confirm";
const SET_PASSWORD: &str = "/auth/v1/hotel/password";
pub(super) fn action(path: &str) -> bool {
    matches!(
        path,
        REGISTRATION | RESET | CONFIRM | SET_PASSWORD | recovery::PATH | recovery::MAIL_REVOKE
            | terms::PATH | factor::FACTOR | security::PATH | federation::PATH | federation::CALLBACK
    )
}
const SESSION: &str = "/auth/v1/oidc/session";
const POLICY: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
const WORKER_POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'none'";
#[derive(Default)]
pub(super) struct Screen {
    preset: String,
    cloud_allowed: std::collections::BTreeSet<String>,
    factor: factor::Stage,
    closed: bool,
    manage: bool,
    passwordless: bool,
    account: Option<security::Account>,
    reset: Option<Reset>,
    revoke: Option<recovery::MailRevoke>,
    federation: Option<federation::Pending>,
    terms: Option<terms::Pending>,
    csrf: Option<HeaderValue>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    link: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    password: SecretText,
}

// Deserialization and subsequent validation can fail at any field. Avoid
// deriving Debug or Clone, and wipe the owned input even on an early return.
#[derive(Deserialize, PartialEq)]
#[serde(transparent)]
struct SecretText(String);
impl std::ops::Deref for SecretText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl Drop for SecretText {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}
impl SecretText {
    fn into_field(mut self) -> serde_json::Value {
        // Move the allocation directly into the protected upstream encoder.
        serde_json::Value::String(std::mem::take(&mut self.0))
    }
}
struct Reset {
    endpoint: String,
    magic_link_id: String,
    can_register: bool,
    challenge: Option<recovery::Challenge>,
    mfa: Option<String>,
    token: HeaderValue,
}
#[derive(Deserialize)]
struct ResetInfo {
    csrf_token: String,
    password_policy: PasswordPolicy,
}
#[derive(Deserialize, serde::Serialize)]
struct PasswordPolicy {
    length_min: u16,
    length_max: u16,
    include_lower_case: Option<u16>,
    include_upper_case: Option<u16>,
    include_digits: Option<u16>,
    include_special: Option<u16>,
    not_recently_used: Option<u16>,
}
#[derive(Deserialize)]
struct Session {
    csrf_token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    email: String,
    password: Option<SecretText>,
    passwordless: Option<bool>,
    pow: String,
    consent: Option<String>,
    manage: Option<bool>,
    #[serde(rename = "cloudPrivacy")]
    cloud: Option<bool>,
    preset: Option<String>,
    #[serde(rename = "cloudAllowed")]
    cloud_allowed: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LetterRequest {
    email: String,
    pow: String,
    given_name: Option<String>,
    family_name: Option<String>,
    preferred_username: Option<String>,
    extra: Option<HashMap<String, String>>,
}

fn asset(name: &str) -> Option<(&'static str, &'static [u8])> {
    const JS: &str = "text/javascript; charset=utf-8";
    Some(match name {
        "day.svg" => (
            "image/svg+xml",
            include_bytes!("../../../apps/web/v2/art/day.svg"),
        ),
        "night.svg" => (
            "image/svg+xml",
            include_bytes!("../../../apps/web/v2/art/night.svg"),
        ),
        "access.js" => (JS, include_bytes!("../../identity/access.js")),
        "catalog.js" => (JS, include_bytes!("../../identity/catalog.js")),
        "connections.js" => (JS, include_bytes!("../../identity/connections.js")),
        "access.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../../identity/access.css"),
        ),
        "cloud.svg" => (
            "image/svg+xml",
            include_bytes!("../../../apps/web/v2/art/icon.svg"),
        ),
        "hotel.woff2" => ("font/woff2", include_bytes!("../../identity/hotel.woff2")),
        "proof.js" => (JS, include_bytes!("../../identity/proof.js")),
        "spow-wasm_bg.js" => (JS, include_bytes!("../../identity/spow/spow-wasm_bg.js")),
        "spow-wasm_bg.wasm" => (
            "application/wasm",
            include_bytes!("../../identity/spow/spow-wasm_bg.wasm"),
        ),
        _ => return None,
    })
}
pub(super) fn asset_path(path: &str) -> bool {
    path.strip_prefix(ROOT).and_then(asset).is_some()
}
fn serve_asset(ty: &'static str, bytes: &'static [u8], worker: bool) -> Res<Option<Response>> {
    Ok(Some(
        Response::builder()
            .header(header::CONTENT_TYPE, ty)
            .header(
                header::CONTENT_SECURITY_POLICY,
                if worker { WORKER_POLICY } else { POLICY },
            )
            .header("cross-origin-resource-policy", "same-origin")
            .header(
                "permissions-policy",
                "camera=(), microphone=(), geolocation=(), display-capture=()",
            )
            .body(Body::from(bytes))
            .map_err(|_| deny())?,
    ))
}
fn unavailable() -> Fault {
    Fault(502, "IDENTITY_SCREEN_UNAVAILABLE")
}
async fn send(
    g: &Gateway,
    l: &Login,
    method: Method,
    path: &str,
    h: &HeaderMap,
    data: Option<serde_json::Value>,
    csrf: Option<&HeaderValue>,
) -> Res<reqwest::Response> {
    let url = url::Url::parse(&format!("{}{path}", g.origin)).map_err(|_| deny())?;
    // Some HTTP/1.0 reverse proxies need explicit framing on empty POSTs.
    let empty_post = method == Method::POST && data.is_none();
    let mut req = g
        .http
        .request(method, format!("{}{path}", g.private))
        .header("host", &g.origin[8..])
        .header("x-forwarded-proto", "https")
        .header("origin", &g.origin);
    for k in ["user-agent", "accept-language"] {
        if let Some(v) = h.get(k) {
            req = req.header(k, v);
        }
    }
    if let Some(v) = l.jar.cookies(&url) {
        req = req.header(header::COOKIE, v);
    }
    if path == "/auth/v1/tos/latest" || path.starts_with("/auth/v1/users/") && path.contains("/reset/") {
        req = req.header(header::ACCEPT, "application/json");
    }
    if let Some(v) = csrf {
        req = req.header(
            if path.ends_with("/reset")
                || (path.starts_with("/auth/v1/users/") && path.contains("/webauthn/") &&
                    (path.contains("/webauthn/auth/") || data.as_ref().is_some_and(|d| d["magic_link_id"].is_string())))
            {
                "x-pwd-csrf-token"
            } else {
                "x-csrf-token"
            },
            v,
        );
    }
    if empty_post {
        req = req.header(header::CONTENT_LENGTH, "0");
    }
    if let Some(v) = data {
        req = req
            .header(header::CONTENT_TYPE, "application/json")
            .body(access::encode_json(v)?);
    }
    let r = req.send().await?;
    l.jar
        .set_cookies(&mut r.headers().get_all(header::SET_COOKIE).iter(), &url);
    Ok(r)
}
async fn limited(mut r: reqwest::Response, max: usize) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        if chunk.len() > max - out.len() {
            return Err(unavailable());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
fn answer(code: StatusCode, kind: &str) -> Option<Response> {
    Some((code, Json(json!({"result":kind}))).into_response())
}
fn callback(authorize: &url::Url, expected: &str, dest: &str) -> Res<()> {
    let target = url::Url::parse(dest).map_err(|_| deny())?;
    if target.fragment().is_some() || target.as_str().split('?').next() != Some(expected)
        || target.query_pairs().any(|(k, _)| k == "error")
    {
        return Err(deny());
    }
    let params: Vec<_> = target.query_pairs().collect();
    for name in ["code", "state"] {
        let values: Vec<_> = params.iter().filter(|(k, _)| k == name).collect();
        if values.len() != 1 || values[0].1.is_empty() {
            return Err(deny());
        }
        if name == "state"
            && !authorize
                .query_pairs()
                .any(|(k, v)| k == "state" && ct_eq_str(&v, &values[0].1))
        {
            return Err(deny());
        }
    }
    Ok(())
}
// Reconstruct the private path from the two opaque identifiers only. Never
// forward a supplied host, query, arbitrary path or post-reset redirect.
fn recovery_link(origin: &str, link: &str) -> Res<(String, String)> {
    let suffix = link
        .trim()
        .strip_prefix(origin)
        .and_then(|v| v.strip_prefix("/auth/v1/users/"))
        .ok_or_else(deny)?;
    let (path, tag) = suffix.split_once('?').unwrap_or((suffix, ""));
    if !matches!(
        tag,
        "" | "type=new_user" | "type=password_reset" | "type=reset" | "type=password"
    ) {
        return Err(deny());
    }
    let (user, id) = path.split_once("/reset/").ok_or_else(deny)?;
    if !(16..=64).contains(&user.len())
        || id.len() != 64
        || !user
            .bytes()
            .chain(id.bytes())
            .all(|v| v.is_ascii_alphanumeric())
    {
        return Err(deny());
    }
    Ok((format!("/auth/v1/users/{user}/reset"), id.to_string()))
}
async fn verify_link(
    g: &Gateway,
    l: &Login,
    h: &HeaderMap,
    body: &[u8],
    ui: &mut Screen,
) -> Res<Option<Response>> {
    ui.reset = None;
    let confirmation: Confirmation = serde_json::from_slice(body).map_err(|_| deny())?;
    if let Some(review) = recovery::preview_revoke(g, l, ui, &confirmation.link) {
        return Ok(Some(review));
    }
    if let Some(path) = recovery::email_path(&g.origin, &confirmation.link) {
        let r = send(g, l, Method::GET, &path, h, None, None).await?;
        if r.status() == StatusCode::OK {
            // The upstream endpoint serves HTML only. Do not embed or run it.
            return Ok(answer(StatusCode::OK, "emailVerified"));
        }
        return Ok(answer(StatusCode::BAD_REQUEST, "invalid"));
    }
    let (endpoint, magic_link_id) = recovery_link(&g.origin, &confirmation.link)?;
    let can_register = confirmation.link.trim().split_once('?')
        .is_none_or(|(_,q)| q == "type=new_user");
    let r = send(
        g,
        l,
        Method::GET,
        &format!("{endpoint}/{magic_link_id}"),
        h,
        None,
        None,
    )
    .await?;
    if r.status() == StatusCode::TOO_MANY_REQUESTS {
        return Ok(answer(r.status(), "limited"));
    }
    if r.status() != StatusCode::OK {
        return Ok(answer(StatusCode::BAD_REQUEST, "invalid"));
    }
    let info: ResetInfo =
        serde_json::from_slice(&limited(r, 16384).await?).map_err(|_| unavailable())?;
    let mut token = HeaderValue::from_str(&info.csrf_token).map_err(|_| unavailable())?;
    if token.is_empty() {
        return Err(unavailable());
    }
    token.set_sensitive(true);
    ui.reset = Some(Reset {
        endpoint,
        magic_link_id,
        can_register,
        challenge: None,
        mfa: None,
        token,
    });
    Ok(Some(
        Json(json!({"result":"verified","policy":info.password_policy,"canRegister":can_register})).into_response(),
    ))
}
async fn change_password(
    g: &Gateway,
    l: &Login,
    h: &HeaderMap,
    body: &[u8],
    ui: &mut Screen,
) -> Res<Option<Response>> {
    let input: Password = serde_json::from_slice(body).map_err(|_| deny())?;
    if input.password.is_empty() || input.password.chars().count() > 1024 {
        return Err(deny());
    }
    let value = ui.reset.as_mut().ok_or_else(deny)?;
    value.challenge = None;
    let mut request = json!({"magic_link_id":value.magic_link_id});
    request["password"] = input.password.into_field();
    if let Some(proof) = value.mfa.take() {
        request["mfa_code"] = json!(proof);
    }
    let r = send(
        g,
        l,
        Method::PUT,
        &value.endpoint,
        h,
        Some(request),
        Some(&value.token),
    )
    .await?;
    match r.status() {
        StatusCode::ACCEPTED => {
            ui.reset = None;
            Ok(answer(StatusCode::ACCEPTED, "changed"))
        }
        StatusCode::BAD_REQUEST => Ok(answer(StatusCode::BAD_REQUEST, "policy")),
        StatusCode::TOO_MANY_REQUESTS => Ok(answer(StatusCode::TOO_MANY_REQUESTS, "limited")),
        _ => {
            ui.reset = None;
            Ok(answer(StatusCode::FORBIDDEN, "invalid"))
        }
    }
}
fn update_required(ui: &mut Screen) -> Option<Response> {
    // The provider authenticated this identity but withheld the code.
    // Allow the user to supply the missing profile. Start a new login
    // afterwards. Never grant admin access or synthesize a callback here.
    ui.csrf = None;
    ui.factor = factor::Stage::default();
    ui.account = Some(security::Account::new(false));
    answer(StatusCode::OK, "profileUpdate")
}

#[cfg(test)]
pub(super) fn test_complete(l: &Login, g: &Gateway, ui: &mut Screen, dest: &str) -> Res<Response> {
    factor::complete(l, g, ui, dest, false)?.ok_or_else(deny)
}

fn visit_details(l: &Login) -> Option<serde_json::Value> {
    l.request.as_ref().map(|(instance, product, _)| json!({
        "hotel":instance, "client":product,
        "tool":l.tool.as_ref().map(|t| json!({"pair":t.pair,"name":t.name})),
    }))
}

pub(super) async fn handle(
    g: &Gateway,
    l: &Login,
    method: &Method,
    url: &url::Url,
    h: &HeaderMap,
    body: &[u8],
) -> Res<Option<Response>> {
    let path = url.path();
    if let Some((ty, bytes)) = path.strip_prefix(ROOT).and_then(asset) {
        if method != Method::GET || url.query().is_some() {
            return Err(deny());
        }
        return serve_asset(ty, bytes, path.ends_with("/proof.js"));
    }
    let mut ui = l.screen.lock().await;
    if l.expires <= now() {
        return Err(deny());
    }
    if ui.closed {
        return Err(deny());
    }
    if path == federation::CALLBACK {
        if method != Method::GET || !body.is_empty() {
            return Err(deny());
        }
        return federation::capture(l, &mut ui, url);
    }
    if path == federation::PATH {
        check(h, "x-hotel-identity", "1")?;
        if url.query().is_some() || body.len() > 16384 {
            return Err(deny());
        }
        if method == Method::GET && body.is_empty() {
            return federation::list(g, l, h, &ui).await;
        }
        if method != Method::POST {
            return Err(deny());
        }
        check(h, "content-type", "application/json")?;
        return federation::run(g, l, h, &mut ui, body).await;
    }
    if ui.federation.is_some() {
        if path == REGISTRATION && method == Method::GET && url.query().is_none() {
            check(h, "x-hotel-identity", "1")?;
            return federation::resume(l, &ui);
        }
        if path != AUTH || method != Method::GET {
            return Err(deny());
        }
    }
    if let Some(account) = ui.account.as_mut() {
        if path == POW && method == Method::POST && url.query().is_none() && body.is_empty() {
            check(h, "x-hotel-identity", "1")?;
            let token = security::proof_token(g, l, h, account).await?;
            return challenge(g, l, h, &token).await;
        }
        if path == security::PATH
            && method == Method::POST
            && url.query().is_none()
            && body.len() <= 1024 * 1024
        {
            check(h, "x-hotel-identity", "1")?;
            check(h, "content-type", "application/json")?;
            return security::run(g, l, h, &mut ui, body).await;
        }
        if path == AUTH && method == Method::GET {
            return serve_asset(
                "text/html; charset=utf-8",
                include_bytes!("../../identity/access.html"),
                false,
            );
        }
        if path == REGISTRATION && method == Method::GET && url.query().is_none() {
            check(h, "x-hotel-identity", "1")?;
            return Ok(answer(StatusCode::OK, "account"));
        }
        return Err(deny());
    }
    if path == security::PATH {
        return Err(deny());
    }
    if path == AUTH && method == Method::GET {
        if ui.csrf.is_none() {
            // Use the provider's documented anonymous session endpoint. The full
            // authorization GET still runs, including the redirect and client checks.
            let created = send(g, l, Method::POST, SESSION, h, None, None).await?;
            if created.status() != StatusCode::CREATED {
                return Err(unavailable());
            }
            let info: Session = serde_json::from_slice(&limited(created, 8192).await?)
                .map_err(|_| unavailable())?;
            if info.csrf_token.is_empty() {
                return Err(unavailable());
            }
            let mut token = HeaderValue::from_str(&info.csrf_token).map_err(|_| unavailable())?;
            token.set_sensitive(true);
            let auth = send(
                g,
                l,
                Method::GET,
                &l.authorize[g.origin.len()..],
                h,
                None,
                None,
            )
            .await?;
            if auth.status() != StatusCode::OK {
                return Err(unavailable());
            }
            limited(auth, 1024 * 1024).await?;
            ui.csrf = Some(token);
        }
        return serve_asset(
            "text/html; charset=utf-8",
            include_bytes!("../../identity/access.html"),
            false,
        );
    }
    if path == REGISTRATION && method == Method::GET && url.query().is_none() {
        check(h, "x-hotel-identity", "1")?;
        let details = visit_details(l);
        let r = send(g, l, Method::GET, "/auth/v1/users/register", h, None, None).await?;
        if r.status() != StatusCode::OK {
            return Ok(Some(
                Json(json!({"result":"closed","visit":details})).into_response(),
            ));
        }
        let fields = registration::policy(g, l, h).await?;
        return Ok(Some(
            Json(json!({"result":"open","fields":fields,"visit":details})).into_response(),
        ));
    }
    if method != Method::POST || url.query().is_some() || body.len() > 16384 || l.expires <= now() {
        return Err(deny());
    }
    check(h, "x-hotel-identity", "1")?;
    if path == recovery::MAIL_REVOKE {
        check(h, "content-type", "application/json")?;
        return recovery::decide_revoke(g, l, h, &mut ui, body).await;
    }
    ui.revoke = None;
    if path == terms::PATH {
        check(h, "content-type", "application/json")?;
        return terms::decide(g, l, h, &mut ui, body).await;
    }
    ui.terms = None;
    if ui.csrf.is_none() {
        return Err(deny());
    }
    if path == factor::FACTOR {
        check(h, "content-type", "application/json")?;
        return factor::run(g, l, h, &mut ui, body).await;
    }
    if path == recovery::PATH {
        check(h, "content-type", "application/json")?;
        ui.factor = factor::Stage::default();
        return recovery::run(g, l, h, body, &mut ui).await;
    }
    if matches!(path, CONFIRM | SET_PASSWORD) {
        ui.factor = factor::Stage::default();
        check(h, "content-type", "application/json")?;
        return if path == CONFIRM {
            verify_link(g, l, h, body, &mut ui).await
        } else {
            change_password(g, l, h, body, &mut ui).await
        };
    }
    ui.reset = None;
    let token = ui.csrf.clone().ok_or_else(deny)?;
    if path == POW {
        if !body.is_empty() {
            return Err(deny());
        }
        return challenge(g, l, h, &token).await;
    }
    if matches!(path, REGISTRATION | RESET) {
        check(h, "content-type", "application/json")?;
        let v: LetterRequest = serde_json::from_slice(body).map_err(|_| deny())?;
        if v.email.len() > 320 || v.email.is_empty() || v.pow.is_empty() || v.pow.len() > 4096 {
            return Err(deny());
        }
        let mut request = json!({"email":v.email,"pow":v.pow});
        let endpoint = if path == REGISTRATION {
            let status = send(g, l, Method::GET, "/auth/v1/users/register", h, None, None)
                .await?
                .status();
            if status != StatusCode::OK {
                return Ok(answer(StatusCode::FORBIDDEN, "closed"));
            }
            let fields = registration::policy(g, l, h).await?;
            if let Err(e) = registration::apply(&fields, &mut request, v) {
                return if e.0 == 400 {
                    Ok(answer(StatusCode::BAD_REQUEST, "requirements"))
                } else {
                    Err(e)
                };
            }
            "/auth/v1/users/register"
        } else {
            if v.given_name.is_some()
                || v.family_name.is_some()
                || v.preferred_username.is_some()
                || v.extra.is_some()
            {
                return Err(deny());
            }
            "/auth/v1/users/request_reset"
        };
        let r = send(g, l, Method::POST, endpoint, h, Some(request), Some(&token)).await?;
        return Ok(match r.status() {
            StatusCode::TOO_MANY_REQUESTS => answer(StatusCode::TOO_MANY_REQUESTS, "limited"),
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND if path == REGISTRATION => {
                answer(StatusCode::FORBIDDEN, "closed")
            }
            code if code.is_success()
                || matches!(code, StatusCode::CONFLICT | StatusCode::NOT_FOUND) =>
            {
                answer(StatusCode::ACCEPTED, "letter")
            }
            StatusCode::BAD_REQUEST => answer(StatusCode::BAD_REQUEST, "requirements"),
            _ => return Err(unavailable()),
        });
    }
    if path != AUTH {
        return Err(deny());
    }
    check(h, "content-type", "application/json")?;
    let input: Credentials = serde_json::from_slice(body).map_err(|_| deny())?;
    let passwordless = input.passwordless.unwrap_or(false);
    if input.email.len() > 320
        || input.email.is_empty()
        || match input.password.as_deref() {
            Some(s) => passwordless || s.is_empty() || s.chars().count() > 1024,
            None => !passwordless,
        }
        || input.pow.is_empty()
        || input.pow.len() > 4096
    {
        return Err(deny());
    }
    let (mut payload, enrollment) = login_request(g, l)?;
    payload["email"] = json!(input.email);
    payload["pow"] = json!(input.pow);
    let subject = format!("email:{}", input.email);
    ui.factor.attach(&mut payload, &subject, input.consent.as_deref())?;
    set_choices(l, &mut ui, input.manage.unwrap_or(false), input.preset.as_deref(),
        input.cloud_allowed.as_deref(), input.cloud == Some(true))?;
    ui.passwordless = passwordless;
    if let Some(password) = input.password {
        payload["password"] = password.into_field();
    }
    let r = send(g, l, Method::POST, AUTH, h, Some(payload), Some(&token)).await?;
    login_result(g, l, h, &mut ui, r, Some(subject), enrollment).await
}

async fn challenge(
    g: &Gateway, l: &Login, h: &HeaderMap, token: &HeaderValue,
) -> Res<Option<Response>> {
    let r = send(g, l, Method::POST, POW, h, None, Some(token)).await?;
    if r.status() == StatusCode::TOO_MANY_REQUESTS {
        return Ok(answer(r.status(), "limited"));
    }
    if !r.status().is_success() {
        return Err(unavailable());
    }
    let data = limited(r, 4096).await?;
    Ok(Some(
        ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], data).into_response(),
    ))
}

fn login_request(g: &Gateway, l: &Login) -> Res<(serde_json::Value, bool)> {
    let original = allowed_url(g, &l.authorize)?;
    let enrollment = original.query_pairs().any(|(k,v)| k == "scope" && v == "openid email");
    let scopes: &[&str] = if enrollment { &["openid","email"] } else { &["openid"] };
    let mut payload = json!({"scopes":scopes});
    for (k, v) in original.query_pairs() {
        match k.as_ref() {
            "state"
            | "nonce"
            | "code_challenge"
            | "code_challenge_method"
            | "client_id"
            | "redirect_uri" => payload[k.as_ref()] = json!(v),
            "scope" if v == "openid" || v == "openid email" => (),
            "response_type" if v == "code" => (),
            _ => return Err(deny()),
        }
    }
    Ok((payload, enrollment))
}

fn set_choices(
    l: &Login, ui: &mut Screen, manage: bool,
    preset: Option<&str>, allowed: Option<&[String]>, privacy: bool,
) -> Res<()> {
    ui.manage = manage;
    ui.cloud_allowed.clear();
    ui.preset = "personal".to_owned();
    if !ui.manage && let Some((_, product, _)) = l.request.as_ref() {
        let preset = preset.unwrap_or("personal");
        if !visit::valid_preset(preset) {
            return Err(deny());
        }
        ui.preset = preset.to_owned();
        if let Some(items) = allowed {
            ui.cloud_allowed = visit::validate_cloud_allowed(product, items).map_err(|_| deny())?;
        }
        if privacy {
            ui.cloud_allowed.insert("cloudPrivacyRead".to_owned());
        }
    }
    Ok(())
}

async fn login_result(
    g: &Gateway, l: &Login, h: &HeaderMap, ui: &mut Screen,
    r: reqwest::Response, subject: Option<String>, enrollment: bool,
) -> Res<Option<Response>> {
    let passwordless = ui.passwordless;
    let status = r.status();
    if l.expires <= now() {
        return Err(deny());
    }
    match status {
        StatusCode::ACCEPTED if passwordless => Err(deny()),
        StatusCode::ACCEPTED => {
            let dest = r
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(deny)?;
            factor::complete(l, g, ui, dest, false)
        }
        StatusCode::OK => {
            if let Some(value) = r.headers().get("x-csrf-token") {
                let mut token = value.clone();
                if token.is_empty() { return Err(unavailable()); }
                token.set_sensitive(true);
                ui.csrf = Some(token);
            }
            let data = limited(r, 65536).await?;
            if let Ok(v) = serde_json::from_slice(&data) {
                ui.factor.offer(&v, passwordless)
            } else {
                Ok(answer(StatusCode::CONFLICT, "unsupported"))
            }
        }
        StatusCode::TOO_MANY_REQUESTS => Ok(answer(status, "limited")),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Ok(answer(status, "rejected")),
        StatusCode::BAD_REQUEST => {
            let data = limited(r, 65536).await?;
            let parsed = serde_json::from_slice::<serde_json::Value>(&data).unwrap_or_default();
            if matches!(
                parsed["error"].as_str(),
                Some("ConsentRequired" | "consent_required")
            ) {
                ui.factor.consent(&parsed, subject.ok_or_else(deny)?, enrollment)
            } else {
                Ok(answer(StatusCode::BAD_REQUEST, "rejected"))
            }
        }
        StatusCode::PARTIAL_CONTENT if !passwordless => terms::offer(g, l, h, ui, r, false).await,
        StatusCode::RESET_CONTENT if !passwordless => Ok(update_required(ui)),
        StatusCode::RESET_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_ACCEPTABLE => {
            Ok(answer(StatusCode::CONFLICT, "unsupported"))
        }
        _ => Err(unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_input_moves_to_the_wire_without_a_second_string() {
        let input: Password = serde_json::from_str(r#"{"password":"one\u0020value"}"#).unwrap();
        let storage = input.password.as_ptr();
        let field = input.password.into_field();
        assert_eq!(field.as_str().unwrap().as_ptr(), storage);
        let mut body = json!({});
        body["password"] = field;
        let encoded = access::encode_json(body).unwrap();
        assert!(encoded.as_ref() == br#"{"password":"one value"}"#);
        assert!(serde_json::from_str::<Password>(r#"{"password":"test","extra":true}"#).is_err());
        assert!(serde_json::from_str::<Password>(r#"{"password":false}"#).is_err());
    }

    #[test]
    fn confirmation_requires_exact_origin_user_and_one_time_link() {
        let origin = "https://auth.example.test:16090";
        let path = format!("/auth/v1/users/{}/reset/{}", "u".repeat(24), "a".repeat(64));
        assert!(recovery_link(origin, &format!("{origin}{path}?type=new_user")).is_ok());
        for url in [
            format!("https://auth.example.test{path}"),
            format!("{origin}.evil{path}"),
            format!("{origin}{path}?type=new_user&redirect_uri=https://example.org"),
            format!("{origin}{path}#x"),
            format!("{origin}{path}%2f"),
            format!("{origin}{path}/.."),
            format!("{origin}{path}x"),
        ] {
            assert!(recovery_link(origin, &url).is_err());
        }
    }
    #[test]
    fn return_requires_exact_destination_and_unique_state() {
        let original = url::Url::parse("https://id.example/authorize?state=test").unwrap();
        let cb = "https://app.example/client/callback";
        assert!(callback(&original, cb, &format!("{cb}?state=test&code=x")).is_ok());
        for suffix in [
            "?state=other&code=x",
            "?code=x",
            "?code=x&state=test&code=y",
            "?state=test&code=ok&error=denied",
            "?state=test&code=x#frag",
            "/x?state=test&code=x",
            "?code=&state=test",
            "?code=x&state=test&state=test",
        ] {
            assert!(callback(&original, cb, &format!("{cb}{suffix}")).is_err());
        }
        assert!(!asset_path("/auth/v1/hotel/../access.js"));
    }
}
