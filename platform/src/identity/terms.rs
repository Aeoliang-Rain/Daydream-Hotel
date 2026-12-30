//! Rauthy returns 206 on both first-factor and MFA completion when the
//! authentication code is still waiting for a terms decision.
use super::*;
use serde_json::Value;

pub(super) const PATH: &str = "/auth/v1/hotel/terms";

pub(super) struct Pending {
    handle: String,
    code: String,
    snapshot: String,
    optional: bool,
    second_factor: bool,
    until: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    id: String,
    accept: Option<bool>,
}

async fn latest(g: &Gateway, l: &Login, h: &HeaderMap) -> Res<Value> {
    let reply = send(g,l,Method::GET,"/auth/v1/tos/latest",h,None,None).await?;
    if reply.status() != StatusCode::OK { return Err(deny()); }
    let data: Value = serde_json::from_slice(&limited(reply, 512 * 1024).await?)
        .map_err(|_|unavailable())?;
    if !data["ts"].is_i64() || !data["is_html"].is_boolean()
        || !data["content"].as_str().is_some_and(|s| !s.is_empty())
    {
        return Err(unavailable());
    }
    Ok(data)
}

pub(super) async fn offer(
    g: &Gateway, l: &Login, h: &HeaderMap, ui: &mut Screen,
    reply: reqwest::Response, second_factor: bool,
) -> Res<Option<Response>> {
    ui.factor = factor::Stage::default();
    ui.terms = None;
    if let Some(csrf) = reply.headers().get("x-csrf-token").or_else(||reply.headers().get("x-csrf")) {
        let mut token = csrf.clone();
        token.set_sensitive(true);
        ui.csrf = Some(token);
    }
    let payload: Value = serde_json::from_slice(&limited(reply,8192).await?)
        .map_err(|_|unavailable())?;
    let code = payload["tos_await_code"].as_str()
        .filter(|s| !s.is_empty() && s.len() <= 512).ok_or_else(deny)?;
    let terms = latest(g,l,h).await?;
    let optional = payload["force_accept"] != true &&
        terms["opt_until"].as_u64().is_some_and(|ts| ts > now());
    let id = uuid::Uuid::new_v4().simple().to_string();
    let until = l.expires.min(now() + 120);
    ui.terms = Some(Pending {
        handle: id.clone(), code:code.into(), snapshot:digest(terms.to_string().as_bytes()),
        optional, second_factor, until,
    });
    Ok(Some(Json(json!({
        "result":"terms","id":id,"optional":optional,"remaining":until.saturating_sub(now()),
        "content":terms["content"],"html":terms["is_html"],"version":terms["ts"]
    })).into_response()))
}

pub(super) async fn decide(
    g: &Gateway,l: &Login,h: &HeaderMap,ui: &mut Screen,body: &[u8]
) -> Res<Option<Response>> {
    let grant = ui.terms.take().ok_or_else(deny)?;
    let decision:Decision = serde_json::from_slice(body).map_err(|_|deny())?;
    if decision.id != grant.handle || grant.until <= now() { return Err(deny()); }
    let Some(accepted) = decision.accept else {
        return Ok(answer(StatusCode::OK,"cancelled"));
    };
    let terms = latest(g,l,h).await?;
    if grant.snapshot != digest(terms.to_string().as_bytes()) || grant.until <= now()
        || (!accepted && (!grant.optional || terms["opt_until"].as_u64().is_none_or(|v| v <= now())))
    {
        return Err(Fault(409,"FACTOR_EXPIRED"));
    }
    let path = if accepted { "/auth/v1/tos/accept" } else { "/auth/v1/tos/deny" };
    let value = json!({"tos_ts":terms["ts"],"accept_code":grant.code});
    let reply = send(g,l,Method::POST,path,h,Some(value),Some(ui.csrf.as_ref().ok_or_else(deny)?)).await?;
    if reply.status() == StatusCode::RESET_CONTENT {
        return Ok(update_required(ui));
    }
    if reply.status() != StatusCode::ACCEPTED { return Err(deny()); }
    let dest = reply.headers().get(header::LOCATION).and_then(|v|v.to_str().ok()).ok_or_else(deny)?;
    factor::complete(l,g,ui,dest,grant.second_factor)
}
