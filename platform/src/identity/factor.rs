//! Keep upstream MFA handles, consent hashes and user identifiers in the
//! per-login Rust session. The isolated page gets only opaque local choices.
use super::*;
use serde_json::Value;
pub(super) const FACTOR: &str = "/auth/v1/hotel/factor";
#[derive(Default)]
pub(super) struct Stage {
    choices: Vec<Choice>,
    active: Option<Attempt>,
    consent: Option<Grant>,
}
struct Choice {
    id: String,
    purpose: String,
    otp: Option<String>,
}
struct Attempt {
    id: String,
    code: String,
    expires: u64,
    otp: bool,
    next_send: u64,
}
struct Grant {
    id: String,
    hash: String,
    scopes: Vec<String>,
    email: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    action: String,
    id: String,
    otp: Option<String>,
    assertion: Option<Value>,
}
fn text<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .ok_or_else(unavailable)
}
fn stale() -> Fault {
    Fault(409, "FACTOR_EXPIRED")
}
fn result(data: Value) -> Option<Response> {
    Some(Json(data).into_response())
}
fn short() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
// Check the presence and verification flags on the exact assertion sent to
// Rauthy. Signature, challenge, origin and RP validation stay with Rauthy.
// https://www.w3.org/TR/webauthn-2/#sctn-authenticator-data
pub(super) fn verified_assertion(v: &Value) -> bool {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    v["response"]["authenticatorData"]
        .as_str()
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .is_some_and(|data| data.len() >= 37 && data[32] & 0x05 == 0x05)
}
impl Stage {
    pub(super) fn attach(&mut self, body: &mut Value, email: &str, id: Option<&str>) -> Res<()> {
        let old = std::mem::take(self);
        if let Some(id) = id {
            let grant = old
                .consent
                .filter(|g| g.id == id && g.email == email)
                .ok_or_else(stale)?;
            body["consent"] = json!({"accepted_scopes":grant.scopes,"content_hash":grant.hash});
        }
        Ok(())
    }
    pub(super) fn consent(&mut self, v: &Value, email: String, enrollment: bool) -> Res<Option<Response>> {
        let raw = v["message"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or(Value::Null);
        let Some(scope) = raw["scopes"]
            .as_array()
            .filter(|l| l.len() == if enrollment { 2 } else { 1 }
                && (!enrollment || l.iter().any(|s| s["name"] == "email")))
            .and_then(|l| l.iter().find(|s| s["name"] == "openid"))
        else {
            return Ok(answer(StatusCode::CONFLICT, "unsupported"));
        };
        if raw["source"] != "local"
            || raw["default_scopes"]
                .as_array()
                .is_none_or(|scopes| scopes.iter().any(|s| s != "openid" && !(enrollment && s == "email")))
        {
            return Ok(answer(StatusCode::CONFLICT, "unsupported"));
        }
        let scopes = raw["scopes"].as_array().ok_or_else(deny)?.iter().map(|v| {
            json!({"name":v["name"].as_str(),"description":v["description"].as_str(),"warning":v["warning"]==true})
        }).collect::<Vec<_>>();
        let hash = text(&raw, "content_hash")?;
        let id = short();
        self.consent = Some(Grant {
            id: id.clone(),
            hash: hash.into(),
            scopes: if enrollment { vec!["openid".into(), "email".into()] } else { vec!["openid".into()] },
            email,
        });
        Ok(result(
            json!({"result":"consent","id":id,"scopes":scopes,"intro":raw["intro"].as_str(),"name":raw["name"].as_str(),"terms":raw["terms_url"].as_str(),"warning":scope["warning"]==true,"description":scope["description"].as_str()}),
        ))
    }
    pub(super) fn offer(&mut self, v: &Value, passwordless: bool) -> Res<Option<Response>> {
        let Some(list) = v.as_array().filter(|l| !l.is_empty() && l.len() <= 12) else {
            return Ok(answer(StatusCode::CONFLICT, "unsupported"));
        };
        let mut options = vec![];
        let mut choices = vec![];
        let purpose = text(&list[0], "code")?;
        let subject = list[0].get("user_id");
        for row in list {
            if text(row, "code")? != purpose || row.get("user_id") != subject {
                return Err(unavailable());
            }
            if let Some(methods) = row["active_otps"].as_array() {
                if passwordless {
                    continue;
                }
                for m in methods.iter().take(12) {
                    if !text(m, "otp_kind")?.eq_ignore_ascii_case("email") {
                        continue;
                    }
                    let id = short();
                    options.push(json!({"kind":"email","id":id}));
                    choices.push(Choice {
                        id,
                        purpose: purpose.into(),
                        otp: Some(text(m, "otp_id")?.into()),
                    });
                }
            } else if row["exp"].as_i64().is_some() {
                let id = short();
                options.push(json!({"kind":"passkey","id":id}));
                choices.push(Choice {
                    id,
                    purpose: purpose.into(),
                    otp: None,
                });
            }
        }
        if choices.is_empty() {
            return Ok(answer(StatusCode::CONFLICT, "unsupported"));
        }
        self.choices = choices;
        Ok(result(json!({"result":"choices","options":options})))
    }
}
pub(super) fn complete(
    l: &Login,
    g: &Gateway,
    ui: &mut Screen,
    dest: &str,
    second_factor: bool,
) -> Res<Option<Response>> {
    if ui.closed || l.expires <= now() {
        return Err(deny());
    }
    callback(&allowed_url(g, &l.authorize)?, &l.callback, dest)?;
    ui.factor = Stage::default();
    ui.csrf = None;
    if ui.manage {
        ui.account = Some(security::Account::new(second_factor));
        return Ok(result(json!({"result":"account"})));
    }
    let mut result = json!({"result":"return","callback":dest});
    if l.isolation.is_some() && l.web {
        // Every request, including the final POST, has already presented
        // the container proof bound to this exact product and login.
        result["isolatedProduct"] = json!(l.product);
    }
    let mut response = (StatusCode::ACCEPTED, Json(result)).into_response();
    if let (Some((instance, product, nonce)), Some(key)) = (&l.request, &g.visit_key) {
        let u = url::Url::parse(dest).map_err(|_| deny())?;
        let code = u
            .query_pairs()
            .find(|(k, _)| k == "code")
            .ok_or_else(deny)?
            .1;
        let operation = visit::operation(*instance, product, nonce, &code);
        let preset = if visit::valid_preset(&ui.preset) {
            ui.preset.as_str()
        } else {
            "personal"
        };
        let receipt = visit::receipt_v2(key, &operation, l.tool.as_ref(), preset, &ui.cloud_allowed);
        let interaction = approval::complete(g, l, &operation, &mut response)?;
        *l.proofs.lock().unwrap() = Some(LoginProofs { visit: receipt, interaction });
    }
    ui.closed = true;
    Ok(Some(response))
}
pub(super) async fn run(
    g: &Gateway,
    l: &Login,
    h: &HeaderMap,
    ui: &mut Screen,
    body: &[u8],
) -> Res<Option<Response>> {
    let input: Input = serde_json::from_slice(body).map_err(|_| deny())?;
    let stage = &mut ui.factor;
    let csrf = ui.csrf.as_ref().ok_or_else(deny)?;
    if input.action == "cancel" {
        *stage = Stage::default();
        return Ok(result(json!({"result":"cancelled"})));
    }
    let (endpoint, payload) = match input.action.as_str() {
        "start" => {
            let selected = stage
                .choices
                .iter()
                .position(|q| q.id == input.id)
                .ok_or_else(stale)?;
            let choice = stage.choices.swap_remove(selected);
            *stage = Stage::default();
            let purpose = json!({"Login":choice.purpose});
            match choice.otp {
                Some(id) => ("otp_start", json!({"otp_id":id,"purpose":purpose})),
                None => ("webauthn_start", json!({"purpose":purpose})),
            }
        }
        "resend" => {
            let attempt = stage
                .active
                .as_mut()
                .filter(|v| v.id == input.id && v.otp && v.expires > now())
                .ok_or_else(stale)?;
            if attempt.next_send > now() {
                return Ok(answer(StatusCode::TOO_MANY_REQUESTS, "limited"));
            }
            attempt.next_send = now() + 30;
            ("otp_resend", json!({"code":attempt.code}))
        }
        "finish" => {
            let a = stage
                .active
                .take()
                .filter(|v| v.id == input.id && v.expires > now())
                .ok_or_else(stale)?;
            if a.otp {
                let digits = input
                    .otp
                    .filter(|v| (6..=8).contains(&v.len()) && v.bytes().all(|n| n.is_ascii_digit()))
                    .ok_or_else(deny)?;
                ("otp_finish", json!({"code":a.code,"otp_code":digits}))
            } else {
                let credential = input
                    .assertion
                    .filter(|v| v["type"] == "public-key" && v["response"].is_object())
                    .ok_or_else(deny)?;
                if ui.passwordless && !verified_assertion(&credential) {
                    return Err(deny());
                }
                ("webauthn_finish", json!({"code":a.code,"data":credential}))
            }
        }
        _ => return Err(deny()),
    };
    let path = format!("/auth/v1/users/{endpoint}");
    let response = send(g, l, Method::POST, &path, h, Some(payload), Some(csrf)).await?;
    let status = response.status();
    if now() >= l.expires {
        return Err(stale());
    }
    match status {
        StatusCode::TOO_MANY_REQUESTS => return Ok(answer(status, "limited")),
        StatusCode::PARTIAL_CONTENT if input.action == "finish" => {
            let mfa = !ui.passwordless;
            return terms::offer(g, l, h, ui, response, mfa).await;
        }
        StatusCode::RESET_CONTENT if input.action == "finish" => {
            return Ok(update_required(ui));
        }
        StatusCode::RESET_CONTENT | StatusCode::PARTIAL_CONTENT => {
            return Ok(answer(StatusCode::CONFLICT, "unsupported"));
        }
        s if s.is_client_error() => return Ok(answer(StatusCode::FORBIDDEN, "challengeFailed")),
        s if s.is_success() => (),
        _ => return Err(unavailable()),
    }
    if endpoint == "otp_resend" {
        return Ok(result(json!({"result":"resent"})));
    }
    let data: Value =
        serde_json::from_slice(&limited(response, 65536).await?).map_err(|_| unavailable())?;
    if input.action == "finish" {
        if status != StatusCode::ACCEPTED {
            return Err(deny());
        }
        if ui.passwordless && endpoint != "webauthn_finish" {
            return Err(deny());
        }
        return complete(
            l,
            g,
            ui,
            data["loc"].as_str().ok_or_else(deny)?,
            !ui.passwordless,
        );
    }
    let id = short();
    let otp = endpoint == "otp_start";
    let exp = data["exp"].as_u64().ok_or_else(unavailable)?;
    let expires = l
        .expires
        .min(if otp { exp } else { now().saturating_add(exp) });
    if expires <= now() {
        return Err(stale());
    }
    let mut answer = json!({"result":if otp{"email"}else{"passkey"},"id":id,"remaining":expires.saturating_sub(now())});
    if !otp {
        let pk = &data["rcr"]["publicKey"];
        if !pk.is_object() {
            return Err(unavailable());
        }
        answer["options"] = pk.clone();
    }
    stage.active = Some(Attempt {
        id,
        otp,
        expires,
        code: text(&data, "code")?.to_owned(),
        next_send: now() + 30,
    });
    Ok(result(answer))
}
