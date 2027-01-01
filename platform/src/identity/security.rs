//! Self-service actions on the authenticated provider session. Only the
//! provider chooses the subject, and each modification needs a fresh proof.
use super::*;
use serde_json::Value;
#[path = "account_access.rs"]
mod account_access;
#[path = "catalog.rs"]
mod catalog;
#[path = "directory.rs"]
mod directory;
#[path = "device_authorization.rs"]
mod device_authorization;
#[path = "profile.rs"]
mod profile;
impl Account {
    pub(super) fn new(second_factor: bool) -> Self {
        let mut state = Self::default();
        state.admin.verified = second_factor;
        state
    }
}
pub(super) const PATH: &str = "/auth/v1/hotel/account";
#[derive(Default)]
pub(super) struct Account {
    subject: Option<String>,
    access: account_access::Review,
    admin: directory::Admin,
    review: Option<catalog::Review>,
    profile: Option<profile::Review>,
    pending: Option<Pending>,
    device: Option<device_authorization::Review>,
}
struct Pending {
    handle: String,
    state: Operation,
    until: u64,
}
enum Operation {
    Verify { task: Task, code: String, otp: bool },
    AttachEmail { otp_id: String, token: String },
    AttachKey { name: String },
}
enum Task {
    Email,
    Passkey(String),
    RemoveKey(String),
    RemoveEmail(String),
    Convert,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Action {
    View {},
    Edit {
        password: bool,
    },
    Save {
        id: String,
        names: Option<profile::Names>,
        password: Option<profile::PasswordChange>,
    },
    Tools {
        scope: String,
    },
    Tool {
        form: catalog::Form,
        confirmation: Option<String>,
    },
    Directory {
        section: directory::Section,
    },
    Page {
        id: String,
    },
    Members {
        id: String,
    },
    Plan {
        section: directory::Section,
        name: Option<String>,
        id: Option<String>,
    },
    Apply {
        id: String,
    },
    Access {},
    ReviewDevice {
        code: String,
        proof: String,
    },
    DecideDevice {
        id: String,
        accept: bool,
        check: String,
        proof: String,
    },
    Revoke {
        id: String,
    },
    End {},
    Begin {
        task: String,
        name: Option<String>,
        password: Option<SecretText>,
    },
    Continue {
        id: String,
        otp: Option<String>,
        assertion: Option<Value>,
    },
}
fn bad() -> Fault {
    Fault(403, "ACCOUNT_REQUEST_DENIED")
}
fn failed() -> Fault {
    Fault(409, "ACCOUNT_REVIEW_REQUIRED")
}
fn text<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or_else(bad)
}
fn out(v: Value) -> Option<Response> {
    Some(Json(v).into_response())
}
fn pending(s: &mut Account, l: &Login, state: Operation, mut data: Value) -> Option<Response> {
    let id = uuid::Uuid::new_v4().simple().to_string();
    data["id"] = json!(id);
    s.pending = Some(Pending {
        handle: id,
        until: l.expires.min(now() + 120),
        state,
    });
    out(data)
}
struct Caller<'a> {
    g: &'a Gateway,
    l: &'a Login,
    h: &'a HeaderMap,
    csrf: HeaderValue,
    uid: String,
}
impl<'a> Caller<'a> {
    async fn identity(
        g: &'a Gateway,
        l: &'a Login,
        h: &'a HeaderMap,
        account: &mut Account,
    ) -> Res<Self> {
        let r = send(
            g,
            l,
            Method::GET,
            "/auth/v1/oidc/sessioninfo/xsrf",
            h,
            None,
            None,
        )
        .await?;
        if r.status() != StatusCode::OK {
            return Err(bad());
        }
        let data: Value = serde_json::from_slice(&limited(r, 32768).await?).map_err(|_| bad())?;
        let uid = text(&data, "user_id")?;
        if !uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || account.subject.as_deref().is_some_and(|id| id != uid)
        {
            return Err(bad());
        }
        let mut csrf = HeaderValue::from_str(text(&data, "csrf_token")?).map_err(|_| bad())?;
        csrf.set_sensitive(true);
        account.subject = Some(uid.to_owned());
        Ok(Self {
            g,
            l,
            h,
            csrf,
            uid: uid.to_owned(),
        })
    }
    async fn request(&self, method: Method, api: &str, payload: Option<Value>) -> Res<Value> {
        if now() >= self.l.expires {
            if let Some(mut data) = payload {
                access::clear(&mut data);
            }
            return Err(bad());
        }
        let path = if matches!(
            api,
            "otp_start" | "otp_finish" | "webauthn_start" | "webauthn_finish"
        ) {
            format!("/auth/v1/users/{api}")
        } else {
            format!("/auth/v1/users/{}{api}", self.uid)
        };
        let optional = api == "/otp" && method == Method::GET;
        let r = send(
            self.g,
            self.l,
            method,
            &path,
            self.h,
            payload,
            Some(&self.csrf),
        )
        .await?;
        match r.status() {
            StatusCode::FORBIDDEN if optional => return Ok(Value::Null),
            StatusCode::TOO_MANY_REQUESTS => return Err(Fault(429, "ACCOUNT_LIMITED")),
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT | StatusCode::NOT_ACCEPTABLE => {
                return Err(failed());
            }
            code if !code.is_success() => return Err(bad()),
            _ => (),
        }
        let raw = limited(r, 262144).await?;
        if now() >= self.l.expires {
            return Err(bad());
        }
        if raw.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&raw).map_err(|_| unavailable())
    }
    async fn get(&self, path: &str) -> Res<Value> {
        self.request(Method::GET, path, None).await
    }
    async fn post(&self, path: &str, v: Value) -> Res<Value> {
        self.request(Method::POST, path, Some(v)).await
    }
    async fn perform(
        &self,
        account: &mut Account,
        task: Task,
        proof: Value,
    ) -> Res<Option<Response>> {
        let m = self.post("/mfa_token", proof).await?;
        let token = text(&m, "id")?;
        match task {
            Task::Convert => {
                let me = self.get("").await?;
                let current = self.get("/webauthn").await?;
                if !conversion_allowed(&me, current.as_array().ok_or_else(unavailable)?)
                    || me["id"] != self.uid.as_str()
                {
                    return Err(failed());
                }
                self.request(Method::POST, "/self/convert_passkey", None)
                    .await?;
                Ok(out(json!({"result":"converted"})))
            }
            Task::Email => {
                let v = self
                    .post(
                        "/otp",
                        json!({"otp_name":"Hotel","otp_kind":"email","mfa_mod_token_id":token}),
                    )
                    .await?;
                let otp_id = text(&v, "id")?.to_owned();
                Ok(pending(
                    account,
                    self.l,
                    Operation::AttachEmail {
                        otp_id,
                        token: token.to_owned(),
                    },
                    json!({"result":"registerEmail"}),
                ))
            }
            Task::Passkey(name) => {
                let v = self
                    .post(
                        "/webauthn/register/start",
                        json!({"passkey_name":name,"mfa_mod_token_id":token,"allow_rk":false}),
                    )
                    .await?;
                if !v["publicKey"].is_object() {
                    return Err(unavailable());
                }
                Ok(pending(
                    account,
                    self.l,
                    Operation::AttachKey { name },
                    json!({"result":"registerKey","options":v["publicKey"]}),
                ))
            }
            Task::RemoveKey(name) => {
                let me = self.get("").await?;
                let current = self.get("/webauthn").await?;
                if me["id"] != self.uid.as_str()
                    || !can_remove(&me, current.as_array().ok_or_else(unavailable)?, &name)
                {
                    return Err(failed());
                }
                if name.is_empty()
                    || name
                        .chars()
                        .any(|c| !(c.is_alphanumeric() || " -'.".contains(c)))
                    || matches!(name.as_str(), "." | "..")
                {
                    return Err(bad());
                }
                let encoded: String = url::form_urlencoded::byte_serialize(name.as_bytes())
                    .collect::<String>()
                    .replace('+', "%20");
                self.request(
                    Method::DELETE,
                    &format!("/webauthn/delete/{encoded}"),
                    Some(json!({"mfa_mod_token_id":token})),
                )
                .await?;
                Ok(out(json!({"result":"removed"})))
            }
            Task::RemoveEmail(id) => {
                self.request(
                    Method::DELETE,
                    "/otp",
                    Some(json!({"otp_id":id,"mfa_mod_token_id":token})),
                )
                .await?;
                Ok(out(json!({"result":"removed"})))
            }
        }
    }
    async fn resume(
        &self,
        account: &mut Account,
        stage: Operation,
        otp: Option<String>,
        assertion: Option<Value>,
    ) -> Res<Option<Response>> {
        let digits = || {
            otp.as_deref()
                .filter(|s| (6..=8).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit()))
                .ok_or_else(failed)
        };
        let proof = || {
            assertion
                .as_ref()
                .filter(|a| a["type"] == "public-key" && a["response"].is_object())
                .ok_or_else(failed)
        };
        match stage {
            Operation::Verify { task, code, otp } => {
                if matches!(task, Task::Convert) && (otp || !factor::verified_assertion(proof()?)) {
                    return Err(failed());
                }
                let response = if otp {
                    self.post("otp_finish", json!({"code":code,"otp_code":digits()?}))
                        .await?
                } else {
                    self.post("webauthn_finish", json!({"code":code,"data":proof()?}))
                        .await?
                };
                return self
                    .perform(account, task, json!({"mfa_code":text(&response,"code")?}))
                    .await;
            }
            Operation::AttachEmail { otp_id, token } => {
                self.request(
                    Method::PUT,
                    "/otp",
                    Some(json!({"otp_id":otp_id,"otp_code":digits()?,"mfa_mod_token_id":token})),
                )
                .await?;
            }
            Operation::AttachKey { name } => {
                self.post(
                    "/webauthn/register/finish",
                    json!({"passkey_name":name,"data":proof()?,"allow_rk_hint":false}),
                )
                .await?;
            }
        }
        Ok(out(json!({"result":"attached"})))
    }
}

fn conversion_allowed(me: &Value, keys: &[Value]) -> bool {
    // This interface requires a password followed by MFA for operators.
    me["account_type"] == "password"
        && me["enabled"] == true
        && me["roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().all(Value::is_string))
        && !directory::role(me)
        && keys.iter().any(|v| v["user_verified"] == true)
}
fn can_remove(me: &Value, keys: &[Value], name: &str) -> bool {
    me["enabled"] == true
        && keys.iter().any(|k| k["name"] == name)
        && (profile::password_account(me)
            || keys.iter().any(|k| {
                k["name"]
                    .as_str()
                    .is_some_and(|n| !n.is_empty() && n != name)
                    && k["user_verified"] == true
            }))
}
fn close(g: &Gateway, l: &Login, ui: &mut Screen, result: &str) -> Option<Response> {
    ui.closed = true;
    ui.account = None;
    g.active
        .lock()
        .unwrap()
        .retain(|_, v| !std::ptr::eq(v.as_ref(), l));
    Some(
        (
            [(
                header::SET_COOKIE,
                format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"),
            )],
            Json(json!({"result":result})),
        )
            .into_response(),
    )
}

async fn end_provider(caller: &Caller<'_>) -> Res<()> {
    let path = "/auth/v1/oidc/logout";
    let url = url::Url::parse(&format!("{}{path}", caller.g.origin)).map_err(|_| bad())?;
    let jar = caller.l.jar.cookies(&url).ok_or_else(bad)?;
    let response = caller.g.http.post(format!("{}{path}", caller.g.private))
        .header(header::HOST, &caller.g.origin[8..])
        .header("x-forwarded-proto", "https")
        .header(header::ORIGIN, &caller.g.origin)
        .header(header::COOKIE, jar)
        .header("x-csrf-token", &caller.csrf)
        .header(header::CONTENT_TYPE,"application/x-www-form-urlencoded")
        .header(header::CONTENT_LENGTH, "0")
        .timeout(Duration::from_secs(4))
        .send().await?;
    match response.status() {
        StatusCode::OK | StatusCode::NO_CONTENT | StatusCode::FOUND => Ok(()),
        _ => Err(bad()),
    }
}

pub(super) async fn proof_token(
    g: &Gateway, l: &Login, h: &HeaderMap, account: &mut Account,
) -> Res<HeaderValue> {
    Ok(Caller::identity(g, l, h, account).await?.csrf)
}

// Link operations stay in the same authenticated account, independently
// of the identity that the upstream provider might return.
pub(super) async fn link_actor(
    g: &Gateway, l: &Login, h: &HeaderMap, account: &mut Account,
    expected_provider: Option<&str>,
) -> Res<(HeaderValue, String, String)> {
    account.review = None;
    account.device = None;
    account.pending = None;
    account.profile = None;
    account.access = Default::default();
    account.admin.clear();
    let caller = Caller::identity(g, l, h, account).await?;
    let me = caller.get("").await?;
    if me["id"] != caller.uid.as_str() || me["enabled"] != true
        || me["auth_provider_id"].as_str() != expected_provider
    {
        return Err(bad());
    }
    let actor = digest(json!([caller.uid, text(&me, "email")?]).to_string().as_bytes());
    Ok((caller.csrf, actor, text(&me, "email")?.to_owned()))
}

pub(super) async fn run(
    g: &Gateway,
    l: &Login,
    h: &HeaderMap,
    ui: &mut Screen,
    body: &[u8],
) -> Res<Option<Response>> {
    let account = ui.account.as_mut().ok_or_else(bad)?;
    let review = account.review.take();
    let device = account.device.take();
    let action: Action = serde_json::from_slice(body).map_err(|_| bad())?;
    if body.len() > 65536 && !matches!(action, Action::Tool { .. }) {
        return Err(bad());
    }
    if matches!(action, Action::End {}) {
        let confirmed = match Caller::identity(g, l, h, account).await {
            Ok(caller) => end_provider(&caller).await.is_ok(),
            Err(_) => false,
        };
        // Always destroy the local jar and authorization window. A failed
        // upstream close is visible, with no automatic retry or redirect.
        return Ok(close(g, l, ui, if confirmed { "closed" } else { "closedLocally" }));
    }
    let caller = Caller::identity(g, l, h, account).await?;
    let pending_action = account.pending.take();
    let profile = account.profile.take();
    let access = std::mem::take(&mut account.access);
    if matches!(
        action,
        Action::Directory { .. }
            | Action::Members { .. }
            | Action::Page { .. }
            | Action::Plan { .. }
            | Action::Apply { .. }
    ) {
        return account.admin.run(&caller, action).await;
    }
    account.admin.clear();
    match action {
        Action::Tools { scope } => return catalog::list(&caller, &scope, account.admin.verified).await,
        Action::Tool { form, confirmation } => {
            let close_after = confirmation.is_some() && form.closes_window(&caller.uid);
            let (response, review) = catalog::run(&caller, account.admin.verified, form, confirmation, review).await?;
            account.review = review;
            if close_after {
                return Ok(close(g, l, ui, "closed"));
            }
            return Ok(response);
        }
        Action::Edit { password } => return caller.review_profile(account, password).await,
        Action::Save {
            id,
            names,
            password,
        } => {
            let changed_password = password.is_some();
            caller.update_profile(profile, id, names, password).await?;
            return if changed_password {
                Ok(close(g, l, ui, "passwordChanged"))
            } else {
                Ok(out(json!({"result":"saved"})))
            };
        }
        Action::ReviewDevice { code, proof } => {
            return device_authorization::review(&caller, account, code, proof).await;
        }
        Action::DecideDevice { id, accept, check, proof } => {
            return device_authorization::decide(&caller, device, id, accept, check, proof).await;
        }
        Action::Access {} => return account.access.list(&caller).await,
        Action::Revoke { id } => {
            access.revoke(&caller, id).await?;
            // An issuer may invalidate the current session as part of revocation.
            // A second read cannot establish whether the first write succeeded.
            return Ok(close(g, l, ui, "revoked"));
        }
        _ => (),
    }
    if let Action::Continue { id, otp, assertion } = action {
        let action = pending_action
            .filter(|a| a.handle == id && a.until > now())
            .ok_or_else(failed)?;
        let converting = matches!(
            &action.state,
            Operation::Verify {
                task: Task::Convert,
                otp: false,
                ..
            }
        );
        let r = caller.resume(account, action.state, otp, assertion).await?;
        if converting {
            return Ok(close(g, l, ui, "converted"));
        }
        return Ok(r);
    }
    let keys = caller.get("/webauthn").await?;
    let keys = keys.as_array().ok_or_else(unavailable)?;
    let otps = caller.get("/otp").await?;
    let available = otps.is_array();
    let email = otps.as_array().into_iter().flatten().find(|v| {
        v["is_active"] == true
            && v["kind"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("email"))
    });
    if let Action::Begin {
        task,
        name,
        password,
    } = action
    {
        let task = match task.as_str() {
            "convert"
                if !keys.is_empty()
                    && name.as_deref() == Some("停用密码")
                    && conversion_allowed(&caller.get("").await?, keys) =>
            {
                Task::Convert
            }
            "email" if available && email.is_none() => Task::Email,
            "removeEmail" => Task::RemoveEmail(text(email.ok_or_else(failed)?, "id")?.into()),
            "removeKey" => {
                let me = caller.get("").await?;
                if me["id"] != caller.uid.as_str() {
                    return Err(bad());
                }
                Task::RemoveKey(
                    name.filter(|n| can_remove(&me, keys, n))
                        .ok_or_else(failed)?,
                )
            }
            "passkey" => Task::Passkey(
                name.filter(|n| {
                    !n.trim().is_empty()
                        && n.chars().count() <= 32
                        && !keys.iter().any(|k| k["name"] == n.as_str())
                })
                .ok_or_else(failed)?,
            ),
            _ => return Err(failed()),
        };
        if keys.is_empty() && email.is_none() {
            let password = password
                .filter(|s| !s.is_empty() && s.chars().count() <= 1024)
                .ok_or_else(bad)?;
            let mut proof = json!({});
            proof["password"] = password.into_field();
            return caller.perform(account, task, proof).await;
        }
        if password.is_some() {
            return Err(failed());
        }
        let otp = keys.is_empty();
        let challenge = if otp {
            caller
                .post(
                    "otp_start",
                    json!({"purpose":"MfaModToken","otp_id":text(email.ok_or_else(failed)?,"id")?}),
                )
                .await?
        } else {
            caller
                .post("webauthn_start", json!({"purpose":"MfaModToken"}))
                .await?
        };
        let code = text(&challenge, "code")?.to_owned();
        let response = if otp {
            json!({"result":"confirmEmail"})
        } else {
            json!({"result":"confirmKey","options":challenge["rcr"]["publicKey"]})
        };
        return Ok(pending(
            account,
            l,
            Operation::Verify { task, code, otp },
            response,
        ));
    }
    let me = caller.get("").await?;
    if me["id"] != caller.uid.as_str() || me["enabled"] != true {
        return Err(bad());
    }
    let names: Vec<_> = keys.iter().filter_map(|v| v["name"].as_str()).collect();
    let protected: Vec<_> = names
        .iter()
        .filter(|name| !can_remove(&me, keys, name))
        .collect();
    Ok(out(
        json!({"result":"profile","linked":me["auth_provider_id"].is_string(),"canConvert":conversion_allowed(&me,keys),"protected":protected,"canChangePassword":profile::password_account(&me),"operator":l.admin_client && directory::role(&me),"verifiedFactor":account.admin.verified,"email":text(&me,"email")?,"verified":me["email_verified"]==true,
       "given":me["given_name"].as_str(),"family":me["family_name"].as_str(),"created":me["created_at"].as_i64(),
       "otpAvailable":available,"otp":email.is_some(),"keys":names,"remaining":l.expires.saturating_sub(now())}),
    ))
}
