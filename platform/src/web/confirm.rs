//! The business document never receives a confirmation token. Only a
//! top-level navigation can obtain the form. It has an opaque origin, no
//! scripts, no opener and a fresh HttpOnly binding. A callback cannot call RPC.
use super::*;
use axum::response::Html;
use policy::{AccountRetention, LoginPermission, LoginPreset, UnifiedLoginPolicy};

const DENIED: Fault = Fault(403, "LOCAL_CONFIRMATION_REQUIRED");
const TTL: u64 = 120;
const FLAGS: &[(&str, &str)] = &[
    ("rememberAccount", "记住账号"),
    ("retainLocalData", "保留本地数据"),
    ("keepLoggedIn", "保持登录"),
    ("autoLogin", "自动登录"),
    ("backgroundOnline", "允许后台在线"),
    ("retainDeviceKeys", "保留设备密钥"),
];

pub(super) struct Stage {
    cleanup: retirement::Guard,
    attempt: String,
    claimed: std::sync::atomic::AtomicBool,
    browser: Option<String>,
    profile: Option<Uuid>,
    account: Account,
    defaults: UnifiedLoginPolicy,
    isolation: Option<String>,
    mode: String,
    revision: i64,
    csrf: String,
    pub(super) expires: u64,
}

pub(super) struct Edit {
    id: String,
    generation: Uuid,
    review: Uuid,
    isolation: Option<String>,
    csrf: String,
    pub(super) expires: u64,
}

fn escape(raw: &str) -> String {
    raw.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

fn top_level(h: &HeaderMap) -> Res<()> {
    if ["sec-fetch-mode","sec-fetch-dest","sec-fetch-user","origin","content-type"]
        .iter().any(|key| h.get_all(*key).iter().count() > 1)
    { return Err(DENIED); }
    check(h, "sec-fetch-mode", "navigate").map_err(|_| DENIED)?;
    check(h, "sec-fetch-dest", "document").map_err(|_| DENIED)
}

fn local_label(permission: LoginPermission) -> &'static str {
    match permission {
        LoginPermission::SingleLocation => "单次粗略定位",
        LoginPermission::ContinuousLocation => "前台连续粗略定位",
        _ => permission.label_zh(),
    }
}

fn checkbox(key: &str, label: &str, checked: bool) -> String {
    format!(r#"<label><input type="checkbox" name="{}" value="1"{}>{}</label>"#,
        escape(key), if checked { " checked" } else { "" }, escape(label))
}

fn page(s: &Site, title: &str, content: String) -> Response {
    let html = format!(r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · 白日梦酒店</title>
<style>
:root{{color-scheme:light dark;font:1rem/1.6 system-ui,"Microsoft YaHei",sans-serif;--a:#21645b;--b:#d7e3e0}}
body{{margin:0;padding:1rem}}main{{max-width:40rem;margin:auto}}
h1{{font-size:1.65rem;margin:.5rem 0}}small{{overflow-wrap:anywhere}}p{{margin:.55rem 0}}
fieldset{{margin:1rem 0;border:1px solid var(--b);border-radius:.75rem;padding:1rem}}
legend{{font-weight:600}}label{{display:block;padding:.43rem 0}}input{{margin-right:.7rem;accent-color:var(--a)}}
button{{font:inherit;border-radius:.45rem;padding:.53rem 1.25rem;margin:.45rem .45rem 0 0;border:1px solid var(--b);cursor:pointer}}
button.primary{{color:white;background:var(--a)}}a{{color:inherit}}strong{{overflow-wrap:anywhere}}
@media(prefers-color-scheme:dark){{:root{{--a:#23695e;--b:#435555}}}}
</style><main><small>白日梦酒店 · 独立确认</small><h1>{title}</h1>{content}</main></html>"#);
    let mut r = Html(html).into_response();
    let headers = r.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_str(&format!(
        "sandbox allow-forms; default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; form-action {}; frame-ancestors 'none'; base-uri 'none'; object-src 'none'", s.origin
    )).unwrap());
    for (name, value) in [
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("referrer-policy", "no-referrer"), ("cache-control","no-store"),
        ("x-frame-options", "DENY"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=(), display-capture=()"),
    ] { headers.insert(name, HeaderValue::from_static(value)); }
    r
}

fn fields(h: &HeaderMap, body: &[u8]) -> Res<BTreeMap<String, String>> {
    top_level(h)?;
    check(h, "sec-fetch-user", "?1").map_err(|_| DENIED)?;
    check(h, "origin", "null").map_err(|_| DENIED)?;
    check(h, "content-type", "application/x-www-form-urlencoded").map_err(|_| DENIED)?;
    if body.len() > 8192 { return Err(DENIED); }
    let mut out = BTreeMap::new();
    for (k,v) in url::form_urlencoded::parse(body) {
        if k.len() > 72 || v.len() > 72 || out.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(DENIED);
        }
    }
    Ok(out)
}

fn take(m: &mut BTreeMap<String, String>, key: &str) -> Res<bool> {
    match m.remove(key).as_deref() {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(DENIED),
    }
}
fn token(m: &mut BTreeMap<String, String>, csrf: &str) -> Res<String> {
    if !m.remove("csrf").is_some_and(|v| ct_eq_str(&v, csrf)) { return Err(DENIED); }
    m.remove("decision").ok_or(DENIED)
}

fn challenge(s: &Site, r: &mut Response, value: &str, ttl: u64) {
    // The form is deliberately sandboxed to an opaque origin, so its POST
    // does not carry the ordinary SameSite=Strict business session.
    // The loopback development origin also supports Secure on modern
    // browsers. A browser without secure-cookie support must fail closed.
    let flags = "Secure; SameSite=None";
    let mut h = HeaderValue::from_str(&format!(
        "{}={value}; HttpOnly; {flags}; Path=/; Max-Age={ttl}", s.name("confirmation")
    )).unwrap();
    h.set_sensitive(true);
    r.headers_mut().append(header::SET_COOKIE, h);
}

fn challenge_id(s: &Site, h: &HeaderMap) -> Res<String> {
    Ok(digest(cookie(h, &s.name("confirmation")).map_err(|_| EXPIRED)?.as_bytes()))
}

pub(in crate::client) fn session_cookie(s: &Site, r: &mut Response, kind: &str, value: &str) {
    let flags = if s.origin.starts_with("https:") { "; Secure" } else { "" };
    let mut h = HeaderValue::from_str(&format!(
        "{}={value}; HttpOnly; SameSite=Strict; Path=/{flags}", s.name(kind)
    )).unwrap();
    h.set_sensitive(true);
    r.headers_mut().append(header::SET_COOKIE, h);
}

fn clear_attempt(s: &Site, r: &mut Response) {
    challenge(s, r, "", 0);
    s.set(r, "pending", "", 0);
    s.set(r, "route", "", 0);
    s.set(r, "isolation", "", 0);
}

pub(in crate::client) fn stage(
    s: &Site,
    handle: &str,
    pending: Pending,
    session: Session,
    id: Uuid,
    name: String,
    me: Value,
    cleanup: retirement::Guard,
) -> Res<Response> {
    ensure_web(s)?;
    if !pending.web {
        return Err(DENIED);
    }
    // Once the callback owns the connection, the probe must not keep another
    // copy of its sensitive settings alive or be reusable for a second login.
    s.web
        .retire_candidate(session.web_route.as_ref().ok_or(DENIED)?);
    if pending.web_profile.is_some_and(|expected| expected != id) {
        return Err(CHANGED);
    }
    let start = now();
    let expires = pending.expires.min(session.expires).min(start + TTL);
    if expires <= start {
        return Err(EXPIRED);
    }
    let preset = match me["loginChoices"].get("preset") {
        None => LoginPreset::Personal,
        Some(v) => serde_json::from_value(v.clone()).map_err(|_| DENIED)?,
    };
    let cloud = serde_json::from_value(
        me["loginChoices"]
            .get("cloudAllowed")
            .cloned()
            .unwrap_or_else(|| json!([])),
    )
    .map_err(|_| DENIED)?;
    let mut defaults =
        UnifiedLoginPolicy::for_local_review(preset, s.product, cloud).map_err(|_| DENIED)?;
    defaults
        .local_allowed
        .retain(|p| access::for_permission(*p).is_some_and(|k| s.web.available.contains(k)));
    defaults.validate().map_err(|_| DENIED)?;
    let raw = secret();
    let stage = Arc::new(Stage {
        cleanup,
        attempt: digest(handle.as_bytes()),
        browser: pending.browser,
        profile: pending.web_profile,
        claimed: std::sync::atomic::AtomicBool::new(false),
        account: Account {
            id,
            name,
            auth: session,
        },
        defaults,
        csrf: secret(),
        isolation: pending.web_isolation,
        mode: pending.method,
        revision: pending.policy_revision,
        expires,
    });
    let mut attempts = s.web.attempts.lock().unwrap();
    if !attempts
        .remove(&stage.attempt)
        .is_some_and(|expiry| expiry > start)
    {
        return Err(EXPIRED);
    }
    let mut stages = s.web.stages.lock().unwrap();
    stages.retain(|_, c| c.expires > start);
    if stages.len() >= 1024 {
        return Err(LIMIT);
    }
    stages.insert(digest(raw.as_bytes()), stage);
    let mut r = Redirect::to(&format!("{}client/confirmation", s.web_prefix)).into_response();
    challenge(s, &mut r, &raw, expires - start);
    Ok(r)
}

fn pending(s: &Site, h: &HeaderMap) -> Res<(String, Arc<Stage>)> {
    let key = challenge_id(s, h)?;
    let stage = s
        .web
        .stages
        .lock()
        .unwrap()
        .get(&key)
        .filter(|c| c.expires > now())
        .cloned()
        .ok_or(EXPIRED)?;
    verify_isolation(h, stage.isolation.as_deref())?;
    Ok((key, stage))
}

pub(in crate::client) async fn confirmation(
    State(s): State<Shared>,
    h: HeaderMap,
) -> Res<Response> {
    top_level(&h)?;
    let (_, c) = pending(&s, &h)?;
    let product = match s.product {
        "admin" => "酒店后台",
        "studio" => "造梦空间",
        _ => "旅者端",
    };
    let runtime = if s.web.browser() {
        "本地模块在此浏览器运行。站点只负责转交云端请求，关闭浏览器可能结束临时会话。"
    } else {
        "兼容性 Web 的本地模块在站点服务器运行。发送给模块的内容将离开浏览器。仅支持获准的临时会话数据，切换账号或退出即结束，不支持持久本地库及离线运行。摄像、定位和剪贴板仍受此浏览器及系统控制，服务器不能访问你的设备。"
    };
    let cloud = c
        .defaults
        .cloud_allowed
        .iter()
        .map(|p| p.label_zh())
        .collect::<Vec<_>>()
        .join("、");
    let mut form = format!(
        r#"<p><strong dir="auto">{}</strong> · {product}</p><small>{} · {}</small>
<p>{runtime}</p><p>本次云端预允许已由酒店确认，在此无法增加权限。已选项目为{}。</p>
<form action="confirm" method="post" autocomplete="off">
<input type="hidden" name="csrf" value="{}">
<fieldset><legend>账号与本地数据</legend>"#,
        escape(&c.account.name),
        s.instance,
        escape(&s.web.policy.entry),
        if cloud.is_empty() { "无" } else { &cloud },
        c.csrf,
    );
    let initial = json!(c.defaults.retention);
    for &(key, label) in FLAGS {
        form.push_str(&checkbox(key, label, initial[key] == true));
    }
    form.push_str("<p>记住账号会在此站点保留账号名称和标识，最长 30 天。勾选保留本地数据时，站点也会记住这次连接的代理、请求头和路由 Cookie。未勾选时，这些参数只供本次登录使用。</p><p>保持登录需要记住账号，自动登录需要同时保持登录。无痕登录请关闭全部保留选项，本次使用临时设备密钥，不会替换已有账号。</p></fieldset>");
    form.push_str("<p>未保持登录时，关闭最后一页后有 10 秒可供刷新。浏览器异常退出、断网或后台挂起后，站点连续 3 分钟未收到页面活动就会结束会话。</p>");
    if !s.web.available.is_empty() {
        form.push_str("<fieldset><legend>允许本次登录使用的站点能力</legend><p>未选的能力在本次登录期间不可用。开启后仍需梦境授权及必要的逐次确认。</p>");
        for key in &s.web.available {
            form.push_str(&checkbox(
                &format!("enable.{key}"),
                access::label(key),
                false,
            ));
        }
        form.push_str("</fieldset>");
    } else {
        form.push_str("<p>运营者尚未开放额外能力。可浏览基本资料，查看和撤回已有授权。</p>");
    }
    let mut choices = String::new();
    for &perm in LoginPermission::ALL_LOCAL_PERMISSIONS {
        if access::for_permission(perm).is_some_and(|group| s.web.available.contains(group)) {
            choices.push_str(&checkbox(&format!("permit.{}",perm.wire_name()), local_label(perm),
                c.defaults.local_allowed.contains(&perm)));
        }
    }
    if !choices.is_empty() {
        form.push_str(&format!("<fieldset><legend>仅本次登录预允许</legend><p>只对已开启的站点能力生效。未勾选时，可在使用中按需申请。切换账号或退出后失效。</p>{choices}</fieldset>"));
    }
    form.push_str(&format!(r#"<p>请在 {} 秒内完成。取消或超时后，本次登录失效。</p>
<button type="submit" name="decision" value="allow" class="primary">确认并进入</button>
<button type="submit" name="decision" value="cancel">取消登录</button></form>"#, c.expires.saturating_sub(now())));
    Ok(page(&s,"确认这次登录的本地设置",form))
}

fn selection(s: &Site, c: &Stage, mut f: BTreeMap<String,String>) -> Res<Access> {
    let mut retention = json!({});
    for &(k,_) in FLAGS { retention[k] = json!(take(&mut f, k)?); }
    let retention: AccountRetention = serde_json::from_value(retention).map_err(|_| DENIED)?;
    retention.validate().map_err(|_|Fault(400,"INVALID_RETENTION"))?;
    let mut enabled = BTreeSet::new();
    let mut local = BTreeSet::new();
    for group in &s.web.available {
        if take(&mut f, &format!("enable.{group}"))? { enabled.insert(group.clone()); }
    }
    for &perm in LoginPermission::ALL_LOCAL_PERMISSIONS {
        if let Some(group) = access::for_permission(perm)
            && s.web.available.contains(group)
            && take(&mut f, &format!("permit.{}",perm.wire_name()))?
            && enabled.contains(group)
        { local.insert(perm); }
    }
    if !f.is_empty() { return Err(DENIED); }
    let preset = if c.defaults.local_allowed == local && c.defaults.retention == retention {
        c.defaults.preset
    } else { LoginPreset::Custom };
    Ok(Access::new(enabled, local, preset, retention, c.isolation.clone()))
}

fn save_profile(browser: &mut Browser, account: &Account, access: &Access) {
    // A private visit can have the same hotel identity as a parked account.
    // Its credentials, route and name must never replace that account.
    if !access.remember() { return; }
    browser.others.retain(|a| a.id != account.id);
    browser.profiles.retain(|p| p.id != account.id);
    browser.profiles.push(Profile {
        id: account.id,
        name: account.name.clone(),
        route: account.auth.web_route.as_ref().filter(|_| access.retention.retain_local_data).cloned(),
        expires: now() + 30 * 86400,
    });
}

fn install(s: &Shared, key: &str, c: &Stage, mut access: Access) -> Res<Response> {
    let mut stages = s.web.stages.lock().unwrap();
    if !stages.remove(key).is_some_and(|v| v.expires > now() && std::ptr::eq(v.as_ref(), c)) {
        return Err(EXPIRED);
    }
    let mut sessions = s.sessions.lock().unwrap();
    sessions.retain(|_, b| b.expire());
    let mut auth = c.account.auth.clone();
    let count = sessions.iter().filter(|(k,b)| {
        Some(k.as_str()) != c.browser.as_deref() &&
        b.active.iter().chain(&b.others).any(|a| a.auth.subject == auth.subject)
    }).count();
    if count >= MAX_SESSIONS_PER_SUBJECT || (sessions.len() >= 10000 && c.browser.is_none()) {
        return Err(LIMIT);
    }
    let mut browser = match &c.browser {
        Some(old) => {
            let existing = sessions.get(old).ok_or(CHANGED)?;
            if !existing.web || existing.active.is_some() || existing.selected != c.profile {
                return Err(CHANGED);
            }
            if existing.others.len() + existing.remembered().count() >= 8
                && !existing.profiles.iter().any(|p| p.id == c.account.id)
            { return Err(Fault(409, "ACCOUNT_LIMIT")); }
            sessions.remove(old).ok_or(CHANGED)?
        }
        None => Browser::new(true,s.subject_budget(&auth.subject)),
    };
    browser.selected = None;
    save_profile(&mut browser, &c.account, &access);
    let raw = secret();
    access.attempt = Some(c.attempt.clone());
    access.visit = Some(digest(raw.as_bytes()));
    auth.web_access = Some(access);
    browser.active = Some(Account { id:c.account.id, name:c.account.name.clone(), auth });
    let mut response = Redirect::to(&s.web_prefix).into_response();
    browser.install(s, &mut sessions, &mut response);
    c.cleanup.disarm();
    session_cookie(s, &mut response, "visit", &raw);
    clear_attempt(s, &mut response);
    Ok(response)
}

pub(in crate::client) async fn confirm(
    State(s): State<Shared>, h: HeaderMap, body: axum::body::Bytes,
) -> Res<Response> {
    let mut f = fields(&h, &body)?;
    let (key,c) = pending(&s, &h)?;
    match token(&mut f, &c.csrf)?.as_str() {
        "cancel" => {
            s.web.stages.lock().unwrap().remove(&key).ok_or(EXPIRED)?;
            let mut r = Redirect::to(&format!("{}?cancelled",s.web_prefix)).into_response();
            clear_attempt(&s,&mut r);
            return Ok(r)
        }
        "allow" => {}
        _ => return Err(DENIED),
    }
    let access = match selection(&s, &c, f) {
        Err(Fault(400,"INVALID_RETENTION")) => {
            return Ok(page(&s,"请核对保留设置","<p>账号、密钥、保持登录和自动登录的选择存在冲突。</p><a href=\"confirmation\">返回并重新选择</a>".into()))
        }
        value => value?,
    };
    if c.claimed.swap(true, Ordering::AcqRel) {
        return Err(EXPIRED);
    }
    // Once claimed, any rejection or dropped confirmation retires the
    // original visit. A successful install transfers ownership to Browser.
    struct Claim<'a>(&'a Stage, &'a Site, &'a str);
    impl Drop for Claim<'_> {
        fn drop(&mut self) {
            self.1.web.stages.lock().unwrap().remove(self.2);
            self.0.cleanup.cancel();
        }
    }
    let _claim = Claim(&c, &s, &key);
    let auth = &c.account.auth;
    let (modes, revision, _, _) = policy_for(&s, auth.web_route.as_ref()).await?;
    if c.revision != revision || !modes.contains(&c.mode) {
        return Err(Fault(403, "LOGIN_POLICY_CHANGED"));
    }
    c.cleanup.activating();
    let active = s.confirmed_login(auth).await?;
    if !active.status().is_success() {
        return Err(Fault(403, "NOT_AUTHORIZED"));
    }
    let bytes = axum::body::to_bytes(active.into_body(), 128 * 1024)
        .await
        .map_err(|_| DENIED)?;
    let me: Value = serde_json::from_slice(&bytes).map_err(|_| DENIED)?;
    if hotel::id(&me, "id").ok() != Some(c.account.id) {
        return Err(CHANGED);
    }
    install(&s, &key, &c, access)
}

// The detached confirmation window can be cancelled independently of its
// opener. A waiting tab must distinguish that from another tab's new login.
// Read stage state before taking the session lock (the installer takes the
// locks in that order).
pub(in crate::client) fn inactive(s:&Site, h:&HeaderMap, value:&Value) -> Fault {
    let waiting = Fault(401,"SIGNED_OUT");
    if value["command"] != "me" { return waiting; }
    let Some(expected) = value["data"]["loginAttempt"].as_str()
        .filter(|v| v.len()==64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
    else { return waiting };
    let Ok(raw) = cookie(h,&s.name("pending")) else { return Fault(409,"LOGIN_CANCELLED") };
    let attempt = digest(raw.as_bytes());
    if !ct_eq_str(expected,&attempt) { return Fault(409,"LOGIN_SUPERSEDED"); }
    if s.web.attempts.lock().unwrap().get(&attempt).is_some_and(|at| *at>now())
        || s.web.stages.lock().unwrap().values().any(|c| c.attempt == attempt && c.expires>now())
    { return waiting; }
    EXPIRED
}

fn finished(s:&Site, h:&HeaderMap, value:&Value) -> Fault {
    if let Some(expected) = value["loginAttempt"].as_str()
        && let Ok(id) = cookie(h,&s.name("session"))
        && let Some(b) = s.sessions.lock().unwrap().get(&digest(id.as_bytes()))
        && let Some(a) = b.active.as_ref()
        && let Some(access) = a.auth.web_access.as_ref()
        && access.attempt.as_deref().is_some_and(|actual| ct_eq_str(actual,expected))
        && access.current(s,h)
    { return Fault(409,"LOGIN_COMPLETED"); }
    EXPIRED
}

pub(in crate::client) async fn cancel(
    State(s): State<Shared>, h: HeaderMap, Json(v): Json<Value>,
) -> Res<Response> {
    ensure_web(&s)?;
    s.source(&h)?;
    let raw = cookie(&h,&s.name("pending")).map_err(|_| finished(&s,&h,&v))?;
    let attempt = digest(raw.as_bytes());
    if !v["loginAttempt"].as_str().is_some_and(|v| ct_eq_str(v, &attempt)) {
        return Err(Fault(409,"LOGIN_SUPERSEDED"));
    }
    let pending = {
        let mut all = s.pending.lock().unwrap();
        if all.get(&attempt).is_some_and(|v| v.web) { all.remove(&attempt) } else { None }
    };
    let cancelled = s.web.discard(&attempt);
    if let Some(p) = pending {
        if let Some(route) = &p.web_route { s.web.retire_candidate(route); }
        let _ = s.retire_on(&raw,p.web_route.as_ref()).await;
    } else if !cancelled { return Err(finished(&s,&h,&v)); }
    let mut r = Json(json!({"cancelled":true})).into_response();
    clear_attempt(&s, &mut r);
    Ok(r)
}

impl Gateway {
    pub(in crate::client) fn discard(&self, attempt: &str) -> bool {
        let inflight = self.attempts.lock().unwrap().remove(attempt).is_some();
        let mut stages = self.stages.lock().unwrap();
        let before = stages.len();
        stages.retain(|_, c| c.attempt != attempt);
        inflight || before != stages.len()
    }
}

pub(in crate::client) async fn permissions(
    State(s): State<Shared>, h: HeaderMap,
) -> Res<Response> {
    ensure_web(&s)?;
    top_level(&h)?;
    let id = digest(cookie(&h,&s.name("session"))?.as_bytes());
    let (generation, name, access) = {
        let mut sessions = s.sessions.lock().unwrap();
        let b = sessions.get_mut(&id).ok_or(CHANGED)?;
        if !b.web || !b.expire() { return Err(CHANGED); }
        let a = b.active.as_ref().ok_or(CHANGED)?;
        (b.context,a.name.clone(),a.auth.web_access.clone().ok_or(DENIED)?)
    };
    verify_isolation(&h,access.isolation.as_deref())?;
    if !access.current(&s,&h) || access.local.is_empty() {
        return Ok(page(&s, "本地授权", "<p>这次登录没有有效的本地预允许。</p>".into()));
    }
    let csrf = secret();
    let raw = secret();
    let mut form = format!(r#"<p>当前账号为 <strong>{}</strong>。请选择要撤回的项目。</p>
<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{csrf}">"#, escape(&name));
    for perm in &access.local { form.push_str(&checkbox(perm.wire_name(),local_label(*perm),false)); }
    form.push_str(r#"<button type="submit" name="decision" class="primary" value="revoke">撤回所选项目</button>
<button type="submit" name="decision" value="cancel">取消</button></form>"#);
    let mut edits = s.web.edits.lock().unwrap();
    edits.retain(|_, c| c.expires > now() && c.id != id);
    if edits.len() >= 1024 { return Err(LIMIT); }
    edits.insert(digest(raw.as_bytes()),Edit {id,generation,review:access.review,csrf,isolation:access.isolation,expires:now()+TTL});
    let mut r = page(&s,"管理本次登录的本地预允许",form);
    challenge(&s,&mut r,&raw,TTL);
    Ok(r)
}

pub(in crate::client) async fn revoke(
    State(s): State<Shared>, h: HeaderMap, body: axum::body::Bytes,
) -> Res<Response> {
    let mut f = fields(&h, &body)?;
    let edit = s.web.edits.lock().unwrap().remove(&challenge_id(&s,&h)?)
        .filter(|v| v.expires > now()).ok_or(EXPIRED)?;
    verify_isolation(&h,edit.isolation.as_deref())?;
    let decision = token(&mut f,&edit.csrf)?;
    let mut sessions = s.sessions.lock().unwrap();
    let b = sessions.get_mut(&edit.id).ok_or(CHANGED)?;
    if !b.web || !b.expire() || b.context != edit.generation { return Err(CHANGED); }
    let current = b.active.as_mut().ok_or(CHANGED)?.auth.web_access.as_mut().ok_or(DENIED)?;
    if current.review != edit.review { return Err(CHANGED); }
    if decision == "cancel" {
        current.finish_review(true);
        let mut r = page(&s,"未更改权限","<p>可以关闭此页。</p>".into());
        challenge(&s,&mut r,"",0);
        return Ok(r);
    }
    if decision != "revoke" { return Err(DENIED); }
    let mut next = current.clone();
    for (name,value) in f {
        let perm = LoginPermission::from_wire_name(&name).map_err(|_|DENIED)?;
        if value != "1" { return Err(DENIED); }
        next.withdraw(perm)?;
    }
    next.finish_review(false);
    *current = next;
    let mut response = page(&s,"已更新本地授权","<p>已撤回所选的预允许，可以关闭此页。</p>".into());
    challenge(&s,&mut response,"",0);
    Ok(response)
}
