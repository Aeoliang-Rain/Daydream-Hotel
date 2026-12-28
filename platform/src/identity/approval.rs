//! Separate, top-level, no-script identity origin. A browser must prove
//! possession of the authenticated visit. An RPC prompt UUID is insufficient.
use super::*;
use crate::privacy::{self, APPROVAL, PROMPT};
use axum::{Form, response::Html};
use serde_json::Value;
use std::sync::OnceLock;
use tokio::sync::Semaphore;
use uuid::Uuid;

struct Activation {
    id: Uuid,
    operation: String,
    expires: u64,
}
#[derive(Default)]
pub(super) struct Activations(Mutex<HashMap<String, Activation>>);

pub(super) fn complete(
    g: &Gateway,
    l: &Login,
    operation: &str,
    response: &mut Response,
) -> Res<()> {
    let Some(key) = g.visit_key.as_ref() else {
        return Ok(());
    };
    let Some((instance, product, _)) = l.request.as_ref() else {
        return Ok(());
    };
    if !matches!(*product, "traveler" | "studio" | "admin") || (l.web && l.mode == "internal") {
        return Ok(());
    }
    let authorization = allowed_url(g, &l.authorize)?;
    let mut ids = authorization
        .query_pairs()
        .filter(|(k, _)| k == "client_id");
    let client = ids.next().ok_or_else(deny)?.1;
    if ids.next().is_some()
        || client.is_empty()
        || client.len() > 256
        || client.chars().any(char::is_control)
    {
        return Err(deny());
    }
    let issued = now();
    let proof = privacy::sign(
        key,
        "login",
        &json!([
            instance, product, operation, l.mode, g.origin, l.web, issued, client
        ]),
    );
    *l.interaction.lock().unwrap() = Some(format!("{issued}.{proof}"));
    if l.mode == "external" {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie(key, operation, "external")?);
    }
    Ok(())
}

fn cookie(key: &ring::hmac::Key, operation: &str, mode: &str) -> Res<HeaderValue> {
    let name = privacy::cookie_name(operation);
    let value = privacy::sign(key, "browser", &json!([operation, mode]));
    let duration = if mode == "external" { 3600 } else { 180 };
    let mut header = HeaderValue::from_str(&format!(
        "{name}={value}; Max-Age={duration}; Path=/; Secure; HttpOnly; SameSite=Lax"
    ))
    .map_err(|_| deny())?;
    header.set_sensitive(true);
    Ok(header)
}
fn attribute<'a>(h: &'a HeaderMap, k: &str) -> Res<&'a str> {
    h.get(k).and_then(|v| v.to_str().ok()).ok_or_else(deny)
}
fn proof_cookie<'a>(h: &'a HeaderMap, operation: &str) -> Res<&'a str> {
    let name = privacy::cookie_name(operation);
    let mut values = h
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|x| x.to_str().ok())
        .flat_map(|x| x.split(';'))
        .filter_map(|x| x.trim().split_once('='))
        .filter(|(k, _)| *k == name);
    let first = values.next().ok_or_else(deny)?.1;
    if values.next().is_some() {
        return Err(deny());
    }
    Ok(first)
}

async fn forward(g: &Gateway, body: Value) -> Res<Value> {
    let key = g.visit_key.as_ref().ok_or_else(deny)?;
    let target = env::var("PRIVACY_HOTEL_ENTRY")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| env::var("HOTEL_ENTRY").ok().filter(|v| !v.trim().is_empty()))
        .ok_or(Fault(503, "PRIVACY_HOTEL_ENTRY_UNCONFIGURED"))?;
    let url = web_url(&target).map_err(|_| Fault(503, "PRIVACY_HOTEL_ENTRY_UNCONFIGURED"))?;
    if url.origin().ascii_serialization() == g.origin || url.path() != "/" {
        return Err(Fault(503, "PRIVACY_HOTEL_ENTRY_UNCONFIGURED"));
    }
    // Reuse shared hotel_http client without identity provider routing credentials.
    let result = g
        .hotel_http
        .post(url.join("/private/cloud-approval").map_err(|_| deny())?)
        .header(privacy::PRIVATE, privacy::sign(key, "gateway", &body))
        .json(&body)
        .send()
        .await?;
    if !result.status().is_success() {
        return Err(deny());
    }
    Ok(result.json().await?)
}

fn has_valid_privacy_cookie(h: &HeaderMap) -> bool {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|x| x.to_str().ok())
        .flat_map(|x| x.split(';'))
        .filter_map(|x| x.trim().split_once('='))
        .any(|(name, value)| {
            name.strip_prefix("__Host-ddh-privacy-")
                .is_some_and(|hex| {
                    hex.len() == 24
                        && hex
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
                && value.len() == 43
                && URL_SAFE_NO_PAD
                    .decode(value)
                    .is_ok_and(|bytes| bytes.len() == 32)
        })
}

/// Fail-closed local pre-check run BEFORE contacting `hotel /private/cloud-approval`.
/// Rejects unauthenticated public floods locally without spending hotel DB pool slots.
fn pre_auth(
    g: &Gateway,
    peer: Option<PeerAddr>,
    h: &HeaderMap,
    id: Uuid,
    scope: Option<&axum::Extension<Isolated>>,
    initial: bool,
) -> Res<()> {
    if let Some(bound) = scope {
        if bound.0.0 != id {
            return Err(deny());
        }
        return Ok(());
    }
    if initial && h.contains_key(APPROVAL) {
        let proof = attribute(h, APPROVAL)?;
        let entries = g.activations.0.lock().unwrap();
        let valid = entries
            .get(&digest(proof.as_bytes()))
            .is_some_and(|grant| grant.id == id && grant.expires > now());
        if !valid {
            return Err(deny());
        }
    } else if !has_valid_privacy_cookie(h) {
        return Err(deny());
    }
    if !g.approval_rate.allow(client_ip(peer, h)) {
        return Err(Fault(429, "PRIVACY_LIMIT"));
    }
    Ok(())
}

async fn show(g: &Gateway, id: Uuid) -> Res<Value> {
    forward(g, json!({"action":"show","id":id,"issued":now()})).await
}

async fn show_manage(g: &Gateway, id: Uuid) -> Res<Value> {
    forward(g, json!({"action":"manage_show","id":id,"issued":now()})).await
}

fn prompt_matches_caller(caller_product: &str, transport: &str, op: &str, info: &Value) -> bool {
    let prompt_product = info["product"].as_str().or_else(|| {
        if info["kind"] == "manage" {
            info["display"]["product"].as_str()
        } else {
            Some("traveler")
        }
    });
    prompt_product == Some(caller_product)
        && info["mode"] == "internal"
        && info["transport"] == transport
        && info["operation"]
            .as_str()
            .is_some_and(|actual| ct_eq_str(actual, op))
}

#[derive(Clone)]
struct Isolated(Uuid, String);
async fn internal(g: &Gateway, h: &HeaderMap, transport: &str) -> Res<Isolated> {
    let caller_product = super::caller_product(h).ok_or_else(deny)?;
    let id: Uuid = attribute(h, PROMPT)?.parse().map_err(|_| deny())?;
    let op = attribute(h, "x-hotel-operation")?;
    let info = match show(g, id).await {
        Ok(v) => v,
        Err(Fault(503, code)) => return Err(Fault(503, code)),
        Err(_) => show_manage(g, id).await?,
    };
    if !prompt_matches_caller(caller_product, transport, op, &info) {
        return Err(deny());
    }
    Ok(Isolated(id, op.to_owned()))
}
pub(super) async fn activate(State(g): State<Shared>, h: HeaderMap) -> Res<Response> {
    let Isolated(id, operation) = internal(&g, &h, "direct").await?;
    let mut entries = g.activations.0.lock().unwrap();
    entries.retain(|_, e| e.expires > now());
    if entries.len() >= 1024 {
        return Err(Fault(429, "PRIVACY_LIMIT"));
    }
    let proof = secret();
    entries.insert(
        digest(proof.as_bytes()),
        Activation {
            id,
            operation,
            expires: now() + 60,
        },
    );
    let mut out = StatusCode::NO_CONTENT.into_response();
    let mut value = HeaderValue::from_str(&proof).map_err(|_| deny())?;
    value.set_sensitive(true);
    out.headers_mut().insert(APPROVAL, value);
    Ok(out)
}
pub(super) async fn tunnel(
    State(g): State<Shared>,
    mut req: axum::extract::Request,
) -> Res<Response> {
    if !channel_server::requested(&req) {
        return Err(deny());
    }
    let accept = g
        .tls
        .clone()
        .ok_or(Fault(503, "IDENTITY_TLS_NOT_CONFIGURED"))?;
    let isolated = internal(&g, req.headers(), "tunnel").await?;
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let slot = SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(128)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault(429, "PRIVACY_LIMIT"))?;
    let pending = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let _slot = slot;
        let _ = tokio::time::timeout(Duration::from_secs(180), async move {
            use hyper_util::{
                rt::{TokioIo, TokioTimer},
                service::TowerToHyperService,
            };
            let Ok(raw) = pending.await else {
                return;
            };
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(12), accept.accept(TokioIo::new(raw)))
                    .await
            else {
                return;
            };
            let app = routes()
                .layer(axum::Extension(isolated))
                .with_state::<()>(g);
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(65536)
                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
                .await;
        })
        .await;
    });
    Ok(channel_server::switching())
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/_ddh/privacy/{id}", get(page).post(submit))
        .route("/_ddh/manage/{id}", get(manage_page).post(manage_submit))
        .route("/_ddh/privacy-assets/{file}", get(asset))
        .layer(axum::extract::DefaultBodyLimit::max(4096))
}
fn asset_response(file: &str) -> Res<Response> {
    let (ty, bytes, is_svg): (&str, &'static [u8], bool) = match file {
        "hotel.woff2" => ("font/woff2", include_bytes!("../../identity/hotel.woff2"), false),
        "logo.svg" => (
            "image/svg+xml",
            include_bytes!("../../../apps/web/v2/art/icon.svg"),
            true,
        ),
        _ => return Err(deny()),
    };
    let mut response = (
        [
            (header::CONTENT_TYPE, ty),
            (header::CACHE_CONTROL, "private, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response();
    response.headers_mut().insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    if is_svg {
        response.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
    }
    Ok(response)
}
async fn asset(State(g): State<Shared>, h: HeaderMap, Path(file): Path<String>) -> Res<Response> {
    check_host(&g, &h)?;
    asset_response(&file)
}
fn verify(
    g: &Gateway,
    h: &HeaderMap,
    id: Uuid,
    scope: Option<&axum::Extension<Isolated>>,
    info: &Value,
    initial: bool,
) -> Res<Option<HeaderValue>> {
    check_host(g, h)?;
    let key = g.visit_key.as_ref().ok_or_else(deny)?;
    let operation = info["operation"].as_str().ok_or_else(deny)?;
    let mode = info["mode"].as_str().ok_or_else(deny)?;
    if info["transport"] == "tunnel" {
        if mode != "internal"
            || !scope.is_some_and(|v| v.0.0 == id && ct_eq_str(&v.0.1, operation))
        {
            return Err(deny());
        }
        return Ok(None);
    }
    if scope.is_some() {
        return Err(deny());
    }
    if initial && mode == "internal" && h.contains_key(APPROVAL) {
        let proof = attribute(h, APPROVAL)?;
        let grant = g
            .activations
            .0
            .lock()
            .unwrap()
            .remove(&digest(proof.as_bytes()))
            .ok_or_else(deny)?;
        if grant.id != id || !ct_eq_str(&grant.operation, operation) || grant.expires <= now() {
            return Err(deny());
        }
        return Ok(Some(cookie(key, operation, mode)?));
    }
    privacy::verify(
        key,
        "browser",
        &json!([operation, mode]),
        proof_cookie(h, operation)?,
    )?;
    Ok(None)
}

fn escape_str(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn escape(v: &Value) -> String {
    escape_str(v.as_str().unwrap_or_default())
}
fn render(body: String) -> Response {
    render_with_header("酒店隐私授权", "云端隐私授权", body)
}
fn render_template(template: &str, title: &str, badge: &str, body: &str) -> String {
    let short = title.strip_suffix(" · 白日梦酒店").unwrap_or(title);
    template
        .replace("{{TITLE}}", short)
        .replace("{{HEADER}}", badge)
        .replace("{{BADGE}}", badge)
        .replace(
            "<title>酒店隐私授权 · 白日梦酒店</title>",
            &format!("<title>{short} · 白日梦酒店</title>"),
        )
        .replace("<span>云端隐私授权</span>", &format!("<span>{badge}</span>"))
        .replace("{{CONTENT}}", body)
}
fn render_with_header(title: &str, badge: &str, body: String) -> Response {
    let markup = render_template(include_str!("../../identity/privacy.html"), title, badge, &body);
    let mut response = Html(markup).into_response();
    for (key, value) in [
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(key, HeaderValue::from_static(value));
    }
    response
}

fn render_prompt_body(d: &Value, token: &str) -> Res<String> {
    if d["operation"] == "fileShare" {
        let format_list = |v: &Value| -> String {
            let list = v
                .as_array()
                .map(|a| a.iter().map(escape).collect::<Vec<_>>())
                .unwrap_or_default();
            if list.is_empty() {
                "无".to_owned()
            } else {
                list.join("、")
            }
        };
        let linked = d
            .get("linked")
            .and_then(Value::as_str)
            .map(|s| escape(&json!(s)))
            .unwrap_or_else(|| "无".to_owned());
        return Ok(format!(
            r#"<h1>确认共享隐私文件</h1>
<p class="warn danger">此操作将向其他成员开放云端私有文件的访问权限，仅支持逐次确认，不会被免提醒偏好自动放行。</p>
<p>「{}」申请在云端文件夹「{}」中修改文件共享权限（fileShare）。请核对目标文件与受众范围。</p>
<dl><dt>目标文件</dt><dd>{} <br><small>文件编号 {}</small></dd>
<dt>独立受众（independent）</dt><dd>{}</dd>
<dt>关联记录（linked）</dt><dd>{linked}</dd>
<dt>关联上限受众（ceiling）</dt><dd>{}</dd>
<dt>客户端</dt><dd>{} · 设备与客户端版本未经独立核验</dd>
<dt>唯一业务消费者（梦境本地后端）</dt><dd>梦境本地后端<br><small>本地后端摘要 {}</small></dd>
<dt>当前前端实例</dt><dd>{}（{}）<br><small>前端组件摘要 {}</small></dd></dl>
<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{token}">
<button name="choice" value="once" class="danger">单次确认共享</button>
<button name="choice" value="cancel" class="cancel">取消本次共享</button></form>"#,
            escape(&d["title"]),
            escape(&d["label"]),
            escape(&d["fileName"]),
            escape(&d["fileId"]),
            format_list(&d["independent"]),
            format_list(&d["ceiling"]),
            escape(&d["client"]),
            escape(&d["localDigest"]),
            escape(&d["frontend"]),
            escape(&d["source"]),
            escape(&d["sha256"]),
        ));
    }
    let kind = if d["kind"] == "folder" {
        "文件夹"
    } else {
        "数据库"
    };
    let trust = if d["upgraded"] == true {
        "<p class=\"warn\">梦境已升级，请重新确认。升级后原有永久授权已失效，请重新核对梦境本地后端摘要。</p>"
    } else if d["trustChanged"] == true {
        "<p class=\"warn\">读取环境已更改。请重新核对当前客户端与梦境本地后端。</p>"
    } else {
        ""
    };
    let items = d["contents"]
        .as_array()
        .ok_or_else(deny)?
        .iter()
        .map(escape)
        .collect::<Vec<_>>()
        .join("、");
    Ok(format!(
        r#"<h1>即将读取隐私数据</h1>{trust}
<p>「{}」申请由梦境本地后端读取云端{kind}「{}」，用于{}。请确认你信任当前客户端与梦境本地后端。</p>
<dl><dt>造梦者声明 · 包含内容</dt><dd>{items}</dd>
<dt>客户端</dt><dd>{} · 设备与客户端版本未经独立核验</dd>
<dt>唯一业务消费者（梦境本地后端）</dt><dd>梦境本地后端<br><small>本地后端摘要 {}</small></dd>
<dt>当前前端实例</dt><dd>{}（{}）<br><small>前端组件摘要 {}</small></dd>
<dt>负责提醒</dt><dd>酒店服务端</dd></dl>
<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{token}">
<button name="choice" value="once">单次</button><button name="choice" value="running">单运行</button>
<button name="choice" value="remember" class="danger">永久</button>
<p class="warn danger">不再问（危险：梦境升级或撤销后会失效）</p>
<button name="choice" value="cancel" class="cancel">取消本次读取</button></form>"#,
        escape(&d["title"]),
        escape(&d["label"]),
        escape(&d["purpose"]),
        escape(&d["client"]),
        escape(&d["localDigest"]),
        escape(&d["frontend"]),
        escape(&d["source"]),
        escape(&d["sha256"])
    ))
}

async fn page(
    State(g): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    scope: Option<axum::Extension<Isolated>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> Res<Response> {
    check_host(&g, &h)?;
    if h.get("sec-fetch-dest").is_some_and(|s| s != "document") {
        return Err(deny());
    }
    pre_auth(&g, peer.map(|p| p.0), &h, id, scope.as_ref(), true)?;
    let info = show(&g, id).await?;
    let set = verify(&g, &h, id, scope.as_ref(), &info, true)?;
    let key = g.visit_key.as_ref().ok_or_else(deny)?;
    let token = privacy::sign(
        key,
        "choice",
        &json!([id, info["operation"], info["display"]]),
    );
    let body = render_prompt_body(&info["display"], &token)?;
    let mut out = render(body);
    if let Some(cookie) = set {
        out.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    choice: String,
    csrf: String,
}
async fn submit(
    State(g): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    scope: Option<axum::Extension<Isolated>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Form(answer): Form<Answer>,
) -> Res<Response> {
    check_host(&g, &h)?;
    check(&h, "origin", &g.origin)?;
    if h.get("sec-fetch-site").is_some_and(|s| s != "same-origin")
        || h.get("sec-fetch-dest").is_some_and(|s| s != "document")
    {
        return Err(deny());
    }
    pre_auth(&g, peer.map(|p| p.0), &h, id, scope.as_ref(), false)?;
    let info = show(&g, id).await?;
    verify(&g, &h, id, scope.as_ref(), &info, false)?;
    let key = g.visit_key.as_ref().ok_or_else(deny)?;
    privacy::verify(
        key,
        "choice",
        &json!([id, info["operation"], info["display"]]),
        &answer.csrf,
    )?;
    let out=forward(&g,json!({"id":id,"action":"choose","issued":now(),"operation":info["operation"],"choice":answer.choice})).await?;
    if out["saved"] != true {
        return Err(deny());
    }
    let note = if answer.choice == "cancel" {
        "已取消本次读取"
    } else {
        "已确认本次读取"
    };
    Ok(render(format!(
        "<h1>{note}</h1><p>可以关闭此页，返回酒店。</p>"
    )))
}

fn cloud_cap_label(cap: &str) -> &'static str {
    match cap {
        "cloudPrivacyRead" => "云端隐私读取（高风险）",
        "payment" => "付费与扣费（高风险）",
        "destructiveDelete" => "不可逆删除（高风险）",
        "outboundSend" => "代为对外发送（高风险）",
        "crossDreamDelegation" => "跨梦境委托（高风险）",
        "studioPublish" => "造梦空间发布与上架（高风险）",
        _ => "云端权限",
    }
}

fn preset_label_zh(preset: &str) -> &'static str {
    match preset {
        "temporary" => "临时",
        "incognito" => "无痕",
        "script" => "脚本（含 AI）",
        "custom" => "自定义",
        _ => "个人",
    }
}

fn render_manage_body(d: &Value, token: &str) -> String {
    let preset = preset_label_zh(d["preset"].as_str().unwrap_or("personal"));
    let product = match d["product"].as_str() {
        Some("studio") => "造梦空间",
        Some("admin") => "白日梦酒店后台",
        _ => "白日梦酒店",
    };
    let mut caps_html = String::new();
    let allowed = d["cloudAllowed"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    if allowed.is_empty() {
        caps_html.push_str("<p>本次登录当前未开启任何云端高风险预选权限。</p>");
    } else {
        for cap in &allowed {
            let cap_escaped = escape_str(cap);
            caps_html.push_str(&format!(
                r#"<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="op" value="revoke_login"><input type="hidden" name="scope" value="{cap_escaped}"><button type="submit">撤销 · {}</button></form>"#,
                cloud_cap_label(cap)
            ));
        }
        caps_html.push_str(&format!(
            r#"<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="op" value="revoke_login"><input type="hidden" name="scope" value="all"><button type="submit" class="danger">一键关闭本次登录全部云端预选</button></form>"#
        ));
    }

    let mut prefs_html = String::new();
    let prefs = d["preferences"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if prefs.is_empty() {
        prefs_html.push_str("<p>当前没有已记住的云端永久免提醒偏好。</p>");
    } else {
        for item in &prefs {
            let obj = escape(&item["object"]);
            let title = escape(&item["title"]);
            let res = escape(&item["resource"]);
            let purpose = escape(&item["declaration"]["purpose"]);
            prefs_html.push_str(&format!(
                r#"<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="op" value="forget_privacy"><input type="hidden" name="object" value="{obj}"><p><strong>{title} · {res}</strong>（用途：{purpose}）</p><button type="submit" class="danger">清除永久免提醒并轮换同步密钥</button></form>"#
            ));
        }
    }

    format!(
        r#"<h1>独立云端权限与隐私管理</h1>
<p>当前应用：{product} · 当前预设：<strong>{preset}</strong>（仅限本次登录）。普通业务前端无权直接改权或清除永久免提醒，所有撤销仅在此高一级受信页面生效。</p>
<section><h2>本次登录云端预选权限</h2>{caps_html}</section>
<section><h2>云端永久免提醒偏好</h2>{prefs_html}</section>
<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="op" value="cancel"><button type="submit" class="cancel">取消本次修改</button></form>"#
    )
}

async fn manage_page(
    State(g): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    scope: Option<axum::Extension<Isolated>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> Res<Response> {
    check_host(&g, &h)?;
    if h.get("sec-fetch-dest").is_some_and(|s| s != "document") {
        return Err(deny());
    }
    pre_auth(&g, peer.map(|p| p.0), &h, id, scope.as_ref(), true)?;
    let info = show_manage(&g, id).await?;
    let set = verify(&g, &h, id, scope.as_ref(), &info, true)?;
    let key = g.visit_key.as_ref().ok_or_else(deny)?;
    let token = privacy::sign(
        key,
        "manage",
        &json!([id, info["operation"], info["display"]]),
    );
    let body = render_manage_body(&info["display"], &token);
    let mut out = render_with_header("云端权限与隐私管理", "云端权限管理", body);
    if let Some(cookie) = set {
        out.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManageAnswer {
    op: String,
    csrf: String,
    scope: Option<String>,
    object: Option<String>,
}

async fn manage_submit(
    State(g): State<Shared>,
    peer: Option<axum::Extension<PeerAddr>>,
    scope: Option<axum::Extension<Isolated>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    Form(answer): Form<ManageAnswer>,
) -> Res<Response> {
    check_host(&g, &h)?;
    check(&h, "origin", &g.origin)?;
    if h.get("sec-fetch-site").is_some_and(|s| s != "same-origin")
        || h.get("sec-fetch-dest").is_some_and(|s| s != "document")
    {
        return Err(deny());
    }
    pre_auth(&g, peer.map(|p| p.0), &h, id, scope.as_ref(), false)?;
    let info = show_manage(&g, id).await?;
    verify(&g, &h, id, scope.as_ref(), &info, false)?;
    let key = g.visit_key.as_ref().ok_or_else(deny)?;
    privacy::verify(
        key,
        "manage",
        &json!([id, info["operation"], info["display"]]),
        &answer.csrf,
    )?;
    let mut payload = json!({
        "id": id,
        "action": "manage_apply",
        "issued": now(),
        "operation": info["operation"],
        "op": answer.op,
    });
    if let Some(s) = answer.scope {
        payload["scope"] = json!(s);
    }
    if let Some(o) = answer.object {
        payload["object"] = json!(o);
    }
    let out = forward(&g, payload).await?;
    if out["saved"] != true {
        return Err(deny());
    }
    Ok(render_with_header(
        "云端权限与隐私管理",
        "云端权限管理",
        render_manage_done_body(&answer.op),
    ))
}

fn render_manage_done_body(op: &str) -> String {
    let (note, badge_cls, icon_svg) = if op == "cancel" {
        (
            "已取消权限管理",
            "done-badge neutral",
            "<svg width=\"22\" height=\"22\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"10\" cy=\"10\" r=\"7.5\" stroke=\"currentColor\" stroke-width=\"1.6\"/><path d=\"M10 6.5v4.5M10 13.5h.01\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\"/></svg>",
        )
    } else if op == "forget_privacy" {
        (
            "已清除永久免提醒并轮换同步密钥",
            "done-badge",
            "<svg width=\"22\" height=\"22\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><path d=\"m5.5 10.4 3.1 3.1 6-6.6\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        )
    } else {
        (
            "已撤销所选云端权限",
            "done-badge",
            "<svg width=\"22\" height=\"22\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><path d=\"m5.5 10.4 3.1 3.1 6-6.6\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        )
    };
    let message = if op == "cancel" {
        "本次操作没有修改权限或提醒偏好。请关闭此标签页或窗口，返回酒店查看状态。"
    } else {
        "请关闭此标签页或窗口，返回酒店查看更新后的状态。"
    };
    format!(
        "<section class=\"done-card\" role=\"status\"><div class=\"{badge_cls}\">{icon_svg}</div><h1>{note}</h1><p>{message}</p></section>"
    )
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn confirmation_has_an_origin_but_no_referring_path() {
        let response = super::render("<form method=\"post\"></form>".to_owned());
        let csp = response.headers()["content-security-policy"]
            .to_str()
            .unwrap();
        for directive in [
            "default-src 'none'",
            "script-src 'none'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ] {
            assert!(csp.split(';').any(|v| v.trim() == directive));
        }
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let (head, _) = text.split_once("</head>").unwrap();
        assert_eq!(head.matches("name=\"referrer\"").count(), 1);
        assert!(head.contains("<meta name=\"referrer\" content=\"strict-origin\">"));
        assert!(head.contains("<link rel=\"icon\" type=\"image/svg+xml\" href=\"/_ddh/privacy-assets/logo.svg\">"));

        let done_body = super::render_manage_done_body("revoke_cloud");
        assert!(done_body.contains("class=\"done-card\""));
        assert!(done_body.contains("class=\"done-badge\""));
        assert!(done_body.contains("<svg "));
        assert!(done_body.contains("已撤销所选云端权限"));
        assert!(!done_body.contains("<script"));
        let cancel_body = super::render_manage_done_body("cancel");
        assert!(cancel_body.contains("class=\"done-badge neutral\""));
        assert!(cancel_body.contains("已取消权限管理"));
        assert!(cancel_body.contains("本次操作没有修改权限或提醒偏好"));
        assert!(cancel_body.contains("关闭此标签页或窗口"));
        assert!(!cancel_body.contains("<script"));
        assert!(!cancel_body.contains("<form"));
    }

    #[test]
    fn prompt_renders_upgrade_warning_local_digest_and_three_r11_buttons() {
        let display = serde_json::json!({
            "title": "私密日记",
            "label": "日记本",
            "kind": "database",
            "purpose": "同步个人记录",
            "contents": ["日记正文", "<script>x</script>"],
            "client": "酒店原生客户端后端 · desktop",
            "frontend": "大字视图",
            "source": "large",
            "sha256": "fe_sha_123",
            "localDigest": "local_backend_digest_abc",
            "upgraded": true,
            "trustChanged": true,
            "other": true,
        });
        let html = super::render_prompt_body(&display, "csrf-tok").unwrap();
        assert!(html.contains("梦境已升级，请重新确认"));
        assert!(html.contains("local_backend_digest_abc"));
        assert!(html.contains("唯一业务消费者（梦境本地后端）"));
        assert!(!html.contains("替代前端"));
        assert!(html.contains(r#"value="once">单次</button>"#));
        assert!(html.contains(r#"value="running">单运行</button>"#));
        assert!(html.contains(r#"value="remember""#));
        assert!(html.contains(">永久</button>"));
        assert!(html.contains("不再问（危险：梦境升级或撤销后会失效）"));
        assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(!html.contains("<script>"));
        // UI-04: no inline #c62828 style attributes; uses semantic .danger classes instead.
        assert!(!html.contains("#c62828"));
        assert!(html.contains(r#"class="warn danger""#));

        // SEC-03: fileShare prompt displays file details and only once/cancel choices.
        let share = serde_json::json!({
            "operation": "fileShare",
            "title": "私密相册",
            "label": "旅行照片",
            "fileId": "11111111-1111-4111-8111-111111111111",
            "fileName": "sunset.jpg",
            "independent": ["22222222-2222-4222-8222-222222222222"],
            "linked": null,
            "ceiling": [],
            "client": "酒店原生客户端后端 · desktop",
            "frontend": "主视图",
            "source": "main",
            "sha256": "fe_sha_123",
            "localDigest": "local_backend_digest_abc",
            "onlyOnce": true,
        });
        let share_html = super::render_prompt_body(&share, "csrf-share").unwrap();
        assert!(share_html.contains("fileShare"));
        assert!(share_html.contains("sunset.jpg"));
        assert!(share_html.contains("22222222-2222-4222-8222-222222222222"));
        assert!(share_html.contains(r#"value="once""#));
        assert!(share_html.contains(r#"value="cancel""#));
        assert!(!share_html.contains(r#"value="running""#));
        assert!(!share_html.contains(r#"value="remember""#));
    }

    #[tokio::test]
    async fn manage_header_parameterizes_title_and_badge_and_cookie_precheck_rejects_unauthenticated() {
        let resp = super::render_with_header(
            "云端权限与隐私管理",
            "云端权限管理",
            "<h1>管理</h1>".to_owned(),
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("<title>云端权限与隐私管理 · 白日梦酒店</title>"));
        assert!(!text.contains("白日梦酒店 · 白日梦酒店"));
        assert!(text.contains("<span>云端权限管理</span>"));

        // Verify post-merge template with `{{TITLE}} · 白日梦酒店` does not duplicate suffix.
        let merged = super::render_template(
            "<title>{{TITLE}} · 白日梦酒店</title><span>{{HEADER}}</span>{{CONTENT}}",
            "云端权限与隐私管理",
            "云端权限管理",
            "<h1>管理</h1>",
        );
        assert!(merged.contains("<title>云端权限与隐私管理 · 白日梦酒店</title>"));
        assert!(!merged.contains("白日梦酒店 · 白日梦酒店"));
        assert!(merged.contains("<span>云端权限管理</span>"));

        let mut h = axum::http::HeaderMap::new();
        assert!(!super::has_valid_privacy_cookie(&h));
        h.insert(
            axum::http::header::COOKIE,
            "__Host-ddh-privacy-invalid=bad".parse().unwrap(),
        );
        assert!(!super::has_valid_privacy_cookie(&h));
        let valid_tag = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [3u8; 32],
        );
        h.insert(
            axum::http::header::COOKIE,
            format!("__Host-ddh-privacy-0123456789abcdef01234567={valid_tag}")
                .parse()
                .unwrap(),
        );
        assert!(super::has_valid_privacy_cookie(&h));
    }

    #[test]
    fn manage_page_renders_per_item_cloud_revoke_and_permanent_forget_without_scripts() {
        let display = serde_json::json!({
            "product": "studio",
            "preset": "custom",
            "cloudAllowed": ["cloudPrivacyRead", "studioPublish"],
            "preferences": [
                {
                    "object": "11111111-1111-4111-8111-111111111111",
                    "title": "私密日记",
                    "resource": "journal",
                    "declaration": {"purpose": "个人备份<script>bad</script>"}
                }
            ]
        });
        let html = super::render_manage_body(&display, "csrf-manage-1");
        assert!(html.contains("取消本次修改"));
        assert!(html.contains("造梦空间"));
        assert!(html.contains("自定义"));
        assert!(html.contains(r#"name="scope" value="cloudPrivacyRead""#));
        assert!(html.contains(r#"name="scope" value="studioPublish""#));
        assert!(html.contains(r#"name="scope" value="all""#));
        assert!(html.contains(r#"name="op" value="forget_privacy""#));
        assert!(html.contains("清除永久免提醒并轮换同步密钥"));
        assert!(html.contains("&lt;script&gt;bad&lt;/script&gt;"));
        assert!(!html.contains("<script>"));

        // Capability values in scope hidden inputs must be HTML-escaped.
        let injected = serde_json::json!({
            "product": "admin",
            "preset": "custom",
            "cloudAllowed": [r#"bad"><script>alert(1)</script>"#],
            "preferences": []
        });
        let injected_html = super::render_manage_body(&injected, "csrf-manage-2");
        assert!(!injected_html.contains("<script>"));
        assert!(injected_html.contains(r#"value="bad&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;""#));
    }

    #[test]
    fn internal_product_binding_and_svg_asset_security_headers() {
        let admin_manage = serde_json::json!({
            "kind": "manage",
            "product": "admin",
            "mode": "internal",
            "transport": "direct",
            "operation": "op-abc",
            "display": { "product": "admin" }
        });
        assert!(super::prompt_matches_caller("admin", "direct", "op-abc", &admin_manage));
        assert!(!super::prompt_matches_caller("traveler", "direct", "op-abc", &admin_manage));
        assert!(!super::prompt_matches_caller("studio", "direct", "op-abc", &admin_manage));
        assert!(!super::prompt_matches_caller("admin", "tunnel", "op-abc", &admin_manage));
        assert!(!super::prompt_matches_caller("admin", "direct", "op-other", &admin_manage));

        let read_prompt = serde_json::json!({
            "product": "traveler",
            "mode": "internal",
            "transport": "tunnel",
            "operation": "op-read",
            "display": {}
        });
        assert!(super::prompt_matches_caller("traveler", "tunnel", "op-read", &read_prompt));
        assert!(!super::prompt_matches_caller("admin", "tunnel", "op-read", &read_prompt));
        assert!(!super::prompt_matches_caller("studio", "tunnel", "op-read", &read_prompt));

        // Legacy manage payload without top-level product falls back to display.product.
        let legacy_manage = serde_json::json!({
            "kind": "manage",
            "mode": "internal",
            "transport": "direct",
            "operation": "op-studio",
            "display": { "product": "studio" }
        });
        assert!(super::prompt_matches_caller("studio", "direct", "op-studio", &legacy_manage));
        assert!(!super::prompt_matches_caller("traveler", "direct", "op-studio", &legacy_manage));

        // SVG asset includes nosniff + strict sandbox CSP; font includes nosniff.
        let svg = super::asset_response("logo.svg").unwrap();
        assert_eq!(svg.headers()["content-type"], "image/svg+xml");
        assert_eq!(svg.headers()["x-content-type-options"], "nosniff");
        assert_eq!(
            svg.headers()["content-security-policy"],
            "default-src 'none'; sandbox"
        );
        let font = super::asset_response("hotel.woff2").unwrap();
        assert_eq!(font.headers()["content-type"], "font/woff2");
        assert_eq!(font.headers()["x-content-type-options"], "nosniff");
        assert!(super::asset_response("../secret").is_err());
    }
}
