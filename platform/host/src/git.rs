//! Git's Basic password is a local capability. Do not carry Authorization,
// redirects, peer cookies or arbitrary headers across this boundary.
use super::*;
use axum::body::Bytes;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

const LIMIT: usize = 16 * 1024 * 1024;
// Serialize snapshot construction through disk commit. Otherwise a delayed
// transfer could overwrite a subsequent revocation after a profile restart.
static WRITE_BOOK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn denied() -> (StatusCode, Json<Value>) {
    fail(StatusCode::FORBIDDEN, "GIT_DENIED")
}
fn verifier(token: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, token)
        .as_ref()
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect()
}
fn target(c: &Connection, metadata: Value) -> Outcome<reqwest::RequestBuilder> {
    if c.disconnected || c.binding.owner.is_none() {
        return Err(signed_out());
    }
    c.binding.services.require(crate::Service::Repository)?;
    let cookie = c.session.as_deref().ok_or_else(signed_out)?;
    let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&metadata).map_err(|_| bad())?);
    if encoded.len() > 4096 {
        return Err(bad());
    }
    let mut git = HeaderValue::from_str(&encoded).map_err(|_| bad())?;
    git.set_sensitive(true);
    Ok(c.http
        .post(format!("{}/client/git", c.entry))
        .header(header::COOKIE, combine(&c.routing, cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .header("x-daydream-git", git))
}

mod grants;
mod peer;
fn owner(c: &Connection) -> Outcome<&str> {
    c.binding
        .owner
        .as_deref()
        .filter(|_| c.session.is_some() && !c.disconnected)
        .ok_or_else(signed_out)
}
fn confirmation(c: &Connection, d: &Value, create: bool) -> Outcome<String> {
    let user = owner(c)?;
    if d["binding"]["traveler"] != user {
        return Err(denied());
    }
    let heading = format!(
        "酒店 {}\n当前账号 {}\nForgejo {} #{}\n仓库 {}",
        c.entry, user, d["binding"]["login"], d["binding"]["account"], d["scope"]["repository"]
    );
    if create {
        return Ok(format!(
            "{heading}\n使用本次本人授权创建空的私有仓库。不会签发工具令牌。"
        ));
    }
    let identity = c.binding.git.approved_peer(d, user)?;
    let lifetime = match d["lifetime"].as_str() {
        Some("once") => "一次协商与传输，24 小时内有效".to_string(),
        Some("ongoing") => "持续至撤销".to_string(),
        Some("timed") | None => format!("{} 小时", d["hours"].as_u64().unwrap_or(24)),
        _ => return Err(bad()),
    };
    Ok(format!(
        "{heading}\n本机工具备注 {}\n实际进程链 {}\nSHA-256 {}\n读取整个仓库，可写分支 {}，可写标签 {}\n默认分支 {}，期限 {}\n写入可改变仓库内容。Git 授权不包括上架、导出或回档。",
        d["tool"],
        identity.executables.join(" → "),
        identity.digest,
        d["scope"]["branches"],
        d["scope"]["tags"],
        d["binding"]["primary"],
        lifetime
    ))
}

pub(super) use grants::Book;
pub(super) async fn console(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let op = d["op"].as_str().ok_or_else(bad)?;
    if s.product != "studio"
        || !matches!(
            op,
            "list" | "identify" | "grant" | "inspect" | "prepareCreate" | "revoke" | "create"
        )
    {
        return Err(denied());
    }
    let _revoke_guard = if op == "revoke" {
        Some(WRITE_BOOK.lock().await)
    } else {
        None
    };
    let id = uuid::Uuid::new_v4().to_string();
    let (request, context, session, approval) = {
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if op == "identify" {
            let user = owner(c)?.to_string();
            return Ok(Json(
                c.binding
                    .git
                    .prepare(d["repository"].as_str().ok_or_else(bad)?, &user)?,
            ));
        }
        if op == "revoke" {
            c.binding.git.revoke(&d)?;
            let plan = c.binding.prepare_sync_git()?;
            drop(lock);
            profiles::Binding::sync_git_async(plan).await?;
            return Ok(Json(json!({"revoked":true})));
        }
        let operation = match op {
            "grant" => "inspect",
            "list" => "check",
            _ => op,
        };
        let metadata = json!({"op":operation,"scope":d["scope"],"id":id,
          "binding":if op=="create"{d["binding"].clone()}else{Value::Null}});
        let approval = matches!(op, "create" | "grant")
            .then(|| confirmation(c, &d, op == "create"))
            .transpose()?;
        (
            target(c, metadata)?,
            c.binding.generation.clone(),
            c.session_gen,
            approval,
        )
    };
    if let Some(details) = approval {
        let title = if op == "create" {
            "造梦空间 · 创建私有仓库"
        } else {
            "造梦空间 · 授权本机 Git 工具"
        };
        if !crate::choices::confirm_action(title, &details).await {
            return Err(denied());
        }
        let lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock
            .as_ref()
            .filter(|c| c.binding.generation == context && c.session_gen == session)
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if details != confirmation(c, &d, op == "create")? {
            return Err(denied());
        }
    }
    let result = request.send().await.map_err(|_| upstream())?;
    if !result.status().is_success() {
        return Err(denied());
    }
    let binding = parse(result).await?;
    let _grant_guard = if op == "grant" {
        Some(WRITE_BOOK.lock().await)
    } else {
        None
    };
    let (mut out, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = lock
            .as_mut()
            .filter(|c| {
                c.binding.generation == context && c.session_gen == session && owner(c).is_ok()
            })
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if op == "list" {
            let keep = c.binding.keeps_login();
            return Ok(Json(c.binding.git.list(keep)));
        }
        if binding["traveler"].as_str() != c.binding.owner.as_deref() {
            return Err(denied());
        }
        if op != "grant" {
            return Ok(Json(json!({"binding":binding,"created":op=="create"})));
        }
        if d["binding"] != binding {
            return Err(denied());
        }
        let mut random = [0; 32];
        SystemRandom::new().fill(&mut random).map_err(|_| bad())?;
        let key = Zeroizing::new(URL_SAFE_NO_PAD.encode(random));
        let mut out = c.binding.git.grant(&d, verifier(key.as_bytes()), id)?;
        let sync_plan = if out["once"] != true {
            c.binding.prepare_sync_git()?
        } else {
            None
        };
        out["token"] = json!(key.as_str());
        (out, sync_plan)
    };
    if let Err(error) = profiles::Binding::sync_git_async(sync_plan).await {
        let mut lock = s.connection.lock().await;
        if let Some(c) = lock.as_mut().filter(|c| c.binding.generation == context) {
            let _ = c.binding.git.revoke(&out);
        }
        out["token"] = Value::Null;
        return Err(error);
    }
    let lock = s.connection.lock().await;
    let c = lock
        .as_ref()
        .filter(|c| c.binding.generation == context && c.session_gen == session && owner(c).is_ok())
        .ok_or_else(signed_out)?;
    check(&s, &h)?;
    c.binding.verify(&h)?;
    Ok(Json(out))
}
pub(super) async fn transport(
    State(s): State<Shared>,
    request: axum::extract::Request,
) -> Outcome<Response> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let _slot = SLOTS.try_acquire().map_err(|_| denied())?;
    let h = request.headers();
    if s.product != "studio"
        || h.get(header::HOST).and_then(|v| v.to_str().ok())
            != Some(&format!("127.0.0.1:{}", s.port))
        || h.get_all(header::AUTHORIZATION).iter().count() > 1
        || h.keys().any(|k| {
            k.as_str().starts_with("sec-fetch")
                || k.as_str().starts_with("x-")
                || matches!(
                    k.as_str(),
                    "cookie"
                        | "origin"
                        | "referer"
                        | "forwarded"
                        | "proxy-authorization"
                        | "upgrade"
                        | "content-encoding"
                )
        })
    {
        return Err(denied());
    }
    let mut parts = request.uri().path().split('/');
    if parts.next() != Some("") || parts.next() != Some("git") {
        return Err(denied());
    }
    let owner = parts.next().ok_or_else(bad)?;
    let repo = parts
        .next()
        .and_then(|p| p.strip_suffix(".git"))
        .ok_or_else(bad)?;
    let (repo, probe) = repo
        .split_once('~')
        .map_or((repo, None), |(repo, id)| (repo, Some(id)));
    if ![owner, repo].iter().all(|n| {
        !n.is_empty()
            && n.len() <= 100
            && n.bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
    }) {
        return Err(denied());
    }
    let repository = format!("{owner}/{repo}");
    let tail = parts.collect::<Vec<_>>();
    let (op, service, info) = match (
        request.method().as_str(),
        tail.as_slice(),
        request.uri().query(),
    ) {
        ("GET", ["info", "refs"], Some("service=git-upload-pack")) => {
            ("readInfo", "git-upload-pack", true)
        }
        ("GET", ["info", "refs"], Some("service=git-receive-pack")) => {
            ("writeInfo", "git-receive-pack", true)
        }
        ("POST", ["git-upload-pack"], None) => ("read", "git-upload-pack", false),
        ("POST", ["git-receive-pack"], None) => ("write", "git-receive-pack", false),
        _ => return Err(denied()),
    };
    if !info
        && h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
            != Some(&format!("application/x-{service}-request"))
    {
        return Err(denied());
    }
    let address = request
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .ok_or_else(denied)?
        .0;
    if let Some(id) = probe {
        if op != "readInfo" || h.contains_key(header::AUTHORIZATION) {
            return Err(denied());
        }
        let session = {
            let lock = s.connection.lock().await;
            let c = lock.as_ref().ok_or_else(signed_out)?;
            if !c.binding.git.expects(id, self::owner(c)?, &repository) {
                return Err(denied());
            }
            c.session_gen
        };
        let observed = peer::identify(address, s.port).await?;
        let mut lock = s.connection.lock().await;
        let c = lock
            .as_mut()
            .filter(|c| c.session_gen == session)
            .ok_or_else(signed_out)?;
        let user = self::owner(c)?.to_string();
        c.binding
            .git
            .observe(id, &user, &repository, observed.identity)?;
        // No Basic challenge, no Forgejo request, and no repository bytes.
        return Ok((
            StatusCode::FORBIDDEN,
            "Identity recorded. Confirm in Daydream Studio.",
        )
            .into_response());
    }
    let Some(authorization) = h.get(header::AUTHORIZATION) else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"Daydream Studio\"")],
        )
            .into_response());
    };
    let credential = authorization
        .to_str()
        .ok()
        .and_then(|s| s.strip_prefix("Basic "))
        .filter(|v| v.len() <= 160)
        .ok_or_else(denied)?;
    let decoded = Zeroizing::new(STANDARD.decode(credential).map_err(|_| denied())?);
    let token = decoded
        .strip_prefix(b"daydream:")
        .filter(|k| k.len() == 43)
        .ok_or_else(denied)?;

    let hash = verifier(token);
    let session = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        if !c
            .binding
            .git
            .recognizes(&hash, &repository, self::owner(c)?)
        {
            return Err(denied());
        }
        c.session_gen
    };
    let payload = if info {
        Bytes::new()
    } else {
        axum::body::to_bytes(request.into_body(), LIMIT)
            .await
            .map_err(|_| denied())?
    };
    let peer = peer::identify(address, s.port).await?;
    let save = WRITE_BOOK.lock().await;
    let (out, context, _slot, id, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        if c.session_gen != session {
            return Err(denied());
        }
        let user = self::owner(c)?.to_string();
        let (metadata, slot, id) = c.binding.git.start(&hash, &repository, op, &user, &peer)?;
        let out = target(c, metadata)?;
        let sync_plan = c.binding.prepare_sync_git()?;
        (out, c.binding.generation.clone(), slot, id, sync_plan)
    };
    profiles::Binding::sync_git_async(sync_plan).await?;
    drop(save);
    let current = || async {
        if s.connection.lock().await.as_ref().is_some_and(|c| {
            c.binding.generation == context
                && c.session.is_some()
                && !c.disconnected
                && c.session_gen == session
                && self::owner(c).is_ok_and(|user| c.binding.git.valid(&id, user, &peer))
        }) {
            Ok(())
        } else {
            Err(denied())
        }
    };
    current().await?;
    let mut reply = out.body(payload).send().await.map_err(|_| upstream())?;
    let kind = if info { "advertisement" } else { "result" };
    let content = format!("application/x-{service}-{kind}");
    if reply.status() != 200
        || reply
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some(&content)
    {
        return Err(denied());
    }
    let mut buf = Vec::new();
    while let Some(bytes) = reply.chunk().await.map_err(|_| upstream())? {
        if bytes.len() > LIMIT - buf.len() {
            return Err(denied());
        }
        buf.extend_from_slice(&bytes)
    }
    current().await?;
    Ok(([(header::CONTENT_TYPE, content)], buf).into_response())
}
