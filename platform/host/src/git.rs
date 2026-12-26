//! Git's Basic password is a local capability. Do not carry Authorization,
// redirects, peer cookies or arbitrary headers across this boundary.
use super::*;
use axum::body::Bytes;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

const LIMIT: usize = 16 * 1024 * 1024;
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
            "list" | "grant" | "inspect" | "prepareCreate" | "revoke" | "create"
        )
    {
        return Err(denied());
    }
    let id = uuid::Uuid::new_v4().to_string();
    let (request, context) = {
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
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
        (target(c, metadata)?, c.binding.generation.clone())
    };
    let result = request.send().await.map_err(|_| upstream())?;
    if !result.status().is_success() {
        return Err(denied());
    }
    let binding = parse(result).await?;
    let (mut out, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = lock
            .as_mut()
            .filter(|c| c.binding.generation == context && c.session.is_some())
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
        if let Some(c) = lock
            .as_mut()
            .filter(|c| c.binding.generation == context)
        {
            let _ = c.binding.git.revoke(&out);
        }
        out["token"] = Value::Null;
        return Err(error);
    }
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

    let payload = if info {
        Bytes::new()
    } else {
        axum::body::to_bytes(request.into_body(), LIMIT)
            .await
            .map_err(|_| denied())?
    };
    let (out, context, _slot, id, sync_plan) = {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        let (metadata, slot, id) = c.binding.git.start(&verifier(token), &repository, op)?;
        let out = target(c, metadata)?;
        let sync_plan = c.binding.prepare_sync_git()?;
        (out, c.binding.generation.clone(), slot, id, sync_plan)
    };
    profiles::Binding::sync_git_async(sync_plan).await?;
    let current = || async {
        if s.connection.lock().await.as_ref().is_some_and(|c| {
            c.binding.generation == context
                && c.session.is_some()
                && !c.disconnected
                && c.binding.git.valid(&id)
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
