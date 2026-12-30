//! Developer tools never choose a URL, command, login, cookie or approval.
//! Resolve a signed candidate and confirm the exact review out of process,
//! then submit through the same authenticated hotel RPC as Studio.
use super::*;
use crate::automation::studio::Candidate;

fn denied() -> (StatusCode, Json<Value>) {
    fail(StatusCode::FORBIDDEN, "CANDIDATE_DENIED")
}
fn request(c: &Connection, command: &str, data: Value) -> Outcome<reqwest::RequestBuilder> {
    let cookie = c.session.as_deref().ok_or_else(signed_out)?;
    let mut r = c.http.post(format!("{}/client/rpc", c.entry));
    if let Some(session) = &c.privacy {
        r = r.header("x-hotel-privacy", session.guard.clone());
    }
    if let Some(proof) = &c.visit {
        r = r.header("x-hotel-visit", proof.clone());
    }
    Ok(r.header(header::COOKIE, combine(&c.routing, cookie)?)
        .header("origin", &c.entry)
        .header("x-daydream", "4")
        .json(&json!({"command":command,"data":data})))
}
async fn send(request: reqwest::RequestBuilder) -> Outcome<Value> {
    let reply = request.send().await.map_err(|_| upstream())?;
    let status = reply.status();
    if !status.is_success() {
        return Err(if status.is_client_error() {
            denied()
        } else {
            upstream()
        });
    }
    crate::parse(reply).await
}
fn fields(value: &Value, names: &[&str]) -> Value {
    Value::Object(
        names
            .iter()
            .map(|key| (key.to_string(), value[*key].clone()))
            .collect(),
    )
}
fn digest(value: &Value, lengths: &[usize]) -> bool {
    value.as_str().is_some_and(|s| {
        lengths.contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn summary(raw: &Value, ticket: &Candidate) -> Outcome<Value> {
    if raw["dream"] != ticket.scope["dream"]
        || raw["digest"] != ticket.scope["digest"]
        || !digest(&raw["revision"], &[40, 64])
        || !digest(&raw["inputSha256"], &[64])
        || (!raw["terms"].is_null() && !digest(&raw["terms"], &[64]))
        || (!raw["base"].is_null() && !digest(&raw["base"], &[64]))
        || raw["job"]
            .as_str()
            .is_none_or(|v| uuid::Uuid::parse_str(v).is_err())
    {
        return Err(upstream());
    }
    let mut out = fields(
        raw,
        &[
            "dream",
            "digest",
            "base",
            "job",
            "revision",
            "inputSha256",
            "version",
            "terms",
        ],
    );
    out["host"] = fields(&raw["host"], &["publish", "capabilities"]);
    report_host(&mut out);
    out["instance"] = fields(
        &raw["instance"],
        &["revision", "allowWasm", "allowRust", "rustOnline"],
    );
    out["authorization"] = fields(&raw["authorization"], &["queue", "publish"]);
    out["quota"] = fields(&raw["quota"], &["pending", "limit", "remaining"]);
    out["candidate"] = fields(
        &raw["candidate"],
        &[
            "current",
            "enabled",
            "protocol",
            "input",
            "signed",
            "sourcePolicy",
            "eligible",
            "recheckAtPublish",
        ],
    );
    out["tool"] = json!({
        "publish":ticket.publish && out["base"] == ticket.scope["base"],
        "perMinute":12,"remaining":ticket.remaining,"expiresIn":ticket.expires,
    });
    Ok(out)
}

async fn run_checked(
    s: &Shared,
    ticket: &Candidate,
    op: &str,
    initial: reqwest::RequestBuilder,
) -> Outcome<Value> {
    let verified = summary(&send(initial).await?, ticket)?;
    if op == "capabilities" {
        return Ok(verified);
    }
    if verified["candidate"]["eligible"] != true
        || verified["tool"]["publish"] != true
        || verified["authorization"]["publish"] != true
        || verified["candidate"]["signed"] != true
        || verified["candidate"]["input"] != true
        || !digest(&verified["terms"], &[64])
    {
        return Err(denied());
    }
    let details = {
        let mut lock = s.connection.lock().await;
        let c = studio(&mut lock)?;
        c.automation.studio_current(ticket, c.session_gen, op)?;
        format!(
            "酒店 {}\n账号 {}\n开发工具 {} · 配对码 {}\n梦境 {} · 版本 {}\n当前包 {}\n提交 {}\n构建 {}\n源码 SHA-256 {}\n已验签候选 {}\n发布条款 {}\n将兼容上架此包，旅者可访问新版本。请先核对隐私声明和用途。拒绝或超时会结束本次工具授权。",
            c.entry,
            c.binding.owner.as_deref().ok_or_else(signed_out)?,
            ticket.caller,
            ticket.id,
            verified["dream"],
            verified["version"],
            verified["base"],
            verified["revision"],
            verified["job"],
            verified["inputSha256"],
            verified["digest"],
            verified["terms"],
        )
    };
    if !crate::choices::confirm_action("造梦空间 · 确认上架", &details).await {
        return Err(fail(StatusCode::FORBIDDEN, "TOOL_REFUSED"));
    }
    let publish = {
        let mut lock = s.connection.lock().await;
        let c = studio(&mut lock)?;
        c.automation.studio_current(ticket, c.session_gen, op)?;
        request(
            c,
            "publish",
            json!({
                "dream":verified["dream"],"digest":verified["digest"],"base":verified["base"],
                "policy":"compatible",
                "candidateReview":fields(&verified,&["job","inputSha256","revision","terms"]),
            }),
        )?
    };
    let receipt = send(publish).await?;
    let keys = ["dream", "digest", "job", "revision", "inputSha256", "terms"];
    if fields(&receipt, &keys) != fields(&verified, &keys) {
        return Err(upstream());
    }
    Ok(fields(&receipt, &keys))
}

pub(super) async fn run(s: &Shared, h: &HeaderMap, d: &Value) -> Outcome<Json<Value>> {
    let op = d["op"].as_str().ok_or_else(bad)?;
    let (ticket, initial) = {
        let mut lock = s.connection.lock().await;
        let c = studio(&mut lock)?;
        let initial = request(c, "studioCapabilities", fields(d, &["dream", "digest"]))?;
        let ticket = c.automation.studio_candidate(h, d, c.session_gen)?;
        (ticket, initial)
    };
    // A dropped in-flight publish cannot be retried under the same approval.
    let _cancel = (op == "publish").then(|| Cancel(ticket.live.clone()));
    let result = run_checked(s, &ticket, op, initial).await;
    let mut lock = s.connection.lock().await;
    let c = studio(&mut lock)?;
    c.automation
        .studio_finished(&ticket, c.session_gen, op, result.is_ok())?;
    result.map(Json)
}
