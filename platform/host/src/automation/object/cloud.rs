//! An automation request may wait for a traveler. Neither the approval
//! address nor the privacy session is returned to the tool.
use super::*;

async fn call(s: &Shared, a: &Action, command: &str, data: &Value) -> Outcome<Value> {
    let (req, automatic) = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(stale)?;
        valid(c, a)?;
        c.binding.services.require(crate::Service::Identity)?;
        let cookie = c.session.as_ref().ok_or_else(stale)?;
        let privacy = c.privacy.as_ref().ok_or_else(denied)?;
        let mut body = data.clone();
        let mut req = c.http.post(format!("{}/client/rpc", c.entry));
        let mut automatic = false;
        if let (Some(proof), Some(visit)) = (c.automation.proof(&a.key), &c.visit) {
            req = req.header("x-hotel-visit", visit.clone());
            body["pairedReader"]["loginProof"] = json!(proof);
            automatic = true;
        }
        let req = req
            .header(header::COOKIE, combine(&c.routing, cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .header("x-hotel-automation", "1")
            .header("x-hotel-privacy", privacy.guard.clone())
            .timeout(Duration::from_secs(8))
            .json(&json!({"command":command,"data":body}));
        (req, automatic)
    };
    let response = req.send().await.map_err(|_| upstream())?;
    if !response.status().is_success() {
        return Err(denied());
    }
    let value = parse(response).await?;
    let lock = s.connection.lock().await;
    let c = lock.as_ref().ok_or_else(stale)?;
    valid(c, a)?;
    if automatic && c.visit.is_none() {
        return Err(stale());
    }
    Ok(value)
}

async fn review(s: &Shared, a: &Action, data: &Value, prompt: &mut Value) -> Outcome<()> {
    let waiting = {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(stale)?;
        valid(c, a)?;
        let (start, rx) = oneshot::channel();
        c.automation.pending_reads.insert(
            a.key.clone(),
            Pending {
                id: id(),
                until: a.until,
                start,
            },
        );
        rx
    };
    waiting.await.map_err(|_| stale())?;
    let session_gen = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(stale)?;
        valid(c, a)?;
        c.session_gen
    };
    approval::present_shared(s, session_gen, "privacyRead", data, prompt).await
}

pub(super) async fn read(s: &Shared, a: &Action, grant: &Value) -> Outcome<Value> {
    let mut active = None;
    let result = tokio::time::timeout_at(a.until.into(), read_until(s, a, grant, &mut active))
        .await
        .unwrap_or_else(|_| Err(stale()));
    // A cancellation, denied poll, or timeout must release only this
    // prompt's isolated channel. Never disturb a subsequent prompt.
    if let Some(prompt) = active {
        let session_gen = s.connection.lock().await.as_ref().map(|c| c.session_gen);
        if let Some(session_gen) = session_gen {
            let _ = approval::present_shared(
                s,
                session_gen,
                "cancelPrivacy",
                &json!({"prompt":prompt}),
                &mut Value::Null,
            )
            .await;
        }
    }
    result
}
async fn read_until(
    s: &Shared,
    a: &Action,
    grant: &Value,
    active: &mut Option<String>,
) -> Outcome<Value> {
    let mut data = a.scope.binding.clone();
    data["pairedReader"] = json!({"pair":a.key,"nonce":grant["nonce"],"name":a.caller,
        "resource":a.args["resource"],"key":a.args["object"]});
    let start = call(s, a, "startPrivacyRun", &data).await?;
    data["run"] = json!(uuid(&start, "run")?);
    data["request"] = json!(id());
    data["operation"] = json!({"kind":"kvGet","key":a.args["object"]});
    data["resource"] = a.args["resource"].clone();
    let value = loop {
        let reply = call(s, a, "privacyRead", &data).await;
        if reply.is_err() && data.get("prompt").is_some() {
            let _ = call(s, a, "cancelPrivacy", &data).await;
        }
        let mut v = reply?;
        if v["state"] == "approved" {
            break v;
        }
        if v["state"] != "pending" {
            return Err(denied());
        }
        let id = uuid(&v, "id")?;
        if data.get("prompt").is_none() {
            *active = Some(id.clone());
            let opened = review(s, a, &data, &mut v).await;
            data["prompt"] = json!(id);
            if let Err(e) = opened {
                let _ = call(s, a, "cancelPrivacy", &data).await;
                return Err(e);
            }
        } else if data["prompt"] != id {
            return Err(stale());
        }
        tokio::time::sleep(Duration::from_millis(650)).await;
    };
    let lock = s.connection.lock().await;
    valid(lock.as_ref().ok_or_else(stale)?, a)?;
    output(&a.args, &value["value"])
}
