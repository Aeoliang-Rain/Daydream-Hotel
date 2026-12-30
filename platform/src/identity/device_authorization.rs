//! Personal OAuth device grants. Never consume a code from a URL, grant a
//! hotel session, or substitute a client-controlled identity for the session.
use super::*;

const VERIFY: &str = "/auth/v1/oidc/device/verify";

pub(super) struct Review {
    id: String,
    until: u64,
    code: String,
    scopes: Option<String>,
}

fn valid_code(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

async fn verify(
    caller: &Caller<'_>,
    code: &str,
    decision: &str,
    proof: String,
) -> Res<reqwest::Response> {
    if caller.l.expires <= now() || !valid_code(code) || proof.is_empty() || proof.len() > 4096 {
        return Err(bad());
    }
    let response = send(
        caller.g,
        caller.l,
        Method::POST,
        VERIFY,
        caller.h,
        Some(json!({"user_code":code,"device_accepted":decision,"pow":proof})),
        Some(&caller.csrf),
    ).await?;
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        return Err(Fault(429, "IDENTITY_LIMITED"));
    }
    Ok(response)
}

async fn preview(caller: &Caller<'_>, code: &str, proof: String) -> Res<Option<String>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ScopeList {
        scopes: Option<String>,
    }
    let response = verify(caller, code, "pending", proof).await?;
    if response.status() != StatusCode::OK {
        return Err(failed());
    }
    let pending: ScopeList = serde_json::from_slice(&limited(response, 16384).await?)
        .map_err(|_| unavailable())?;
    if pending.scopes.as_ref().is_some_and(|s|
        !s.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
    {
        return Err(unavailable());
    }
    Ok(pending.scopes)
}

async fn current(caller: &Caller<'_>) -> Res<()> {
    let me = caller.get("").await?;
    if me["id"] != caller.uid.as_str() || me["enabled"] != true {
        return Err(bad());
    }
    Ok(())
}

pub(super) async fn review(
    caller: &Caller<'_>, account: &mut Account, code: String, proof: String,
) -> Res<Option<Response>> {
    current(caller).await?;
    let scopes = preview(caller, &code, proof).await?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let until = caller.l.expires.min(now() + 60);
    let result = out(json!({
        "result":"reviewDevice","id":id,"scopes":scopes,"remaining":until.saturating_sub(now())
    }));
    account.device = Some(Review { id, until, code, scopes });
    Ok(result)
}

pub(super) async fn decide(
    caller: &Caller<'_>, review: Option<Review>, id: String, accept: bool,
    check: String, proof: String,
) -> Res<Option<Response>> {
    let pending = review.filter(|r| r.id == id && r.until > now()).ok_or_else(failed)?;
    if check == proof {
        return Err(bad());
    }
    current(caller).await?;
    let scopes = preview(caller, &pending.code, check).await?;
    if scopes != pending.scopes || pending.until <= now() {
        return Err(failed());
    }
    // Both lookup and write consume their own fresh proof of work. Rauthy
    // separately checks the client's MFA policy on the actual approval.
    let (action, expected) = if accept {
        ("accept", StatusCode::ACCEPTED)
    } else {
        ("decline", StatusCode::NO_CONTENT)
    };
    let response = verify(caller, &pending.code, action, proof).await?;
    if response.status() != expected {
        return Err(failed());
    }
    Ok(out(json!({"result":"deviceDecision","accepted":accept})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_user_entered_codes_are_accepted() {
        assert!(valid_code("AB12cd34"));
        for other in ["", "abc?code=ABC", "  ABC", "abc-ABC", "Abc/DEF", &"A".repeat(65)] {
            assert!(!valid_code(other));
        }
    }
}
