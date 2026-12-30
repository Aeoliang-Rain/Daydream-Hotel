//! One foreground handoff. No sensor handle, device token, audio or capture
//! stream ever crosses the automation boundary. Only the active signed dream
//! may ask the user to start recording, separately, using normal SDK controls.
use super::*;
pub(super) const KIND: &str = "requestMicrophone";
pub(super) fn source(c: &Connection, binding: &Value) -> Value {
    object::sources(c, binding)["microphone"].clone()
}
pub(super) fn inspect(
    c: &Connection,
    binding: &Value,
    key: &str,
) -> Outcome<reqwest::RequestBuilder> {
    let data = source(c, binding);
    if c.automation.grant(key).is_err()
        || !data["source"].is_string()
        || !data["purpose"].is_string()
    {
        return Err(denied());
    }
    let mut q = binding.clone();
    q["validationOnly"] = json!(true);
    q["captureProbe"] = json!({"source":data["source"],"device":"microphone","background":false});
    probe_request(c, c.session.as_deref().ok_or_else(signed_out)?, &q)
}
pub(super) async fn allowed(check: Option<reqwest::RequestBuilder>, epoch: &Value) -> bool {
    let Some(check) = check else {
        return true;
    };
    matches!(verify_at_hotel(check,"").await,Ok(ref v) if v["epoch"]==*epoch && v["result"]["allowed"]==true)
}
pub(super) fn task(c: &Connection, a: &Action) -> Outcome<Value> {
    if a.name != KIND {
        return Ok(a.args.clone());
    }
    let data = source(c, &a.scope.binding);
    if c.automation.grant(&a.key).is_err() || !data["purpose"].is_string() || a.args != json!({}) {
        return Err(denied());
    }
    Ok(json!({"purpose":data["purpose"],"automatic":c.automation.proof(&a.key).is_some() && c.choices.allows_local_permission(crate::login_policy::LoginPermission::ForegroundMicrophone)}))
}
pub(super) fn valid(c: &Connection, id: &str) -> bool {
    c.automation
        .views
        .iter()
        .find(|v| v.id == id && v.leased)
        .is_some_and(|v| {
            v.job["kind"] != KIND
                || (v.job["input"]["automatic"]
                        == (c.automation.proof(&v.grant).is_some() && c.choices.allows_local_permission(
                            crate::login_policy::LoginPermission::ForegroundMicrophone,
                        ))
                    && c.automation.grant(&v.grant).is_ok_and(|(_, g)| {
                        source(c, &g.scope.binding)["purpose"] == v.job["input"]["purpose"]
                    }))
        })
}
pub(super) fn result(v: &Value) -> bool {
    matches!(
        v["state"].as_str(),
        Some("USER_GESTURE_REQUIRED" | "SYSTEM_DENIED" | "UNAVAILABLE" | "DECLINED")
    ) && v.as_object().is_some_and(|r| r.len() == 1)
}
