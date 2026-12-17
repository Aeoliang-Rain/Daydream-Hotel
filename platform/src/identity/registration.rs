//! Use the provider's live field policy. Never forward a free-form profile,
//! client-provided redirect, administrator attribute or password at signup.
use super::*;
use serde_json::Value;
const OPTIONAL_DATA: [&str; 7] = [
    "birthdate",
    "phone",
    "street",
    "zip",
    "city",
    "country",
    "tz",
];
const TOP: [&str; 3] = ["family_name", "given_name", "preferred_username"];

pub(super) async fn policy(g: &Gateway, l: &Login, h: &HeaderMap) -> Res<Value> {
    let res = send(
        g,
        l,
        Method::GET,
        "/auth/v1/users/values_config",
        h,
        None,
        None,
    )
    .await?;
    if res.status() != StatusCode::OK {
        return Err(unavailable());
    }
    let config: Value =
        serde_json::from_slice(&limited(res, 262144).await?).map_err(|_| unavailable())?;
    let mut fields = json!({});
    for key in TOP.into_iter().chain(OPTIONAL_DATA) {
        let level = if key == "preferred_username" {
            &config[key][key]
        } else {
            &config[key]
        };
        match level.as_str() {
            Some("required") => fields[key] = json!("required"),
            Some("optional") => fields[key] = json!("optional"),
            Some("hidden") => (),
            _ => return Err(unavailable()),
        }
    }
    Ok(fields)
}

pub(super) fn apply(fields: &Value, request: &mut Value, v: LetterRequest) -> Res<()> {
    let mut submitted = v.extra.unwrap_or_default();
    if submitted
        .keys()
        .any(|key| !OPTIONAL_DATA.contains(&key.as_str()))
    {
        return Err(deny());
    }
    for (key, value) in TOP
        .into_iter()
        .zip([v.family_name, v.given_name, v.preferred_username])
    {
        if let Some(value) = value {
            submitted.insert(key.to_string(), value);
        }
    }
    for (key, value) in submitted {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let max = match key.as_str() {
            "family_name" | "given_name" => 32,
            "preferred_username" => 256,
            "birthdate" => 10,
            "phone" => 33,
            "zip" => 24,
            _ => 48,
        };
        if fields[&key].is_null()
            || value.chars().count() > max
            || value.chars().any(char::is_control)
        {
            return Err(deny());
        }
        if TOP.contains(&key.as_str()) {
            request[key] = json!(value);
        } else {
            request["user_values"][key] = json!(value);
        }
    }
    for key in TOP.into_iter().chain(OPTIONAL_DATA) {
        if fields[key] == "required"
            && request[key].is_null()
            && request["user_values"][key].is_null()
        {
            return Err(Fault(400, "REGISTRATION_FIELD_REQUIRED"));
        }
    }
    Ok(())
}
