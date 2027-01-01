//! Rauthy replaces the whole self-service profile on update. Re-read it
//! before writing, reject stale edits, and preserve every untouched field.
use super::*;

pub(super) struct Review {
    id: String,
    digest: String,
    until: u64,
    password: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Names {
    given: String,
    family: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordChange {
    current: SecretText,
    new: SecretText,
}
pub(super) fn password_account(me: &Value) -> bool {
    matches!(
        me["account_type"].as_str(),
        Some("password" | "federated_password")
    )
}

impl Caller<'_> {
    async fn unchanged_fields(&self, password: bool) -> Res<Value> {
        let me = self.get("").await?;
        if me["id"] != self.uid.as_str()
            || me["enabled"] != true
            || (password && !password_account(&me))
        {
            return Err(bad());
        }
        fields_for(&me)
    }

    pub(super) async fn review_profile(
        &self,
        account: &mut Account,
        password: bool,
    ) -> Res<Option<Response>> {
        let fields = self.unchanged_fields(password).await?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let result = json!({"result":"edit","id":id,"given":fields["given_name"],"family":fields["family_name"]});
        account.profile = Some(Review {
            id,
            digest: digest(fields.to_string().as_bytes()),
            until: self.l.expires.min(now() + 120),
            password,
        });
        Ok(out(result))
    }
    pub(super) async fn update_profile(
        &self,
        review: Option<Review>,
        id: String,
        names: Option<Names>,
        password: Option<PasswordChange>,
    ) -> Res<()> {
        let review = review
            .filter(|r| r.id == id && r.password == password.is_some() && r.until > now())
            .ok_or_else(failed)?;
        let mut fields = self.unchanged_fields(review.password).await?;
        if review.until <= now() || review.digest != digest(fields.to_string().as_bytes()) {
            return Err(failed());
        }
        match (names, password) {
            (Some(names), None) => {
                for (k, v) in [("given_name", names.given), ("family_name", names.family)] {
                    let v = v.trim();
                    if v.chars().count() > 32 || v.chars().any(char::is_control) {
                        return Err(failed());
                    }
                    fields[k] = if v.is_empty() { Value::Null } else { json!(v) };
                }
            }
            (None, Some(password)) => {
                if password.new.is_empty()
                    || password.current.is_empty()
                    || password.new == password.current
                    || password.new.chars().count() > 1024
                    || password.current.chars().count() > 1024
                {
                    return Err(failed());
                }
                fields["password_current"] = password.current.into_field();
                fields["password_new"] = password.new.into_field();
            }
            _ => return Err(bad()),
        }
        let result = self.request(Method::PUT, "/self", Some(fields)).await?;
        if result["id"] != self.uid.as_str() {
            return Err(unavailable());
        }
        Ok(())
    }
}

fn fields_for(me: &Value) -> Res<Value> {
    let extra = me["user_values"].as_object().ok_or_else(unavailable)?;
    let mut fields = serde_json::Map::new();
    for (key, value) in extra {
        // The preferred username belongs to a different API.
        if key == "preferred_username" {
            continue;
        }
        if !matches!(
            key.as_str(),
            "birthdate" | "phone" | "street" | "zip" | "city" | "country" | "tz"
        ) || !value.is_string()
        {
            return Err(unavailable());
        }
        fields.insert(key.to_owned(), value.clone());
    }
    for key in ["given_name", "family_name"] {
        if !me[key].is_string() && !me[key].is_null() {
            return Err(unavailable());
        }
    }
    Ok(
        json!({"given_name":me["given_name"],"family_name":me["family_name"],
               "language":text(&me,"language")?,"user_values":fields}),
    )
}

// Rauthy replaces the stored values even when the operator edited only
// one field. Preserve all omitted values and send only the selected email.
pub(super) fn expand(me: &Value, changes: &Value) -> Res<Value> {
    let mut fields = fields_for(me)?;
    let changes = changes.as_object().ok_or_else(bad)?;
    if changes.is_empty() { return Err(failed()); }
    for (field, value) in changes {
        match field.as_str() {
            "email" | "language" => {
                if !value.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 320) {
                    return Err(failed());
                }
                fields[field.as_str()] = value.clone();
            }
            "birthdate" | "phone" | "street" | "zip" | "city" | "country" | "tz" => {
                if !value.is_string() && !value.is_null() { return Err(failed()); }
                fields["user_values"][field.as_str()] = value.clone();
            }
            _ => return Err(bad()),
        }
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extended_profile_preserves_unspecified_fields() {
        let me = json!({"given_name":"A","family_name":"B","language":"en",
            "user_values":{"zip":"12345","city":"Somewhere","preferred_username":"private"}});
        let result = expand(&me, &json!({"city":"New","email":"new@example.test"})).unwrap();
        assert_eq!(result["user_values"], json!({"zip":"12345","city":"New"}));
        assert_eq!(result["given_name"], "A");
        assert_eq!(result["language"], "en");
        assert!(expand(&me, &json!({"roles":["rauthy_admin"]})).is_err());
    }
}
