//! The client receives a one-use reference to the exact grant it reviewed.
//! Authorization and device ids are never taken from a form.
use super::*;

#[derive(Default)]
pub(super) struct Review {
    until: u64,
    entries: HashMap<String, Entry>,
}
struct Entry {
    api: &'static str,
    snapshot: Value,
}

fn grant_path(v: &Value) -> Res<String> {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("client_id", text(v, "client_id")?);
    if !v["resource"].is_null() {
        let resource = v["resource"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024)
            .ok_or_else(bad)?;
        q.append_pair("resource", resource);
    }
    Ok(format!("/consents?{}", q.finish()))
}
impl Review {
    pub(super) async fn list(&mut self, caller: &Caller<'_>) -> Res<Option<Response>> {
        let mut items = Vec::new();
        let mut review = Review::default();
        for api in ["/consents", "/devices"] {
            let data = caller.get(api).await?;
            for v in data.as_array().ok_or_else(unavailable)? {
                let id = uuid::Uuid::new_v4().simple().to_string();
                let client = text(v, "client_id")?;
                let item = if api == "/consents" {
                    grant_path(v)?;
                    let scopes = v["scopes"]
                        .as_array()
                        .ok_or_else(unavailable)?
                        .iter()
                        .map(|v| v.as_str().ok_or_else(unavailable))
                        .collect::<Res<Vec<_>>>()?;
                    json!({"id":id,"kind":"consent","name":v["client_name"].as_str(),"client":client,
                     "resource":v["resource"].as_str(),"scopes":scopes,"updated":v["updated"].as_i64()})
                } else {
                    text(v, "id")?;
                    if !v["user_id"].is_null() && v["user_id"] != caller.uid.as_str() {
                        return Err(bad());
                    }
                    json!({"id":id,"kind":"device","name":v["name"].as_str(),"client":client,
                     "created":v["created"].as_i64(),"expires":v["refresh_exp"].as_i64()})
                };
                items.push(item);
                review.entries.insert(
                    id,
                    Entry {
                        api,
                        snapshot: v.clone(),
                    },
                );
            }
        }
        review.until = caller.l.expires.min(now() + 120);
        *self = review;
        Ok(out(json!({"result":"access","items":items})))
    }

    pub(super) async fn revoke(mut self, caller: &Caller<'_>, id: String) -> Res<()> {
        let entry = self.entries.remove(&id).ok_or_else(failed)?;
        if now() >= self.until {
            return Err(failed());
        }
        let current = caller.get(entry.api).await?;
        if now() >= self.until
            || !current
                .as_array()
                .is_some_and(|list| list.contains(&entry.snapshot))
        {
            return Err(failed());
        }
        if entry.api == "/devices" {
            caller
                .request(
                    Method::DELETE,
                    entry.api,
                    Some(json!({"device_id":text(&entry.snapshot,"id")?})),
                )
                .await?;
        } else {
            let r = caller
                .request(Method::DELETE, &grant_path(&entry.snapshot)?, None)
                .await?;
            if r["consent_deleted"] != true {
                return Err(failed());
            }
        }
        Ok(())
    }
}
