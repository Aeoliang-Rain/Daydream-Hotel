//! Pinned identity management actions. A browser can name an operation,
//! never a private host, relative URL, HTTP verb or authorization header.
use super::*;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[path = "catalog_transport.rs"]
mod transport;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: String,
    actions: Vec<Operation>,
    types: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    key: String,
    title: String,
    scope: String,
    group: String,
    method: String,
    path: String,
    effect: String,
    shape: Option<String>,
    #[serde(skip_serializing)]
    watch: Option<String>,
}

impl Operation {
    fn requires_review(&self) -> bool {
        !matches!(self.effect.as_str(), "read" | "image" | "events")
    }

    fn sensitive(&self) -> bool {
        matches!(self.effect.as_str(), "expose" | "rotate" | "backup")
    }

    fn query(&self) -> bool {
        self.method == "GET" || self.key == "user.deleteConsent"
    }
}

fn catalog() -> &'static Catalog {
    static PINNED: OnceLock<Catalog> = OnceLock::new();
    PINNED.get_or_init(|| serde_json::from_str(include_str!("catalog.json"))
        .expect("invalid identity catalog"))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Form {
    key: String,
    target: BTreeMap<String, String>,
    data: Value,
}

impl Form {
    pub(super) fn closes_window(&self, actor: &str) -> bool {
        matches!(self.key.as_str(), "self.remove" | "session.all")
            || (self.key == "session.revoke" && self.target.get("user_id").is_some_and(|uid| uid == actor))
    }
}

// The window retains only digests, never a password, generated secret,
// backup payload or a second copy of the operator's form.
pub(super) struct Review {
    id: String,
    until: u64,
    form: String,
    snapshot: String,
}

fn valid(ty: &str, v: &Value, depth: usize) -> bool {
    if depth > 12 { return false; }
    if let Some(inner) = ty.strip_prefix('?') {
        return v.is_null() || valid(inner, v, depth + 1);
    }
    if let Some(inner) = ty.strip_prefix('*') {
        return v.as_array().is_some_and(|items|
            items.len() <= 4096 && items.iter().all(|item| valid(inner, item, depth + 1)));
    }
    match ty {
        "String" => v.as_str().is_some_and(|s| s.len() <= 512 * 1024 && !s.contains('\0')),
        "IpAddr" => v.as_str().is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok()),
        "bool" => v.is_boolean(),
        "u8" => v.as_u64().is_some_and(|i| u8::try_from(i).is_ok()),
        "u16" => v.as_u64().is_some_and(|i| u16::try_from(i).is_ok()),
        "u32" => v.as_u64().is_some_and(|i| u32::try_from(i).is_ok()),
        "i32" => v.as_i64().is_some_and(|i| i32::try_from(i).is_ok()),
        "i64" => v.as_i64().is_some_and(|i| i.unsigned_abs() < 1 << 53),
        "hsl" => v.as_array().is_some_and(|a| a.len() == 3 && a.iter().all(|n| valid("u16", n, depth + 1))),
        "json" => true,
        "File" => transport::image_file(v).is_ok(),
        _ => match &catalog().types[ty] {
            Value::Array(options) => options.contains(v),
            Value::Object(fields) => v.as_object().is_some_and(|object| {
                object.keys().all(|k| fields.contains_key(k))
                    && fields.iter().all(|(name, schema)| {
                        schema.as_str().is_some_and(|item| match object.get(name) {
                            Some(value) => valid(item, value, depth + 1),
                            None => item.starts_with('?'),
                        })
                    })
            }),
            _ => false,
        },
    }
}

fn segment(raw: &str) -> Res<String> {
    if raw.is_empty() || raw.len() > 512 || raw.trim() != raw
        || raw.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '%' | '?' | '#'))
        || matches!(raw, "." | "..")
    {
        return Err(bad());
    }
    // Encode each path component independently. Query encoding uses
    // form_urlencoded below, including client IDs and consent resources.
    let mut url = url::Url::parse("https://example.invalid/").map_err(|_| bad())?;
    url.path_segments_mut().map_err(|_| bad())?.clear().push(raw);
    Ok(url.path()[1..].to_owned())
}

fn fill(path: &str, uid: &str, target: &BTreeMap<String, String>) -> Res<String> {
    let mut result = String::from("/auth/v1");
    for part in path.strip_prefix('/').ok_or_else(bad)?.split('/') {
        result.push('/');
        if part == "{self}" {
            result.push_str(&segment(uid)?);
        } else if let Some(field) = part.strip_prefix('{').and_then(|n| n.strip_suffix('}')) {
            let raw = target.get(field).ok_or_else(bad)?;
            if field == "ip" && raw.parse::<std::net::IpAddr>().is_err() {
                return Err(bad());
            }
            if matches!(field, "uid" | "ts_added") && raw.parse::<u64>().is_err() {
                return Err(bad());
            }
            result.push_str(&segment(raw)?);
        } else if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(bad());
        } else {
            result.push_str(part);
        }
    }
    Ok(result)
}

fn route(op: &Operation, uid: &str, form: &Form) -> Res<(String, Option<Value>)> {
    if !form.target.keys().all(|k| k != "self" &&
        op.path.split('/').any(|p| p.strip_prefix('{').and_then(|v|v.strip_suffix('}')) == Some(k.as_str()))) {
        return Err(bad());
    }
    let mut path = fill(&op.path, uid, &form.target)?;
    let params = form.data.as_object().ok_or_else(bad)?;
    let Some(ty) = op.shape.as_deref() else {
        if !params.is_empty() { return Err(bad()); }
        return Ok((path, None));
    };
    if !valid(ty, &form.data, 0) { return Err(bad()); }
    if op.query() {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in params {
            match value {
                Value::String(text) => { query.append_pair(key, text); }
                Value::Bool(_) | Value::Number(_) => { query.append_pair(key, &value.to_string()); }
                Value::Null => {}
                _ => return Err(bad()),
            }
        }
        let query = query.finish();
        if query.len() > 8192 { return Err(bad()); }
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        Ok((path, None))
    } else {
        Ok((path, Some(form.data.clone())))
    }
}

fn secret_key(key: &str) -> bool {
    let field = key.to_ascii_lowercase().replace(['_', '-'], "");
    if matches!(field.as_str(), "accesstokenalg" | "accesstokenlifetime" |
        "clientsecretbasic" | "clientsecretpost" | "localpasswordonly" | "confidential") {
        return false;
    }
    ["password", "secret", "privatekey", "csrftoken", "xsrftoken", "cookie",
     "accesstoken", "refreshtoken", "bearertoken", "apitoken", "sessionid",
     "registrationtoken", "credential", "tokenid", "acceptcode", "apikey", "hash"]
        .iter().any(|s| field.contains(*s))
        || matches!(field.as_str(), "token" | "code" | "file" | "seed" | "pem" | "otp")
}

fn redact(value: &mut Value, hide_ids: bool) {
    match value {
        Value::Object(fields) => {
            fields.retain(|key, _| !secret_key(key) && !(hide_ids && key == "id"));
            for item in fields.values_mut() {
                redact(item, hide_ids);
            }
        }
        Value::Array(items) => {
            for item in items { redact(item, hide_ids); }
        }
        _ => ()
    }
}

fn fingerprint(v: &Value) -> String {
    digest(v.to_string().as_bytes())
}

fn label_of(scope: &str) -> Res<bool> {
    match scope {
        "user" => Ok(false),
        "admin" => Ok(true),
        _ => Err(bad()),
    }
}

async fn authority(caller: &Caller<'_>, scope: &str, verified: bool) -> Res<Value> {
    let admin = label_of(scope)?;
    if now() >= caller.l.expires || (admin && (!verified || !caller.l.admin_client)) {
        return Err(bad());
    }
    let me = caller.get("").await?;
    if me["id"] != caller.uid.as_str() || me["enabled"] != true || (admin && !directory::role(&me)) {
        return Err(bad());
    }
    Ok(me)
}

pub(super) async fn list(caller: &Caller<'_>, scope: &str, verified: bool) -> Res<Option<Response>> {
    authority(caller, scope, verified).await?;
    let config = catalog();
    let choices: Vec<_> = config.actions.iter().filter(|op| op.scope == scope).collect();
    Ok(out(json!({"result":"tools","version":config.version,"actions":choices,"types":config.types})))
}

fn reserved(op: &Operation, form: &Form, me: &Value, observed: &Value) -> Res<()> {
    let target = form.target.get("id");
    if op.scope == "admin" && op.path.starts_with("/users/") && op.requires_review()
        && target.is_some_and(|t| me["id"] == t.as_str())
    {
        // A separate flow handles changes to the operator's own factors.
        return Err(bad());
    }
    if op.key == "self.remove" && directory::role(me) {
        return Err(bad());
    }
    if matches!(op.key.as_str(), "roles.update" | "roles.remove" | "roles.new") {
        if observed.as_array().is_some_and(|roles| roles.iter().any(|v|
            v["name"] == "rauthy_admin" && target.is_some_and(|id| v["id"] == id.as_str())))
            || form.data["role"].as_str().is_some_and(|name| name.to_lowercase().starts_with("rauthy"))
        { return Err(bad()); }
    }
    if op.key == "provider.drop" && observed.as_array().is_none_or(|rows| !rows.is_empty()) {
        return Err(failed());
    }
    if op.key == "provider.lookup" {
        let fields = ["issuer", "metadata_url"].into_iter()
            .filter_map(|k| form.data[k].as_str()).collect::<Vec<_>>();
        if fields.len() != 1 { return Err(bad()); }
        let url = url::Url::parse(fields[0]).map_err(|_| bad())?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some()
            || url.fragment().is_some() || url.domain().is_none_or(|d| !d.contains('.') || d.ends_with(".local"))
        {
            return Err(bad());
        }
    }
    if op.key == "client.themeEdit" && form.target.get("client_id").map(String::as_str) != form.data["client_id"].as_str() {
        return Err(bad());
    }
    Ok(())
}

async fn observed(caller: &Caller<'_>, op: &Operation, form: &Form, me: &Value) -> Res<Value> {
    let Some(raw) = &op.watch else { return Ok(Value::Null) };
    let (method, pattern) = if let Some(path) = raw.strip_prefix('+') {
        (Method::POST, path)
    } else {
        (Method::GET, raw.as_str())
    };
    if pattern == "/users/{self}" { return Ok(me.clone()); }
    let path = fill(pattern, &caller.uid, &form.target)?;
    let reply = transport::request(caller, method, &path, None, false, None).await?;
    transport::data(reply, false).await
}

fn audit(caller: &Caller<'_>, op: &Operation, path: &str, sequence: &str, outcome: &str) {
    eprintln!("{}", json!({
        "event": if op.scope == "admin" {"identity_admin"} else {"identity_self"},
        "at":now(),"actor":digest(caller.uid.as_bytes()),"section":op.group,
        "operation":sequence,"action":op.key,"target":digest(path.as_bytes()),"outcome":outcome
    }));
}

pub(super) async fn run(
    caller: &Caller<'_>,
    verified: bool,
    form: Form,
    confirmation: Option<String>,
    previous: Option<Review>,
) -> Res<(Option<Response>, Option<Review>)> {
    let op = catalog().actions.iter().find(|item| item.key == form.key).ok_or_else(bad)?;
    let me = authority(caller, &op.scope, verified).await?;
    let (path, mut body) = route(op, &caller.uid, &form)?;
    let method = Method::from_bytes(op.method.as_bytes()).map_err(|_| bad())?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    let mut trace = token.as_str();
    if op.requires_review() {
        let original = fingerprint(&json!([caller.uid,form]));
        if let Some(id) = &confirmation {
            let pending = previous.as_ref().filter(|q|
                q.id == *id && q.until > now() && q.form == original
            ).ok_or_else(failed)?;
            trace = &pending.id;
        }
        let snapshot = observed(caller, op, &form, &me).await?;
        reserved(op, &form, &me, &snapshot)?;
        let actual = fingerprint(&snapshot);
        if confirmation.is_none() {
            let mut changes = form.data.clone();
            if matches!(op.key.as_str(), "kv.add" | "kv.set" | "user.change" | "attribute.assign" | "self.attributes") {
                changes = json!({"fields":changes.as_object().ok_or_else(bad)?.keys().collect::<Vec<_>>()});
            }
            redact(&mut changes, false);
            let until = caller.l.expires.min(now() + 60);
            let response = out(json!({
                "result":"reviewTool","id":token,"title":op.title,"target":form.target,
                "effect":op.effect,"changes":changes,"until":until,
                "count":snapshot.as_array().map(Vec::len),"remaining":until.saturating_sub(now())
            }));
            return Ok((response, Some(Review {
                id: token, until, form: original, snapshot: actual,
            })));
        }
        if previous.as_ref().is_none_or(|q| q.snapshot != actual || q.until <= now()) {
            return Err(failed());
        }
        if op.key == "self.profile" {
            body = Some(profile::expand(&me, &form.data)?);
        }
    } else if confirmation.is_some() {
        return Err(bad());
    }
    if now() >= caller.l.expires { return Err(bad()); }
    audit(caller, op, &path, trace, "started");
    let result = async {
        let reply = transport::request(
            caller, method, &path, body, op.shape.as_deref() == Some("Upload"), Some(&op.key),
        ).await?;
        let status = reply.status().as_u16();
        if op.effect == "backup" {
            return transport::download(reply);
        }
        let mut answer = match (op.key.as_str(), op.effect.as_str()) {
            ("self.deleteCheck", _) if matches!(status, 202 | 406) => {
                json!({"available":status == 202})
            }
            ("provider.linked", _) if matches!(status, 200 | 406) => {
                let data = transport::data(reply, false).await?;
                let rows = data.as_array().ok_or_else(unavailable)?;
                if rows.is_empty() != (status == 200) { return Err(unavailable()); }
                let users = rows.iter().map(|row| Ok(json!({
                    "id":text(row, "id")?, "email":text(row, "email")?
                }))).collect::<Res<Vec<_>>>()?;
                json!(users)
            }
            ("system.health", _) => {
                let data = transport::data(reply, false).await?;
                json!({
                    "db_healthy":data["db_healthy"].as_bool().ok_or_else(unavailable)?,
                    "cache_healthy":data["cache_healthy"].as_bool().ok_or_else(unavailable)?
                })
            }
            (_, "events") => transport::events(reply).await?,
            (_, "image") => transport::image(reply).await?,
            _ => transport::data(reply, op.sensitive()).await?,
        };
        if !op.sensitive() {
            redact(&mut answer, op.key == "user.search" && form.data["ty"] == "session");
            if op.scope == "user" && let Some(object) = answer.as_object_mut() {
                for field in ["roles", "groups", "id", "user_id"] {
                    object.remove(field);
                }
            }
        }
        Ok(out(json!({
            "result":"toolResult","status":status,"title":op.title,"effect":op.effect,
            "sensitive":op.sensitive(),"data":answer
        })))
    }.await;
    audit(caller, op, &path, trace, if result.is_ok() { "accepted" } else { "unconfirmed" });
    result.map(|r| (r, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(key: &str, target: Value, data: Value) -> Res<(String, Option<Value>)> {
        let op = catalog().actions.iter().find(|op| op.key == key).unwrap();
        let form = Form { key:key.into(), target:serde_json::from_value(target).unwrap(), data };
        route(op, "self-user", &form)
    }

    #[test]
    fn catalog_pins_paths_methods_and_roles() {
        let config = catalog();
        assert_eq!(config.version, "0.38.3");
        let mut seen = std::collections::BTreeSet::new();
        for op in &config.actions {
            assert!(seen.insert(&op.key));
            assert_eq!(op.key.starts_with("self."), op.scope == "user");
            assert!(matches!(op.scope.as_str(), "user" | "admin"));
            assert!(matches!(op.method.as_str(), "GET" | "PUT" | "POST" | "DELETE" | "PATCH"));
            if !op.requires_review() {
                assert!(op.method == "GET"
                    || matches!(op.key.as_str(), "provider.list" | "client.theme" | "client.redirect" | "event.filter"));
            }
            if let Some(shape) = op.shape.as_deref() {
                assert!(config.types[shape].is_object());
            }
            let fields: BTreeMap<_, _> = op.path.split('/')
                .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
                .filter(|s| *s != "self")
                .map(|k| (k.to_owned(), if k == "ip" { "127.0.0.1" } else { "123" }.to_owned()))
                .collect();
            assert!(fill(&op.path, "me", &fields).unwrap().starts_with("/auth/v1/"));
            if let Some(path) = &op.watch {
                assert!(fill(path.trim_start_matches('+'), "me", &fields).is_ok());
            }
        }
        assert!(seen.len() >= 150);
    }

    #[test]
    fn only_typed_fields_and_single_encoded_path_segments() {
        for id in ["", ".", "..", "a/b", "a\\b", "a?x", "a#x", "a%2fb", "a\tb"] {
            assert!(check("user.get",json!({"id":id}),json!({})).is_err());
        }
        assert!(check("self.profile",json!({"self":"another"}),json!({})).is_err());
        assert!(check("user.get",json!({"id":"ok"}),json!({"verb":"DELETE"})).is_err());
        assert!(check("keys.create",json!({}),json!({"name":"a","access":[{"group":"Users","access_rights":["invalid"]}]})).is_err());
        assert!(check("policy.set",json!({}),json!({"length_min":"12","length_max":64})).is_err());
        assert!(check("policy.set",json!({}),json!({"length_min":12,"length_max":64})).is_ok());
        assert_eq!(check("self.devices",json!({}),json!({})).unwrap().0,"/auth/v1/users/self-user/devices");
        assert_eq!(check("user.deleteConsent",json!({"id":"user"}),json!({"client_id":"a/b?x"})).unwrap().0,
            "/auth/v1/users/user/consents?client_id=a%2Fb%3Fx");
    }

    #[test]
    fn redaction_covers_nested_credentials() {
        let mut v = json!({"users":[{"id":"abc","secret":"x","bearer_token":"y","display":"ok"}],"clientSecret":"x","csrf_token":"z"});
        redact(&mut v, true);
        assert_eq!(v,json!({"users":[{"display":"ok"}]}));
    }
}
