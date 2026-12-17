//! Identity operations live on the isolated provider origin, never on the
//! product RPC. Both the originating client and the current user must qualify.
use super::*;
use serde::Serialize;
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) enum Section {
    Users,
    Groups,
    Roles,
    Clients,
    Scopes,
    Sessions,
}

impl Section {
    fn path(self) -> &'static str {
        match self {
            Self::Users => "/auth/v1/users",
            Self::Groups => "/auth/v1/groups",
            Self::Roles => "/auth/v1/roles",
            Self::Clients => "/auth/v1/clients",
            Self::Scopes => "/auth/v1/scopes",
            Self::Sessions => "/auth/v1/sessions",
        }
    }
}
#[derive(Default)]
pub(super) struct Admin {
    pub(super) verified: bool,
    pages: Vec<String>,
    navigation: Vec<(String, Section, usize, String)>,
    targets: HashMap<String, (Section, Value)>,
    proposal: Option<Proposal>,
}
struct Proposal {
    tag: String,
    expires: u64,
    section: Section,
    source: String,
    snapshot: Option<Value>,
    name: String,
}
fn opaque_ref() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub(super) fn role(me: &Value) -> bool {
    me["enabled"] == true
        && me["roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|r| r == "rauthy_admin"))
}
fn clean_id(value: &Value) -> Res<&str> {
    let id = text(value, "id")?;
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        .then_some(id)
        .ok_or_else(bad)
}

impl Caller<'_> {
    async fn admin_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Res<(Value, Option<String>)> {
        if now() >= self.l.expires {
            return Err(bad());
        }
        let reply = send(self.g, self.l, method, path, self.h, body, Some(&self.csrf)).await?;
        let partial = reply.status() == StatusCode::PARTIAL_CONTENT;
        match reply.status() {
            StatusCode::TOO_MANY_REQUESTS => return Err(Fault(429, "IDENTITY_ADMIN_LIMITED")),
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::CONFLICT => {
                return Err(failed());
            }
            code if !code.is_success() => return Err(bad()),
            _ => (),
        }
        let cursor = if partial {
            reply
                .headers()
                .get("x-continuation-token")
                .map(|v| {
                    let t = v.to_str().map_err(|_| unavailable())?;
                    if !(16..=256).contains(&t.len())
                        || !t.bytes().all(|b| b.is_ascii_alphanumeric())
                    {
                        return Err(unavailable());
                    }
                    Ok(t.to_owned())
                })
                .transpose()?
        } else {
            None
        };
        let body = limited(reply, 2 * 1024 * 1024).await?;
        if body.is_empty() {
            return Ok((Value::Null, None));
        }
        Ok((
            serde_json::from_slice(&body).map_err(|_| unavailable())?,
            cursor,
        ))
    }
    async fn rows(&self, path: &str) -> Res<(Vec<Value>, Option<String>)> {
        let (Value::Array(rows), partial) = self.admin_request(Method::GET, path, None).await?
        else {
            return Err(unavailable());
        };
        if now() >= self.l.expires {
            return Err(bad());
        }
        Ok((rows, partial))
    }
}
fn public_user(item: &Value) -> Res<Value> {
    Ok(
        json!({"label":text(item,"email")?,"given":item["given_name"].as_str(),"family":item["family_name"].as_str(),
        "lastLogin":item["last_login"].as_i64(),"created":item["created_at"].as_i64()}),
    )
}
fn audit(
    caller: &Caller<'_>,
    section: Section,
    what: &str,
    target: &str,
    operation: &str,
    status: &str,
) {
    eprintln!(
        "{}",
        json!({"event":"identity_admin","at":now(),"actor":digest(caller.uid.as_bytes()),"section":section,
      "operation":operation,"action":what,"target":digest(target.as_bytes()),"outcome":status})
    );
}
impl Admin {
    pub(super) fn clear(&mut self) {
        self.targets.clear();
        self.pages.clear();
        self.navigation.clear();
        self.proposal = None;
    }
    async fn records(
        &mut self,
        caller: &Caller<'_>,
        section: Section,
        path: &str,
    ) -> Res<Option<Response>> {
        let (items, cursor) = caller.rows(path).await?;
        self.targets.clear();
        self.navigation.clear();
        if self.pages.len() >= 512 {
            return Err(failed());
        }
        self.pages.push(path.to_owned());
        let number = self.pages.len();
        let mut back = None;
        let mut next = None;
        if number > 1 {
            let id = opaque_ref();
            self.navigation.push((
                id.clone(),
                section,
                number - 2,
                self.pages[number - 2].clone(),
            ));
            back = Some(id);
        }
        if let Some(cursor) = cursor
            && matches!(section, Section::Users | Section::Sessions)
            && !items.is_empty()
        {
            let page = format!("{}?continuation_token={cursor}", section.path());
            if !self.pages.contains(&page) {
                let id = opaque_ref();
                self.navigation.push((id.clone(), section, number, page));
                next = Some(id);
            }
        }
        let mut result = Vec::new();
        for item in items {
            let mut row = match section {
                Section::Users => public_user(&item)?,
                Section::Groups | Section::Roles | Section::Scopes => {
                    json!({"label":text(&item,"name")?})
                }
                Section::Clients => {
                    json!({"label":item["name"].as_str().unwrap_or(text(&item,"id")?),
                    "client":text(&item,"id")?,"enabled":item["enabled"]==true,"confidential":item["confidential"]==true})
                }
                Section::Sessions => {
                    let user = text(&item, "user_id")?;
                    json!({"label":user,"mfa":item["is_mfa"]==true,"end":item["exp"].as_i64(),"seen":item["last_seen"].as_i64(),
                      "own":user==caller.uid})
                }
            };
            if matches!(section, Section::Roles | Section::Groups)
                || (section == Section::Sessions && row["own"] == false)
            {
                clean_id(&item)?;
                let id = opaque_ref();
                self.targets.insert(id.clone(), (section, item));
                row["id"] = json!(id);
            }
            result.push(row);
        }
        audit(caller, section, "read", path, &opaque_ref(), "ok");
        Ok(out(
            json!({"result":"directory","section":section,"items":result,"number":number,"previous":back,"next":next}),
        ))
    }
    pub(super) async fn run(
        &mut self,
        caller: &Caller<'_>,
        action: Action,
    ) -> Res<Option<Response>> {
        let pending = self.proposal.take();
        if !self.verified || !caller.l.admin_client {
            return Err(bad());
        }
        let me = caller.get("").await?;
        if me["id"] != caller.uid.as_str() || !role(&me) {
            self.clear();
            return Err(bad());
        }
        match action {
            Action::Directory { section } => {
                self.clear();
                self.records(caller, section, section.path()).await
            }
            Action::Page { id } => {
                let (_, section, position, path) = std::mem::take(&mut self.navigation)
                    .into_iter()
                    .find(|(tag, ..)| tag == &id)
                    .ok_or_else(failed)?;
                self.pages.truncate(position);
                self.records(caller, section, &path).await
            }
            Action::Members { id } => {
                let (section, row) = self.targets.remove(&id).ok_or_else(failed)?;
                if !matches!(section, Section::Groups | Section::Roles) {
                    return Err(bad());
                }
                let path = format!("{}/{}/users", section.path(), clean_id(&row)?);
                self.clear();
                self.records(caller, Section::Users, &path).await
            }
            Action::Plan { section, name, id } => {
                let (name, snapshot) = match (section, name, id) {
                    (Section::Groups | Section::Roles, Some(name), None) => {
                        if !(2..=64).contains(&name.len())
                            || !name
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                            || name.to_ascii_lowercase().starts_with("rauthy")
                        {
                            return Err(failed());
                        }
                        let (rows, partial) = caller.rows(section.path()).await?;
                        if partial.is_some() || rows.iter().any(|v| v["name"] == name) {
                            return Err(failed());
                        }
                        (name, None)
                    }
                    (Section::Sessions, None, Some(id)) => {
                        let (kind, v) = self.targets.remove(&id).ok_or_else(failed)?;
                        if kind != section || v["user_id"] == caller.uid.as_str() {
                            return Err(bad());
                        }
                        (text(&v, "user_id")?.to_owned(), Some(v))
                    }
                    _ => return Err(bad()),
                };
                let source = if snapshot.is_some() {
                    self.pages.last().cloned().ok_or_else(failed)?
                } else {
                    section.path().to_string()
                };
                self.clear();
                let tag = opaque_ref();
                let preview = json!({"result":"review","section":section,"label":name,"id":tag,
                  "seen":snapshot.as_ref().and_then(|s|s["last_seen"].as_i64())});
                self.proposal = Some(Proposal {
                    tag,
                    source,
                    expires: (now() + 60).min(caller.l.expires),
                    section,
                    snapshot,
                    name,
                });
                Ok(out(preview))
            }
            Action::Apply { id } => {
                let q = pending
                    .filter(|q| q.tag == id && q.expires > now())
                    .ok_or_else(failed)?;
                let (items, partial) = caller.rows(&q.source).await?;
                if partial.is_some() && q.section != Section::Sessions || now() >= q.expires {
                    return Err(failed());
                }
                let (method, path, body, what) = if let Some(target) = &q.snapshot {
                    if !items.iter().any(|item| item == target) {
                        return Err(failed());
                    }
                    (
                        Method::DELETE,
                        format!("{}/id/{}", q.section.path(), clean_id(target)?),
                        None,
                        "end_session",
                    )
                } else {
                    if items.iter().any(|item| item["name"] == q.name) {
                        return Err(failed());
                    }
                    let body = match q.section {
                        Section::Groups => json!({"group":q.name}),
                        Section::Roles => json!({"role":q.name}),
                        _ => return Err(bad()),
                    };
                    (
                        Method::POST,
                        q.section.path().to_owned(),
                        Some(body),
                        "create",
                    )
                };
                let target = q
                    .snapshot
                    .as_ref()
                    .map(clean_id)
                    .transpose()?
                    .unwrap_or(&q.name);
                let trace = opaque_ref();
                audit(caller, q.section, what, target, &trace, "started");
                let result = caller.admin_request(method, &path, body).await;
                audit(
                    caller,
                    q.section,
                    what,
                    target,
                    &trace,
                    if result.is_ok() {
                        "accepted"
                    } else {
                        "unconfirmed"
                    },
                );
                result?;
                Ok(out(json!({"result":"applied","section":q.section})))
            }
            _ => Err(bad()),
        }
    }
}
