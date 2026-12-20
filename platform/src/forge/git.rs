//! Only the studio gateway can submit a short-lived Git request. Read-only
//! build keys, users' hotel cookies and local tool tokens are never forwarded.
use super::*;
use axum::body::Bytes;
use std::collections::BTreeSet;

pub(crate) const LIMIT: usize = 16 * 1024 * 1024;
const DENIED: Fault = Fault(403, "GIT_DENIED");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Personal {
    service: Uuid,
    traveler: Uuid,
    account: i64,
    login: String,
    token: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub(crate) repository: String,
    pub(crate) branches: Vec<String>,
    pub(crate) tags: Vec<String>,
}
impl Scope {
    pub(crate) fn valid(&self) -> bool {
        self.repository.split('/').count() == 2
            && self.repository.split('/').all(key_part)
            && !self.repository.ends_with(".git")
            && self.branches.len() + self.tags.len() <= 12
            && self.branches.iter().chain(&self.tags).all(|s| {
                s.len() <= 100
                    && !s.contains("..")
                    && !s.starts_with('-')
                    && !s.ends_with('.')
                    && s.split('/').all(|part| {
                        key_part(part) && !part.starts_with('.') && !part.ends_with(".lock")
                    })
            })
    }
    pub(crate) fn writes(&self) -> bool {
        !self.branches.is_empty() || !self.tags.is_empty()
    }
    fn accepts(&self, name: &str) -> bool {
        self.branches
            .iter()
            .any(|v| Some(v.as_str()) == name.strip_prefix("refs/heads/"))
            || self
                .tags
                .iter()
                .any(|v| Some(v.as_str()) == name.strip_prefix("refs/tags/"))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) service: Uuid,
    pub(crate) traveler: Uuid,
    pub(crate) account: i64,
    pub(crate) login: String,
    pub(crate) repository: i64,
    pub(crate) primary: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    pub(crate) instance: Uuid,
    pub(crate) subject: String,
    pub(crate) expires: u64,
    pub(crate) scope: Scope,
    pub(crate) binding: Option<Binding>,
    pub(crate) operation: String,
    pub(crate) grant: Uuid,
}

// Accept a narrow v0/v1 receive-pack command list. Only the first command
// may have capabilities. Reject signed command envelopes, push options,
// duplicate refs and deletion commands. Forgejo still checks protected refs.
fn commands(mut bytes: &[u8], scope: &Scope) -> Res<()> {
    let mut refs = BTreeSet::new();
    let mut length = None;
    loop {
        let prefix = bytes.get(..4).ok_or(DENIED)?;
        if !prefix.iter().all(u8::is_ascii_hexdigit) {
            return Err(DENIED);
        }
        let n = usize::from_str_radix(std::str::from_utf8(prefix).map_err(|_| DENIED)?, 16)
            .map_err(|_| DENIED)?;
        if n == 0 {
            return if !refs.is_empty() && (bytes.len() == 4 || bytes[4..].starts_with(b"PACK")) {
                Ok(())
            } else {
                Err(DENIED)
            };
        }
        if !(5..=4096).contains(&n) || refs.len() >= 12 {
            return Err(DENIED);
        }
        let line = std::str::from_utf8(bytes.get(4..n).ok_or(DENIED)?).map_err(|_| DENIED)?;
        bytes = &bytes[n..];
        let line = line.strip_suffix('\n').unwrap_or(line);
        let cmd = if let Some((cmd, capabilities)) = line.split_once('\0') {
            if !refs.is_empty()
                || !capabilities
                    .bytes()
                    .all(|b| b == b' ' || b.is_ascii_graphic())
                || capabilities.split_ascii_whitespace().any(|s| {
                    !matches!(
                        s,
                        "report-status"
                            | "report-status-v2"
                            | "side-band-64k"
                            | "quiet"
                            | "atomic"
                            | "ofs-delta"
                            | "object-format=sha1"
                            | "object-format=sha256"
                    ) && !s.starts_with("agent=")
                })
            {
                return Err(DENIED);
            }
            cmd
        } else {
            line
        };
        let mut parts = cmd.split(' ');
        let old = parts.next().ok_or(DENIED)?;
        let new = parts.next().ok_or(DENIED)?;
        let name = parts.next().ok_or(DENIED)?;
        if parts.next().is_some()
            || validate_revision(old).is_err()
            || validate_revision(new).is_err()
            || new.bytes().all(|v| v == b'0')
            || old.len() != new.len()
            || *length.get_or_insert(old.len()) != old.len()
            || !scope.accepts(name)
            || !refs.insert(name)
        {
            return Err(DENIED);
        }
    }
}

impl Forge {
    async fn personal(&self, actor: Uuid) -> Res<(Personal, header::HeaderValue)> {
        let file = self
            .git_users
            .as_ref()
            .ok_or(DENIED)?
            .join(format!("{actor}.json"));
        let stat = tokio::fs::symlink_metadata(&file)
            .await
            .map_err(|_| DENIED)?;
        if !stat.is_file() || stat.len() > 4096 {
            return Err(DENIED);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if stat.permissions().mode() & 0o077 != 0 {
                return Err(DENIED);
            }
        }
        let user: Personal =
            serde_json::from_slice(&tokio::fs::read(file).await.map_err(|_| DENIED)?)
                .map_err(|_| DENIED)?;
        if user.traveler != actor
            || user.service != self.service
            || user.account <= 0
            || !key_part(&user.login)
            || user.token.len() < 32
            || !user
                .token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(DENIED);
        }
        let mut auth =
            header::HeaderValue::from_str(&format!("token {}", user.token)).map_err(|_| DENIED)?;
        auth.set_sensitive(true);
        let me = self.get("user", Some(&auth), 32768).await?;
        if me["id"] != user.account
            || me["login"] != user.login
            || me["is_admin"] != false
            || me["prohibit_login"] == true
            || me["active"] == false
        {
            return Err(DENIED);
        }
        Ok((user, auth))
    }
    pub(crate) async fn git(
        &self,
        pool: &deadpool_postgres::Pool,
        t: Ticket,
        body: Bytes,
    ) -> Res<Response> {
        if !t.scope.valid() || t.expires <= now() || t.expires > now() + 30 {
            return Err(DENIED);
        }
        let db = pool.get().await.map_err(|_| unavailable())?;
        let actor: Uuid = db
            .query_opt(
                "SELECT id FROM traveler WHERE subject=$1 AND enabled AND creator",
                &[&t.subject],
            )
            .await?
            .ok_or(DENIED)?
            .get(0);
        drop(db);
        let (user, auth) = self.personal(actor).await?;
        let name = &t.scope.repository;
        if matches!(t.operation.as_str(), "prepareCreate" | "create") {
            if name.split('/').next() != Some(user.login.as_str())
                || t.scope.writes()
                || !body.is_empty()
            {
                return Err(DENIED);
            }
            let requested = Binding {
                service: self.service,
                traveler: actor,
                account: user.account,
                login: user.login.clone(),
                repository: 0,
                primary: "main".to_string(),
            };
            if t.operation == "prepareCreate" && t.binding.is_none() {
                return Ok(Json(requested).into_response());
            }
            if t.binding.as_ref() != Some(&requested) || now() >= t.expires {
                return Err(DENIED);
            }
            let db = pool.get().await.map_err(|_| unavailable())?;
            if db.execute("INSERT INTO event_log(actor,action,detail) SELECT id,'forgeCreateRequested',$2 FROM traveler WHERE id=$1 AND enabled AND creator",
          &[&actor,&json!({"grant":t.grant,"repository":name,"service":self.service,"account":user.account})]).await?!=1{return Err(DENIED)}
            drop(db);
            let title = name.split('/').nth(1).ok_or(DENIED)?;
            let send = self
                .client
                .post(format!("{}/api/v1/user/repos", self.base))
                .header(header::AUTHORIZATION, auth.clone())
                .json(&json!({"name":title,"private":true,"default_branch":"main"}))
                .send()
                .await
                .map_err(|_| unavailable())?;
            if send.status() != 201 {
                return Err(DENIED);
            }
        }
        let repo = self
            .get(&format!("repos/{name}"), Some(&auth), 65536)
            .await?;
        let binding = Binding {
            service: self.service,
            traveler: actor,
            account: user.account,
            login: user.login.clone(),
            primary: repo["default_branch"].as_str().ok_or(DENIED)?.to_owned(),
            repository: repo["id"].as_i64().filter(|n| *n > 0).ok_or(DENIED)?,
        };
        if repo["full_name"] != *name
            || repo["permissions"]["pull"] != true
            || (t.scope.writes()
                && (repo["permissions"]["push"] != true || repo["archived"] == true))
        {
            return Err(DENIED);
        }
        if (t.operation == "create" || (t.operation == "inspect" && t.binding.is_none()))
            && body.is_empty()
        {
            return Ok(Json(binding).into_response());
        }
        if t.binding.as_ref() != Some(&binding) || now() >= t.expires {
            return Err(DENIED);
        }
        let (push, info) = match t.operation.as_str() {
            "readInfo" => (false, true),
            "writeInfo" => (true, true),
            "read" => (false, false),
            "write" => (true, false),
            _ => return Err(DENIED),
        };
        if (push && !t.scope.writes()) || info != body.is_empty() {
            return Err(DENIED);
        }
        if push && !info {
            commands(&body, &t.scope)?;
        }
        let db = pool.get().await.map_err(|_| unavailable())?;
        let count=db.execute("INSERT INTO event_log(actor,action,detail) SELECT id,'forgeGit',$2 FROM traveler WHERE id=$1 AND enabled AND creator",
       &[&actor,&json!({"grant":t.grant,"repository":binding.repository,"service":self.service,"account":user.account,"operation":t.operation})]).await?;
        if count != 1 {
            return Err(DENIED);
        }
        drop(db);
        let service = if push {
            "git-receive-pack"
        } else {
            "git-upload-pack"
        };
        let root = format!("{}/{name}.git", self.base);
        let (request, kind) = if info {
            (
                self.client
                    .get(format!("{root}/info/refs?service={service}")),
                "advertisement",
            )
        } else {
            (
                self.client
                    .post(format!("{root}/{service}"))
                    .header(
                        header::CONTENT_TYPE,
                        format!("application/x-{service}-request"),
                    )
                    .body(body),
                "result",
            )
        };
        let mut from = request
            .basic_auth(user.login, Some(user.token))
            .send()
            .await
            .map_err(|_| unavailable())?;
        let content = format!("application/x-{service}-{kind}");
        if from.status() != 200
            || from
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                != Some(&content)
            || from.headers().contains_key(header::CONTENT_ENCODING)
        {
            return Err(DENIED);
        }
        let mut out = Vec::new();
        while let Some(chunk) = from.chunk().await.map_err(|_| unavailable())? {
            if chunk.len() > LIMIT - out.len() {
                return Err(Fault(413, "GIT_LIMIT"));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(([(header::CONTENT_TYPE, content)], out).into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(name: &str, flags: &str) -> String {
        let body = format!("{} {} {name}{flags}\n", "0".repeat(40), "a".repeat(40));
        format!("{:04x}{body}", body.len() + 4)
    }
    #[test]
    fn every_reference_is_in_scope() {
        let scope = Scope {
            repository: "maker/trip".into(),
            branches: vec!["docs/new".into()],
            tags: vec!["demo".into()],
        };
        let one = packet(
            "refs/heads/docs/new",
            "\0 report-status side-band-64k object-format=sha1 agent=git/2.40",
        );
        let two = packet("refs/tags/demo", "");
        assert!(commands(format!("{one}{two}0000PACK").as_bytes(), &scope).is_ok());
        for bad in [
            packet("refs/heads/main", ""),
            packet("refs/tags/main", ""),
            two.repeat(2),
            packet("refs/heads/docs/new", "\0push-options"),
        ] {
            assert!(commands(format!("{one}{bad}0000PACK").as_bytes(), &scope).is_err());
        }
        assert!(commands(&[0xff; 5], &scope).is_err());
        assert!(commands(format!("{one}0000extra").as_bytes(), &scope).is_err());
    }
}
