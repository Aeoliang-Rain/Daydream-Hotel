//! Optional loopback Forgejo upstream. Pin each repository by service, numeric
//! ID and canonical path. Read credentials are assigned to one hotel subject.
pub(crate) mod git;
pub(crate) mod relay;
pub(crate) mod web;
use super::*;
use base64::engine::general_purpose::STANDARD;
use reqwest::{Client, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{path::PathBuf, time::Duration};
use tokio_postgres::Transaction;
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct Forge {
    service: Uuid,
    base: String,
    vault: Option<PathBuf>,
    git_users: Option<PathBuf>,
    pub(crate) community: Option<std::sync::Arc<web::Gateway>>,
    client: Client,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reader {
    account: i64,
    token: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(crate) struct Guard {
    source: String,
    service: Uuid,
    repo: i64,
    owner: Uuid,
    private: bool,
    generation: Option<i64>,
    approval: Option<Uuid>,
    revision: String,
    snapshot: String,
    version: String,
}

pub(crate) struct Snapshot {
    pub(crate) raw: Vec<u8>,
    pub(crate) manifest: Value,
    proof: Guard,
}
pub(crate) struct Inspection {
    pub(crate) source: String,
    pub(crate) owner: Uuid,
    pub(crate) repo: i64,
    pub(crate) private: bool,
    name: String,
    credential: Option<header::HeaderValue>,
}
fn unavailable() -> Fault {
    Fault(503, "FORGE_UNAVAILABLE")
}
fn invalid() -> Fault {
    Fault(400, "INVALID_SOURCE")
}
fn denied() -> Fault {
    Fault(403, "SOURCE_DENIED")
}
fn blocked() -> Fault {
    Fault(403, "PRIVATE_PUBLICATION_DENIED")
}
fn key_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
}
fn site(s: &str) -> Res<String> {
    let url = web_url(s)?;
    if !matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
        || url.origin().ascii_serialization() != s
    {
        return Err(invalid());
    }
    Ok(s.to_string())
}
fn repo_id(s: &str) -> Res<i64> {
    let n = s.parse::<i64>().map_err(|_| invalid())?;
    if n <= 0 || n.to_string() != s {
        return Err(invalid());
    }
    Ok(n)
}
pub(crate) fn validate_revision(rev: &str) -> Res<()> {
    if !matches!(rev.len(), 40 | 64)
        || !rev
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(Fault(400, "INVALID_COMMIT"));
    }
    Ok(())
}
pub(crate) fn active(config: &Option<Forge>) -> Res<&Forge> {
    config.as_ref().ok_or(Fault(403, "FORGE_DISABLED"))
}
impl Forge {
    pub(crate) async fn configure(
        db: &deadpool_postgres::Object,
        instance: Uuid,
        builder: bool,
    ) -> Res<Option<Self>> {
        let Some(value) = env::var_os("FORGEJO_ENDPOINT") else {
            if web::configured() || env::var_os("FORGEJO_SERVICE_ID").is_some()
                || env::var_os("FORGEJO_GIT_USERS").is_some()
                || env::var_os("FORGEJO_READERS").is_some()
            {
                return Err(invalid());
            }
            return Ok(None);
        };
        let base = site(value.to_str().ok_or_else(invalid)?)?;
        let service = required("FORGEJO_SERVICE_ID")
            .parse::<Uuid>()
            .map_err(|_| invalid())?;
        if service.is_nil() {
            return Err(invalid());
        }
        let vault = env::var_os("FORGEJO_READERS").map(PathBuf::from);
        let git_users = env::var_os("FORGEJO_GIT_USERS").map(PathBuf::from);
        if git_users.is_some() && git_users == vault {return Err(invalid())}
        for p in vault.iter().chain(git_users.iter()) {
            if !p.is_absolute() || !p.is_dir() || p.is_symlink() {
                return Err(invalid());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if p.metadata().map_err(|_| invalid())?.permissions().mode() & 0o077 != 0 {
                    return Err(invalid());
                }
            }
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .user_agent("Daydream-Hotel-Source/1")
            .build()?;
        if builder {
            db.query_opt("SELECT 1 FROM forge_policy WHERE instance=$1 AND service=$2",
              &[&instance,&service]).await?.ok_or_else(denied)?;
        } else {
            db.execute(
                "INSERT INTO forge_policy(instance,service) VALUES($1,$2) ON CONFLICT DO NOTHING",
                &[&instance, &service],
            )
            .await?;
        }
        Ok(Some(Self {
            service,
            community: web::configure(&base)?,
            base,
            vault,
            git_users,
            client,
        }))
    }
    async fn get(
        &self,
        path: &str,
        cred: Option<&header::HeaderValue>,
        limit: usize,
    ) -> Res<Value> {
        let mut req = self
            .client
            .get(format!("{}/api/v1/{path}", self.base))
            .header(header::ACCEPT, "application/json");
        if let Some(value) = cred {
            req = req.header(header::AUTHORIZATION, value.clone());
        }
        let mut response = req.send().await.map_err(|_| unavailable())?;
        if response.status() != 200 {
            return Err(if matches!(response.status().as_u16(), 401 | 403 | 404) {
                denied()
            } else {
                unavailable()
            });
        }
        let mut buf = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > limit - buf.len() {
                return Err(unavailable());
            }
            buf.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&buf).map_err(|_| unavailable())
    }
    async fn key(&self, owner: Uuid) -> Res<header::HeaderValue> {
        let vault = self.vault.as_ref().ok_or_else(denied)?;
        let path = vault.join(format!("{owner}.json"));
        let stat = tokio::fs::symlink_metadata(&path)
            .await
            .map_err(|_| denied())?;
        if !stat.is_file() || stat.len() > 4096 {
            return Err(denied());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if stat.permissions().mode() & 0o077 != 0 {
                return Err(denied());
            }
        }
        let data: Reader =
            serde_json::from_slice(&tokio::fs::read(path).await.map_err(|_| denied())?)
                .map_err(|_| denied())?;
        if data.account <= 0
            || data.token.len() < 32
            || !data
                .token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return Err(denied());
        }
        let mut header = header::HeaderValue::from_str(&format!("token {}", data.token))
            .map_err(|_| denied())?;
        header.set_sensitive(true);
        if self.get("user", Some(&header), 32768).await?["id"].as_i64() != Some(data.account) {
            return Err(denied());
        }
        Ok(header)
    }
    pub(crate) async fn inspect(
        &self,
        source: &str,
        owner: Uuid,
        register: bool,
    ) -> Res<Inspection> {
        let prefix = format!("forgejo:{}:", self.service);
        let (pinned, name) = if register {
            (None, source.strip_prefix("forgejo:").ok_or_else(invalid)?)
        } else {
            let (n, name) = source
                .strip_prefix(&prefix)
                .and_then(|v| v.split_once(':'))
                .ok_or_else(denied)?;
            (Some(repo_id(n)?), name)
        };
        if name.split('/').count() != 2 || !name.split('/').all(key_part) {
            return Err(invalid());
        }
        let path = format!("repos/{name}");
        let (metadata, credential) = match self.get(&path, None, 65536).await {
            Ok(data) if data["private"] == false && data["internal"] != true => (data, None),
            Ok(_) | Err(Fault(403, _)) => {
                let hdr = self.key(owner).await?;
                let data = self.get(&path, Some(&hdr), 65536).await?;
                if data["permissions"]["pull"] != true {
                    return Err(denied());
                }
                (data, Some(hdr))
            }
            Err(e) => return Err(e),
        };
        let repo = metadata["id"]
            .as_i64()
            .filter(|v| *v > 0)
            .ok_or_else(denied)?;
        if pinned.is_some_and(|id| repo != id) || metadata["full_name"].as_str() != Some(name) {
            return Err(denied());
        }
        Ok(Inspection {
            source: format!("{prefix}{repo}:{name}"),
            repo,
            owner,
            private: credential.is_some(),
            name: name.into(),
            credential,
        })
    }
    pub(crate) async fn snapshot(&self, view: &Inspection, revision: &str) -> Res<Snapshot> {
        validate_revision(revision)?;
        let base = format!("repos/{}", view.name);
        let cred = view.credential.as_ref();
        let commit = self
            .get(&format!("{base}/git/commits/{revision}"), cred, 262144)
            .await?;
        if commit["sha"].as_str() != Some(revision) {
            return Err(invalid());
        }
        let obj = self
            .get(
                &format!("{base}/contents/dream.json?ref={revision}"),
                cred,
                2 * program::MAX,
            )
            .await?;
        if obj["type"] != "file" || obj["encoding"] != "base64" || obj["path"] != "dream.json" {
            return Err(invalid());
        }
        let raw = STANDARD
            .decode(
                obj["content"]
                    .as_str()
                    .ok_or_else(invalid)?
                    .replace(['\n', '\r'], ""),
            )
            .map_err(|_| invalid())?;
        if raw.len() > program::MAX || obj["size"].as_u64() != Some(raw.len() as u64) {
            return Err(invalid());
        }
        let manifest = builder::compile_source(&raw)?;
        let live = self.inspect(&view.source, view.owner, false).await?;
        if live.name != view.name
            || live.private != view.private
            || live.credential != view.credential
        {
            return Err(denied());
        }
        let proof = Guard {
            source: view.source.clone(),
            generation: None,
            approval: None,
            repo: view.repo,
            service: self.service,
            owner: view.owner,
            private: view.private,
            revision: revision.to_string(),
            snapshot: digest(&raw),
            version: manifest["version"].as_str().ok_or_else(invalid)?.to_owned(),
        };
        Ok(Snapshot {
            raw,
            manifest,
            proof,
        })
    }
}

pub(crate) struct Entry {
    pub(crate) view: Inspection,
    pub(crate) snapshot: Option<Snapshot>,
    // A fresh permission is bound before fetching, and checked again while
    // committing. Never rewrite the proof that the signer actually saw.
    publication: Option<Guard>,
}
fn approval_required() -> Fault {
    Fault(403, "PRIVATE_APPROVAL_REQUIRED")
}
fn stale() -> Fault {
    Fault(409, "STALE_FORGE_POLICY")
}
fn str_field<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str().filter(|v| !v.is_empty()).ok_or_else(invalid)
}
fn revision(v: &Value) -> Res<i64> {
    v["generation"].as_i64().ok_or_else(stale)
}
async fn log(t: &Transaction<'_>, actor: Uuid, action: &str, detail: &Value) -> Res<()> {
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
        &[&actor, &action, detail],
    )
    .await?;
    Ok(())
}

impl Forge {
    async fn policy(&self, t: &Transaction<'_>, instance: Uuid) -> Res<(String, i64)> {
        let row=t.query_one("SELECT mode,generation FROM forge_policy WHERE instance=$1 AND service=$2 FOR SHARE",&[&instance,&self.service]).await?;
        Ok((row.get(0), row.get(1)))
    }
    // Local decision only. No network I/O while holding row locks.
    async fn decide(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        dream: Uuid,
        guard: &Guard,
    ) -> Res<Guard> {
        if self.service != guard.service {
            return Err(denied());
        }
        let mut expected = guard.clone();
        expected.generation = None;
        expected.approval = None;
        if guard.private {
            let (mode, generation) = self.policy(t, instance).await?;
            expected.generation = Some(generation);
            match mode.as_str() {
                "allow" => {}
                "request" => {
                    let row = t
                        .query_opt(
                            "SELECT id FROM forge_permission WHERE
                        instance=$1 AND service=$2 AND generation=$3 AND dream=$4 AND repository=$5
                        AND requested_by=$6 AND status='approved' AND (scope='ongoing'
                            OR (scope='until' AND expires>clock_timestamp())
                            OR (scope='once' AND revision=$7 AND version=$8 AND snapshot=$9))
                        ORDER BY (scope='once') DESC,decided DESC,id LIMIT 1 FOR SHARE",
                            &[
                                &instance,
                                &self.service,
                                &generation,
                                &dream,
                                &guard.repo,
                                &guard.owner,
                                &guard.revision,
                                &guard.version,
                                &guard.snapshot,
                            ],
                        )
                        .await?
                        .ok_or_else(approval_required)?;
                    expected.approval = Some(row.get(0));
                }
                _ => return Err(blocked()),
            }
        }
        Ok(expected)
    }
    pub(crate) async fn preflight(
        &self,
        pool: &deadpool_postgres::Pool,
        instance: Uuid,
        subject: &str,
        cmd: &str,
        v: &Value,
    ) -> Res<Option<Entry>> {
        let mut db = pool.get().await.map_err(|_| unavailable())?;
        let t = db.transaction().await?;
        let row = t
            .query_opt(
                "SELECT id FROM traveler WHERE subject=$1 AND enabled AND creator",
                &[&subject],
            )
            .await?
            .ok_or_else(denied)?;
        let owner: Uuid = row.get(0);
        let cap = if cmd == "askForge" || cmd == "previewForge" {
            "publish"
        } else {
            cmd
        };
        control::allowed(&t, owner, None, cap).await?;
        let mut dream = None;
        let mut guard = None;
        let source = if cmd == "create" {
            str_field(v, "source")?.trim().to_owned()
        } else {
            let id = hotel::id(v, "dream")?;
            dream = Some(id);
            let name: String = t
                .query_opt(
                    "SELECT source FROM dream WHERE id=$1 AND owner_id=$2",
                    &[&id, &owner],
                )
                .await?
                .ok_or_else(denied)?
                .get(0);
            if name.starts_with("forgejo:") && cmd == "publish" {
                let h = str_field(v, "digest")?;
                guard = Some(guard_for(&t, id, h).await?);
            }
            name
        };
        if !source.starts_with("forgejo:") {
            return Ok(None);
        }
        t.commit().await?;
        drop(db);
        let view = self.inspect(&source, owner, cmd == "create").await?;
        let mut publication = None;
        let snapshot = if let Some(dream) = dream {
            let rev = match &guard {
                Some((proof, _)) => proof.revision.as_str(),
                None => str_field(v, "revision")?,
            };
            validate_revision(rev)?;
            if view.private && matches!(cmd, "queue" | "publish") {
                let mut db = pool.get().await.map_err(|_| unavailable())?;
                let t = db.transaction().await?;
                let (mode, generation) = self.policy(&t, instance).await?;
                if mode == "deny" {
                    return Err(blocked());
                }
                if mode=="request"&& t.query_opt("SELECT 1 FROM forge_permission WHERE instance=$1 AND service=$2 AND generation=$3 AND dream=$4 AND repository=$5 AND requested_by=$6 AND status='approved'
                 AND (scope='ongoing' OR (scope='until' AND expires>clock_timestamp()) OR (scope='once' AND revision=$7))",
                 &[&instance,&self.service,&generation,&dream,&view.repo,&owner,&rev]).await?.is_none(){return Err(approval_required());}
                if let Some((proof, published)) = &guard {
                    // An unpublished candidate remains fenced by the policy
                    // that approved its build. A released, withdrawn edition
                    // can instead be approved anew for its exact snapshot.
                    let active = if *published {
                        self.decide(&t, instance, dream, proof).await?
                    } else {
                        proof.clone()
                    };
                    self.check(&t, instance, dream, &active).await?;
                    publication = Some(active);
                }
                t.commit().await?;
            } else if let Some((proof, _)) = &guard {
                publication = Some(proof.clone());
            }
            Some(self.snapshot(&view, rev).await?)
        } else {
            None
        };
        Ok(Some(Entry { view, snapshot, publication }))
    }
    pub(crate) async fn check(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        dream: Uuid,
        guard: &Guard,
    ) -> Res<()> {
        let src = &guard.source;
        if t.query_opt("SELECT 1 FROM dream d JOIN traveler a ON a.id=d.owner_id
         WHERE d.id=$1 AND d.source=$2 AND d.owner_id=$3 AND a.enabled AND a.creator FOR SHARE OF d,a",
            &[&dream,&src,&guard.owner]).await?.is_none(){return Err(denied());}
        if self.decide(t, instance, dream, guard).await? != *guard {
            return Err(stale());
        }
        Ok(())
    }
    pub(crate) async fn state(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        owner: Option<Uuid>,
    ) -> Res<Value> {
        let (mode, generation) = self.policy(t, instance).await?;
        let items=t.query("SELECT jsonb_build_object('id',p.id,'dream',p.dream,'title',d.title,
          'repository',p.repository::text,'revision',p.revision,'version',p.version,'snapshot',p.snapshot,
          'requestedBy',p.requested_by,'requested',p.requested,'scope',p.scope,'expires',p.expires,
          'status',CASE WHEN p.generation<>$4 AND p.status IN ('pending','approved') THEN 'superseded'
                         WHEN p.status='approved' AND p.expires<=clock_timestamp() THEN 'expired' ELSE p.status END)
          FROM forge_permission p JOIN dream d ON d.id=p.dream WHERE p.instance=$1 AND p.service=$2
           AND ($3::uuid IS NULL OR d.owner_id=$3)
          ORDER BY p.generation DESC,(p.status='pending') DESC,p.requested DESC LIMIT 200",
          &[&instance,&self.service,&owner,&generation]).await?.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>();
        Ok(
            json!({"enabled":true,"gitSupported":self.git_users.is_some(),"community":self.community.is_some(),"service":self.service,"mode":mode,"generation":generation,"requests":items}),
        )
    }
    pub(crate) async fn change(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        uid: Uuid,
        cmd: &str,
        v: &Value,
    ) -> Res<Value> {
        let generation = revision(v)?;
        if hotel::id(v, "service")? != self.service {
            return Err(stale());
        }
        let detail = if cmd == "forgeMode" {
            let mode = str_field(v, "mode")?;
            if !matches!(mode, "allow" | "deny" | "request") {
                return Err(invalid());
            }
            let row=t.query_opt("UPDATE forge_policy SET generation=generation+1,mode=$4 WHERE instance=$1 AND service=$2 AND generation=$3 AND mode<>$4 RETURNING generation",
                 &[&instance,&self.service,&generation,&mode]).await?.ok_or_else(stale)?;
            t.execute("UPDATE forge_permission SET status='revoked',decided=clock_timestamp(),decided_by=$3 WHERE instance=$1 AND service=$2 AND status IN ('pending','approved')",&[&instance,&self.service,&uid]).await?;
            json!({"mode":mode,"generation":row.get::<_,i64>(0),"service":self.service})
        } else {
            if self.policy(t, instance).await? != ("request".into(), generation) {
                return Err(stale());
            }
            let id = hotel::id(v, "id")?;
            let status = str_field(v, "status")?;
            let (prior, scope, until) = match status {
                "approved" => {
                    let scope = v
                        .get("scope")
                        .map(|_| str_field(v, "scope"))
                        .transpose()?
                        .unwrap_or("ongoing");
                    let end = match scope {
                        "once" | "ongoing" => None,
                        "until" => Some(
                            v["until"]
                                .as_i64()
                                .filter(|n| *n > now() as i64 && *n < 4102444800)
                                .ok_or_else(invalid)?,
                        ),
                        _ => return Err(invalid()),
                    };
                    ("pending", Some(scope), end)
                }
                "rejected" => ("pending", None, None),
                "revoked" => ("approved", None, None),
                _ => return Err(invalid()),
            };
            let changed=t.execute("UPDATE forge_permission SET status=$1,scope=COALESCE($2,scope),
             expires=COALESCE(to_timestamp($3::bigint::double precision),expires),decided=clock_timestamp(),decided_by=$4
             WHERE instance=$5 AND service=$6 AND id=$7 AND generation=$8 AND status=$9",
              &[&status,&scope,&until,&uid,&instance,&self.service,&id,&generation,&prior]).await?;
            if changed != 1 {
                return Err(Fault(409, "FORGE_DECISION_CONFLICT"));
            }
            json!({"id":id,"service":self.service,"generation":generation,"status":status,"scope":scope,"until":until})
        };
        log(t, uid, cmd, &detail).await?;
        Ok(detail)
    }
}

async fn guard_for(t: &Transaction<'_>, dream: Uuid, h: &str) -> Res<(Guard, bool)> {
    let row = t.query_opt(
        "SELECT b.source_guard,b.published FROM build_job b
         JOIN build_source f ON f.job=b.id JOIN edition e USING(dream_id,digest,revision)
         WHERE b.dream_id=$1 AND b.digest=$2 AND b.status='verified'
           AND b.source_guard->>'snapshot'=f.hash AND b.source_guard->>'revision'=b.revision
         FOR SHARE OF b,f",
        &[&dream, &h],
    ).await?.ok_or_else(denied)?;
    let proof = serde_json::from_value(row.get(0)).map_err(|_| denied())?;
    Ok((proof, row.get(1)))
}
impl Guard {
    fn matches(&self, snapshot: &Snapshot) -> bool {
        let mut actual = self.clone();
        actual.generation = None;
        actual.approval = None;
        snapshot.proof == actual
    }
}
impl Forge {
    pub(crate) async fn preview(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        uid: Uuid,
        cmd: &str,
        data: &Value,
        entry: &Entry,
    ) -> Res<Value> {
        let dream = hotel::id(data, "dream")?;
        let view = &entry.view;
        let p = &entry.snapshot.as_ref().ok_or_else(invalid)?.proof;
        if view.owner != uid
            || t.query_opt(
                "SELECT 1 FROM dream WHERE id=$1 AND source=$2 AND owner_id=$3 FOR SHARE",
                &[&dream, &view.source, &uid],
            )
            .await?
            .is_none()
        {
            return Err(denied());
        }
        let (mode, generation) = self.policy(t, instance).await?;
        let mut out = json!({"repository":p.repo.to_string(),"name":view.name,"service":self.service,"generation":generation,"version":p.version,"revision":p.revision,"dream":dream,"snapshot":p.snapshot,"private":p.private,"mode":mode});
        if cmd == "askForge" {
            if !p.private || mode != "request" {
                return Err(blocked());
            }
            if revision(data)? != generation
                || hotel::id(data, "service")? != self.service
                || data["repository"] != out["repository"]
                || data["snapshot"] != p.snapshot
                || data["version"] != p.version
            {
                return Err(stale());
            }
            let row=t.query_opt("INSERT INTO forge_permission(instance,service,generation,repository,dream,requested_by,revision,version,snapshot)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING id",
                &[&instance,&self.service,&generation,&p.repo,&dream,&uid,&p.revision,&p.version,&p.snapshot]).await?.ok_or(Fault(409,"REQUEST_PENDING"))?;
            out["id"] = json!(row.get::<_, Uuid>(0));
            log(t, uid, cmd, &out).await?;
        }
        Ok(out)
    }
    pub(crate) async fn authorize(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        dream: Uuid,
        uid: Uuid,
        entry: &Entry,
    ) -> Res<Guard> {
        let p = &entry.snapshot.as_ref().ok_or_else(invalid)?.proof;
        if p.owner != uid {
            return Err(denied());
        }
        self.decide(t, instance, dream, p).await
    }
    /// Report only the current local source-policy decision. A successful result
    /// never replaces re-fetching and revalidating the exact commit at publish.
    pub(crate) async fn source_allowed(
        &self, t: &Transaction<'_>, instance: Uuid, uid: Uuid, dream: Uuid, h: &str,
    ) -> Res<()> {
        let (built, published) = guard_for(t, dream, h).await?;
        if built.owner != uid {
            return Err(denied());
        }
        let active = self.decide(t, instance, dream, &built).await?;
        if !published && active != built {
            return Err(stale());
        }
        Ok(())
    }
    pub(crate) async fn publish(
        &self,
        t: &Transaction<'_>,
        instance: Uuid,
        uid: Uuid,
        dream: Uuid,
        h: &str,
        entry: &Entry,
    ) -> Res<()> {
        let (built, published) = guard_for(t, dream, h).await?;
        let snapshot = entry.snapshot.as_ref().ok_or_else(denied)?;
        let active = entry.publication.as_ref().ok_or_else(denied)?;
        if built.owner != uid
            || !built.matches(snapshot)
            || !active.matches(snapshot)
            || (!published && *active != built)
        {
            return Err(stale());
        }
        self.check(t, instance, dream, active).await?;
        if let Some(id) = active.approval {
            let status=t.query_opt("UPDATE forge_permission SET status=CASE WHEN scope='once' THEN 'used' ELSE status END,
                used_digest=$2,used_at=clock_timestamp() WHERE id=$1 AND status='approved' AND (expires IS NULL OR expires>clock_timestamp()) RETURNING scope",
                &[&id,&h]).await?.ok_or_else(approval_required)?;
            log(
                t,
                uid,
                "forgeUsed",
                &json!({"dream":dream,"id":id,"scope":status.get::<_,String>(0),"digest":h,
                    "buildApproval":built.approval,"snapshot":built.snapshot,
                    "revision":built.revision,"republished":published}),
            )
            .await?;
        }
        // publish_build marks the job and records the outcome in this transaction.
        Ok(())
    }
    pub(crate) async fn fetch(
        &self,
        pool: &deadpool_postgres::Pool,
        instance: Uuid,
        dream: Uuid,
        guard: &Guard,
    ) -> Res<(Value, Vec<u8>)> {
        {
            let mut db = pool.get().await.map_err(|_| unavailable())?;
            let t = db.transaction().await?;
            self.check(&t, instance, dream, guard).await?;
            control::allowed(&t, guard.owner, None, "queue").await?;
            t.commit().await?;
        }
        let view = self.inspect(&guard.source, guard.owner, false).await?;
        if guard.private != view.private {
            return Err(stale());
        }
        let data = self.snapshot(&view, &guard.revision).await?;
        if !guard.matches(&data) {
            return Err(stale());
        }
        Ok((data.manifest, data.raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_origins_and_identifiers() {
        for url in [
            "https://example.test",
            "http://localhost:42",
            "http://127.0.0.1:42/other",
            "http://127.0.0.1:42?foo",
            "http://u@127.0.0.1:42",
        ] {
            assert!(site(url).is_err());
        }
        assert!(site("http://127.0.0.1:39651").is_ok());
        for bad in ["-1", "+1", "0", "001", "../repo", "5?ref=other"] {
            assert!(repo_id(bad).is_err());
        }
        for bad in ["", "..", "a/b", "a%2fb", "repo?foo", "org#other"] {
            assert!(!key_part(bad));
        }
    }
}
