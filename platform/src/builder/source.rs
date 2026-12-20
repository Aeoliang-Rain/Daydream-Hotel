//! Public sources are always anonymous. The operator may opt in to one
//! additional Gitea-compatible origin. A creator controls only path segments.
use super::*;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio_postgres::Transaction;

const BAD: Fault = Fault(400, "INVALID_SOURCE");
const UNAVAILABLE: Fault = Fault(502, "SOURCE_NOT_AVAILABLE");
const CHANGED: Fault = Fault(409, "SOURCE_CHANGED");

#[derive(Clone)]
pub(crate) struct Sources {
    client: reqwest::Client,
    pub(crate) extra: Option<String>,
    slots: Arc<Semaphore>,
}

fn registry(raw: &str) -> Res<String> {
    let url = web_url(raw)?;
    if url.origin().ascii_serialization() != raw
        || matches!(
            url.host_str(),
            Some("github.com" | "raw.githubusercontent.com" | "localhost")
        )
        || (url.scheme() == "http" && !matches!(url.host_str(), Some("127.0.0.1" | "[::1]")))
    {
        return Err(BAD);
    }
    Ok(raw.to_owned())
}

pub(super) fn raw_url(extra: Option<&str>, source: &str, revision: &str) -> Res<String> {
    let url = web_url(source)?;
    let origin = url.origin().ascii_serialization();
    let path = url.path().strip_prefix('/').ok_or(BAD)?;
    let path = path.strip_suffix('/').unwrap_or(path);
    // Refuse normalized aliases, dot segments, percent escapes and embedded
    // credentials instead of silently publishing from a different repository.
    if source != format!("{origin}{}", url.path())
        || !path.split('/').all(|s| {
            !s.is_empty()
                && s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && s != "."
                && s != ".."
        })
    {
        return Err(BAD);
    }
    let (repo, folder) = match path.split_once("/tree/HEAD/") {
        None => (path, String::new()),
        Some((name, sub)) => (name, format!("{sub}/")),
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if repo.split('/').count() != 2
        || repo.ends_with('/')
        || repo.ends_with("/.")
        || repo.ends_with("/..")
        || !matches!(revision.len(), 40 | 64)
        || !revision
            .bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
    {
        return Err(BAD);
    }
    if origin == "https://github.com" {
        Ok(format!(
            "https://raw.githubusercontent.com/{repo}/{revision}/{folder}dream.json"
        ))
    } else if Some(origin.as_str()) == extra {
        Ok(format!(
            "{origin}/{repo}/raw/commit/{revision}/{folder}dream.json"
        ))
    } else {
        Err(BAD)
    }
}

pub(crate) struct Proof {
    job: Uuid,
    app: Uuid,
    source: String,
    revision: String,
    digest: String,
    hash: String,
}

pub(crate) struct Publication {
    pub(crate) forge: Option<forge::Entry>,
    pub(crate) public: Option<Proof>,
}

impl Proof {
    pub(crate) async fn confirm(
        &self,
        t: &Transaction<'_>,
        app: Uuid,
        source: &str,
        h: &str,
    ) -> Res<()> {
        if self.app != app
            || self.source != source
            || self.digest != h
            || t.query_opt(
                "SELECT 1 FROM build_job b JOIN build_source f ON f.job=b.id
               JOIN edition e USING(dream_id,digest,revision)
               WHERE b.id=$1 AND b.dream_id=$2 AND b.revision=$3 AND b.digest=$4
                 AND f.hash=$5 AND b.status='verified' FOR SHARE OF b,f",
                &[&self.job, &app, &self.revision, &h, &self.hash],
            )
            .await?
            .is_none()
        {
            return Err(CHANGED);
        }
        Ok(())
    }
}

impl Sources {
    pub(crate) fn configure() -> Res<Self> {
        let extra = env::var_os("PUBLIC_GIT_ORIGIN")
            .map(|s| registry(s.to_str().ok_or(BAD)?))
            .transpose()?;
        if extra.is_some() && extra == env::var("FORGEJO_ENDPOINT").ok() {
            return Err(BAD);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .user_agent("Daydream-Artifact-Builder/4")
            .build()?;
        Ok(Self {
            client,
            extra,
            slots: Arc::new(Semaphore::new(8)),
        })
    }
    pub(crate) fn validate(&self, source: &str) -> Res<()> {
        raw_url(self.extra.as_deref(), source, &"0".repeat(40)).map(|_| ())
    }

    pub(super) async fn read(&self, source: &str, revision: &str) -> Res<Vec<u8>> {
        let target = raw_url(self.extra.as_deref(), source, revision)?;
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| Fault(503, "SOURCE_BUSY"))?;
        let mut response = self
            .client
            .get(target)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    Fault(504, "SOURCE_TIMEOUT")
                } else {
                    UNAVAILABLE
                }
            })?;
        if response.status() != 200
            || response
                .headers()
                .contains_key(reqwest::header::CONTENT_RANGE)
            || response
                .headers()
                .contains_key(reqwest::header::CONTENT_ENCODING)
        {
            return Err(UNAVAILABLE);
        }
        if response
            .content_length()
            .is_some_and(|n| n > program::MAX as u64)
        {
            return Err(invalid());
        }
        let mut buf = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            if e.is_timeout() {
                Fault(504, "SOURCE_TIMEOUT")
            } else {
                UNAVAILABLE
            }
        })? {
            if chunk.len() > program::MAX - buf.len() {
                return Err(invalid());
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    // Check both ordinary releases and atomic content+code releases. Release
    // the DB connection before any network operation. The committing transaction
    // rechecks live authority, signature and this exact source binding.
    pub(crate) async fn prepare(
        &self,
        pool: &Pool,
        subject: &str,
        command: &str,
        data: &Value,
    ) -> Res<Option<Proof>> {
        let app = hotel::id(data, "dream")?;
        let (task, package) = if command == "studioData" {
            (Some(hotel::id(data, "task")?), None)
        } else {
            (None, data["digest"].as_str())
        };
        let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
        let t = db.transaction().await?;
        let row = t
            .query_opt(
                "SELECT d.source,b.id,b.revision,b.digest,f.hash,u.id
          FROM traveler u JOIN dream d ON d.id=$2
          JOIN build_job b ON b.dream_id=d.id AND b.status='verified'
          JOIN build_source f ON f.job=b.id
          LEFT JOIN studio_task p ON p.actor=u.id AND p.dream=d.id AND p.id=$3
          WHERE u.subject=$1 AND u.enabled AND u.creator AND d.source NOT LIKE 'forgejo:%'
            AND (($3::uuid IS NULL AND d.owner_id=u.id AND b.digest=$4) OR
                 (p.state='ready' AND p.expires>clock_timestamp() AND b.digest=p.package))",
                &[&subject, &app, &task, &package],
            )
            .await?;
        let Some(row) = row else { return Ok(None) };
        control::allowed(&t, row.get(5), None, "publish").await?;
        t.commit().await?;
        drop(db);
        let proof = Proof {
            app,
            source: row.get(0),
            job: row.get(1),
            revision: row.get(2),
            digest: row.get(3),
            hash: row.get(4),
        };
        let raw = self.read(&proof.source, &proof.revision).await?;
        if digest(&raw) != proof.hash || program::package_digest(&compile(&raw)?)? != proof.digest {
            return Err(CHANGED);
        }
        Ok(Some(proof))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_registered_anonymous_paths() {
        let rev = "a".repeat(40);
        let own = "http://127.0.0.1:4077";
        assert!(registry(own).is_ok());
        assert!(registry("https://git.example.test").is_ok());
        for bad in [
            "http://git.example.test",
            "https://a@git.example.test",
            "https://git.example.test/repo",
            "http://localhost",
            "https://github.com",
        ] {
            assert!(registry(bad).is_err())
        }
        let url = format!("{own}/team/project");
        assert!(raw_url(None, &url, &rev).is_err());
        assert_eq!(
            raw_url(Some(own), &url, &rev).unwrap(),
            format!("{url}/raw/commit/{rev}/dream.json")
        );
        for bad in [
            "/a/../owner/project",
            "/a/%2e%2e/team/project",
            "/a/.git",
            "/a/b?path=x",
            "/a/b#secret",
            "/a/a%2fb",
            "/a//b",
            "/a/b/raw/main",
        ] {
            assert!(raw_url(Some(own), &format!("{own}{bad}"), &rev).is_err())
        }
        assert!(raw_url(Some(own), "http://127.0.0.1:4078/a/b", &rev).is_err());
        assert!(raw_url(Some(own), &url, "main").is_err());
    }
}
