//! Offline artifact validation and signing. Never install packages or execute repository code.
use super::*;
use deadpool_postgres::Pool;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    title: String,
    author: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    version: String,
    sdk: i32,
    #[serde(
        rename = "protocolVersion",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    protocol: Option<i32>,
    #[serde(
        rename = "manifestVersion",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    manifest: Option<i32>,
    #[serde(
        rename = "sdkVersion",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    developer_sdk: Option<String>,
    books: Vec<Book>,
}
// Optional declarations may be absent but never null or coerced.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
fn invalid() -> Fault {
    Fault(400, "INVALID_PACKAGE")
}
fn text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
pub(crate) fn compile(bytes: &[u8]) -> Res<Value> {
    if bytes.len() > program::MAX {
        return Err(invalid());
    }
    #[derive(Deserialize)]
    struct Format {
        format: String,
    }
    if serde_json::from_slice::<Format>(bytes).is_ok_and(|m| m.format == program::FORMAT) {
        return program::compile(bytes);
    }
    if bytes.len() > 32768 {
        return Err(invalid());
    }
    let m: Manifest = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if m.format != format!("daydream.library/{LIBRARY_MANIFEST}")
        || m.manifest.is_some_and(|v| v != LIBRARY_MANIFEST)
        || m.protocol.is_some_and(|v| v != m.sdk)
        || m.developer_sdk
            .as_deref()
            .is_some_and(|v| v.len() > 128 || semver::Version::parse(v).is_err())
        || !LIBRARY_PROTOCOLS.contains(&m.sdk)
        || m.books.is_empty()
        || m.books.len() > 100
        || !m
            .books
            .iter()
            .all(|b| text(&b.title, 240) && text(&b.author, 160))
        || !text(&m.version, 48)
        || !m
            .version
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b".-+".contains(&v))
    {
        return Err(invalid());
    }
    serde_json::to_value(m).map_err(|_| invalid())
}

fn origin(source: &str, rev: &str) -> Res<String> {
    let url = web_url(source)?;
    let path = url.path().trim_matches('/').trim_end_matches(".git");
    let (repo, folder) = match path.split_once("/tree/HEAD/") {
        None => (path, String::new()),
        Some((name, sub)) => (name, format!("{sub}/")),
    };
    if url.host_str() != Some("github.com")
        || url.port().is_some()
        || url.scheme() != "https"
        || repo.split('/').count() != 2
        || !path.split('/').all(|s| {
            !s.is_empty()
                && s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && s != "."
                && s != ".."
        })
        || !matches!(rev.len(), 40 | 64)
        || !rev
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Fault(400, "INVALID_SOURCE"));
    }
    Ok(format!(
        "https://raw.githubusercontent.com/{repo}/{rev}/{folder}dream.json"
    ))
}
pub fn validate_source(s: &str) -> Res<()> {
    origin(s, &"0".repeat(40)).map(|_| ())
}
async fn fetch(http: &reqwest::Client, source: &str, revision: &str) -> Res<(Value, Vec<u8>)> {
    let mut response = http.get(origin(source, revision)?).send().await?;
    if response.status() != 200 {
        return Err(Fault(502, "SOURCE_NOT_AVAILABLE"));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() + buf.len() > program::MAX {
            return Err(invalid());
        }
        buf.extend_from_slice(&chunk)
    }
    Ok((compile(&buf)?, buf))
}
fn message(instance: Uuid, app: Uuid, revision: &str, source: &str, hash: &str) -> Vec<u8> {
    format!("ddh-library-v1\n{instance}\n{app}\n{revision}\n{source}\n{hash}").into_bytes()
}
fn signed_message(
    m: &Value,
    instance: Uuid,
    app: Uuid,
    revision: &str,
    source: &str,
    hash: &str,
) -> Vec<u8> {
    if m["format"] == program::FORMAT {
        return format!("ddh-program-v1\n{instance}\n{app}\n{revision}\n{source}\n{hash}")
            .into_bytes();
    }
    message(instance, app, revision, source, hash)
}
fn validate(public: &[u8], signature: &[u8], bytes: &[u8]) -> Res<()> {
    UnparsedPublicKey::new(&ED25519, public)
        .verify(bytes, signature)
        .map_err(|_| Fault(409, "UNVERIFIED_BUILD"))
}
pub fn trust() -> Option<Vec<u8>> {
    env::var("BUILDER_PUBLIC_KEY").ok().map(|k| {
        let key = URL_SAFE_NO_PAD
            .decode(k)
            .expect("Invalid builder public key");
        assert_eq!(key.len(), 32);
        key
    })
}
pub async fn verify(
    t: &tokio_postgres::Transaction<'_>,
    public: Option<&[u8]>,
    instance: Uuid,
    app: Uuid,
    h: &str,
) -> Res<Value> {
    let row=t.query_opt("SELECT e.manifest,e.revision,d.source,e.signature,e.version,e.sdk
        FROM edition e JOIN dream d ON d.id=e.dream_id JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
        WHERE e.dream_id=$1 AND e.digest=$2 AND b.status='verified' FOR SHARE OF e,b,d",&[&app,&h]).await?.ok_or(Fault(409,"BUILD_REQUIRED"))?;
    let m: Value = row.get(0);
    let rev: String = row.get(1);
    let source: String = row.get(2);
    let sig: Option<Vec<u8>> = row.get(3);
    let bytes = serde_json::to_vec(&m).map_err(|_| invalid())?;
    if program::package_digest(&m)? != h
        || compile(&bytes)? != m
        || m["version"] != row.get::<_, String>(4)
        || m["sdk"] != row.get::<_, i32>(5)
    {
        return Err(invalid());
    }
    validate(
        public.ok_or(Fault(403, "BUILDER_DISABLED"))?,
        &sig.ok_or(invalid())?,
        &signed_message(&m, instance, app, &rev, &source, h),
    )?;
    Ok(m)
}
pub(crate) fn start(pool: Pool, instance: Uuid, trust: Option<&[u8]>, forge: Option<forge::Forge>) {
    let Some(path) = env::var_os("BUILDER_PRIVATE_FILE") else {
        return;
    };
    let key = Ed25519KeyPair::from_seed_unchecked(&std::fs::read(path).expect("read build key"))
        .expect("invalid Ed25519 key");
    assert_eq!(
        Some(key.public_key().as_ref()),
        trust,
        "pinned builder key required"
    );
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .user_agent("Daydream-Artifact-Builder/3")
        .build()
        .unwrap();
    tokio::spawn(async move {
        loop {
            if let Err(e) = next(&pool, instance, &key, &http, &forge).await {
                eprintln!("Build queue: {}", e.1)
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}
async fn next(
    pool: &Pool,
    instance: Uuid,
    key: &Ed25519KeyPair,
    http: &reqwest::Client,
    forge: &Option<forge::Forge>,
) -> Res<()> {
    let db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
    let Some(row)=db.query_opt("UPDATE build_job SET status='building',claimed=now()
        WHERE id=(SELECT id FROM build_job WHERE status='queued' OR (status='building' AND claimed<now()-interval '2 minutes')
        ORDER BY created LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id,dream_id,revision,extract(epoch from claimed)::text,source_guard",&[]).await? else {return Ok(())};
    let job: Uuid = row.get(0);
    let app: Uuid = row.get(1);
    let rev: String = row.get(2);
    let claim: String = row.get(3);
    let source: String = db
        .query_one("SELECT source FROM dream WHERE id=$1", &[&app])
        .await?
        .get(0);
    drop(db);
    let guard: Option<forge::Guard> = row
        .get::<_, Option<Value>>(4)
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid())?;
    let mut fetched = if source.starts_with("forgejo:") {
        match (forge, &guard) {
            (Some(f), Some(g)) => f.fetch(pool, instance, app, g).await,
            _ => Err(Fault(403, "FORGE_DISABLED")),
        }
    } else {
        fetch(http, &source, &rev).await
    };
    // Run once per build, before taking DB locks or signing. Validate
    // exports and resource limits without executing guest instructions.
    if let Ok((m, _)) = &fetched
        && m["format"] == program::FORMAT
        && let Some(layer) = m["layers"]
            .as_object()
            .and_then(|x| x.values().find(|l| l["role"] == "local"))
    {
        let encoded = layer["body"].as_str().unwrap_or_default().to_owned();
        let mib = m["requirements"]["memoryMiB"].as_u64().unwrap_or_default();
        let valid = layer["kind"] == "wasm"
            && tokio::task::spawn_blocking(move || {
                use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
                URL_SAFE_NO_PAD
                    .decode(encoded)
                    .is_ok_and(|bytes| device_runtime::Machine::compile(&bytes, mib).is_ok())
            })
            .await
            .unwrap_or(false);
        if !valid {
            fetched = Err(Fault(400, "INVALID_MODULE"));
        }
    }
    let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
    let t = db.transaction().await?;
    // The RPC path locks the traveler before policy, dream and job. Take
    // those locks in the same order and check the lease again before signing.
    if fetched.is_ok() {
        let owner: Uuid = t
            .query_one("SELECT owner_id FROM dream WHERE id=$1", &[&app])
            .await?
            .get(0);
        if t.query_opt(
            "SELECT 1 FROM traveler WHERE id=$1 AND enabled AND creator FOR SHARE",
            &[&owner],
        )
        .await?
        .is_none()
        {
            fetched = Err(Fault(403, "DENIED"));
        } else {
            control::lock(&t, false).await?;
            if let Err(e) = control::allowed(&t, owner, None, "queue").await {
                fetched = Err(e);
            } else if t
                .query_opt(
                    "SELECT 1 FROM dream WHERE id=$1 AND owner_id=$2 AND source=$3 FOR SHARE",
                    &[&app, &owner, &source],
                )
                .await?
                .is_none()
            {
                fetched = Err(Fault(403, "DENIED"));
            } else if let (Some(f), Some(g)) = (forge, &guard)
                && let Err(e) = f.check(&t, instance, app, g).await
            {
                fetched = Err(e);
            }
        }
    }
    if t.query_opt("SELECT 1 FROM build_job WHERE id=$1 AND status='building' AND extract(epoch from claimed)::text=$2 FOR UPDATE",&[&job,&claim]).await?.is_none(){return Ok(())}
    let mut result = None::<String>;
    let status = match fetched {
        Ok((m, raw)) => {
            let h = program::package_digest(&m)?;
            let sig = key.sign(&signed_message(&m, instance, app, &rev, &source, &h));
            let added=t.execute("INSERT INTO edition(dream_id,digest,revision,sdk,version,manifest,signature) VALUES($1,$2,$3,$7,$4,$5,$6) ON CONFLICT DO NOTHING",
                &[&app,&h,&rev,&m["version"].as_str().ok_or(invalid())?,&m,&sig.as_ref(),&i32::try_from(m["sdk"].as_i64().ok_or(invalid())?).map_err(|_|invalid())?]).await?;
            // Re-authorizing a private job may reuse an identical, unpublished,
            // signed package from this exact revision. Never change a live edition.
            let rechecked=added==0 && guard.is_some() && t.query_opt("SELECT 1 FROM edition WHERE dream_id=$1 AND digest=$2 AND revision=$3 AND signature=$4 AND NOT revoked AND NOT EXISTS (SELECT 1 FROM dream WHERE id=$1 AND current_digest=$2)", &[&app,&h,&rev,&sig.as_ref()]).await?.is_some();
            if added == 1 || rechecked {
                t.execute("INSERT INTO build_source(job,hash,content) VALUES($1,$2,$3) ON CONFLICT(job) DO UPDATE SET hash=excluded.hash,content=excluded.content",&[&job,&digest(&raw),&raw]).await?;
                result = Some(h);
                "verified"
            } else {
                "duplicate"
            }
        }
        Err(Fault(400, _)) => "invalid",
        Err(Fault(403 | 409, _)) => "blocked",
        Err(_) => "unavailable",
    };
    t.execute(
        "UPDATE build_job SET status=$2,digest=$3 WHERE id=$1",
        &[&job, &status, &result],
    )
    .await?;
    t.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_protocol_four_remains_byte_compatible() {
        let f: Value =
            serde_json::from_str(include_str!("../examples/library/protocol4.fixture.json"))
                .unwrap();
        let get = |key: &str| f[key].as_str().unwrap();
        let m = compile(include_bytes!("../examples/library/dream.json")).unwrap();
        assert_eq!(m, f["manifest"]);
        assert_eq!(m["sdk"], 4);
        let h = digest(&serde_json::to_vec(&m).unwrap());
        assert_eq!(get("digest"), h);
        let public = URL_SAFE_NO_PAD.decode(get("publicKey")).unwrap();
        assert_eq!(get("signature").len(), 128);
        let signature = get("signature")
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let msg = message(
            get("instance").parse().unwrap(),
            get("dream").parse().unwrap(),
            get("revision"),
            get("source"),
            &h,
        );
        validate(&public, &signature, &msg).unwrap();
        let mut changed = msg;
        changed.push(0);
        assert!(validate(&public, &signature, &changed).is_err());
        let release: Value = serde_json::from_str(include_str!("../release.json")).unwrap();
        assert_eq!(release["softwareVersion"], VERSION);
        assert_eq!(release["protocolVersion"], PROTOCOL);
        assert_eq!(
            release["formats"]["daydream.library"]["manifestVersion"],
            LIBRARY_MANIFEST
        );
        assert_eq!(
            release["formats"]["daydream.library"]["protocols"],
            json!(LIBRARY_PROTOCOLS)
        );
    }
    #[test]
    fn data_only() {
        let sample = include_bytes!("../examples/library/dream.json");
        let mut m = compile(sample).unwrap();
        let mut explicit = m.clone();
        explicit["manifestVersion"] = json!(1);
        explicit["protocolVersion"] = json!(4);
        // A package API change by itself does not choose another wire protocol.
        for version in ["0.4.1", "1.0.0", "7.2.0-alpha.1+test"] {
            explicit["sdkVersion"] = json!(version);
            assert_eq!(
                compile(&serde_json::to_vec(&explicit).unwrap()).unwrap(),
                explicit
            );
        }
        for (field, bad) in [
            ("protocolVersion", json!(5)),
            ("manifestVersion", json!(4)),
            ("manifestVersion", Value::Null),
            ("sdkVersion", json!(4)),
            ("sdkVersion", json!("1.0")),
        ] {
            let mut invalid = explicit.clone();
            invalid[field] = bad;
            assert!(compile(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        m["sdk"] = json!(3);
        assert_eq!(compile(&serde_json::to_vec(&m).unwrap()).unwrap(), m);
        for field in [json!(5), json!(0), json!("0.4.1")] {
            m["sdk"] = field;
            assert!(compile(&serde_json::to_vec(&m).unwrap()).is_err());
        }
        m["sdk"] = json!(4);
        m["format"] = json!("daydream.library/2");
        assert!(compile(&serde_json::to_vec(&m).unwrap()).is_err());
        m["format"] = json!("daydream.library/1");
        m["script"] = json!("no");
        assert!(compile(&serde_json::to_vec(&m).unwrap()).is_err());
        assert!(compile(&[0; 32769]).is_err());
        for repo in [
            "https://other.test/a/b",
            "https://github.com/a%2fb/c",
            "https://github.com/a/b?q=1",
            "https://github.com/a/b/c",
        ] {
            assert!(validate_source(repo).is_err())
        }
        assert!(validate_source("https://github.com/owner/book.git").is_ok());
        let rev = "a".repeat(64);
        assert_eq!(
            origin(
                "https://github.com/owner/name/tree/HEAD/examples/library",
                &rev
            )
            .unwrap(),
            format!(
                "https://raw.githubusercontent.com/owner/name/{rev}/examples/library/dream.json"
            )
        );
    }
}
