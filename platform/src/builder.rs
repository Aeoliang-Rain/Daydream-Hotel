//! Offline artifact validation and signing. Never install packages or execute repository code.
use super::*;
use deadpool_postgres::Pool;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::Value;
use std::time::Duration;
use uuid::Uuid;

fn invalid() -> Fault {
    Fault(400, "INVALID_PACKAGE")
}
pub(crate) use crate::program::compile;

mod source;
pub(crate) use source::{Publication, Sources};
pub(crate) fn signed_message(
    instance: Uuid,
    app: Uuid,
    revision: &str,
    source: &str,
    hash: &str,
) -> Vec<u8> {
    format!("ddh-program-v1\n{instance}\n{app}\n{revision}\n{source}\n{hash}").into_bytes()
}
pub(crate) fn validate(public: &[u8], signature: &[u8], bytes: &[u8]) -> Res<()> {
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
struct VerifiedManifest {
    rev: String,
    source: String,
    version: String,
    sdk: i32,
    xmin: String,
    ctid: String,
    manifest: Arc<Value>,
}
type VerifiedKey = (Uuid, Uuid, String, Vec<u8>);
const MAX_VERIFIED_MANIFESTS: usize = 128;

fn verified_cache() -> &'static Mutex<std::collections::VecDeque<(VerifiedKey, Arc<VerifiedManifest>)>> {
    static CACHE: std::sync::OnceLock<
        Mutex<std::collections::VecDeque<(VerifiedKey, Arc<VerifiedManifest>)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(std::collections::VecDeque::with_capacity(MAX_VERIFIED_MANIFESTS)))
}

pub async fn verify(
    t: &deadpool_postgres::Transaction<'_>,
    public: Option<&[u8]>,
    instance: Uuid,
    app: Uuid,
    h: &str,
) -> Res<Value> {
    let pub_key = public.ok_or(Fault(403, "BUILDER_DISABLED"))?;
    let meta_stmt = t
        .prepare_cached(
            "SELECT e.revision,d.source,e.version,e.sdk,e.xmin::text,e.ctid::text
             FROM edition e JOIN dream d ON d.id=e.dream_id
             JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             WHERE e.dream_id=$1 AND e.digest=$2 AND b.status='verified'",
        )
        .await?;
    let meta = t
        .query_opt(&meta_stmt, &[&app, &h])
        .await?
        .ok_or(Fault(409, "BUILD_REQUIRED"))?;
    let rev: String = meta.get(0);
    let source: String = meta.get(1);
    let version: String = meta.get(2);
    let sdk: i32 = meta.get(3);
    let xmin: String = meta.get(4);
    let ctid: String = meta.get(5);

    let cache_key = (instance, app, h.to_owned(), pub_key.to_vec());
    if let Ok(mut cache) = verified_cache().lock()
        && let Some(pos) = cache.iter().position(|(k, _)| k == &cache_key)
    {
        let (k, entry) = cache.remove(pos).unwrap();
        if entry.rev == rev
            && entry.source == source
            && entry.version == version
            && entry.sdk == sdk
            && entry.xmin == xmin
            && entry.ctid == ctid
        {
            let cloned = entry.manifest.as_ref().clone();
            cache.push_back((k, entry));
            return Ok(cloned);
        }
    }

    let row_stmt = t
        .prepare_cached(
            "SELECT e.manifest,e.signature
             FROM edition e
             WHERE e.dream_id=$1 AND e.digest=$2",
        )
        .await?;
    let row = t
        .query_opt(&row_stmt, &[&app, &h])
        .await?
        .ok_or(Fault(409, "BUILD_REQUIRED"))?;
    let m: Value = row.get(0);
    let sig: Option<Vec<u8>> = row.get(1);
    let bytes = serde_json::to_vec(&m).map_err(|_| invalid())?;
    if program::package_digest(&m)? != h
        || compile(&bytes)? != m
        || m["version"] != version
        || m["sdk"] != sdk
    {
        return Err(invalid());
    }
    validate(
        pub_key,
        &sig.ok_or(invalid())?,
        &signed_message(instance, app, &rev, &source, h),
    )?;
    if let Ok(mut cache) = verified_cache().lock() {
        if cache.len() >= MAX_VERIFIED_MANIFESTS {
            cache.pop_front();
        }
        cache.push_back((
            cache_key,
            Arc::new(VerifiedManifest {
                rev,
                source,
                version,
                sdk,
                xmin,
                ctid,
                manifest: Arc::new(m.clone()),
            }),
        ));
    }
    Ok(m)
}
mod isolated;
pub(crate) mod rust;
pub(crate) fn compile_source(bytes: &[u8]) -> Res<Value> {
    program::parse(bytes, true)
}
pub use isolated::compiler;
const FORBIDDEN_ENV: &[&str] = &[
    "KEY_STUDIO",
    "KEY_ADMIN",
    "KEY_TRAVELER",
    "CLIENT_KEY",
    "HOTEL_DATA_KEY",
    "HOTEL_SYNC_KEY",
    "HOTEL_VISIT_KEY",
    "HOTEL_BIND",
    "FORGEJO_GIT_USERS",
    "FORGEJO_UI_KEY",
    "IDENTITY_KEY",
    "IDENTITY_KEY_TRAVELER",
    "IDENTITY_KEY_STUDIO",
    "IDENTITY_KEY_ADMIN",
    "IDENTITY_TLS_KEY",
    "IDENTITY_ROUTE_VALUE",
    "FILE_S3_ACCESS_KEY",
    "FILE_S3_SECRET_KEY",
    "FILE_S3_ENDPOINT",
    "FILE_S3_BUCKET",
    "FILE_S3_REGION",
    "FILE_S3_PREFIX",
    "PUSH_SYSTEM_KEY",
    "PUSH_HOSTED_KEY",
];
fn forbidden_env_name(name: &str) -> bool {
    FORBIDDEN_ENV.contains(&name)
        || name.starts_with("FILE_S3_")
        || name.starts_with("IDENTITY_KEY")
}
pub async fn start() {
    for (k, _) in env::vars() {
        assert!(
            !forbidden_env_name(&k),
            "unrelated credentials configured for builder"
        );
    }
    isolated::configured().expect("protected compiler socket required");
    let pool = hotel::pool();
    let instance: Uuid = required("HOTEL_ID").parse().expect("HOTEL_ID");
    let db = pool.get().await.expect("builder database");
    db.query_one(
        "SELECT 1 FROM hotel_instance WHERE id=$1 AND schema_version=1",
        &[&instance],
    )
    .await
    .expect("migrate the hotel before starting its builder");
    // Refuse an API, owner or administrator connection even when it can
    // satisfy every SQL query made by the signer.
    let scoped=db.query_one("SELECT current_user=session_user AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
        AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
        AND NOT has_column_privilege('traveler','subject','SELECT')
        AND NOT has_column_privilege('traveler','creator','UPDATE')
        AND NOT has_column_privilege('dream','current_digest','UPDATE')
        AND NOT has_column_privilege('build_job','published','UPDATE')
        AND NOT has_column_privilege('hotel_instance','allow_rust','UPDATE')
        AND NOT has_column_privilege('forge_policy','mode','UPDATE')
        AND NOT has_table_privilege('journal','SELECT')
        AND NOT has_schema_privilege(current_schema(),'CREATE')
        FROM pg_roles WHERE rolname=current_user", &[]).await.expect("builder database role");
    assert!(
        scoped.get::<_, bool>(0),
        "a separate restricted builder role is required"
    );
    let forge = forge::Forge::configure(&db, instance, true)
        .await
        .expect("invalid Forgejo source");
    drop(db);
    let sources = Sources::configure().expect("invalid PUBLIC_GIT_ORIGIN");
    let path = std::path::PathBuf::from(required("BUILDER_PRIVATE_FILE"));
    let metadata = std::fs::symlink_metadata(&path).expect("missing signing seed");
    assert!(
        path.is_absolute() && metadata.is_file() && metadata.len() == 32,
        "invalid signing seed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            metadata.permissions().mode() & 0o077,
            0,
            "signing seed must be private"
        );
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&std::fs::read(path).expect("read build key"))
        .expect("invalid Ed25519 key");
    assert_eq!(
        Some(key.public_key().as_ref()),
        trust().as_deref(),
        "pinned builder key required"
    );
    let workers = env::var("BUILDER_WORKERS").map_or(2, |s| {
        s.parse::<usize>().expect("BUILDER_WORKERS must be 1–4")
    });
    assert!((1..=4).contains(&workers), "BUILDER_WORKERS must be 1–4");
    let key = std::sync::Arc::new(key);
    let mut tasks = tokio::task::JoinSet::new();
    if env::var_os("BUILDER_RUST_SOCKET").is_some() {
        tasks.spawn(rust::monitor(pool.clone()));
    }
    for _ in 0..workers {
        let (pool, key, forge, sources) =
            (pool.clone(), key.clone(), forge.clone(), sources.clone());
        tasks.spawn(async move {
            loop {
                match jobs::next(&pool, instance, &key, &sources, &forge).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => eprintln!("Build queue: {}", e.1),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    println!("Build coordinator ready");
    tasks.join_next().await;
    panic!("Build worker exited unexpectedly");
}
mod jobs;
pub(crate) use jobs::{cancel, enqueue};
// Every compute backend goes through the same Wasm ABI check. A local
// JS business rule may only contain the fixed constructor and canonical data. It cannot act as a compute backend. No guest code is executed here.
async fn validate_modules(m: &Value) -> Res<()> {
    if m["format"] != program::FORMAT {
        return Err(invalid());
    }
    let mib = m["requirements"]["memoryMiB"].as_u64().unwrap_or_default();
    crate::device_runtime::business::validate(m).map_err(|_| Fault(400,"INVALID_MODULE"))?;
    let mut policy_seen = false;
    for (id, layer) in m["layers"].as_object().ok_or_else(invalid)? {
        if layer["role"] == "frontend" {
            continue;
        }
        if layer["kind"] == "js" {
            if policy_seen || !program::is_local_policy(m, id, layer) {
                return Err(Fault(400, "INVALID_MODULE"));
            }
            policy_seen = true;
            continue;
        }
        let encoded = layer["body"].as_str().ok_or_else(invalid)?.to_owned();
        if layer["kind"] != "wasm"
            || !tokio::task::spawn_blocking(move || {
                URL_SAFE_NO_PAD
                    .decode(encoded)
                    .is_ok_and(|bytes| device_runtime::Machine::compile(&bytes, mib).is_ok())
            })
            .await
            .unwrap_or(false)
        {
            return Err(Fault(400, "INVALID_MODULE"));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn every_shipped_example_passes_offline_artifact_validation() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/programs");
        let mut checked = Vec::new();
        for folder in std::fs::read_dir(dir).unwrap() {
            let file = folder.unwrap().path().join("dream.json");
            if !file.is_file() {
                continue;
            }
            let raw = std::fs::read(&file).unwrap();
            let manifest = compile(&raw).unwrap_or_else(|e| panic!("{file:?}: {}", e.1));
            validate_modules(&manifest)
                .await
                .unwrap_or_else(|e| panic!("{file:?}: {}", e.1));
            checked.push(file);
        }
        assert!(checked.len() >= 18);
    }

    #[tokio::test]
    async fn signed_policy_has_canonical_routes_resources_and_business_constructor() {
        let m = compile(include_bytes!("../fixtures/programs/keepsake/dream.json")).unwrap();
        let bytes = URL_SAFE_NO_PAD
            .decode(m["layers"]["bridge"]["body"].as_str().unwrap())
            .unwrap();
        let source = String::from_utf8(bytes).unwrap();
        for changed in [
            source.replace("journal", "unknownResource"),
            source.replace("journal", "cycle"),
            source.replace("Hotel.local(", "Hotel.unchecked("),
            "var Dream = {};".to_owned(),
        ] {
            assert_ne!(source, changed);
            let mut other = m.clone();
            other["layers"]["bridge"]["body"] = json!(URL_SAFE_NO_PAD.encode(&changed));
            other["layers"]["bridge"]["sha256"] = json!(digest(changed.as_bytes()));
            assert!(matches!(
                validate_modules(&other).await,
                Err(Fault(400, "INVALID_MODULE"))
            ));
        }
        let mut cloud = m;
        cloud["layers"]["bridge"]["role"] = json!("cloud");
        assert!(validate_modules(&cloud).await.is_err());
    }

    #[tokio::test]
    async fn signing_checks_the_abi_of_every_executable_backend() {
        let m = compile(include_bytes!("../fixtures/programs/relay/dream.json")).unwrap();
        validate_modules(&m).await.unwrap();
        for name in ["notebook", "issuer"] {
            // A valid Wasm header and matching hash do not provide the hotel ABI.
            let header = b"\0asm\x01\0\0\0";
            let mut bad = m.clone();
            bad["layers"][name]["body"] = json!(URL_SAFE_NO_PAD.encode(header));
            bad["layers"][name]["sha256"] = json!(digest(header));
            let parsed = compile(&serde_json::to_vec(&bad).unwrap()).unwrap();
            assert!(matches!(
                validate_modules(&parsed).await,
                Err(Fault(400, "INVALID_MODULE"))
            ));
        }
    }
    #[test]
    fn current_signature_binds_origin_project_revision_and_contents() {
        let m = compile(include_bytes!("../fixtures/programs/manual/dream.json")).unwrap();
        let digest = program::package_digest(&m).unwrap();
        let revision = "f".repeat(40);
        let source = "https://github.com/owner/notes";
        let instance = Uuid::new_v4();
        let app = Uuid::new_v4();
        let key = Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
        let message = signed_message(instance, app, &revision, source, &digest);
        let sig = key.sign(&message);
        let verify = |data: &[u8]| validate(key.public_key().as_ref(), sig.as_ref(), data);
        verify(&message).unwrap();
        for changed in [
            signed_message(app, instance, &revision, source, &digest),
            signed_message(instance, app, &"a".repeat(40), source, &digest),
            signed_message(instance, app, &revision, "https://github.com/owner/other", &digest),
            signed_message(instance, app, &revision, source, &"0".repeat(64)),
        ] {
            assert!(verify(&changed).is_err());
        }
        let release: Value = serde_json::from_str(include_str!("../release.json")).unwrap();
        assert_eq!(release["softwareVersion"], VERSION);
        assert_eq!(release["protocolVersion"], PROTOCOL);
        assert_eq!(release["defaultProtocols"], json!([PROTOCOL]));
        assert_eq!(release["formats"], json!({
            "daydream.dream": {"manifestVersion": PROGRAM_MANIFEST, "protocols": [PROTOCOL]}
        }));
    }

    #[test]
    fn metadata_is_validated_independently_of_the_wire_protocol() {
        let mut m = compile(include_bytes!("../fixtures/programs/manual/dream.json")).unwrap();
        for version in ["0.4.1", "1.0.0", "7.2.0-alpha.1+test"] {
            m["sdkVersion"] = json!(version);
            assert_eq!(compile(&serde_json::to_vec(&m).unwrap()).unwrap(), m);
        }
        for (field, bad) in [
            ("sdk", json!(4)),
            ("protocolVersion", json!(PROTOCOL + 1)),
            ("manifestVersion", json!(PROGRAM_MANIFEST + 1)),
            ("manifestVersion", Value::Null),
            ("sdkVersion", json!(4)),
            ("sdkVersion", json!("1.0")),
            ("script", json!("no")),
            ("format", json!("daydream.dream/2")),
        ] {
            let mut invalid = m.clone();
            invalid[field] = bad;
            let bytes = serde_json::to_vec(&invalid).unwrap();
            assert!(compile(&bytes).is_err());
            assert!(compile_source(&bytes).is_err());
        }
        assert!(compile(&vec![b' '; program::MAX + 1]).is_err());
    }

    #[test]
    fn only_fixed_repository_sources_are_accepted() {
        for repo in [
            "https://other.test/a/b",
            "https://github.com/a%2fb/c",
            "https://github.com/a/b?q=1",
            "https://github.com/a/b/c",
        ] {
            assert!(source::raw_url(None, repo, &"0".repeat(40)).is_err())
        }
        assert!(
            source::raw_url(None, "https://github.com/owner/book.git", &"0".repeat(40)).is_ok()
        );
        let rev = "a".repeat(64);
        assert_eq!(
            source::raw_url(
                None,
                "https://github.com/owner/name/tree/HEAD/fixtures/programs/manual",
                &rev
            )
            .unwrap(),
            format!(
                "https://raw.githubusercontent.com/owner/name/{rev}/fixtures/programs/manual/dream.json"
            )
        );
    }
    #[test]
    fn forbidden_env_excludes_sync_and_visit_secrets() {
        for key in [
            "HOTEL_SYNC_KEY",
            "HOTEL_VISIT_KEY",
            "HOTEL_DATA_KEY",
            "FORGEJO_UI_KEY",
            "FILE_S3_SECRET_KEY",
            "FILE_S3_ACCESS_KEY",
            "IDENTITY_KEY_TRAVELER",
            "IDENTITY_TLS_KEY",
            "CLIENT_KEY",
        ] {
            assert!(forbidden_env_name(key), "missing forbidden env: {key}");
        }
    }
}
