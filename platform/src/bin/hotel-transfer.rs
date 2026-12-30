//! Daydream Hotel offline migration tool. No implicit server or scheduled export.
#![forbid(unsafe_code)]
#[path = "../../transfer/archive.rs"]
mod archive;
#[path = "../../transfer/database.rs"]
mod database;
#[path = "../../transfer/gateway.rs"]
mod gateway;
#[path = "../../transfer/issue.rs"]
mod issue;
#[path = "../../transfer/service.rs"]
mod service;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use daydream_platform::{BUILD, CHANNEL, VERSION, digest, now};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, &'static str>;
const IO: &str = "FILESYSTEM_ERROR";
const BAD: &str = "INVALID_PACKAGE";
const CONFIG: &str = "INVALID_CONFIG";
const DB: &str = "DATABASE_ERROR";
const INTEGRITY: &str = "INTEGRITY_FAILURE";
const FORBIDDEN: &str = "TRANSFER_DISABLED_OR_EXPIRED";

fn require(test: bool, code: &'static str) -> Result<()> {
    if test { Ok(()) } else { Err(code) }
}
fn valid_hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut v = [0; N];
    SystemRandom::new().fill(&mut v).map_err(|_| "RNG_FAILED")?;
    Ok(v)
}
fn check_file(p: &Path, private: bool) -> Result<fs::Metadata> {
    let m = p.symlink_metadata().map_err(|_| IO)?;
    require(m.is_file(), IO)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require(!private || m.mode() & 0o077 == 0, "INSECURE_PERMISSIONS")?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(m)
}
fn read_file(p: &Path, max: usize, private: bool) -> Result<Vec<u8>> {
    let m = check_file(p, private)?;
    require(m.len() <= max as u64, IO)?;
    let mut v = Vec::new();
    File::open(p)
        .map_err(|_| IO)?
        .take(max as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|_| IO)?;
    require(v.len() as u64 == m.len(), IO)?;
    Ok(v)
}
fn directory(p: &Path) -> Result<PathBuf> {
    require(
        p.is_absolute() && p.symlink_metadata().map_err(|_| IO)?.is_dir(),
        IO,
    )?;
    p.canonicalize().map_err(|_| IO)
}
fn create_dir(p: &Path) -> Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut opts = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        opts.mode(0o700);
    }
    opts.create(p).map_err(|_| IO)
}
fn create_file(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|_| IO)
}
fn save(p: &Path, v: &[u8]) -> Result<()> {
    let mut f = create_file(p)?;
    f.write_all(v).and_then(|_| f.sync_all()).map_err(|_| IO)
}
fn sync_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(p).and_then(|d| d.sync_all()).map_err(|_| IO)?;
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}
fn bytes(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| BAD)
}
fn decode<T: for<'a> Deserialize<'a>>(v: &[u8]) -> Result<T> {
    serde_json::from_slice(v).map_err(|_| BAD)
}
fn key_file(p: &Path) -> Result<[u8; 32]> {
    read_file(p, 32, true)?
        .try_into()
        .map_err(|_| "INVALID_KEY")
}
fn signing_key(p: &Path) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_pkcs8(&read_file(p, 512, true)?).map_err(|_| "INVALID_SIGNING_KEY")
}
fn sign(domain: &str, v: &impl Serialize, pair: &Ed25519KeyPair) -> Result<String> {
    let mut data = Vec::from(domain);
    data.extend(bytes(v)?);
    Ok(B64.encode(pair.sign(&data).as_ref()))
}
fn verify(domain: &str, v: &impl Serialize, signature: &str, key: &[u8]) -> Result<()> {
    let mut data = Vec::from(domain);
    data.extend(bytes(v)?);
    let sig = B64.decode(signature).map_err(|_| BAD)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&data, &sig)
        .map_err(|_| "INVALID_SIGNATURE")
}
fn new_keys(p: &Path) -> Result<Value> {
    require(p.is_absolute(), CONFIG)?;
    create_dir(p)?;
    for tag in ["source", "restrictions"] {
        let private =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "RNG_FAILED")?;
        let pair = Ed25519KeyPair::from_pkcs8(private.as_ref()).map_err(|_| "RNG_FAILED")?;
        save(&p.join(format!("{tag}.pk8")), private.as_ref())?;
        save(&p.join(format!("{tag}.pub")), pair.public_key().as_ref())?;
    }
    save(&p.join("recovery.key"), &random::<32>()?)?;
    sync_dir(p)?;
    Ok(json!({"generated":true,"moveRecoveryMaterialOffline":true}))
}
#[tokio::main]
async fn main() {
    let mut args = env::args_os().skip(1);
    let command = args
        .next()
        .and_then(|v| v.into_string().ok())
        .unwrap_or_default();
    let path = PathBuf::from(args.next().unwrap_or_default());
    let result = if args.next().is_some() || !path.is_absolute() {
        Err(CONFIG)
    } else {
        match command.as_str() {
            "keygen" => new_keys(&path),
            "prepare" => database::prepare(&path).await,
            "serve" => gateway::serve(path).await,
            "issue" => issue::issue(&path).await,
            "backup" | "verify" | "restore" | "witness" => service::execute(&command, &path).await,
            _ => Err(
                "USAGE: hotel-transfer keygen|prepare|issue|backup|verify|witness|restore|serve ABSOLUTE_PATH",
            ),
        }
    };
    match result {
        Ok(summary) => println!("{summary}"),
        Err(code) => {
            eprintln!("{}", json!({"error":code}));
            std::process::exit(1)
        }
    }
}
