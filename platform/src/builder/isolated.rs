//! Private one-shot compiler. The only input is a stage challenge and the
//! immutable package. Nothing in a repository is launched or installed.
use super::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
const BROKEN: Fault = Fault(503, "COMPILER_UNAVAILABLE");
fn broken<E>(_: E) -> Fault {
    BROKEN
}
const CHALLENGE: usize = 64;
fn receipt(challenge: &[u8], hash: &str, package: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"daydream-compile-v1")
        .chain_update(challenge)
        .chain_update(hash)
        .chain_update(package)
        .finalize()
        .into()
}
const FORBIDDEN_ENV: &[&str] = &[
    "DATABASE_URL",
    "BUILDER_PRIVATE_FILE",
    "BUILDER_PUBLIC_KEY",
    "HOTEL_DATA_KEY",
    "HOTEL_SYNC_KEY",
    "HOTEL_VISIT_KEY",
    "HOTEL_BIND",
    "KEY_ADMIN",
    "KEY_TRAVELER",
    "KEY_STUDIO",
    "CLIENT_KEY",
    "FORGEJO_READERS",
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
fn forbidden_compiler_env(name: &str) -> bool {
    FORBIDDEN_ENV.contains(&name)
        || name.starts_with("FILE_S3_")
        || name.starts_with("IDENTITY_KEY")
}
pub async fn compiler() -> Res<()> {
    // Reject accidental injection of hotel credentials or signing configuration,
    // even if the process is invoked outside the production service manager.
    if env::vars().any(|(name, _)| forbidden_compiler_env(&name)) {
        return Err(BROKEN);
    }
    let mut input = tokio::io::stdin();
    let len = input.read_u32().await.map_err(broken)? as usize;
    if len > program::MAX {
        return Err(BROKEN);
    }
    let mut challenge = [0; CHALLENGE];
    input.read_exact(&mut challenge).await.map_err(broken)?;
    let mut raw = vec![0; len];
    input.read_exact(&mut raw).await.map_err(broken)?;
    let m = compile(&raw)?;
    let h = program::package_digest(&m)?;
    let mut reply = [0; 33];
    reply[0] = u8::from(validate_modules(&m).await.is_ok());
    reply[1..].copy_from_slice(&receipt(&challenge, &digest(&raw), &h));
    let mut out = tokio::io::stdout();
    out.write_all(&reply).await.map_err(broken)?;
    out.flush().await.map_err(broken)
}

async fn exchange(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    challenge: &str,
    raw: &[u8],
    package: &str,
) -> Res<()> {
    let len = u32::try_from(raw.len()).map_err(broken)?;
    output.write_u32(len).await.map_err(broken)?;
    output
        .write_all(challenge.as_bytes())
        .await
        .map_err(broken)?;
    output.write_all(raw).await.map_err(broken)?;
    output.flush().await.map_err(broken)?;
    let mut reply = [0; 33];
    input.read_exact(&mut reply).await.map_err(broken)?;
    if reply[1..] != receipt(challenge.as_bytes(), &digest(raw), package) {
        return Err(BROKEN);
    }
    match reply[0] {
        1 => Ok(()),
        0 => Err(Fault(400, "INVALID_MODULE")),
        _ => Err(BROKEN),
    }
}
#[cfg(unix)]
fn socket() -> Res<std::path::PathBuf> {
    socket_for("BUILDER_COMPILE_SOCKET")
}
#[cfg(unix)]
pub(super) fn socket_for(key: &str) -> Res<std::path::PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let path = std::path::PathBuf::from(env::var_os(key).ok_or(BROKEN)?);
    let file = std::fs::symlink_metadata(&path).map_err(broken)?;
    let dir = std::fs::symlink_metadata(path.parent().ok_or(BROKEN)?).map_err(broken)?;
    if !path.is_absolute()
        || !file.file_type().is_socket()
        || !dir.is_dir()
        || dir.mode() & 0o022 != 0
        || file.mode() & 0o007 != 0
    {
        return Err(BROKEN);
    }
    Ok(path)
}
#[cfg(unix)]
pub(super) fn configured() -> Res<()> {
    socket().map(drop)
}
#[cfg(unix)]
pub(super) async fn validate(stage: &str, raw: &[u8], package: &str) -> Res<()> {
    let mut wire = tokio::net::UnixStream::connect(socket()?)
        .await
        .map_err(broken)?;
    let (input, output) = wire.split();
    exchange(input, output, &digest(stage.as_bytes()), raw, package).await
}
// Windows development hosts have no systemd. Keep the binary protocol and
// a separate process. Linux production always requires the protected socket.
#[cfg(not(unix))]
pub(super) fn configured() -> Res<()> {
    Ok(())
}
#[cfg(not(unix))]
pub(super) async fn validate(stage: &str, raw: &[u8], package: &str) -> Res<()> {
    use std::process::Stdio;
    let path = env::current_exe().map_err(broken)?;
    let mut cmd = tokio::process::Command::new(&path);
    cmd.arg("compiler")
        .env_clear()
        .env("TOKIO_WORKER_THREADS", "1")
        .current_dir(path.parent().ok_or(BROKEN)?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
        cmd.env("SystemRoot", env::var_os("SystemRoot").ok_or(BROKEN)?);
    }
    let mut child = cmd.spawn().map_err(broken)?;
    let result = exchange(
        child.stdout.take().ok_or(BROKEN)?,
        child.stdin.take().ok_or(BROKEN)?,
        &digest(stage.as_bytes()),
        raw,
        package,
    )
    .await;
    if !child.wait().await.map_err(broken)?.success() {
        return Err(BROKEN);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stale_or_unrelated_compiler_response_is_inert() {
        for (challenge, raw, package, accepted) in [
            ("a", "x", "one", true),
            ("b", "x", "one", false),
            ("a", "y", "one", false),
            ("a", "x", "two", false),
        ] {
            let mut response = vec![1];
            response.extend_from_slice(&receipt(
                digest(challenge.as_bytes()).as_bytes(),
                &digest(raw.as_bytes()),
                package,
            ));
            assert_eq!(
                exchange(
                    response.as_slice(),
                    tokio::io::sink(),
                    &digest(b"a"),
                    b"x",
                    "one"
                )
                .await
                .is_ok(),
                accepted
            );
        }
    }
    #[test]
    fn isolated_compiler_forbids_sync_and_visit_keys() {
        for key in [
            "HOTEL_SYNC_KEY",
            "HOTEL_VISIT_KEY",
            "HOTEL_DATA_KEY",
            "FORGEJO_UI_KEY",
            "FILE_S3_SECRET_KEY",
            "FILE_S3_ACCESS_KEY",
            "IDENTITY_KEY",
            "IDENTITY_KEY_ADMIN",
            "IDENTITY_TLS_KEY",
            "CLIENT_KEY",
        ] {
            assert!(forbidden_compiler_env(key), "missing forbidden env: {key}");
        }
    }
}
