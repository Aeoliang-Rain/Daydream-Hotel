//! Local-only ticket materialization. Approval is an OS-protected document
//! created by a reauthenticated administrator. Nothing accepts it over HTTP.
use super::*;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Approval {
    action: String,
    instance: Uuid,
    epoch: Uuid,
    actor: Uuid,
    expires_at: u64,
    package_id: Option<Uuid>,
    target: Option<Uuid>,
    restrictions_hash: Option<String>,
    package: PathBuf,
    authority: PathBuf,
    operation: Option<PathBuf>,
    hotel_schema: String,
    host: String,
    port: u16,
    user: String,
    gateway: u16,
    host_key: String,
    identity: String,
    device: String,
}
fn ssh(raw: &str) -> Result<Vec<u8>> {
    const HEADER: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    let data = STANDARD.decode(raw).map_err(|_| CONFIG)?;
    require(
        data.starts_with(HEADER)
            && data.len() == HEADER.len() + 32
            && STANDARD.encode(&data) == raw,
        CONFIG,
    )?;
    Ok(data)
}
fn fingerprint(key: &[u8]) -> String {
    format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, key))
    )
}
pub async fn issue(path: &Path) -> Result<Value> {
    let a: Approval = decode(&read_file(path, 16384, true)?)?;
    let dir = directory(path.parent().ok_or(CONFIG)?)?;
    let authority = key_file(&a.authority)?;
    let device = B64.decode(&a.device).map_err(|_| CONFIG)?;
    let host = ssh(&a.host_key)?;
    let identity = ssh(&a.identity)?;
    let restore = a.action == "restore";
    let issued = now();
    require(
        a.authority.is_absolute()
            && a.package.is_absolute()
            && matches!(a.action.as_str(), "backup" | "serve" | "restore")
            && !a.actor.is_nil()
            && !a.instance.is_nil()
            && !a.epoch.is_nil()
            && a.expires_at > issued
            && a.expires_at - issued <= 7200
            && !a.user.is_empty()
            && a.user.len() <= 64
            && !a.user.starts_with('-')
            && a.user
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
            && a.host.len() <= 253
            && a.host.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-')
            })
            && a.gateway >= 1024
            && a.port > 0
            && device.len() == 32
            && device != authority
            && identity != host
            && (a.action == "serve") == a.operation.is_none()
            && (a.action == "backup") == a.package_id.is_none()
            && restore == a.target.is_some()
            && restore == a.restrictions_hash.is_some()
            && a.target.is_none_or(|id| !id.is_nil())
            && a.restrictions_hash.as_deref().is_none_or(valid_hash),
        CONFIG,
    )?;
    let package = a.package_id.unwrap_or_else(Uuid::new_v4);
    require(!package.is_nil(), CONFIG)?;
    if a.action == "serve" {
        let index = archive::Signed::parse(
            &read_file(&a.package.join("index.json"), archive::LIMIT, false)?,
            &authority,
        )?
        .index;
        require(
            index.instance == a.instance && index.package == package,
            CONFIG,
        )?;
    } else {
        require(!a.package.try_exists().map_err(|_| IO)?, CONFIG)?;
    }
    if !restore {
        let source = database::operator_source(a.hotel_schema.clone()).await?;
        database::live_operator(&[source], a.instance, a.actor).await?;
    }
    let ticket = B64.encode(random::<32>()?);
    let ticket_hash = digest(ticket.as_bytes());
    let generation = Uuid::new_v4();
    // Use the lexical parent for reproducible absolute config paths on
    // Windows, where canonicalization may add a device prefix.
    let parent = path.parent().ok_or(CONFIG)?;
    let permit = parent.join("permit.json");
    let public = parent.join("device.pub");
    let grant = json!({"enabled":true,"epoch":a.epoch,"generation":generation,"actor":a.actor,
        "scope":a.action,"instance":a.instance,"issuedAt":issued,"expiresAt":a.expires_at,
        "package":package,"target":a.target,"restrictionsHash":a.restrictions_hash,
        "ticketHash":ticket_hash,"deviceHash":digest(&device)});
    let policy = service::Gate::validate(&permit, &a.action, a.instance, &bytes(&grant)?)?;
    policy.remote()?;
    if let Some(config) = &a.operation {
        service::Config::open(config)?.accepts(
            &policy,
            &authority,
            a.instance,
            &a.package,
            &a.hotel_schema,
        )?;
    }
    let server = json!({"action":a.action,"operation":a.operation,"permit":permit,"instance":a.instance,
        "package":a.package,"authority":a.authority,"deviceKey":public,"ticketHash":ticket_hash,
        "port":a.gateway,"hotelSchema":a.hotel_schema});
    let client = json!({"action":a.action,"generation":generation,"package":package,"instance":a.instance,
        "target":a.target,"actor":a.actor,"ticket":ticket,"expiresAt":a.expires_at,
        "device":a.device,"authority":B64.encode(authority),"user":a.user,"host":a.host,"port":a.port,
        "gateway":a.gateway,"hostKey":a.host_key,"identity":a.identity});
    save(&public, &device)?;
    save(&permit, &bytes(&grant)?)?;
    policy.check()?;
    save(&dir.join("serve.json"), &bytes(&server)?)?;
    save(&dir.join("windows.json"), &bytes(&client)?)?;
    sync_dir(&dir)?;
    Ok(
        json!({"generation":generation,"package":package,"instance":a.instance,"actor":a.actor,
        "expiresAt":a.expires_at,"hostFingerprint":fingerprint(&host),"sourceFingerprint":fingerprint(&authority)}),
    )
}
