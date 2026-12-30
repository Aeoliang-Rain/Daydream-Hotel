//! Per-file permits for one explicit selection. The login identifier comes from
//! the authenticated client backend. Neither the guest nor the SDK supplies it.
use super::*;

pub(crate) fn login(envelope: &Value) -> Option<Uuid> {
    id(envelope, "pushSession").ok().filter(|v| !v.is_nil())
}
fn metadata(v: &Value) -> Res<String> {
    let name = text(&v["name"], 240)?;
    let kind = text(&v["kind"], 40)?;
    let bytes = v["bytes"]
        .as_i64()
        .filter(|n| (1..=1_073_741_824).contains(n))
        .ok_or(BAD)?;
    let checksum = hash(&v["checksum"])?;
    if v.get("recordKey").is_some() {
        return Err(DENY);
    }
    Ok(digest(
        json!([name, bytes, kind, checksum, v["vault"]])
            .to_string()
            .as_bytes(),
    ))
}

pub(crate) async fn consent(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    envelope: &Value,
) -> Res<()> {
    let session = login(envelope).ok_or(DENY)?;
    let v = &envelope["data"];
    let request = id(v, "request")?;
    let binding = metadata(v)?;
    if request.is_nil() || !grant(t, user, app, "open").await? {
        return Err(DENY);
    }
    let sealed = v.get("vault").is_some();
    if sealed {
        let binding = &v["vault"];
        let package = hash(&binding["digest"])?;
        let device = id(binding, "device")?;
        let item = id(binding, "item")?;
        let revision = id(binding, "revision")?;
        let parent = if binding["parent"].is_null() {
            None
        } else {
            Some(id(binding, "parent")?)
        };
        if v["name"] != "sealed.bin"
            || v["kind"] != "application/ciphertext"
            || binding
                != &json!({"device":device,"item":item,"revision":revision,"parent":parent,"digest":package})
            || device.is_nil()
            || item.is_nil()
            || revision.is_nil()
        {
            return Err(DENY);
        }
        t.query_opt(
            "SELECT FROM device_identity d JOIN edition e ON e.dream_id=$1 AND e.digest=$2
             JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             WHERE d.id=$3 AND d.traveler_id=$4 AND d.state='trusted'
               AND b.published AND b.status='verified' AND NOT e.revoked AND NOT e.operator_hold
               AND (e.until_time IS NULL OR e.until_time>clock_timestamp()) FOR SHARE OF d,e,b",
            &[&app,&package,&device,&user],
        ).await?.ok_or(DENY)?;
    }
    let folder: Option<Uuid> = match v.get("folder") {
        None if sealed => return Err(DENY),
        None => None,
        Some(value) => {
            let resource = text(value, 128)?;
            Some(t.query_opt("SELECT object_id FROM cloud_object WHERE dream=$1 AND resource=$2 AND kind='folder' AND encrypted=$3 FOR SHARE",&[&app,&resource,&sealed]).await?.ok_or(DENY)?.get(0))
        }
    };
    t.execute(
        "DELETE FROM upload_consent WHERE expires<=clock_timestamp()",
        &[],
    )
    .await?;
    let created=t.execute(
      "INSERT INTO upload_consent(traveler_id,dream_id,request_id,login_session,folder_id,metadata,epoch)
       SELECT $1,$2,$3,$4,$5,$6,epoch FROM hotel_instance
       ON CONFLICT DO NOTHING", &[&user,&app,&request,&session,&folder,&binding]).await?;
    if created == 0
        && t.query_opt(
            "SELECT 1 FROM upload_consent WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3
        AND login_session=$4 AND folder_id IS NOT DISTINCT FROM $5 AND metadata=$6
        AND epoch=(SELECT epoch FROM hotel_instance) AND expires>clock_timestamp() FOR SHARE",
            &[&user, &app, &request, &session, &folder, &binding],
        )
        .await?
        .is_none()
    {
        return Err(CONFLICT);
    }
    Ok(())
}

pub(super) async fn check(
    t: &Transaction<'_>,
    (user, app, epoch): (Uuid, Uuid, i64),
    request: Uuid,
    folder: Option<Uuid>,
    session: Option<Uuid>,
    cmd: &str,
    v: &Value,
) -> Res<()> {
    let login = session.ok_or(DENY)?;
    let receipt=t.query_opt(
        "SELECT metadata FROM upload_consent WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3
          AND login_session=$4 AND folder_id IS NOT DISTINCT FROM $5
          AND epoch=$6 AND expires>clock_timestamp() FOR SHARE",
        &[&user,&app,&request,&login,&folder,&epoch]).await?.ok_or(DENY)?;
    if cmd == "fileBegin" && metadata(v)? != receipt.get::<_, String>(0) {
        return Err(CONFLICT);
    }
    Ok(())
}

// A once-only credential must match the exact staged file and the signed
// packet. Only the final atomic publication consumes it. Rolling back the
// journal therefore also rolls back consumption.
pub(super) async fn consume_vault(
    t: &Transaction<'_>,
    (user, app, epoch): (Uuid, Uuid, i64),
    folder: Uuid,
    session: Option<Uuid>,
    request: Uuid,
    descriptor: &Value,
) -> Res<()> {
    let login = session.ok_or(DENY)?;
    let binding = metadata(descriptor)?;
    t.query_opt(
        "DELETE FROM upload_consent WHERE traveler_id=$1 AND dream_id=$2 AND request_id=$3
          AND login_session=$4 AND folder_id=$5 AND epoch=$6 AND metadata=$7
          AND expires>clock_timestamp() RETURNING request_id",
        &[&user, &app, &request, &login, &folder, &epoch, &binding],
    )
    .await?
    .ok_or(DENY)?;
    Ok(())
}
