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
    if !v["recordKey"].is_null() {
        return Err(DENY);
    }
    Ok(digest(
        json!([name, bytes, kind, checksum]).to_string().as_bytes(),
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
    let folder: Option<Uuid> = match v.get("folder") {
        None => None,
        Some(value) => {
            let resource = text(value, 128)?;
            Some(t.query_opt("SELECT object_id FROM cloud_object WHERE dream=$1 AND resource=$2 AND kind='folder' AND NOT encrypted FOR SHARE",&[&app,&resource]).await?.ok_or(DENY)?.get(0))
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
