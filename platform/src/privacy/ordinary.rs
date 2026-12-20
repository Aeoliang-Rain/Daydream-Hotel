//! An ordinary run can be opened after restoring a native profile. Its
//! operation is separate from the in-memory interactive login, never
//! accepted as a privacy approval, and bound to a single cloud resource.
use super::{CHANGED, SESSION, fingerprint, id, text};
use crate::Res;
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;

pub(super) struct Binding {
    pub(super) operation: String,
    pub(super) expires: i64,
}

pub(super) async fn bind(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    manifest: &Value,
    auth: &Value,
) -> Res<Binding> {
    let (instance, actor, app, epoch) = scope;
    let data = &auth["data"];
    let op = &data["operation"];
    let push = id(auth, "pushSession").map_err(|_| SESSION)?;
    let expires = auth["visitExpires"].as_i64().ok_or(SESSION)?;
    if push.is_nil()
        || expires <= crate::now() as i64
        || auth["product"] != "traveler"
        || auth["interactive"] != false
        || !auth["privacySession"].is_null()
        || !auth["visit"].is_null()
        || !matches!(
            auth["command"].as_str(),
            Some("startPrivacyRun" | "privacyRead" | "endPrivacyRun")
        )
        || ["pairedReader", "choice", "allow", "prompt"]
            .iter()
            .any(|k| data.get(*k).is_some())
        || op["kind"] == "readOwn"
        || op.get("pairedReader").is_some()
    {
        return Err(SESSION);
    }
    let name = text(data, "resource").map_err(|_| SESSION)?;
    // The client chooses the target, never its classification. Only the
    // verified package and the current hotel declaration are authoritative.
    let resource = manifest["resources"]
        .as_array()
        .and_then(|items| items.iter().find(|r| r["id"] == name))
        .filter(|r| {
            r["classification"] == "ordinary"
                && r["location"] == "cloud"
                && r["access"] == "owner"
                && r["privacy"].is_null()
                && (r["kind"] == "folder" || r["encrypted"] == true)
        })
        .ok_or(SESSION)?;
    if op.get("resource").is_some_and(|r| r != name) {
        return Err(SESSION);
    }
    let kind = text(resource, "kind")?;
    let encrypted = resource["encrypted"].as_bool().ok_or(SESSION)?;
    let object: Uuid = t
        .query_opt(
            "SELECT object_id FROM cloud_object WHERE dream=$1 AND resource=$2 AND kind=$3
               AND encrypted=$4 AND revision=0 AND declaration='null'::jsonb FOR SHARE",
            &[&app, &name, &kind, &encrypted],
        )
        .await?
        .ok_or(CHANGED)?
        .get(0);
    let binding = fingerprint(&json!([instance, actor, push, app, epoch, name, object]));
    Ok(Binding {
        operation: format!("@ordinary/{binding}"),
        expires,
    })
}
