//! A signed build identifies an upstream revision. It never grants a role,
//! imports data, publishes an edition or authenticates a traveler here.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const DENIED: Fault = Fault(403, "ORIGIN_DENIED");
const CONFLICT: Fault = Fault(409, "ORIGIN_CONFLICT");
const BAD: Fault = Fault(400, "INVALID_ORIGIN");
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pin {
    instance_id: Uuid,
    immutable_upstream_app_id: Uuid,
    builder_public_key: String,
    local_creator_id: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Receipt {
    instance_id: Uuid,
    immutable_upstream_app_id: Uuid,
    revision: String,
    package_manifest_digest: String,
    source: String,
    format: String,
    signature: String,
}
#[derive(Default)]
pub(super) struct Origins {
    issuers: HashMap<Uuid, [u8; 32]>,
    owners: HashMap<(Uuid, Uuid), Uuid>,
}
impl Origins {
    pub(super) fn load(local: Uuid, local_key: Option<&[u8]>) -> Res<Self> {
        match env::var("HOTEL_IMPORT_ORIGINS") {
            Ok(raw) => Self::parse(&raw, local, local_key),
            Err(env::VarError::NotPresent) => Ok(Self::default()),
            Err(_) => Err(BAD),
        }
    }
    fn parse(raw: &str, local: Uuid, local_key: Option<&[u8]>) -> Res<Self> {
        let mut map = Self::default();
        let pins: Vec<Pin> = serde_json::from_str(raw).map_err(|_| BAD)?;
        for pin in pins {
            let key: [u8; 32] = URL_SAFE_NO_PAD
                .decode(pin.builder_public_key)
                .map_err(|_| BAD)?
                .try_into()
                .map_err(|_| BAD)?;
            let issuer = pin.instance_id;
            if issuer == local
                || issuer.is_nil()
                || pin.immutable_upstream_app_id.is_nil()
                || pin.local_creator_id.is_nil()
                || local_key == Some(key.as_slice())
                || map
                    .issuers
                    .iter()
                    .any(|(other, value)| *other != issuer && value == &key)
                || map
                    .issuers
                    .insert(issuer, key)
                    .is_some_and(|old| old != key)
                || map
                    .owners
                    .insert(
                        (issuer, pin.immutable_upstream_app_id),
                        pin.local_creator_id,
                    )
                    .is_some()
            {
                return Err(BAD);
            }
        }
        Ok(map)
    }
    fn verify(&self, uid: Uuid, r: &Receipt) -> Res<()> {
        let issuer = r.instance_id;
        let app = r.immutable_upstream_app_id;
        if self.owners.get(&(issuer, app)) != Some(&uid) {
            return Err(DENIED);
        }
        let key = self.issuers.get(&issuer).ok_or(DENIED)?;
        if !matches!(r.format.as_str(), "daydream.library/1" | program::FORMAT)
            || !matches!(r.revision.len(), 40 | 64)
            || !hash(&r.revision)
            || r.package_manifest_digest.len() != 64
            || !hash(&r.package_manifest_digest)
            || r.source.len() > 512
            || r.source.chars().any(char::is_control)
            || r.signature.len() != 86
        {
            return Err(BAD);
        }

        let bytes = builder::signed_message(
            &json!({"format":r.format}),
            issuer,
            app,
            &r.revision,
            &r.source,
            &r.package_manifest_digest,
        );
        let signature = URL_SAFE_NO_PAD.decode(&r.signature).map_err(|_| BAD)?;
        builder::validate(key, &signature, &bytes)
    }
}

fn slug(data: &Value) -> Res<&str> {
    let value = field(data, "slug", 50)?;
    if !value
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(Fault(400, "INVALID_SLUG"));
    }
    Ok(value)
}
async fn export(s: &Hotel, t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<Value> {
    let row = t
        .query_opt(
            "SELECT d.source,e.revision,e.digest,e.signature FROM dream d
         JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
         JOIN build_job b USING(dream_id,revision,digest)
         WHERE d.id=$1 AND d.owner_id=$2 AND NOT d.unlisted AND d.published IS NOT NULL
         AND NOT e.revoked AND NOT e.operator_hold AND e.sdk=ANY($3)
         AND (e.until_time IS NULL OR e.until_time>now()) AND b.status='verified'
         AND b.published AND b.source_guard IS NULL FOR SHARE OF d,e,b",
            &[&app, &uid, &protocol_policy::effective(s,t).await?],
        )
        .await?
        .ok_or(DENIED)?;
    let source: String = row.get(0);
    s.sources.validate(&source)?;
    let digest: String = row.get(2);
    let manifest = builder::verify(t, s.trusted.as_deref(), s.instance, app, &digest).await?;
    let sig: Option<Vec<u8>> = row.get(3);
    Ok(
        json!({"instanceId":s.instance,"immutableUpstreamAppId":app,"source":source,
        "revision":row.get::<_,String>(1),"packageManifestDigest":digest,
        "format":manifest["format"],"signature":URL_SAFE_NO_PAD.encode(sig.ok_or(BAD)?)}),
    )
}

async fn import(s: &Hotel, t: &Transaction<'_>, uid: Uuid, data: &Value) -> Res<Uuid> {
    let r: Receipt = serde_json::from_value(data["receipt"].clone()).map_err(|_| BAD)?;
    s.origins.verify(uid, &r)?;
    s.sources.validate(&r.source)?;
    let origin = json!(r);
    let issuer = r.instance_id.to_string();
    let upstream = r.immutable_upstream_app_id.to_string();
    let old = t
        .query_opt(
            "SELECT id,owner_id,origin,source FROM dream WHERE origin->>'instanceId'=$1
        AND origin->>'immutableUpstreamAppId'=$2 FOR UPDATE",
            &[&issuer, &upstream],
        )
        .await?;
    if let Some(row) = old {
        let app: Uuid = row.get(0);
        let previous: Value = row.get(2);
        if row.get::<_, Uuid>(1) != uid || row.get::<_, String>(3) != r.source {
            return Err(DENIED);
        }
        if data.get("dream").is_some() && id(data, "dream")? != app {
            return Err(CONFLICT);
        }
        if previous == origin {
            return Ok(app);
        }
        if data.get("dream").is_none()
            || data["base"] != previous["packageManifestDigest"]
            || previous["revision"] == r.revision
            || previous["packageManifestDigest"] == r.package_manifest_digest
        {
            return Err(CONFLICT);
        }
        t.execute("UPDATE dream SET origin=$2 WHERE id=$1", &[&app, &origin])
            .await?;
        return Ok(app);
    }
    if data.get("dream").is_some() || data.get("base").is_some() {
        return Err(CONFLICT);
    }
    let inserted = t
        .query_opt(
            "INSERT INTO dream(owner_id,slug,title,about,category,source,origin)
        VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING RETURNING id",
            &[
                &uid,
                &slug(data)?,
                &field(data, "title", 90)?,
                &field(data, "summary", 500)?,
                &field(data, "category", 48)?,
                &r.source,
                &origin,
            ],
        )
        .await?;
    Ok(inserted.ok_or(CONFLICT)?.get(0))
}

pub(super) async fn manage(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    control::allowed(t, uid, None, "create").await?;
    let app = match cmd {
        "originReceipt" => return export(s, t, uid, id(data, "dream")?).await,
        "importOrigin" => import(s, t, uid, data).await?,
        "renameDream" => {
            let app = id(data, "dream")?;
            let result = t
                .execute(
                    "UPDATE dream SET slug=$4 WHERE id=$1 AND owner_id=$2 AND slug=$3",
                    &[&app, &uid, &field(data, "base", 50)?, &slug(data)?],
                )
                .await;
            if result.as_ref().is_err_and(|e| {
                e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
            }) {
                return Err(Fault(409, "SLUG_TAKEN"));
            }
            if result? != 1 {
                return Err(Fault(409, "WRITE_CONFLICT"));
            }
            app
        }
        _ => return Err(DENIED),
    };
    t.execute("INSERT INTO event_log(actor,action,detail) SELECT $1,$2,
        jsonb_build_object('dream',id,'upstream',origin->>'immutableUpstreamAppId',
            'issuer',origin->>'instanceId','digest',origin->>'packageManifestDigest') FROM dream WHERE id=$3",
        &[&uid,&cmd,&app]).await?;
    Ok(json!({"id":app}))
}

// Caller already holds a row lock on the target. Recheck current trust on
// queue and first publication. A locally approved rollback stays local.
pub(super) async fn check(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    origin: Option<Value>,
    revision: Option<&str>,
    digest: Option<&str>,
) -> Res<()> {
    let Some(raw) = origin else { return Ok(()) };
    let r: Receipt = serde_json::from_value(raw).map_err(|_| BAD)?;
    if let Some(h) = digest {
        let job = t
            .query_opt(
                "SELECT revision,published FROM build_job
            WHERE dream_id=$1 AND digest=$2 AND status='verified' FOR SHARE",
                &[&app, &h],
            )
            .await?
            .ok_or(CONFLICT)?;
        if job.get::<_, bool>(1) {
            return Ok(());
        }
        if job.get::<_, String>(0) != r.revision || h != r.package_manifest_digest {
            return Err(CONFLICT);
        }
    }
    if revision.is_some_and(|v| v != r.revision) {
        return Err(CONFLICT);
    }
    s.origins.verify(uid, &r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_is_bijective_and_binds_one_local_creator_per_upstream_dream() {
        let id = Uuid::new_v4();
        let key = [7u8; 32];
        let pin = json!({"instanceId": Uuid::new_v4(), "immutableUpstreamAppId":Uuid::new_v4(),
         "builderPublicKey":URL_SAFE_NO_PAD.encode(key), "localCreatorId": Uuid::new_v4()});
        let parse = |v: Value| Origins::parse(&v.to_string(), id, Some(&[1u8; 32]));
        assert!(parse(json!([pin])).is_ok());
        assert!(parse(json!([pin, pin])).is_err());
        let mut other = pin.clone();
        other["immutableUpstreamAppId"] = json!(Uuid::new_v4());
        assert!(parse(json!([pin, other])).is_ok());
        other["instanceId"] = json!(Uuid::new_v4());
        assert!(parse(json!([pin, other])).is_err());
        other["instanceId"] = pin["instanceId"].clone();
        other["builderPublicKey"] = json!(URL_SAFE_NO_PAD.encode([8u8; 32]));
        assert!(parse(json!([pin, other])).is_err());
        other["instanceId"] = json!(id);
        assert!(parse(json!([other])).is_err());
        other["instanceId"] = pin["instanceId"].clone();
        other["builderPublicKey"] = json!(URL_SAFE_NO_PAD.encode([1u8; 32]));
        assert!(parse(json!([other])).is_err());
    }
}
