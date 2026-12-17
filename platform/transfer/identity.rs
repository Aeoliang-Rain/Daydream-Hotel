//! Reviewed service profiles are compiled in. A package never contributes SQL.
//! Every column and every FK/PK/unique table constraint must match on both ends.
use super::*;
const RAUTHY: &str = "rauthy-0.38.3";
const FORGEJO: &str = "forgejo-15.0.13";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    profile: String,
    tables: BTreeMap<String, Value>,
    transient: BTreeSet<String>,
    sequences: BTreeSet<String>,
    constraints: BTreeSet<(String, String, String)>,
}
fn layout(name: &str, id: &str) -> Result<Layout> {
    let data = match (name, id) {
        ("rauthy", RAUTHY) => include_bytes!("rauthy-0.38.3.json").as_slice(),
        ("forgejo", FORGEJO) => include_bytes!("forgejo-15.0.13.json").as_slice(),
        _ => return Err("UNKNOWN_SERVICE_PROFILE"),
    };
    let descriptor: Layout = decode(data)?;
    require(descriptor.profile == id, WRONG)?;
    Ok(descriptor)
}
pub(super) fn configure(name: &str, input: &Schema) -> Result<Schema> {
    let mut schema = input.clone();
    if let Some(profile) = &schema.profile {
        require(
            input.persistent.is_empty() && input.transient.is_empty(),
            CONFIG,
        )?;
        let spec = layout(name, profile)?;
        schema.transient = spec.transient;
        schema.persistent = spec
            .tables
            .into_keys()
            .filter(|k| !schema.transient.contains(k))
            .collect();
    }
    Ok(schema)
}
pub(super) async fn verify(v: &View<'_>, db: &Database) -> Result<()> {
    let Some(profile) = &v.schema.profile else {
        return Ok(());
    };
    let spec = layout(&v.name, profile)?;
    require(
        spec.tables.len() == db.tables.len()
            && db.sequences.keys().eq(spec.sequences.iter())
            && db
                .tables
                .iter()
                .all(|(name, t)| spec.tables.get(name) == Some(&t.definition)),
        "SERVICE_SCHEMA_CHANGED",
    )?;
    let rows=pg(v.tx.query("SELECT c.relname,k.contype::text,pg_get_constraintdef(k.oid)
      FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname=$1 AND k.contype IN ('p','u','f')",&[&v.schema.schema]).await)?;
    let constraints = rows
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect::<BTreeSet<(String, String, String)>>();
    require(
        constraints == spec.constraints,
        "SERVICE_CONSTRAINT_CHANGED",
    )
}
pub(super) fn select(schema: &Schema, table: &str, t: &Table) -> Result<String> {
    let source = ident(table)?;
    let mut fields = vec![];
    let mut filter = "";
    let profile = schema.profile.as_deref().unwrap_or("");
    if profile == RAUTHY && table == "one_time_password" {
        // These are MFA enrollments. Never export unfinished authorizations.
        filter = " WHERE is_active";
    }
    for col in t.definition.as_array().ok_or(WRONG)? {
        if col[4] != "" {
            continue;
        }
        let field = col[0].as_str().ok_or(WRONG)?;
        let value=match (profile,table,field) {
            // A dynamic client must register again before it can authenticate.
            (RAUTHY,"clients","enabled")=>"enabled AND NOT EXISTS(SELECT FROM clients_dyn d WHERE d.id=clients.id)".into(),
            (RAUTHY,"clients","secret")=>"CASE WHEN EXISTS(SELECT FROM clients_dyn d WHERE d.id=clients.id) THEN NULL ELSE secret END".into(),
            (RAUTHY,"events","text")=>"NULL".into(),
            (FORGEJO,"external_login_user","raw_data"|"access_token"|"access_token_secret"|"refresh_token"|"expires_at")
            | (FORGEJO,"two_factor","scratch_salt"|"scratch_hash"|"last_used_passcode")
            | (FORGEJO,"user","rands")
            | (FORGEJO,"repository","original_url")=>"NULL".into(),
            (FORGEJO,"login_source","is_sync_enabled")=>"false".into(),
            _=>ident(field)?,
        };
        fields.push(value);
    }
    Ok(format!("SELECT {} FROM {source}{filter}", fields.join(",")))
}
pub(super) async fn invalidate(v: &View<'_>) -> Result<()> {
    if v.schema.profile.as_deref() == Some(FORGEJO) {
        // rands participates in link validity. A blank shared value is unsafe.
        pg(v.tx
            .batch_execute(r#"UPDATE "user" SET rands=replace(gen_random_uuid()::text,'-','')"#)
            .await)?;
    }
    Ok(())
}
pub(super) fn protected(profile: &str, table: &str) -> Option<&'static str> {
    match (profile, table) {
        (RAUTHY, "users") => Some(
            "id,enabled,email_verified,roles,groups,user_expires,auth_provider_id,federation_uid",
        ),
        (RAUTHY, "one_time_password") => Some("id,user_id,is_active,kind"),
        (RAUTHY, "passkeys") => Some("user_id,credential_id"),
        (RAUTHY, "clients") => Some("id,enabled,redirect_uris,scopes,force_mfa"),
        (
            RAUTHY,
            "roles"
            | "groups"
            | "tos"
            | "tos_user_accept"
            | "user_consents"
            | "pam_rel_groups_users"
            | "auth_providers"
            | "config",
        ) => Some("*"),
        (FORGEJO, "user") => {
            Some("id,is_active,is_restricted,prohibit_login,is_admin,visibility,login_source")
        }
        (FORGEJO, "repository") => Some("id,owner_id,lower_name,is_private,is_archived"),
        (
            FORGEJO,
            "access"
            | "collaboration"
            | "team"
            | "team_repo"
            | "team_unit"
            | "team_user"
            | "org_user"
            | "protected_branch"
            | "protected_tag"
            | "forgejo_blocked_user"
            | "deploy_key",
        ) => Some("*"),
        (FORGEJO, "public_key") => Some("id,owner_id,fingerprint"),
        (FORGEJO, "two_factor") => Some("id,uid"),
        (FORGEJO, "webauthn_credential") => Some("id,user_id,credential_id"),
        _ => None,
    }
}
