//! A function can propose one effect on its signed table. Only publishing
//! can admit additional rights. Normal requests never enter this module.
use super::*;

#[derive(Debug, Copy, Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub(super) enum Access {
    Create,
    Read,
    Update,
    Delete,
}
impl Access {
    fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Read => "read",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
    fn capability(self) -> &'static str {
        if self == Self::Read { "read" } else { "write" }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FunctionRecord {
    pub resource: String,
    table: String,
    verb: Access,
    #[serde(default)]
    elevate: Vec<Access>,
}

// Only the exact (edition, action, version, database, table, effect) tuple
// can be installed, and then only in the invocation's short-lived context.
pub(crate) struct Elevation {
    table: String,
    effects: Vec<Access>,
}

pub(super) fn validate_effects(requested: &[Access], needed: &[Access]) -> Res<()> {
    if requested.len() > needed.len()
        || requested.iter().any(|a| !needed.contains(a))
        || requested.iter().collect::<BTreeSet<_>>().len() != requested.len()
    {
        return Err(BAD);
    }
    Ok(())
}

fn effects(cloud: &Value) -> Res<Vec<Access>> {
    match cloud.get("elevate") {
        None => Ok(Vec::new()),
        Some(list)
            if list
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)) =>
        {
            serde_json::from_value(list.clone()).map_err(|_| BAD)
        }
        Some(_) => Err(BAD),
    }
}

pub(crate) async fn publish_scopes(
    t: &Transaction<'_>,
    app: Uuid,
    package: &str,
    manifest: &Value,
) -> Res<()> {
    crate::functions::validate(manifest)?;
    // Publication already holds the dream lock. Re-activating a package
    // re-evaluates the current hotel policy even for the same digest.
    t.execute(
        "DELETE FROM managed_function_scope WHERE dream=$1 AND package=$2",
        &[&app, &package],
    )
    .await?;
    for action in manifest["actions"].as_array().ok_or(BAD)? {
        let cloud = &action["cloud"];
        for access in effects(cloud)? {
            let name = action["name"].as_str().ok_or(BAD)?;
            let version = action["version"].as_i64().ok_or(BAD)?;
            let resource = cloud["resource"].as_str().ok_or(BAD)?;
            let table = cloud["table"].as_str().ok_or(BAD)?;
            // Check non-personal hotel/dream admission here. Per-traveler
            // rules and an independent grant are checked on every call.
            let caps = vec!["cloudCompute", access.capability()];
            let allowed = t.query_opt(
                "SELECT FROM function_policy f JOIN managed_policy mp ON mp.per_minute>0
                 WHERE f.enabled AND f.per_minute>0 AND NOT EXISTS(
                    SELECT FROM sdk_policy p LEFT JOIN sdk_access a ON a.target=$1 AND p.cap=a.cap
                    WHERE p.dream IS NULL AND p.cap=ANY($2::text[])
                      AND NOT (p.mode='open' OR (p.mode='approval' AND coalesce(a.status,'')='approved')
                            OR (p.mode='specified' AND coalesce(a.status,'')='specified')))
                 FOR SHARE OF f,mp",
                &[&app, &caps],
            ).await?.is_some();
            if !allowed {
                return Err(Fault(403, "FUNCTION_SCOPE_DENIED"));
            }
            t.execute(
                "INSERT INTO managed_function_scope(dream,package,action,version,resource,collection,effect)
                 VALUES($1,$2,$3,$4,$5,$6,$7)",
                &[&app,&package,&name,&version,&resource,&table,&access.label()],
            ).await?;
        }
    }
    Ok(())
}

async fn approved(
    t: &Transaction<'_>,
    app: Uuid,
    package: &str,
    action: &Value,
) -> Res<Option<Elevation>> {
    let cloud = &action["cloud"];
    let effects = effects(cloud)?;
    if effects.is_empty() {
        return Ok(None);
    }
    let name = action["name"].as_str().ok_or(BAD)?;
    let version = action["version"].as_i64().ok_or(BAD)?;
    let resource = cloud["resource"].as_str().ok_or(BAD)?;
    let table = cloud["table"].as_str().ok_or(BAD)?;
    for access in &effects {
        t.query_opt(
            "SELECT FROM managed_function_scope s
             JOIN dream d ON d.id=s.dream AND d.current_digest=s.package
             JOIN edition e ON e.dream_id=d.id AND e.digest=s.package
             JOIN build_job b ON b.dream_id=e.dream_id AND b.digest=e.digest AND b.revision=e.revision
             JOIN function_policy f ON f.enabled AND f.per_minute>0
             WHERE s.dream=$1 AND s.package=$2 AND s.action=$3 AND s.version=$4
               AND s.resource=$5 AND s.collection=$6 AND s.effect=$7
               AND b.status='verified' AND b.published AND NOT e.revoked AND NOT e.operator_hold
               AND (e.until_time IS NULL OR e.until_time>clock_timestamp())
             FOR SHARE OF s,d,e,b,f",
            &[&app,&package,&name,&version,&resource,&table,&access.label()],
        ).await?.ok_or(Fault(403,"FUNCTION_SCOPE_DENIED"))?;
    }
    Ok(Some(Elevation {
        table: table.to_owned(),
        effects,
    }))
}

pub(crate) async fn check_scope(
    t: &Transaction<'_>,
    app: Uuid,
    package: &str,
    action: &Value,
) -> Res<()> {
    approved(t, app, package, action).await.map(|_| ())
}

pub(super) async fn function_context<'a>(
    t: &Transaction<'_>,
    (actor, app, epoch): (Uuid, Uuid, i64),
    manifest: &Value,
    bound: &'a Value,
    writing: bool,
) -> Res<Context<'a>> {
    let mut ctx = context(t, actor, app, epoch, manifest, bound).await?;
    // A zero allowance can become effective while the guest is executing.
    // Recheck a hard stop at commit without charging for the call twice.
    if ctx.cfg.per_minute == 0 {
        return Err(LIMIT);
    }
    let action = manifest["actions"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|a| a["name"] == bound["name"] && a["version"] == bound["version"])
        })
        .ok_or(DENY)?;
    let cloud = &action["cloud"];
    if cloud["resource"] != ctx.db
        || !matches!(cloud["operation"].as_str(), Some("record" | "merge"))
    {
        return Err(DENY);
    }
    ctx.elevation = approved(t, app, bound["digest"].as_str().ok_or(BAD)?, action).await?;
    ctx.lock(t, writing).await?;
    Ok(ctx)
}

impl Context<'_> {
    pub(super) fn require(&self, table: &str, effect: Access, creator: bool) -> Res<()> {
        let permission = self.table(table)?.permission;
        let inherited = match effect {
            Access::Read => permission.can_read(creator),
            _ => permission.can_write(creator),
        };
        if inherited
            || self
                .elevation
                .as_ref()
                .is_some_and(|e| e.table == table && e.effects.contains(&effect))
        {
            return Ok(());
        }
        Err(DENY)
    }
}

pub(super) fn binding(resource: &str, envelope: &Value) -> Value {
    let identity = &envelope["identity"];
    json!({"resource":resource, "epoch":identity["epoch"], "digest":identity["digest"],
           "name":identity["name"], "version":identity["version"]})
}

impl FunctionRecord {
    pub(crate) fn reading(&self) -> bool {
        self.verb == Access::Read
    }
    pub(crate) fn capability(&self) -> &'static str {
        self.verb.capability()
    }
    pub(crate) fn validate(&self, db: &Value, action: &Value) -> Res<()> {
        direct_access(db)?;
        let (_, schema) = contract(db)?;
        schema.table(&self.table)?;
        validate_effects(&self.elevate, &[self.verb])?;
        let read = self.reading();
        if !action["cloud"]["verb"].is_string()
            || db["id"] != self.resource
            || action["risk"] == "low"
            || action["audience"] != json!(["ui"])
            || action["sideEffect"] != if read { "none" } else { "write" }
            || (!read && action["output"] != json!({"id":"string","revision":"string"}))
            || (self.verb != Access::Create && action["input"]["id"] != "string")
            || (matches!(self.verb, Access::Update | Access::Delete)
                && action["input"]["revision"] != "string")
        {
            return Err(BAD);
        }
        Ok(())
    }

    pub(crate) async fn prepare(
        &self,
        t: &Transaction<'_>,
        scope: (Uuid, Uuid, i64),
        manifest: &Value,
        envelope: &mut Value,
    ) -> Res<()> {
        let bound = binding(&self.resource, envelope);
        let ctx = function_context(t, scope, manifest, &bound, false).await?;
        ctx.meter(t, 1).await?;
        if self.verb == Access::Create {
            return ctx.require(&self.table, Access::Create, true);
        }
        let id = crate::hotel::id(&envelope["input"], "id")?;
        let item = Item::load(t, &ctx, &self.table, id).await?;
        ctx.require(&self.table, self.verb, item.owner == ctx.actor)?;
        if self.reading() {
            let (rev, current) = item.fetch(t, &ctx).await?;
            if current.is_null() {
                return Err(DENY);
            }
            envelope["state"] = json!({"current":current,"revision":revision(id,rev)});
        }
        Ok(())
    }

    pub(crate) async fn finalize(
        &self,
        t: &Transaction<'_>,
        scope: (Uuid, Uuid, i64),
        manifest: &Value,
        envelope: &Value,
        result: Value,
    ) -> Res<Value> {
        let bound = binding(&self.resource, envelope);
        let ctx = function_context(t, scope, manifest, &bound, !self.reading()).await?;
        let input = &envelope["input"];
        let id = || crate::hotel::id(input, "id");
        let expected = || input["revision"].as_str().map(str::to_owned).ok_or(BAD);
        let table = self.table.clone();
        let proposal = match self.verb {
            Access::Read => {
                let item = Item::load(t, &ctx, &table, id()?).await?;
                ctx.require(&table, Access::Read, item.owner == ctx.actor)?;
                let (rev, current) = item.fetch(t, &ctx).await?;
                if current.is_null() || envelope["state"]["revision"] != revision(item.id, rev) {
                    return Err(Fault(409, "WRITE_CONFLICT"));
                }
                return Ok(result);
            }
            Access::Create => Change::Create {
                table,
                values: result,
            },
            Access::Update => Change::Update {
                table,
                id: id()?,
                revision: Some(expected()?),
                overwrite: false,
                values: result,
            },
            Access::Delete => Change::Delete {
                table,
                id: id()?,
                revision: expected()?,
            },
        };
        change(t, &ctx, &proposal).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(verb: &str) -> Value {
        let read = verb == "read";
        let output = if read {
            json!({"title":"string"})
        } else {
            json!({"id":"string","revision":"string"})
        };
        json!({
            "requirements":{"memoryMiB":8},
            "layers":{"worker":{"kind":"wasm","role":"cloud"}},
            "resources":[{"id":"board","kind":"database","location":"cloud","encrypted":false,
                "access":"owner","classification":"ordinary","schema":{"version":1,
                    "tables":{"posts":{"permission":"readOnly","columns":{"title":{"type":"text"}}}}}}],
            "actions":[{"layer":"worker","name":"post","version":1,"risk":"medium","audience":["ui"],
                "idempotent":true,"sideEffect":if read {"none"} else {"write"},
                "input":{"id":"string","revision":"string"},"output":output,
                "cloud":{"operation":"record","resource":"board","table":"posts","verb":verb}}]
        })
    }

    #[test]
    fn actions_can_only_request_their_signed_effect() {
        for verb in ["create", "read", "update", "delete"] {
            let mut m = manifest(verb);
            assert!(crate::functions::validate(&m).is_ok());
            m["actions"][0]["cloud"]["elevate"] = json!([verb]);
            assert!(crate::functions::validate(&m).is_ok());
            for elevation in [
                json!([verb, verb]),
                json!(["all"]),
                json!(null),
                json!(verb),
                json!([if verb == "read" { "update" } else { "read" }]),
            ] {
                m["actions"][0]["cloud"]["elevate"] = elevation;
                assert!(crate::functions::validate(&m).is_err());
            }
        }
    }

    #[test]
    fn no_hidden_privilege_or_alternate_target() {
        for (field, value) in [
            ("table", json!("missing")),
            ("resource", json!("another")),
            ("verb", json!("truncate")),
            ("verb", json!({"create":null})),
            ("actor", json!("editor")),
            ("all", json!(true)),
        ] {
            let mut m = manifest("create");
            m["actions"][0]["cloud"][field] = value;
            assert!(crate::functions::validate(&m).is_err());
        }
        for (field, value) in [
            ("location", json!("local")),
            ("classification", json!("private")),
            ("encrypted", json!(true)),
            ("access", json!("function")),
        ] {
            let mut m = manifest("create");
            m["resources"][0][field] = value;
            assert!(crate::functions::validate(&m).is_err());
        }
        for verb in ["read", "update", "delete"] {
            let mut m = manifest(verb);
            m["actions"][0]["input"] = json!({});
            assert!(crate::functions::validate(&m).is_err());
        }
    }
}
