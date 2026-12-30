//! An approved read-only function receives exactly one declared KV value
//! of the authenticated traveler. No DB handle, account selector, outbound
//! calls, mutation primitive or persistent result cache is made available.
//!
//! Uses a 3-phase transaction lifecycle:
//! - Phase 1 (`stage`): consumes `cloud_prompt.used=true`, records `function_meter`
//!   rate limits, reads the declared KV value, then COMMITS before WASM runs.
//! - Phase 2 (`complete`): executes WASM completely outside any DB connection/tx
//!   so traps, fuel exhaustion, or timeouts can NEVER roll back rate limits or
//!   one-time privacy prompt consumption.
//! - Phase 3 (`complete`): opens a short tx to re-verify live edition/grants/run/
//!   login/object state and write the `callFunction` audit record before returning.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Input {
    kind: String,
    name: String,
    action_version: i64,
}
pub(crate) struct Reader<'a> {
    action: &'a Value,
    pub(crate) name: String,
    source: String,
    version: i64,
    key: String,
    resource: String,
    cap: i32,
}

pub(crate) struct ReadOwnBinding {
    pub(crate) run_id: Uuid,
    pub(crate) object_id: Uuid,
    pub(crate) object_revision: i64,
    pub(crate) login_operation: Option<String>,
}

pub(crate) struct PreparedReadOwn {
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    package: String,
    source: String,
    name: String,
    version: i64,
    request: Uuid,
    binding: ReadOwnBinding,
    manifest: Value,
    action: Value,
    envelope: Value,
}

pub(crate) async fn prepare<'a>(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    m: &'a Value,
    source: &str,
    data: &Value,
    auth: &Value,
) -> Res<Reader<'a>> {
    let input: Input = serde_json::from_value(data["operation"].clone()).map_err(|_| BAD)?;
    if input.kind != "readOwn" {
        return Err(BAD);
    }
    let target = json!({"name":input.name,"actionVersion":input.action_version,"source":source,"epoch":scope.3,"digest":data["digest"]});
    let action = declared(m, "functionAccess", &target)?;
    let Operation::ReadOwn { resource, key } = operation(m, action)? else {
        return Err(DENIED);
    };
    if data["resource"] != resource {
        return Err(DENIED);
    }
    let mut unused = None;
    let access = run(t, scope, m, "functionAccess", &target, &mut unused, (auth, None)).await?;
    if access["enabled"] != true {
        return Err(Fault(403, "FUNCTION_DISABLED"));
    }
    if access["allowed"] != true {
        return Err(Fault(403, "FUNCTION_CONSENT_REQUIRED"));
    }
    Ok(Reader {
        action,
        name: input.name,
        version: input.action_version,
        source: source.to_owned(),
        key,
        resource,
        cap: settings(t).await?.per_minute,
    })
}

impl Reader<'_> {
    /// Phase 1: increments `function_meter` and snapshots the single declared KV
    /// value inside the pre-execution transaction so the caller can commit
    /// `cloud_prompt.used=true` + metering and release the DB connection before WASM.
    pub(crate) async fn stage(
        self,
        t: &Transaction<'_>,
        scope: (Uuid, Uuid, Uuid, i64),
        m: &Value,
        data: &Value,
        binding: ReadOwnBinding,
    ) -> Res<PreparedReadOwn> {
        let (instance, uid, app, epoch) = scope;
        meter(t, uid, app, "", self.cap).await?;
        meter(
            t,
            uid,
            app,
            &self.name,
            self.action["maxCalls"].as_i64().ok_or(BAD)? as i32,
        )
        .await?;
        let member: Uuid = t
            .query_opt(
                "SELECT member FROM app_member WHERE dream=$1 AND account=$2 FOR SHARE",
                &[&app, &uid],
            )
            .await?
            .ok_or(DENIED)?
            .get(0);
        let request = crate::hotel::id(data, "request")?;
        let package = data["digest"].as_str().ok_or(BAD)?.to_owned();
        let envelope = json!({"epoch":epoch,"digest":package,"resource":self.resource,"operation":{"kind":"kvGet","key":self.key}});
        let state = records::authorized(t, uid, app, epoch, m, &envelope).await?;
        let layer = self.action["layer"].as_str().ok_or(BAD)?;
        let identity = json!({"instance":instance,"dream":app,"member":member,"name":self.name,"version":self.version,"source":self.source,"request":request,"digest":package,"epoch":epoch,"module":m["layers"][layer]["sha256"]});
        let wasm_envelope =
            json!({"identity":identity,"input":{},"state":{"value":state["value"]}});
        Ok(PreparedReadOwn {
            uid,
            app,
            epoch,
            package,
            source: self.source,
            name: self.name,
            version: self.version,
            request,
            binding,
            manifest: m.clone(),
            action: self.action.clone(),
            envelope: wasm_envelope,
        })
    }
}

/// Phase 2 & 3 of `readOwn`: executes WASM without holding any DB connection,
/// then opens a short transaction to re-verify live grants/run/session/object
/// state and record the `callFunction` audit entry.
pub(super) async fn complete(
    pool: &deadpool_postgres::Pool,
    prep: PreparedReadOwn,
    run:Option<Uuid>,
) -> Res<Value> {
    let (value, fuel) = engine::execute(&prep.manifest, &prep.action, prep.envelope).await?;
    let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
    let (t, _) = begin_phase3_tx(
        &mut db,
        prep.uid,
        prep.app,
        prep.epoch,
        &prep.package,
        &prep.manifest,
        Fault(403, "FUNCTION_DISABLED"),
        run,
    )
    .await?;
    control::allowed(&t, prep.uid, Some(prep.app), "read").await?;
    if t.query_opt(
        "SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap='read' FOR SHARE",
        &[&prep.uid, &prep.app, &prep.package],
    )
    .await?
    .is_none()
    {
        return Err(Fault(403, "PRIVACY_REQUIRED"));
    }
    if t.query_opt(
        "SELECT 1 FROM function_grant WHERE actor=$1 AND dream=$2 AND package=$3 AND frontend=$4 AND operation=$5 AND version=$6",
        &[
            &prep.uid,
            &prep.app,
            &prep.package,
            &prep.source,
            &prep.name,
            &prep.version,
        ],
    )
    .await?
    .is_none()
    {
        return Err(Fault(403, "FUNCTION_CONSENT_REQUIRED"));
    }
    if let Some(op) = prep.binding.login_operation.as_deref()
        && t.query_opt(
            "SELECT 1 FROM cloud_login WHERE operation=$1 AND actor=$2 AND expires>clock_timestamp() AND NOT ended FOR SHARE",
            &[&op, &prep.uid],
        )
        .await?
        .is_none()
    {
        return Err(Fault(403, "PRIVACY_LOGIN_REQUIRED"));
    }
    if t.query_opt(
        "SELECT 1 FROM cloud_run WHERE id=$1 AND actor=$2 AND dream=$3 AND package=$4 AND epoch=$5 AND expires>clock_timestamp() FOR SHARE",
        &[&prep.binding.run_id, &prep.uid, &prep.app, &prep.package, &prep.epoch],
    )
    .await?
    .is_none()
    {
        return Err(Fault(409, "PRIVACY_CONTEXT_CHANGED"));
    }
    if t.query_opt(
        "SELECT 1 FROM cloud_object WHERE object_id=$1 AND dream=$2 AND revision=$3 FOR SHARE",
        &[&prep.binding.object_id, &prep.app, &prep.binding.object_revision],
    )
    .await?
    .is_none()
    {
        return Err(Fault(409, "PRIVACY_CONTEXT_CHANGED"));
    }
    audit(
        &t,
        prep.uid,
        "callFunction",
        json!({
            "dream": prep.app,
            "package": prep.package,
            "name": prep.name,
            "version": prep.version,
            "source": prep.source,
            "request": prep.request,
            "fuel": fuel,
            "network": "off"
        }),
    )
    .await?;
    t.commit().await?;
    Ok(json!({
        "state": "approved",
        "value": {
            "name": prep.name,
            "version": prep.version,
            "request": prep.request,
            "replay": false,
            "value": value
        }
    }))
}
