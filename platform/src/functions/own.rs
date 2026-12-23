//! An approved read-only function receives exactly one declared KV value
//! of the authenticated traveler. No DB handle, account selector, outbound
//! calls, mutation primitive or persistent result cache is made available.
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
pub(crate) async fn prepare<'a>(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64),
    m: &'a Value,
    source: &str,
    data: &Value,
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
    let access = run(t, scope, m, "functionAccess", &target, &mut unused).await?;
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
    pub(crate) async fn execute(
        self,
        t: &Transaction<'_>,
        scope: (Uuid, Uuid, Uuid, i64),
        m: &Value,
        data: &Value,
    ) -> Res<Value> {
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
        let envelope = json!({"epoch":epoch,"digest":data["digest"],"resource":self.resource,"operation":{"kind":"kvGet","key":self.key}});
        let state = records::authorized(t, uid, app, epoch, m, &envelope).await?;
        let layer = self.action["layer"].as_str().ok_or(BAD)?;
        let identity = json!({"instance":instance,"dream":app,"member":member,"name":self.name,"version":self.version,"source":self.source,"request":request,"digest":data["digest"],"epoch":epoch,"module":m["layers"][layer]["sha256"]});
        let (value, fuel) = engine::execute(
            m,
            self.action,
            json!({"identity":identity,"input":{},"state":{"value":state["value"]}}),
        )
        .await?;
        audit(t,uid,"callFunction",json!({"dream":app,"package":data["digest"],"name":self.name,"version":self.version,"source":self.source,"request":request,"fuel":fuel,"network":"off"})).await?;
        Ok(
            json!({"name":self.name,"version":self.version,"request":request,"replay":false,"value":value}),
        )
    }
}
