//! Paid connector operations. The hotel reserves a provider-enforced ceiling
//! before dispatch. Only a conclusive receipt can release the reservation.
use super::*;
use crate::hotel::id;
use std::collections::BTreeSet;
mod network;
use network::route;

const UNAVAILABLE: Fault = Fault(503, "CONNECTOR_NOT_CONFIGURED");
const PENDING: Fault = Fault(503, "CHARGE_PENDING");
const KEY: Fault = Fault(403, "SERVICE_KEY_REQUIRED");
const BLOCKED: Fault = Fault(403, "EGRESS_DENIED");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Spec {
    service: String,
    target: String,
    method: String,
    purpose: String,
    categories: Vec<String>,
    payers: Vec<String>,
    estimated: i32,
    ceiling: i64,
}
fn endpoint(text: &str) -> Res<url::Url> {
    let u = url::Url::parse(text).map_err(|_| BAD)?;
    if text.len() > 512
        || u.scheme() != "https"
        || u.domain().is_none()
        || u.as_str() != text
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
        || !u
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_/.".contains(&b))
    {
        return Err(BAD);
    }
    Ok(u)
}
impl Spec {
    pub(super) fn validate(&self, a: &Value) -> Res<()> {
        endpoint(&self.target)?;
        if !(1..=64).contains(&self.service.len())
            || !self
                .service
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || self.method != "POST"
            || !(4..=180).contains(&self.purpose.len())
            || self.purpose.chars().any(char::is_control)
            || !(1..=8).contains(&self.categories.len())
            || self
                .categories
                .iter()
                .any(|s| !(2..=64).contains(&s.len()) || s.chars().any(char::is_control))
            || !(1..=3).contains(&self.payers.len())
            || self.payers.iter().collect::<BTreeSet<_>>().len() != self.payers.len()
            || !self
                .payers
                .iter()
                .all(|s| matches!(s.as_str(), "creator" | "traveler" | "instance"))
            || !(1..=100_000).contains(&self.estimated)
            || !(1..=1_000_000_000).contains(&self.ceiling)
            || a["sideEffect"] != "payment"
            || a["output"] != json!({"accepted":"boolean"})
        {
            return Err(BAD);
        }
        Ok(())
    }
    // The scope deliberately excludes UI bytes and release numbers.
    fn hash(&self, a: &Value) -> String {
        digest(
            json!([self, a["name"], a["input"], a["permission"]])
                .to_string()
                .as_bytes(),
        )
    }
    fn context(&self, instance: Uuid, app: Uuid, payer: &str, account: Uuid) -> String {
        json!([instance, app, self.service, self.target, payer, account]).to_string()
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Res<&'a str> {
    v[key].as_str().ok_or(BAD)
}

/// Catalog metadata only. Neither a declaration nor a past charge grants
/// permission. Every mutation re-verifies the original signed package.
pub(crate) async fn directory(
    t: &Transaction<'_>,
    (instance, uid, product): (Uuid, Uuid, &str),
    data: &Value,
) -> Res<Value> {
    let (payer, account) = match product {
        "admin" => ("instance", instance),
        "studio" => ("creator", uid),
        "traveler" => ("traveler", uid),
        _ => return Err(DENIED),
    };
    let filter = data.get("dream").map(|_| id(data, "dream")).transpose()?;
    let rows=t.query(
        "SELECT d.id,d.title,e.digest,e.version,a.value,
         COALESCE(d.current_digest=e.digest AND NOT e.revoked AND NOT d.unlisted,false) AS active,
         ARRAY(SELECT k.scope FROM connector_key k WHERE k.dream=d.id AND k.payer=$2 AND k.account=$3),
         ARRAY(SELECT s.scope FROM connector_scope s WHERE s.dream=d.id AND $2<>'traveler')
         FROM dream d JOIN edition e ON e.dream_id=d.id AND e.sdk=5
         JOIN build_job b ON b.dream_id=d.id AND b.digest=e.digest AND b.revision=e.revision
         CROSS JOIN LATERAL jsonb_array_elements(e.manifest->'actions') a
         WHERE ($2<>'creator' OR d.owner_id=$1) AND ($4::uuid IS NULL OR d.id=$4)
         AND b.status='verified' AND (b.published OR d.current_digest=e.digest)
         AND a.value->'cloud'->>'operation'='connector'
         AND (d.current_digest=e.digest OR EXISTS(SELECT 1 FROM connector_key WHERE dream=d.id AND payer=$2 AND account=$3)
              OR ($2<>'traveler' AND EXISTS(SELECT 1 FROM connector_scope WHERE dream=d.id)))
         ORDER BY active DESC,d.title,d.id,b.created DESC,e.digest,a.value->>'name'",
        &[&uid,&payer,&account,&filter]
    ).await?;
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    for row in rows {
        let dream: Uuid = row.get(0);
        let a: Value = row.get(4);
        let mut raw = a["cloud"].clone();
        raw.as_object_mut().ok_or(BAD)?.remove("operation");
        let spec: Spec = serde_json::from_value(raw).map_err(|_| BAD)?;
        spec.validate(&a)?;
        let key = spec.hash(&a);
        let active: bool = row.get(5);
        let own = row.get::<_, Vec<String>>(6).contains(&key);
        let review = row.get::<_, Vec<String>>(7).contains(&key);
        if (!active && !own && !review) || !seen.insert((dream, key)) {
            continue;
        }
        items.push(json!({"dream":dream,"title":row.get::<_,String>(1),
            "digest":row.get::<_,String>(2),"version":row.get::<_,String>(3),
            "name":a["name"],"actionVersion":a["version"],"active":active,
            "uses":spec.payers,"declared":spec}));
    }
    Ok(json!(items))
}

pub(crate) async fn manage(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, &str),
    trusted: Option<&[u8]>,
    cmd: &str,
    data: &Value,
) -> Res<Value> {
    let (instance, uid, product) = scope;
    let app = id(data, "dream")?;
    let package = text(data, "digest")?;
    // Owners retain access to billing and revocation after an upgrade or
    // rollback. No obsolete declaration may request new permissions.
    let historical = matches!(
        cmd,
        "connectorCharges" | "revokeServiceKey" | "connectorAccess"
    ) || (cmd == "reviewConnector" && data["decision"] == "revoked");
    let owner:Uuid=t.query_opt("SELECT d.owner_id FROM dream d JOIN edition e ON e.dream_id=d.id WHERE d.id=$1 AND e.digest=$2 AND e.sdk=5 AND ($3 OR (d.current_digest=e.digest AND NOT e.revoked)) FOR SHARE OF d,e",&[&app,&package,&historical]).await?.ok_or(DENIED)?.get(0);
    let studio = product == "studio" && uid == owner;
    let admin = product == "admin";
    let traveler = product == "traveler";
    if !studio && !admin && !traveler {
        return Err(DENIED);
    }
    let m = crate::builder::verify(t, trusted, instance, app, package).await?;
    let a = m["actions"]
        .as_array()
        .and_then(|v| {
            v.iter()
                .find(|a| a["name"] == data["name"] && a["version"] == data["actionVersion"])
        })
        .ok_or(DENIED)?;
    let Operation::Connector(spec) = operation(&m, a)? else {
        return Err(BAD);
    };
    let hash = spec.hash(a);
    let name = text(a, "name")?;
    let mut log = json!({"dream":app,"package":package,"name":name,"scope":hash});
    let result = match cmd {
        "connectorAccess" if studio || admin => {
            let current = t
                .query_opt(
                    "SELECT decision,revision,cap FROM connector_scope WHERE dream=$1 AND scope=$2",
                    &[&app, &hash],
                )
                .await?;
            return Ok(
                json!({"scope":hash,"declared":spec,"revision":current.as_ref().map_or(0,|r|r.get::<_,i64>(1)),
                "decision":current.as_ref().map(|r|r.get::<_,String>(0)),"limit":current.map(|r|r.get::<_,i32>(2))}),
            );
        }
        "offerConnector" if studio => {
            let rev = data["revision"].as_i64().ok_or(BAD)?;
            let row=t.query_opt("INSERT INTO connector_scope AS c(dream,scope,decision,cap,declared,operation)
                VALUES($1,$2,'pending',$3,$4,$5) ON CONFLICT(dream,scope) DO UPDATE SET revision=c.revision+1,decision='pending',cap=excluded.cap
                WHERE c.revision=$6 AND c.decision IN ('denied','returned','revoked') RETURNING revision",&[&app,&hash,&spec.estimated,&json!(spec),&name,&rev]).await?.ok_or(Fault(409,"CONNECTOR_REVIEW_CHANGED"))?;
            json!({"revision":row.get::<_,i64>(0),"decision":"pending"})
        }
        "reviewConnector" if admin => {
            let revision = data["revision"].as_i64().ok_or(BAD)?;
            let decision = text(data, "decision")?;
            if !matches!(decision, "approved" | "returned" | "denied" | "revoked") {
                return Err(BAD);
            }
            let cap = if decision == "approved" {
                data["limit"]
                    .as_i64()
                    .filter(|n| (1..=i64::from(spec.estimated)).contains(n))
                    .ok_or(BAD)? as i32
            } else {
                0
            };
            if decision == "approved" {
                route(&spec)?;
            }
            t.query_opt("UPDATE connector_scope SET revision=revision+1,decision=$3,cap=$4 WHERE dream=$1 AND scope=$2 AND revision=$5 AND (decision='pending' OR (decision='approved' AND $3='revoked')) RETURNING revision",
              &[&app,&hash,&decision,&cap,&revision]).await?.ok_or(Fault(409,"CONNECTOR_REVIEW_CHANGED"))?;
            t.execute("DELETE FROM connector_consent WHERE dream=$1", &[&app])
                .await?;
            json!({"revision":revision+1,"decision":decision,"limit":cap})
        }
        "setServiceKey" | "revokeServiceKey" | "connectorCharges" => {
            let payer = text(data, "payer")?;
            if !spec.payers.iter().any(|v| v == payer) {
                return Err(DENIED);
            }
            let account = match payer {
                "creator" if studio => uid,
                "instance" if admin => instance,
                "traveler" if traveler => uid,
                _ => return Err(DENIED),
            };
            log["payer"] = json!(payer);
            if cmd == "connectorCharges" {
                let rows=t.query("SELECT k.id,k.budget,k.held,k.spent,k.sealed IS NOT NULL FROM connector_key k WHERE k.dream=$1 AND k.scope=$2 AND k.payer=$3 AND k.account=$4 ORDER BY (k.sealed IS NOT NULL) DESC,k.id LIMIT 100",&[&app,&hash,&payer,&account]).await?;
                let bills=t.query("SELECT c.id,c.state,c.cost,c.ceiling,c.key_id FROM connector_charge c JOIN connector_key k ON c.key_id=k.id WHERE k.dream=$1 AND k.scope=$2 AND k.payer=$3 AND k.account=$4 ORDER BY c.created DESC LIMIT 100",&[&app,&hash,&payer,&account]).await?;
                return Ok(
                    json!({"accounts":rows.iter().map(|r|json!({"id":r.get::<_,Uuid>(0),"budget":r.get::<_,i64>(1),"held":r.get::<_,i64>(2),"spent":r.get::<_,i64>(3),"active":r.get::<_,bool>(4)})).collect::<Vec<_>>(),
                    "charges":bills.iter().map(|r|json!({"id":r.get::<_,Uuid>(0),"state":r.get::<_,String>(1),"cost":r.get::<_,Option<i64>>(2),"ceiling":r.get::<_,i64>(3),"key":r.get::<_,Uuid>(4)})).collect::<Vec<_>>() }),
                );
            }
            if cmd == "revokeServiceKey" {
                let key = id(data, "key")?;
                t.query_opt("UPDATE connector_key SET sealed=NULL WHERE dream=$1 AND scope=$2 AND payer=$3 AND account=$4 AND id=$5 AND sealed IS NOT NULL RETURNING id",
                    &[&app,&hash,&payer,&account,&key]).await?.ok_or(KEY)?;
                json!({"key":key,"active":false})
            } else {
                let route = route(&spec)?;
                let budget = data["budget"]
                    .as_i64()
                    .filter(|n| (spec.ceiling..=1_000_000_000_000).contains(n))
                    .ok_or(BAD)?;
                let key = Uuid::new_v4();
                let context = spec.context(instance, app, payer, account);
                let sealed = network::seal(
                    text(data, "credential")?,
                    &aad(&context, &hash, &route.binding, key, budget),
                )?;
                t.execute("INSERT INTO connector_key(id,dream,scope,payer,account,issued_by,sealed,budget) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
                    &[&key,&app,&hash,&payer,&account,&uid,&sealed,&budget]).await?;
                json!({"key":key,"active":true,"budget":budget})
            }
        }
        _ => return Err(DENIED),
    };
    log["result"] = result.clone();
    audit(t, uid, cmd, log).await?;
    Ok(result)
}

fn aad(context: &str, scope: &str, binding: &str, key: Uuid, budget: i64) -> String {
    json!([context, scope, binding, key, budget]).to_string()
}

struct Selection {
    key: Uuid,
    account: Uuid,
    route: network::Route,
    binding: String,
    hash: String,
    fingerprint: String,
    ceiling: i64,
}
struct Invocation<'a> {
    instance: Uuid,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    a: &'a Value,
    spec: &'a Spec,
    data: &'a Value,
}
impl Invocation<'_> {
    async fn select(&self, t: &Transaction<'_>, policy: &Policy) -> Res<Selection> {
        let Self {
            instance,
            uid,
            app,
            epoch,
            a,
            spec,
            data,
        } = *self;
        let hash = spec.hash(a);
        let route = route(spec)?;
        let revision=match policy.network.as_str(){
            "whitelist" if route.whitelist=>0,
            "declared"=>0,
            "approval"=>t.query_opt("SELECT revision FROM connector_scope WHERE dream=$1 AND scope=$2 AND decision='approved' FOR SHARE",&[&app,&hash]).await?.ok_or(BLOCKED)?.get::<_,i64>(0),
            _=>return Err(BLOCKED),
        };
        let payer = text(data, "payer")?;
        if !spec.payers.iter().any(|v| v == payer) {
            return Err(KEY);
        }
        let account = match payer {
            "traveler" => uid,
            "creator" => t
                .query_one("SELECT owner_id FROM dream WHERE id=$1 FOR SHARE", &[&app])
                .await?
                .get(0),
            "instance" => instance,
            _ => return Err(KEY),
        };
        let key:Uuid=t.query_opt("SELECT id FROM connector_key WHERE dream=$1 AND scope=$2 AND payer=$3 AND account=$4 AND sealed IS NOT NULL",&[&app,&hash,&payer,&account]).await?.ok_or(KEY)?.get(0);
        let binding = digest(
            json!([
                hash,
                instance,
                app,
                uid,
                epoch,
                data["digest"],
                data["source"],
                data["actionVersion"],
                payer,
                account,
                key,
                route.binding,
                revision,
                policy.revision
            ])
            .to_string()
            .as_bytes(),
        );
        let fingerprint = digest(json!([binding, data["input"]]).to_string().as_bytes());
        Ok(Selection {
            key,
            account,
            route,
            binding,
            hash,
            fingerprint,
            ceiling: spec.ceiling,
        })
    }
}

pub(super) async fn invoke(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, Uuid, i64, Uuid),
    request_data: (&Value, &Value, &Spec),
    cmd: &str,
    data: &Value,
    p: &Policy,
) -> Res<Value> {
    let (instance, uid, app, epoch, member) = scope;
    let (m, a, spec) = request_data;
    let name = text(a, "name")?;
    let package = text(data, "digest")?;
    let version = a["version"].as_i64().ok_or(BAD)?;
    if cmd == "functionAccess" {
        return Ok(
            json!({"enabled":true,"allowed":false,"confirmEach":true,"connector":spec,"network":p.network}),
        );
    }
    let request = id(data, "request")?;
    if !device_runtime::matches(&a["input"], &data["input"])
        || data["input"].to_string().len() > 4096
    {
        return Err(BAD);
    }
    let invoke = Invocation {
        instance,
        uid,
        app,
        epoch,
        a,
        spec,
        data,
    };
    let Selection {
        key,
        hash,
        fingerprint,
        binding,
        ceiling,
        ..
    } = invoke.select(t, p).await?;
    let payer = text(data, "payer")?;
    if cmd == "allowFunction" {
        if data["allow"] != true {
            return Err(BAD);
        }
        t.execute(
            "DELETE FROM connector_consent WHERE actor=$1 AND expires<=clock_timestamp()",
            &[&uid],
        )
        .await?;
        t.execute("INSERT INTO connector_consent VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '90 seconds')",
            &[&uid,&app,&package,&request,&fingerprint]).await?;
        audit(t,uid,"allowFunction",json!({"dream":app,"package":package,"request":request,"name":name,"payer":payer,"ceiling":ceiling,"allow":true})).await?;
        return Ok(json!({"enabled":true,"allowed":true,"confirmEach":true}));
    }
    if cmd != "callFunction" {
        return Err(BAD);
    }
    if let Some(row)=t.query_opt("SELECT id,state,fingerprint,result FROM connector_charge WHERE actor=$1 AND dream=$2 AND request=$3",&[&uid,&app,&request]).await?{
        if row.get::<_,String>(2)!=fingerprint{return Err(Fault(409,"IDEMPOTENCY_CONFLICT"));}
        if row.get::<_,String>(1)=="pending"{
            // Only the call that reserved funds receives the ephemeral dispatch proof.
            return Ok(json!({"pendingCharge":row.get::<_,Uuid>(0)}));
        }
        let mut answer:Value=row.get(3);answer["replay"]=json!(true);return Ok(answer);
    }
    if t.query_opt(
        "SELECT 1 FROM function_receipt WHERE actor=$1 AND dream=$2 AND request=$3",
        &[&uid, &app, &request],
    )
    .await?
    .is_some()
    {
        return Err(Fault(409, "IDEMPOTENCY_CONFLICT"));
    }
    t.query_opt("DELETE FROM connector_consent WHERE actor=$1 AND dream=$2 AND request=$3 AND fingerprint=$4 AND expires>clock_timestamp() RETURNING request",
         &[&uid,&app,&request,&fingerprint]).await?.ok_or(Fault(403,"PAYMENT_CONFIRMATION_REQUIRED"))?;
    meter(t, uid, app, "", p.per_minute).await?;
    meter(t, uid, app, name, a["maxCalls"].as_i64().ok_or(BAD)? as i32).await?;
    let (value,fuel)=engine::execute(m,a,json!({"identity":{"dream":app,"instance":instance,"member":member,"name":name,"version":version,"request":request,"source":data["source"],"digest":package,"epoch":epoch},"input":data["input"]})).await?;
    if value != json!({"accepted":true}) {
        return Err(DENIED);
    }
    if p.network == "approval" {
        // Across all travelers, independent of the chosen payer.
        t.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,611))",
            &[&format!("{app}/{hash}")],
        )
        .await?;
        t.query_opt("SELECT 1 FROM connector_scope s WHERE s.dream=$1 AND s.scope=$2 AND s.cap>
            (SELECT count(*) FROM connector_charge c WHERE c.dream=s.dream AND c.scope=s.scope AND c.created>=date_trunc('day',clock_timestamp(),'UTC'))",
            &[&app,&hash]).await?.ok_or(LIMIT)?;
    }
    t.query_opt("UPDATE connector_key SET held=held+$2 WHERE id=$1 AND sealed IS NOT NULL AND held+spent+$2<=budget RETURNING held",&[&key,&ceiling]).await?.ok_or(Fault(409,"BUDGET_EXCEEDED"))?;
    let charge = Uuid::new_v4();
    let dispatch = crate::secret();
    let answer = json!({"name":name,"version":version,"request":request,"replay":false,"value":value,"billing":{"id":charge,"payer":payer,"ceiling":ceiling}});
    t.execute("INSERT INTO connector_charge(id,actor,dream,package,request,scope,operation,fingerprint,binding,dispatch,key_id,ceiling,result)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",&[&charge,&uid,&app,&package,&request,&hash,&name,&fingerprint,&binding,&digest(dispatch.as_bytes()),&key,&ceiling,&answer]).await?;
    audit(t,uid,"reserveConnector",json!({"dream":app,"package":package,"name":name,"scope":hash,"id":charge,"payer":payer,"ceiling":ceiling,"network":p.network,"fuel":fuel})).await?;
    let revision: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance", &[])
        .await?
        .get(0);
    Ok(json!({"pendingCharge":charge,"dispatch":dispatch,"policyRevision":revision}))
}

// No new POST can originate from a retry, a stored receipt or a restored DB.
// Locks here order a concurrent revocation against the actual short egress.
pub(crate) async fn settle(
    db: &mut tokio_postgres::Client,
    scope: (Uuid, Uuid, Option<&[u8]>),
    data: &Value,
    result: Value,
) -> Res<Value> {
    if result.get("pendingCharge").is_none() {
        return Ok(result);
    }
    let mut in_flight = false;
    let answer = settle_inner(db, scope, data, &result, &mut in_flight).await;
    // Only the fresh call has the in-memory dispatch proof. A retry or a
    // timeout must reconcile against the provider, never release this hold.
    if let Err(Fault(_, reason)) = &answer
        && !in_flight
        && let Some(dispatch) = result["dispatch"].as_str()
    {
        let uid = scope.1;
        let id = id(&result, "pendingCharge")?;
        let proof = digest(dispatch.as_bytes());
        let t = db.transaction().await?;
        if let Some(row) = t
            .query_opt(
                "SELECT key_id,ceiling,result FROM connector_charge
            WHERE id=$1 AND actor=$2 AND state='pending' AND dispatch=$3 FOR UPDATE",
                &[&id, &uid, &proof],
            )
            .await?
        {
            let key: Uuid = row.get(0);
            let ceiling: i64 = row.get(1);
            let mut receipt: Value = row.get(2);
            receipt["value"]["accepted"] = json!(false);
            receipt["billing"]["state"] = json!("declined");
            receipt["billing"]["cost"] = json!(0);
            t.query_opt(
                "UPDATE connector_key SET held=held-$2 WHERE id=$1 AND held>=$2 RETURNING id",
                &[&key, &ceiling],
            )
            .await?
            .ok_or(DENIED)?;
            t.execute("UPDATE connector_charge SET cost=0,state='declined',result=$2,settled=clock_timestamp() WHERE id=$1",
                &[&id,&receipt]).await?;
            audit(
                &t,
                uid,
                "releaseConnector",
                json!({"id":id,"reason":reason,"sent":false}),
            )
            .await?;
        }
        t.commit().await?;
    }
    answer
}
async fn settle_inner(
    db: &mut tokio_postgres::Client,
    scope: (Uuid, Uuid, Option<&[u8]>),
    data: &Value,
    result: &Value,
    in_flight: &mut bool,
) -> Res<Value> {
    let pending = &result["pendingCharge"];
    let (instance, uid, trusted) = scope;
    let charge: Uuid = pending.as_str().ok_or(BAD)?.parse().map_err(|_| BAD)?;
    let t = db.transaction().await?;
    t.query_opt(
        "SELECT id FROM traveler WHERE id=$1 AND enabled FOR UPDATE",
        &[&uid],
    )
    .await?
    .ok_or(DENIED)?;
    control::lock(&t, false).await?;
    t.execute("SELECT pg_advisory_xact_lock_shared(208001)", &[])
        .await?;
    let app = id(data, "dream")?;
    let package = text(data, "digest")?;
    if result["dispatch"].is_string() {
        let revision: i64 = t
            .query_one("SELECT policy_revision FROM hotel_instance", &[])
            .await?
            .get(0);
        if result["policyRevision"] != revision {
            return Err(Fault(409, "POLICY_CHANGED"));
        }
    }
    let p = settings(&t).await?;
    if !p.enabled {
        return Err(BLOCKED);
    }
    control::allowed(&t, uid, Some(app), "open").await?;
    control::allowed(&t, uid, Some(app), "cloudCompute").await?;
    let epoch:i64=t.query_opt("SELECT h.epoch FROM hotel_instance h JOIN edition e ON e.dream_id=$1 AND e.digest=$2
        JOIN grants_v2 g ON g.dream_id=e.dream_id AND g.traveler_id=$3 AND g.cap='open'
        WHERE h.id=$4 AND NOT e.revoked AND (e.until_time IS NULL OR e.until_time>clock_timestamp()) FOR SHARE OF e,g",
          &[&app,&package,&uid,&instance]).await?.ok_or(DENIED)?.get(0);
    if data["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    let m = crate::builder::verify(&t, trusted, instance, app, package).await?;
    for cap in crate::program::features(&m) {
        control::allowed(&t, uid, Some(app), cap).await?;
        t.query_opt("SELECT 1 FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=$4 FOR SHARE",&[&uid,&app,&package,&cap]).await?.ok_or(DENIED)?;
    }
    let a = declared(&m, "callFunction", data)?;
    let Operation::Connector(spec) = operation(&m, a)? else {
        return Err(BAD);
    };
    let invoke = Invocation {
        instance,
        uid,
        app,
        epoch,
        a,
        spec: &spec,
        data,
    };
    let Selection {
        key,
        route,
        account,
        hash,
        ceiling,
        fingerprint,
        binding,
    } = invoke.select(&t, &p).await?;
    let row=t.query_opt("SELECT c.result,c.state,c.dispatch,k.sealed,k.budget FROM connector_charge c JOIN connector_key k ON k.id=c.key_id
        WHERE c.actor=$1 AND c.dream=$2 AND c.id=$3 AND c.fingerprint=$4 AND c.binding=$5 AND c.key_id=$6 AND k.sealed IS NOT NULL FOR UPDATE OF c,k",
        &[&uid,&app,&charge,&fingerprint,&binding,&key]).await?.ok_or(DENIED)?;
    let mut answer: Value = row.get(0);
    if row.get::<_, String>(1) != "pending" {
        answer["replay"] = json!(true);
        return Ok(answer);
    }
    let send = result
        .get("dispatch")
        .and_then(Value::as_str)
        .is_some_and(|d| digest(d.as_bytes()) == row.get::<_, String>(2));
    let payer = text(data, "payer")?;
    let context = spec.context(instance, app, payer, account);
    *in_flight = true;
    let response = route
        .send(
            charge,
            ceiling,
            row.get(3),
            &aad(&context, &hash, &route.binding, key, row.get(4)),
            send.then_some(&data["input"]),
        )
        .await;
    let (state, cost) = match response {
        Ok(value) => value,
        Err(fault) => {
            audit(&t,uid,"pendingConnector",json!({"dream":app,"id":charge,"scope":hash,"payer":payer,"reason":fault.1,"lookup":!send})).await?;
            t.commit().await?;
            return Err(fault);
        }
    };
    answer["billing"]["state"] = json!(state);
    answer["billing"]["cost"] = json!(cost);
    answer["value"]["accepted"] = json!(state == "charged");
    t.execute(
        "UPDATE connector_key SET held=held-$2,spent=spent+$3 WHERE id=$1",
        &[&key, &ceiling, &cost],
    )
    .await?;
    t.execute("UPDATE connector_charge SET cost=$2,state=$3,result=$4,settled=clock_timestamp() WHERE id=$1",&[&charge,&cost,&state,&answer]).await?;
    audit(&t,uid,"settleConnector",json!({"dream":app,"id":charge,"scope":hash,"cost":cost,"payer":payer,"state":state,"lookup":!send})).await?;
    t.commit().await?;
    answer["replay"] = json!(!send);
    Ok(answer)
}
