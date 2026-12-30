//! Device egress policy only. Neither third-party payloads nor third-party
//! credentials belong on this API. The trusted device does the I/O itself.
use super::*;
use crate::hotel::id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_postgres::Transaction;
use uuid::Uuid;
mod leases;
mod target;
pub(crate) use leases::{expose, invalidate};
const BAD: Fault = Fault(400, "INVALID_NETWORK_SERVICE");
const DENIED: Fault = Fault(403, "NETWORK_DENIED");
const MISSING: Fault = Fault(409, "NETWORK_ADDRESS_REQUIRED");

fn field<'a>(v: &'a Value, key: &str) -> Res<&'a str> {
    v[key]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 512)
        .ok_or(BAD)
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Service {
    pub id: String,
    pub layers: Vec<String>,
    purpose: String,
    data: Vec<String>,
    protocol: String,
    method: String,
    providers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
}
fn label(v: &str) -> bool {
    v.trim()==v && (2..=140).contains(&v.chars().count())&&!v.chars().any(|c| c.is_control()||
        matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    let Some(spec) = m.get("connections") else {
        return Ok(());
    };
    let services: Vec<Service> = serde_json::from_value(spec.clone()).map_err(|_| BAD)?;
    let mut names = BTreeSet::new();
    if services.len() > 16 {
        return Err(BAD);
    }
    for s in services {
        if !names.insert(s.id.clone())
            || s.id.is_empty()
            || s.id.len() > 48
            || !s.id.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-')
            || !label(&s.purpose)
            || s.data.is_empty()
            || s.data.len() > 8
            || s.data.iter().any(|x| !label(x))
            || s.layers.is_empty()
            || s.layers.len() > 10
            || s.layers.iter().collect::<BTreeSet<_>>().len() != s.layers.len()
            || s.layers
                .iter()
                .any(|n| m["layers"][n]["role"] != "frontend")
            || !matches!(
                (s.protocol.as_str(), s.method.as_str()),
                ("request" | "stream", "GET" | "POST") | ("sse" | "socket", "GET")
            )
            || s.providers.is_empty()
            || s.providers.len() > 3
            || s.providers.iter().collect::<BTreeSet<_>>().len() != s.providers.len()
            || s.providers
                .iter()
                .any(|p| !matches!(p.as_str(), "developer" | "instance" | "traveler"))
            || s.url.is_some() != s.providers.iter().any(|p| p == "developer")
            || s.url
                .as_ref()
                .is_some_and(|u| target::address(u, s.protocol == "socket").is_none())
        {
            return Err(BAD);
        }
    }
    Ok(())
}
fn service(m: &Value, key: &str) -> Res<Service> {
    let row = m["connections"]
        .as_array()
        .and_then(|v| v.iter().find(|r| r["id"] == key))
        .ok_or(DENIED)?;
    serde_json::from_value(row.clone()).map_err(|_| BAD)
}

pub(crate) async fn admit_save(
    t: &Transaction<'_>,
    uid: Uuid,
    product: &str,
    data: &Value,
) -> Res<()> {
    let app = id(data, "dream")?;
    let package = field(data, "digest")?;
    let row = t
        .query_opt(
            "SELECT d.owner_id,e.manifest FROM dream d JOIN edition e ON e.dream_id=d.id
         AND e.digest=d.current_digest WHERE d.id=$1 AND e.digest=$2 AND NOT e.revoked",
            &[&app, &package],
        )
        .await?
        .ok_or(DENIED)?;
    match product {
        "admin" => (),
        "studio" if row.get::<_, Uuid>(0) == uid => (),
        "traveler"
            if t.query_opt(
                "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open'",
                &[&uid, &app],
            )
            .await?
            .is_some() =>
        {
            ()
        }
        _ => return Err(DENIED),
    }
    service(&row.get::<_, Value>(1), field(data, "service")?)?;
    if !data["urls"].is_array() || data.get("revision").is_none() {
        return Err(BAD);
    }
    Ok(())
}

pub(crate) async fn configure(
    t: &Transaction<'_>,
    uid: Uuid,
    product: &str,
    v: &Value,
) -> Res<Value> {
    let app = id(v, "dream")?;
    let r = t
        .query_opt(
            "SELECT owner_id,current_digest,manifest
      FROM dream d JOIN edition e ON d.id=e.dream_id AND d.current_digest=e.digest
      WHERE d.id=$1 AND NOT e.revoked FOR SHARE OF d,e",
            &[&app],
        )
        .await?
        .ok_or(DENIED)?;
    let package: &str = r.get(1);
    let manifest: Value = r.get(2);
    let (layer, actor) = match product {
        "admin" => ("instance", None),
        "studio" if r.get::<_, Uuid>(0) == uid => ("studio", None),
        "traveler" => {
            control::allowed(t, uid, Some(app), "open").await?;
            if t.query_opt(
                "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open'",
                &[&uid, &app],
            )
            .await?
            .is_none()
            {
                return Err(DENIED);
            }
            ("traveler", Some(uid))
        }
        _ => return Err(DENIED),
    };
    if v["op"] == "list" {
        let mut items = Vec::new();
        for entry in manifest["connections"].as_array().into_iter().flatten() {
            let service = field(entry, "id")?;
            let e=t.query_opt("SELECT urls,revision FROM net_endpoint WHERE dream=$1 AND service=$2 AND layer=$3 AND actor IS NOT DISTINCT FROM $4",
                &[&app,&service,&layer,&actor]).await?;
            items.push(json!({"service":entry,"urls":e.as_ref().map(|r|r.get::<_,Vec<String>>(0)).unwrap_or_default(),
                "revision":e.map(|r|r.get::<_,Uuid>(1))}));
        }
        return Ok(json!({"digest":package,"items":items}));
    }
    if v["op"] != "save" || v["digest"] != package {
        return Err(BAD);
    }
    let spec = service(&manifest, field(v, "service")?)?;
    let urls: Vec<String> = serde_json::from_value(v["urls"].clone()).map_err(|_| BAD)?;
    if urls.len() > 16
        || (actor.is_some() && (urls.len() > 1 || !spec.providers.iter().any(|p| p == "traveler")))
        || urls.iter().collect::<BTreeSet<_>>().len() != urls.len()
        || urls
            .iter()
            .any(|u| target::address(u, spec.protocol == "socket").is_none())
    {
        return Err(BAD);
    }
    let key = &spec.id;
    t.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,20701))",
        &[&app.to_string()],
    )
    .await?;
    let revision=t.query_opt("SELECT revision FROM net_endpoint WHERE dream=$1 AND service=$2 AND layer=$3 AND actor IS NOT DISTINCT FROM $4 FOR UPDATE",
        &[&app,key,&layer,&actor]).await?.map(|r|r.get::<_,Uuid>(0));
    if v.get("revision") != Some(&json!(revision)) {
        return Err(Fault(409, "NETWORK_SETTINGS_CHANGED"));
    }
    let next:Uuid=t.query_one("INSERT INTO net_endpoint(dream,service,layer,actor,urls) VALUES($1,$2,$3,$4,$5)
       ON CONFLICT(dream,service,layer,actor) DO UPDATE SET urls=excluded.urls,revision=gen_random_uuid() RETURNING revision",
       &[&app,key,&layer,&actor,&urls]).await?.get(0);
    t.execute("DELETE FROM net_lease WHERE dream=$1 AND service=$2 AND ($3::uuid IS NULL OR (actor=$3 AND provider='traveler'))",
       &[&app,key,&actor]).await?;
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'networkSettings',$2)",
        &[
            &uid,
            &json!({"dream":app,"service":key,"layer":layer,"count":urls.len()}),
        ],
    )
    .await?;
    Ok(json!({"revision":next}))
}

struct Context<'a> {
    user: Uuid,
    login: Uuid,
    run: Uuid,
    app: Uuid,
    epoch: i64,
    source: &'a str,
    digest: &'a str,
    provider: &'a str,
    service: &'a Service,
}
impl Context<'_> {
    async fn route(&self, t: &Transaction<'_>) -> Res<Value> {
        let s = self.service;
        if !s.providers.iter().any(|p| p == self.provider)
            || !s.layers.iter().any(|l| l == self.source)
        {
            return Err(DENIED);
        }
        let rows = t
            .query(
                "SELECT layer,urls,revision FROM net_endpoint WHERE dream=$1 AND service=$2 AND
           (actor IS NULL OR (actor=$3 AND $4='traveler')) ORDER BY layer",
                &[&self.app, &s.id, &self.user, &self.provider],
            )
            .await?;
        let get = |layer: &str| {
            rows.iter()
                .find(|r| r.get::<_, &str>(0) == layer)
                .map(|r| r.get::<_, Vec<String>>(1))
        };
        let instance = get("instance");
        let studio = get("studio");
        let urls = get("traveler");
        let url = match self.provider {
            "developer" => s.url.as_ref(),
            "instance" => instance.as_ref().and_then(|v| v.first()),
            "traveler" => urls.as_ref().and_then(|v| v.first()),
            _ => None,
        }
        .ok_or(MISSING)?;
        let (u, zone) = target::address(url, s.protocol == "socket").ok_or(BAD)?;
        let plain = matches!(u.scheme(), "http" | "ws");
        // An explicit empty allow-list disables all routes. Local,
        // private and plain endpoints require an explicit instance list.
        if instance.as_ref().is_some_and(|v| !v.contains(url))
            || studio.as_ref().is_some_and(|v| !v.contains(url))
            || ((zone != "netPublic" || plain) && instance.is_none())
            || (plain && studio.is_none())
        {
            return Err(DENIED);
        }
        let op = match s.protocol.as_str() {
            "request" => "netRequest",
            "stream" => "netStream",
            "sse" => "netSse",
            "socket" => "netSocket",
            _ => return Err(BAD),
        };
        let mut caps = vec!["open", op, zone];
        if plain {
            caps.push("netPlain");
        }
        for cap in &caps {
            control::allowed(t, self.user, Some(self.app), cap).await?;
        }
        let revisions = rows.iter().map(|r| r.get::<_, Uuid>(2)).collect::<Vec<_>>();
        let approval = digest(
            &serde_json::to_vec(&json!([
                self.user,
                self.login,
                self.run,
                self.app,
                self.epoch,
                self.digest,
                self.source,
                s.id,
                self.provider,
                url,
                revisions
            ]))
            .map_err(|_| BAD)?,
        );
        Ok(
            json!({"service":s.id,"purpose":s.purpose,"data":s.data,"url":url,"protocol":s.protocol,"method":s.method,
            "provider":self.provider,"approval":approval,"cleartext":plain,"zone":zone,"caps":caps,
            "web":!plain&&zone=="netPublic"&&u.domain().is_none()&&s.protocol!="socket"}),
        )
    }
}
pub(crate) async fn flow(
    t: &Transaction<'_>,
    user: Uuid,
    login: Uuid,
    app: Uuid,
    epoch: i64,
    m: &Value,
    v: &Value,
) -> Res<Value> {
    if v["epoch"] != epoch {
        return Err(Fault(409, "DATA_GENERATION_CHANGED"));
    }
    let s = service(m, field(v, "service")?)?;
    let ctx = Context {
        user,
        login,
        run: id(v, "networkRun")?,
        app,
        epoch,
        source: field(v, "source")?,
        digest: field(v, "digest")?,
        provider: field(v, "provider")?,
        service: &s,
    };
    if v["op"] != "status" {
        // Re-read every endpoint revision after taking the same lock as
        // configuration. A concurrent save cannot resurrect an old route.
        t.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,20701))",
            &[&app.to_string()],
        )
        .await?;
    }
    let mut route = ctx.route(t).await?;
    if v["op"] == "status" {
        route["dreamName"] = json!(
            t.query_one("SELECT title FROM dream WHERE id=$1", &[&app])
                .await?
                .get::<_, String>(0)
        );
        return Ok(route);
    }
    leases::run(t, &ctx, v, route).await
}
pub(crate) async fn release(t: &Transaction<'_>, user: Uuid, login: Uuid, v: &Value) -> Res<Value> {
    if v["all"] == true {
        t.execute(
            "DELETE FROM net_lease WHERE actor=$1 AND dream=$2",
            &[&user, &id(v, "dream")?],
        )
        .await?;
    } else {
        t.execute(
            "DELETE FROM net_lease WHERE actor=$1 AND id=$2 AND actor_login=$3",
            &[&user, &id(v, "lease")?, &login],
        )
        .await?;
    }
    Ok(json!({"released":true}))
}
