//! The guest sees signed categories only. Device addresses and provider
//! credentials live outside the guest API. Transport never carries content.
use super::*;
use crate::hotel::id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_postgres::Transaction;
use uuid::Uuid;
mod delivery;
mod provider;
pub(crate) use delivery::{inbox, secure, subscribe, wake_all, wake_user};
pub(crate) use provider::{Adapters, start};
const BAD: Fault = Fault(400, "INVALID_NOTIFICATION");
const DENY: Fault = Fault(403, "NOTIFICATION_DENIED");
const STALE: Fault = Fault(409, "PUSH_CHANGED");
const MODES: [&str; 3] = ["instant", "scheduled", "remote"];
const CHANNELS: [&str; 3] = ["hotel", "system", "selfHosted"];
fn cap(kind: &str) -> Res<&'static str> {
    match kind {
        "instant" => Ok("notifyInstant"),
        "scheduled" => Ok("notifyScheduled"),
        "remote" => Ok("notifyRemote"),
        _ => Err(BAD),
    }
}
fn label(s: &str) -> bool {
    !s.is_empty()&&s.len()<=96&&s.trim()==s&&!s.chars().any(|c|c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
}
fn key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 36
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Category {
    id: String,
    label: String,
    path: String,
    kinds: Vec<String>,
    layers: Vec<String>,
}
fn categories(m: &Value) -> Res<Vec<Category>> {
    let mut rows: Vec<Category> = match m.get("notifications") {
        None => vec![],
        Some(x) => serde_json::from_value(x.clone()).map_err(|_| BAD)?,
    };
    let mut seen = BTreeSet::new();
    if rows.len() > 12 {
        return Err(BAD);
    }
    for x in &rows {
        if !key(&x.id)
            || x.id == "secure"
            || !seen.insert(&x.id)
            || !label(&x.label)
            || !x.path.starts_with('/')
            || x.path.len() > 128
            || (x.path != "/" && !x.path[1..].split('/').all(key))
            || x.kinds.is_empty()
            || x.kinds.len() > 3
            || x.kinds.iter().collect::<BTreeSet<_>>().len() != x.kinds.len()
            || !x.kinds.iter().all(|k| MODES.contains(&k.as_str()))
            || x.layers.is_empty()
            || x.layers.len() > 10
            || x.layers
                .iter()
                .any(|l| m["layers"][l]["role"] != "frontend")
        {
            return Err(BAD);
        }
    }
    if m["layers"].as_object().is_some_and(|map| {
        map.values()
            .any(|v| v["secure"].as_array().is_some_and(|a| !a.is_empty()))
    }) {
        rows.push(Category {
            id: "secure".into(),
            label: "加密消息与邀请".into(),
            path: "/".into(),
            kinds: vec!["remote".into()],
            layers: vec![],
        });
    }
    Ok(rows)
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    categories(m).map(|_| ())
}
pub(crate) async fn forget(t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<()> {
    t.execute(
        "DELETE FROM push_setting WHERE actor=$1 AND dream=$2",
        &[&uid, &app],
    )
    .await?;
    t.execute(
        "DELETE FROM push_notice WHERE (actor=$1 OR sender=$1) AND dream=$2",
        &[&uid, &app],
    )
    .await?;
    Ok(())
}
pub(crate) async fn configured(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    capability: &str,
) -> Res<bool> {
    let kind = MODES
        .into_iter()
        .find(|m| cap(m).ok() == Some(capability))
        .ok_or(BAD)?;
    Ok(t.query_opt("SELECT 1 FROM push_setting s JOIN dream d ON s.dream=d.id AND d.current_digest=s.digest WHERE actor=$1 AND dream=$2 AND $3=ANY(kinds) AND NOT muted LIMIT 1",&[&uid,&app,&kind]).await?.is_some())
}
async fn status(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    spec: &Category,
    hash: &str,
) -> Res<Value> {
    let row=t.query_opt("SELECT kinds,muted,quiet_from,quiet_to,utc_offset,frequency,senders FROM push_setting WHERE actor=$1 AND dream=$2 AND category=$3 AND digest=$4",&[&uid,&app,&spec.id,&hash]).await?;
    let mut state = json!({});
    let kinds: Vec<String> = row.as_ref().map(|r| r.get(0)).unwrap_or_default();
    let muted = row.as_ref().is_some_and(|r| r.get(1));
    for k in &spec.kinds {
        state[k] = match control::allowed(t, uid, Some(app), cap(k)?).await {
            Err(Fault(403, why)) => json!(why),
            Err(e) => return Err(e),
            Ok(()) if !kinds.contains(k) => json!("CONSENT_REQUIRED"),
            Ok(()) if muted => json!("MUTED"),
            Ok(()) => json!("AUTHORIZED"),
        };
    }
    let mut out = json!({"category":spec,"state":state});
    if let Some(r) = row {
        out["preference"] = json!({"kinds":kinds,"muted":muted,"from":r.get::<_,i32>(2),"to":r.get::<_,i32>(3),"utcOffset":r.get::<_,i32>(4),"perHour":r.get::<_,i32>(5),"senders":r.get::<_,Vec<Uuid>>(6)});
    }
    Ok(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Preference {
    kinds: Vec<String>,
    muted: bool,
    from: i32,
    to: i32,
    utc_offset: i32,
    per_hour: i32,
    senders: Vec<Uuid>,
}
pub(crate) async fn request(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    m: &Value,
    d: &Value,
    wake_targets: &mut Vec<Uuid>,
) -> Res<Value> {
    if d["epoch"] != epoch {
        return Err(STALE);
    }
    let hash = d["digest"].as_str().ok_or(BAD)?;
    let specs = categories(m)?;
    if d["op"] == "settings" {
        let mut items = vec![];
        for spec in &specs {
            items.push(status(t, uid, app, spec, hash).await?)
        }
        return Ok(json!({"items":items}));
    }
    let spec = specs.iter().find(|c| d["category"] == c.id).ok_or(DENY)?;
    if d["op"] == "save" {
        let p: Preference = serde_json::from_value(d["preference"].clone()).map_err(|_| BAD)?;
        if p.kinds.len() > 3
            || p.kinds.iter().collect::<BTreeSet<_>>().len() != p.kinds.len()
            || !(0..1440).contains(&p.from)
            || !(0..1440).contains(&p.to)
            || !(-720..=840).contains(&p.utc_offset)
            || !(1..=60).contains(&p.per_hour)
            || p.senders.len() > 32
            || (!p.senders.is_empty() && spec.id == "secure")
        {
            return Err(BAD);
        }
        for k in &p.kinds {
            if !spec.kinds.contains(k) {
                return Err(BAD);
            }
            control::allowed(t, uid, Some(app), cap(k)?).await?;
        }
        t.execute(
            "DELETE FROM push_notice WHERE actor=$1 AND dream=$2 AND category=$3",
            &[&uid, &app, &spec.id],
        )
        .await?;
        t.execute("INSERT INTO push_setting(actor,dream,digest,category,kinds,muted,quiet_from,quiet_to,utc_offset,frequency,senders)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT(actor,dream,category) DO UPDATE SET digest=$3,kinds=$5,muted=$6,quiet_from=$7,quiet_to=$8,utc_offset=$9,frequency=$10,senders=$11",
 &[&uid,&app,&hash,&spec.id,&p.kinds,&p.muted,&p.from,&p.to,&p.utc_offset,&p.per_hour,&p.senders]).await?;
        return status(t, uid, app, spec, hash).await;
    }
    if !spec.layers.iter().any(|l| d["source"] == *l) {
        return Err(DENY);
    }
    let state = status(t, uid, app, spec, hash).await?;
    if d["op"] == "status" {
        return Ok(state["state"].clone());
    }
    let kind = d["kind"].as_str().ok_or(BAD)?;
    if d["op"] != "send" || state["state"][kind] != "AUTHORIZED" {
        return Err(DENY);
    }
    delivery::admit(t, uid, app, spec, d, wake_targets).await
}
