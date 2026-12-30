//! The guest sees signed categories only. Device addresses and provider
//! credentials live outside the guest API. Transport never carries content.
use super::*;
use crate::hotel::id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_postgres::Transaction;
use uuid::Uuid;
mod consent;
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
#[derive(Deserialize, Serialize,PartialEq)]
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
// Keep only unchanged signed scopes, including each separately selected
// transport. Refusals remain attached to the category even if its purpose
// changes. Removed grants cannot reappear when an older edition is republished.
pub(crate) async fn publish(
    t: &Transaction<'_>, app: Uuid, old: Option<&str>, next: &str, manifest: &Value,
    previous:Option<&Value>,
) -> Res<()> {
    let current = categories(manifest)?;
    let prior = previous.and_then(|m| categories(m).ok()).unwrap_or_default();
    for category in &current {
        let unchanged = prior.iter().any(|p| p.id == category.id && p.path == category.path &&
            p.label == category.label && category.layers.iter().all(|layer| p.layers.contains(layer)));
        let empty = Vec::<String>::new();
        let keep = if unchanged { &category.kinds } else { &empty };
        t.execute(
            "UPDATE push_setting SET digest=$3,
              kinds=ARRAY(SELECT k FROM unnest(kinds) AS k WHERE k=ANY($5) AND digest=$4)
             WHERE dream=$1 AND category=$2",
            &[&app, &category.id, &next, &old, &keep],
        ).await?;
    }
    // A removed category retains only the negative preference. A later
    // declaration with that ID is still subject to explicit refusal.
    let ids: Vec<&str> = current.iter().map(|c| c.id.as_str()).collect();
    t.execute("UPDATE push_setting SET kinds='{}' WHERE dream=$1 AND NOT(category=ANY($2))",
        &[&app, &ids]).await?;
    t.execute("DELETE FROM push_consent WHERE dream=$1 AND NOT used", &[&app]).await?;
    Ok(())
}
pub(crate) async fn forget(t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<()> {
    t.execute("DELETE FROM push_consent WHERE actor=$1 AND dream=$2", &[&uid,&app]).await?;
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
    editing: bool,
) -> Res<Value> {
    let sql = "SELECT kinds,muted,quiet_from,quiet_to,utc_offset,frequency,senders,denied
               FROM push_setting WHERE actor=$1 AND dream=$2 AND category=$3 AND digest=$4";
    let locked = editing.then(|| format!("{sql} FOR UPDATE"));
    let row = t.query_opt(locked.as_deref().unwrap_or(sql), &[&uid, &app, &spec.id, &hash]).await?;
    let mut state = json!({});
    let kinds: Vec<String> = row.as_ref().map(|r| r.get(0)).unwrap_or_default();
    let muted = row.as_ref().is_some_and(|r| r.get(1));
    let mut denied: Vec<String> = row.as_ref().map(|r| r.get(7)).unwrap_or_default();
    denied.retain(|mode|spec.kinds.contains(mode));
    for k in &spec.kinds {
        state[k] = match control::allowed(t, uid, Some(app), cap(k)?).await {
            Err(Fault(403, why)) => json!(why),
            Err(e) => return Err(e),
            Ok(()) if denied.contains(k) => json!("DENIED"),
            Ok(()) if muted => json!("MUTED"),
            Ok(()) if !kinds.contains(k) => json!("CONSENT_REQUIRED"),
            Ok(()) => json!("AUTHORIZED"),
        };
    }
    let mut out = json!({"category":spec,"state":state});
    if let Some(r) = row {
        out["preference"] = json!({"kinds":kinds,"denied":denied,"muted":muted,"from":r.get::<_,i32>(2),"to":r.get::<_,i32>(3),"utcOffset":r.get::<_,i32>(4),"perHour":r.get::<_,i32>(5),"senders":r.get::<_,Vec<Uuid>>(6)});
    }
    Ok(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Preference {
    kinds: Vec<String>,
    #[serde(default)]
    denied: Vec<String>,
    muted: bool,
    from: i32,
    to: i32,
    utc_offset: i32,
    per_hour: i32,
    senders: Vec<Uuid>,
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn request(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    epoch: i64,
    login: Option<Uuid>,
    m: &Value,
    current:(&str,Option<&Value>),
    d: &Value,
    wake_targets: &mut Vec<Uuid>,
) -> Res<Value> {
    if d["epoch"] != epoch {
        return Err(STALE);
    }
    let (hash,updated)=current;
    let mut specs = categories(m)?;
    // Compatible old code may use exactly unchanged categories. Never
    // project old choices onto an expanded purpose, source or mode.
    if let Some(next)=updated {
        let published=categories(next)?;
        specs.retain(|old|published.contains(old));
        if d["op"]!="settings" && !specs.iter().any(|s|d["category"]==s.id) {return Err(STALE)}
    }
    if d["op"] == "settings" {
        let mut items = vec![];
        for spec in &specs {
            items.push(status(t, uid, app, spec, hash, false).await?)
        }
        return Ok(json!({"items":items}));
    }
    let spec = specs.iter().find(|c| d["category"] == c.id).ok_or(DENY)?;
    if d["op"] == "save" {
        let p: Preference = serde_json::from_value(d["preference"].clone()).map_err(|_| BAD)?;
        if p.kinds.len() + p.denied.len() > 3
            || p.kinds.iter().chain(&p.denied).collect::<BTreeSet<_>>().len() != p.kinds.len()+p.denied.len()
            || p.denied.iter().any(|k| !spec.kinds.contains(k))
            || !(0..1440).contains(&p.from)
            || !(0..1440).contains(&p.to)
            || !(-720..=840).contains(&p.utc_offset)
            || !(1..=60).contains(&p.per_hour)
            || p.senders.len() > 32
            || (!p.senders.is_empty() && spec.id == "secure")
        {
            return Err(BAD);
        }
        // An operator restriction suspends delivery, but does not erase a
        // saved choice or block a refusal on another mode. Check additions
        // against policy using the current locked row, never the UI snapshot.
        let previous = status(t, uid, app, spec, hash, true).await?;
        let retained = previous["preference"]["kinds"].as_array();
        for k in &p.kinds {
            if !spec.kinds.contains(k) {
                return Err(BAD);
            }
            if !retained.is_some_and(|old| old.iter().any(|mode| mode == k.as_str())) {
                control::allowed(t, uid, Some(app), cap(k)?).await?;
            }
        }
        let cleared = consent::changed_kinds(&previous["preference"], &p, spec);
        consent::invalidate(t, uid, app, &spec.id, &cleared).await?;
        t.execute("INSERT INTO push_setting(actor,dream,digest,category,kinds,muted,quiet_from,quiet_to,utc_offset,frequency,senders,denied)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
 ON CONFLICT(actor,dream,category) DO UPDATE SET digest=$3,kinds=$5,muted=$6,quiet_from=$7,quiet_to=$8,utc_offset=$9,frequency=$10,senders=$11,
 denied=$12::text[] || ARRAY(SELECT k FROM unnest(push_setting.denied) AS k WHERE NOT(k=ANY($13)))",
 &[&uid,&app,&hash,&spec.id,&p.kinds,&p.muted,&p.from,&p.to,&p.utc_offset,&p.per_hour,&p.senders,&p.denied,&spec.kinds]).await?;
        let mut saved = status(t, uid, app, spec, hash, false).await?;
        saved["cleared"] = json!(cleared);
        return Ok(saved);
    }
    if !spec.layers.iter().any(|l| d["source"] == *l) {
        return Err(DENY);
    }
    let mut state = status(t, uid, app, spec, hash, false).await?;
    if d["op"] == "status" {
        if d.get("receipt").is_some() {
            consent::click(t, uid, app, login.ok_or(DENY)?, d, &mut state["state"]).await?;
        }
        return Ok(state["state"].clone());
    }
    let kind = d["kind"].as_str().ok_or(BAD)?;
    if !spec.kinds.iter().any(|k| k == kind) { return Err(DENY); }
    let current = &state["state"][kind];
    if d["op"] == "consent" {
        if current != "CONSENT_REQUIRED" { return Err(DENY); }
        return consent::issue(t, uid, app, login.ok_or(DENY)?, spec, d, hash).await;
    }
    if d["op"] != "send" { return Err(DENY); }
    let basis = if current == "CONSENT_REQUIRED" && d.get("receipt").is_some() {
        consent::consume(t, uid, app, login.ok_or(DENY)?, d).await?
    } else if current == "AUTHORIZED" && d.get("receipt").is_none() && d.get("decision").is_none() {
        "saved"
    } else {
        return Err(DENY);
    };
    consent::validate_delivery(d)?;
    let mut operation=d.clone();
    operation["digest"]=json!(hash);
    let mut reply = delivery::admit(t, uid, app, spec, &operation, wake_targets).await?;
    if kind != "remote" { reply["basis"] = json!(basis); }
    Ok(reply)
}
