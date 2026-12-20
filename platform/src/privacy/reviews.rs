//! A signed publisher must explicitly attest to a cosmetic correction.
//! Storage identity and the initial scope survive deletion, rollback and
//! disjoint edits. Never infer an authorization from edit distance.
use super::*;
use std::collections::BTreeSet;

const BUMP: Fault = Fault(409, "PRIVACY_REVISION_REQUIRED");
const REVIEW: Fault = Fault(409, "PRIVACY_CORRECTION_REVIEW_REQUIRED");

fn correction_possible(old: &Value, new: &Value, baseline: &Value) -> bool {
    let a = &old["privacy"];
    let b = &new["privacy"];
    if old["schema"] != new["schema"]
        || old["access"] != new["access"]
        || a["purpose"] != b["purpose"]
        || a["revision"] != b["revision"]
        || baseline != a
    {
        return false;
    }
    let (Some(x), Some(y)) = (a["contents"].as_array(), b["contents"].as_array()) else {
        return false;
    };
    if x.len() != y.len() {
        return false;
    }
    let mut differences = 0;
    for (before, after) in x.iter().zip(y) {
        let (Some(before), Some(after)) = (before.as_str(), after.as_str()) else {
            return false;
        };
        if before.chars().count() != after.chars().count() {
            return false;
        }
        differences += before
            .chars()
            .zip(after.chars())
            .filter(|(p, q)| p != q)
            .count();
    }
    differences == 1
}

fn revision(v: &Value) -> u64 {
    v["privacy"]["revision"].as_u64().unwrap_or(0)
}
fn encryption_mode(v: &Value) -> &str {
    v["encryption"]
        .as_str()
        .unwrap_or(if v["encrypted"] == true { "server" } else { "none" })
}
fn change(old: &Value, new: &Value, initial: &Value, active: bool, reviewed: bool) -> Res<bool> {
    let from = revision(old);
    let to = revision(new);
    if old["kind"] != new["kind"]
        || old["encrypted"] != new["encrypted"]
        || encryption_mode(old) != encryption_mode(new)
        || to < from
        || (from > 0 && old["privacy"]["purpose"] != new["privacy"]["purpose"])
    {
        return Err(CHANGED);
    }
    if !active && from > 0 && to == from {
        return Err(BUMP);
    }
    if from != to || old["privacy"] == new["privacy"] {
        return Ok(false);
    }
    if !correction_possible(old, new, initial) {
        return Err(BUMP);
    }
    if !reviewed {
        return Err(REVIEW);
    }
    Ok(true)
}

pub(super) async fn publish(
    t: &Transaction<'_>,
    app: Uuid,
    actor: Uuid,
    m: &Value,
    data: &Value,
) -> Res<()> {
    let package = text(data, "digest")?;
    let base = data["base"].as_str();
    let mut confirmed = BTreeSet::new();
    if let Some(list) = data.get("privacyCorrections") {
        for entry in list.as_array().filter(|x| x.len() <= 32).ok_or(REVIEW)? {
            if Some(text(entry, "fromDigest")?) != base
                || text(entry, "toDigest")? != package
                || !confirmed.insert(text(entry, "resource")?)
            {
                return Err(REVIEW);
            }
        }
    }
    // Upgrade a currently published program within the same lock/transaction.
    if let Some(base) = base {
        t.execute(
            "INSERT INTO privacy_extent(dream,location,resource,package,definition,baseline,active)
    SELECT e.dream_id,v->>'location',v->>'id',e.digest,v,v->'privacy',true FROM edition e
    CROSS JOIN LATERAL jsonb_array_elements(e.manifest->'resources') v
    WHERE e.dream_id=$1 AND e.digest=$2 AND e.sdk=5 AND v->>'classification'='private'
    ON CONFLICT DO NOTHING",
            &[&app, &base],
        )
        .await?;
    }
    let mut current = Vec::new();
    for r in m["resources"].as_array().ok_or(BAD)? {
        let name = text(r, "id")?;
        let location = text(r, "location")?;
        let prior=t.query_opt("SELECT package,definition,baseline,active FROM privacy_extent WHERE dream=$1 AND location=$2 AND resource=$3 FOR UPDATE",&[&app,&location,&name]).await?;
        let mut baseline = r["privacy"].clone();
        if let Some(row) = prior {
            let previous: String = row.get(0);
            let old: Value = row.get(1);
            let initial: Value = row.get(2);
            let active = row.get::<_, bool>(3) && Some(previous.as_str()) == base;
            if change(&old, r, &initial, active, confirmed.contains(name))? {
                confirmed.remove(name);
                // Record the reviewer and exact immutable package pair. Store only
                // declaration metadata. No object contents or local preferences.
                t.execute("INSERT INTO privacy_correction(dream,resource,location,prior,package,reviewer,old_declaration,new_declaration)
                   VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&app,&name,&location,&previous,&package,&actor,&old["privacy"],&r["privacy"]]).await?;
            }
            if revision(&old) == revision(r) {
                baseline = initial
            }
        }
        if revision(r) == 0 {
            continue;
        }
        if location == "cloud" {
            current.push(name.to_owned());
        }
        t.execute("INSERT INTO privacy_extent(dream,location,resource,package,definition,baseline,active)
   VALUES($1,$2,$3,$4,$5,$6,true) ON CONFLICT(dream,location,resource) DO UPDATE
   SET package=EXCLUDED.package,definition=EXCLUDED.definition,baseline=EXCLUDED.baseline,active=true",
       &[&app,&location,&name,&package,r,&baseline]).await?;
    }
    if !confirmed.is_empty() {
        return Err(REVIEW);
    }
    t.execute(
        "UPDATE privacy_extent SET active=false WHERE dream=$1 AND package<>$2 AND active",
        &[&app, &package],
    )
    .await?;
    // A removed object must disappear from both permanent and per-run choices.
    t.execute("DELETE FROM cloud_prompt p USING cloud_object o WHERE p.object_id=o.object_id AND o.dream=$1 AND NOT(o.resource=ANY($2))",&[&app,&current]).await?;
    t.execute("DELETE FROM cloud_preference p USING cloud_object o WHERE p.object_id=o.object_id AND o.dream=$1 AND NOT(o.resource=ANY($2))",&[&app,&current]).await?;
    t.execute("DELETE FROM cloud_run_preference p USING cloud_object o WHERE p.object_id=o.object_id AND o.dream=$1 AND NOT(o.resource=ANY($2))",&[&app,&current]).await?;
    Ok(())
}
pub(super) fn compatible(old: &Value, current: &Value) -> bool {
    let prior = old["resources"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let now = current["resources"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    prior.iter().all(|resource| {
        let next = now
            .iter()
            .find(|r| r["id"] == resource["id"] && r["location"] == resource["location"]);
        match next {
            Some(n)
                if resource["classification"] == "private" || n["classification"] == "private" =>
            {
                resource["privacy"] == n["privacy"]
                    && resource["kind"] == n["kind"]
                    && resource["classification"] == n["classification"]
            }
            _ => resource["classification"] != "private",
        }
    })
}

/// Older signed packages may keep running only while their own resources
/// have not crossed a privacy boundary. Extra unrelated objects are fine.
pub(crate) async fn previous(
    t: &Transaction<'_>,
    app: Uuid,
    current: &str,
    old: &Value,
) -> Res<()> {
    if old["resources"].as_array().is_none_or(Vec::is_empty) {
        return Ok(());
    }
    let active: Value = t
        .query_one(
            "SELECT manifest FROM edition WHERE dream_id=$1 AND digest=$2",
            &[&app, &current],
        )
        .await?
        .get(0);
    if !compatible(old, &active) {
        return Err(Fault(409, "UPDATE_REQUIRED"));
    }
    Ok(())
}

pub(crate) async fn local(t: &Transaction<'_>, app: Uuid, package: &str) -> Res<Value> {
    let rows=t.query("SELECT resource,prior,old_declaration FROM privacy_correction WHERE dream=$1 AND package=$2 AND location='local'",&[&app,&package]).await?;
    Ok(Value::Array(rows.into_iter().map(|row|json!({"resource":row.get::<_,String>(0),"fromDigest":row.get::<_,String>(1),"toDigest":package,"previous":row.get::<_,Value>(2)})).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compatible_without_reopening_private_objects() {
        let ordinary = json!({"id":"r","location":"local","classification":"ordinary"});
        let secret = json!({"id":"r","location":"local","classification":"private","privacy":{"revision":1}});
        let wrap = |r: &Value| json!({"resources":[r]});
        let empty = json!({"resources":[]});
        assert!(compatible(&wrap(&ordinary), &empty));
        assert!(compatible(&empty, &wrap(&secret)));
        assert!(compatible(&wrap(&secret), &wrap(&secret)));
        assert!(!compatible(&wrap(&ordinary), &wrap(&secret)));
        assert!(!compatible(&wrap(&secret), &empty));
        let mut changed = secret.clone();
        changed["privacy"]["revision"] = json!(2);
        assert!(!compatible(&wrap(&secret), &wrap(&changed)));
    }
    #[test]
    fn correction_is_explicit_once_and_tombstones_survive() {
        let old = json!({"privacy":{"purpose":"记录旅途","revision":1,"contents":["日记正文","填写日其"]}});
        let baseline = &old["privacy"];
        let mut revised = old.clone();
        revised["privacy"]["contents"][1] = json!("填写日期");
        assert_eq!(
            change(&old, &revised, baseline, true, false).unwrap_err().1,
            REVIEW.1
        );
        assert!(change(&old, &revised, baseline, true, true).unwrap());
        let mut next = revised.clone();
        next["privacy"]["contents"][0] = json!("日记全文");
        assert!(change(&revised, &next, baseline, true, true).is_err());
        assert!(change(&revised, &revised, baseline, false, true).is_err());
        revised["privacy"]["contents"] = json!(["日记正文", "填写日期", "天气情况"]);
        assert!(change(&old, &revised, baseline, true, true).is_err());
        revised["privacy"]["revision"] = json!(2);
        assert!(!change(&old, &revised, baseline, false, false).unwrap());
        assert!(change(&revised, &old, &revised["privacy"], true, false).is_err());
        revised["privacy"]["purpose"] = json!("私人健康");
        assert!(change(&old, &revised, baseline, true, true).is_err());
    }
}
