//! Per-hotel protocol policy. SDK package and manifest versions never select an adapter.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rule {
    held: bool,
}
type Rules = BTreeMap<i32, Rule>;
fn parse(raw: Value) -> Res<Rules> {
    serde_json::from_value::<Rules>(raw)
        .ok()
        .filter(|rules| rules.keys().all(|p| *p == PROTOCOL))
        .ok_or(Fault(503, "INVALID_PROTOCOL_POLICY"))
}
fn status(rule: Rule) -> &'static str {
    if rule.held { "held" } else { "default" }
}
fn current(rules: &Rules) -> Rule {
    rules.get(&PROTOCOL).copied().unwrap_or_default()
}
pub(super) fn resolve(_s: &Hotel, raw: Value) -> Res<Vec<i32>> {
    Ok(if current(&parse(raw)?).held {
        vec![]
    } else {
        vec![PROTOCOL]
    })
}
pub(super) fn check(_s: &Hotel, raw: Value, p: i32) -> Res<()> {
    if p != PROTOCOL {
        return Err(Fault(409, "PROTOCOL_INCOMPATIBLE"));
    }
    if current(&parse(raw)?).held {
        return Err(Fault(409, "PROTOCOL_HELD"));
    }
    Ok(())
}
pub(super) async fn effective(s: &Hotel, t: &Transaction<'_>) -> Res<Vec<i32>> {
    resolve(
        s,
        t.query_one("SELECT protocol_rules FROM hotel_instance", &[])
            .await?
            .get(0),
    )
}

fn overview(rules: &Rules, revision: i64) -> Value {
    let rule = current(rules);
    json!({"current":PROTOCOL,"revision":revision,"items":[
        {"protocol":PROTOCOL,"status":status(rule),"enabled":!rule.held,"available":true}
    ]})
}
fn change(rule: Rule, op: &str) -> Res<Rule> {
    match (rule.held, op) {
        (false, "hold") => Ok(Rule { held: true }),
        (true, "release") => Ok(Rule::default()),
        _ => Err(Fault(400, "INVALID_PROTOCOL_CHANGE")),
    }
}

pub(super) async fn manage(
    s: &Hotel,
    t: &Transaction<'_>,
    uid: Uuid,
    cmd: &str,
    v: &Value,
) -> Res<Value> {
    let d = &v["data"];
    let row = t
        .query_one(
            "SELECT protocol_rules,policy_revision FROM hotel_instance WHERE id=$1",
            &[&s.instance],
        )
        .await?;
    let mut rules = parse(row.get(0))?;
    let revision: i64 = row.get(1);
    if cmd == "protocolPolicy" {
        return Ok(overview(&rules, revision));
    }
    let p = d["protocol"]
        .as_i64()
        .and_then(|p| i32::try_from(p).ok())
        .filter(|p| *p == PROTOCOL)
        .ok_or(Fault(400, "UNSUPPORTED_PROTOCOL"))?;
    let op = field(d, "operation", 12)?;
    let stale = Fault(409, "PROTOCOL_REVIEW_STALE");
    if d["revision"] != revision {
        return Err(stale);
    }
    let prior = rules.get(&p).copied().unwrap_or_default();
    let after = change(prior, op)?;
    let from = status(prior);
    rules.insert(p, after);
    let to = status(after);
    // Count distinct enabled travelers across all eligible publications. Bind the
    // preview to the precise grant cohort without returning account identifiers.
    let rows=t.query("WITH affected AS (
       SELECT d.id,d.title,e.digest,e.version,d.current_digest=e.digest AS current
       FROM dream d JOIN edition e ON e.dream_id=d.id
       WHERE e.sdk=$1 AND d.current_digest IS NOT NULL AND NOT e.revoked
       AND (e.until_time IS NULL OR e.until_time>now())
       AND EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=d.id AND b.revision=e.revision AND b.digest=e.digest AND b.published AND b.status='verified')
    ), members AS (
       SELECT g.dream_id,g.traveler_id FROM grants_v2 g JOIN traveler u ON u.id=g.traveler_id
       WHERE g.cap='open' AND u.enabled AND EXISTS(SELECT 1 FROM affected a WHERE a.id=g.dream_id)
    ), counts AS (
       SELECT dream_id,count(*) AS n,
         sha256(convert_to(string_agg(traveler_id::text,',' ORDER BY traveler_id),'UTF8')) AS cohort
         FROM members GROUP BY dream_id
    )
    SELECT jsonb_build_object('dream',a.id,'title',a.title,'version',a.version,'digest',a.digest,
        'current',a.current,'travelers',coalesce(c.n,0)),c.cohort,
        (SELECT count(DISTINCT traveler_id) FROM members)
      FROM affected a LEFT JOIN counts c ON c.dream_id=a.id ORDER BY a.id,a.digest",&[&p]).await?;
    let travelers = rows.first().map(|r| r.get::<_, i64>(2)).unwrap_or(0);
    let mut proof = serde_json::to_vec(&(s.instance, uid, revision, p, op, prior, after, from, to))
        .expect("simple values");
    let offset = match d.get("offset") {
        None => 0,
        Some(x) => x
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n < rows.len())
            .ok_or(Fault(400, "INVALID_FIELD"))?,
    };
    let mut items = vec![];
    for (i, row) in rows.iter().enumerate() {
        let item: Value = row.get(0);
        proof.extend_from_slice(item.to_string().as_bytes());
        proof.extend_from_slice(&row.get::<_, Option<Vec<u8>>>(1).unwrap_or_default());
        if (offset..offset.saturating_add(50)).contains(&i) {
            items.push(item)
        }
    }
    let token = digest(&proof);
    let mut summary = json!({"protocol":p,"operation":op,"revision":revision,"from":from,"to":to,
        "versions":rows.len(),"travelers":travelers,"before":prior,"after":after});
    if cmd == "previewProtocol" {
        summary["items"] = json!(items);
        summary["confirmation"] = json!(token);
        return Ok(summary);
    }
    if v["authenticated"]
        .as_u64()
        .filter(|&at| at <= now() && now() - at <= 120)
        .is_none()
    {
        return Err(Fault(403, "REAUTH_REQUIRED"));
    }
    if d["confirmation"] != token || d["confirm"] != true {
        return Err(stale);
    }
    if after == Rule::default() {
        rules.remove(&p);
    }
    if t.execute("UPDATE hotel_instance SET protocol_rules=$1, policy_revision=policy_revision+1 WHERE id=$2 AND policy_revision=$3",&[&json!(rules),&s.instance,&revision]).await?!=1{return Err(stale)}
    if after.held {
        // Resuming must not reactivate grants which were in flight during a hold.
        t.execute("DELETE FROM cloud_run", &[]).await?;
        t.execute("DELETE FROM managed_subscription", &[]).await?;
        t.execute("DELETE FROM net_lease", &[]).await?;
        t.execute(
            "UPDATE push_notice SET expires=now() WHERE NOT acknowledged AND expires>now()",
            &[],
        )
        .await?;
        t.execute("UPDATE attachment a SET cancelled=true WHERE a.committed IS NULL AND NOT a.cancelled
            AND EXISTS(SELECT 1 FROM dream d JOIN edition e ON d.id=e.dream_id AND d.current_digest=e.digest WHERE d.id=a.dream_id AND e.sdk=$1)",&[&p]).await?;
    }
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'setProtocol',$2)",
        &[&uid, &summary],
    )
    .await?;
    Ok(overview(&rules, revision + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_protocol_and_reviewed_transitions() {
        let mut rules = parse(json!({})).unwrap();
        let initial = current(&rules);
        assert_eq!(status(initial), "default");
        assert!(change(initial, "release").is_err());
        let held = change(initial, "hold").unwrap();
        assert!(change(held, "hold").is_err());
        rules.insert(PROTOCOL, held);
        let view = overview(&rules, 19);
        assert_eq!(
            view["items"],
            json!([{"protocol":PROTOCOL,"status":"held","enabled":false,"available":true}])
        );
        assert!(initial == change(held, "release").unwrap());
        assert!(parse(json!({"0":{"held":true}})).is_err());
        assert!(parse(json!({(PROTOCOL.to_string()):{"held":true,"unknown":false}})).is_err());
    }
}
