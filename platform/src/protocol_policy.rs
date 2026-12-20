//! Per-hotel protocol policy. SDK package and manifest versions never select an adapter.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rule {
    pin: Option<bool>,
    held: bool,
}

type Rules = BTreeMap<i32, Rule>;

fn parse(raw: Value) -> Res<Rules> {
    serde_json::from_value(raw).map_err(|_| Fault(503, "INVALID_PROTOCOL_POLICY"))
}
fn adapters() -> impl Iterator<Item = i32> {
    std::iter::once(PROTOCOL).chain(LIBRARY_PROTOCOLS.iter().copied())
}
fn state(p: i32, rule: Rule, initial: &[i32], generation: i32) -> &'static str {
    if rule.held {
        return "held";
    }
    if !adapters().any(|v| v == p) {
        return "unavailable";
    }
    match rule.pin {
        Some(true) => "pinned",
        Some(false) => "disabled",
        None if p == generation || p == generation - 1 => "default",
        None if initial.contains(&p) => "configured",
        None => "disabled",
    }
}
fn enabled(label: &str) -> bool {
    matches!(label, "default" | "configured" | "pinned")
}
fn label(s: &Hotel, rules: &Rules, p: i32) -> &'static str {
    state(
        p,
        rules.get(&p).copied().unwrap_or_default(),
        &s.protocols,
        PROTOCOL,
    )
}
fn active(s: &Hotel, rules: &Rules) -> Vec<i32> {
    adapters()
        .filter(|&p| enabled(label(s, rules, p)))
        .collect()
}
pub(super) fn resolve(s: &Hotel, raw: Value) -> Res<Vec<i32>> {
    Ok(active(s, &parse(raw)?))
}
pub(super) fn check(s: &Hotel, raw: Value, p: i32) -> Res<()> {
    match label(s, &parse(raw)?, p) {
        "held" => Err(Fault(409, "PROTOCOL_HELD")),
        "disabled" => Err(Fault(409, "PROTOCOL_DISABLED")),
        "unavailable" => Err(Fault(409, "PROTOCOL_INCOMPATIBLE")),
        _ => Ok(()),
    }
}
pub(super) async fn effective(s: &Hotel, t: &Transaction<'_>) -> Res<Vec<i32>> {
    resolve(
        s,
        t.query_one("SELECT protocol_rules FROM hotel_instance", &[])
            .await?
            .get(0),
    )
}

async fn overview(s: &Hotel, t: &Transaction<'_>, rules: &Rules, revision: i64) -> Res<Value> {
    let known = t.query("SELECT DISTINCT sdk FROM edition", &[]).await?;
    let keys: BTreeSet<_> = adapters()
        .chain(rules.keys().copied())
        .chain(known.iter().map(|r| r.get(0)))
        .collect();
    let items = keys
        .into_iter()
        .rev()
        .map(|p| {
            let rule = rules.get(&p).copied().unwrap_or_default();
            let status = label(s, rules, p);
            json!({"protocol":p,"status":status,"enabled":enabled(status),"pin":rule.pin,
          "available":adapters().any(|a|a==p),"rolling":p==PROTOCOL-1&&rule.pin.is_none()})
        })
        .collect::<Vec<_>>();
    Ok(json!({"current":PROTOCOL,"revision":revision,"items":items}))
}
fn change(mut rule: Rule, op: &str) -> Res<Rule> {
    match op {
        "hold" => rule.held = true,
        "release" if rule.held => rule.held = false,
        "pin" if !rule.held => rule.pin = Some(true),
        "disable" if !rule.held => rule.pin = Some(false),
        "reset" if !rule.held => rule.pin = None,
        _ => return Err(Fault(400, "INVALID_PROTOCOL_CHANGE")),
    }
    Ok(rule)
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
        return overview(s, t, &rules, revision).await;
    }
    let p = d["protocol"]
        .as_i64()
        .and_then(|p| i32::try_from(p).ok())
        .filter(|p| adapters().any(|v| v == *p))
        .ok_or(Fault(400, "UNSUPPORTED_PROTOCOL"))?;
    let op = field(d, "operation", 12)?;
    let stale = Fault(409, "PROTOCOL_REVIEW_STALE");
    if d["revision"] != revision {
        return Err(stale);
    }
    let prior = rules.get(&p).copied().unwrap_or_default();
    let roll = op == "rollover"
        && cmd == "previewProtocol"
        && p == PROTOCOL - 1
        && prior == Rule::default();
    let after = if roll {
        Rule {
            pin: Some(false),
            held: false,
        }
    } else {
        change(prior, op)?
    };
    if prior == after {
        return Err(Fault(400, "INVALID_PROTOCOL_CHANGE"));
    }
    let from = label(s, &rules, p);
    rules.insert(p, after);
    let to = label(s, &rules, p);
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
    if enabled(from) && !enabled(to) {
        // Never let a dormant grant resume in-flight work after a quick re-enable.
        // Only protocol 5 issues these short-lived resources in this release.
        if p == 5 {
            t.execute("DELETE FROM cloud_run", &[]).await?;
            t.execute("DELETE FROM managed_subscription", &[]).await?;
            t.execute("DELETE FROM net_lease", &[]).await?;
            t.execute(
                "UPDATE push_notice SET expires=now() WHERE NOT acknowledged AND expires>now()",
                &[],
            )
            .await?;
        }
        t.execute("UPDATE attachment a SET cancelled=true WHERE a.committed IS NULL AND NOT a.cancelled
            AND EXISTS(SELECT 1 FROM dream d JOIN edition e ON d.id=e.dream_id AND d.current_digest=e.digest WHERE d.id=a.dream_id AND e.sdk=$1)",&[&p]).await?;
    }
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'setProtocol',$2)",
        &[&uid, &summary],
    )
    .await?;
    overview(s, t, &rules, revision + 1).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pin_survives_rollover_without_enabling_an_unimplemented_adapter() {
        let auto = Rule::default();
        assert_eq!(state(4, auto, &[5, 4], 5), "default");
        assert_eq!(state(4, auto, &[6, 5], 6), "disabled");
        let kept = change(auto, "pin").unwrap();
        assert_eq!(state(4, kept, &[6, 5], 6), "pinned");
        assert_eq!(state(6, kept, &[6, 5], 6), "unavailable");
        let held = change(kept, "hold").unwrap();
        assert_eq!(state(4, held, &[6, 5, 4], 6), "held");
        for op in ["reset", "disable", "pin"] {
            assert!(change(held, op).is_err())
        }
        assert!(change(held, "release").unwrap() == kept);
        assert_eq!(state(2, auto, &[5, 4, 2], 5), "configured");
        assert_eq!(
            state(2, change(auto, "disable").unwrap(), &[5, 4, 2], 5),
            "disabled"
        );
    }
}
