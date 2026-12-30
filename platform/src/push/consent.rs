//! The terminal command consumes the receipt and reserves quota in one
//! transaction. A spent receipt can only validate its original notification.
use super::*;

fn decision(v: &Value, k: &str) -> i8 {
    let has = |key: &str| v[key].as_array().is_some_and(|a| a.iter().any(|s| s == k));
    if has("denied") { -1 } else if has("kinds") { 1 } else { 0 }
}

pub(super) fn changed_kinds(before: &Value, next: &Preference, spec: &Category) -> Vec<String> {
    let prior: Vec<Uuid> = serde_json::from_value(before["senders"].clone()).unwrap_or_default();
    let previous = |key: &str, default: i32| before[key].as_i64().unwrap_or(i64::from(default));
    let changed = before["muted"].as_bool().unwrap_or(false) != next.muted
        || previous("from", 0) != i64::from(next.from)
        || previous("to", 0) != i64::from(next.to)
        || previous("perHour", 6) != i64::from(next.per_hour)
        || (next.from != next.to && previous("utcOffset", 0) != i64::from(next.utc_offset));
    let mut result = Vec::new();
    for k in &spec.kinds {
        let value = if next.denied.contains(k) { -1 } else if next.kinds.contains(k) { 1 } else { 0 };
        if changed || (k == "remote" && prior != next.senders) || decision(before, k) != value {
            result.push(k.clone());
        }
    }
    // The settings action explicitly offers "save and clear" if no value
    // changed. A mode edit, on the other hand, touches only the edited modes.
    if result.is_empty() { spec.kinds.clone() } else { result }
}

pub(super) async fn invalidate(
    t: &Transaction<'_>, uid: Uuid, app: Uuid, category: &str, kinds: &[String],
) -> Res<()> {
    if kinds.iter().any(|k| k == "remote") {
        t.execute(
            "DELETE FROM push_notice WHERE (actor=$1 OR sender=$1) AND dream=$2 AND category=$3",
            &[&uid, &app, &category],
        ).await?;
    }
    t.execute(
        "DELETE FROM push_consent WHERE actor=$1 AND dream=$2 AND category=$3 AND kind=ANY($4)",
        &[&uid, &app, &category, &kinds],
    ).await?;
    Ok(())
}

pub(super) fn validate_delivery(d: &Value) -> Res<Option<i64>> {
    let fields = d.as_object().ok_or(BAD)?;
    if fields.keys().any(|k| !matches!(k.as_str(),
        "dream" | "digest" | "version" | "epoch" | "sdk" | "hostSdkVersion" |
        "protocolVersion" | "manifestVersion" | "source" | "op" | "category" |
        "kind" | "request" | "decision" | "receipt" | "at" | "member"
    )) {
        return Err(BAD);
    }
    id(d, "request")?;
    match d["kind"].as_str() {
        Some("scheduled") if !fields.contains_key("member") => {
            let due = d["at"].as_u64().filter(|n| *n > now() && *n <= now() + 365 * 86400 + 10)
                .ok_or(BAD)?;
            Ok(Some(due as i64))
        }
        Some("instant") if !fields.contains_key("at") && !fields.contains_key("member") => Ok(None),
        Some("remote") if !fields.contains_key("at") => {
            id(d, "member")?;
            Ok(None)
        }
        _ => Err(BAD),
    }
}

pub(super) async fn issue(
    t: &Transaction<'_>, uid: Uuid, app: Uuid, login: Uuid, spec: &Category, d: &Value,
    current:&str,
) -> Res<Value> {
    let kind = d["kind"].as_str().ok_or(BAD)?;
    let basis = d["decision"].as_str().ok_or(BAD)?;
    let hash = d["digest"].as_str().ok_or(BAD)?;
    let due = validate_delivery(d)?;
    if d.get("receipt").is_some() { return Err(BAD); }
    match basis {
        "deny" | "always" => {
            let allowed = basis == "always";
            // Only the requested mode is new. Do not rewrite any other
            // preferences, quiet hours, senders or pending schedules.
            let add = vec![kind.to_owned()];
            let empty = Vec::<String>::new();
            let (yes, no) = if allowed { (&add, &empty) } else { (&empty, &add) };
            t.execute("INSERT INTO push_setting(actor,dream,digest,category,kinds,denied,muted,quiet_from,quiet_to,utc_offset,frequency,senders)
                VALUES($1,$2,$3,$4,$5,$6,false,0,0,0,6,'{}')
                ON CONFLICT(actor,dream,category) DO UPDATE
                SET kinds=push_setting.kinds || $5::text[],denied=push_setting.denied || $6::text[]",
                &[&uid,&app,&current,&spec.id,&yes,&no]).await?;
            if !allowed { invalidate(t, uid, app, &spec.id, &add).await?; }
            Ok(json!({"authorized":allowed,"kind":kind}))
        }
        "once" | "login" if kind != "remote" => {
            let request = id(d, "request")?;
            let epoch = d["epoch"].as_i64().ok_or(BAD)?;
            let source = d["source"].as_str().ok_or(BAD)?;
            t.execute("DELETE FROM push_consent WHERE expires<=clock_timestamp()",&[]).await?;
            let row = t.query_opt(
                "INSERT INTO push_consent(actor,dream,login,digest,epoch,source,category,kind,basis,request,due)
                 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11
                 WHERE NOT EXISTS(SELECT 1 FROM push_meter WHERE sender=$1 AND dream=$2 AND request=$10)
                 AND (SELECT count(*) FROM push_consent WHERE actor=$1 AND NOT used AND expires>clock_timestamp())<32
                 ON CONFLICT DO NOTHING RETURNING receipt",
                &[&uid,&app,&login,&hash,&epoch,&source,&spec.id,&kind,&basis,&request,&due],
            ).await?.ok_or(Fault(409, "NOTIFICATION_CONSENT_PENDING"))?;
            Ok(json!({"receipt":row.get::<_,Uuid>(0),"authorized":true}))
        }
        _ => Err(DENY),
    }
}

pub(super) async fn consume(
    t: &Transaction<'_>, uid: Uuid, app: Uuid, login: Uuid, d: &Value,
) -> Res<&'static str> {
    let basis = match d["decision"].as_str() {
        Some("once") => "once",
        Some("login") => "login",
        _ => return Err(DENY),
    };
    let due = validate_delivery(d)?;
    let hash = d["digest"].as_str().ok_or(BAD)?;
    let epoch = d["epoch"].as_i64().ok_or(BAD)?;
    let source = d["source"].as_str().ok_or(BAD)?;
    let category = d["category"].as_str().ok_or(BAD)?;
    let kind = d["kind"].as_str().ok_or(BAD)?;
    let affected = t.execute(
        "UPDATE push_consent SET used=true,
            expires=coalesce(to_timestamp(due::double precision),clock_timestamp()) + interval '24 hours'
         WHERE actor=$1 AND dream=$2 AND login=$3 AND digest=$4 AND epoch=$5 AND source=$6
           AND category=$7 AND kind=$8 AND basis=$9 AND request=$10 AND due IS NOT DISTINCT FROM $11
           AND receipt=$12 AND NOT used AND expires>clock_timestamp()",
        &[&uid,&app,&login,&hash,&epoch,&source,&category,&kind,&basis,&id(d,"request")?,&due,&id(d,"receipt")?],
    ).await?;
    if affected != 1 { return Err(DENY); }
    Ok(basis)
}

pub(super) async fn click(
    t: &Transaction<'_>, uid: Uuid, app: Uuid, login: Uuid, d: &Value, state: &mut Value,
) -> Res<()> {
    let category = d["category"].as_str().ok_or(BAD)?;
    let hash = d["digest"].as_str().ok_or(BAD)?;
    let epoch = d["epoch"].as_i64().ok_or(BAD)?;
    let source = d["source"].as_str().ok_or(BAD)?;
    let row = t.query_opt(
        "SELECT kind FROM push_consent WHERE actor=$1 AND dream=$2 AND login=$3 AND category=$4
           AND digest=$5 AND epoch=$6 AND source=$7 AND receipt=$8 AND used
           AND (due IS NULL OR due<=extract(epoch FROM clock_timestamp())) AND expires>clock_timestamp()",
        &[&uid,&app,&login,&category,&hash,&epoch,&source,&id(d,"receipt")?],
    ).await?.ok_or(DENY)?;
    let kind: &str = row.get(0);
    if state[kind] == "CONSENT_REQUIRED" {
        state[kind] = json!("AUTHORIZED");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_remote_only_does_not_clear_a_scheduled_plan() {
        let spec = Category {
            id:"rent".into(), label:"房租".into(), path:"/".into(),
            kinds: MODES.iter().map(|s| s.to_string()).collect(), layers: vec!["view".into()],
        };
        let mut p = Preference {
            kinds:vec!["scheduled".into()], denied:vec!["remote".into()], muted:false,
            from:0, to:0, utc_offset:480, per_hour:6, senders:vec![],
        };
        let old = json!({"kinds":["scheduled"]});
        assert_eq!(changed_kinds(&old, &p, &spec), vec!["remote"]);
        p.muted = true;
        assert_eq!(changed_kinds(&old, &p, &spec), spec.kinds);
    }

    #[test]
    fn a_local_approval_never_becomes_a_recurring_or_server_notification() {
        let mut request = json!({"request":Uuid::new_v4(),"kind":"scheduled","at":now()+3600});
        assert!(validate_delivery(&request).is_ok());
        request["repeat"] = json!("weekly");
        assert!(validate_delivery(&request).is_err());
        request.as_object_mut().unwrap().remove("repeat");
        request["member"] = json!(Uuid::new_v4());
        assert!(validate_delivery(&request).is_err());
        request["kind"] = json!("remote");
        assert!(validate_delivery(&request).is_err());
    }
}
