//! Carry only signed, still-authorized scopes across publication. Never
//! use an earlier copy of a reactivated package as an authorization source.
use super::*;

fn entries<'a>(m: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    m[key].as_array().into_iter().flatten()
}

fn local_modules(m: &Value) -> Vec<&str> {
    let mut modules: Vec<_> = m["layers"].as_object().into_iter().flatten()
        .filter(|(_, layer)| layer["role"] == "local")
        .map(|(id, _)| id.as_str()).collect();
    modules.sort_unstable();
    modules
}

fn retains_module(before: &Value, after: &Value, name: &str) -> bool {
    after["layers"][name]["role"] == "local"
        && before["layers"][name] == after["layers"][name]
        && entries(after, "actions").filter(|a| a["layer"] == name)
            .all(|a| entries(before, "actions").any(|old|old == a))
        && entries(after, "capture").filter(|s| s["processor"]["layer"] == name)
            .all(|s| entries(before, "capture").any(|old|old == s))
}

fn same_or_narrower(before: &Value, after: &Value, cap: &str) -> bool {
    let covers = |key: &str, applies: &dyn Fn(&Value) -> bool| {
        entries(after, key)
            .filter(|x| applies(x))
            .all(|next| entries(before, key).any(|old| old == next))
    };
    match cap {
        "localCompute" => local_modules(after).iter().all(|name| retains_module(before, after, name)),
        "mediaPlayback" => covers("actions", &|a| a["permission"] == "media.control"),
        "localState" => {
            (after["requirements"]["localState"].is_null()
                || before["requirements"]["localState"] == after["requirements"]["localState"])
                && covers("resources", &|r| {
                    r["access"] == "owner" && r["location"] == "local"
                })
        }
        "read" | "write" => {
            (cap != "read" || !program::uses_content(after) || program::uses_content(before))
                && covers("resources", &|r| {
                    r["access"] == "owner"
                        && (r["schema"].is_object()
                            || (r["encrypted"] == true
                                && r["kind"] == "database"
                                && r["location"] == "cloud"))
                })
        }
        _ => false,
    }
}

// The caller holds FOR UPDATE on dream, also taken by grant/revocation
// before touching program_grant. Existing compatible releases keep their
// own rows. Networking, privacy and function grants have separate rules.
pub(super) async fn transfer(
    hotel: &Hotel,
    t: &Transaction<'_>,
    app: Uuid,
    from: Option<&str>,
    to: &str,
    next: &Value,
) -> Res<()> {
    if next["sdk"] != 5 {
        return Ok(());
    }
    t.execute(
        "DELETE FROM program_grant WHERE dream_id=$1 AND package=$2",
        &[&app, &to],
    )
    .await?;
    t.execute("DELETE FROM program_module_grant WHERE dream_id=$1 AND package=$2", &[&app,&to]).await?;
    // A currently running compatible edition keeps only its own session.
    // A pending approval never starts a reactivated copy of the package.
    t.execute("DELETE FROM program_run_grant WHERE dream_id=$1 AND (package=$2 OR NOT active)", &[&app,&to]).await?;
    // Do not copy positive choices from a damaged or withdrawn package.
    // User refusals remain effective even when no donor is available.
    let previous=if let Some(old)=from
        && t.query_opt("SELECT 1 FROM edition WHERE dream_id=$1 AND digest=$2 AND sdk=5
            AND NOT revoked AND NOT operator_hold FOR SHARE",&[&app,&old]).await?.is_some()
    {
        builder::verify(t, hotel.trusted.as_deref(), hotel.instance, app, old).await.ok()
    } else {None};
    push::publish(t,app,from,to,next,previous.as_ref()).await?;
    let (Some(old),Some(previous))=(from,previous) else {return Ok(())};
    let modules = local_modules(next);
    let unchanged:Vec<_> = modules.iter().copied().filter(|name|retains_module(&previous,next,name)).collect();
    if !unchanged.is_empty() {
        t.execute(
            "INSERT INTO program_module_grant(traveler_id,dream_id,package,module,granted)
             SELECT g.traveler_id,g.dream_id,$3,g.module,g.granted FROM program_module_grant g
             JOIN grants_v2 a USING(traveler_id,dream_id)
             WHERE g.dream_id=$1 AND g.package=$2 AND a.cap='open' AND g.module=ANY($4)",
            &[&app,&old,&to,&unchanged],
        ).await?;
        // Narrowing can make a previously partial approval complete.
        t.execute(
            "INSERT INTO program_grant(traveler_id,dream_id,package,cap,granted)
             SELECT traveler_id,dream_id,package,'localCompute',max(granted)
             FROM program_module_grant WHERE dream_id=$1 AND package=$2
             GROUP BY traveler_id,dream_id,package HAVING count(*)=$3",
            &[&app,&to,&(modules.len() as i64)],
        ).await?;
    }
    let prior = program::features(&previous);
    let keep: Vec<_> = program::features(next)
        .into_iter()
        .filter(|cap| *cap != "localCompute" && prior.contains(cap) && same_or_narrower(&previous, next, cap))
        .collect();
    if !keep.is_empty() {
        t.execute(
            "INSERT INTO program_grant(traveler_id,dream_id,package,cap,granted)
          SELECT g.traveler_id,g.dream_id,$3,g.cap,g.granted FROM program_grant g
          JOIN grants_v2 a USING(traveler_id,dream_id)
          WHERE g.dream_id=$1 AND g.package=$2 AND a.cap='open' AND g.cap=ANY($4)",
            &[&app, &old, &to, &keep],
        )
        .await?;
    }
    Ok(())
}

async fn stored(t:&Transaction<'_>,uid:Uuid,app:Uuid) -> Res<Vec<String>> {
    Ok(t.query("SELECT cap FROM current_dream_grant WHERE traveler_id=$1 AND dream_id=$2 ORDER BY cap",&[&uid,&app]).await?
        .into_iter().map(|r|r.get(0)).collect())
}

async fn modules_for(t:&Transaction<'_>, uid:Uuid, app:Uuid, package:&str) -> Res<Vec<String>> {
    Ok(t.query("SELECT module FROM program_module_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3",
        &[&uid,&app,&package]).await?.into_iter().map(|r|r.get(0)).collect())
}

pub(super) async fn permissions(hotel:&Hotel,t:&Transaction<'_>,uid:Uuid,data:&Value) -> Res<Value> {
    let app=id(data,"dream")?;
    let mut granted = stored(t,uid,app).await?;
    if data["detail"]==true && granted.iter().any(|s|s=="open") && !granted.iter().any(|s|s=="localCompute")
       && let Some(row) = t.query_opt("SELECT d.current_digest FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
            WHERE d.id=$1 AND e.sdk=5 AND NOT e.revoked AND NOT e.operator_hold",&[&app]).await? {
        let hash:String=row.get(0);
        let package=builder::verify(t,hotel.trusted.as_deref(),hotel.instance,app,&hash).await?;
        let approved=modules_for(t,uid,app,&hash).await?;
        for name in local_modules(&package) {
            let prefix=if approved.iter().any(|n|n==name) {"localCompute"} else {"reviewModule"};
            granted.push(format!("{prefix}:{name}"));
        }
    }
    Ok(json!(granted))
}

const CHANGED:Fault=Fault(409,"PERMISSION_CHANGED");
const MISSING:Fault=Fault(403,"CONSENT_REQUIRED");

fn temporary<'a>(data:&'a Value,missing:&[&str])->Res<Vec<&'a str>> {
    let mut result=Vec::new();
    if let Some(scope)=data.get("temporary") {
        let items=scope.as_array().ok_or(CHANGED)?;
        if items.is_empty() || items.len()>2 {return Err(CHANGED)}
        for item in items {
            let cap=item.as_str().ok_or(CHANGED)?;
            if !matches!(cap,"localCompute"|"localState") || !missing.contains(&cap) || result.contains(&cap) { return Err(CHANGED); }
            result.push(cap);
        }
    }
    Ok(result)
}

pub(super) async fn approve(
    t:&Transaction<'_>,uid:Uuid,app:Uuid,hash:&str,package:&Value,envelope:&Value
) -> Res<Value> {
    let data=&envelope["data"];
    let required=program::features(package);
    if data["allow"]!=json!(required) { return Err(CHANGED); }
    let existing=stored(t,uid,app).await?;
    let missing:Vec<_>=required.iter().copied().filter(|c|!existing.iter().any(|v|v==*c)).collect();
    if let Some(review)=data.get("review")
        && (!existing.iter().any(|s|s=="open") || missing.is_empty() || *review!=json!(missing)) {
        return Err(CHANGED)
    }
    let once=temporary(data,&missing)?;
    let modules=local_modules(package);
    let kept=modules_for(t,uid,app,hash).await?;
    let pending:Vec<_>=modules.iter().copied().filter(|id|!kept.iter().any(|name|name==*id)).collect();
    if data.get("reviewModules").is_some() || (!kept.is_empty() && !pending.is_empty() && data.get("review").is_some()) {
        if pending.is_empty() || !missing.contains(&"localCompute") || data["reviewModules"]!=json!(pending) {return Err(CHANGED)}
    }
    control::allowed(t,uid,Some(app),"open").await?;
    for &cap in &required {
        control::allowed(t,uid,Some(app),cap).await?;
        if once.contains(&cap) { continue; }
        if cap=="localCompute" && !pending.is_empty() {
            t.execute("INSERT INTO program_module_grant(traveler_id,dream_id,package,module)
              SELECT $1,$2,$3,unnest($4::text[]) ON CONFLICT DO NOTHING",&[&uid,&app,&hash,&pending]).await?;
        }
        t.execute("INSERT INTO program_grant(traveler_id,dream_id,package,cap) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",&[&uid,&app,&hash,&cap]).await?;
    }
    t.execute("INSERT INTO grants_v2 VALUES($1,$2,'open') ON CONFLICT DO NOTHING",&[&uid,&app]).await?;
    if !once.is_empty() {
        let login=id(envelope,"pushSession").ok().filter(|id|!id.is_nil()).ok_or(MISSING)?;
        let until=envelope["visitExpires"].as_i64().ok_or(MISSING)?;
        t.execute("DELETE FROM program_run_grant WHERE expires<=clock_timestamp() OR (NOT active AND pending_until<=clock_timestamp())", &[]).await?;
        let saved=t.execute("INSERT INTO program_run_grant(traveler_id,dream_id,login,package,epoch,caps,expires,required)
            SELECT $1,$2,$3,$4,epoch,$5,to_timestamp($6::bigint::float8),$7 FROM hotel_instance WHERE to_timestamp($6::bigint::float8)>clock_timestamp()
            ON CONFLICT (traveler_id,dream_id,login) DO UPDATE SET package=excluded.package,epoch=excluded.epoch,
            run_id=excluded.run_id,caps=excluded.caps,required=excluded.required,active=false,pending_until=excluded.pending_until,expires=excluded.expires",
            &[&uid,&app,&login,&hash,&once,&until,&required]).await?;
        if saved!=1 { return Err(MISSING) }
    }
    Ok(json!({"granted":true}))
}

// The login comes solely from the authenticated transport envelope. Its next
// successful non-download open consumes the pending approval in that same
// transaction. Subsequent commands cannot spend an unrelated login's permit.
pub(super) async fn authorize(
    t:&Transaction<'_>,uid:Uuid,app:Uuid,hash:&str,required:&[&str],cmd:&str,envelope:&Value
)->Res<Option<Uuid>> {
    if required.is_empty() {return Ok(None)}
    let stmt=t.prepare_cached("SELECT count(*) FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=ANY($4)").await?;
    let count:i64=t.query_one(&stmt,&[&uid,&app,&hash,&required]).await?.get(0);
    if count as usize==required.len() {return Ok(None)}
    let data=&envelope["data"];
    if data["download"]==true || data["operation"]["kind"]=="cacheGet" {return Err(MISSING)}
    let login=id(envelope,"pushSession").ok().filter(|v|!v.is_nil()).ok_or(MISSING)?;
    let sql=if cmd=="open" {
        "UPDATE program_run_grant SET active=true WHERE traveler_id=$1 AND dream_id=$2 AND package=$3
          AND login=$4 AND epoch=(SELECT epoch FROM hotel_instance) AND expires>clock_timestamp()
          AND NOT active AND pending_until>clock_timestamp() RETURNING run_id"
    } else {
        "SELECT run_id FROM program_run_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3
          AND login=$4 AND epoch=(SELECT epoch FROM hotel_instance) AND expires>clock_timestamp() AND active"
    };
    let run:Uuid=t.query_opt(sql,&[&uid,&app,&hash,&login]).await?.ok_or(MISSING)?.get(0);
    recheck(t,uid,app,hash,required,Some(run)).await?;
    Ok(Some(run))
}

// Asynchronous work must use the exact run it began under. No replacement
// login, reopen or later approval can resurrect work that has been stopped.
pub(crate) async fn recheck(
    t:&Transaction<'_>,uid:Uuid,app:Uuid,hash:&str,required:&[&str],run:Option<Uuid>
)->Res<()> {
    let stmt=t.prepare_cached(
        "WITH live AS (SELECT caps FROM program_run_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3
           AND run_id=$5 AND active AND expires>clock_timestamp() AND epoch=(SELECT epoch FROM hotel_instance)),
          allowed AS (SELECT cap FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3
           UNION SELECT unnest(caps) FROM live)
         SELECT ($5::uuid IS NULL OR EXISTS(SELECT 1 FROM live))
            AND NOT EXISTS(SELECT unnest($4::text[]) EXCEPT SELECT cap FROM allowed)"
    ).await?;
    if !t.query_one(&stmt,&[&uid,&app,&hash,&required,&run]).await?.get::<_,bool>(0) {return Err(MISSING)}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_each_scope_independently() {
        let before = json!({"layers":{"device":{"role":"local","sha256":"a"}},"requirements":{"localState":"notes"},
          "resources":[{"location":"local","access":"owner","id":"notes"},{"location":"local","access":"owner","id":"other"}],
          "actions":[{"name":"pause","permission":"media.control"}]});
        let mut after = before.clone();
        after["resources"].as_array_mut().unwrap().pop();
        after["layers"]["device"]["sha256"] = json!("b");
        assert!(same_or_narrower(&before, &after, "localState"));
        assert!(!same_or_narrower(&after, &before, "localState"));
        assert!(!same_or_narrower(&before, &after, "localCompute"));
        assert!(same_or_narrower(&before, &after, "mediaPlayback"));
        after["actions"][0]["name"] = json!("play");
        assert!(!same_or_narrower(&before, &after, "mediaPlayback"));
        after["requirements"]["required"] = json!(["content.read"]);
        assert!(!same_or_narrower(&before, &after, "read"));
        assert!(!same_or_narrower(&before, &after, "unknown"));
    }

    #[test]
    fn module_review_is_limited_to_the_modified_layer_and_its_signed_contract() {
        let prior=json!({"layers":{"bridge":{"role":"local","sha256":"x"},"asr":{"role":"local","sha256":"y"},"main":{"role":"frontend"}},
            "actions":[{"layer":"asr","name":"sample"}],
            "capture":[{"processor":{"layer":"asr","action":"sample"},"device":"microphone"}]});
        let mut next=prior.clone();
        assert_eq!(local_modules(&next),vec!["asr","bridge"]);
        next["capture"][0]["device"]=json!("camera");
        assert!(retains_module(&prior,&next,"bridge"));
        assert!(!retains_module(&prior,&next,"asr"));
        next=prior.clone();
        next["actions"][0]["name"]=json!("other");
        assert!(retains_module(&prior,&next,"bridge"));
        assert!(!retains_module(&prior,&next,"asr"));
        next=prior.clone();
        next["layers"]["bridge"]["sha256"]=json!("new");
        assert!(retains_module(&prior,&next,"asr"));
        assert!(!retains_module(&prior,&next,"bridge"));
    }
    #[test]
    fn transient_approval_never_widens_the_review_or_replaces_a_permanent_grant() {
        let missing=["localState","localCompute"];
        assert_eq!(temporary(&json!({"temporary":["localState"]}), &missing).unwrap(), vec!["localState"]);
        for value in [json!(true),json!([]),json!(["read"]),json!(["mediaPlayback"]),json!(["localCompute","localCompute"])] {
            assert!(temporary(&json!({"temporary":value}), &missing).is_err());
        }
        assert!(temporary(&json!({"temporary":["localCompute"]}), &["localState"]).is_err());
    }
}
