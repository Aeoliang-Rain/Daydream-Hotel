//! Only a published build may serve travelers. Successful compilation alone
//! does not make a digest runnable or expose its executable layers in Studio.
use super::*;

pub(super) async fn jobs(t: &Transaction<'_>, user: Uuid, data: &Value) -> Res<Value> {
    let dream = data.get("dream").map(|_| id(data, "dream")).transpose()?;
    let rows = t.query(
        "SELECT jsonb_strip_nulls(jsonb_build_object(
          'id', j.id,'dream_id',j.dream_id,'revision',j.revision,'created',j.created,
          'status',j.status,'runId',j.run_id,'attempt',j.attempt,
          'recipe',j.build_recipe,'failure',j.build_failure,
          'phase',CASE WHEN j.status='building' THEN j.phase END,'finished',j.finished,
          'published',j.published,'version',e.version,
          'protocolVersion',e.sdk,'sdkVersion',e.manifest->>'sdkVersion',
          'manifestVersion',coalesce((e.manifest->>'manifestVersion')::integer,
                                        CASE WHEN e.sdk IS NOT NULL THEN $3::integer END),
          'revoked',e.revoked,'until_time',e.until_time)) || jsonb_build_object('digest',j.digest)
         FROM build_job j JOIN dream d ON j.dream_id=d.id
         LEFT JOIN edition e ON e.dream_id=j.dream_id AND e.digest=j.digest AND e.revision=j.revision
         WHERE d.owner_id=$1 AND ($2::uuid IS NULL OR j.dream_id=$2)
         ORDER BY j.created DESC,j.id DESC LIMIT 100",
         &[&user, &dream, &PROGRAM_MANIFEST],
    ).await?;
    Ok(list(rows))
}

pub(super) async fn details(
    s: &Hotel,
    t: &Transaction<'_>,
    user: Uuid,
    data: &Value,
) -> Res<Value> {
    let dream = id(data, "dream")?;
    let h = field(data, "digest", 64)?;
    let revision: String = t
        .query_opt(
            "SELECT e.revision FROM dream d JOIN edition e ON d.id=e.dream_id
      WHERE d.id=$1 AND d.owner_id=$2 AND e.digest=$3 FOR SHARE OF d,e",
            &[&dream, &user, &h],
        )
        .await?
        .ok_or(Fault(403, "DENIED"))?
        .get(0);
    let mut manifest = builder::verify(t, s.trusted.as_deref(), s.instance, dream, h).await?;
    if let Some(layers) = manifest["layers"].as_object_mut() {
        for layer in layers.values_mut() {
            layer
                .as_object_mut()
                .ok_or(Fault(409, "INVALID_PACKAGE"))?
                .remove("body");
        }
    }
    let record_tables = crate::records::preview(&manifest)?;
    Ok(json!({"revision":revision,"digest":h,"manifest":manifest,"recordTables":record_tables}))
}

pub(super) async fn withdraw(t: &Transaction<'_>, user: Uuid, data: &Value) -> Res<Value> {
    let dream = id(data, "dream")?;
    let base = field(data, "base", 64)?;
    let row = t
        .query_opt(
            "SELECT current_digest FROM dream WHERE id=$1 AND owner_id=$2 FOR UPDATE",
            &[&dream, &user],
        )
        .await?
        .ok_or(Fault(403, "DENIED"))?;
    if row.get::<_, Option<String>>(0).as_deref() != Some(base) {
        return Err(Fault(409, "WRITE_CONFLICT"));
    }
    // Close all old compatibility windows. Explicitly republishing one build
    // must never bring back another withdrawn build.
    t.execute(
        "UPDATE edition SET until_time=now()
        WHERE dream_id=$1 AND (until_time IS NULL OR until_time>now())",
        &[&dream],
    )
    .await?;
    t.execute(
        "UPDATE dream SET current_digest=NULL,recommended=false,published=NULL WHERE id=$1",
        &[&dream],
    )
    .await?;
    t.execute("DELETE FROM cloud_run WHERE dream=$1", &[&dream])
        .await?;
    t.execute("DELETE FROM connector_consent WHERE dream=$1", &[&dream])
        .await?;
    t.execute(
        "UPDATE activity SET stamp='-infinity' WHERE dream_id=$1",
        &[&dream],
    )
    .await?;
    Ok(json!({"withdrawn":true}))
}


/// No repository paths, private manifests or credentials in the release receipt.
pub(super) async fn published(
    t: &Transaction<'_>,
    actor: Uuid,
    dream: Uuid,
    digest: &str,
    terms: &str,
) -> Res<Value> {
    let row = t.query_one(
        "SELECT j.id,j.revision,f.hash FROM build_job j JOIN build_source f ON f.job=j.id
         JOIN edition e USING(dream_id,digest,revision)
         WHERE j.dream_id=$1 AND j.digest=$2 AND j.status='verified' AND j.published",
        &[&dream, &digest],
    ).await?;
    let receipt = json!({
        "dream":dream,"digest":digest,"terms":terms,"publisher":actor,
        "job":row.get::<_,Uuid>(0),"revision":row.get::<_,String>(1),
        "inputSha256":row.get::<_,String>(2)
    });
    t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,'releaseConfirmed',$2)",
              &[&actor,&receipt]).await?;
    Ok(receipt)
}

pub(super) const QUEUE_LIMIT: i64 = 10;

fn available<T>(result: Res<T>) -> Res<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Fault(400..=499, _)) => Ok(None),
        Err(other) => Err(other),
    }
}

/// This query checks the current user's specific verified candidate. It never
/// fetches a repository, consumes approval, edits terms or performs a release.
pub(super) async fn capabilities(
    s: &Hotel, t: &Transaction<'_>, user: Uuid, envelope: &Value, data: &Value,
) -> Res<Value> {
    let dream = id(data, "dream")?;
    let h = field(data, "digest", 64)?;
    let row = t.query_opt(
        "SELECT d.current_digest,d.source,b.id,b.revision,f.hash,e.version,
                e.revoked,e.operator_hold,e.sdk,(SELECT protocol_rules FROM hotel_instance)
         FROM dream d JOIN edition e ON e.dream_id=d.id
         JOIN build_job b ON b.dream_id=d.id AND b.digest=e.digest AND b.revision=e.revision
         JOIN build_source f ON f.job=b.id
         WHERE d.id=$1 AND d.owner_id=$2 AND e.digest=$3 AND b.status='verified'
         FOR SHARE OF d,e,b,f", &[&dream,&user,&h],
    ).await?.ok_or(Fault(403, "DENIED"))?;
    let base: Option<String> = row.get(0);
    let source: String = row.get(1);
    let enabled = !row.get::<_, bool>(6) && !row.get::<_, bool>(7);
    let protocol = available(protocol_policy::check(s, row.get(9), row.get(8)))?.is_some();
    let settings = builder::rust::policy(t, user, None).await?;
    let manifest = available(builder::verify(t, s.trusted.as_deref(), s.instance, dream, h).await)?;
    let input = if let Some(m) = &manifest {
        available(builder::rust::publication(t, dream, h, m).await)?.is_some()
    } else { false };
    let terms = available(legal::package_issue(t, None, dream, h).await)?;
    let source_policy = if source.starts_with("forgejo:") {
        if let Some(forge) = &s.forge {
            available(forge.source_allowed(t, s.instance, user, dream, h).await)?.is_some()
        } else { false }
    } else {
        available(s.sources.validate(&source))?.is_some()
    };
    let queue = available(control::allowed(t, user, None, "queue").await)?.is_some();
    let publish = available(control::allowed(t, user, None, "publish").await)?.is_some()
        && available(s.visits.require_permission(envelope, user, "studio", "studioPublish", true))?.is_some();
    let active: i64 = t.query_one(
        "SELECT count(*) FROM build_job j JOIN dream d ON d.id=j.dream_id
         WHERE d.owner_id=$1 AND j.status IN ('queued','building')", &[&user],
    ).await?.get(0);
    let current = base.as_deref() == Some(h);
    let eligible = publish && enabled && protocol && input && source_policy && terms.is_some() && !current;
    Ok(json!({
        "dream":dream,"digest":h,"base":base,"job":row.get::<_,Uuid>(2),
        "revision":row.get::<_,String>(3),"inputSha256":row.get::<_,String>(4),
        "version":row.get::<_,String>(5),"terms":terms,
        "host":{"capabilities":true,"publish":true,"compileLocal":false,"tools":false},
        "instance":settings,"authorization":{"queue":queue,"publish":publish},
        "quota":{"pending":active,"limit":QUEUE_LIMIT,"remaining":(QUEUE_LIMIT-active).max(0)},
        "candidate":{"current":current,"enabled":enabled,"protocol":protocol,"input":input,
            "signed":manifest.is_some(),"sourcePolicy":source_policy,"eligible":eligible,
            "recheckAtPublish":true}
    }))
}

/// Make a human confirmation non-transferable to a later approval, package
/// issue, source revision or job with a matching display title.
pub(super) async fn check_review(
    t: &Transaction<'_>, dream: Uuid, h: &str, terms: &str, review: &Value,
) -> Res<()> {
    let job = id(review, "job")?;
    let revision = field(review, "revision", 64)?;
    let input = field(review, "inputSha256", 64)?;
    if review["terms"] != terms || t.query_opt(
        "SELECT 1 FROM build_job b JOIN build_source f ON f.job=b.id
         WHERE b.dream_id=$1 AND b.digest=$2 AND b.id=$3 AND b.revision=$4
           AND f.hash=$5 AND b.status='verified' FOR SHARE OF b,f",
        &[&dream,&h,&job,&revision,&input],
    ).await?.is_none() {
        return Err(Fault(409,"CANDIDATE_CHANGED"));
    }
    Ok(())
}
