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
         &[&user, &dream, &LIBRARY_MANIFEST],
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
    // A legacy book list is application content, not a publishing permission.
    if let Some(m) = manifest.as_object_mut() {
        m.remove("books");
    }
    Ok(json!({"revision":revision,"digest":h,"manifest":manifest}))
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
