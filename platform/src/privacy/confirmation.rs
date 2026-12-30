//! Mandatory decisions use the isolated identity gateway. Business requests
//! supply a proposal only. The hotel derives and binds every displayed field.
use super::*;

async fn active<'a>(
    t: &Transaction<'_>,
    instance: Uuid,
    uid: Uuid,
    product: &str,
    auth: &'a Value,
) -> Res<Session<'a>> {
    if auth["data"].get("pairedReader").is_some() || auth["ordinaryRestore"] == true {
        return Err(DENIED);
    }
    let sess = session_for_product(t, instance, product, auth).await?;
    t.query_opt(
        "SELECT 1 FROM cloud_login
         WHERE operation=$1 AND actor=$2 AND bound=$3 AND expires>clock_timestamp()
           AND NOT ended FOR SHARE",
        &[&sess.operation, &uid, &fingerprint(&auth["privacySession"])],
    )
    .await?
    .ok_or(SESSION)?;
    Ok(sess)
}

pub(crate) async fn operation<'a>(
    t: &Transaction<'_>,
    instance: Uuid,
    uid: Uuid,
    product: &str,
    auth: &'a Value,
) -> Res<&'a str> {
    Ok(active(t, instance, uid, product, auth).await?.operation)
}

pub(crate) async fn propose(
    t: &Transaction<'_>,
    identity: (Uuid, Uuid, &str),
    auth: &Value,
    kind: &str,
    target: Uuid,
    detail: Value,
) -> Res<Value> {
    let (instance, uid, product) = identity;
    let sess = active(t, instance, uid, product, auth).await?;
    if target.is_nil() || !matches!((product, kind),
        ("traveler", "payment" | "outboundSend" | "device") | ("admin", "recovery"))
    {
        return Err(DENIED);
    }
    let display = json!({
        "confirmation":kind, "request":target, "product":product, "client":sess.client,
        "instance":instance, "actor":uid, "detail":detail,
    });
    let binding = fingerprint(&display);
    t.execute("DELETE FROM cloud_manage_prompt WHERE expires<=clock_timestamp()", &[]).await?;
    let count: i64 = t.query_one(
        "SELECT count(*) FROM cloud_manage_prompt
         WHERE actor=$1 AND operation=$2 AND action_taken IS NULL",
        &[&uid, &sess.operation],
    ).await?.get(0);
    if count >= 8 {
        return Err(Fault(429, "PRIVACY_LIMIT"));
    }
    let row = t.query_one(
        "INSERT INTO cloud_manage_prompt
         (actor, operation, product, mode, transport, focus, target_object, display,
          login_revision, expires, confirmation_binding)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,
                LEAST(to_timestamp($10::bigint::double precision), clock_timestamp()+interval '90 seconds'),$11)
         RETURNING id, extract(epoch from expires)::bigint",
        &[&uid, &sess.operation, &product, &sess.mode, &sess.transport, &kind, &target,
          &display, &sess.revision, &sess.expires, &binding],
    ).await?;
    let id: Uuid = row.get(0);
    let expires: i64 = row.get(1);
    Ok(json!({
        "state":"pending", "id":id, "promptId":id, "expires":expires, "mode":sess.mode,
        "transport":sess.transport, "url":format!("{}/_ddh/manage/{id}", sess.origin),
        "fallbackPollSupported":true,
    }))
}

pub(super) async fn apply(
    t: &Transaction<'_>,
    actor: Uuid,
    prompt: Uuid,
    display: &Value,
    payload: &Value,
) -> Res<Value> {
    if payload.get("scope").is_some() || payload.get("object").is_some() {
        return Err(DENIED);
    }
    let kind = text(display, "confirmation")?;
    let request = id(display, "request")?;
    let taken = match text(payload, "op")? {
        "cancel" => json!({"cancelled":true}),
        "confirm_once" => json!({"confirmed":kind,"request":request}),
        _ => return Err(DENIED),
    };
    // Do not keep the proposed payload or a recovery reason in the prompt
    // after a decision. Only the short-lived binding is needed for consumption.
    let n = t.execute(
        "UPDATE cloud_manage_prompt SET action_taken=$2,display='{}'::jsonb
         WHERE id=$1 AND actor=$3 AND focus=$4 AND target_object=$5
           AND confirmation_binding=$6 AND action_taken IS NULL AND expires>clock_timestamp()",
        &[&prompt, &taken, &actor, &kind, &request, &fingerprint(display)],
    ).await?;
    if n != 1 {
        return Err(EXPIRED);
    }
    if matches!(kind, "payment" | "outboundSend") && taken["cancelled"] == true {
        t.execute("DELETE FROM connector_consent WHERE prompt=$1 AND actor=$2", &[&prompt,&actor]).await?;
    }
    let event = json!({"kind":kind,"request":request,"approved":taken["confirmed"] == kind});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'personalConfirmation',$2)",
        &[&actor, &event],
    ).await?;
    Ok(json!({"saved":true,"result":taken}))
}

pub(crate) async fn consume(
    t: &Transaction<'_>,
    identity: (Uuid, Uuid, &str),
    auth: &Value,
    kind: &str,
    target: Uuid,
    detail: Value,
) -> Res<Uuid> {
    let (instance, uid, product) = identity;
    let sess = active(t, instance, uid, product, auth).await?;
    let binding = fingerprint(&json!({
        "confirmation":kind, "request":target, "product":product, "client":sess.client,
        "instance":instance, "actor":uid, "detail":detail,
    }));
    let row = t.query_opt(
        "DELETE FROM cloud_manage_prompt WHERE id=(
           SELECT id FROM cloud_manage_prompt WHERE actor=$1 AND operation=$2 AND product=$3
             AND focus=$4 AND target_object=$5 AND confirmation_binding=$6
             AND login_revision=$7 AND action_taken->>'confirmed'=$4 AND expires>clock_timestamp()
           ORDER BY created_at DESC LIMIT 1 FOR UPDATE)
         RETURNING id",
        &[&uid, &sess.operation, &product, &kind, &target, &binding, &sess.revision],
    ).await?;
    let error = match kind {
        "payment" => "PAYMENT_CONFIRMATION_REQUIRED",
        "outboundSend" => "OUTBOUND_CONFIRMATION_REQUIRED",
        _ => "DEVICE_CONFIRMATION_REQUIRED",
    };
    Ok(row.ok_or(Fault(403, error))?.get(0))
}
