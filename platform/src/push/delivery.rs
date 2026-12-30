use super::*;
use std::sync::OnceLock;
use tokio::sync::watch;

static USER_WAITERS: OnceLock<Mutex<HashMap<Uuid, watch::Sender<u64>>>> = OnceLock::new();

pub(crate) fn subscribe(uid: Uuid) -> watch::Receiver<u64> {
    let mut map = USER_WAITERS.get_or_init(Mutex::default).lock().unwrap();
    if map.len() > 4096 {
        map.retain(|_, tx| tx.receiver_count() > 0);
    }
    map.entry(uid)
        .or_insert_with(|| watch::channel(0u64).0)
        .subscribe()
}

pub(crate) fn wake_user(uid: Uuid) {
    if let Some(m) = USER_WAITERS.get()
        && let Ok(mut map) = m.lock()
    {
        if let Some(tx) = map.get(&uid) {
            tx.send_modify(|n| *n = n.wrapping_add(1));
            if tx.receiver_count() == 0 {
                map.remove(&uid);
            }
        }
    }
}

pub(crate) fn wake_all() {
    if let Some(m) = USER_WAITERS.get()
        && let Ok(mut map) = m.lock()
    {
        for tx in map.values() {
            tx.send_modify(|n| *n = n.wrapping_add(1));
        }
        map.retain(|_, tx| tx.receiver_count() > 0);
    }
}

// Repeated request IDs consume at most one reservation per origin. A recipient
// is always looked up using the application's own pseudonymous member id.
pub(super) async fn admit(
    t: &Transaction<'_>,
    sender: Uuid,
    app: Uuid,
    spec: &Category,
    d: &Value,
    wake_targets: &mut Vec<Uuid>,
) -> Res<Value> {
    let request = id(d, "request")?;
    let kind = d["kind"].as_str().ok_or(BAD)?;
    let digest = d["digest"].as_str().ok_or(BAD)?;
    let epoch = d["epoch"].as_i64().ok_or(BAD)?;
    let relay = kind == "remote";
    let target = if relay { Some(id(d, "member")?) } else { None };
    let at = match kind {
        "scheduled" => d["at"]
            .as_u64()
            .filter(|n| *n > now() && *n <= now() + 365 * 86400 + 10)
            .ok_or(BAD)? as i64,
        _ => now() as i64,
    };
    // The authenticated actor row is already locked by the hotel. Count both
    // new reservations and every rolling delivery window containing this one.
    // A canceled or rejected OS request still consumes its reservation.
    let quota=t.query_opt("WITH nearby AS (
      SELECT delivery FROM push_meter WHERE sender=$1 AND dream=$2 AND category=$3
      AND delivery>to_timestamp($4::bigint)-interval '1 hour' AND delivery<to_timestamp($4::bigint)+interval '1 hour'
      UNION ALL SELECT to_timestamp($4::bigint))
    SELECT coalesce(frequency,6),
      (SELECT count(*) FROM push_meter WHERE sender=$1 AND dream=$2 AND category=$3 AND stamp>now()-interval '1 hour'),
      (SELECT max(used) FROM (SELECT count(*) OVER (ORDER BY delivery RANGE BETWEEN interval '59 minutes 59.999999 seconds' PRECEDING AND CURRENT ROW) AS used FROM nearby) windows)
    FROM (SELECT 1) required LEFT JOIN push_setting
      ON actor=$1 AND dream=$2 AND category=$3
    WHERE actor IS NULL OR (NOT muted
      AND NOT push_quiet(quiet_from,quiet_to,utc_offset,to_timestamp($4::bigint)))",
      &[&sender,&app,&spec.id,&at]).await?.ok_or(Fault(403,"QUIET_HOURS"))?;
    let limit = i64::from(quota.get::<_, i32>(0));
    if quota.get::<_, i64>(1) >= limit || quota.get::<_, i64>(2) > limit {
        return Err(Fault(429, "NOTIFICATION_LIMIT"));
    }
    if t.execute("INSERT INTO push_meter(sender,dream,category,request,delivery) VALUES($1,$2,$3,$4,to_timestamp($5::bigint)) ON CONFLICT DO NOTHING",&[&sender,&app,&spec.id,&request,&at]).await?==0{
        return Err(Fault(409,"DUPLICATE_NOTIFICATION"))
    }
    if relay {
        let rows = t.query("INSERT INTO push_notice(dream,digest,epoch,actor,sender,category,request)
 SELECT $1,$2,$3,a.account,$4,$5,$6 FROM app_member a JOIN app_member s ON s.dream=a.dream AND s.account=$4
 JOIN push_setting p ON p.dream=a.dream AND p.actor=a.account AND p.category=$5 AND p.digest=$2
 WHERE a.dream=$1 AND a.member=$7 AND (s.member=ANY(p.senders) OR a.account=$4)
 AND 'remote'=ANY(p.kinds) AND NOT p.muted AND NOT push_quiet(p.quiet_from,p.quiet_to,p.utc_offset)
 AND (SELECT count(*) FROM push_notice n WHERE n.actor=a.account AND n.dream=$1 AND n.category=$5 AND n.created>now()-interval '1 hour')<p.frequency
 ON CONFLICT DO NOTHING RETURNING actor",&[&app,&digest,&epoch,&sender,&spec.id,&request,&target]).await?;
        for row in rows {
            wake_targets.push(row.get(0));
        }
        // Deliberately reveal neither membership nor the other person's settings.
        return Ok(json!({"accepted":true}));
    }
    Ok(json!({"authorized":true,"request":request,"category":spec}))
}

// Enter only from the validated encrypted room mutations. No message body,
// key, title, sender label, filename or user-controlled URL is included.
pub(crate) async fn secure(
    t: &Transaction<'_>,
    sender: Uuid,
    app: Uuid,
    room: Uuid,
    request: Uuid,
    message: Option<i64>,
    invitee: Option<Uuid>,
) -> Res<Vec<Uuid>> {
    let rows = t.query("INSERT INTO push_notice(dream,digest,epoch,actor,sender,category,request,room,message)
 SELECT $1,p.digest,h.epoch,m.account,$2,'secure',$3,$4,$5 FROM secure_member m
 JOIN push_setting p ON p.dream=$1 AND p.actor=m.account AND p.category='secure'
 CROSS JOIN hotel_instance h WHERE m.room=$4 AND m.account<>$2
 AND EXISTS(SELECT 1 FROM secure_room r WHERE r.id=m.room AND r.dream=$1 AND r.data_epoch=h.epoch)
 AND (($5::bigint IS NOT NULL AND EXISTS(SELECT 1 FROM secure_live_reader live
        WHERE live.room=m.room AND live.n=$5 AND live.account=m.account))
      OR ($5 IS NULL AND NOT m.admitted AND m.account=$6))
 AND 'remote'=ANY(p.kinds) AND NOT p.muted AND NOT push_quiet(p.quiet_from,p.quiet_to,p.utc_offset)
 AND (SELECT count(*) FROM push_notice n WHERE n.actor=m.account AND n.dream=$1 AND n.category='secure' AND n.created>now()-interval '1 hour')<p.frequency
 ON CONFLICT DO NOTHING RETURNING actor",&[&app,&sender,&request,&room,&message,&invitee]).await?;
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}
async fn permits(t: &Transaction<'_>, user: Uuid, app: Uuid, cap: &str) -> Res<bool> {
    match control::allowed(t, user, Some(app), cap).await {
        Ok(()) => Ok(true),
        Err(Fault(403, _)) => Ok(false),
        Err(e) => Err(e),
    }
}

// IDs only until an explicit click is authorized. A changed epoch, package,
// group membership or deleted message invalidates even a previous delivery.
pub(super) async fn pending(
    t: &Transaction<'_>,
    uid: Uuid,
    visit: Uuid,
    click: Option<Uuid>,
    external: bool,
) -> Res<Vec<Value>> {
    let rows=t.query("SELECT n.id,n.dream,n.category,n.digest,n.sender,n.epoch
 FROM push_notice n
 JOIN push_setting p ON p.actor=n.actor AND p.dream=n.dream AND p.category=n.category AND p.digest=n.digest
 JOIN dream d ON d.id=n.dream AND d.current_digest=n.digest
 JOIN edition e ON e.dream_id=n.dream AND e.digest=n.digest AND NOT e.revoked AND (e.until_time IS NULL OR e.until_time>clock_timestamp())
 JOIN traveler u ON u.id=n.actor AND u.enabled JOIN traveler s ON s.id=n.sender AND s.enabled
 JOIN grants_v2 g ON g.dream_id=n.dream AND g.traveler_id=n.actor AND g.cap='open'
 JOIN grants_v2 sender_grant ON sender_grant.dream_id=n.dream AND sender_grant.traveler_id=n.sender AND sender_grant.cap='open'
 LEFT JOIN push_receipt r ON r.notice=n.id AND r.visit=$2
 WHERE n.actor=$1 AND NOT n.acknowledged AND n.expires>clock_timestamp() AND n.epoch=(SELECT epoch FROM hotel_instance)
 AND (CASE WHEN $3::uuid IS NOT NULL THEN n.id=$3 WHEN $4 THEN r.notice IS NULL OR (NOT r.delivered AND r.attempts<4 AND r.retry<=clock_timestamp()) ELSE NOT coalesce(r.delivered,false) END)
 AND 'remote'=ANY(p.kinds) AND NOT p.muted AND NOT push_quiet(p.quiet_from,p.quiet_to,p.utc_offset)
 AND EXISTS(SELECT 1 FROM build_job b WHERE b.dream_id=n.dream AND b.digest=n.digest AND b.revision=e.revision AND b.status='verified' AND b.published)
 AND ((n.room IS NULL AND (n.actor=n.sender OR EXISTS(SELECT 1 FROM app_member a WHERE a.dream=n.dream AND a.account=n.sender AND a.member=ANY(p.senders))))
 OR (n.room IS NOT NULL AND EXISTS(SELECT 1 FROM secure_room room
    JOIN secure_member m ON m.room=room.id AND m.account=n.actor
    WHERE room.id=n.room AND room.dream=n.dream AND room.data_epoch=n.epoch
      AND ((NOT m.admitted AND n.message IS NULL) OR EXISTS(
        SELECT 1 FROM secure_live_reader live JOIN secure_message sm ON sm.n=live.n
        WHERE live.room=n.room AND live.n=n.message AND live.account=n.actor AND sm.message_id=n.request)))))
 ORDER BY n.created DESC,n.id LIMIT 64",&[&uid,&visit,&click,&external]).await?;
    let mut out = vec![];
    let mut checks = std::collections::BTreeMap::new();
    for r in rows {
        let app: Uuid = r.get(1);
        let sender: Uuid = r.get(4);
        let category: &str = r.get(2);
        let mut ok = true;
        // The recipient opted into this notification category above.
        // No message content is included or decrypted on this path.
        for (u, c) in [
            (uid, "open"),
            (uid, "notifyRemote"),
            (sender, "open"),
            (
                sender,
                if category == "secure" {
                    "e2eeSend"
                } else {
                    "notifyRemote"
                },
            ),
        ] {
            let valid = if let Some(v) = checks.get(&(u, app, c)) {
                *v
            } else {
                let result = permits(t, u, app, c).await?;
                checks.insert((u, app, c), result);
                result
            };
            if !valid {
                ok = false;
                break;
            }
        }
        if ok {
            out.push(json!({"id":r.get::<_,Uuid>(0),"dream":app,"category":category,"digest":r.get::<_,&str>(3),"epoch":r.get::<_,i64>(5)}));
            if out.len() >= 16 || external {
                break;
            }
        }
    }
    Ok(out)
}

pub(crate) async fn inbox(t: &Transaction<'_>, uid: Uuid, visit: Uuid, d: &Value) -> Res<Value> {
    let binding=t.query_opt("SELECT b.channel FROM push_binding b JOIN push_channel c USING(channel) WHERE b.actor=$1 AND b.visit=$2 AND b.expires>clock_timestamp() AND c.enabled FOR SHARE OF b,c",&[&uid,&visit]).await?.ok_or(DENY)?;
    let op = d["op"].as_str().ok_or(BAD)?;
    if op == "wake" && binding.get::<_, &str>(0) != "hotel" {
        return Err(DENY);
    }
    let click = match op {
        "click" | "ack" => Some(id(d, "id")?),
        "wake" | "pull" => None,
        _ => return Err(BAD),
    };
    let items = pending(t, uid, visit, click, false).await?;
    if op == "wake" {
        return Ok(json!({"pending":!items.is_empty()}));
    }
    if let Some(n) = click {
        let item = items.first().ok_or(DENY)?;
        if t.query_opt(
            "SELECT 1 FROM push_receipt WHERE notice=$1 AND visit=$2 AND delivered",
            &[&n, &visit],
        )
        .await?
        .is_none()
        {
            return Err(DENY);
        }
        if op == "ack" {
            t.execute(
                "UPDATE push_notice SET acknowledged=true WHERE actor=$1 AND id=$2",
                &[&uid, &n],
            )
            .await?;
            return Ok(json!({"read":true}));
        }
        return Ok(item.clone());
    }
    let mut delivered = Vec::with_capacity(items.len());
    for item in items {
        let accepted = t
            .execute(
                "INSERT INTO push_receipt(visit,notice,delivered,retry) VALUES($1,$2,true,NULL)
             ON CONFLICT(visit,notice) DO UPDATE SET delivered=true,retry=NULL
             WHERE NOT push_receipt.delivered",
                &[&visit, &id(&item, "id")?],
            )
            .await?;
        if accepted == 1 {
            delivered.push(item);
        }
    }
    Ok(json!({"items":delivered}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn watch_wake_never_loses_notification_between_subscribe_and_await() {
        let uid = Uuid::new_v4();
        let mut rx = subscribe(uid);
        let second = subscribe(uid);
        let other_uid = Uuid::new_v4();
        let other = subscribe(other_uid);
        assert_eq!((*rx.borrow(), *second.borrow(), *other.borrow()), (0, 0, 0));
        // Fire wake_user BEFORE rx.changed() is ever polled (would lose wakeup with Notify).
        wake_user(uid);
        assert_eq!((*rx.borrow(), *second.borrow(), *other.borrow()), (1, 1, 0));
        assert!(!other.has_changed().unwrap());
        tokio::time::timeout(Duration::from_millis(200), rx.changed())
            .await
            .expect("wake_user before await must not time out")
            .expect("watch sender alive");

        // Fire wake_all before polling as well.
        wake_all();
        assert_eq!((*rx.borrow(), *second.borrow(), *other.borrow()), (2, 2, 1));
        tokio::time::timeout(Duration::from_millis(200), rx.changed())
            .await
            .expect("wake_all before await must not time out")
            .expect("watch sender alive");

        drop((second, other));
        wake_user(other_uid);
        drop(rx);
        wake_user(uid);
        let pruned = USER_WAITERS
            .get()
            .and_then(|m| m.lock().ok())
            .is_some_and(|map| !map.contains_key(&uid));
        assert!(pruned, "entry with 0 receivers should be pruned on wake");
    }
}
