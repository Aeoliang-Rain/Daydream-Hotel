//! Optional ciphertext mailbox. The signed local layer chooses its route.
//! A delivery receipt means the server committed this exact opaque packet.
//! Recipient authentication, MLS replay state and decryption stay on-device.
use super::*;
use deadpool_postgres::Transaction as Tx;
use tokio_postgres::Row;

const MAX_GROUP_BYTES: i64 = 4 * 1024 * 1024;
const MAX_DELIVERIES: i64 = 4096;
const PAGE: usize = 16;

fn route(body: &Value) -> Res<&str> {
    let route = rpc_text(body, "route")?;
    if route.len() > 64
        || !route.as_bytes()[0].is_ascii_lowercase()
        || !route
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    {
        return Err(BAD_MLS);
    }
    Ok(route)
}

pub(crate) fn envelope(row: &Row) -> Value {
    json!({
        "seq": row.get::<_,i64>("seq"),
        "id": row.get::<_,Uuid>("id"),
        "groupId": row.get::<_,Uuid>("group_id"),
        "route": row.get::<_,String>("route"),
        "senderId": row.get::<_,Uuid>("sender_id"),
        "senderDevice": row.get::<_,Uuid>("sender_device"),
        "epoch": row.get::<_,i64>("epoch"),
        "transportGroup": row.get::<_,Uuid>("transport_group"),
        "ciphertextB64": STANDARD.encode(row.get::<_,&[u8]>("ciphertext")),
        "sourceId": row.get::<_,Option<Uuid>>("source_id"),
        "targetDeviceId": row.get::<_,Option<Uuid>>("target_device"),
    })
}

struct History {
    source: Row,
    target: Uuid,
    joined: i64,
    mode: String,
    kind: String,
}

// The caller already holds the original group lock. Recheck on commit as
// well as preparation, including the target device's particular enrollment.
async fn history(
    t: &Tx<'_>,
    access: &MlsAccess<'_>,
    body: &Value,
    sender_joined: i64,
    role: &str,
) -> Res<History> {
    let group = rpc_uuid(body, "groupId")?;
    let route = route(body)?;
    let target = rpc_uuid(body, "targetDeviceId")?;
    let source_id = rpc_uuid(body, "sourceId")?;
    if !matches!(role, "owner" | "admin") || target == access.device {
        return Err(DENIED_MLS);
    }
    crate::secure::authorize(t, access.uid, access.app, access.package, "e2eeRead").await?;
    let member = t
        .query_opt(
            "SELECT m.joined_epoch,m.history_mode,m.join_kind,m.traveler_id
         FROM mls_group_member m JOIN device_identity d
           ON d.id=m.device_id AND d.traveler_id=m.traveler_id
         JOIN app_member a ON a.account=m.traveler_id AND a.dream=$3
         JOIN traveler u ON u.id=m.traveler_id AND u.enabled
         JOIN grants_v2 v ON v.traveler_id=u.id AND v.dream_id=$3 AND v.cap='open'
         WHERE m.group_id=$1 AND m.device_id=$2 AND m.removed_epoch IS NULL
           AND d.state='trusted' AND m.history_mode<>'after_join'
           AND m.history_package=$4 FOR SHARE OF m,d,a,u,v",
            &[&group, &target, &access.app, &access.package],
        )
        .await?
        .ok_or(DENIED_MLS)?;
    let joined: i64 = member.get(0);
    let mode: String = member.get(1);
    let user: Uuid = member.get(3);
    crate::secure::authorize(t, user, access.app, access.package, "e2eeRead").await?;
    let source = t
        .query_opt(
            "SELECT d.* FROM mls_delivery d WHERE d.group_id=$1 AND d.route=$2 AND d.id=$3
         AND d.source_id IS NULL AND d.epoch >= $4 AND d.epoch < $5
         AND ($6 OR NOT EXISTS (SELECT 1 FROM mls_delivery n
              WHERE n.group_id=d.group_id AND n.route=d.route AND n.source_id IS NULL
                AND n.epoch < $5 AND n.seq>d.seq))
         FOR SHARE OF d",
            &[
                &group,
                &route,
                &source_id,
                &sender_joined,
                &joined,
                &(mode == "approved_history"),
            ],
        )
        .await?
        .ok_or(DENIED_MLS)?;
    Ok(History {
        source,
        target,
        joined,
        mode,
        kind: member.get(2),
    })
}

pub(super) async fn prepare_history(
    t: &Tx<'_>,
    access: &MlsAccess<'_>,
    body: &Value,
) -> Res<Value> {
    let group = rpc_uuid(body, "groupId")?;
    let (_, joined, role, _) = lock_group(t, group, access, true).await?;
    let history = history(t, access, body, joined, &role).await?;
    let source_id: Uuid = history.source.get("id");
    let previous = t.query_opt(
        "SELECT d.transport_group FROM mls_delivery d JOIN mls_group g ON g.id=d.transport_group
         WHERE d.group_id=$1 AND d.target_device=$2 AND d.target_joined_epoch=$3
           AND d.sender_device=$4 AND d.history_package=$5
           AND g.epoch=1 AND g.data_epoch=(SELECT epoch FROM hotel_instance)
           AND NOT EXISTS (SELECT FROM secure_room r WHERE r.id=g.id)
         ORDER BY d.seq DESC LIMIT 1",
        &[&group,&history.target,&history.joined,&access.device,&access.package],
    ).await?.map(|r| r.get::<_,Uuid>(0));
    if t.query_opt(
        "SELECT 1 FROM mls_delivery WHERE source_id=$1 AND target_device=$2 AND target_joined_epoch=$3",
        &[&source_id,&history.target,&history.joined],
    ).await?.is_some() {
        return Err(Fault(409,"MLS_HISTORY_ALREADY_SENT"));
    }
    crate::control::meter_records(t, access.uid, access.app, 1).await?;
    Ok(json!({
        "source": envelope(&history.source),
        "targetDeviceId": history.target,
        "historyMode": history.mode,
        "joinKind": history.kind,
        "transportGroup": previous,
    }))
}

pub(crate) struct Stored {
    pub receipt: Value,
    pub seq: i64,
    pub id: Uuid,
    pub file: Option<Uuid>,
    pub inserted: bool,
}

fn room_packet(room: Uuid, body: &Value) -> Res<()> {
    if body.as_object().ok_or(BAD_MLS)?.keys().any(|key| {
        !matches!(
            key.as_str(),
            "id" | "groupId" | "transportGroup" | "route" | "epoch" | "ciphertextB64" | "fileId"
        )
    }) || rpc_uuid(body, "groupId")? != room
        || rpc_uuid(body, "transportGroup")? != room
        || route(body)? != "room"
    {
        return Err(BAD_MLS);
    }
    Ok(())
}

/// Only the authorized room dispatcher can attach an opaque staged file.
/// Room messages have no secondary transport or history route.
pub(crate) async fn post_room(t: &Tx<'_>, access: &MlsAccess<'_>, body: &Value) -> Res<Stored> {
    room_packet(access.room.ok_or(DENIED_MLS)?, body)?;
    if !access.send || !access.open {
        return Err(DENIED_MLS);
    }
    post(t, access, body).await
}

// A previously committed, byte-identical message can be acknowledged after
// a later membership change. The room dispatcher must still check that the
// original enrollment and ledger reference are live before returning it.
fn prior_sequence(current: i64, epoch: i64, prior: Option<(i64, bool)>) -> Res<Option<i64>> {
    match prior {
        Some((seq, true)) if epoch <= current => Ok(Some(seq)),
        Some(_) => Err(Fault(409, "MLS_DELIVERY_CONFLICT")),
        None if epoch != current => Err(Fault(409, "MLS_GROUP_CHANGED")),
        None => Ok(None),
    }
}

pub(super) async fn post(t: &Tx<'_>, access: &MlsAccess<'_>, body: &Value) -> Res<Stored> {
    let group = rpc_uuid(body, "groupId")?;
    let route = route(body)?;
    let id = rpc_uuid(body, "id")?;
    let transport = rpc_uuid(body, "transportGroup")?;
    let epoch = rpc_epoch(body, "epoch")?;
    let ciphertext = checked_b64(rpc_text(body, "ciphertextB64")?, 32, 65536)?;
    let file = match body.get("fileId") {
        None => None,
        Some(_) if access.room == Some(group) => Some(rpc_uuid(body, "fileId")?),
        Some(_) => return Err(BAD_MLS),
    };
    let (mut current, joined, role, _) = lock_group(t, group, access, true).await?;
    let (source, target, target_joined, package) = if body.get("sourceId").is_some() {
        if group == transport {
            return Err(DENIED_MLS);
        }
        let recipient = history(t, access, body, joined, &role).await?;
        // The only allowed re-delivery transport is a two-device MLS group
        // created for this sender and target. Never disclose to the full group.
        let (version, _, sender_role, _) = lock_group(t, transport, access, true).await?;
        if version != 1
            || sender_role != "owner"
            || t.query_opt(
                "SELECT 1 FROM mls_group_member WHERE group_id=$1 AND device_id=$2
             AND removed_epoch IS NULL AND joined_epoch=1 AND history_mode='after_join'
             AND (SELECT count(*) FROM mls_group_member WHERE group_id=$1)=2 FOR SHARE",
                &[&transport, &recipient.target],
            )
            .await?
            .is_none()
        {
            return Err(DENIED_MLS);
        }
        current = version;
        (
            Some(recipient.source.get::<_, Uuid>("id")),
            Some(recipient.target),
            Some(recipient.joined),
            Some(access.package),
        )
    } else {
        if group != transport || body.get("targetDeviceId").is_some() {
            return Err(BAD_MLS);
        }
        (None, None, None, None)
    };
    // The MLS library authenticates these business coordinates with the
    // application message. The delivery service validates only the wire header.
    let coordinates = match file {
        Some(file) => json!([
            "daydream.delivery/1",
            group,
            route,
            id,
            source,
            target,
            file
        ]),
        None => json!(["daydream.delivery/1", group, route, id, source, target]),
    };
    let aad = serde_json::to_vec(&coordinates).map_err(|_| BAD_MLS)?;
    validate_private_message(&ciphertext, transport, epoch, 1, Some(&aad))?;
    let stored = |seq: i64, inserted| Stored {
        receipt: json!({"stored":true,"groupId":group,"route":route,"id":id,
            "epoch":epoch,"seq":seq,"transportGroup":transport}),
        id,
        seq,
        file,
        inserted,
    };
    let prior = t.query_opt(
        "SELECT seq, sender_device=$2 AND sender_id=$3 AND group_id=$4 AND route=$5
                AND transport_group=$6 AND epoch=$7 AND ciphertext=$8
                AND source_id IS NOT DISTINCT FROM $9 AND target_device IS NOT DISTINCT FROM $10
                AND target_joined_epoch IS NOT DISTINCT FROM $11 AND history_package IS NOT DISTINCT FROM $12
         FROM mls_delivery WHERE id=$1",
        &[&id,&access.device,&access.uid,&group,&route,&transport,&epoch,&ciphertext,
          &source,&target,&target_joined,&package],
    ).await?.map(|row| (row.get(0), row.get(1)));
    if let Some(seq) = prior_sequence(current, epoch, prior)? {
        return Ok(stored(seq, false));
    }
    if !group_revoked_devices(t, transport).await?.is_empty() {
        return Err(Fault(409, "MLS_MEMBER_REVOKED"));
    }
    crate::control::meter_records(t, access.uid, access.app, 1).await?;
    let limits = crate::control::limits(t, access.uid, access.app, true).await?;
    let bytes = i32::try_from(ciphertext.len()).map_err(|_| BAD_MLS)?;
    if bytes > limits.record {
        return Err(Fault(413, "RECORD_TOO_LARGE"));
    }
    if limits.remaining.is_some_and(|n| n < i64::from(bytes)) {
        return Err(Fault(409, "QUOTA_EXCEEDED"));
    }
    let used = t
        .query_one(
            "SELECT COUNT(*),COALESCE(SUM(octet_length(ciphertext)),0)
         FROM mls_delivery WHERE group_id=$1",
            &[&group],
        )
        .await?;
    if used.get::<_, i64>(0) >= MAX_DELIVERIES
        || used.get::<_, i64>(1) + i64::from(bytes) > MAX_GROUP_BYTES
    {
        return Err(Fault(409, "MLS_DELIVERY_LIMIT"));
    }
    let row = t
        .query_opt(
            "INSERT INTO mls_delivery(id,group_id,route,sender_id,sender_device,epoch,
            transport_group,ciphertext,source_id,target_device,target_joined_epoch,history_package)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         ON CONFLICT DO NOTHING RETURNING seq",
            &[
                &id,
                &group,
                &route,
                &access.uid,
                &access.device,
                &epoch,
                &transport,
                &ciphertext,
                &source,
                &target,
                &target_joined,
                &package,
            ],
        )
        .await?
        .ok_or(Fault(409, "MLS_DELIVERY_CONFLICT"))?;
    let seq = row.get(0);
    valid_epoch(seq)?;
    Ok(stored(seq, true))
}

pub(super) async fn fetch(t: &Tx<'_>, access: &MlsAccess<'_>, body: &Value) -> Res<Value> {
    let group = rpc_uuid(body, "groupId")?;
    let route = route(body)?;
    let after = if body.get("after").is_some() {
        rpc_epoch(body, "after")?
    } else {
        0
    };
    let (_, joined, _, _) = lock_group(t, group, access, true).await?;
    crate::secure::authorize(t, access.uid, access.app, access.package, "e2eeRead").await?;
    let rows = t
        .query(
            "SELECT d.* FROM mls_delivery d
         JOIN mls_group_member me ON me.group_id=d.group_id AND me.device_id=$4
         WHERE d.group_id=$1 AND d.route=$2 AND d.seq>$3 AND (
           (d.source_id IS NULL AND d.epoch >= $5) OR
           (d.target_device=$4 AND d.target_joined_epoch=$5 AND d.history_package=$6
            AND me.history_mode<>'after_join' AND me.history_package=$6
            AND EXISTS(SELECT 1 FROM mls_group_member pair
                       JOIN mls_group g ON g.id=pair.group_id
                       WHERE pair.group_id=d.transport_group AND pair.device_id=$4
                         AND pair.removed_epoch IS NULL AND g.dream_id=$7
                         AND g.data_epoch=(SELECT epoch FROM hotel_instance)
                         AND NOT EXISTS (SELECT FROM secure_room r WHERE r.id=g.id))))
         ORDER BY d.seq LIMIT 17",
            &[
                &group,
                &route,
                &after,
                &access.device,
                &joined,
                &access.package,
                &access.app,
            ],
        )
        .await?;
    let messages: Vec<_> = rows.iter().take(PAGE).map(envelope).collect();
    crate::control::meter_records(t, access.uid, access.app, messages.len().max(1) as i32).await?;
    Ok(json!({"messages":messages,"hasMore":rows.len()>PAGE}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_delivery_can_only_acknowledge_a_committed_old_epoch() {
        assert_eq!(prior_sequence(3, 3, None).unwrap(), None);
        assert_eq!(prior_sequence(3, 3, Some((42, true))).unwrap(), Some(42));
        assert_eq!(prior_sequence(4, 3, Some((42, true))).unwrap(), Some(42));
        assert!(matches!(
            prior_sequence(4, 3, None),
            Err(Fault(409, "MLS_GROUP_CHANGED"))
        ));
        assert!(matches!(
            prior_sequence(4, 3, Some((42, false))),
            Err(Fault(409, "MLS_DELIVERY_CONFLICT"))
        ));
        assert!(prior_sequence(3, 4, Some((42, true))).is_err());
    }

    #[test]
    fn room_delivery_has_one_route_and_no_history_or_secondary_recipient() {
        let room = Uuid::new_v4();
        let mut body = json!({"id":Uuid::new_v4(),"groupId":room,"transportGroup":room,
             "route":"room","epoch":1,"ciphertextB64":"opaque"});
        assert!(room_packet(room, &body).is_ok());
        body["fileId"] = json!(Uuid::new_v4());
        assert!(room_packet(room, &body).is_ok());
        for key in [
            "groupId",
            "transportGroup",
            "sourceId",
            "targetDeviceId",
            "other",
        ] {
            let mut alt = body.clone();
            alt[key] = json!(Uuid::new_v4());
            assert!(room_packet(room, &alt).is_err());
        }
        body["route"] = json!("mail");
        assert!(room_packet(room, &body).is_err());
        assert_eq!(route(&body).unwrap(), "mail");
    }
}
