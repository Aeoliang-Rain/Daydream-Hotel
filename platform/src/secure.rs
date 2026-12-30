//! Business rooms are an authorization layer over the MLS delivery service.
//! A short-lived grant and a device's enrollment in the current room are
//! separate requirements. No plaintext or file descriptor reaches this layer.
use super::*;
use crate::hotel::id;
use base64::engine::general_purpose::STANDARD;
use daydream_device::{Consent, Device};
use deadpool_postgres::Transaction;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use tokio_postgres::Row;
use uuid::Uuid;

const BAD: Fault = Fault(400, "INVALID_SEALED_REQUEST");
const DENIED: Fault = Fault(403, "ROOM_ACCESS_DENIED");
const TRUST: Fault = Fault(403, "DEVICE_NOT_AUTHORIZED");
const INTEGRITY: Fault = Fault(400, "INVALID_ENCRYPTED_PACKET");
const CHANGED: Fault = Fault(409, "ROSTER_CHANGED");
const STALE: Fault = Fault(403, "CONSENT_EXPIRED");
const EMPTY: Fault = Fault(409, "RECIPIENT_NOT_READY");
const ROSTER_LIMIT: Fault = Fault(409, "ROSTER_LIMIT");
const NO_MANAGER: Fault = Fault(409, "ROOM_MANAGER_UNAVAILABLE");
const MAX_ROOM_DEVICES: i64 = 128;

fn needs_enrollment(count: i64, registered: bool) -> Res<bool> {
    if !registered && count >= MAX_ROOM_DEVICES {
        return Err(ROSTER_LIMIT);
    }
    Ok(!registered)
}

pub async fn forget(t: &Transaction<'_>, user: Uuid, app: Uuid) -> Res<()> {
    t.execute(
        "DELETE FROM secure_consent c USING secure_room r,device_identity d
     WHERE c.room=r.id AND c.device=d.id AND d.traveler_id=$1 AND r.dream=$2",
        &[&user, &app],
    )
    .await?;
    Ok(())
}

fn text<'a>(v: &'a Value, key: &str) -> Res<&'a str> {
    v[key]
        .as_str()
        .filter(|x| !x.is_empty() && x.len() <= 256 && !x.chars().any(char::is_control))
        .ok_or(BAD)
}
fn wire<T: DeserializeOwned + serde::Serialize>(v: &Value) -> Res<T> {
    // Refuse additional fields even on types with flattened properties.
    let obj: T = serde_json::from_value(v.clone()).map_err(|_| INTEGRITY)?;
    if json!(&obj) != *v {
        return Err(INTEGRITY);
    }
    Ok(obj)
}
pub(super) fn public(instance: Uuid, row: &Row) -> Device {
    Device {
        instance_id: instance.to_string(),
        user_id: row.get::<_, Uuid>("traveler_id").to_string(),
        device_id: row.get::<_, Uuid>("id").to_string(),
        identity_sign_pub_key_base64: STANDARD.encode(row.get::<_, Vec<u8>>("signing")),
        identity_dh_pub_key_base64: STANDARD.encode(row.get::<_, Vec<u8>>("exchange")),
        revoked_at: None,
    }
}
struct Actor<'a> {
    disk: &'a volume::Volume,
    app: Uuid,
    user: Uuid,
    generation: i64,
    package: &'a str,
    source: &'a str,
    policy: i64,
    instance: Uuid,
    device: Uuid,
    identity: Device,
}
pub(crate) async fn authorize(
    t: &Transaction<'_>,
    user: Uuid,
    app: Uuid,
    package: &str,
    cap: &str,
) -> Res<()> {
    control::allowed(t, user, Some(app), cap).await?;
    if cap == "e2eeRead"
        && t.query_opt(
            "SELECT 1 FROM secure_reader WHERE dream=$1 AND package=$2 FOR SHARE",
            &[&app, &package],
        )
        .await?
        .is_none()
    {
        return Err(Fault(403, "READER_NOT_APPROVED"));
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    t: &Transaction<'_>,
    (instance, disk): (Uuid, &volume::Volume),
    (user, app, package, generation): (Uuid, Uuid, &str, i64),
    v: &Value,
    (manifest, source): (&Value, &str),
    stage: &mut files::FileStage,
    fetch_plan: &mut Option<files::FetchPlan>,
    export_audit: &mut Option<Value>,
    wake_users: &mut Vec<Uuid>,
) -> Res<Value> {
    let action = text(v, "action")?;
    let protocol = PROTOCOL;
    let layer = &manifest["layers"][source];
    {
        let flags = layer["secure"].as_array().ok_or(DENIED)?;
        if layer["role"] != "local" || flags.is_empty() {
            return Err(DENIED);
        }
        let permits = |name: &str| flags.iter().any(|f| f == name);
        let role = match action {
            "create" | "member" => "send",
            "close" => "",
            "leave" => return Err(DENIED),
            _ => match v["permission"].as_str() {
                Some("e2eeRead") => "read",
                Some("e2eeSend") => "send",
                _ => return Err(DENIED),
            },
        };
        if (!role.is_empty() && !permits(role))
            || (matches!(action, "member" | "invite" | "remove") && !permits("members"))
            || ((action.starts_with("file") || v["delivery"].get("fileId").is_some())
                && !permits("media"))
        {
            return Err(DENIED);
        }
    }
    if t.query_opt(
        "SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='open' FOR SHARE",
        &[&user, &app],
    )
    .await?
    .is_none()
    {
        return Err(DENIED);
    }
    let device = id(v, "device")?;
    let row=t.query_opt("SELECT id,traveler_id,signing,exchange FROM device_identity WHERE id=$1 AND traveler_id=$2 AND state='trusted' FOR SHARE",&[&device,&user]).await?.ok_or(TRUST)?;
    let policy = t
        .query_one("SELECT policy_revision FROM hotel_instance FOR SHARE", &[])
        .await?
        .get(0);
    let a = Actor {
        disk,
        instance,
        app,
        user,
        generation,
        package,
        source,
        policy,
        device,
        identity: public(instance, &row),
    };
    if action == "member" {
        control::allowed(t, user, Some(app), "e2eeSend").await?;
        let member: Uuid = t
            .query_opt(
                "SELECT member FROM app_member WHERE dream=$1 AND account=$2",
                &[&app, &user],
            )
            .await?
            .ok_or(DENIED)?
            .get(0);
        return Ok(json!({"member":member}));
    }
    if action == "create" {
        control::allowed(t, user, Some(app), "e2eeSend").await?;
        let n: i64 = t
            .query_one(
                "SELECT count(*) FROM secure_room WHERE owner=$1 AND dream=$2 AND data_epoch=$3",
                &[&user, &app, &generation],
            )
            .await?
            .get(0);
        if n >= 128 {
            return Err(Fault(409, "ROOM_LIMIT"));
        }
        let room: Uuid = t
            .query_one(
                "INSERT INTO secure_room(owner,dream,protocol,data_epoch) VALUES ($1,$2,$3,$4) RETURNING id",
                &[&user, &app, &protocol, &generation],
            )
            .await?
            .get(0);
        t.execute(
            "INSERT INTO secure_member(room,account,admitted) VALUES($1,$2,true)",
            &[&room, &user],
        )
        .await?;
        return Ok(json!({"session":room}));
    }
    if action == "rooms" {
        let permission = text(v, "permission")?;
        authorize(t, user, app, package, permission).await?;
        let rooms = t
            .query(
                "SELECT jsonb_build_object('session',r.id,'joined',m.admitted,'owner',r.owner=$1)
             FROM secure_room r JOIN secure_member m ON m.room=r.id
             WHERE m.account=$1 AND r.dream=$2 AND r.protocol=$3 AND r.data_epoch=$4
             ORDER BY r.created DESC LIMIT 512",
                &[&user, &app, &protocol, &generation],
            )
            .await?;
        return Ok(Value::Array(rooms.iter().map(|r| r.get(0)).collect()));
    }
    let room = id(v, "session")?;
    // Changes to the business roster, MLS membership and message ledger
    // within this room are serialized by the same row lock.
    let row = t
        .query_opt(
            "SELECT r.owner,m.admitted,r.revision,m.since,r.edits
         FROM secure_room r JOIN secure_member m ON m.room=r.id
         WHERE r.id=$1 AND r.dream=$2 AND m.account=$3 AND r.protocol=$4 AND r.data_epoch=$5
         FOR UPDATE OF r,m",
            &[&room, &app, &user, &protocol, &generation],
        )
        .await?
        .ok_or(DENIED)?;
    let owner = row.get::<_, Uuid>(0) == user;
    let admitted: bool = row.get(1);
    if action == "close" {
        t.execute(
            "DELETE FROM secure_consent WHERE room=$1 AND device=$2 AND source=$3 AND package=$4",
            &[&room, &device, &source, &package],
        )
        .await?;
        return Ok(json!({"closed":true}));
    }
    let cap = text(v, "permission")?;
    if !matches!(cap, "e2eeRead" | "e2eeSend") {
        return Err(BAD);
    }
    authorize(t, user, app, package, cap).await?;
    if action == "begin" || action == "confirm" {
        return a.consent(t, room, admitted, cap, v).await;
    }
    if !admitted {
        return Err(DENIED);
    }
    let token = digest(text(v, "ticket")?.as_bytes());
    let lease=t.query_opt("SELECT 1 FROM secure_consent c JOIN secure_room_device rd
        ON rd.room=c.room AND rd.device=c.device
        WHERE c.room=$1 AND c.device=$2 AND c.permission=$3 AND c.ticket_hash=$4 AND c.package=$5
          AND c.policy=$6 AND c.generation=$7 AND c.source=$8 AND c.expires>clock_timestamp() FOR SHARE OF c,rd",
        &[&room,&device,&cap,&token,&package,&policy,&generation,&source]).await?;
    if lease.is_none() {
        return Err(STALE);
    }
    if matches!(action, "invite" | "remove") && owner && cap == "e2eeSend" {
        if !a.roster(t, room, row.get(2), user).await?.manager(device) {
            return Err(DENIED);
        }
        let member = id(v, "member")?;
        let target = t
            .query_opt(
                "SELECT account FROM app_member WHERE member=$1 AND dream=$2 AND account<>$3",
                &[&member, &app, &user],
            )
            .await?
            .ok_or(DENIED)?
            .get(0);
        if action == "remove" {
            return remove(t, room, target).await;
        }
        let n: i64 = t
            .query_one("SELECT count(*) FROM secure_member WHERE room=$1", &[&room])
            .await?
            .get(0);
        if n >= 32 {
            return Err(Fault(409, "MEMBER_LIMIT"));
        }
        let inserted = t
            .execute(
                "INSERT INTO secure_member(room,account) VALUES ($1,$2) ON CONFLICT DO NOTHING",
                &[&room, &target],
            )
            .await?;
        if inserted != 0 {
            wake_users.extend(
                crate::push::secure(t, user, app, room, Uuid::new_v4(), None, Some(target)).await?,
            );
        }
        return Ok(json!({"invited":true}));
    }
    let sending = cap == "e2eeSend";
    if action.starts_with("file") {
        if action == "fileRead" && !sending {
            *fetch_plan = Some(a.file(room).plan_read(t, v, row.get(3)).await?);
            return Ok(Value::Null);
        }
        if action == "fileExport" && !sending {
            control::allowed(t, user, Some(app), "e2eeExport").await?;
            *fetch_plan = Some(a.file(room).plan_read(t, v, row.get(3)).await?);
            let detail = json!({"room":room,"message":id(v,"message")?,"file":id(v,"id")?,"app":app,"package":package,"device":device});
            *export_audit = Some(detail);
            return Ok(Value::Null);
        }
        if sending
            && matches!(
                action,
                "fileBegin" | "filePart" | "fileCommit" | "fileAbort"
            )
        {
            return a.file(room).stage(t, action, v, stage).await;
        }
        return Err(DENIED);
    }
    let roster = a.roster(t, room, row.get(2), row.get(0)).await?;
    match action {
        "status" => {
            let available: i64 = t
                .query_one(
                    "SELECT count(*) FROM mls_key_package
                 WHERE device_id=$1 AND traveler_id=$2 AND instance_id=$3 AND dream_id=$4
                   AND consumed_at IS NULL AND expires_at>clock_timestamp()",
                    &[&device, &user, &instance, &app],
                )
                .await?
                .get(0);
            let latest = if sending {
                String::new()
            } else {
                let since: i64 = row.get(3);
                let n: i64 = t
                    .query_one(
                        "SELECT coalesce(max(n),0) FROM secure_message WHERE room=$1 AND n>$2",
                        &[&room, &since],
                    )
                    .await?
                    .get(0);
                format!("{n}-{}", row.get::<_, i64>(4))
            };
            Ok(
                json!({"context":roster.context, "devices":roster.devices, "latest":latest,
                "owner":roster.creator(device), "manager":roster.manager(device),
                "managerAvailable":roster.manager_available(), "initialized":roster.initialized,
                "joined":roster.active.contains(&device), "available":available}),
            )
        }
        "mls" => roster.control(t, &a, layer, v, sending).await,
        "send" if sending => roster.post(t, &a, v, stage, wake_users).await,
        "list" if !sending => {
            let media = layer["secure"]
                .as_array()
                .is_some_and(|flags| flags.iter().any(|f| f == "media"));
            a.list(t, &roster, row.get(3), v, media).await
        }
        "retract" if sending => a.retract(t, room, v).await,
        _ => Err(DENIED),
    }
}

async fn remove(t: &Transaction<'_>, room: Uuid, target: Uuid) -> Res<Value> {
    // The old MLS grant cannot be reused if this account is invited again
    // before the owner's next device synchronization.
    t.execute(
        "DELETE FROM secure_room_device rd USING device_identity d
               WHERE rd.room=$1 AND rd.device=d.id AND d.traveler_id=$2",
        &[&room, &target],
    )
    .await?;
    if t.execute(
        "DELETE FROM secure_member WHERE room=$1 AND account=$2",
        &[&room, &target],
    )
    .await?
        != 1
    {
        return Err(DENIED);
    }
    t.execute("DELETE FROM secure_consent c USING device_identity d WHERE c.room=$1 AND c.device=d.id AND d.traveler_id=$2",&[&room,&target]).await?;
    t.execute(
        "UPDATE secure_room SET revision=revision+1 WHERE id=$1",
        &[&room],
    )
    .await?;
    Ok(json!({"removed":true}))
}

impl Actor<'_> {
    fn file(&self, room: Uuid) -> files::PrivateFile<'_> {
        files::PrivateFile {
            disk: self.disk,
            user: self.user,
            app: self.app,
            device: self.device,
            room,
            epoch: self.generation,
        }
    }
    async fn consent(
        &self,
        t: &Transaction<'_>,
        room: Uuid,
        admitted: bool,
        cap: &str,
        v: &Value,
    ) -> Res<Value> {
        let actor = self.device;
        let uid = self.user;
        if v["action"] == "begin" {
            let scope = json!({"instance":self.instance,"app":self.app,"package":self.package,"session":room,
                "device":actor,"user":uid,"permission":cap,"purpose":text(v,"purpose")?,
                "policy":self.policy.to_string(),"generation":self.generation.to_string()});
            let proof = json!({"scope":scope,"nonce":Uuid::new_v4(),"expires":now()+90});
            t.execute("INSERT INTO secure_consent(room,device,permission,challenge,expires,package,generation,policy,source)
                VALUES ($1,$2,$3,$4,now()+interval '90 seconds',$5,$6,$7,$8)
                ON CONFLICT(room,device,permission) DO UPDATE SET challenge=excluded.challenge,ticket_hash=NULL,
                    expires=excluded.expires,package=excluded.package,generation=excluded.generation,policy=excluded.policy,source=excluded.source",
                &[&room,&actor,&cap,&proof,&self.package,&self.generation,&self.policy,&self.source]).await?;
            return Ok(proof);
        }
        let row=t.query_opt("SELECT challenge FROM secure_consent WHERE room=$1 AND device=$2 AND permission=$3 AND package=$4
            AND generation=$5 AND policy=$6 AND source=$7 AND challenge IS NOT NULL AND expires>clock_timestamp() FOR UPDATE",
            &[&room,&actor,&cap,&self.package,&self.generation,&self.policy,&self.source]).await?.ok_or(STALE)?;
        let challenge: Value = row.get(0);
        if v.get("purpose")
            .is_some_and(|p| p != &challenge["scope"]["purpose"])
        {
            return Err(DENIED);
        }
        let proof: Consent = wire(&challenge)?;
        proof
            .verify(&self.identity, text(v, "signature")?, now() as i64)
            .map_err(|_| TRUST)?;
        // The room row is locked until commit. Count the durable device
        // grants before admitting the account or issuing a fresh ticket.
        let enrollment = t
            .query_one(
                "SELECT count(*), coalesce(bool_or(device=$2),false)
             FROM secure_room_device WHERE room=$1",
                &[&room, &actor],
            )
            .await?;
        let enroll = needs_enrollment(enrollment.get(0), enrollment.get(1))?;
        if !admitted {
            // Membership is prospective. A removed and re-invited member cannot
            // recover messages from a previous admission with a new ticket.
            t.execute("UPDATE secure_member SET admitted=true,since=(SELECT coalesce(max(n),0) FROM secure_message WHERE room=$1)
                WHERE room=$1 AND account=$2",&[&room,&uid]).await?;
        }
        // A long-lived opt-in is specific to the device, not the account.
        // Renewing the purpose grant must never reset its MLS joining epoch.
        if enroll {
            t.execute(
                "INSERT INTO secure_room_device(room,device) VALUES($1,$2)",
                &[&room, &actor],
            )
            .await?;
            t.execute(
                "UPDATE secure_room SET revision=revision+1 WHERE id=$1",
                &[&room],
            )
            .await?;
        }
        let ticket = secret();
        let expires:i64=t.query_one("UPDATE secure_consent SET challenge=NULL,ticket_hash=$4,expires=now()+interval '5 minutes'
            WHERE room=$1 AND device=$2 AND permission=$3 RETURNING floor(extract(epoch FROM expires))::bigint",
            &[&room,&actor,&cap,&digest(ticket.as_bytes())]).await?.get(0);
        let event = json!({"session":room,"permission":cap,"app":self.app,"package":self.package,"device":actor,"expires":expires});
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,'secureConsent',$2)",
            &[&uid, &event],
        )
        .await?;
        Ok(json!({"ticket":ticket,"expires":expires}))
    }
    async fn roster(
        &self,
        t: &Transaction<'_>,
        room: Uuid,
        revision: i64,
        owner: Uuid,
    ) -> Res<Roster> {
        let rows = t
            .query(
                "SELECT d.id,d.signing,d.exchange,d.traveler_id
             FROM secure_room_device rd
             JOIN device_identity d ON d.id=rd.device AND d.state='trusted'
             JOIN secure_member m ON m.room=rd.room AND m.account=d.traveler_id AND m.admitted
             JOIN traveler u ON u.id=m.account AND u.enabled
             JOIN app_member a ON a.account=m.account AND a.dream=$2
             JOIN grants_v2 g ON g.traveler_id=m.account AND g.dream_id=$2 AND g.cap='open'
             WHERE rd.room=$1 AND NOT EXISTS(SELECT FROM legal_restriction WHERE account=m.account)
             ORDER BY d.id LIMIT $3 FOR SHARE OF d,rd,u,a,g",
                &[&room, &self.app, &(MAX_ROOM_DEVICES + 1)],
            )
            .await?;
        if rows.len() > MAX_ROOM_DEVICES as usize {
            return Err(ROSTER_LIMIT);
        }
        let approved: HashMap<Uuid, Uuid> = rows
            .iter()
            .map(|row| (row.get("id"), row.get("traveler_id")))
            .collect();
        if approved.get(&self.device) != Some(&self.user) {
            return Err(DENIED);
        }
        let devices: Vec<Device> = rows.iter().map(|row| public(self.instance, row)).collect();
        // The reviewed set changes on admission and removal. MLS convergence
        // alone must not change this set between review and transmission.
        let hash = digest(&serde_json::to_vec(&(revision, &devices)).map_err(|_| BAD)?);
        let context = json!({"app":self.app,"session":room,"epoch":self.generation.to_string(),"roster":hash});
        let group = t
            .query_opt(
                "SELECT owner_id,dream_id,data_epoch FROM mls_group WHERE id=$1 FOR SHARE",
                &[&room],
            )
            .await?;
        let mut active = HashSet::new();
        let mut stale = Vec::new();
        let mut creator = None;
        if let Some(row) = &group {
            if row.get::<_, Uuid>(0) != owner
                || row.get::<_, Uuid>(1) != self.app
                || row.get::<_, i64>(2) != self.generation
            {
                return Err(DENIED);
            }
            for member in t.query(
                "SELECT m.device_id,m.traveler_id,m.role,rd.joined_epoch IS NOT DISTINCT FROM m.joined_epoch
                 FROM mls_group_member m LEFT JOIN secure_room_device rd
                     ON rd.room=m.group_id AND rd.device=m.device_id
                 WHERE m.group_id=$1 AND m.removed_epoch IS NULL ORDER BY m.device_id",
                &[&room],
            ).await? {
                let device: Uuid = member.get(0);
                let account: Uuid = member.get(1);
                if !member.get::<_,bool>(3) || approved.get(&device)!=Some(&account) {
                    stale.push(device);
                    continue;
                }
                active.insert(device);
                if account==owner && member.get::<_,&str>(2)=="owner" {
                    creator = Some(device);
                }
            }
        }
        Ok(Roster {
            id: room,
            context,
            devices,
            approved,
            active,
            stale,
            owner_account: owner,
            creator_device: creator,
            initialized: group.is_some(),
        })
    }

    async fn list(
        &self,
        t: &Transaction<'_>,
        roster: &Roster,
        since: i64,
        v: &Value,
        media: bool,
    ) -> Res<Value> {
        let start = match v.get("after") {
            Some(raw) => raw
                .as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|n| *n >= 0)
                .ok_or(BAD)?,
            None => 0,
        }
        .max(since);
        // A pending device may see unavailable rows but no ciphertext, file
        // identifiers or sender details. File reads use the same live view.
        let rows=t.query(
            "SELECT d.*, m.retracted, sender.state AS sender_state, f.file_id,
                    EXISTS(SELECT FROM secure_live_reader r
                         WHERE r.room=m.room AND r.n=m.n AND r.device=$3 AND r.account=$4) AS readable
             FROM secure_message m
             JOIN mls_delivery d ON d.seq=m.n AND d.id=m.message_id AND d.group_id=m.room
                  AND d.sender_device=m.sender AND d.transport_group=m.room AND d.route='room'
             JOIN device_identity sender ON sender.id=m.sender
             LEFT JOIN secure_media f ON f.message=m.n AND f.room=m.room
             WHERE m.room=$1 AND m.n>$2 AND (m.retracted OR EXISTS(
                  SELECT FROM live_record_size l WHERE l.traveler_id=d.sender_id
                       AND l.dream_id=$5 AND l.k=m.ledger_key))
             ORDER BY m.n LIMIT 20",
            &[&roster.id,&start,&self.device,&self.user,&self.app],
        ).await?;
        control::meter_records(t, self.user, self.app, rows.len().max(1) as i32).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let n = row.get::<_, i64>("seq").to_string();
            let message: Uuid = row.get("id");
            let own = row.get::<_, Uuid>("sender_id") == self.user;
            let file: Option<Uuid> = row.get("file_id");
            let mut item = json!({"sequence":n,"id":message,"message":message,"own":own,
                "attachment":false,"context":roster.context});
            if row.get::<_, bool>("retracted") {
                item["state"] = json!("RETRACTED");
            } else if row.get::<_, &str>("sender_state") != "trusted" {
                item["state"] = json!("SENDER_REVOKED");
            } else if !row.get::<_, bool>("readable") || (file.is_some() && !media) {
                item["state"] = json!("MISSING_KEY");
            } else {
                item["state"] = json!("SEALED");
                let mut packet = mls::delivery_packet(&row);
                if let Some(file) = file {
                    item["attachment"] = json!(true);
                    packet["fileId"] = json!(file);
                }
                item["delivery"] = packet;
            }
            out.push(item)
        }
        Ok(json!({"items":out}))
    }
    async fn retract(&self, t: &Transaction<'_>, room: Uuid, v: &Value) -> Res<Value> {
        let mid = id(v, "message")?;
        let row = t
            .query_opt(
                "UPDATE secure_message m SET retracted=true
             WHERE room=$1 AND sender=$2 AND message_id=$3 AND NOT retracted
               AND EXISTS (SELECT FROM secure_live_reader r
                    WHERE r.n=m.n AND r.room=m.room AND r.device=$2 AND r.account=$4)
             RETURNING ledger_key",
                &[&room, &self.device, &mid, &self.user],
            )
            .await?
            .ok_or(DENIED)?;
        history::sealed(t, self.user, self.app, "delete", row.get(0), &Value::Null).await?;
        t.execute("INSERT INTO journal(traveler_id,dream_id,k,request_id)
          SELECT a.traveler_id,a.dream_id,a.ledger_key,gen_random_uuid() FROM secure_message m JOIN secure_media f ON f.message=m.n JOIN visible_attachment a ON f.file_id=a.id
          WHERE m.sender=$1 AND m.room=$2 AND m.message_id=$3",&[&self.device,&room,&mid]).await?;
        t.execute("UPDATE secure_room SET edits=edits+1 WHERE id=$1", &[&room])
            .await?;
        Ok(json!({"retracted":true}))
    }
}

struct Roster {
    id: Uuid,
    context: Value,
    devices: Vec<Device>,
    approved: HashMap<Uuid, Uuid>,
    active: HashSet<Uuid>,
    stale: Vec<Uuid>,
    owner_account: Uuid,
    creator_device: Option<Uuid>,
    initialized: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    None,
    Join(Uuid),
    Remove(Uuid),
}

impl Roster {
    // Creation is distinct from management. A second device belonging to the
    // owner still processes its own Welcome, just like any other new member.
    fn creator(&self, device: Uuid) -> bool {
        self.manager(device) && (!self.initialized || self.creator_device == Some(device))
    }

    fn manager(&self, device: Uuid) -> bool {
        self.approved.get(&device) == Some(&self.owner_account)
            && (!self.initialized || self.active.contains(&device))
    }

    fn manager_available(&self) -> bool {
        !self.initialized || self.active.iter().any(|device| self.manager(*device))
    }

    fn authorize_control(
        &self,
        device: Uuid,
        sending: bool,
        cmd: &str,
        body: &Value,
    ) -> Res<Change> {
        if !self.approved.contains_key(&device)
            || body["deviceId"] != json!(device)
            || body.get("groupId").is_some_and(|g| g != &json!(self.id))
            || (matches!(
                cmd,
                "mlsCreateGroup" | "mlsSubmitCommit" | "mlsGroupStatus" | "mlsFetchCommits"
            ) && body.get("groupId").is_none())
        {
            return Err(DENIED);
        }
        let joined = self.active.contains(&device);
        let manager = self.manager(device) && sending;
        match cmd {
            "mlsPublishKeyPackages" | "mlsFetchWelcomes" => Ok(Change::None),
            "mlsGroupStatus" | "mlsFetchCommits" | "mlsAckWelcome" => {
                if !joined {
                    return Err(EMPTY);
                }
                Ok(Change::None)
            }
            "mlsCreateGroup" if !self.initialized && self.creator(device) && sending => {
                Ok(Change::Join(device))
            }
            "mlsClaimKeyPackage" if manager && joined => {
                let target = id(body, "targetDevice")?;
                if !self.stale.is_empty()
                    || self.active.contains(&target)
                    || !self.approved.contains_key(&target)
                {
                    return Err(DENIED);
                }
                Ok(Change::None)
            }
            "mlsSubmitCommit" if manager && joined => {
                let adds = body["addedDevices"].as_array().ok_or(BAD)?;
                let removes = body["removedDevices"].as_array().ok_or(BAD)?;
                match (adds.as_slice(), removes.as_slice()) {
                    ([entry], []) if self.stale.is_empty() => {
                        let target = id(entry, "deviceId")?;
                        if entry["historyMode"] != "after_join"
                            || self.active.contains(&target)
                            || self.approved.get(&target) != Some(&id(entry, "travelerId")?)
                        {
                            return Err(DENIED);
                        }
                        Ok(Change::Join(target))
                    }
                    ([], [target]) => self
                        .stale
                        .iter()
                        .find(|id| target == &json!(id))
                        .copied()
                        .map(Change::Remove)
                        .ok_or(DENIED),
                    _ => Err(DENIED),
                }
            }
            // No direct mailbox access, targeted history, administrative
            // delegation, or arbitrary roster mutations in a managed room.
            _ => Err(DENIED),
        }
    }

    fn access<'a>(
        &self,
        actor: &'a Actor<'_>,
        sending: bool,
        accounts: &'a HashSet<Uuid>,
    ) -> mls::MlsAccess<'a> {
        mls::MlsAccess {
            room: Some(self.id),
            package: actor.package,
            uid: actor.user,
            app: actor.app,
            device: actor.device,
            open: true,
            read: !sending,
            send: sending,
            authorized_members: accounts,
        }
    }

    async fn control(
        &self,
        t: &Transaction<'_>,
        a: &Actor<'_>,
        layer: &Value,
        v: &Value,
        sending: bool,
    ) -> Res<Value> {
        let cmd = text(v, "command")?;
        let body = &v["mls"];
        let change = self.authorize_control(a.device, sending, cmd, body)?;
        let accounts = self.approved.values().copied().collect();
        let access = self.access(a, sending, &accounts);
        let mut result = match mls::handle_rpc(t, layer, cmd, body, &access).await? {
            mls::MlsRpcOutcome::Ok(value) => value,
            mls::MlsRpcOutcome::EpochConflict(conflict) => return Ok(conflict),
        };
        match change {
            Change::Join(target) => {
                let epoch = result["epoch"].as_i64().ok_or(INTEGRITY)?;
                if t.execute(
                    "UPDATE secure_room_device SET joined_epoch=$3 WHERE room=$1 AND device=$2",
                    &[&self.id, &target, &epoch],
                )
                .await?
                    != 1
                {
                    return Err(CHANGED);
                }
            }
            Change::Remove(target) => {
                t.execute(
                    "UPDATE secure_room_device SET joined_epoch=NULL WHERE room=$1 AND device=$2",
                    &[&self.id, &target],
                )
                .await?;
            }
            Change::None => {}
        }
        if change != Change::None {
            t.execute(
                "UPDATE secure_room SET edits=edits+1 WHERE id=$1",
                &[&self.id],
            )
            .await?;
        }
        if matches!(cmd, "mlsGroupStatus" | "mlsFetchCommits") {
            result["revokedDeviceIds"] = json!(self.stale);
        }
        Ok(result)
    }

    fn ready_to_send(&self, device: Uuid, reviewed: &Value) -> Res<()> {
        if !self.manager_available() {
            return Err(NO_MANAGER);
        }
        if reviewed != &self.context["roster"] || !self.stale.is_empty() {
            return Err(CHANGED);
        }
        if !self.active.contains(&device) || self.active.len() != self.approved.len() {
            return Err(EMPTY);
        }
        Ok(())
    }

    async fn post(
        &self,
        t: &Transaction<'_>,
        a: &Actor<'_>,
        v: &Value,
        stage: &mut files::FileStage,
        wake_users: &mut Vec<Uuid>,
    ) -> Res<Value> {
        self.ready_to_send(a.device, &v["roster"])?;
        let accounts = self.approved.values().copied().collect();
        let access = self.access(a, true, &accounts);
        let stored = mls::post_room(t, &access, &v["delivery"]).await?;
        let n = stored.seq;
        let mid = stored.id;
        if !stored.inserted {
            let live = t
                .query_opt(
                    "SELECT 1 FROM secure_live_reader r
                 LEFT JOIN secure_media f ON f.message=r.n AND f.room=r.room
                 WHERE r.room=$1 AND r.n=$2 AND r.device=$3 AND r.account=$4
                     AND f.file_id IS NOT DISTINCT FROM $5",
                    &[&self.id, &n, &a.device, &a.user, &stored.file],
                )
                .await?;
            if live.is_none() {
                return Err(Fault(409, "MLS_DELIVERY_CONFLICT"));
            }
            return Ok(stored.receipt);
        }

        // Delivery, ledger reference, staged media and notice commit together.
        // Never duplicate the ciphertext in the journal or charge a retry.
        let ledger = format!("@sealed/{mid}");
        history::sealed(t, a.user, a.app, "write", &ledger, &json!({"delivery":mid})).await?;
        t.execute(
            "INSERT INTO secure_message(n,room,sender,message_id,ledger_key) VALUES($1,$2,$3,$4,$5)",
            &[&n,&self.id,&a.device,&mid,&ledger],
        ).await?;
        if let Some(file) = stored.file {
            a.file(self.id).commit(t, file, n, stage).await?;
        }
        wake_users
            .extend(crate::push::secure(t, a.user, a.app, self.id, mid, Some(n), None).await?);
        Ok(stored.receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roster(owner: Uuid, target: Uuid, account: Uuid) -> Roster {
        let owner_account = Uuid::new_v4();
        Roster {
            id: Uuid::new_v4(),
            context: json!({"roster":"reviewed"}),
            devices: vec![],
            approved: HashMap::from([(owner, owner_account), (target, account)]),
            active: HashSet::from([owner]),
            stale: vec![],
            owner_account,
            creator_device: Some(owner),
            initialized: true,
        }
    }

    #[test]
    fn joined_owner_device_keeps_its_own_welcome_and_can_sync_the_verified_roster() {
        let first = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let account = Uuid::new_v4();
        let mut room = roster(first, peer, account);
        let second = Uuid::new_v4();
        room.approved.insert(second, room.owner_account);
        let control = |room: &Roster, sending, cmd: &str, body: &Value| {
            room.authorize_control(second, sending, cmd, body)
        };
        let welcome = json!({"deviceId":second});
        let claim = json!({"deviceId":second, "targetDevice":peer});
        assert!(room.creator(first));
        assert!(!room.creator(second));
        assert!(!room.manager(second));
        assert!(control(&room, true, "mlsFetchWelcomes", &welcome).is_ok());
        assert!(control(&room, true, "mlsClaimKeyPackage", &claim).is_err());

        room.active.insert(second);
        assert!(room.manager(second));
        assert!(!room.creator(second));
        assert!(control(&room, true, "mlsAckWelcome", &welcome).is_ok());
        let remove = json!({"deviceId":second,"groupId":room.id,
            "addedDevices":[],"removedDevices":[first]});
        // A second owner device cannot remove a still-authorized creator.
        assert!(control(&room, true, "mlsSubmitCommit", &remove).is_err());
        room.active.remove(&first);
        room.approved.remove(&first);
        room.stale.push(first);
        room.creator_device = None;
        assert!(room.manager_available());
        assert!(!room.manager(first));
        assert!(control(&room, false, "mlsSubmitCommit", &remove).is_err());
        assert_eq!(
            control(&room, true, "mlsSubmitCommit", &remove).unwrap(),
            Change::Remove(first)
        );
        assert!(room.ready_to_send(second, &json!("reviewed")).is_err());
        room.stale.clear();
        assert!(control(&room, true, "mlsClaimKeyPackage", &claim).is_ok());
        let add = json!({"deviceId":second,"groupId":room.id,
             "addedDevices":[{"deviceId":peer,"travelerId":account,"historyMode":"after_join"}],
             "removedDevices":[]});
        assert_eq!(
            control(&room, true, "mlsSubmitCommit", &add).unwrap(),
            Change::Join(peer)
        );
        room.active.insert(peer);
        assert!(room.ready_to_send(second, &json!("reviewed")).is_ok());
        assert!(!room.manager(peer));
    }

    #[test]
    fn no_joined_owner_prevents_new_delivery_and_never_promotes_a_pending_device() {
        let creator = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let mut room = roster(creator, peer, Uuid::new_v4());
        room.initialized = false;
        room.creator_device = None;
        room.active.clear();
        assert!(room.creator(creator));
        assert!(room.manager_available());
        assert!(!room.manager(peer));
        room.initialized = true;
        room.active.insert(peer);
        room.stale.push(creator);
        // The owner device still appears in the business roster, but has no
        // current matching MLS enrollment. Account ownership cannot replace it.
        assert!(!room.creator(creator));
        assert!(!room.manager(creator));
        assert!(!room.manager_available());
        for device in [peer, creator] {
            let body = json!({"groupId":room.id,"deviceId":device});
            assert!(
                room.authorize_control(device, true, "mlsCreateGroup", &body)
                    .is_err()
            );
            assert!(
                room.authorize_control(device, true, "mlsSubmitCommit", &body)
                    .is_err()
            );
            assert!(matches!(
                room.ready_to_send(device, &json!("reviewed")),
                Err(Fault(409, "ROOM_MANAGER_UNAVAILABLE"))
            ));
        }
        let status = json!({"groupId":room.id,"deviceId":peer});
        assert!(
            room.authorize_control(peer, false, "mlsGroupStatus", &status)
                .is_ok()
        );
    }

    #[test]
    fn room_limit_applies_to_new_devices_but_never_to_renewals() {
        assert!(needs_enrollment(MAX_ROOM_DEVICES - 1, false).unwrap());
        assert!(!needs_enrollment(MAX_ROOM_DEVICES - 1, true).unwrap());
        assert!(!needs_enrollment(MAX_ROOM_DEVICES, true).unwrap());
        assert!(matches!(
            needs_enrollment(MAX_ROOM_DEVICES, false),
            Err(Fault(409, "ROSTER_LIMIT"))
        ));
    }

    #[test]
    fn room_owner_can_only_enroll_the_accepted_device_after_join() {
        let owner = Uuid::new_v4();
        let target = Uuid::new_v4();
        let account = Uuid::new_v4();
        let mut room = roster(owner, target, account);
        let mut claim = json!({"deviceId":owner,"targetDevice":target});
        assert!(
            room.authorize_control(owner, true, "mlsClaimKeyPackage", &claim)
                .is_ok()
        );
        claim["targetDevice"] = json!(Uuid::new_v4());
        assert!(
            room.authorize_control(owner, true, "mlsClaimKeyPackage", &claim)
                .is_err()
        );
        let add = json!({"groupId":room.id,"deviceId":owner,
            "addedDevices":[{"travelerId":account,"deviceId":target,"historyMode":"after_join"}],
            "removedDevices":[]});
        let submit = |room: &Roster, body: &Value| {
            room.authorize_control(owner, true, "mlsSubmitCommit", body)
        };
        assert_eq!(submit(&room, &add).unwrap(), Change::Join(target));
        assert!(
            room.authorize_control(owner, false, "mlsSubmitCommit", &add)
                .is_err()
        );
        for (field, value) in [
            ("travelerId", json!(Uuid::new_v4())),
            ("deviceId", json!(Uuid::new_v4())),
            ("historyMode", json!("current_snapshot")),
            ("historyMode", json!("approved_history")),
        ] {
            let mut changed = add.clone();
            changed["addedDevices"][0][field] = value;
            assert!(submit(&room, &changed).is_err());
        }
        for field in ["deviceId", "groupId"] {
            let mut changed = add.clone();
            changed[field] = json!(Uuid::new_v4());
            assert!(submit(&room, &changed).is_err());
        }
        room.owner_account = Uuid::new_v4();
        assert!(submit(&room, &add).is_err());
    }

    #[test]
    fn removed_device_must_exit_before_rejoining_even_with_a_new_opt_in() {
        let owner = Uuid::new_v4();
        let target = Uuid::new_v4();
        let mut room = roster(owner, target, Uuid::new_v4());
        room.stale.push(target);
        let remove = json!({"groupId":room.id,"deviceId":owner,
            "addedDevices":[],"removedDevices":[target]});
        assert_eq!(
            room.authorize_control(owner, true, "mlsSubmitCommit", &remove)
                .unwrap(),
            Change::Remove(target)
        );
        assert!(room.ready_to_send(owner, &json!("reviewed")).is_err());
        room.stale.clear();
        assert!(
            room.authorize_control(owner, true, "mlsSubmitCommit", &remove)
                .is_err()
        );
        assert!(room.ready_to_send(owner, &json!("reviewed")).is_err());
        room.active.insert(target);
        assert!(room.ready_to_send(target, &json!("reviewed")).is_ok());
        assert!(room.ready_to_send(owner, &json!("outdated")).is_err());
    }

    #[test]
    fn pending_device_can_publish_and_receive_its_welcome_but_cannot_manage_or_read_mail() {
        let owner = Uuid::new_v4();
        let target = Uuid::new_v4();
        let mut room = roster(owner, target, Uuid::new_v4());
        assert!(!room.manager(target));
        let args = json!({"deviceId":target,"groupId":room.id});
        for cmd in ["mlsPublishKeyPackages", "mlsFetchWelcomes"] {
            assert!(room.authorize_control(target, false, cmd, &args).is_ok());
        }
        for cmd in [
            "mlsGroupStatus",
            "mlsFetchCommits",
            "mlsAckWelcome",
            "mlsCreateGroup",
            "mlsClaimKeyPackage",
            "mlsSubmitCommit",
            "mlsPrepareHistory",
            "mlsPostMessage",
            "mlsFetchMessages",
        ] {
            assert!(room.authorize_control(target, true, cmd, &args).is_err());
        }
        room.active.insert(target);
        assert!(
            room.authorize_control(target, false, "mlsGroupStatus", &args)
                .is_ok()
        );
        assert!(
            room.authorize_control(target, false, "mlsFetchMessages", &args)
                .is_err()
        );
    }
}
