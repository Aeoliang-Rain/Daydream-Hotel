//! Transport of authenticated ciphertext. The hotel never needs a private key.
//! Only the trusted host consumes this module's wire objects. SDK guests receive
//! short-lived references, not public device directories or authorization tickets.
use super::*;
use crate::hotel::id;
use base64::engine::general_purpose::STANDARD;
use daydream_device::{Consent, Device, Envelope, Message, PreKey, channel_identifier};
use serde::de::DeserializeOwned;
use serde_json::Value;
use deadpool_postgres::Transaction;
use tokio_postgres::Row;
use uuid::Uuid;

const BAD: Fault = Fault(400, "INVALID_SEALED_REQUEST");
const DENIED: Fault = Fault(403, "ROOM_ACCESS_DENIED");
const TRUST: Fault = Fault(403, "DEVICE_NOT_AUTHORIZED");
const INTEGRITY: Fault = Fault(400, "INVALID_ENCRYPTED_PACKET");
const CHANGED: Fault = Fault(409, "ROSTER_CHANGED");
const STALE: Fault = Fault(403, "CONSENT_EXPIRED");
const EMPTY: Fault = Fault(409, "RECIPIENT_NOT_READY");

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
async fn authorize(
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
    program: Option<(&Value, &str)>,
    stage: &mut files::FileStage,
    fetch_plan: &mut Option<files::FetchPlan>,
    export_audit: &mut Option<Value>,
    wake_users: &mut Vec<Uuid>,
) -> Res<Value> {
    let action = text(v, "action")?;
    let (protocol, source) = if let Some((manifest, source)) = program {
        let layer = &manifest["layers"][source];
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
            || ((action.starts_with("file") || v["packet"]["envelopeKind"] == "media")
                && !permits("media"))
        {
            return Err(DENIED);
        }
        (5_i32, source)
    } else {
        (4, "")
    };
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
    if action == "member" && protocol == 5 {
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
                "SELECT count(*) FROM secure_room WHERE owner=$1 AND dream=$2",
                &[&user, &app],
            )
            .await?
            .get(0);
        if n >= 128 {
            return Err(Fault(409, "ROOM_LIMIT"));
        }
        let room: Uuid = t
            .query_one(
                "INSERT INTO secure_room(owner,dream,protocol) VALUES ($1,$2,$3) RETURNING id",
                &[&user, &app, &protocol],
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
        let permission = match v.get("permission") {
            Some(val) if matches!(val.as_str(), Some("e2eeSend" | "e2eeRead" | "e2eeView")) => {
                text(v, "permission")?
            }
            None => "e2eeView",
            _ => return Err(BAD),
        };
        authorize(t, user, app, package, permission).await?;
        let rooms=t.query("SELECT jsonb_build_object('session',r.id,'joined',m.admitted,'owner',r.owner=$1) FROM secure_room r JOIN secure_member m ON m.room=r.id WHERE m.account=$1 AND r.dream=$2 AND r.protocol=$3 ORDER BY r.created DESC LIMIT 512",&[&user,&app,&protocol]).await?;
        return Ok(Value::Array(rooms.iter().map(|r| r.get(0)).collect()));
    }
    let room = id(v, "session")?;
    let row=t.query_opt("SELECT r.owner,m.admitted,r.revision,m.since,r.edits FROM secure_room r JOIN secure_member m ON m.room=r.id
        WHERE r.id=$1 AND r.dream=$2 AND m.account=$3 AND r.protocol=$4 FOR UPDATE OF r,m",&[&room,&app,&user,&protocol]).await?.ok_or(DENIED)?;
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
    if action == "leave" && !owner {
        return remove(t, room, user).await;
    }
    let cap = text(v, "permission")?;
    if !matches!(cap, "e2eeView" | "e2eeRead" | "e2eeSend") {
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
    let lease=t.query_opt("SELECT 1 FROM secure_consent WHERE room=$1 AND device=$2 AND permission=$3
        AND ticket_hash=$4 AND package=$5 AND policy=$6 AND generation=$7 AND source=$8 AND expires>clock_timestamp() FOR SHARE",
        &[&room,&device,&cap,&token,&package,&policy,&generation,&source]).await?;
    if lease.is_none() {
        return Err(STALE);
    }
    if matches!(action, "invite" | "remove") && owner && cap == "e2eeSend" {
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
        let inserted = t.execute(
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
    if action == "prekey" && !sending {
        return a.prekey(t, v).await;
    }
    if action == "list" && !sending {
        return a.list(t, room, row.get(3), v).await;
    }
    if action == "retract" && sending {
        return a.retract(t, room, v).await;
    }
    let group = a.roster(t, room, row.get(2)).await?;
    match action {
        "status" => {
            let spare:i64=t.query_one("SELECT count(*) FROM secure_prekey WHERE device=$1 AND expires>now()+interval '1 minute'",&[&device]).await?.get(0);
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
            Ok(json!({"context":group.ctx,"devices":group.devices,"spare":spare,"latest":latest}))
        }
        "prepare" if sending => group.prepare(t, device).await,
        "send" if sending => group.post(t, &a, room, v, stage, wake_users).await,
        _ => Err(DENIED),
    }
}

async fn remove(t: &Transaction<'_>, room: Uuid, target: Uuid) -> Res<Value> {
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
        let proof: Consent = wire(&challenge)?;
        proof
            .verify(&self.identity, text(v, "signature")?, now() as i64)
            .map_err(|_| TRUST)?;
        if !admitted {
            // Membership is prospective. A removed and re-invited member cannot
            // recover messages from a previous admission with a new ticket.
            t.execute("UPDATE secure_member SET admitted=true,since=(SELECT coalesce(max(n),0) FROM secure_message WHERE room=$1)
                WHERE room=$1 AND account=$2",&[&room,&uid]).await?;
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
    async fn roster(&self, t: &Transaction<'_>, room: Uuid, rev: i64) -> Res<Group> {
        let rows=t.query("SELECT d.id,d.signing,d.exchange,d.traveler_id,u.secure_revision FROM secure_member m
            JOIN traveler u ON u.id=m.account AND u.enabled JOIN device_identity d ON d.traveler_id=m.account AND d.state='trusted'
            WHERE m.room=$1 AND m.admitted ORDER BY d.id LIMIT 129 FOR SHARE OF d",&[&room]).await?;
        if rows.is_empty() || rows.len() > 128 {
            return Err(Fault(409, "ROSTER_LIMIT"));
        }
        let devices: Vec<Device> = rows.iter().map(|row| public(self.instance, row)).collect();
        if !devices.contains(&self.identity) {
            return Err(TRUST);
        }
        // AB -> ABC -> AB must not resume AB's previous sender channel.
        // Keep untouched rooms compatible until the first device change.
        let revisions: Vec<i64> = rows.iter().map(|row| row.get("secure_revision")).collect();
        let membership = if revisions.iter().all(|n| *n == 0) {
            json!([rev, devices])
        } else {
            json!([rev, devices, revisions])
        };
        let roster = digest(&serde_json::to_vec(&membership).map_err(|_| BAD)?);
        let ctx = json!({"app":self.app,"session":room,"epoch":self.generation.to_string(),"roster":roster});
        let channel = channel_identifier(&ctx.to_string()).map_err(|_| BAD)?;
        Ok(Group {
            ctx,
            devices,
            channel,
            roster,
        })
    }
    async fn prekey(&self, t: &Transaction<'_>, v: &Value) -> Res<Value> {
        let key: PreKey = wire(&v["key"])?;
        key.verify(&self.identity, now() as i64)
            .map_err(|_| INTEGRITY)?;
        let num = i64::from(key.pre_key_id);
        let device = self.device;
        t.execute(
            "DELETE FROM secure_prekey WHERE device=$1 AND expires<=clock_timestamp()",
            &[&device],
        )
        .await?;
        if let Some(row) = t
            .query_opt(
                "SELECT payload FROM secure_prekey WHERE device=$1 AND number=$2",
                &[&device, &num],
            )
            .await?
        {
            if row.get::<_, Value>(0) != v["key"] {
                return Err(INTEGRITY);
            }
            return Ok(json!({"number":num}));
        }
        if t.execute(
            "UPDATE device_identity SET highest_prekey=$2 WHERE id=$1 AND highest_prekey<$2
            AND (SELECT count(*) FROM secure_prekey WHERE device=$1)<128",
            &[&device, &num],
        )
        .await?
            != 1
        {
            return Err(Fault(409, "PREKEY_CONFLICT"));
        }
        t.execute(
            "INSERT INTO secure_prekey VALUES ($1,$2,$3,($3::jsonb->>'expiresAt')::timestamptz)",
            &[&device, &num, &v["key"]],
        )
        .await?;
        Ok(json!({"number":num}))
    }
    async fn list(&self, t: &Transaction<'_>, room: Uuid, since: i64, v: &Value) -> Res<Value> {
        let start = v["after"]
            .as_str()
            .unwrap_or("0")
            .parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .ok_or(BAD)?
            .max(since);
        let rows=t.query("SELECT m.n,m.context,m.ledger_key,m.message_id,m.retracted,m.packet_hash,d.id,d.traveler_id,
               d.signing,d.exchange,d.state,e.payload FROM secure_message m JOIN device_identity d ON d.id=m.sender
               LEFT JOIN secure_envelope e ON e.channel=m.channel AND e.sender=m.sender AND e.recipient=$3
               JOIN secure_room r ON r.id=m.room
               WHERE m.room=$1 AND m.n>$2 AND (m.retracted OR EXISTS(
                SELECT 1 FROM live_record_size l WHERE l.traveler_id=d.traveler_id AND l.dream_id=r.dream AND l.k=m.ledger_key))
               ORDER BY m.n LIMIT 20",&[&room,&start,&self.device]).await?;
        let mut out = Vec::new();
        for row in rows {
            let n = row.get::<_, i64>("n").to_string();
            let message: Uuid = row.get("message_id");
            let user: Uuid = row.get("traveler_id");
            let mut item = json!({"sequence":n,"message":message,"own":user==self.user});
            if row.get::<_, bool>("retracted") {
                item["state"] = json!("RETRACTED")
            } else if row.get::<_, &str>("state") != "trusted" {
                item["state"] = json!("SENDER_REVOKED")
            } else if row.get::<_, Uuid>("id") == self.device
                || row.get::<_, Option<Value>>("payload").is_some()
            {
                let envelope = row
                    .get::<_, Option<Value>>("payload")
                    .unwrap_or(Value::Null);
                let data = history::sealed(
                    t,
                    user,
                    self.app,
                    "read",
                    row.get("ledger_key"),
                    &Value::Null,
                )
                .await?;
                let packet = &data["value"];
                if digest(&serde_json::to_vec(packet).map_err(|_| INTEGRITY)?)
                    != row.get::<_, String>("packet_hash")
                {
                    return Err(INTEGRITY);
                }
                let ctx: Value = row.get("context");
                let source = public(self.instance, &row);
                let channel = channel_identifier(&ctx.to_string()).map_err(|_| INTEGRITY)?;
                let m: Message = wire(packet)?;
                m.verify(&source, &channel).map_err(|_| INTEGRITY)?;
                if source != self.identity {
                    let grant: Envelope = wire(&envelope)?;
                    grant
                        .verify(&source, &self.identity, &channel, text(&ctx, "roster")?)
                        .map_err(|_| INTEGRITY)?;
                }
                item["state"] = json!("SEALED");
                item["envelope"] = envelope;
                item["context"] = ctx;
                item["sender"] = json!(source);
                item["packet"] = packet.clone();
            } else {
                item["state"] = json!("MISSING_KEY")
            }
            out.push(item)
        }
        Ok(json!({"items":out}))
    }
    async fn retract(&self, t: &Transaction<'_>, room: Uuid, v: &Value) -> Res<Value> {
        let mid = id(v, "message")?;
        let row=t.query_opt("UPDATE secure_message SET retracted=true WHERE room=$1 AND sender=$2 AND message_id=$3 AND NOT retracted
            RETURNING ledger_key",&[&room,&self.device,&mid]).await?.ok_or(DENIED)?;
        history::sealed(t, self.user, self.app, "delete", row.get(0), &Value::Null).await?;
        t.execute("INSERT INTO journal(traveler_id,dream_id,k,request_id)
          SELECT a.traveler_id,a.dream_id,a.ledger_key,gen_random_uuid() FROM secure_message m JOIN secure_media f ON f.message=m.n JOIN visible_attachment a ON f.file_id=a.id
          WHERE m.sender=$1 AND m.room=$2 AND m.message_id=$3",&[&self.device,&room,&mid]).await?;
        t.execute("UPDATE secure_room SET edits=edits+1 WHERE id=$1", &[&room])
            .await?;
        Ok(json!({"retracted":true}))
    }
}

struct Group {
    channel: String,
    ctx: Value,
    roster: String,
    devices: Vec<Device>,
}
impl Group {
    async fn prepare(&self, t: &Transaction<'_>, sender: Uuid) -> Res<Value> {
        let mut recipients = Vec::new();
        for device in &self.devices {
            let target: Uuid = device.device_id.parse().map_err(|_| BAD)?;
            if target == sender {
                continue;
            }
            if t.query_opt(
                "SELECT 1 FROM secure_envelope WHERE channel=$1 AND sender=$2 AND recipient=$3",
                &[&self.channel, &sender, &target],
            )
            .await?
            .is_some()
            {
                continue;
            }
            // Only the transaction accepting the matching signed grant can spend this key.
            let row=t.query_opt("SELECT payload FROM secure_prekey WHERE device=$1 AND expires>clock_timestamp() ORDER BY number LIMIT 1",
                &[&target]).await?.ok_or(EMPTY)?;
            recipients.push(json!({"device":device,"key":row.get::<_,Value>(0)}))
        }
        Ok(json!({"context":self.ctx,"recipients":recipients,"devices":self.devices}))
    }
    async fn post(
        &self,
        t: &Transaction<'_>,
        a: &Actor<'_>,
        room: Uuid,
        v: &Value,
        stage: &mut files::FileStage,
        wake_users: &mut Vec<Uuid>,
    ) -> Res<Value> {
        let sender = a.device;
        if v["context"] != self.ctx {
            return Err(CHANGED);
        }
        let packet = &v["packet"];
        let m: Message = wire(packet)?;
        m.verify(&a.identity, &self.channel)
            .map_err(|_| INTEGRITY)?;
        let mid = id(packet, "clientMsgId")?;
        let step = i64::from(m.chain_step);
        let hash = digest(&serde_json::to_vec(packet).map_err(|_| INTEGRITY)?);
        if let Some(r)=t.query_opt("SELECT n,packet_hash,retracted FROM secure_message WHERE sender=$1 AND message_id=$2",&[&sender,&mid]).await?{
            if r.get::<_,String>(1)!=hash||r.get::<_,bool>(2){return Err(Fault(409,"IDEMPOTENCY_CONFLICT"))}
            return Ok(json!({"sequence":r.get::<_,i64>(0).to_string(),"duplicate":true}))
        }
        let last: i64 = t
            .query_one(
                "SELECT coalesce(max(step),-1) FROM secure_message WHERE channel=$1 AND sender=$2",
                &[&self.channel, &sender],
            )
            .await?
            .get(0);
        if step <= last || step > last + 256 {
            return Err(Fault(409, "INVALID_CHAIN_STEP"));
        }
        let grants = v["grants"]
            .as_array()
            .filter(|g| g.len() < self.devices.len())
            .ok_or(BAD)?;
        for record in grants {
            let target = id(record, "recipientDeviceId")?;
            let recipient = self
                .devices
                .iter()
                .find(|d| d.device_id == target.to_string() && target != sender)
                .ok_or(TRUST)?;
            let grant: Envelope = wire(record)?;
            grant
                .verify(&a.identity, recipient, &self.channel, &self.roster)
                .map_err(|_| INTEGRITY)?;
            let num = i64::from(grant.prekey_id());
            if t.execute("DELETE FROM secure_prekey WHERE device=$1 AND number=$2 AND expires>clock_timestamp()",&[&target,&num]).await?!=1{
                return Err(Fault(409,"PREKEY_CONFLICT"))
            }
            t.execute("INSERT INTO secure_envelope(room,channel,sender,recipient,number,payload) VALUES ($1,$2,$3,$4,$5,$6)",
                &[&room,&self.channel,&sender,&target,&num,&record]).await?;
        }
        let count: i64 = t
            .query_one(
                "SELECT count(*) FROM secure_envelope WHERE channel=$1 AND sender=$2",
                &[&self.channel, &sender],
            )
            .await?
            .get(0);
        if count as usize + 1 != self.devices.len() {
            return Err(EMPTY);
        }
        let ledger = format!("@sealed/{}", Uuid::new_v4());
        history::sealed(t, a.user, a.app, "write", &ledger, packet).await?;
        let n:i64=t.query_one("INSERT INTO secure_message(room,channel,context,sender,step,message_id,packet_hash,ledger_key)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING n",
            &[&room,&self.channel,&self.ctx,&sender,&step,&mid,&hash,&ledger]).await?.get(0);
        if let Some(file) = m.media_ids.first() {
            a.file(room)
                .commit(t, file.parse().map_err(|_| BAD)?, n, stage)
                .await?;
        }
        wake_users.extend(crate::push::secure(t,a.user,a.app,room,mid,Some(n),None).await?);
        Ok(json!({"sequence":n.to_string(),"duplicate":false}))
    }
}
