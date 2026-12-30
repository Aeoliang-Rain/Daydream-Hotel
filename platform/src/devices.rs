//! Long-lived device trust is distinct from OIDC login and from access to encrypted history.
use super::*;
use super::privacy::confirmation;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

fn bad() -> Fault {
    Fault(400, "INVALID_DEVICE")
}
fn denied() -> Fault {
    Fault(403, "DEVICE_NOT_AUTHORIZED")
}
fn stale() -> Fault {
    Fault(409, "STALE_DEVICE_STATE")
}
fn fresh(auth: Option<u64>) -> Res<()> {
    let at = auth.ok_or(Fault(403, "REAUTH_REQUIRED"))?;
    if at > now() + 5 || now().saturating_sub(at) > 120 {
        return Err(Fault(403, "REAUTH_REQUIRED"));
    }
    Ok(())
}
fn read<const N: usize>(s: &str) -> Res<[u8; N]> {
    let mut bytes = [0; N];
    if STANDARD.decode_slice(s, &mut bytes).map_err(|_| bad())? != N {
        return Err(bad());
    }
    Ok(bytes)
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicDevice {
    instance_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    identity_sign_pub_key_base64: String,
    identity_dh_pub_key_base64: String,
    revoked_at: Option<String>,
}
impl PublicDevice {
    fn from_row(instance: Uuid, user: Uuid, row: &Row) -> Self {
        Self {
            instance_id: instance,
            user_id: user,
            device_id: row.get("id"),
            revoked_at: None,
            identity_sign_pub_key_base64: STANDARD.encode(row.get::<_, Vec<u8>>("signing")),
            identity_dh_pub_key_base64: STANDARD.encode(row.get::<_, Vec<u8>>("exchange")),
        }
    }
    fn check(&self, instance: Uuid, user: Uuid) -> Res<()> {
        let signing = read::<32>(&self.identity_sign_pub_key_base64)?;
        let exchange = read::<32>(&self.identity_dh_pub_key_base64)?;
        if self.instance_id != instance
            || self.user_id != user
            || self.revoked_at.is_some()
            || self.device_id.is_nil()
            || signing == exchange
            || [signing, exchange].contains(&[0; 32])
        {
            return Err(bad());
        }
        Ok(())
    }
    fn fingerprint(&self) -> Res<String> {
        Ok(digest(
            &serde_json::to_vec(&json!(self)).map_err(|_| bad())?,
        ))
    }
}
async fn revision(t: &Transaction<'_>, uid: Uuid) -> Res<i64> {
    t.query_opt(
        "SELECT trust_revision FROM traveler WHERE id=$1 AND enabled FOR UPDATE",
        &[&uid],
    )
    .await?
    .map(|r| r.get(0))
    .ok_or_else(denied)
}
async fn find(t: &Transaction<'_>, user: Uuid, id: Uuid) -> Res<Row> {
    t.query_opt(
        "SELECT id,signing,exchange,state FROM device_identity WHERE traveler_id=$1 AND id=$2",
        &[&user, &id],
    )
    .await?
    .ok_or_else(denied)
}
async fn authority(
    t: &Transaction<'_>,
    instance: Uuid,
    action: &str,
    signer: Uuid,
    target: &PublicDevice,
) -> Res<[u8; 32]> {
    let user = target.user_id;
    if action == "enroll" && signer == target.device_id {
        let count: i64 = t
            .query_one(
                "SELECT count(*) FROM device_identity WHERE traveler_id=$1 AND state='pending' AND created>now()-interval '24 hours'",
                &[&user],
            )
            .await?
            .get(0);
        if count >= 8 {
            return Err(Fault(409, "DEVICE_LIMIT"));
        }
        return read(&target.identity_sign_pub_key_base64);
    }
    let actor = find(t, user, signer).await?;
    let current = find(t, user, target.device_id).await?;
    if *target != PublicDevice::from_row(instance, user, &current) {
        return Err(stale());
    }
    let trusted = actor.get::<_, &str>("state") == "trusted";
    let state = current.get::<_, &str>("state");
    if !match action {
        "approve" => trusted && state == "pending" && signer != target.device_id,
        "revoke" => trusted && matches!(state, "pending" | "trusted"),
        "requestRecovery" => signer == target.device_id && state == "pending",
        _ => false,
    } {
        return Err(denied());
    }
    if action == "approve" || (action == "revoke" && state == "trusted") {
        let n: i64 = t
            .query_one(
                "SELECT count(*) FROM device_identity WHERE traveler_id=$1 AND state='trusted'",
                &[&user],
            )
            .await?
            .get(0);
        if action == "approve" && n >= 32 {
            return Err(Fault(409, "TRUSTED_DEVICE_LIMIT"));
        }
        if action == "revoke" && n <= 1 {
            return Err(Fault(409, "LAST_TRUSTED_DEVICE"));
        }
    }
    actor
        .get::<_, Vec<u8>>("signing")
        .try_into()
        .map_err(|_| bad())
}

async fn record(
    t: &Transaction<'_>,
    operator: Option<Uuid>,
    user: Uuid,
    action: &str,
    detail: Value,
) -> Res<Value> {
    let rev:i64=t.query_one("UPDATE traveler SET trust_revision=trust_revision+1 WHERE id=$1 RETURNING trust_revision",&[&user]).await?.get(0);
    t.execute(
        "DELETE FROM device_challenge WHERE traveler_id=$1",
        &[&user],
    )
    .await?;
    t.execute("DELETE FROM device_recovery WHERE traveler_id=$1", &[&user])
        .await?;
    let proof = json!({"user":user,"revision":rev.to_string(),"details":detail});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,$2,$3)",
        &[&operator, &action, &proof],
    )
    .await?;
    Ok(json!({"revision":rev.to_string(),"saved":true}))
}

/// The recipient is the affected traveler, including when the actor is an
/// administrator or the server owner. Never send review reasons or other logs.
pub(crate) async fn notices(
    t: &Transaction<'_>,
    user: Uuid,
    data: &Value,
) -> Res<Value> {
    let after = data.get("after").map(|value| {
        value.as_str().and_then(|s| s.parse::<i64>().ok()).filter(|n| *n >= 0).ok_or_else(bad)
    }).transpose()?;
    let rev: i64 = t.query_one(
        "SELECT trust_revision FROM traveler WHERE id=$1 AND enabled", &[&user],
    ).await?.get(0);
    if after.is_some_and(|last| last == rev) {
        return Ok(json!({"revision":rev.to_string(), "notices":[]}));
    }
    let rows = t.query(
        "SELECT action,at::text,detail->>'revision',detail#>>'{details,device}',
                detail#>>'{details,fingerprint}',detail#>>'{details,state}'
         FROM event_log WHERE detail->>'user'=$1 AND action IN
           ('enroll','approve','revoke','requestRecovery','adminDeviceRecovery','ownerDeviceRecovery')
         AND ($2::bigint IS NULL OR (detail->>'revision')::bigint>$2)
         ORDER BY n DESC LIMIT 32", &[&user.to_string(), &after.filter(|n| *n <= rev)],
    ).await?;
    let notices: Vec<_> = rows.into_iter().rev().map(|r| json!({
        "action":r.get::<_,&str>(0),"at":r.get::<_,&str>(1),"revision":r.get::<_,&str>(2),
        "device":r.get::<_,&str>(3),"fingerprint":r.get::<_,&str>(4),
        "state":r.get::<_,Option<&str>>(5),
    })).collect();
    Ok(json!({"revision":rev.to_string(),"notices":notices}))
}

pub(crate) async fn member(
    t: &deadpool_postgres::Transaction<'_>,
    instance: Uuid,
    user: Uuid,
    cmd: &str,
    d: &Value,
    auth: &Value,
) -> Res<Value> {
    let rev = revision(t, user).await?;
    if cmd == "devices" {
        let mut entries = vec![];
        for row in t.query("SELECT id,signing,exchange,state,created::text FROM device_identity WHERE traveler_id=$1 AND state<>'revoked' ORDER BY created,id",&[&user]).await?{
            let device=PublicDevice::from_row(instance,user,&row);
            entries.push(json!({"device":device,"fingerprint":device.fingerprint()?,"state":row.get::<_,&str>("state"),"created":row.get::<_,&str>("created")}));
        }
        return Ok(json!({"revision":rev.to_string(),"devices":entries}));
    }
    fresh(auth["authenticated"].as_u64())?;
    let operation = confirmation::operation(t, instance, user, "traveler", auth).await?;
    if cmd == "beginDevice" {
        let target: PublicDevice =
            serde_json::from_value(d["target"].clone()).map_err(|_| bad())?;
        target.check(instance, user)?;
        let action = d["action"].as_str().ok_or_else(bad)?;
        let signer = hotel::id(d, "signer")?;
        authority(t, instance, action, signer, &target).await?;
        let nonce = Uuid::new_v4();
        let challenge = json!({"nonce":nonce,"action":action,"target":target,"signer":signer,"expires":now()+120,"revision":rev.to_string()});
        t.execute("INSERT INTO device_challenge(traveler_id,nonce,body,revision,expires,operation) VALUES($1,$2,$3,$4,clock_timestamp()+interval '120 seconds',$5)
          ON CONFLICT(traveler_id) DO UPDATE SET nonce=$2,body=$3,revision=$4,expires=excluded.expires,operation=$5",&[&user,&nonce,&challenge,&rev,&operation]).await?;
        return Ok(challenge);
    }
    let nonce = hotel::id(d, "nonce")?;
    let body:Value=t.query_opt(
        "SELECT body FROM device_challenge WHERE traveler_id=$1 AND nonce=$2 AND revision=$3
           AND operation=$4 AND expires>clock_timestamp() FOR UPDATE",
        &[&user,&nonce,&rev,&operation]).await?.ok_or_else(stale)?.get(0);
    let target: PublicDevice = serde_json::from_value(body["target"].clone()).map_err(|_| bad())?;
    target.check(instance, user)?;
    let signer = hotel::id(&body, "signer")?;
    let action = body["action"].as_str().ok_or_else(bad)?;
    let key = authority(t, instance, action, signer, &target).await?;
    let detail = json!({
        "action":action, "device":target.device_id, "signer":signer,
        "fingerprint":target.fingerprint()?, "revision":rev.to_string(),
    });
    let identity = (instance, user, "traveler");
    if cmd == "openCloudManage" {
        return confirmation::propose(t, identity, auth, "device", nonce, detail).await;
    }
    let mut bytes = b"daydream-chat-trust-v1\0".to_vec();
    serde_json::to_writer(&mut bytes, &body).map_err(|_| bad())?;
    let sig = read::<64>(d["signature"].as_str().ok_or_else(bad)?)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&bytes, &sig)
        .map_err(|_| denied())?;
    confirmation::consume(t, identity, auth, "device", nonce, detail).await?;
    let id = target.device_id;
    let mut state = match action {
        "approve" => "trusted",
        "revoke" => "revoked",
        _ => "pending",
    };
    if action == "enroll" {
        // Pending sign-ins cannot exhaust all long-term slots. Retire abandoned
        // requests on a new enrollment, never expiring a trusted identity here.
        let expired=t.execute("UPDATE device_identity SET state='revoked',changed=now() WHERE traveler_id=$1 AND state='pending' AND created<=now()-interval '24 hours'", &[&user]).await?;
        if expired > 0 {
            t.execute(
                "INSERT INTO event_log(actor,action,detail) VALUES($1,'retirePendingDevices',$2)",
                &[&user, &json!({"count":expired})],
            )
            .await?;
        }
        let prior: bool = t
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM device_identity WHERE traveler_id=$1)",
                &[&user],
            )
            .await?
            .get(0);
        if !prior {
            state = "trusted"
        }
        let exchange = read::<32>(&target.identity_dh_pub_key_base64)?;
        t.execute("INSERT INTO device_identity(id,traveler_id,signing,exchange,state) VALUES($1,$2,$3,$4,$5)",&[&id,&user,&&key[..],&&exchange[..],&state]).await?;
    } else if action != "requestRecovery" {
        t.execute(
            "UPDATE device_identity SET state=$3,changed=now() WHERE id=$1 AND traveler_id=$2",
            &[&id, &user, &state],
        )
        .await?;
    }
    let mut out=record(t,Some(user),user,action,json!({"signer":signer,"device":id,"state":state,"nonce":nonce,"fingerprint":target.fingerprint()?})).await?;
    out["state"] = json!(state);
    if action == "requestRecovery" {
        let request = Uuid::new_v4();
        t.execute("INSERT INTO device_recovery(id,traveler_id,device_id,revision,expires) VALUES($1,$2,$3,$4,now()+interval '30 minutes')",&[&request,&user,&id,&(rev+1)]).await?;
        out["request"] = json!(request);
    }
    Ok(out)
}

/// The browser worker owns the local key. A business page may only propose
/// removal of a device that has already left the active trust roster.
pub(crate) async fn clear_device(
    t: &deadpool_postgres::Transaction<'_>,
    instance: Uuid,
    user: Uuid,
    auth: &Value,
) -> Res<Value> {
    fresh(auth["authenticated"].as_u64())?;
    let target: PublicDevice = serde_json::from_value(auth["data"]["target"].clone()).map_err(|_| bad())?;
    target.check(instance, user)?;
    let rev = revision(t, user).await?;
    let device = target.device_id;
    if t.query_opt(
        "SELECT 1 FROM device_identity WHERE traveler_id=$1 AND id=$2 AND state<>'revoked'",
        &[&user, &device],
    ).await?.is_some() {
        return Err(stale());
    }
    let fingerprint = target.fingerprint()?;
    let identity = (instance, user, "traveler");
    let detail = json!({
        "action":"clear", "device":device, "signer":device,
        "fingerprint":fingerprint, "revision":rev.to_string(),
    });
    if auth["command"] == "openCloudManage" {
        return confirmation::propose(t, identity, auth, "device", device, detail).await;
    }
    let nonce = hotel::id(&auth["data"], "nonce")?;
    confirmation::consume(t, identity, auth, "device", device, detail).await?;
    Ok(json!({"cleared":device,"fingerprint":fingerprint,"nonce":nonce}))
}

pub(crate) async fn operator(
    t: &deadpool_postgres::Transaction<'_>,
    instance: Uuid,
    admin: Uuid,
    cmd: &str,
    d: &Value,
    auth: &Value,
) -> Res<Value> {
    if cmd == "deviceRecoveries" {
        let mut requests = vec![];
        for row in t.query("SELECT r.id AS request,r.traveler_id,t.name,r.expires::text,d.id,d.signing,d.exchange FROM device_recovery r
          JOIN device_identity d ON d.id=r.device_id AND d.traveler_id=r.traveler_id JOIN traveler t ON t.id=r.traveler_id AND t.trust_revision=r.revision
          WHERE d.state='pending' AND t.enabled AND r.expires>clock_timestamp() ORDER BY r.requested LIMIT 200",&[]).await?{
            let user=row.get("traveler_id");
            let device=PublicDevice::from_row(instance,user,&row);
            requests.push(json!({"request":row.get::<_,Uuid>("request"),"user":user,"name":row.get::<_,&str>("name"),
                "device":device.device_id,"fingerprint":device.fingerprint()?,"expires":row.get::<_,&str>("expires")}));
        }
        return Ok(json!(requests));
    }
    fresh(auth["authenticated"].as_u64())?;
    let proposal = if cmd == "openCloudManage" { &d["recovery"] } else { d };
    let review = review_recovery(t, instance, Some(admin), proposal).await?;
    let detail = json!({
        "user":review.device.user_id, "device":review.device.device_id,
        "fingerprint":review.fingerprint, "reason":review.reason,
    });
    let identity = (instance, admin, "admin");
    if cmd == "openCloudManage" {
        return confirmation::propose(t, identity, auth, "recovery", review.request, detail).await;
    }
    confirmation::consume(t, identity, auth, "recovery", review.request, detail).await?;
    recover(t, Some(admin), review).await
}
struct Review {
    request: Uuid,
    device: PublicDevice,
    fingerprint: String,
    reason: String,
}
async fn review_recovery(
    t: &Transaction<'_>,
    instance: Uuid,
    admin: Option<Uuid>,
    d: &Value,
) -> Res<Review> {
    let request = hotel::id(d, "request")?;
    let user = hotel::id(d, "user")?;
    if admin == Some(user) {
        return Err(Fault(403, "INDEPENDENT_REVIEW_REQUIRED"));
    }
    let reason = d["reason"]
        .as_str()
        .map(str::trim)
        .filter(|s| (8..=512).contains(&s.len()) && !s.chars().any(char::is_control))
        .ok_or_else(bad)?;
    let rev = revision(t, user).await?;
    let row=t.query_opt("SELECT d.id,d.signing,d.exchange FROM device_recovery r JOIN device_identity d ON d.id=r.device_id AND d.traveler_id=r.traveler_id
        WHERE r.id=$1 AND d.traveler_id=$2 AND r.revision=$3 AND d.state='pending' AND r.expires>clock_timestamp() FOR UPDATE",&[&request,&user,&rev]).await?.ok_or_else(stale)?;
    let target = PublicDevice::from_row(instance, user, &row);
    let fp = target.fingerprint()?;
    if d["fingerprint"] != fp || d["confirm"] != "RESET DEVICE TRUST" {
        return Err(bad());
    }
    Ok(Review { request, device: target, fingerprint: fp, reason: reason.to_owned() })
}
async fn recover(
    t: &Transaction<'_>,
    admin: Option<Uuid>,
    review: Review,
) -> Res<Value> {
    let Review { request, device: target, fingerprint: fp, reason } = review;
    let user = target.user_id;
    let changes=t.execute("UPDATE device_identity SET state='revoked',changed=now() WHERE traveler_id=$1 AND id<>$2 AND state<>'revoked'",&[&user,&target.device_id]).await?;
    t.execute(
        "UPDATE device_identity SET state='trusted',changed=now() WHERE traveler_id=$1 AND id=$2",
        &[&user, &target.device_id],
    )
    .await?;
    let action = if admin.is_some() {
        "adminDeviceRecovery"
    } else {
        "ownerDeviceRecovery"
    };
    record(t,admin,user,action,json!({"request":request,"device":target.device_id,"revoked":changes,"reason":reason,"fingerprint":fp})).await
}

/// Local server owner path. The operator needs the deployment's private database
/// credentials and the exact reviewed request. No HTTP or recovery-code equivalent.
pub async fn owner_request() -> Res<()> {
    use std::io::Read;
    use tokio_postgres::NoTls;
    let mut data = Vec::new();
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut data)
        .map_err(|_| bad())?;
    if data.len() > 4096 {
        return Err(bad());
    }
    let input: Value = serde_json::from_slice(&data).map_err(|_| bad())?;
    let cfg = required("DATABASE_URL")
        .parse::<tokio_postgres::Config>()
        .map_err(|_| bad())?;
    for host in cfg.get_hosts() {
        match host {
            tokio_postgres::config::Host::Tcp(s) if !matches!(s.as_str(), "127.0.0.1" | "::1") => {
                return Err(denied());
            }
            _ => (),
        }
    }
    let instance = required("HOTEL_ID").parse::<Uuid>().map_err(|_| bad())?;
    if hotel::id(&input, "instance")? != instance {
        return Err(denied());
    }
    let (mut db, stream) = cfg.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = stream.await;
    });
    let tx = db.transaction().await?;
    tx.query_opt("SELECT id FROM hotel_instance WHERE id=$1", &[&instance])
        .await?
        .ok_or_else(denied)?;
    let review = review_recovery(&tx, instance, None, &input).await?;
    recover(&tx, None, review).await?;
    tx.commit().await?;
    Ok(())
}
