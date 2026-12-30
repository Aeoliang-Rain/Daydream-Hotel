//! Versioned device-encrypted storage. Data and original wrapped keys follow
//! the existing journal. Access and subsequent grants use live membership.
//! Restore cannot bring back a revoked device or a prior admission.
use crate::{Fault, Res, files, history, hotel::id, secure, volume::Volume};
use daydream_device::{Device, StorageBody, StorageGrant, StoragePacket};
use serde_json::{Value, json};
use deadpool_postgres::Transaction;
use uuid::Uuid;

const INVALID: Fault = Fault(400, "INVALID_ENCRYPTED_OBJECT");
const DENIED: Fault = Fault(403, "STORAGE_DENIED");
const STALE: Fault = Fault(409, "ENCRYPTED_OBJECT_CHANGED");
const MISSING: Fault = Fault(409, "MISSING_KEY");
const INTEGRITY: Fault = Fault(409, "ENCRYPTED_OBJECT_UNREADABLE");
const ABSENT: Fault = Fault(404, "NOT_FOUND");

pub(crate) fn access(folder: bool, command: &str) -> Res<(bool, &'static str)> {
    let write = if folder { "fileUpload" } else { "write" };
    match command {
        "vaultGet" => Ok((true, if folder { "fileRead" } else { "read" })),
        "vaultDelete" => Ok((false, if folder { "fileDelete" } else { "write" })),
        "vaultPrepare" | "vaultPut" | "vaultManage" | "vaultTargets" | "vaultRelease" => {
            Ok((false, write))
        }
        "fileBegin" | "filePart" | "fileCommit" | "fileAbort" if folder => Ok((false, write)),
        _ => Err(DENIED),
    }
}
fn uuid(s: &str) -> Res<Uuid> {
    s.parse().map_err(|_| INVALID)
}
fn packet(v: &Value) -> Res<StoragePacket> {
    let p: StoragePacket = serde_json::from_value(v.clone()).map_err(|_| INVALID)?;
    if json!(&p) != *v {
        return Err(INVALID);
    }
    Ok(p)
}
struct Object<'a> {
    instance: Uuid,
    owner: Uuid,
    actor: Uuid,
    app: Uuid,
    epoch: i64,
    resource: &'a str,
    package: &'a str,
    session: Option<Uuid>,
    folder: bool,
    object: Uuid,
    item: Uuid,
    device: Uuid,
    ledger: String,
}
struct Version {
    value: StoragePacket,
    id: Uuid,
    number: i64,
    acl_revision: i64,
}
struct Recipient {
    admission: Uuid,
    device: Device,
}
impl Recipient {
    fn json(&self) -> Value {
        json!({"admission":self.admission,"device":self.device})
    }
}
async fn account(t: &Transaction<'_>, app: Uuid, member: Uuid) -> Res<Uuid> {
    Ok(t.query_opt(
        "SELECT account FROM app_member WHERE dream=$1 AND member=$2 FOR SHARE",
        &[&app, &member],
    )
    .await?
    .ok_or(DENIED)?
    .get(0))
}
// Pin a multi-part read to the same current version on every approved poll.
pub(crate) async fn read_head(
    t: &Transaction<'_>,
    actor: Uuid,
    app: Uuid,
    object: Uuid,
    op: &Value,
) -> Res<Option<String>> {
    let owner = if op["ownerMember"].is_null() {
        actor
    } else {
        account(t, app, id(op, "ownerMember")?).await?
    };
    let item = id(op, "item")?;
    let ledger = format!("@sealed/storage/{object}/{item}");
    t.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,7))",
        &[&format!("{owner}/{ledger}")],
    )
    .await?;
    Ok(t.query_opt("SELECT digest FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k=$3 ORDER BY change_id DESC LIMIT 1", &[&owner,&app,&ledger]).await?.and_then(|row|row.get(0)))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    t: &Transaction<'_>,
    disk: &Volume,
    (instance, actor, app, epoch): (Uuid, Uuid, Uuid, i64),
    object: Uuid,
    db: &Value,
    op: &Value,
    session: Option<Uuid>,
    package: &str,
    stage: &mut files::FileStage,
    fetch_plan: &mut Option<files::FetchPlan>,
) -> Res<Value> {
    let command = op["command"].as_str().ok_or(INVALID)?;
    let folder = db["kind"] == "folder";
    access(folder, command)?;
    let device = id(op, "device")?;
    t.query_opt("SELECT 1 FROM device_identity WHERE id=$1 AND traveler_id=$2 AND state='trusted' FOR SHARE",&[&device,&actor]).await?.ok_or(DENIED)?;
    if command.starts_with("file") {
        if command == "fileBegin"
            && (op["name"] != "sealed.bin"
                || !(43..=16 * 1024 * 1024).contains(&op["bytes"].as_i64().ok_or(INVALID)?))
        {
            return Err(INVALID);
        }
        return files::folder(
            t,
            disk,
            (actor, app, epoch),
            object,
            true,
            op,
            session,
            stage,
            fetch_plan,
        )
        .await;
    }
    let owner = if op["ownerMember"].is_null() {
        actor
    } else {
        if command != "vaultGet" {
            return Err(DENIED);
        }
        account(t, app, id(op, "ownerMember")?).await?
    };
    let item = id(op, "item")?;
    let ledger = format!("@sealed/storage/{object}/{item}");
    t.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,7))",
        &[&format!("{owner}/{ledger}")],
    )
    .await?;
    let ctx = Object {
        instance,
        owner,
        actor,
        app,
        epoch,
        resource: db["id"].as_str().ok_or(INVALID)?,
        package,
        session,
        folder,
        object,
        item,
        device,
        ledger,
    };
    let head = history::apply(t, owner, app, "read", &json!({"key":ctx.ledger})).await?;
    let rev = head["revision"].as_i64().ok_or(INTEGRITY)?;
    let latest = if head["value"].is_null() {
        None
    } else {
        Some(id(&head["value"]["body"]["scope"], "revision").map_err(|_| INTEGRITY)?)
    };
    if command == "vaultPrepare" {
        if op["parent"] != json!(latest) {
            return Err(STALE);
        }
        return Ok(
            json!({"targets":ctx.recipients(t,None).await?.iter().map(Recipient::json).collect::<Vec<_>>()}),
        );
    }
    if command == "vaultPut" {
        return ctx.put(t, disk, op, rev, latest, stage).await;
    }
    let current = latest.ok_or(ABSENT)?;
    if command == "vaultManage" {
        let current_version = ctx.version(t, &Value::Null, current).await?;
        return ctx.manage(t, op, &current_version).await;
    }
    if command == "vaultDelete" {
        if id(op, "revision")? != current {
            return Err(STALE);
        }
        return ctx.delete(t, rev).await;
    }
    let version = ctx.version(t, op, current).await?;
    if command == "vaultGet" {
        return ctx.read(t, &version, op, fetch_plan).await;
    }
    let target = if op["member"].is_null() {
        owner
    } else {
        account(t, app, id(op, "member")?).await?
    };
    ctx.authorize(t, target, &version).await?;
    let peers = ctx.recipients(t, Some(target)).await?;
    if command == "vaultTargets" {
        return Ok(json!({"targets":peers.iter().map(Recipient::json).collect::<Vec<_>>()}));
    }
    if command != "vaultRelease" {
        return Err(DENIED);
    }
    let grants: Vec<StorageGrant> =
        serde_json::from_value(op["grants"].clone()).map_err(|_| INVALID)?;
    ctx.check_grants(t, &version.value.body, &grants, &peers)
        .await?;
    for grant in &grants {
        t.execute("INSERT INTO encrypted_release(version,recipient,admission,wrapper) VALUES($1,$2,$3,$4)
       ON CONFLICT(version,recipient) DO UPDATE SET admission=excluded.admission,wrapper=excluded.wrapper",
       &[&version.id,&uuid(&grant.recipient)?,&uuid(&grant.admission)?,&json!(grant)]).await?;
    }
    Ok(json!({"shared":grants.len()}))
}

impl Object<'_> {
    async fn recipients(&self, t: &Transaction<'_>, target: Option<Uuid>) -> Res<Vec<Recipient>> {
        let rows=t.query("SELECT d.id,d.signing,d.exchange,d.traveler_id,coalesce(a.admission,$1) FROM device_identity d
    JOIN traveler u ON u.id=d.traveler_id AND u.enabled LEFT JOIN encrypted_recipient a ON
    a.owner=$1 AND a.object_id=$2 AND a.item=$3 AND a.actor=d.traveler_id
    WHERE (d.traveler_id=$1 OR a.actor IS NOT NULL) AND ($4::uuid IS NULL OR d.traveler_id=$4)
    AND d.state='trusted' ORDER BY d.id LIMIT 33 FOR SHARE OF d",&[&self.owner,&self.object,&self.item,&target]).await?;
        if rows.is_empty() || rows.len() > 32 {
            return Err(Fault(409, "ROSTER_LIMIT"));
        }
        Ok(rows
            .iter()
            .map(|r| Recipient {
                device: secure::public(self.instance, r),
                admission: r.get(4),
            })
            .collect())
    }
    async fn device(&self, t: &Transaction<'_>, device: Uuid, owner: Uuid) -> Res<Device> {
        let row=t.query_opt("SELECT id,signing,exchange,traveler_id FROM device_identity WHERE id=$1 AND traveler_id=$2",&[&device,&owner]).await?.ok_or(MISSING)?;
        Ok(secure::public(self.instance, &row))
    }
    async fn check_grants(
        &self,
        t: &Transaction<'_>,
        body: &StorageBody,
        grants: &[StorageGrant],
        peers: &[Recipient],
    ) -> Res<()> {
        let issuer = self.device(t, self.device, self.owner).await?;
        if grants.len() != peers.len() {
            return Err(STALE);
        }
        for (r, g) in peers.iter().zip(grants) {
            if r.admission != uuid(&g.admission)? || r.device.device_id != g.recipient {
                return Err(STALE);
            }
            g.verify(body, &issuer, &r.device).map_err(|_| INVALID)?;
        }
        Ok(())
    }
    async fn put(
        &self,
        t: &Transaction<'_>,
        disk: &Volume,
        op: &Value,
        rev: i64,
        latest: Option<Uuid>,
        stage: &mut files::FileStage,
    ) -> Res<Value> {
        let p = packet(&op["packet"])?;
        let b = &p.body;
        let s = &b.scope;
        let revision = uuid(&s.revision)?;
        let parent = s.parent.as_deref().map(uuid).transpose()?;
        let author = self.device(t, self.device, self.owner).await?;
        b.verify(&author).map_err(|_| INVALID)?;
        if s.location != "cloud"
            || s.resource != self.resource
            || uuid(&s.item)? != self.item
            || uuid(&s.app)? != self.app
            || s.epoch != self.epoch.to_string()
            || (s.kind == "folder") != self.folder
        {
            return Err(INVALID);
        }
        let payload = &op["packet"];
        let digest = crate::digest(&serde_json::to_vec(payload).map_err(|_| INVALID)?);
        if let Some(prior) = t
            .query_opt(
                "SELECT digest FROM encrypted_edition WHERE version=$1",
                &[&revision],
            )
            .await?
        {
            if latest == Some(revision) && prior.get::<_, String>(0) == digest {
                return Ok(json!({"revision":revision}));
            }
            return Err(STALE);
        }
        if parent != latest {
            return Err(STALE);
        }
        let peers = self.recipients(t, None).await?;
        self.check_grants(t, b, &p.grants, &peers).await?;
        let file = s.file.as_deref().map(uuid).transpose()?;
        if let Some(file) = file {
            files::publish_vault_file(
                t,
                disk,
                (self.owner, self.app, self.epoch),
                self.object,
                file,
                s.checksum.as_deref().ok_or(INVALID)?,
                self.session,
                &json!({"device":self.device,"item":self.item,"revision":revision,"parent":parent,"digest":self.package}),
                stage,
            )
            .await?;
        }
        let receipt = history::apply(
            t,
            self.owner,
            self.app,
            "write",
            &json!({"key":self.ledger,"value":payload,"request":revision,"revision":rev}),
        )
        .await?;
        let n = receipt["revision"].as_i64().ok_or(INTEGRITY)?;
        // A receipt for a version erased since the original write cannot
        // recreate its metadata or make a newly staged file visible.
        if n <= rev {
            return Err(STALE);
        }
        t.execute("INSERT INTO encrypted_edition(version,owner,object_id,item,parent,file_id,change_id,digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
      &[&revision,&self.owner,&self.object,&self.item,&parent,&file,&n,&digest]).await?;
        Ok(json!({"revision":revision}))
    }

    async fn version(&self, t: &Transaction<'_>, op: &Value, current: Uuid) -> Res<Version> {
        let wanted = if op["revision"].is_null() {
            current
        } else {
            id(op, "revision")?
        };
        // Follow only the branch reachable from the restored current snapshot.
        // A prior, abandoned future revision is never granted by a date check.
        let row=t.query_opt("WITH RECURSIVE chain AS (
       SELECT version,parent,change_id,digest FROM encrypted_edition
       WHERE owner=$1 AND object_id=$2 AND item=$3 AND version=$4 UNION ALL
       SELECT e.version,e.parent,e.change_id,e.digest FROM encrypted_edition e JOIN chain c ON e.version=c.parent
       WHERE e.owner=$1 AND e.object_id=$2 AND e.item=$3 AND e.change_id<c.change_id AND c.version<>$5)
       SELECT c.change_id,c.digest,b.payload,b.replica,e.acl_revision FROM chain c JOIN encrypted_edition e ON e.version=c.version JOIN journal j ON j.change_id=c.change_id AND j.digest=c.digest
       JOIN record_blob b ON b.digest=c.digest WHERE c.version=$5 AND j.traveler_id=$1 AND j.dream_id=$6 AND j.k=$7",
       &[&self.owner,&self.object,&self.item,&current,&wanted,&self.app,&self.ledger]).await?.ok_or(ABSENT)?;
        let raw = history::verified(row.get(1), row.get(2), row.get(3))?;
        let item: StoragePacket = serde_json::from_slice(&raw).map_err(|_| INTEGRITY)?;
        let s = &item.body.scope;
        if uuid(&s.revision)? != wanted
            || uuid(&s.item)? != self.item
            || s.resource != self.resource
            || uuid(&s.app)? != self.app
            || s.location != "cloud"
        {
            return Err(INTEGRITY);
        }
        Ok(Version {
            value: item,
            id: wanted,
            number: row.get(0),
            acl_revision: row.get(4),
        })
    }
    async fn authorize(&self, t: &Transaction<'_>, user: Uuid, version: &Version) -> Res<Uuid> {
        if user == self.owner {
            return Ok(self.owner);
        }
        Ok(t.query_opt("SELECT admission FROM encrypted_recipient WHERE owner=$1 AND object_id=$2 AND item=$3
        AND actor=$4 AND ($5>boundary OR (history='current' AND snapshot=$6)
          OR (history='history' AND ((history_from_ms IS NULL AND history_until_ms IS NULL)
            OR EXISTS(SELECT 1 FROM encrypted_edition e WHERE e.version=$6
              AND e.created>=to_timestamp(history_from_ms::double precision/1000)
              AND e.created<to_timestamp(history_until_ms::double precision/1000))))) FOR SHARE",
        &[&self.owner,&self.object,&self.item,&user,&version.number,&version.id]).await?.ok_or(DENIED)?.get(0))
    }
    async fn read(
        &self,
        t: &Transaction<'_>,
        v: &Version,
        op: &Value,
        fetch_plan: &mut Option<files::FetchPlan>,
    ) -> Res<Value> {
        let admission = self.authorize(t, self.actor, v).await?;
        let b = &v.value.body;
        let author = self.device(t, uuid(&b.author)?, self.owner).await?;
        b.verify(&author).map_err(|_| INTEGRITY)?;
        let key = self.device.to_string();
        let token = admission.to_string();
        let grant = if let Some(g) = v
            .value
            .grants
            .iter()
            .find(|g| g.recipient == key && g.admission == token)
        {
            g.clone()
        } else {
            let extra:Value=t.query_opt("SELECT wrapper FROM encrypted_release WHERE version=$1 AND recipient=$2 AND admission=$3",&[&v.id,&self.device,&admission]).await?.ok_or(MISSING)?.get(0);
            serde_json::from_value(extra).map_err(|_| INTEGRITY)?
        };
        let issuer = self.device(t, uuid(&grant.issuer)?, self.owner).await?;
        let peer = self.device(t, self.device, self.actor).await?;
        if grant.admission != token {
            return Err(MISSING);
        }
        grant.verify(b, &issuer, &peer).map_err(|_| INTEGRITY)?;
        if !op["part"].is_null() {
            let file = uuid(b.scope.file.as_deref().ok_or(INVALID)?)?;
            let plan = files::plan_fetch(
                t,
                self.owner,
                self.app,
                &json!({"id":file,"part":op["part"]}),
            )
            .await?;
            if json!(plan.expected_checksum()) != json!(&b.scope.checksum) {
                return Err(INTEGRITY);
            }
            *fetch_plan = Some(plan);
            return Ok(Value::Null);
        }
        Ok(
            json!({"owner":self.owner,"counter":v.acl_revision.to_string(),"delivery":{"body":b,"author":author,"issuer":issuer,"grant":grant}}),
        )
    }
    async fn manage(&self, t: &Transaction<'_>, op: &Value, version: &Version) -> Res<Value> {
        // A stolen bearer alone cannot add recipients to future device writes.
        let current = version.id;
        let mut task = json!({"counter":version.acl_revision.to_string(),"epoch":self.epoch.to_string(),"member":op["member"],"history":op["history"]});
        let (from, until) = if let Some(range) = op.get("historyWindow") {
            let [from, until]: [i64; 2] = serde_json::from_value(range.clone()).map_err(|_| INVALID)?;
            if op["history"] != "history" || from < 0 || from >= until || until > 253_402_300_800_000 {
                return Err(INVALID);
            }
            // A window can neither be added nor removed after device confirmation.
            task["historyWindow"] = range.clone();
            (Some(from), Some(until))
        } else {
            (None, None)
        };
        let issuer = self.device(t, self.device, self.owner).await?;
        version
            .value
            .body
            .verify_access(
                &issuer,
                &task.to_string(),
                op["proof"].as_str().ok_or(DENIED)?,
            )
            .map_err(|_| DENIED)?;
        t.execute(
            "UPDATE encrypted_edition SET acl_revision=acl_revision+1 WHERE version=$1",
            &[&current],
        )
        .await?;
        let actor = account(t, self.app, id(op, "member")?).await?;
        let history = op["history"].as_str().ok_or(INVALID)?;
        if actor == self.owner || !matches!(history, "future" | "current" | "history" | "revoke") {
            return Err(INVALID);
        }
        if let Some(old)=t.query_opt("DELETE FROM encrypted_recipient WHERE owner=$1 AND object_id=$2 AND item=$3 AND actor=$4 RETURNING admission",
      &[&self.owner,&self.object,&self.item,&actor]).await?{
      let admission:Uuid=old.get(0);
      t.execute("DELETE FROM encrypted_release WHERE admission=$1",&[&admission]).await?;
   }
        if history != "revoke" {
            let n:i64=t.query_one("SELECT count(*) FROM encrypted_recipient WHERE owner=$1 AND object_id=$2 AND item=$3",&[&self.owner,&self.object,&self.item]).await?.get(0);
            if n >= 31 {
                return Err(Fault(409, "ROSTER_LIMIT"));
            }
            t.execute("INSERT INTO encrypted_recipient(owner,object_id,item,actor,history,snapshot,boundary,history_from_ms,history_until_ms) VALUES($1,$2,$3,$4,$5,$6,
        (SELECT max(change_id) FROM encrypted_edition WHERE owner=$1 AND object_id=$2 AND item=$3),$7,$8)",
        &[&self.owner,&self.object,&self.item,&actor,&history,&current,&from,&until]).await?;
        }
        t.execute("INSERT INTO event_log(actor,action,detail) VALUES($1,'encryptedAccess',$2)",&[&self.owner,&json!({"object":self.object,"item":self.item,"member":op["member"],"history":history,"historyWindow":op["historyWindow"]})]).await?;
        Ok(json!({"changed":true}))
    }
    async fn delete(&self, t: &Transaction<'_>, revision: i64) -> Res<Value> {
        if self.folder && t.query_opt("SELECT 1 FROM grants_v2 WHERE traveler_id=$1 AND dream_id=$2 AND cap='fileDelete' FOR SHARE",&[&self.owner,&self.app]).await?.is_none(){
      return Err(DENIED)
   }
        history::apply(
            t,
            self.owner,
            self.app,
            "delete",
            &json!({"key":self.ledger,"request":Uuid::new_v4(),"revision":revision}),
        )
        .await?;
        let keys: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
            &[&self.owner, &self.object, &self.item];
        if self.folder {
            t.execute("WITH deleted AS (INSERT INTO journal(traveler_id,dream_id,k,request_id)
         SELECT a.traveler_id,a.dream_id,a.ledger_key,gen_random_uuid() FROM visible_attachment a JOIN encrypted_edition e ON e.file_id=a.id
         WHERE e.owner=$1 AND e.object_id=$2 AND e.item=$3 RETURNING traveler_id,dream_id,k,change_id)
         INSERT INTO erase_barrier SELECT * FROM deleted ON CONFLICT(traveler_id,dream_id,k) DO UPDATE SET through_id=excluded.through_id",keys).await?;
        }
        t.execute(
            "DELETE FROM encrypted_recipient WHERE owner=$1 AND object_id=$2 AND item=$3",
            keys,
        )
        .await?;
        t.execute("DELETE FROM encrypted_release r USING encrypted_edition e WHERE e.owner=$1 AND e.object_id=$2 AND e.item=$3 AND e.version=r.version",keys).await?;
        t.execute(
            "DELETE FROM encrypted_edition WHERE owner=$1 AND object_id=$2 AND item=$3",
            keys,
        )
        .await?;
        Ok(json!({"removed":true}))
    }
}
