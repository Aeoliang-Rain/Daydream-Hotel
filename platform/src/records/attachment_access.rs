//! The file owner authorizes independent readers and a finite ceiling of
//! possible readers of one live record. Neither path confers write access.
use super::*;
use crate::{control, files, hotel::id};
const MISSING: Fault = Fault(404, "FILE_NOT_FOUND");
const STALE_POLICY: Fault = Fault(409, "FILE_POLICY_CHANGED");
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    command: String,
    id: Uuid,
    revision: i64,
    independent: Vec<Uuid>,
    linked: Option<Uuid>,
    ceiling: Vec<Uuid>,
}
struct Access<'a> {
    actor: Uuid,
    app: Uuid,
    epoch: i64,
    manifest: &'a Value,
    package: &'a str,
}
impl Access<'_> {
    async fn allowed(&self, t: &Transaction<'_>, cap: &str) -> Res<()> {
        let (uid, app) = (self.actor, self.app);
        control::allowed(t, uid, Some(app), cap).await?;
        t.query_opt("SELECT FROM program_grant WHERE traveler_id=$1 AND dream_id=$2 AND package=$3 AND cap=$4 FOR SHARE",&[&uid,&app,&self.package,&cap]).await?.ok_or(DENY)?;
        Ok(())
    }
    async fn check_record(&self, t: &Transaction<'_>, owner: Uuid, linked: Uuid) -> Res<()> {
        let app = self.app;
        let row=t.query_opt("SELECT resource,collection FROM managed_item WHERE id=$1 AND owner=$2 AND dream=$3",&[&linked,&owner,&app]).await?.ok_or(MISSING)?;
        let db: &str = row.get(0);
        let resource = self.manifest["resources"]
            .as_array()
            .and_then(|a| a.iter().find(|r| r["id"] == db))
            .ok_or(MISSING)?;
        direct_access(resource)?;
        let data = json!({"epoch":self.epoch,"resource":db,"digest":self.package});
        let ctx = context(t, self.actor, app, self.epoch, self.manifest, &data).await?;
        if ctx.table(row.get(1))?.share == Sharing::Personal {
            return Err(MISSING);
        }
        ctx.lock(t, false).await?;
        t.query_opt("SELECT FROM managed_item i JOIN live_record_size l ON (l.traveler_id,l.dream_id,l.k)=(i.owner,i.dream,i.ledger)
          WHERE i.id=$1 AND i.owner=$2 AND i.dream=$3 AND (i.owner=$4 OR $5=ANY(i.readers)) FOR SHARE OF i",
          &[&linked,&owner,&app,&self.actor,&ctx.member]).await?.ok_or(MISSING)?;
        self.allowed(t, "read").await
    }
    async fn set(&self, t: &Transaction<'_>, op: &Value) -> Res<Value> {
        let c: Change = serde_json::from_value(op.clone()).map_err(|_| BAD)?;
        if c.command != "fileShare"
            || c.revision < 0
            || c.independent.len() > 32
            || c.ceiling.len() > 32
            || (c.linked.is_none() && !c.ceiling.is_empty())
            || [&c.independent, &c.ceiling]
                .iter()
                .any(|v| v.iter().collect::<BTreeSet<_>>().len() != v.len())
        {
            return Err(BAD);
        }
        let (uid, app) = (self.actor, self.app);
        let members: Vec<_> = c
            .independent
            .iter()
            .chain(&c.ceiling)
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if c.linked.is_some() || !members.is_empty() {
            self.allowed(t, "write").await?;
        }
        if let Some(linked) = c.linked {
            self.check_record(t, uid, linked).await?;
        }
        if !members.is_empty()
            && t.query(
                "SELECT FROM app_member m JOIN traveler a ON a.id=m.account AND a.enabled
            JOIN grants_v2 g ON g.traveler_id=m.account AND g.dream_id=m.dream AND g.cap='open'
            WHERE m.dream=$1 AND m.member=ANY($2) AND m.account<>$3 FOR SHARE OF m,g,a",
                &[&app, &members, &uid],
            )
            .await?
            .len()
                != members.len()
        {
            return Err(DENY);
        }
        // Compare-and-set both the first grant and subsequent revocations.
        let revision:i64=t.query_opt("INSERT INTO managed_file_permission AS p(file_id,revision,independent,linked,ceiling)
            SELECT $1,1,$2,$3,$4 WHERE $5::bigint=0 OR EXISTS (SELECT FROM managed_file_permission WHERE file_id=$1)
            ON CONFLICT(file_id) DO UPDATE SET revision=p.revision+1,independent=excluded.independent,linked=excluded.linked,
            ceiling=excluded.ceiling WHERE p.revision=$5 RETURNING revision",
            &[&c.id,&c.independent,&c.linked,&c.ceiling,&c.revision]).await?.ok_or(STALE_POLICY)?.get(0);
        let detail = json!({"dream":app,"revision":revision,"recipients":members.len(),"linked":c.linked.is_some()});
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,'fileShare',$2)",
            &[&uid, &detail],
        )
        .await?;
        Ok(json!({"revision":revision}))
    }
}

pub(crate) async fn run(
    t: &Transaction<'_>,
    scope: (Uuid, Uuid, i64),
    manifest: &Value,
    data: &Value,
    folder: Uuid,
    fetch_plan: &mut Option<files::FetchPlan>,
) -> Res<Value> {
    let (uid, app, epoch) = scope;
    let access = Access {
        actor: uid,
        app,
        epoch,
        manifest,
        package: data["digest"].as_str().ok_or(BAD)?,
    };
    let op = &data["operation"];
    let file = id(op, "id")?;
    if !op["recordKey"].is_null() {
        return Err(BAD);
    }
    let row=t.query_opt("SELECT a.traveler_id,a.name FROM visible_attachment a JOIN cloud_folder f ON f.file_id=a.id
        JOIN grants_v2 g ON g.dream_id=a.dream_id AND g.traveler_id=a.traveler_id AND g.cap='open'
        JOIN traveler p ON p.id=a.traveler_id AND p.enabled
        WHERE a.id=$1 AND a.dream_id=$2 AND f.object_id=$3 AND a.record_key IS NULL AND a.kind<>'application/ciphertext'
        AND NOT EXISTS(SELECT FROM legal_restriction WHERE account=a.traveler_id)
        AND NOT EXISTS(SELECT FROM secure_media WHERE file_id=a.id) FOR SHARE OF a,f,g,p",
        &[&file,&app,&folder]).await?.ok_or(MISSING)?;
    let owner: Uuid = row.get(0);
    if op["command"] == "fileRead" {
        if owner != uid {
            let acl=t.query_opt("SELECT m.member=ANY(p.independent), CASE WHEN m.member=ANY(p.ceiling) THEN p.linked END,p.revision
            FROM managed_file_permission p JOIN app_member m ON m.account=$2 AND m.dream=$3
            WHERE p.file_id=$1 FOR SHARE OF m",&[&file,&uid,&app]).await?.ok_or(MISSING)?;
            if !acl.get::<_, bool>(0) {
                let record = acl.get::<_, Option<Uuid>>(1).ok_or(MISSING)?;
                access.check_record(t, owner, record).await?;
            }
            // Take the grant lock after any linked-record lock, as deletion
            // takes the same order. Never fetch under a replaced policy.
            t.query_opt(
                "SELECT FROM managed_file_permission WHERE file_id=$1 AND revision=$2 FOR SHARE",
                &[&file, &acl.get::<_, i64>(2)],
            )
            .await?
            .ok_or(MISSING)?;
        }
        *fetch_plan = Some(files::plan_fetch(t, owner, app, op).await?);
        return Ok(Value::Null);
    }
    if owner != uid {
        return Err(MISSING);
    }
    if op["command"] == "fileShare" {
        return access.set(t, op).await;
    }
    let sql="SELECT jsonb_build_object('revision',coalesce(revision,0),'independent',coalesce(independent,'{}'),
           'linked',linked,'ceiling',coalesce(ceiling,'{}'),'name',$2::text)
           FROM (SELECT 1) s LEFT JOIN managed_file_permission ON file_id=$1";
    Ok(t.query_one(sql, &[&file, &row.get::<_, &str>(1)])
        .await?
        .get(0))
}
