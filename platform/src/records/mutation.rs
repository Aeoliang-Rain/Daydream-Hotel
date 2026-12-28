use super::*;
mod merge;
pub(crate) use merge::{Merge, PreparedMerge};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    kind: String,
    request: Uuid,
    actions: Vec<Change>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Change {
    Create {
        table: String,
        values: Value,
    },
    Update {
        table: String,
        id: Uuid,
        revision: Option<String>,
        #[serde(default)]
        overwrite: bool,
        values: Value,
    },
    Delete {
        table: String,
        id: Uuid,
        revision: String,
    },
    Share {
        table: String,
        id: Uuid,
        revision: String,
        readers: Vec<Uuid>,
        writers: Vec<Uuid>,
    },
    KvSet {
        key: String,
        value: Value,
        revision: Option<String>,
        #[serde(default)]
        overwrite: bool,
    },
    KvDelete {
        key: String,
        revision: String,
    },
}
struct Item {
    id: Uuid,
    owner: Uuid,
    ledger: String,
    readers: Vec<Uuid>,
    writers: Vec<Uuid>,
    acl: i64,
}
impl Item {
    fn fresh(ctx: &Context<'_>) -> Self {
        let id = Uuid::new_v4();
        Self {
            id,
            owner: ctx.actor,
            ledger: format!("@record/{id}"),
            readers: vec![],
            writers: vec![],
            acl: 0,
        }
    }
    async fn load(t: &Transaction<'_>, ctx: &Context<'_>, table: &str, id: Uuid) -> Res<Self> {
        let r = t
            .query_opt(
                "SELECT owner,ledger,readers,writers,grant_version FROM managed_item
          WHERE dream=$1 AND resource=$2 AND collection=$3 AND id=$4
            AND (owner=$5 OR EXISTS(SELECT 1 FROM traveler p JOIN grants_v2 g ON g.traveler_id=p.id
               WHERE p.id=managed_item.owner AND p.enabled AND g.dream_id=$1 AND g.cap='open'
                 AND NOT EXISTS(SELECT 1 FROM legal_restriction r WHERE r.account=p.id)))
          FOR UPDATE",
                &[&ctx.app, &ctx.db, &table, &id, &ctx.actor],
            )
            .await?
            .ok_or(DENY)?;
        Ok(Self {
            id,
            owner: r.get(0),
            ledger: r.get(1),
            readers: r.get(2),
            writers: r.get(3),
            acl: r.get(4),
        })
    }
    async fn create(
        t: &Transaction<'_>,
        ctx: &Context<'_>,
        table: &str,
        alias: Option<&str>,
    ) -> Res<Self> {
        let record = Self::fresh(ctx);
        t.execute(
            "INSERT INTO managed_item(id,dream,resource,collection,owner,ledger,alias)
          VALUES($1,$2,$3,$4,$5,$6,$7)",
            &[
                &record.id,
                &ctx.app,
                &ctx.db,
                &table,
                &ctx.actor,
                &record.ledger,
                &alias,
            ],
        )
        .await?;
        Ok(record)
    }
    async fn fetch(&self, t: &Transaction<'_>, ctx: &Context<'_>) -> Res<(i64, Value)> {
        let row =
            history::apply(t, self.owner, ctx.app, "read", &json!({"key":self.ledger})).await?;
        Ok((row["revision"].as_i64().ok_or(BAD)?, row["value"].clone()))
    }
    fn expect(&self, revision_id: i64, expected: Option<&str>, overwrite: bool) -> Res<()> {
        if overwrite && expected.is_some() {
            return Err(BAD);
        }
        if !overwrite && expected != Some(&revision(self.id, revision_id, self.acl)) {
            return Err(Fault(409, "WRITE_CONFLICT"));
        }
        Ok(())
    }
    fn reply(&self, change: i64) -> Value {
        json!({"id":self.id,"revision":revision(self.id,change,self.acl)})
    }
    async fn save(
        &self,
        t: &Transaction<'_>,
        ctx: &Context<'_>,
        rev: i64,
        value: Option<Value>,
    ) -> Res<Value> {
        if self.owner != ctx.actor {
            // Shared mutations consume the owner's live budget. Its other
            // concurrent writes already lock the owner row in hotel::api.
            t.query_opt(
                "SELECT 1 FROM traveler p JOIN grants_v2 g ON g.traveler_id=p.id
                  WHERE p.id=$1 AND p.enabled AND g.dream_id=$2 AND g.cap='open'
                    AND NOT EXISTS(SELECT 1 FROM legal_restriction WHERE account=$1)
                  FOR UPDATE OF p SKIP LOCKED FOR SHARE OF g SKIP LOCKED",
                &[&self.owner, &ctx.app],
            )
            .await?
            .ok_or(Fault(409, "OWNER_BUSY"))?;
        }
        if value.as_ref().is_some_and(|v| v.to_string().len() > 16384) {
            return Err(SIZE);
        }
        let op = if value.is_some() { "write" } else { "delete" };
        let reply = history::apply(
            t,
            self.owner,
            ctx.app,
            op,
            &json!({"key":self.ledger,"value":value,"request":Uuid::new_v4(),"revision":rev}),
        )
        .await?;
        Ok(self.reply(reply["revision"].as_i64().ok_or(BAD)?))
    }
}
pub(super) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 96
        && !key.starts_with('@')
        && !key.chars().any(char::is_control)
}
async fn kv(
    t: &Transaction<'_>,
    ctx: &Context<'_>,
    label: &str,
    value: Option<&Value>,
    expected: Option<&str>,
    overwrite: bool,
) -> Res<Value> {
    if !ctx.schema.kv || !valid_key(label) || (overwrite && expected.is_some()) {
        return Err(BAD);
    }
    if let Some(v) = value
        && (v.is_null() || !schema::bounded(v, 0))
    {
        return Err(BAD);
    }
    let old=t.query_opt("SELECT id FROM managed_item WHERE dream=$1 AND resource=$2 AND owner=$3 AND collection='' AND alias=$4",&[&ctx.app,&ctx.db,&ctx.actor,&label]).await?;
    let item = match old {
        Some(r) => Item::load(t, ctx, "", r.get(0)).await?,
        None if value.is_some() && expected.is_none() => {
            Item::create(t, ctx, "", Some(label)).await?
        }
        _ => return Err(Fault(409, "WRITE_CONFLICT")),
    };
    let (rev, previous) = item.fetch(t, ctx).await?;
    if previous.is_null() {
        if value.is_none() || expected.is_some() {
            return Err(Fault(409, "WRITE_CONFLICT"));
        }
    } else {
        item.expect(rev, expected, overwrite)?;
    }
    item.save(t, ctx, rev, value.cloned()).await
}
async fn change(t: &Transaction<'_>, ctx: &Context<'_>, action: &Change) -> Res<Value> {
    let (table, id) = match action {
        Change::KvSet {
            key,
            value,
            revision,
            overwrite,
        } => return kv(t, ctx, key, Some(value), revision.as_deref(), *overwrite).await,
        Change::KvDelete { key, revision } => {
            return kv(t, ctx, key, None, Some(revision), false).await;
        }
        Change::Create { table, values } => {
            ctx.table(table)?.validate(values, true, true)?;
            let item = Item::create(t, ctx, table, None).await?;
            return item.save(t, ctx, 0, Some(values.clone())).await;
        }
        Change::Update { table, id, .. }
        | Change::Delete { table, id, .. }
        | Change::Share { table, id, .. } => (table, *id),
    };
    let definition = ctx.table(table)?;
    let mut item = Item::load(t, ctx, table, id).await?;
    let own = item.owner == ctx.actor;
    if !own
        && (!matches!(action, Change::Update { .. })
            || definition.share != Sharing::Write
            || !item.writers.contains(&ctx.member)
            || !item.readers.contains(&ctx.member))
    {
        return Err(DENY);
    }
    let (rev, mut previous) = item.fetch(t, ctx).await?;
    if previous.is_null() {
        return Err(DENY);
    }
    match action {
        Change::Update {
            values,
            revision,
            overwrite,
            ..
        } => {
            if *overwrite && !definition.overwrite {
                return Err(DENY);
            }
            item.expect(rev, revision.as_deref(), *overwrite)?;
            definition.validate(values, own, false)?;
            previous
                .as_object_mut()
                .ok_or(BAD)?
                .extend(values.as_object().ok_or(BAD)?.clone());
            definition.validate(&previous, true, true)?;
            item.save(t, ctx, rev, Some(previous)).await
        }
        Change::Delete { revision, .. } => {
            item.expect(rev, Some(revision), false)?;
            item.save(t, ctx, rev, None).await
        }
        Change::Share {
            revision,
            readers,
            writers,
            ..
        } => {
            item.expect(rev, Some(revision), false)?;
            if definition.share == Sharing::Personal
                || (!writers.is_empty() && definition.share != Sharing::Write)
            {
                return Err(DENY);
            }
            if readers.len() > 32
                || writers.len() > 32
                || readers.contains(&ctx.member)
                || writers.iter().any(|r| !readers.contains(r))
                || writers.iter().collect::<BTreeSet<_>>().len() != writers.len()
            {
                return Err(BAD);
            }
            let members=t.query("SELECT m.member FROM app_member m JOIN traveler p ON p.id=m.account AND p.enabled
             JOIN grants_v2 g ON g.traveler_id=m.account AND g.dream_id=m.dream AND g.cap='open'
             WHERE m.dream=$1 AND m.member=ANY($2)
               AND NOT EXISTS(SELECT 1 FROM legal_restriction WHERE account=m.account)
             FOR SHARE OF m,g",&[&ctx.app,readers]).await?;
            if members.len() != readers.len() {
                return Err(DENY);
            }
            item.acl=t.query_one("UPDATE managed_item SET readers=$1,writers=$2,grant_version=grant_version+1 WHERE id=$3 RETURNING grant_version",
                &[readers,writers,&id]).await?.get(0);
            Ok(item.reply(rev))
        }
        _ => Err(BAD),
    }
}
pub(super) async fn commit(t: &Transaction<'_>, ctx: &Context<'_>, op: &Value) -> Res<Value> {
    let batch: Batch = serde_json::from_value(op.clone()).map_err(|_| BAD)?;
    if batch.kind != "commit"
        || batch.request.is_nil()
        || batch.actions.is_empty()
        || batch.actions.len() > 16
    {
        return Err(BAD);
    }
    ctx.meter(t, batch.actions.len() as i32).await?;
    let hash = fingerprint(&json!([ctx.session, op]));
    let key: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
        &[&ctx.actor, &ctx.app, &batch.request];
    if let Some(row)=t.query_opt("SELECT fingerprint,result FROM managed_receipt WHERE actor=$1 AND dream=$2 AND request=$3",key).await?{
        if row.get::<_,String>(0)!=hash{return Err(Fault(409,"IDEMPOTENCY_CONFLICT"));}
        // Receipts contain only IDs and the original opaque versions. Never
        // replay a prior read or supply the current record on a retry.
        let mut result:Value=row.get(1);
        result["replay"]=json!(true);
        return Ok(result);
    }
    let mut values = Vec::new();
    for action in &batch.actions {
        values.push(change(t, ctx, action).await?);
    }
    let result = json!({"changes":values,"replay":false});
    t.execute("INSERT INTO managed_receipt(actor,dream,request,fingerprint,result) VALUES ($1,$2,$3,$4,$5)",
      &[&ctx.actor,&ctx.app,&batch.request,&hash,&result]).await?;
    let detail = json!({"dream":ctx.app,"resource":ctx.db,"request":batch.request,"count":values.len(),"epoch":ctx.epoch});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES ($1,'recordCommit',$2)",
        &[&ctx.actor, &detail],
    )
    .await?;
    Ok(result)
}
