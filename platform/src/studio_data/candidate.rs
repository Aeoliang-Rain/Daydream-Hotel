use super::*;

#[derive(Default)]
struct Delta {
    added: usize,
    changed: usize,
    unchanged: usize,
    unmapped: usize,
    conflicts: usize,
    // Never persist a partially transformed dataset. The journal and, if
    // applicable, code publication become visible in a single commit.
    rows: Vec<(Uuid, String, Option<Vec<u8>>)>,
}
impl Delta {
    fn change(&mut self, exists: bool) {
        if exists {
            self.changed += 1
        } else {
            self.added += 1
        }
    }
    fn add<T: serde::Serialize>(&mut self, user: Uuid, k: String, item: &T) -> Res<()> {
        self.rows
            .push((user, k, Some(serde_json::to_vec(item).map_err(|_| BAD)?)));
        Ok(())
    }
    async fn append(self, t: &Transaction<'_>, app: Uuid) -> Res<()> {
        for group in self.rows.chunks(100) {
            let mut users = vec![];
            let mut keys = vec![];
            let mut hashes = vec![];
            let mut bodies = vec![];
            for (u, k, b) in group {
                users.push(*u);
                keys.push(k.as_str());
                hashes.push(b.as_deref().map(digest));
                bodies.push(b.as_deref());
            }
            t.execute("INSERT INTO record_blob SELECT h,b,b FROM unnest($1::text[],$2::bytea[]) AS input(h,b)
         WHERE h IS NOT NULL ON CONFLICT(digest) DO NOTHING",&[&hashes,&bodies]).await?;
            t.execute("INSERT INTO journal(traveler_id,dream_id,k,digest,request_id)
            SELECT u,$1,k,h,gen_random_uuid() FROM unnest($2::uuid[],$3::text[],$4::text[]) AS input(u,k,h)",
            &[&app,&users,&keys,&hashes]).await?;
        }
        Ok(())
    }
    async fn import(
        &mut self,
        t: &Transaction<'_>,
        a: &Access,
        d: &mut package::Dataset,
        doc: Document,
        mut predecoded: Option<std::collections::HashMap<String, Vec<u8>>>,
        source: &str,
    ) -> Res<()> {
        doc.check()?;
        if d.revision != 0 && (d.source != source || d.schema != doc.schema) {
            return Err(STALE);
        }
        d.source = source.into();
        d.schema = doc.schema;
        let mut seen = BTreeSet::new();
        let mut files = BTreeSet::new();
        let mut remaining_pixels = package::MAX_DOC_DECODED_PIXELS;
        for mut f in doc.files {
            if !files.insert(f.id.clone()) {
                return Err(BAD);
            }
            let bytes = if let Some(raw) = predecoded.as_mut().and_then(|m| m.remove(&f.id)) {
                raw
            } else {
                f.check(&mut remaining_pixels).await?
            };
            if d.files.get(&f.id) == Some(&f) {
                self.unchanged += 1;
                continue;
            }
            let old = d.files.insert(f.id.clone(), f.clone());
            self.change(old.is_some());
            f.content.clear();
            self.add(a.owner, format!("@content/file/{}", f.id), &f)?;
            let mut count = 0;
            for part in bytes.chunks(BLOCK) {
                self.rows.push((
                    a.owner,
                    format!("@content/part/{}/{count}", f.id),
                    Some(part.to_vec()),
                ));
                count += 1
            }
            if let Some(old) = old {
                for i in count..old.bytes.div_ceil(BLOCK) {
                    self.rows
                        .push((a.owner, format!("@content/part/{}/{i}", f.id), None))
                }
            }
        }
        for row in doc.records {
            row.check()?;
            if !seen.insert((row.member, row.id.clone()))
                || row.files.iter().any(|id| !d.files.contains_key(id))
            {
                return Err(BAD);
            }
            if let Some(member) = row.member {
                // Only an application-scoped, hotel-issued membership can bind
                // imported personal state. Never accept a traveler id, nickname
                // or a previous application's pseudonym.
                if !row.files.is_empty() {
                    return Err(BAD);
                }
                let Some(mapping)=t.query_opt("SELECT m.account FROM app_member m JOIN traveler u ON u.id=m.account WHERE m.dream=$1 AND m.member=$2 AND u.enabled FOR SHARE OF m",&[&a.app,&member]).await? else{self.unmapped+=1;continue};
                let user: Uuid = mapping.get(0);
                let k = format!("@member/{}/{}", digest(source.as_bytes()), row.id);
                if let Some(old)=t.query_opt("SELECT digest FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k=$3 ORDER BY change_id DESC LIMIT 1",&[&user,&a.app,&k]).await?{
               if old.get::<_,Option<String>>(0).as_deref()==Some(&digest(&serde_json::to_vec(&row).map_err(|_|BAD)?)){self.unchanged+=1}else{self.conflicts+=1}
               continue
            }
                self.add(user, k, &row)?;
                self.added += 1;
                continue;
            }
            if d.records.get(&row.id) == Some(&row) {
                self.unchanged += 1;
                continue;
            }
            self.add(a.owner, format!("@content/row/{}", row.id), &row)?;
            self.change(d.records.insert(row.id.clone(), row).is_some());
        }
        if d.files
            .keys()
            .any(|id| !d.records.values().any(|row| row.files.contains(id)))
        {
            return Err(BAD);
        }
        if d.records.len() > 5000
            || d.files.len() > 256
            || d.export(a, Uuid::nil())?.len() + 36 > MAX
        {
            return Err(Fault(413, "DATA_PACKAGE_TOO_LARGE"));
        }
        Ok(())
    }
    async fn migrate(
        &mut self,
        s: &Hotel,
        t: &Transaction<'_>,
        a: &Access,
        d: &mut package::Dataset,
        r: &Value,
    ) -> Res<()> {
        package::rules(r)?;
        if r["from"] != d.schema {
            return Err(STALE);
        }
        if let Some(h) = r["package"].as_str() {
            a.require("publish")?;
            control::allowed(t, a.actor, None, "publish").await?;
            let m = builder::verify(t, s.trusted.as_deref(), s.instance, a.app, h).await?;
            let mut rules = r.clone();
            rules.as_object_mut().ok_or(RULE)?.remove("package");
            if m["protocolVersion"] != 5
                || !m["dataMigrations"]
                    .as_array()
                    .is_some_and(|items| items.contains(&rules))
            {
                return Err(RULE);
            }
            if a.current.as_deref() == Some(h) {
                return Err(Fault(409, "ALREADY_CURRENT"));
            }
        }
        for row in d.records.values_mut() {
            let old = row.clone();
            package::convert(row, &r["steps"])?;
            if old == *row {
                self.unchanged += 1;
                continue;
            }
            self.add(a.owner, format!("@content/row/{}", row.id), row)?;
            self.changed += 1
        }
        d.schema = r["to"].as_i64().ok_or(RULE)? as i32;
        if d.export(a, Uuid::nil())?.len() + 36 > MAX {
            return Err(Fault(413, "DATA_PACKAGE_TOO_LARGE"));
        }
        Ok(())
    }
}

/// Keep the long import plan under the normal shared checkpoint fence.
/// A short, unrelated writer may still be finishing at the commit boundary.
async fn commit_fence(t: &Transaction<'_>) -> Res<()> {
    const BUSY: Fault = Fault(409, "DATA_WRITES_BUSY");
    if t.query_one("SELECT pg_try_advisory_xact_lock(208001)", &[])
        .await?
        .get::<_, bool>(0)
    {
        return Ok(());
    }
    // The two-int advisory namespace is separate from the bigint fence.
    // Only one current shared holder may queue an upgrade. Another must
    // roll back instead of waiting for the first while holding its share.
    let settings = t
        .query_one(
            "SELECT pg_try_advisory_xact_lock(208001,1), setting::int
             FROM pg_settings WHERE name='lock_timeout'",
            &[],
        )
        .await?;
    if !settings.get::<_, bool>(0) {
        return Err(BUSY);
    }
    let prior_ms: i32 = settings.get(1);
    let cap_wait = prior_ms == 0 || prior_ms > 500;
    if cap_wait {
        t.batch_execute("SET LOCAL lock_timeout='500ms'").await?;
    }
    t.execute("SELECT pg_advisory_xact_lock(208001)", &[])
        .await
        .map_err(|err| {
            if err.code() == Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE) {
                BUSY
            } else {
                Fault::from(err)
            }
        })?;
    if cap_wait {
        t.query_one(
            "SELECT set_config('lock_timeout',$1,true)",
            &[&prior_ms.to_string()],
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn apply(
    s: &Hotel,
    t: &Transaction<'_>,
    a: &Access,
    task: Task,
    v: &Value,
    publication: &builder::Publication,
    predecoded: Option<PredecodedImport>,
) -> Res<Value> {
    let apply = v["op"] == "activate";
    if apply && id(v, "confirmDream")? != a.app {
        return Err(REVIEW);
    }
    if apply && task.state == "done" {
        return t
            .query_opt(
                "SELECT result FROM studio_commit WHERE dream=$1 AND batch=$2 AND fingerprint=$3",
                &[&a.app, &task.batch, &task.fingerprint],
            )
            .await?
            .map(|r| r.get(0))
            .ok_or(TASK);
    }
    if task.state != "ready" || task.kind == "export" {
        return Err(TASK);
    }
    let meta=t.query_one("SELECT epoch,policy_revision,(SELECT coalesce(max(change_id),0) FROM journal WHERE dream_id=$1) FROM hotel_instance",&[&a.app]).await?;
    let mut epoch: i64 = meta.get(0);
    let baseline: i64 = meta.get(2);
    let mut data = package::Dataset::load(t, a).await?;
    let before = (data.revision, data.schema, data.bytes());
    let mut delta = Delta::default();
    if task.kind == "import" {
        let (doc, raw_files) = match predecoded {
            Some(pre) if pre.task_id == task.id && pre.fingerprint == task.fingerprint => {
                (pre.doc, Some(pre.files))
            }
            _ => (
                task.document(t, a, s.data_key.as_ref().ok_or(DISABLED)?)
                    .await?,
                None,
            ),
        };
        delta
            .import(
                t,
                a,
                &mut data,
                doc,
                raw_files,
                field(&task.opts, "source", 240)?,
            )
            .await?;
        if let Some(h) = task.opts["package"].as_str() {
            if a.current.is_some() {
                return Err(STALE);
            }
            a.require("publish")?;
            control::allowed(t, a.actor, None, "publish").await?;
            let m = builder::verify(t, s.trusted.as_deref(), s.instance, a.app, h).await?;
            if m["protocolVersion"] != 5
                || !program::uses_content(&m)
                || !compatible(&m, data.schema)
            {
                return Err(RULE);
            }
        }
    } else {
        delta
            .migrate(s, t, a, &mut data, &task.opts["rules"])
            .await?;
    }
    let package = match &*task.kind {
        "import" => task.opts["package"].as_str(),
        "migrate" => task.opts["rules"]["package"].as_str(),
        _ => return Err(TASK),
    };
    if package.is_none()
        && let Some(h) = &a.current
    {
        let current = t
            .query_one(
                "SELECT manifest FROM edition WHERE dream_id=$1 AND digest=$2 FOR SHARE",
                &[&a.app, h],
            )
            .await?
            .get::<_, Value>(0);
        if !compatible(&current, data.schema) {
            return Err(INCOMPATIBLE);
        }
    }
    let steps = task.opts["rules"]["steps"]
        .as_array()
        .map(|ops| {
            ops.iter()
                .map(|item| {
                    let mut step = item.clone();
                    if let Some(fields) = step.as_object_mut() {
                        fields.remove("value");
                    }
                    step
                })
                .collect::<Vec<Value>>()
        })
        .unwrap_or_default();
    let mut warnings = vec![];
    if delta.unmapped > 0 {
        warnings.push("UNMAPPED_MEMBERS")
    }
    if delta.conflicts > 0 {
        warnings.push("MEMBER_DATA_CONFLICT")
    }
    if package.is_some() {
        warnings.push("FORCE_UPDATE")
    }
    let mut view = json!({"added":delta.added,"changed":delta.changed,"unchanged":delta.unchanged,
  "deleted":0,"conflicts":delta.conflicts,"unmapped":delta.unmapped,"bytes":data.bytes().saturating_sub(before.2),
  "schema":data.schema,"revision":data.revision,"baseline":baseline,"source":data.source,"blocked":delta.conflicts>0,
  "expiresIn":120,"warnings":warnings,"package":package,"steps":steps});
    let input: Vec<_> = delta
        .rows
        .iter()
        .map(|(user, k, b)| (user, k, b.as_deref().map(digest)))
        .collect();
    let plan = digest(
        &serde_json::to_vec(&(
            &view,
            input,
            epoch,
            meta.get::<_, i64>(1),
            a.authority,
            a.current.as_ref(),
            a.issued,
            &task.fingerprint,
        ))
        .map_err(|_| BAD)?,
    );
    if !apply {
        let token = secret();
        t.execute("UPDATE studio_task SET review=$2,plan=$3,deadline=clock_timestamp()+interval '120 seconds' WHERE id=$1",&[&task.id,&digest(token.as_bytes()),&plan]).await?;
        a.audit(t, "preview", json!({"task":task.id,"kind":task.kind}))
            .await?;
        view["plan"] = Value::String(token);
        return Ok(view);
    }
    if delta.conflicts > 0 {
        return Err(CLASH);
    }
    let token = field(v, "confirm", 43)?;
    let review=t.query_opt("SELECT plan FROM studio_task WHERE id=$1 AND review=$2 AND deadline>clock_timestamp() AND expires>clock_timestamp()",
   &[&task.id,&digest(token.as_bytes())]).await?.ok_or(REVIEW)?;
    if review.get::<_, &str>(0) != plan {
        return Err(STALE);
    }
    // A lock timeout aborts this transaction, leaving the reviewed task intact.
    commit_fence(t).await?;
    let n: i64 = t
        .query_one(
            "SELECT coalesce(max(change_id),0) FROM journal WHERE dream_id=$1",
            &[&a.app],
        )
        .await?
        .get(0);
    if baseline != n {
        return Err(STALE);
    }
    let applied = delta.added + delta.changed;
    let mut guard = None;
    if applied > 0 || before.1 != data.schema || package.is_some() {
        guard = history::capture(t, false).await?;
        let point = guard.ok_or(CORRUPT)?;
        t.execute(
            "INSERT INTO recovery_guard(point,actor,source,dream,kind) VALUES($1,$2,$3,$4,$5)",
            &[&point, &a.actor, &task.id, &a.app, &task.kind],
        )
        .await?;
        if let Some(h) = package {
            a.require("publish")?;
            control::allowed(t, a.actor, None, "publish").await?;
            publish_build(
                s,
                t,
                a.actor,
                &json!({"dream":a.app,"base":a.current,"digest":h,"policy":"force"}),
                publication,
                true,
            )
            .await?;
        }
        data.revision = t
            .query_one("SELECT nextval('studio_revision')", &[])
            .await?
            .get(0);
        delta.add(
            a.owner,
            "@content/root".into(),
            &json!({"revision":data.revision,"schema":data.schema,"source":data.source}),
        )?;
        delta.append(t, a.app).await?;
        epoch = t
            .query_one(
                "UPDATE hotel_instance SET epoch=epoch+1 RETURNING epoch",
                &[],
            )
            .await?
            .get(0);
    }
    let res = json!({"revision":data.revision,"schema":data.schema,"guard":guard,"epoch":epoch,"applied":applied});
    if t.execute("UPDATE studio_task SET state='done',review=NULL,deadline=NULL WHERE id=$1 AND deadline>clock_timestamp() AND expires>clock_timestamp()",&[&task.id]).await?!=1{return Err(REVIEW)}
    t.execute(
        "INSERT INTO studio_commit VALUES($1,$2,$3,$4)",
        &[&a.app, &task.batch, &task.fingerprint, &res],
    )
    .await?;
    if view["unmapped"] == 0 {
        t.execute("DELETE FROM studio_part WHERE task=$1", &[&task.id])
            .await?;
    }
    a.audit(t,"activate",json!({"task":task.id,"kind":task.kind,"batch":task.batch,"summary":res,"digest":task.fingerprint,"package":package})).await?;
    Ok(res)
}
