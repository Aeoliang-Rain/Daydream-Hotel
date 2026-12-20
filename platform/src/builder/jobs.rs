//! A run survives process loss. Its stage credentials do not. The compiler
//! never receives the lease key, a database handle or the signing key.
use super::*;
use ring::hmac;
use tokio_postgres::Transaction;

fn binding(
    instance: Uuid,
    owner: Uuid,
    app: Uuid,
    source: &str,
    rev: &str,
    guard: &Option<Value>,
) -> String {
    digest(
        json!(["build-request-v1", instance, owner, app, source, rev, guard])
            .to_string()
            .as_bytes(),
    )
}
pub(crate) async fn enqueue(
    t: &Transaction<'_>,
    instance: Uuid,
    owner: Uuid,
    app: Uuid,
    source: &str,
    rev: &str,
    guard: Option<Value>,
) -> Res<Value> {
    let binding = binding(instance, owner, app, source, rev, &guard);
    let row=t.query_opt(
       "INSERT INTO build_job(dream_id,revision,source_guard,binding) VALUES($1,$2,$3,$4)
        ON CONFLICT(dream_id,revision) DO UPDATE
        SET status='queued',created=clock_timestamp(),claimed=NULL,digest=NULL,source_guard=excluded.source_guard,
            run_id=excluded.run_id,binding=excluded.binding,attempt=0,lease=NULL,phase=NULL,finished=NULL,build_recipe=NULL,build_failure=NULL
        WHERE NOT build_job.published AND (build_job.status IN ('unavailable','blocked','timeout','cancelled')
          OR (build_job.source_guard IS NOT NULL AND build_job.source_guard IS DISTINCT FROM excluded.source_guard))
        RETURNING id", &[&app,&rev,&guard,&binding]).await?.ok_or(Fault(403,"DENIED"))?;
    Ok(json!({"id":row.get::<_,Uuid>(0)}))
}
pub(crate) async fn cancel(
    t: &Transaction<'_>,
    owner: Uuid,
    app: Uuid,
    job: Uuid,
    run: Uuid,
) -> Res<Value> {
    if t.execute(
        "UPDATE build_job b SET status='cancelled',phase=NULL,lease=NULL,finished=clock_timestamp()
         FROM dream d WHERE d.id=$1 AND d.owner_id=$2 AND b.dream_id=d.id AND b.id=$3 AND b.run_id=$4
           AND b.status IN ('building','queued') AND NOT b.published",
        &[&app,&owner,&job,&run]).await?!=1 {return Err(Fault(409,"BUILD_CHANGED"))}
    Ok(json!({"cancelled":true}))
}

struct Ticket {
    job: Uuid,
    app: Uuid,
    source: String,
    rev: String,
    owner: Uuid,
    run: Uuid,
    attempt: i32,
    proof: Option<Value>,
    binding: String,
    key: hmac::Key,
}
impl Ticket {
    fn lease(&self, phase: &str, snapshot: &str) -> String {
        let bytes = json!([
            "build-stage-v1",
            self.binding,
            self.job,
            self.run,
            self.attempt,
            phase,
            snapshot
        ])
        .to_string();
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.key, bytes.as_bytes()))
    }
    async fn current(&self, pool: &Pool) -> Res<bool> {
        let db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
        Ok(db.query_opt("SELECT 1 FROM build_job WHERE id=$1 AND run_id=$2 AND attempt=$3 AND status='building' AND claimed>clock_timestamp()-interval '90 seconds'", &[&self.job,&self.run,&self.attempt]).await?.is_some())
    }
    // A stage transition consumes its predecessor atomically. The final
    // consume and the candidate insert share a transaction.
    async fn advance(
        &self,
        t: &Transaction<'_>,
        from: &str,
        raw: &str,
        next: Option<&str>,
    ) -> Res<bool> {
        let prior = self.lease(from, if from == "fetch" { "" } else { raw });
        let lease = next.map(|n| self.lease(n, raw));
        Ok(t.execute(
        "UPDATE build_job SET phase=$1,lease=$2
        WHERE id=$3 AND run_id=$4 AND attempt=$5 AND binding=$6 AND phase=$7 AND lease=$8
         AND dream_id=$9 AND revision=$10 AND source_guard IS NOT DISTINCT FROM $11
         AND status='building' AND NOT published AND claimed>clock_timestamp()-interval '90 seconds'",
        &[&next,&lease,&self.job,&self.run,&self.attempt,&self.binding,&from,&prior,&self.app,&self.rev,&self.proof]).await?==1)
    }
}
async fn claim(pool: &Pool, instance: Uuid) -> Res<Option<Ticket>> {
    let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
    let t = db.transaction().await?;
    // Serialize only the very short reservation. Four live leases at most
    // across all coordinators sharing this database, including crash recovery.
    if !t
        .query_one("SELECT pg_try_advisory_xact_lock(208031)", &[])
        .await?
        .get::<_, bool>(0)
    {
        return Ok(None);
    }
    t.execute("UPDATE build_job SET status='timeout',phase=NULL,lease=NULL,finished=clock_timestamp()
              WHERE status='building' AND attempt>=3 AND claimed<=clock_timestamp()-interval '90 seconds'",&[]).await?;
    let Some(row)=t.query_opt(
        "SELECT j.id,j.dream_id,j.revision,j.run_id,j.attempt+1,j.source_guard,j.binding,d.source,d.owner_id
         FROM build_job j JOIN dream d ON d.id=j.dream_id
         WHERE (j.status='queued' OR (j.status='building' AND j.claimed<=now()-interval '90 seconds'))
         AND NOT j.published AND
         (SELECT count(*) FROM build_job WHERE status='building' AND claimed>now()-interval '90 seconds')<4
         ORDER BY j.created,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED",&[]).await? else {
         // Reaping a final expired lease still requires a commit when idle.
         t.commit().await?;
         return Ok(None)
    };
    let ticket = Ticket {
        job: row.get(0),
        app: row.get(1),
        rev: row.get(2),
        run: row.get(3),
        attempt: row.get(4),
        proof: row.get(5),
        binding: row.get::<_, Option<String>>(6).unwrap_or_default(),
        source: row.get(7),
        owner: row.get(8),
        key: hmac::Key::new(hmac::HMAC_SHA256, secret().as_bytes()),
    };
    if ticket.binding
        != binding(
            instance,
            ticket.owner,
            ticket.app,
            &ticket.source,
            &ticket.rev,
            &ticket.proof,
        )
    {
        t.execute("UPDATE build_job SET status='blocked',phase=NULL,lease=NULL,finished=clock_timestamp() WHERE id=$1",&[&ticket.job]).await?;
        t.commit().await?;
        return Ok(None);
    }
    t.execute("UPDATE build_job SET status='building',claimed=clock_timestamp(),attempt=$2,phase='fetch',lease=$3 WHERE id=$1",&[&ticket.job,&ticket.attempt,&ticket.lease("fetch","")]).await?;
    t.commit().await?;
    Ok(Some(ticket))
}
async fn wait_for_cancel(ticket: &Ticket, pool: &Pool) -> Res<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if !ticket.current(pool).await? {
            return Ok(());
        }
    }
}
pub(super) async fn next(
    pool: &Pool,
    instance: Uuid,
    key: &Ed25519KeyPair,
    sources: &Sources,
    forge: &Option<forge::Forge>,
) -> Res<bool> {
    let Some(ticket) = claim(pool, instance).await? else {
        return Ok(false);
    };
    tokio::select! {
        result=execute(pool,instance,key,sources,forge,&ticket)=>result?,
        result=wait_for_cancel(&ticket,pool)=>result?,
    }
    Ok(true)
}
async fn execute(
    pool: &Pool,
    instance: Uuid,
    key: &Ed25519KeyPair,
    sources: &Sources,
    forge: &Option<forge::Forge>,
    ticket: &Ticket,
) -> Res<()> {
    let (job, app, rev, source) = (ticket.job, ticket.app, &ticket.rev, &ticket.source);
    let guard = ticket
        .proof
        .clone()
        .and_then(|v| serde_json::from_value::<forge::Guard>(v).ok());
    let load = async {
        match (source.starts_with("forgejo:"), forge, &guard) {
            (true, Some(f), Some(g)) => f.fetch(pool, instance, app, g).await,
            (false, _, None) if ticket.proof.is_none() => {
                let raw = sources.read(source, rev).await?;
                Ok((compile_source(&raw)?, raw))
            }
            _ => Err(Fault(403, "SOURCE_DENIED")),
        }
    };
    let timeout = || Fault(504, "BUILD_TIMEOUT");
    let mut fetched = tokio::time::timeout(Duration::from_secs(45), load)
        .await
        .unwrap_or_else(|_| Err(timeout()));
    let mut phase = "fetch";
    let mut raw_hash = String::new();
    let mut diagnostic = None;
    let mut recipe = Value::Null;
    let mut original = None;
    if let Ok((m, raw)) = &mut fetched {
        raw_hash = digest(raw);
        {
            let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
            let t = db.transaction().await?;
            if !ticket
                .advance(&t, "fetch", &raw_hash, Some("compile"))
                .await?
            {
                return Ok(());
            }
            t.commit().await?;
        }
        phase = "compile";
        let work = async {
            let settings = {
                let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
                let t = db.transaction().await?;
                let settings = rust::gate(&t, m).await?;
                t.commit().await?;
                settings
            };
            recipe = json!({"revision":rev,"source":raw_hash,"settings":settings,"layers":{}});
            let stage = ticket.lease("compile", &raw_hash);
            let converted = rust::assemble(m, &stage, &mut recipe, &mut diagnostic).await?;
            let binary = serde_json::to_vec(&converted).map_err(|_| invalid())?;
            isolated::validate(&stage, &binary, &program::package_digest(&converted)?).await?;
            original = Some(std::mem::replace(m, converted));
            Ok(())
        };
        if let Err(e) = tokio::time::timeout(Duration::from_secs(36), work)
            .await
            .unwrap_or_else(|_| Err(timeout()))
        {
            fetched = Err(e)
        }
    }
    let mut db = pool.get().await.map_err(|_| Fault(503, "UNAVAILABLE"))?;
    let t = db.transaction().await?;
    t.batch_execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='8s'")
        .await?;
    // The RPC path locks the traveler before policy, dream and job. Take
    // those locks in the same order and check the lease again before signing.
    if fetched.is_ok() {
        let owner = ticket.owner;
        if t.query_opt(
            "SELECT 1 FROM traveler WHERE id=$1 AND enabled AND creator FOR SHARE",
            &[&owner],
        )
        .await?
        .is_none()
        {
            fetched = Err(Fault(403, "DENIED"));
        } else {
            control::lock(&t, false).await?;
            if let Err(e) = control::allowed(&t, owner, None, "queue").await {
                fetched = Err(e);
            } else if let Ok((manifest, _)) = &fetched
                && t.query_opt(
                    "SELECT 1 FROM dream WHERE id=$1 AND owner_id=$2 AND source=$3
                     AND (origin IS NULL OR (origin->>'revision'=$4 AND origin->>'packageManifestDigest'=$5
                          AND origin->>'source'=$3)) FOR SHARE",
                    &[&app, &owner, &source, &rev, &program::package_digest(manifest)?],
                )
                .await?
                .is_none()
            {
                fetched = Err(Fault(403, "DENIED"));
            } else if let (Some(f), Some(g)) = (forge, &guard)
                && let Err(e) = f.check(&t, instance, app, g).await
            {
                fetched = Err(e);
            }
        }
    }

    if !ticket.advance(&t, phase, &raw_hash, None).await? {
        return Ok(());
    }
    // The lease row may have been locked while a time-limited approval expired.
    if fetched.is_ok()
        && let (Some(f), Some(g)) = (forge, &guard)
        && let Err(e) = f.check(&t, instance, app, g).await
    {
        fetched = Err(e)
    }
    if fetched.is_ok()
        && let Some(input) = original.as_ref()
    {
        match rust::gate(&t, input).await {
            Ok(revision) => recipe["approvedSettings"] = json!(revision),
            Err(e) => fetched = Err(e),
        }
    }
    let failure = fetched
        .as_ref()
        .err()
        .map(|e| diagnostic.as_deref().unwrap_or(e.1));
    let mut result = None::<String>;
    let status = match fetched {
        Ok((m, raw)) => {
            let h = program::package_digest(&m)?;
            let sig = key.sign(&signed_message(&m, instance, app, rev, source, &h));
            let added=t.execute("INSERT INTO edition(dream_id,digest,revision,sdk,version,manifest,signature) VALUES($1,$2,$3,$7,$4,$5,$6) ON CONFLICT DO NOTHING",
                &[&app,&h,&rev,&m["version"].as_str().ok_or(invalid())?,&m,&sig.as_ref(),&i32::try_from(m["sdk"].as_i64().ok_or(invalid())?).map_err(|_|invalid())?]).await?;
            // Re-authorizing a private job may reuse an identical, unpublished,
            // signed package from this exact revision. Never change a live edition.
            let rechecked=added==0 && guard.is_some() && t.query_opt("SELECT 1 FROM edition WHERE dream_id=$1 AND digest=$2 AND revision=$3 AND signature=$4 AND NOT revoked AND NOT EXISTS (SELECT 1 FROM dream WHERE id=$1 AND current_digest=$2)", &[&app,&h,&rev,&sig.as_ref()]).await?.is_some();
            if added == 1 || rechecked {
                t.execute("INSERT INTO build_source(job,hash,content) VALUES($1,$2,$3) ON CONFLICT(job) DO UPDATE SET hash=excluded.hash,content=excluded.content",&[&job,&digest(&raw),&raw]).await?;
                result = Some(h);
                "verified"
            } else {
                "duplicate"
            }
        }
        Err(Fault(400, _)) => "invalid",
        Err(Fault(403 | 409, _)) => "blocked",
        Err(Fault(504, _)) => "timeout",
        Err(_) => "unavailable",
    };
    t.execute(
        "UPDATE build_job SET status=$2,digest=$3,build_recipe=$4,build_failure=$5,phase=NULL,lease=NULL,finished=clock_timestamp() WHERE id=$1",
        &[&job, &status, &result, &recipe, &failure],
    )
    .await?;
    t.commit().await?;
    Ok(())
}
