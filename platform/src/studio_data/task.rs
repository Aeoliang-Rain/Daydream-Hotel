use super::*;
pub(super) const VIEW: &str = "jsonb_build_object('id',id,'kind',kind,'state',state,'created',created,'expires',expires,'progress',progress,'total',total,'batch',batch,'sha256',sha256,'source',source)";
pub(super) struct Task {
    pub id: Uuid,
    pub batch: Uuid,
    pub state: String,
    pub kind: String,
    pub opts: Value,
    pub fingerprint: String,
    progress: i32,
    total: i32,
    hash: String,
}
impl Task {
    pub async fn list(t: &Transaction<'_>, a: &Access) -> Res<Value> {
        Ok(list(t.query(&format!("SELECT {VIEW} FROM studio_task WHERE dream=$1 AND actor=$2 AND authority=$3 AND expires>clock_timestamp() ORDER BY created DESC LIMIT 100"),
   &[&a.app,&a.actor,&a.issued]).await?))
    }
    async fn show(t: &Transaction<'_>, id: Uuid) -> Res<Value> {
        Ok(t.query_one(
            &format!("SELECT {VIEW} FROM studio_task WHERE id=$1"),
            &[&id],
        )
        .await?
        .get(0))
    }
    pub async fn begin(t: &Transaction<'_>, a: &Access, v: &Value, key: &[u8; 32]) -> Res<Value> {
        let kind = field(v, "kind", 16)?;
        a.require(kind)?;
        let allowed: &[&str] = match kind {
            "import" => &["bytes", "source", "sha256", "secret", "package"],
            "export" => &["secret"],
            "migrate" => &["rules"],
            _ => return Err(BAD),
        };
        if v.as_object().is_none_or(|o| {
            o.keys().any(|k| {
                !matches!(&**k, "op" | "dream" | "kind" | "batch") && !allowed.contains(&&**k)
            })
        }) {
            return Err(BAD);
        }
        let package = if kind == "migrate" {
            &v["rules"]["package"]
        } else {
            &v["package"]
        };
        if !package.is_null() {
            a.require("publish")?;
            if !package.as_str().is_some_and(|s| s.len() == 64 && hash(s)) {
                return Err(BAD);
            }
            if kind == "import" && a.current.is_some() {
                return Err(STALE);
            }
        }
        let batch = id(v, "batch")?;
        let print = digest(&serde_json::to_vec(v).map_err(|_| BAD)?);
        if let Some(row)=t.query_opt("SELECT id,fingerprint,authority,actor FROM studio_task WHERE dream=$1 AND batch=$2 FOR UPDATE",&[&a.app,&batch]).await?{
      if row.get::<_,&str>(1)!=print || row.get::<_,Uuid>(2)!=a.issued||row.get::<_,Uuid>(3)!=a.actor{return Err(CLASH)}
      return Self::show(t,row.get(0)).await
   }
        if t.query_opt(
            "SELECT FROM studio_commit WHERE dream=$1 AND batch=$2",
            &[&a.app, &batch],
        )
        .await?
        .is_some()
        {
            return Err(CLASH);
        }
        // Access::load serializes begin per project. Reserve incomplete
        // uploads, retained downloads and unmapped imports until expiration.
        let usage = t
            .query_one(
                "SELECT count(*),count(*) FILTER(WHERE state NOT IN('cancelled','done')),
             coalesce(sum(total) FILTER(WHERE state NOT IN('cancelled','done')
                OR EXISTS(SELECT FROM studio_part WHERE task=studio_task.id)),0)
             FROM studio_task WHERE dream=$1 AND expires>clock_timestamp()",
                &[&a.app],
            )
            .await?;
        let full = Fault(429, "QUEUE_LIMIT");
        if usage.get::<_, i64>(0) >= 512 || usage.get::<_, i64>(1) >= 16 {
            return Err(full);
        }
        let tid = Uuid::new_v4();
        let mut parts = Vec::new();
        let (total, hash, source) = match kind {
            "import" => {
                let n = v["bytes"]
                    .as_i64()
                    .filter(|n| (1..=MAX as i64).contains(n))
                    .ok_or(BAD)? as i32;
                let h = field(v, "sha256", 64)?;
                if h.len() != 64 || !hash(h) {
                    return Err(BAD);
                }
                if !v["secret"].is_null() {
                    decode(field(v, "secret", 43)?)?;
                }
                let source = field(v, "source", 240)?;
                if v["source"] != source
                    || source.chars().count() > 80
                    || source.chars().any(char::is_control)
                    || source.contains("://")
                {
                    return Err(BAD);
                }
                (n, h.to_owned(), Some(source.to_owned()))
            }
            "export" => {
                let output = decode(field(v, "secret", 43)?)?;
                let data = package::Dataset::load(t, a).await?;
                let mut buffer = b"DDHDATA1".to_vec();
                let doc = data.export(a, batch)?;
                buffer.extend(seal(&output, "DDHDATA1", &doc)?);
                if buffer.len() > MAX {
                    return Err(Fault(413, "DATA_PACKAGE_TOO_LARGE"));
                }
                for (idx, chunk) in buffer.chunks(BLOCK).enumerate() {
                    parts.push((idx * BLOCK, chunk.to_vec()));
                }
                (buffer.len() as i32, digest(&buffer), Some(data.source))
            }
            "migrate" => {
                package::rules(&v["rules"])?;
                if !v["rules"]["package"].is_null() {
                    a.require("publish")?
                }
                (0, print.clone(), None)
            }
            _ => return Err(BAD),
        };
        if usage.get::<_, i64>(2) + i64::from(total) > 512 * 1024 * 1024 {
            return Err(full);
        }
        let ctx = a.context(tid, "options");
        let options = seal(key, &ctx, &serde_json::to_vec(v).map_err(|_| BAD)?)?;
        let (progress, state) = if kind == "import" {
            (0, "upload")
        } else {
            (total, "ready")
        };
        t.execute("INSERT INTO studio_task(id,dream,actor,batch,fingerprint,kind,authority,state,progress,total,sha256,source,options,package) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
     &[&tid,&a.app,&a.actor,&batch,&print,&kind,&a.issued,&state,&progress,&total,&hash,&source,&options,&package.as_str()]).await?;
        for (pos, chunk) in parts {
            Self::part(t, a, tid, key, pos as i32, &chunk).await?;
        }
        a.audit(t, "begin", json!({"task":tid,"kind":kind,"bytes":total}))
            .await?;
        Self::show(t, tid).await
    }
    pub async fn load(t: &Transaction<'_>, a: &Access, v: &Value, key: &[u8; 32]) -> Res<Self> {
        let tid = id(v, "task")?;
        let r=t.query_opt("SELECT batch,state,kind,options,fingerprint,progress,total,sha256 FROM studio_task WHERE id=$1 AND dream=$2 AND actor=$3 AND authority=$4 AND expires>clock_timestamp() FOR UPDATE",&[&tid,&a.app,&a.actor,&a.issued]).await?.ok_or(TASK)?;
        a.require(r.get(2))?;
        if r.get::<_, &str>(1) == "cancelled" {
            return Err(TASK);
        }
        let opts = serde_json::from_slice(&open(key, &a.context(tid, "options"), r.get(3))?)
            .map_err(|_| BAD)?;
        Ok(Self {
            id: tid,
            batch: r.get(0),
            state: r.get(1),
            kind: r.get(2),
            opts,
            fingerprint: r.get(4),
            progress: r.get(5),
            total: r.get(6),
            hash: r.get(7),
        })
    }
    async fn part(
        t: &Transaction<'_>,
        a: &Access,
        id: Uuid,
        key: &[u8; 32],
        pos: i32,
        bytes: &[u8],
    ) -> Res<()> {
        let b = seal(key, &a.context(id, &pos.to_string()), bytes)?;
        t.execute(
            "INSERT INTO studio_part VALUES ($1,$2,$3,$4)",
            &[&id, &pos, &b, &digest(bytes)],
        )
        .await?;
        Ok(())
    }
    fn unseal(&self, a: &Access, key: &[u8; 32], row: &Row) -> Res<Vec<u8>> {
        let out = open(
            key,
            &a.context(self.id, &row.get::<_, i32>(0).to_string()),
            row.get(1),
        )?;
        if digest(&out) != row.get::<_, &str>(2) {
            return Err(BAD);
        }
        Ok(out)
    }
    pub async fn document(&self, t: &Transaction<'_>, a: &Access, key: &[u8; 32]) -> Res<Document> {
        let mut bytes = Vec::new();
        for r in t
            .query(
                "SELECT pos,payload,sha256 FROM studio_part WHERE task=$1 ORDER BY pos",
                &[&self.id],
            )
            .await?
        {
            if r.get::<_, i32>(0) as usize != bytes.len() {
                return Err(BAD);
            }
            bytes.extend(self.unseal(a, key, &r)?);
            if bytes.len() > MAX {
                return Err(BAD);
            }
        }
        if bytes.len() != self.total as usize || digest(&bytes) != self.hash {
            return Err(BAD);
        }
        if let Some(rest) = bytes.strip_prefix(b"DDHDATA1") {
            bytes = open(&decode(field(&self.opts, "secret", 43)?)?, "DDHDATA1", rest)?;
        } else if !self.opts["secret"].is_null() {
            return Err(BAD);
        }
        serde_json::from_slice(&bytes).map_err(|_| BAD)
    }

    pub async fn operate(
        &self,
        t: &Transaction<'_>,
        a: &Access,
        key: &[u8; 32],
        op: &str,
        v: &Value,
    ) -> Res<Value> {
        let offset = || {
            v["offset"]
                .as_i64()
                .filter(|n| (0..self.total as i64).contains(n))
                .map(|x| x as i32)
                .ok_or(BAD)
        };
        let mut progress = self.progress;
        let state = match op {
            "pause" if matches!(&*self.state, "upload" | "ready") => "paused",
            "resume" if self.state == "paused" => {
                if self.progress == self.total {
                    "ready"
                } else {
                    "upload"
                }
            }
            "cancel" if self.state != "done" => {
                t.execute("DELETE FROM studio_part WHERE task=$1", &[&self.id])
                    .await?;
                t.execute(
                    "UPDATE studio_task SET options=''::bytea WHERE id=$1",
                    &[&self.id],
                )
                .await?;
                "cancelled"
            }
            "upload" if self.kind == "import" && matches!(&*self.state, "upload" | "ready") => {
                let pos = offset()?;
                let bytes = STANDARD
                    .decode(field(v, "chunk", BLOCK * 2)?)
                    .map_err(|_| BAD)?;
                let h = digest(&bytes);
                if bytes.is_empty()
                    || bytes.len() > BLOCK
                    || (bytes.len() < 16384 && pos + bytes.len() as i32 != self.total)
                    || v["sha256"] != h
                    || pos + bytes.len() as i32 > self.total
                {
                    return Err(BAD);
                }
                if pos < progress
                    && t.query_opt(
                        "SELECT 1 FROM studio_part WHERE task=$1 AND pos=$2 AND sha256=$3",
                        &[&self.id, &pos, &h],
                    )
                    .await?
                    .is_some()
                {
                    return Self::show(t, self.id).await;
                }
                if pos != progress {
                    return Err(CLASH);
                }
                Self::part(t, a, self.id, key, pos, &bytes).await?;
                progress += bytes.len() as i32;
                if progress == self.total {
                    "ready"
                } else {
                    "upload"
                }
            }
            "download" if self.kind == "export" && matches!(&*self.state, "ready" | "done") => {
                let pos = offset()?;
                let row = t
                    .query_opt(
                        "SELECT pos,payload,sha256 FROM studio_part WHERE task=$1 AND pos=$2",
                        &[&self.id, &pos],
                    )
                    .await?
                    .ok_or(BAD)?;
                let bytes = self.unseal(a, key, &row)?;
                if pos + bytes.len() as i32 == self.total {
                    t.execute(
                        "UPDATE studio_task SET state='done' WHERE id=$1",
                        &[&self.id],
                    )
                    .await?;
                }
                a.audit(t, "download", json!({"task":self.id,"offset":pos}))
                    .await?;
                return Ok(
                    json!({"chunk":STANDARD.encode(&bytes),"sha256":digest(&bytes),"offset":pos,"total":self.total}),
                );
            }
            _ => return Err(TASK),
        };
        t.execute("UPDATE studio_task SET progress=$2,state=$3,plan=NULL,review=NULL,deadline=NULL WHERE id=$1",&[&self.id,&progress,&state]).await?;
        if op != "upload" || state == "ready" {
            a.audit(t, op, json!({"task":self.id,"state":state}))
                .await?;
        }
        Self::show(t, self.id).await
    }
}
