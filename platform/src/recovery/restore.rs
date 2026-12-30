use super::*;
use crate::hotel::studio_data;
use futures_util::{TryStreamExt, pin_mut};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::{Row, RowStream, types::ToSql};

const REVIEW: Fault = Fault(409, "REVIEW_REQUIRED");
const CONFLICT: Fault = Fault(409, "CONFLICT_REVIEW_REQUIRED");
const MISSING: Fault = Fault(409, "RESTORE_DEPENDENCY_MISSING");
const MANY: Fault = Fault(413, "RESTORE_BATCH_LIMIT");
// Individual conflict decisions and reasons must fit within the transport envelope.
const MAX_CONFLICTS: usize = 1_000;

#[derive(Default)]
struct Impact {
    records: BTreeSet<i64>,
    owners: BTreeSet<Uuid>,
    others: BTreeSet<Uuid>,
    later: i64,
    kind: String,
    object: Uuid,
    dream: Uuid,
    room: Option<Uuid>,
    resource: Option<String>,
}

impl Impact {
    fn describe(&self, key: &str) -> Value {
        json!({"id":key,"kind":self.kind,"object":self.object,"dream":self.dream,"room":self.room,
            "resource":self.resource,"affected":self.records.len(),"later":self.later,"owners":self.owners,
            "participants":self.others.len(),"related":self.others.iter().take(16).collect::<Vec<_>>()})
    }
}

// A business rollback restores content, never executable code or a previous
// publication policy. Check the live edition again at confirmation. Traveler
// recovery never selects @content rows, even for the owner of the dream.
#[derive(Default)]
struct StructureReview {
    roots: BTreeMap<Uuid, (Uuid, Option<String>)>,
    blocked: usize,
    examples: Vec<Value>,
}

impl StructureReview {
    async fn inspect(&mut self, t: &Transaction<'_>, h: &mut Sha256) -> Res<()> {
        for (app, (owner, target)) in &self.roots {
            let row = t
                .query_opt(
                    "SELECT d.owner_id, d.current_digest, e.version, e.manifest->'dataMigrations',
                    b.payload, b.replica
                 FROM dream d LEFT JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
                 LEFT JOIN record_blob b ON b.digest=$2
                 WHERE d.id=$1 FOR SHARE OF d",
                    &[app, target],
                )
                .await?
                .ok_or(MISSING)?;
            if row.get::<_, Uuid>(0) != *owner {
                return Err(MISSING);
            }
            let active: Option<&str> = row.get(1);
            h.update(serde_json::to_vec(&(app, active)).unwrap());
            if active.is_none() {
                // A withdrawn edition remains unavailable. Any future publish
                // must validate the restored schema before it can go live.
                continue;
            }
            let version = row.get::<_, Option<&str>>(2).ok_or(MISSING)?;
            let manifest = json!({"dataMigrations": row.get::<_, Option<Value>>(3)});
            let schema = if let Some(hash) = target {
                let bytes = history::verified(
                    hash,
                    row.get::<_, Option<Vec<u8>>>(4).ok_or(MISSING)?,
                    row.get::<_, Option<Vec<u8>>>(5).ok_or(MISSING)?,
                )?;
                let meta: Value = serde_json::from_slice(&bytes).map_err(|_| MISSING)?;
                meta["schema"]
                    .as_i64()
                    .and_then(|s| i32::try_from(s).ok())
                    .filter(|s| *s > 0)
                    .ok_or(MISSING)?
            } else {
                // The point predates the first dataset.
                1
            };
            if !studio_data::compatible(&manifest, schema) {
                self.blocked += 1;
                if self.examples.len() < 32 {
                    self.examples
                        .push(json!({"dream":app,"version":version,"requiredSchema":schema}));
                }
            }
        }
        Ok(())
    }
}

// Group a sealed message with its media and a shared document with its attachments.
// An administrator cannot choose two different outcomes for one logical object.
async fn impacts(
    rows: RowStream,
    structure: &mut StructureReview,
    h: &mut Sha256,
) -> Res<(BTreeMap<String, Impact>, BTreeSet<i64>, usize, usize)> {
    let mut total = 0;
    let mut files = 0;
    pin_mut!(rows);
    let mut changes = BTreeMap::<String, Impact>::new();
    let mut suppressed = BTreeSet::new();
    while let Some(r) = rows.try_next().await? {
        total += 1;
        files += usize::from(r.get::<_, &str>(2).starts_with("@file/"));
        let owner: Uuid = r.get(0);
        let app: Uuid = r.get(1);
        let n: i64 = r.get(3);
        let previous: Option<&str> = r.get(4);
        let current: Option<&str> = r.get(5);
        let kind: Option<&str> = r.get(6);
        let meta: Value = r.get(7);
        h.update(serde_json::to_vec(&(owner, app, n, previous, current, kind, &meta)).unwrap());
        match kind {
            Some("dependency") => return Err(MISSING),
            Some("erased" | "withdrawn") => {
                suppressed.insert(n);
            }
            Some(k) => {
                let object = r.get::<_, Option<Uuid>>(8).ok_or(MISSING)?;
                let key = digest(&serde_json::to_vec(&(app, object, k)).unwrap());
                let conflict = changes.entry(key).or_default();
                conflict.kind = k.into();
                conflict.object = object;
                conflict.dream = app;
                conflict.room = r.get(9);
                conflict.resource = meta["resource"].as_str().map(str::to_owned);
                conflict.records.insert(n);
                conflict.owners.insert(owner);
                // Intermediate revisions can be compacted without changing
                // the latest hash. Bind the displayed count to this review.
                let later: i64 = r.get(10);
                h.update(later.to_be_bytes());
                conflict.later += later;
                if let Some(people) = meta["participantIds"].as_array() {
                    for p in people {
                        conflict
                            .others
                            .insert(p.as_str().and_then(|s| s.parse().ok()).ok_or(MISSING)?);
                    }
                }
            }
            None if r.get::<_, &str>(2) == "@content/root" => {
                let std::collections::btree_map::Entry::Vacant(entry) = structure.roots.entry(app)
                else {
                    return Err(MISSING);
                };
                entry.insert((owner, previous.map(str::to_owned)));
            }
            None => (),
        }
    }
    if changes.len() > MAX_CONFLICTS {
        return Err(MANY);
    }
    Ok((changes, suppressed, total, files))
}

fn decisions(
    data: &Value,
    conflicts: &BTreeMap<String, Impact>,
    operator: bool,
    skipped: &mut BTreeSet<i64>,
) -> Res<Vec<Value>> {
    let choices = if data["decisions"].is_null() {
        &[][..]
    } else {
        data["decisions"].as_array().ok_or(CONFLICT)?.as_slice()
    };
    if choices.len() != conflicts.len() || (!operator && !choices.is_empty()) {
        return Err(CONFLICT);
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in choices {
        let key = raw["id"]
            .as_str()
            .filter(|s| seen.insert(*s))
            .ok_or(CONFLICT)?;
        let group = conflicts.get(key).ok_or(CONFLICT)?;
        let why = raw["reason"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 600 && !s.chars().any(char::is_control))
            .ok_or(CONFLICT)?;
        let keep = match raw["choice"].as_str() {
            Some("keep") => true,
            Some("restore") => false,
            _ => return Err(CONFLICT),
        };
        if keep {
            skipped.extend(group.records.iter().copied());
        }
        out.push(
            json!({"id":key,"object":group.object,"keep":keep,"reason":why,"kind":group.kind}),
        );
    }
    Ok(out)
}

async fn preferences(
    t: &Transaction<'_>,
    point: Uuid,
    user: Option<Uuid>,
    writing: bool,
) -> Res<Vec<Row>> {
    let select = "WITH bound AS (
        SELECT (document->'profiles'->>'through')::bigint n FROM checkpoint_seal WHERE point=$1
      ), historical AS (
        SELECT DISTINCT ON(p.traveler) p.traveler,p.digest FROM recovery_profile p,bound
        WHERE p.n<=bound.n AND ($2::uuid IS NULL OR p.traveler=$2) ORDER BY p.traveler,p.n DESC
      )
      SELECT t.id,t.revision,p.digest FROM historical p JOIN traveler t ON t.id=p.traveler
      WHERE t.enabled AND NOT EXISTS (SELECT FROM legal_restriction r WHERE r.account=t.id) AND encode(sha256(convert_to(jsonb_build_object('name',t.name,'favorites',t.favorites)::text,'UTF8')),'hex')<>p.digest
      ORDER BY t.id";
    let locking;
    let query = if writing {
        locking = format!("{select} FOR UPDATE OF t");
        locking.as_str()
    } else {
        select
    };
    Ok(t.query(query, &[&point, &user]).await?)
}

#[derive(Clone, Copy, PartialEq)]
struct Scope {
    point: Uuid,
    actor: Uuid,
    operator: bool,
    user: Option<Uuid>,
    app: Option<Uuid>,
    delegation: Option<Uuid>,
}

async fn admit(
    t: &Transaction<'_>,
    actor: Uuid,
    operator: bool,
    v: &Value,
    writing: bool,
) -> Res<Scope> {
    let point = hotel::id(v, "point")?;
    let (user, app) = match v["scope"].as_str() {
        Some("hotel") if operator => (None, None),
        Some("traveler") if operator => (Some(hotel::id(v, "traveler")?), None),
        Some("dream") => (None, Some(hotel::id(v, "dream")?)),
        _ => return Err(DENIED),
    };
    if !v["traveler"].is_null() && user.is_none() || !v["dream"].is_null() && app.is_none() {
        return Err(DENIED);
    }
    if writing {
        t.batch_execute("SET LOCAL lock_timeout='5s'; SELECT pg_advisory_xact_lock(208001)")
            .await?;
    } else {
        t.batch_execute("SET LOCAL lock_timeout='5s'; SELECT pg_advisory_xact_lock_shared(208001)")
            .await?;
    }
    let delegation = if let Some(id) = app {
        authorize(t, actor, id, operator).await?
    } else {
        None
    };
    if let Some(id) = user {
        let check = "SELECT 1 FROM traveler WHERE id=$1 AND enabled AND NOT EXISTS (SELECT FROM legal_restriction WHERE account=$1)";
        let locked;
        let statement = if writing {
            locked = format!("{check} FOR UPDATE");
            locked.as_str()
        } else {
            check
        };
        if t.query_opt(statement, &[&id]).await?.is_none() {
            return Err(DENIED);
        }
    }
    Ok(Scope {
        point,
        actor,
        operator,
        user,
        app,
        delegation,
    })
}

// Kept only by the in-flight HTTP request. Never issue a confirmation token
// until the entire selected scope has been checked and projected.
#[derive(Default)]
pub(crate) struct Inspection {
    previous: Option<(Scope, i64, String, i64)>,
    cursor: seals::InspectionCursor,
}
impl Inspection {
    pub(crate) async fn step(
        &mut self,
        volume: &volume::Volume,
        t: &Transaction<'_>,
        actor: Uuid,
        operator: bool,
        v: &Value,
    ) -> Res<Option<Value>> {
        let scope = admit(t, actor, operator, v, false).await?;
        if self.previous.is_none() {
            seals::validate(t, scope.point).await?;
        }
        let row = t
            .query_opt(
                "SELECT c.boundary,s.checksum,h.epoch FROM checkpoint c
             JOIN checkpoint_seal s ON s.point=c.id CROSS JOIN hotel_instance h WHERE c.id=$1",
                &[&scope.point],
            )
            .await?
            .ok_or(REVIEW)?;
        let cutoff: i64 = row.get(0);
        let identity = (scope, cutoff, row.get::<_, String>(1), row.get::<_, i64>(2));
        if let Some(prior) = &self.previous {
            if prior.0 != scope {
                return Err(DENIED);
            }
            if prior != &identity {
                return Err(REVIEW);
            }
        } else {
            self.previous = Some(identity);
        }
        let (done, _) = self
            .cursor
            .advance(t, volume, cutoff, scope.user, scope.app, true)
            .await?;
        if !done {
            return Ok(None);
        }
        project(t, scope, cutoff, "inspect", v).await.map(Some)
    }
}

pub(crate) async fn run(
    volume: &volume::Volume,
    t: &Transaction<'_>,
    actor: Uuid,
    operator: bool,
    cmd: &str,
    v: &Value,
) -> Res<Value> {
    let scope = admit(t, actor, operator, v, cmd == "restore").await?;
    if cmd == "restore" {
        t.batch_execute("LOCK TABLE encrypted_recipient,encrypted_edition,encrypted_release,managed_item,managed_contract,managed_file_permission,app_member,grants_v2,legal_restriction,secure_room,secure_member,secure_room_device,secure_message,secure_media,mls_group,mls_group_member,mls_delivery,device_identity IN SHARE MODE").await?;
    }
    let (cutoff, _) = seals::inspect(t, volume, scope.point, scope.user, scope.app).await?;
    project(t, scope, cutoff, cmd, v).await
}

async fn project(
    t: &Transaction<'_>,
    scope: Scope,
    cutoff: i64,
    cmd: &str,
    v: &Value,
) -> Res<Value> {
    let Scope {
        point,
        actor,
        operator,
        user,
        app,
        delegation,
    } = scope;
    if !operator {
        let dream = app.ok_or(DENIED)?;
        // Guessed IDs cannot turn an unrelated empty snapshot into an
        // authorized destructive rollback. Recheck for a live record or
        // the exact protected dream operation, including after task expiry.
        t.query_opt(
            "SELECT 1 WHERE EXISTS (
                SELECT FROM recovery_guard g JOIN checkpoint c ON c.id=g.point
                WHERE g.point=$1 AND g.dream=$2 AND c.locked
            ) OR EXISTS (
                SELECT FROM journal j WHERE j.dream_id=$2 AND j.change_id<=$3
                  AND j.digest IS NOT NULL AND NOT EXISTS (
                    SELECT FROM journal n WHERE n.traveler_id=j.traveler_id
                    AND n.dream_id=j.dream_id AND n.k=j.k
                    AND n.change_id>j.change_id AND n.change_id<=$3
                  )
            )",
            &[&point, &dream, &cutoff],
        )
        .await?
        .ok_or(DENIED)?;
    }
    let profiles = if app.is_none() {
        preferences(t, point, user, cmd == "restore").await?
    } else {
        vec![]
    };
    let mut h = Sha256::new();
    let root=t.query_one("SELECT epoch,policy_revision,login_revision,s.checksum FROM hotel_instance JOIN checkpoint_seal s ON s.point=$1 FOR SHARE",&[&point]).await?;
    let binding = (
        root.get::<_, i64>(0),
        root.get::<_, i64>(1),
        root.get::<_, i64>(2),
        root.get::<_, &str>(3),
    );
    h.update(
        serde_json::to_vec(&(binding, point, actor, operator, user, app, delegation)).unwrap(),
    );
    for p in &profiles {
        h.update(
            serde_json::to_vec(&(p.get::<_, Uuid>(0), p.get::<_, i64>(1), p.get::<_, &str>(2)))
                .unwrap(),
        );
    }
    let rows = t
        .query_raw(
            include_str!("changes.sql"),
            [&cutoff as &(dyn ToSql + Sync), &user, &app],
        )
        .await?;
    let mut structure = StructureReview::default();
    let (conflicts, mut skipped, total, files) = impacts(rows, &mut structure, &mut h).await?;
    structure.inspect(t, &mut h).await?;
    let protected = skipped.len();
    let changes = profiles.len() + total - protected;
    let plan = format!("{:x}", h.finalize());
    if cmd == "inspect" {
        // Long scans must not extend a delegated lease beyond its deadline.
        if let Some(id) = app
            && authorize(t, actor, id, operator).await? != delegation
        {
            return Err(DENIED);
        }
        let mut result = json!({"changes":changes,"protected":protected,"profiles":profiles.len(),"conflictCount":conflicts.len(),
            "files":files,
            "conflicts":[],"requiresAdmin":!operator && !conflicts.is_empty()});
        if structure.blocked > 0 {
            result["schemaBlockCount"] = json!(structure.blocked);
            result["schemaBlocks"] = json!(structure.examples);
        }
        if structure.blocked > 0 || (!operator && !conflicts.is_empty()) {
            return Ok(result);
        }
        if operator {
            result["conflicts"] = json!(
                conflicts
                    .iter()
                    .map(|(id, obj)| obj.describe(id))
                    .collect::<Vec<_>>()
            );
        }
        let token = secret();
        t.execute("INSERT INTO restore_review(actor,token_hash,plan_hash,expires)
          VALUES ($1,$2,$3,clock_timestamp()+interval '120 seconds')
          ON CONFLICT(actor) DO UPDATE SET token_hash=excluded.token_hash, plan_hash=excluded.plan_hash, expires=excluded.expires",
          &[&actor,&digest(token.as_bytes()),&plan]).await?;
        result["plan"] = json!(token);
        result["expiresIn"] = json!(120);
        return Ok(result);
    }
    if structure.blocked > 0 {
        return Err(studio_data::INCOMPATIBLE);
    }
    if cmd != "restore" || changes == 0 || v["confirmScope"] != v["scope"] {
        return Err(REVIEW);
    }
    let token = v["confirm"]
        .as_str()
        .filter(|s| s.len() == 43)
        .ok_or(REVIEW)?;
    if t.execute("DELETE FROM restore_review WHERE actor=$1 AND token_hash=$2 AND plan_hash=$3 AND expires>clock_timestamp()",
         &[&actor,&digest(token.as_bytes()),&plan]).await?!=1{return Err(REVIEW)}
    let choices = decisions(v, &conflicts, operator, &mut skipped)?;
    let count = profiles.len() + total - skipped.len();
    let mut guard = None;
    if count > 0 {
        let id = history::capture(t, false).await?.ok_or(REVIEW)?;
        t.execute(
            "INSERT INTO recovery_guard(point,actor,source,dream,kind) VALUES($1,$2,$3,$4,'restore')",
            &[&id, &actor, &point, &app],
        )
        .await?;
        guard = Some(id);
        // Re-run the same projection under the boundary and ACL locks. Keep the
        // large append inside PostgreSQL. The client never materializes a hotel
        // worth of payloads or row metadata to perform a historical rollback.
        let skipped = skipped.iter().copied().collect::<Vec<_>>();
        let source = include_str!("changes.sql").trim().trim_end_matches(';');
        let sql=format!("WITH selected AS MATERIALIZED (SELECT traveler_id,dream_id,k,previous,room FROM ({source}) c WHERE NOT (c.change_id=ANY($4::bigint[]))),
          changed_rooms AS (UPDATE secure_room SET edits=edits+1 WHERE id IN (SELECT room FROM selected))
          INSERT INTO journal(traveler_id,dream_id,k,digest,request_id)
          SELECT traveler_id,dream_id,k,previous,gen_random_uuid() FROM selected");
        let appended = t.execute(&sql, &[&cutoff, &user, &app, &skipped]).await?;
        if appended as usize + profiles.len() != count {
            return Err(REVIEW);
        }
        for p in &profiles {
            let changed=t.execute("WITH snap AS (SELECT convert_from(payload,'UTF8')::jsonb body FROM record_blob WHERE digest=$3)
              UPDATE traveler t SET name=s.body->>'name',
                favorites=ARRAY(SELECT x::uuid FROM jsonb_array_elements_text(s.body->'favorites') x),revision=revision+1
              FROM snap s WHERE t.id=$1 AND t.revision=$2 AND t.enabled",
              &[&p.get::<_,Uuid>(0),&p.get::<_,i64>(1),&p.get::<_,&str>(2)]).await?;
            if changed != 1 {
                return Err(REVIEW);
            }
        }
        // A restored data generation must never reuse an in-flight grant,
        // subscription or active wrapping key. Trust, refusals and the
        // immutable revocation history do not travel back with the data.
        t.execute(
            "DELETE FROM cloud_run WHERE ($1::uuid IS NULL OR actor=$1)
               AND ($2::uuid IS NULL OR dream=$2)",
            &[&user, &app],
        )
        .await?;
        t.execute(
            "DELETE FROM managed_subscription WHERE ($1::uuid IS NULL OR actor=$1)
               AND ($2::uuid IS NULL OR dream=$2)",
            &[&user, &app],
        )
        .await?;
        t.execute(
            "UPDATE sync_object_key k SET revoked_at=clock_timestamp()
             FROM cloud_object o WHERE o.object_id=k.object_id AND k.revoked_at IS NULL
               AND ($1::uuid IS NULL OR k.actor=$1) AND ($2::uuid IS NULL OR o.dream=$2)",
            &[&user, &app],
        )
        .await?;
        t.execute("UPDATE hotel_instance SET epoch=epoch+1", &[])
            .await?;
    }
    if let Some(id) = app
        && authorize(t, actor, id, operator).await? != delegation
    {
        return Err(DENIED);
    }
    let info = json!({"count":count,"point":point,"guard":guard,"dream":app,"traveler":user,
       "protected":protected,"kept":skipped.len()-protected,"profiles":profiles.len(),"decisions":choices});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'restore',$2)",
        &[&actor, &info],
    )
    .await?;
    Ok(info)
}
