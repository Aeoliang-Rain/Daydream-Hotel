use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    table: String,
    id: Option<Uuid>,
    #[serde(default = "empty")]
    filter: Value,
}
fn empty() -> Value {
    json!({})
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum ReadOp {
    Limits,
    KvGet {
        key: String,
    },
    KvList {
        after: Option<String>,
    },
    List {
        selection: Selection,
        after: Option<Uuid>,
    },
    Count {
        selection: Selection,
    },
    Query {
        name: String,
        version: u32,
        parameters: Value,
        after: Option<Uuid>,
    },
    Subscribe {
        selection: Selection,
        stream: Option<Uuid>,
    },
    Poll {
        selection: Selection,
        cursor: Uuid,
        stream: Option<Uuid>,
    },
    Unsubscribe {
        cursor: Option<Uuid>,
        stream: Option<Uuid>,
    },
}
struct View {
    selection: Selection,
    fields: Vec<String>,
    join: Option<(String, String)>,
    count: bool,
    after: Option<Uuid>,
}
impl View {
    fn new(selection: Selection) -> Self {
        Self {
            selection,
            fields: vec![],
            join: None,
            count: false,
            after: None,
        }
    }
}
// Restrict the authorization set before evaluating either caller predicates
// or a published semi-join. The query text has no project-supplied fragments.
// SHA-256 is checked on each copy before converting UTF-8 to jsonb.
const VISIBLE:&str="
 WITH readable AS (
  SELECT m.id,m.owner,m.readers,m.writers,m.grant_version,a.member,j.change_id,
   CASE WHEN encode(sha256(b.payload),'hex')=j.digest THEN convert_from(b.payload,'UTF8')::jsonb
        WHEN encode(sha256(b.replica),'hex')=j.digest THEN convert_from(b.replica,'UTF8')::jsonb
        ELSE NULL END AS doc
  FROM managed_item m
  JOIN app_member a ON a.dream=m.dream AND a.account=m.owner
  JOIN LATERAL (
   SELECT change_id,digest FROM journal WHERE dream_id=m.dream AND traveler_id=m.owner AND k=m.ledger
   ORDER BY change_id DESC LIMIT 1
  ) j ON j.digest IS NOT NULL
  LEFT JOIN record_blob b ON b.digest=j.digest
  WHERE m.dream=$1 AND m.resource=$2 AND m.collection=$3
    AND (m.owner=$4 OR ($5::uuid=ANY(m.readers) AND $6::boolean AND EXISTS(
       SELECT 1 FROM traveler p JOIN grants_v2 g ON g.traveler_id=p.id
        WHERE p.id=m.owner AND p.enabled AND g.dream_id=m.dream AND g.cap='open'
          AND NOT EXISTS(SELECT 1 FROM legal_restriction r WHERE r.account=p.id))))
    AND ($7::uuid IS NULL OR m.id=$7)
    AND ($8::uuid IS NULL OR m.id>$8)
 ), visible AS (
  SELECT * FROM readable x WHERE x.doc IS NULL OR
    (x.doc @> $9::jsonb AND ($10::text IS NULL OR EXISTS(
     SELECT 1 FROM managed_item y
      JOIN live_record_size live ON live.traveler_id=y.owner AND live.dream_id=y.dream AND live.k=y.ledger
      JOIN app_member am ON am.dream=y.dream AND am.account=y.owner
      WHERE y.dream=$1 AND y.resource=$2 AND y.collection=$10
       AND y.id=(x.doc->>$11::text)::uuid
       AND (y.owner=$4 OR ($5::uuid=ANY(y.readers) AND $12::boolean AND EXISTS(
       SELECT 1 FROM traveler p JOIN grants_v2 g ON g.traveler_id=p.id
        WHERE p.id=y.owner AND p.enabled AND g.dream_id=y.dream AND g.cap='open'
          AND NOT EXISTS(SELECT 1 FROM legal_restriction r WHERE r.account=p.id))))
    )))
 )";

fn is_unfiltered(joined: Option<&str>, filter: &Value) -> bool {
    joined.is_none() && filter.as_object().is_some_and(|m| m.is_empty())
}

async fn select(t: &Transaction<'_>, ctx: &Context<'_>, q: View) -> Res<Value> {
    let s = q.selection;
    let table = ctx.table(&s.table)?;
    table.filter(&s.filter)?;
    if q.count && q.after.is_some() {
        return Err(BAD);
    }
    let (ref_field, joined, allow_join) = if let Some((key, other)) = q.join {
        let another = ctx.table(&other)?;
        (Some(key), Some(other), another.share != Sharing::Personal)
    } else {
        (None, None, false)
    };
    let share = table.share != Sharing::Personal;
    let unfiltered = is_unfiltered(joined.as_deref(), &s.filter);
    let args: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[
        &ctx.app,
        &ctx.db,
        &s.table,
        &ctx.actor,
        &ctx.member,
        &share,
        &s.id,
        &q.after,
        &s.filter,
        &joined,
        &ref_field,
        &allow_join,
    ];
    const CORRUPT: Fault = Fault(503, "BLOB_CORRUPT");
    if q.count {
        if unfiltered {
            // Fast path: count live authorized rows via managed_item + live_record_size
            // without reading record_blob, computing SHA-256, or casting UTF-8 to jsonb.
            let sql = "SELECT count(*)
              FROM managed_item m
              JOIN app_member a ON a.dream=m.dream AND a.account=m.owner
              JOIN live_record_size l ON l.traveler_id=m.owner AND l.dream_id=m.dream AND l.k=m.ledger
              WHERE m.dream=$1 AND m.resource=$2 AND m.collection=$3
                AND (m.owner=$4 OR ($5::uuid=ANY(m.readers) AND $6::boolean AND EXISTS(
       SELECT 1 FROM traveler p JOIN grants_v2 g ON g.traveler_id=p.id
        WHERE p.id=m.owner AND p.enabled AND g.dream_id=m.dream AND g.cap='open'
          AND NOT EXISTS(SELECT 1 FROM legal_restriction r WHERE r.account=p.id))))
                AND ($7::uuid IS NULL OR m.id=$7)";
            let stmt = t.prepare_cached(sql).await?;
            let count: i64 = t
                .query_one(
                    &stmt,
                    &[
                        &ctx.app,
                        &ctx.db,
                        &s.table,
                        &ctx.actor,
                        &ctx.member,
                        &share,
                        &s.id,
                    ],
                )
                .await?
                .get(0);
            return Ok(json!({"count": count}));
        }
        let sql = format!("{VISIBLE} SELECT count(*), count(doc) FROM visible");
        let stmt = t.prepare_cached(&sql).await?;
        let r = t.query_one(&stmt, args).await?;
        let count: i64 = r.get(0);
        if count != r.get::<_, i64>(1) {
            return Err(CORRUPT);
        }
        return Ok(json!({"count": count}));
    }
    let rows = if unfiltered {
        // Fast path: push ORDER BY m.id LIMIT (PAGE+1) BEFORE joining record_blob
        // and computing SHA-256 so large collections only hash the returned page.
        let sql = format!(
            "WITH page AS (
              SELECT m.id,m.owner,m.readers,m.writers,m.grant_version,a.member,j.change_id,j.digest
              FROM managed_item m
              JOIN app_member a ON a.dream=m.dream AND a.account=m.owner
              JOIN LATERAL (
                SELECT change_id,digest FROM journal WHERE dream_id=m.dream AND traveler_id=m.owner AND k=m.ledger
                ORDER BY change_id DESC LIMIT 1
              ) j ON j.digest IS NOT NULL
              WHERE m.dream=$1 AND m.resource=$2 AND m.collection=$3
                AND (m.owner=$4 OR ($5::uuid=ANY(m.readers) AND $6::boolean AND EXISTS(
       SELECT 1 FROM traveler p JOIN grants_v2 g ON g.traveler_id=p.id
        WHERE p.id=m.owner AND p.enabled AND g.dream_id=m.dream AND g.cap='open'
          AND NOT EXISTS(SELECT 1 FROM legal_restriction r WHERE r.account=p.id))))
                AND ($7::uuid IS NULL OR m.id=$7)
                AND ($8::uuid IS NULL OR m.id>$8)
              ORDER BY m.id
              LIMIT {}
            )
            SELECT p.id,p.owner,p.member,p.readers,p.writers,p.change_id,p.grant_version,
              CASE WHEN encode(sha256(b.payload),'hex')=p.digest THEN convert_from(b.payload,'UTF8')::jsonb
                   WHEN encode(sha256(b.replica),'hex')=p.digest THEN convert_from(b.replica,'UTF8')::jsonb
                   ELSE NULL END AS doc
            FROM page p
            LEFT JOIN record_blob b ON b.digest=p.digest
            ORDER BY p.id",
            PAGE + 1
        );
        let stmt = t.prepare_cached(&sql).await?;
        t.query(
            &stmt,
            &[
                &ctx.app,
                &ctx.db,
                &s.table,
                &ctx.actor,
                &ctx.member,
                &share,
                &s.id,
                &q.after,
            ],
        )
        .await?
    } else {
        let sql = format!(
            "{VISIBLE} SELECT id,owner,member,readers,writers,change_id,grant_version,doc FROM visible ORDER BY id LIMIT {}",
            PAGE + 1
        );
        let stmt = t.prepare_cached(&sql).await?;
        t.query(&stmt, args).await?
    };
    let hidden = table.hidden();
    let mut items = Vec::with_capacity(PAGE);
    for r in rows.iter().take(PAGE) {
        let id: Uuid = r.get(0);
        let own = r.get::<_, Uuid>(1) == ctx.actor;
        let mut doc = r.get::<_, Option<Value>>(7).ok_or(CORRUPT)?;
        doc.as_object_mut().ok_or(CORRUPT)?.retain(|k, _| {
            (own || !hidden.contains(k)) && (q.fields.is_empty() || q.fields.contains(k))
        });
        let mut entry = json!({"id":id,"owner":r.get::<_,Uuid>(2),"revision":revision(id,r.get(5),r.get(6)),"values":doc});
        if own {
            entry["readers"] = json!(r.get::<_, Vec<Uuid>>(3));
            entry["writers"] = json!(r.get::<_, Vec<Uuid>>(4));
        }
        items.push(entry);
    }
    let mut response = json!({"rows":items});
    if rows.len() > PAGE {
        response["after"] = items[PAGE - 1]["id"].clone();
    }
    Ok(response)
}

async fn subscriptions(
    t: &Transaction<'_>,
    ctx: &Context<'_>,
    sel: Selection,
    cursor: Option<Uuid>,
    stream: Option<Uuid>,
) -> Res<Value> {
    if stream.is_some_and(|id| id.is_nil()) {
        return Err(BAD);
    }
    let scope = fingerprint(&json!([
        ctx.subscription,
        sel.table,
        sel.id,
        sel.filter,
        ctx.cfg.revision,
        ctx.policy_revision
    ]));
    t.execute(
        "DELETE FROM managed_subscription WHERE actor=$1 AND dream=$2
      AND (generation<>$3 OR touched<clock_timestamp()-interval '5 minutes')",
        &[&ctx.actor, &ctx.app, &ctx.epoch],
    )
    .await?;
    let old: BTreeMap<Uuid, String> = if let Some(token) = cursor {
        let row=t.query_opt("SELECT known,clock_timestamp()>=touched+($6::int * interval '1 millisecond')
          FROM managed_subscription WHERE actor=$1 AND dream=$2 AND scope=$3 AND generation=$4 AND cursor_id=$5
            AND stream_id IS NOT DISTINCT FROM $7::uuid AND binding=$8 FOR UPDATE",
            &[&ctx.actor,&ctx.app,&scope,&ctx.epoch,&token,&ctx.cfg.interval_ms,&stream,&ctx.subscription]).await?.ok_or(INVALID_CURSOR)?;
        if !row.get::<_, bool>(1) {
            return Err(LIMIT);
        }
        t.execute(
            "DELETE FROM managed_subscription WHERE cursor_id=$1",
            &[&token],
        )
        .await?;
        serde_json::from_value(row.get(0)).map_err(|_| INVALID_CURSOR)?
    } else {
        // A response can disappear after the previous cursor was consumed.
        // Rebuild the same stream from current authorization without using
        // another subscription slot or replaying the lost payload.
        if let Some(stream) = stream {
            t.execute(
                "DELETE FROM managed_subscription WHERE actor=$1 AND dream=$2 AND binding=$3 AND stream_id=$4",
                &[&ctx.actor,&ctx.app,&ctx.subscription,&stream],
            ).await?;
        }
        BTreeMap::new()
    };
    let n: i64 = t
        .query_one(
            "SELECT count(*) FROM managed_subscription WHERE actor=$1 AND dream=$2",
            &[&ctx.actor, &ctx.app],
        )
        .await?
        .get(0);
    if n >= i64::from(ctx.cfg.subscriptions) {
        return Err(Fault(429, "SUBSCRIPTION_LIMIT"));
    }
    let snapshot = select(t, ctx, View::new(sel)).await?;
    if snapshot.get("after").is_some() {
        return Err(Fault(413, "SUBSCRIPTION_TOO_BROAD"));
    }
    let mut next = BTreeMap::new();
    let mut changes = Vec::new();
    for row in snapshot["rows"].as_array().ok_or(BAD)? {
        let id = crate::hotel::id(row, "id")?;
        let revision = row["revision"].as_str().ok_or(BAD)?.to_owned();
        if old.get(&id) != Some(&revision) {
            changes.push(row);
        }
        next.insert(id, revision);
    }
    let removed = old
        .keys()
        .filter(|k| !next.contains_key(k))
        .collect::<Vec<_>>();
    let new_cursor: Uuid = t
        .query_one(
            "INSERT INTO managed_subscription(actor,dream,scope,generation,known,binding,stream_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING cursor_id",
            &[
                &ctx.actor,
                &ctx.app,
                &scope,
                &ctx.epoch,
                &json!(next),
                &ctx.subscription,
                &stream,
            ],
        )
        .await?
        .get(0);
    crate::control::enforce(t, ctx.actor, ctx.app, crate::control::Unit::Subscription).await?;
    Ok(
        json!({"cursor":new_cursor,"intervalMs":ctx.cfg.interval_ms,"reset":cursor.is_none(),"rows":changes,"removed":removed}),
    )
}

pub(super) async fn dispatch(t: &Transaction<'_>, ctx: &Context<'_>, op: &Value) -> Res<Value> {
    let command: ReadOp = serde_json::from_value(op.clone()).map_err(|_| BAD)?;
    if let ReadOp::Limits = command {
        let l = crate::control::limits(t, ctx.actor, ctx.app, false).await?;
        return Ok(
            json!({"subscriptions":ctx.cfg.subscriptions,"intervalMs":ctx.cfg.interval_ms,"perMinute":ctx.cfg.per_minute,
        "pageSize":PAGE,"recordBytes":l.record.min(16384)}),
        );
    }
    if let ReadOp::Unsubscribe { cursor, stream } = command {
        if cursor.is_none() && stream.is_none() {
            return Err(BAD);
        }
        t.execute(
            "DELETE FROM managed_subscription WHERE actor=$1 AND dream=$2 AND binding=$3
             AND (cursor_id=$4 OR stream_id=$5)",
            &[&ctx.actor, &ctx.app, &ctx.subscription, &cursor, &stream],
        )
        .await?;
        return Ok(json!({"closed":true}));
    }
    // Count and semi-join plans consume more units than a single row.
    ctx.meter(
        t,
        if matches!(command, ReadOp::Query { .. } | ReadOp::Count { .. }) {
            4
        } else {
            1
        },
    )
    .await?;
    t.batch_execute("SET LOCAL statement_timeout='1800ms'")
        .await?;
    let q = match command {
        ReadOp::KvGet { key } if ctx.schema.kv && mutation::valid_key(&key) => {
            let r=t.query_opt("SELECT m.id,m.ledger FROM managed_item m JOIN live_record_size l
             ON l.traveler_id=m.owner AND l.dream_id=m.dream AND l.k=m.ledger WHERE m.dream=$1 AND m.resource=$2 AND m.owner=$3 AND m.alias=$4 AND m.collection=''",
             &[&ctx.app,&ctx.db,&ctx.actor,&key]).await?;
            if let Some(r) = r {
                let value = history::apply(
                    t,
                    ctx.actor,
                    ctx.app,
                    "read",
                    &json!({"key":r.get::<_,String>(1)}),
                )
                .await?;
                return Ok(
                    json!({"value":value["value"],"revision":revision(r.get(0),value["revision"].as_i64().ok_or(BAD)?,0)}),
                );
            }
            return Ok(json!({"value":null}));
        }
        ReadOp::KvList { after } if ctx.schema.kv => {
            let keys=t.query("SELECT m.alias FROM managed_item m JOIN live_record_size l
             ON l.traveler_id=m.owner AND l.dream_id=m.dream AND l.k=m.ledger WHERE m.dream=$1 AND m.resource=$2 AND m.owner=$3 AND m.collection=''
             AND ($4::text IS NULL OR m.alias COLLATE \"C\">$4) ORDER BY m.alias COLLATE \"C\" LIMIT $5",
             &[&ctx.app,&ctx.db,&ctx.actor,&after,&(PAGE as i64+1)]).await?;
            let mut res = json!({"keys":keys.iter().take(PAGE).map(|r|r.get::<_,String>(0)).collect::<Vec<_>>()});
            if keys.len() > PAGE {
                res["after"] = res["keys"][PAGE - 1].clone();
            }
            return Ok(res);
        }
        ReadOp::List { selection, after } => View {
            after,
            ..View::new(selection)
        },
        ReadOp::Count { selection } => View {
            count: true,
            ..View::new(selection)
        },
        ReadOp::Query {
            name,
            version,
            parameters,
            after,
        } => {
            let query = ctx
                .schema
                .queries
                .get(&name)
                .filter(|q| q.version == version)
                .ok_or(Fault(403, "UNKNOWN_QUERY"))?;
            let plan = query.plan(&ctx.schema)?;
            let filter = plan.bind(&parameters)?;
            View {
                selection: Selection {
                    table: plan.table,
                    id: None,
                    filter,
                },
                fields: plan.fields,
                join: plan.join,
                count: plan.count,
                after,
            }
        }
        ReadOp::Subscribe { selection, stream } => {
            return subscriptions(t, ctx, selection, None, stream).await;
        }
        ReadOp::Poll {
            selection,
            cursor,
            stream,
        } => {
            return subscriptions(t, ctx, selection, Some(cursor), stream).await;
        }
        _ => return Err(BAD),
    };
    select(t, ctx, q).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfiltered_classifier_enables_fast_path_only_without_join_or_predicates() {
        assert!(is_unfiltered(None, &json!({})));
        assert!(!is_unfiltered(Some("tags"), &json!({})));
        assert!(!is_unfiltered(None, &json!({"done": true})));
        assert!(!is_unfiltered(None, &Value::Null));
    }
}
