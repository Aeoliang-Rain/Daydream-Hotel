//! A merge can only run as an explicitly approved cloud action. It sees the
//! current projection, never a historical document or an administrator view.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Merge {
    pub resource: String,
    table: String,
    fields: Vec<String>,
}
#[derive(Clone)]
pub(crate) struct PreparedMerge {
    pub(crate) envelope: Value,
    pub(crate) bound: Value,
    pub(crate) id: Uuid,
    pub(crate) current: String,
}

impl Merge {
    pub(crate) fn validate(&self, db: &Value, action: &Value) -> Res<()> {
        direct_access(db)?;
        let (_, schema) = contract(db)?;
        let table = schema.table(&self.table)?;
        if db["id"] != self.resource
            || self.fields.is_empty()
            || self.fields.len() > 16
            || self.fields.iter().collect::<BTreeSet<_>>().len() != self.fields.len()
            || action["input"]["id"] != "string"
            || action["input"]["revision"] != "string"
            || action["sideEffect"] != "write"
            || action["risk"] == "low"
            || action["output"] != json!({"id":"string","revision":"string"})
        {
            return Err(BAD);
        }
        for key in &self.fields {
            table.public(key)?;
        }
        Ok(())
    }

    /// Phase 1: validates access, meters the write, and reads the current row
    /// snapshot so WASM execution can proceed outside the PostgreSQL transaction.
    pub(crate) async fn prepare(
        &self,
        t: &Transaction<'_>,
        scope: (Uuid, Uuid, i64),
        manifest: &Value,
        envelope: Value,
    ) -> Res<PreparedMerge> {
        self.prepare_inner(t, scope, manifest, envelope, true).await
    }

    /// Re-reads the current row snapshot after a Phase-3 CAS conflict without
    /// double-metering the already-admitted call.
    pub(crate) async fn refresh(
        &self,
        t: &Transaction<'_>,
        scope: (Uuid, Uuid, i64),
        manifest: &Value,
        envelope: Value,
    ) -> Res<PreparedMerge> {
        self.prepare_inner(t, scope, manifest, envelope, false).await
    }

    async fn prepare_inner(
        &self,
        t: &Transaction<'_>,
        (uid, app, epoch): (Uuid, Uuid, i64),
        manifest: &Value,
        mut envelope: Value,
        meter: bool,
    ) -> Res<PreparedMerge> {
        let identity = &envelope["identity"];
        let bound =
            json!({"resource":self.resource,"epoch":identity["epoch"],"digest":identity["digest"]});
        let ctx = context(t, uid, app, epoch, manifest, &bound).await?;
        let table = ctx.table(&self.table)?;
        let id = crate::hotel::id(&envelope["input"], "id")?;
        let base = envelope["input"]["revision"].as_str().ok_or(BAD)?;
        if meter {
            ctx.meter(t, 2).await?;
        }
        let item = Item::load(t, &ctx, &self.table, id).await?;
        if item.owner != ctx.actor
            && (table.share != Sharing::Write
                || !item.writers.contains(&ctx.member)
                || !item.readers.contains(&ctx.member))
        {
            return Err(DENY);
        }
        let (rev, mut projection) = item.fetch(t, &ctx).await?;
        if projection.is_null() {
            return Err(DENY);
        }
        let current = revision(id, rev, item.acl);
        let conflict = current != base;
        if conflict {
            let bases = t
                .query(
                    "SELECT change_id FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k=$3
                 AND digest IS NOT NULL ORDER BY change_id DESC LIMIT 64",
                    &[&item.owner, &ctx.app, &item.ledger],
                )
                .await?;
            if !bases
                .iter()
                .any(|row| revision(id, row.get(0), item.acl) == base)
            {
                return Err(Fault(409, "WRITE_CONFLICT"));
            }
        }
        projection
            .as_object_mut()
            .ok_or(BAD)?
            .retain(|field, _| self.fields.contains(field));
        envelope["state"] = json!({"current":projection,"revision":current,"conflict":conflict});
        Ok(PreparedMerge {
            envelope,
            bound,
            id,
            current,
        })
    }

    /// Phase 3: validates the WASM patch and applies it via CAS against `prep.current`.
    pub(crate) async fn finalize(
        &self,
        t: &Transaction<'_>,
        (uid, app, epoch): (Uuid, Uuid, i64),
        manifest: &Value,
        prep: &PreparedMerge,
        patch: Value,
    ) -> Res<Value> {
        if patch
            .as_object()
            .is_none_or(|o| o.is_empty() || o.keys().any(|key| !self.fields.contains(key)))
        {
            return Err(Fault(422, "FUNCTION_RESULT_DENIED"));
        }
        let ctx = context(t, uid, app, epoch, manifest, &prep.bound).await?;
        let table = ctx.table(&self.table)?;
        table.validate(&patch, false, false)?;
        let valid = t
            .query_opt(
                "SELECT 1 FROM edition WHERE dream_id=$1 AND digest=$2 AND NOT revoked
             AND (until_time IS NULL OR until_time>clock_timestamp()) FOR SHARE",
                &[&app, &prep.bound["digest"].as_str().ok_or(BAD)?],
            )
            .await?;
        if valid.is_none() {
            return Err(Fault(409, "UPDATE_REQUIRED"));
        }
        change(
            t,
            &ctx,
            &Change::Update {
                table: self.table.clone(),
                id: prep.id,
                revision: Some(prep.current.clone()),
                overwrite: false,
                values: patch,
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn merge_is_restricted_to_published_visible_columns() {
        let manifest: Value =
            serde_json::from_slice(include_bytes!("../../../examples/tandem/manifest.json"))
                .unwrap();
        let database = &manifest["resources"][0];
        let action = &manifest["actions"][0];
        let mut spec = Merge {
            resource: "itinerary".into(),
            table: "routes".into(),
            fields: vec!["steps".into()],
        };
        assert!(spec.validate(database, action).is_ok());
        for (key, value) in [
            ("location", json!("local")),
            ("encrypted", json!(true)),
            ("classification", json!("private")),
            ("access", json!("function")),
        ] {
            let mut db = database.clone();
            db[key] = value;
            assert!(spec.validate(&db, action).is_err());
        }
        for (key, value) in [
            ("sideEffect", json!("payment")),
            ("risk", json!("low")),
            ("output", json!({"memo":"string"})),
        ] {
            let mut altered = action.clone();
            altered[key] = value;
            assert!(spec.validate(database, &altered).is_err());
        }
        for fields in [
            vec![],
            vec!["memo".into()],
            vec!["unknown".into()],
            vec!["steps".into(), "steps".into()],
        ] {
            spec.fields = fields;
            assert!(spec.validate(database, action).is_err());
        }
    }
}
