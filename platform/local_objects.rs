//! Default local service for signed owner resources. The guest never selects
//! a filesystem path, a profile, a permission scope or an executable module.
use super::*;

pub(crate) fn available(m: &Value) -> bool {
    m["resources"].as_array().is_some_and(|items| {
        items.iter().any(|r| {
            r["location"] == "local"
                && r["access"] == "owner"
                && m["requirements"]["localState"] != r["id"]
        })
    })
}

impl Running {
    fn declared_object(&self, v: &Value) -> Result<&Value> {
        self.identity(v)?;
        self.object_actor(v)?;
        let id = text(v, "resource")?;
        if self.selected.is_empty()
            || v["channel"] != self.channel
            || self.package["layers"][&self.selected]["role"] != "frontend"
            || self.package["requirements"]["localState"] == id
            || self.objects.is_none()
        {
            return Err(DENIED);
        }
        self.package["resources"]
            .as_array()
            .and_then(|entries| {
                entries.iter().find(|r| {
                    r["id"] == id
                        && r["access"] == "owner"
                        && r["location"] == "local"
                        && matches!(r["classification"].as_str(), Some("private" | "ordinary"))
                        && matches!(r["kind"].as_str(), Some("database" | "folder"))
                        && r["encrypted"].is_boolean()
                })
            })
            .ok_or(DENIED)
    }
    pub(super) fn vault_scope(&self, v: &Value) -> Result<Option<Value>> {
        if v["method"] != "resource" {
            return Ok(None);
        }
        let r = self.declared_object(v)?;
        let Some(rule) = r.get("verification") else {
            return Ok(None);
        };
        if r["kind"] != "database"
            || r["encrypted"] != true
            || vault_rules::Guard::parse(rule).is_none()
            || vault_rules::Guard::parse(&self.vault_policy["rule"]).is_none()
            || self.vault_policy["revision"].as_u64().is_none()
        {
            return Err("VAULT_UNAVAILABLE");
        }
        Ok(Some(
            json!({"session":self.session,"channel":self.channel,"epoch":self.epoch,
            "dream":v["dream"],"version":self.hash,"frontend":self.selected,"resource":r["id"],
            "app":rule,"policy":self.vault_policy,"request":canonical_uuid(v,"request")?.to_string()}),
        ))
    }
    fn disclosure_key(&self,v:&Value)->Result<String>{
        let (module,hash)=self.object_actor(v)?;
        Ok(json!([module,hash,text(v,"resource")?]).to_string())
    }
    pub(super) fn disclosure_for_object(&self, v: &Value) -> Result<Option<Value>> {
        let resource = self.declared_object(v)?;
        let op = &v["operation"];
        if !matches!(text(op, "kind")?, "get" | "put")
            && !(op["kind"] == "remove" && resource["encrypted"] == true)
            && !local_attachments::applies(resource, op)
        {
            return Err(DENIED);
        }
        let object = canonical_uuid(op, "object")?;
        let request = canonical_uuid(v, "request")?;
        if resource["classification"] != "private"
            || !matches!(op["kind"].as_str(), Some("get" | "preview"))
            || self.choices.contains(&self.disclosure_key(v)?)
        {
            return Ok(None);
        }
        let ui = &self.package["layers"][&self.selected];
        let (local,local_digest) = self.object_actor(v)?;
        Ok(Some(json!({
            "resource":resource,"dream":v["dream"],"epoch":self.epoch,"digest":self.hash,
            "frontend":self.selected,"interfaceLabel":ui["label"],"frontendDigest":ui["sha256"],
            "local":local,"localDigest":local_digest,
            "channel":self.channel,"session":self.session,"request":request.to_string(),"object":object.to_string()
        })))
    }
    pub(super) fn access_object(
        &mut self,
        v: &Value,
        permit: Option<(Value, bool)>,
    ) -> Result<Value> {
        let request = canonical_uuid(v, "request")?;
        if self.completed.contains(&request) {
            return Err("REPLAY");
        }
        if self.completed.len() >= 8192 {
            return Err("REATTACH_REQUIRED");
        }
        if let Some(scope) = self.disclosure_for_object(v)? {
            let (approved, running) = permit.ok_or("LOCAL_PRIVACY_REQUIRED")?;
            if approved != scope {
                return Err(DENIED);
            }
            if running {
                self.choices.insert(self.disclosure_key(v)?);
            }
        }
        let now = Instant::now();
        let limiter = self.rates.entry(String::new()).or_insert((now, 0));
        if limiter.0.elapsed() >= Duration::from_secs(60) {
            *limiter = (now, 0)
        }
        if limiter.1 >= 180 {
            return Err("RATE_LIMIT");
        }
        limiter.1 += 1;
        self.completed.insert(request);
        let resource = self.declared_object(v)?;
        let operation = &v["operation"];
        let object = canonical_uuid(operation, "object")?.to_string();
        let app = Uuid::parse_str(text(v, "dream")?).map_err(|_| DENIED)?;
        let key = storage_key(&app.to_string(), resource)?;
        let store = self.objects.as_ref().ok_or("LOCAL_STORAGE_UNAVAILABLE")?;
        if local_attachments::applies(resource, operation) {
            let store = store.clone();
            return local_attachments::access(
                &mut self.transfer,
                store.as_ref(),
                &app.to_string(),
                &key,
                &object,
                operation,
            );
        }
        let (rev, mut saved) = store.read(&key)?;
        let entries = saved.as_object_mut().ok_or("INVALID_LOCAL_DATA")?;
        let row = entries.get(&object);
        if operation["kind"] == "get" {
            let record = row.ok_or("NOT_FOUND")?;
            if !operation["revision"].is_null() && operation["revision"] != record["revision"] {
                return Err("LOCAL_WRITE_CONFLICT");
            }
            return Ok(record.clone());
        }
        if operation["kind"] == "remove" {
            let expected = canonical_uuid(operation, "revision")?;
            if row.is_none_or(|r| r["revision"] != expected.to_string()) {
                return Err("LOCAL_WRITE_CONFLICT");
            }
            entries.remove(&object);
            store.commit(&key, rev, &saved)?;
            return Ok(json!({"removed": true}));
        }
        let previous = row.map(|r| &r["revision"]).unwrap_or(&Value::Null);
        if &operation["parent"] != previous {
            return Err("LOCAL_WRITE_CONFLICT");
        }
        let value = operation.get("value").ok_or(DENIED)?;
        let limit = if resource["encrypted"] == true {
            65536
        } else {
            24576
        };
        if serde_json::to_vec(value).map_err(|_| INVALID)?.len() > limit {
            return Err("OBJECT_LIMIT");
        }
        let revision = Uuid::new_v4().to_string();
        entries.insert(object, json!({"revision":revision,"value":value}));
        if serde_json::to_vec(&saved).map_err(|_| INVALID)?.len() > 512 * 1024 {
            return Err("LOCAL_QUOTA");
        }
        store.commit(&key, rev, &saved)?;
        Ok(json!({"revision":revision}))
    }
}
fn canonical_uuid(v: &Value, name: &str) -> Result<Uuid> {
    let raw = text(v, name)?;
    let id = Uuid::parse_str(raw).map_err(|_| DENIED)?;
    if id.to_string() != raw || id.is_nil() {
        return Err(DENIED);
    }
    Ok(id)
}

// Only the trusted native automation broker can construct this request.
// Never use the active frontend's channel or borrow its disclosure decisions.
#[allow(dead_code)]
impl Sessions {
    pub(crate) fn object_sources(&self, binding: &Value) -> Result<Value> {
        let mut result = self
            .2
            .lock()
            .map_err(|_| CLOSED)?
            .cloud_sources(binding)
            .ok_or(CLOSED)?;
        if let Ok(local) = self.native_objects(binding) {
            result["resources"]
                .as_array_mut()
                .ok_or(CLOSED)?
                .extend_from_slice(local["resources"].as_array().ok_or(CLOSED)?);
            result["session"] = local["session"].clone();
        }
        Ok(result)
    }
    #[allow(dead_code)] // Native only
    pub(crate) fn vault_scope(&self, v: &Value) -> Result<Option<Value>> {
        if v["method"] != "resource" {
            return Ok(None);
        }
        let runs = self.0.lock().map_err(|_| CLOSED)?;
        let run = runs
            .get(text(v, "dream")?)
            .ok_or(CLOSED)?
            .lock()
            .map_err(|_| CLOSED)?;
        run.vault_scope(v)
    }
    fn native_objects(&self, binding: &Value) -> Result<Value> {
        let map = self.0.lock().map_err(|_| CLOSED)?;
        let r = map
            .get(text(binding, "dream")?)
            .ok_or(CLOSED)?
            .lock()
            .map_err(|_| CLOSED)?;
        if binding["digest"] != r.hash || binding["epoch"] != r.epoch || r.objects.is_none() {
            return Err(CLOSED);
        }
        let sources: Vec<_> = r.package["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                row["location"] == "local"
                    && row["access"] == "owner"
                    && row["encrypted"] == false
                    && matches!(row["kind"].as_str(), Some("database" | "folder"))
                    && matches!(row["classification"].as_str(), Some("ordinary" | "private"))
                    && row["id"] != r.package["requirements"]["localState"]
            })
            .collect();
        Ok(json!({"session":r.session,"resources":sources}))
    }

    pub(crate) async fn object_result(
        &self,
        scope: Value,
        valid: impl Fn() -> bool + Send + 'static,
    ) -> Result<Value> {
        let runs = self.clone();
        let permit = slot().await?;
        tokio::task::spawn_blocking(move || {
            let _slot = permit;
            let app = canonical_uuid(&scope, "dream")?.to_string();
            let resource = &scope["resource"];
            let object = canonical_uuid(&scope, "object")?.to_string();
            let map = runs.0.lock().map_err(|_| CLOSED)?;
            let r = map.get(&app).ok_or(CLOSED)?.lock().map_err(|_| CLOSED)?;
            r.check(&scope)?;
            if !valid()
                || resource["encrypted"] != false
                || resource["location"] != "local"
                || resource["access"] != "owner"
                || r.package["requirements"]["localState"] == resource["id"]
                || !r.package["resources"]
                    .as_array()
                    .is_some_and(|items| items.contains(resource))
            {
                return Err(DENIED);
            }
            let (_, records) = r
                .objects
                .as_ref()
                .ok_or(CLOSED)?
                .read(&storage_key(&app, resource)?)?;
            let row = records.get(&object).ok_or("NOT_FOUND")?;
            if !valid() {
                return Err(CLOSED);
            }
            Ok(row.clone())
        })
        .await
        .map_err(|_| CLOSED)?
    }
}
fn storage_key(app: &str, resource: &Value) -> Result<String> {
    Ok(digest(
        &serde_json::to_vec(&json!([
            if resource.get("verification").is_some() {
                "local-verified/1"
            } else {
                "local-objects/1"
            },
            app,
            resource["id"],
            resource["kind"],
            resource["classification"],
            resource["encrypted"]
        ]))
        .map_err(|_| INVALID)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory(Mutex<BTreeMap<String, (u64, Value)>>);
    impl Journal for Memory {
        fn read(&self, key: &str) -> Result<(u64, Value)> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .unwrap_or((0, json!({}))))
        }
        fn commit(&self, key: &str, previous: u64, value: &Value) -> Result<()> {
            let mut data = self.0.lock().unwrap();
            if data.get(key).map(|x| x.0).unwrap_or(0) != previous {
                return Err("LOCAL_WRITE_CONFLICT");
            }
            data.insert(key.into(), (previous + 1, value.clone()));
            Ok(())
        }
    }
    async fn request(runs:&Sessions,v:&mut Value) {
        let mut intent=v.clone();
        intent["method"]=json!("dispatch");
        intent["request"]=json!(key());
        let prefix=if v["operation"]["kind"]=="get" {"open"} else {"store"};
        let item=v["resource"].as_str().unwrap();
        intent["intent"]=json!({"name":format!("{prefix}.{item}"),"version":1,
            "input":{"text":v["operation"]["value"],"parent":v["operation"]["parent"]}});
        v["dreamCall"]=runs.call(intent).await.unwrap()["ticket"].clone();
        runs.verify_business("local",v).unwrap();
    }
    #[tokio::test]
    async fn vault_checks_authority_separately_from_privacy_and_binding() {
        let store = Arc::new(Memory::default());
        let runs = Sessions(Default::default(), Some(store.clone()), Default::default());
        let mut program: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/keepsake/dream.json")).unwrap();
        let r = &mut program["resources"][0];
        r["kind"] = json!("database");
        r["encrypted"] = json!(true);
        let id = r["id"].clone();
        let app = key();
        let normal = storage_key(&app, r).unwrap();
        r["verification"] = json!({"mode":"each"});
        assert_ne!(normal, storage_key(&app, r).unwrap());
        let mut reply = json!({"result":program,"epoch":1,"vaultPolicy":{"revision":1,"rule":{"mode":"timed"}}});
        let mut v = json!({"dream":app,"digest":"verified","epoch":1,"hostSdkVersion":"0.5.1"});
        runs.accepted("open", &v, &mut reply).await.unwrap();
        for k in ["owner", "session"] {
            v[k] = reply["local"][k].clone();
        }
        v["method"] = json!("attach");
        v["frontend"] = json!("main");
        v["channel"] = runs.call(v.clone()).await.unwrap()["channel"].clone();
        let object = "48120eef-b50a-429d-b8ff-23822b14fd3b";
        v["method"] = json!("resource");
        v["resource"] = id;
        v["request"] = json!(key());
        v["operation"] = json!({"kind":"put","object":object,"parent":null,"value":"encrypted"});
        v["verified"] = json!(true);
        request(&runs,&mut v).await;
        let check = runs.probe(&v).unwrap().unwrap();
        let proof = |scope, valid| vault_rules::Proof {
            scope,
            valid: Box::new(move || valid),
        };
        let scope = runs.vault_scope(&v).unwrap().unwrap();
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), "VAULT_LOCKED");
        assert_eq!(
            runs.call_verified(v.clone(), None, Some(proof(scope.clone(), false)))
                .await
                .unwrap_err(),
            "VAULT_LOCKED"
        );
        reply["vaultPolicy"] = json!({"revision":2,"rule":{"mode":"each"}});
        runs.accepted("check", &check, &mut reply).await.unwrap();
        assert_eq!(
            runs.call_verified(v.clone(), None, Some(proof(scope, true)))
                .await
                .unwrap_err(),
            "VAULT_LOCKED"
        );
        let scope = runs.vault_scope(&v).unwrap().unwrap();
        assert!(store.0.lock().unwrap().is_empty());
        runs.call_verified(v.clone(), None, Some(proof(scope.clone(), true)))
            .await
            .unwrap();
        v["request"] = json!(key());
        v["operation"] = json!({"kind":"get","object":object});
        request(&runs,&mut v).await;
        let permit = runs.disclosure(&v).unwrap().map(|scope| (scope, false));
        assert_eq!(
            runs.call_verified(v.clone(), permit.clone(), Some(proof(scope, true)))
                .await
                .unwrap_err(),
            "VAULT_LOCKED"
        );
        let fresh = runs.vault_scope(&v).unwrap().unwrap();
        assert_eq!(
            runs.call_verified(v.clone(), permit, Some(proof(fresh, true)))
                .await
                .unwrap()["value"],
            "encrypted"
        );
        v["channel"] = json!(key());
        assert!(runs.vault_scope(&v).is_err());
    }
    #[tokio::test]
    async fn consent_follows_actual_issuing_module_object_and_frontend() {
        let store = Arc::new(Memory::default());
        let runs = Sessions(Default::default(), Some(store.clone()), Default::default());
        let program: Value =
            serde_json::from_slice(include_bytes!("fixtures/programs/keepsake/dream.json")).unwrap();
        let mut reply = json!({"result":program,"epoch":1});
        let mut ctx = json!({"dream":key(),"digest":"verified","epoch":1,"hostSdkVersion":"0.5.1"});
        runs.accepted("open", &ctx, &mut reply).await.unwrap();
        for k in ["owner", "session"] {
            ctx[k] = reply["local"][k].clone();
        }
        ctx["method"] = json!("attach");
        ctx["frontend"] = json!("main");
        let first = runs.call(ctx.clone()).await.unwrap();
        assert_eq!(first["actions"], json!([]));
        let mut v = ctx.clone();
        v["channel"] = first["channel"].clone();
        v["method"] = json!("resource");
        let object = "48120eef-b50a-429d-b8ff-23822b14fd3b";
        for item in ["journal", "cycle", "letters", "cards"] {
            v["resource"] = json!(item);
            v["request"] = json!(key());
            v["operation"] = json!({"kind":"put","object":object,"parent":null,"value":item});
            request(&runs,&mut v).await;
            let p = runs.probe(&v).unwrap().unwrap();
            assert!(p.get("operation").is_none() && p.get("resource").is_none());
            runs.call(v.clone()).await.unwrap();
            assert_eq!(runs.call(v.clone()).await.unwrap_err(), "REPLAY");
            v["request"] = json!(key());
            request(&runs,&mut v).await;
            assert_eq!(
                runs.call(v.clone()).await.unwrap_err(),
                "LOCAL_WRITE_CONFLICT"
            );
        }
        assert_eq!(store.0.lock().unwrap().len(), 4);
        v["request"] = json!(key());
        v["operation"] = json!({"kind":"get","object":object});
        request(&runs,&mut v).await;
        let scope = runs.disclosure(&v).unwrap().unwrap();
        assert_eq!(scope["digest"], ctx["digest"]);
        let mut substituted = scope.clone();
        substituted["digest"] = json!("not-the-running-package");
        assert_eq!(
            runs.call_approved(v.clone(), Some((substituted, true))).await.unwrap_err(),
            DENIED
        );
        v["approved"] = json!(true);
        assert_eq!(
            runs.call(v.clone()).await.unwrap_err(),
            "LOCAL_PRIVACY_REQUIRED"
        );
        v["resource"] = json!("journal");
        assert_eq!(
            runs.call_approved(v.clone(), Some((scope.clone(), true)))
                .await
                .unwrap_err(),
            DENIED
        );
        v["resource"] = json!("cards");
        assert_eq!(
            runs.call_approved(v.clone(), Some((scope, true)))
                .await
                .unwrap()["value"],
            "cards"
        );
        v["request"] = json!(key());
        request(&runs,&mut v).await;
        assert_eq!(runs.call(v.clone()).await.unwrap()["value"], "cards");
        for item in ["letters", "cycle", "journal"] {
            v["resource"] = json!(item);
            v["request"] = json!(key());
            request(&runs,&mut v).await;
            assert_eq!(
                runs.call(v.clone()).await.unwrap_err(),
                "LOCAL_PRIVACY_REQUIRED"
            );
        }
        v["resource"] = json!("cards");
        for name in ["main", "large"] {
            ctx["frontend"] = json!(name);
            let next = runs.call(ctx.clone()).await.unwrap();
            assert_eq!(runs.call(v.clone()).await.unwrap_err(), DENIED);
            v["channel"] = next["channel"].clone();
            request(&runs,&mut v).await;
            assert_eq!(
                runs.call(v.clone()).await.unwrap_err(),
                "LOCAL_PRIVACY_REQUIRED"
            );
        }
        v["operation"]["object"] = json!("../profile");
        assert_eq!(runs.call(v.clone()).await.unwrap_err(), DENIED);
    }
}
