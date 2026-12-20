//! Host-only dispatch. No local channel, owner token, guest arguments or
//! cached responses can confer agency. The owner supplies a verified lease.
use super::*;

impl Running {
    fn delegated(&self, audience: &str) -> impl Iterator<Item = &Value> {
        self.package["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(move |a| {
                self.machine.is_some()
                    && self.protected.is_none()
                    && self.journal.is_none()
                    && a["layer"] == self.module
                    && a["risk"] == "low"
                    && matches!(audience, "ai" | "dream")
                    && includes(&a["audience"], audience)
                    && matches!(
                        (a["permission"].as_str(), a["sideEffect"].as_str()),
                        (Some("compute"), Some("none" | "write"))
                            | (Some("media.control"), Some("device"))
                    )
            })
    }
}
impl Sessions {
    pub(crate) fn exposed(&self, app: &str, audience: &str) -> Result<Value> {
        let guard = self.0.lock().map_err(|_| CLOSED)?;
        let r = guard.get(app).ok_or(CLOSED)?.lock().map_err(|_| CLOSED)?;
        let actions: Vec<_> = r.delegated(audience).collect();
        Ok(
            json!({"dream":app,"session":r.session,"digest":r.hash,"version":r.package["version"],
          "epoch":r.epoch,"sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":r.host_sdk,
          "actions":actions}),
        )
    }
    // The request UUID used by the machine is chosen by the broker. Each
    // external principal has a separate replay ledger, independent of the UI.
    pub(crate) async fn perform(
        &self,
        app: String,
        audience: &'static str,
        mut call: Value,
        valid: impl Fn() -> bool + Send + 'static,
    ) -> Result<Value> {
        let permit = slot()?;
        let runs = self.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = permit;
            // Keep membership stable through the commit. Never invoke an
            // imported function or perform network I/O under the lock.
            let guard = runs.0.lock().map_err(|_| CLOSED)?;
            let mut r = guard.get(&app).ok_or(CLOSED)?.lock().map_err(|_| CLOSED)?;
            r.check(&call)?;
            let action = r
                .delegated(audience)
                .find(|a| a["name"] == call["name"] && a["version"] == call["version"])
                .cloned()
                .ok_or(DENIED)?;
            call["request"] = json!(key());
            r.execute(&call, &action, &valid)
        })
        .await
        .map_err(|_| INVALID)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn separate_audiences_bind_live_actor_and_stop_on_revocation() {
        let runs = Sessions::default();
        let id = key();
        let context = json!({"dream":id,"digest":"bound","hostSdkVersion":"0.5.0","epoch":3});
        let radio: Value =
            serde_json::from_slice(include_bytes!("examples/radio/dream.json")).unwrap();
        let mut result = json!({"result":radio,"epoch":3});
        runs.accepted("open", &context, &mut result).await.unwrap();
        let actor = runs.exposed(&id, "ai").unwrap();
        assert!(
            actor["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["name"] == "music.pause")
        );
        assert!(
            !actor["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["name"] == "music.play")
        );
        assert_eq!(runs.exposed(&id, "dream").unwrap()["actions"], json!([]));
        let mut request = json!({"dream":id,"digest":"bound","epoch":3,"session":actor["session"],"version":1,"name":"music.pause","input":{}});
        assert_eq!(
            runs.perform(id.clone(), "ai", request.clone(), || false)
                .await
                .unwrap_err(),
            DENIED
        );
        assert_eq!(
            runs.perform(id.clone(), "dream", request.clone(), || true)
                .await
                .unwrap_err(),
            DENIED
        );
        assert_eq!(
            runs.perform(id.clone(), "ai", request.clone(), || true)
                .await
                .unwrap()["media"],
            "pause"
        );
        request["name"] = json!("music.play");
        assert_eq!(
            runs.perform(id.clone(), "ai", request.clone(), || true)
                .await
                .unwrap_err(),
            DENIED
        );
        runs.forget(&json!(id));
        assert_eq!(
            runs.perform(id, "ai", request, || true).await.unwrap_err(),
            CLOSED
        );
    }
}
