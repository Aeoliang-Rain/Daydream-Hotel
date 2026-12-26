//! Use the existing local tool pairing and its verifier. A Studio grant is
//! one-shot, in-memory and bound to the exact user-reviewed input bytes.
use super::*;
pub(crate) fn transport(s: &Local, h: &HeaderMap) -> Outcome<()> {
    super::tool_transport(s, h, "studio")
}
impl Hub {
    pub(crate) fn studio_console(&mut self, cmd: &str, d: &Value) -> Outcome<Value> {
        match cmd {
            "list" => Ok(self.status()),
            "revoke" => self.restrict(&uuid(d, "id")?, "revoke"),
            "allow" => {
                let input = text(d, "digest")?;
                if input.len() != 64 || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(bad());
                }
                Ok(self
                    .approve_in_memory(
                        &json!({"id":uuid(d,"id")?,"duration":"once","perMinute":1}),
                        Scope {
                            binding: json!({"digest":input,"dream":"studio.local"}),
                            object: None,
                            actions: BTreeMap::new(),
                            views: vec!["compile".to_owned()],
                        },
                    )?
                    .0)
            }
            _ => Err(bad()),
        }
    }
    pub(crate) fn studio_manage(&mut self, h: &HeaderMap, d: &Value) -> Outcome<Value> {
        match text(d, "op")? {
            "pair" if !h.contains_key(header::AUTHORIZATION) => self.pair(d),
            "revoke" => {
                let key = self.identity(h)?;
                self.restrict(&key, "revoke")
            }
            _ => Err(bad()),
        }
    }
    pub(crate) fn studio_start(
        &mut self,
        h: &HeaderMap,
        digest: &str,
    ) -> Outcome<(String, Arc<AtomicBool>)> {
        let id = self.identity(h)?;
        let (_, grant) = self.grant(&id)?;
        if !grant.once
            || grant.inflight.is_some()
            || grant.scope.binding["dream"] != "studio.local"
            || grant.scope.binding["digest"] != digest
        {
            return Err(denied());
        }
        let live = grant.live.clone();
        self.tools
            .get_mut(&id)
            .and_then(|v| v.grant.as_mut())
            .ok_or_else(denied)?
            .inflight = Some("compile".into());
        self.log(&id, "compile", "running");
        Ok((id, live))
    }
    pub(crate) fn studio_end(
        &mut self,
        id: &str,
        lease: &Arc<AtomicBool>,
        ok: bool,
    ) -> Outcome<()> {
        let (_, grant) = self.grant(id)?;
        if !Arc::ptr_eq(&grant.live, lease) || grant.inflight.as_deref() != Some("compile") {
            return Err(denied());
        }
        self.tools.remove(id);
        self.log(id, "compile", if ok { "completed" } else { "failed" });
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn studio_grant_is_single_use_account_and_input_bound() {
        let mut hub = Hub::default();
        let mut header = HeaderMap::new();
        let pair = hub
            .studio_manage(&header, &json!({"op":"pair","caller":"Builder"}))
            .unwrap();
        header.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", pair["credential"].as_str().unwrap()))
                .unwrap(),
        );
        let input = "a".repeat(64);
        assert!(hub.studio_start(&header, &input).is_err());
        hub.studio_console("allow", &json!({"id":pair["pairing"],"digest":input}))
            .unwrap();
        assert!(hub.studio_start(&header, &"b".repeat(64)).is_err());
        assert!(Hub::default().studio_start(&header, &input).is_err());
        let (key, live) = hub.studio_start(&header, &input).unwrap();
        assert!(hub.studio_start(&header, &input).is_err());
        hub.studio_end(&key, &live, true).unwrap();
        assert!(!live.load(Ordering::Acquire));
        assert!(hub.studio_start(&header, &input).is_err());
    }
}
