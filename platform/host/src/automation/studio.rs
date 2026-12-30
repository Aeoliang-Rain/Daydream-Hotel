//! Use the existing local tool pairing and its verifier. A Studio grant is
//! in-memory, login-bound and limited to a reviewed source or signed candidate.
use super::*;
pub(crate) fn transport(s: &Local, h: &HeaderMap) -> Outcome<()> {
    super::tool_transport(s, h, "studio")
}

pub(crate) struct Candidate {
    pub(crate) id: String,
    pub(crate) caller: String,
    pub(crate) live: Arc<AtomicBool>,
    pub(crate) scope: Value,
    pub(crate) publish: bool,
    pub(crate) remaining: usize,
    pub(crate) expires: u64,
}

fn digest(raw: &Value) -> Outcome<&str> {
    raw.as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or_else(bad)
}
fn approved(cmd: &str, d: &Value, session: u64) -> Outcome<Scope> {
    let input = digest(&d["digest"])?;
    let (binding, views) = match cmd {
        "allow" => (
            json!({"digest":input,"dream":"studio.local","login":session}),
            vec!["compile".to_owned()],
        ),
        "allowCandidate" => {
            let publish = d["publish"].as_bool().ok_or_else(bad)?;
            if !d["base"].is_null() {
                digest(&d["base"])?;
            }
            let mut views = vec!["capabilities".to_owned()];
            if publish {
                views.push("publish".to_owned());
            }
            (
                json!({"dream":uuid(d,"dream")?,"digest":input,"login":session,"base":d["base"]}),
                views,
            )
        }
        _ => return Err(bad()),
    };
    Ok(Scope {
        binding,
        object: None,
        actions: BTreeMap::new(),
        views,
    })
}
impl Hub {
    pub(crate) fn studio_prompt(&mut self, cmd: &str, d: &Value, session: u64) -> Outcome<String> {
        self.expire();
        let id = uuid(d, "id")?;
        let tool = self
            .tools
            .get(&id)
            .filter(|tool| tool.grant.is_none())
            .ok_or_else(stale)?;
        let scope = approved(cmd, d, session)?;
        let rights = if cmd == "allow" {
            "仅编译或试跑一次。不会上传源码、发布梦境或授权 Git。".to_owned()
        } else {
            let action = if d["publish"] == true {
                "允许查询及发起一次兼容上架请求，每次上架仍需本人确认。"
            } else {
                "只允许查询本候选的状态、授权和额度。"
            };
            format!(
                "梦境 {}\n当前版本 {}\n{action} 不授予 Git、设备或代用户操作权限。",
                scope.binding["dream"], scope.binding["base"]
            )
        };
        Ok(format!(
            "工具 {} · 配对码 {id}\n核对工具窗口中的配对码。\n摘要 {}\n限本次登录，最长十分钟。{rights}",
            tool.label, scope.binding["digest"]
        ))
    }
    pub(crate) fn studio_console(&mut self, cmd: &str, d: &Value, session: u64) -> Outcome<Value> {
        match cmd {
            "list" => Ok(self.status()),
            "revoke" => self.restrict(&uuid(d, "id")?, "revoke"),
            "allow" | "allowCandidate" => {
                let scope = approved(cmd, d, session)?;
                let lifetime = if cmd == "allow" { "once" } else { "timed" };
                Ok(self.approve_in_memory(
                    &json!({"id":uuid(d,"id")?,"duration":lifetime,"seconds":600,"perMinute":if cmd == "allow" { 1 } else { 12 }}),
                    scope,
                )?.0)
            }
            _ => Err(bad()),
        }
    }
    pub(crate) fn studio_candidate(
        &mut self,
        h: &HeaderMap,
        d: &Value,
        session: u64,
    ) -> Outcome<Candidate> {
        let op = text(d, "op")?;
        let publish = op == "publish";
        let fields: &[&str] = if publish {
            &["op", "dream", "digest", "base", "policy"]
        } else {
            &["op", "dream", "digest"]
        };
        if (!publish && op != "capabilities")
            || d.as_object().is_none_or(|v| {
                v.len() != fields.len() || fields.iter().any(|k| !v.contains_key(*k))
            })
            || (publish && d["policy"] != "compatible")
        {
            return Err(bad());
        }
        let id = self.identity(h)?;
        let (tool, grant) = self.grant(&id)?;
        let scope = &grant.scope.binding;
        if grant.once
            || grant.inflight.is_some()
            || scope["login"] != session
            || scope["dream"] != d["dream"]
            || scope["digest"] != d["digest"]
            || (publish && scope["base"] != d["base"])
            || !grant.scope.views.iter().any(|v| v == op)
        {
            return Err(denied());
        }
        let mut ticket = Candidate {
            id: id.clone(),
            caller: tool.label.clone(),
            live: grant.live.clone(),
            scope: scope.clone(),
            publish: grant.scope.views.iter().any(|v| v == "publish"),
            remaining: 0,
            expires: tool
                .until
                .saturating_duration_since(Instant::now())
                .as_secs(),
        };
        let grant = self
            .tools
            .get_mut(&id)
            .and_then(|t| t.grant.as_mut())
            .ok_or_else(denied)?;
        grant
            .times
            .retain(|t| t.elapsed() < Duration::from_secs(60));
        if grant.times.len() >= grant.frequency {
            return Err(fail(StatusCode::TOO_MANY_REQUESTS, "TOOL_RATE_LIMIT"));
        }
        grant.times.push_back(Instant::now());
        ticket.remaining = grant.frequency - grant.times.len();
        if publish {
            grant.inflight = Some("publish".into());
        }
        self.log(&id, op, "running");
        Ok(ticket)
    }
    pub(crate) fn studio_current(&self, ticket: &Candidate, session: u64, op: &str) -> Outcome<()> {
        let (_, grant) = self.grant(&ticket.id)?;
        if !Arc::ptr_eq(&grant.live, &ticket.live)
            || grant.scope.binding["login"] != session
            || grant.scope.binding != ticket.scope
            || !grant.scope.views.iter().any(|v| v == op)
            || (op == "publish" && grant.inflight.as_deref() != Some("publish"))
        {
            return Err(denied());
        }
        Ok(())
    }
    pub(crate) fn studio_finished(
        &mut self,
        ticket: &Candidate,
        session: u64,
        op: &str,
        ok: bool,
    ) -> Outcome<()> {
        self.studio_current(ticket, session, op)?;
        if op == "publish" {
            self.tools.remove(&ticket.id);
        }
        self.log(&ticket.id, op, if ok { "completed" } else { "failed" });
        Ok(())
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
        session: u64,
    ) -> Outcome<(String, Arc<AtomicBool>)> {
        let id = self.identity(h)?;
        let (_, grant) = self.grant(&id)?;
        if !grant.once
            || grant.inflight.is_some()
            || grant.scope.binding["login"] != session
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
        assert!(hub.studio_start(&header, &input, 1).is_err());
        hub.studio_console("allow", &json!({"id":pair["pairing"],"digest":input}), 1)
            .unwrap();
        assert!(hub.studio_start(&header, &"b".repeat(64), 1).is_err());
        assert!(Hub::default().studio_start(&header, &input, 1).is_err());
        let (key, live) = hub.studio_start(&header, &input, 1).unwrap();
        assert!(hub.studio_start(&header, &input, 1).is_err());
        hub.studio_end(&key, &live, true).unwrap();
        assert!(!live.load(Ordering::Acquire));
        assert!(hub.studio_start(&header, &input, 1).is_err());
    }

    #[test]
    fn a_candidate_grant_follows_the_reviewed_login_and_does_not_imply_publish() {
        for publish in [false, true] {
            let mut hub = Hub::default();
            let mut header = HeaderMap::new();
            let pair = hub
                .studio_manage(&header, &json!({"op":"pair","caller":"Studio"}))
                .unwrap();
            header.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", pair["credential"].as_str().unwrap()))
                    .unwrap(),
            );
            let app = id();
            let digest = "a".repeat(64);
            let mut read = json!({"op":"capabilities","dream":app,"digest":digest});
            assert!(hub.studio_candidate(&header, &read, 3).is_err());
            let choice = json!({"id":pair["pairing"],"dream":app,"digest":digest,"base":null,"publish":publish});
            assert!(
                hub.studio_prompt("allowCandidate", &choice, 3)
                    .unwrap()
                    .contains(pair["pairing"].as_str().unwrap())
            );
            hub.studio_console("allowCandidate", &choice, 3).unwrap();
            assert!(hub.studio_start(&header, &digest, 3).is_err());
            assert!(hub.studio_candidate(&header, &read, 4).is_err());
            assert!(Hub::default().studio_candidate(&header, &read, 3).is_err());
            read["digest"] = json!("b".repeat(64));
            assert!(hub.studio_candidate(&header, &read, 3).is_err());
            read["digest"] = json!(digest);
            let ticket = hub.studio_candidate(&header, &read, 3).unwrap();
            assert_eq!(ticket.publish, publish);
            assert_eq!(ticket.remaining, 11);
            hub.studio_finished(&ticket, 3, "capabilities", true)
                .unwrap();
            let mut write = json!({"op":"publish","dream":app,"digest":digest,"base":digest,"policy":"compatible"});
            assert!(hub.studio_candidate(&header, &write, 3).is_err());
            write["base"] = Value::Null;
            write["policy"] = json!("force");
            assert!(hub.studio_candidate(&header, &write, 3).is_err());
            write["policy"] = json!("compatible");
            if publish {
                let operation = hub.studio_candidate(&header, &write, 3).unwrap();
                assert!(hub.studio_candidate(&header, &write, 3).is_err());
                assert!(hub.studio_current(&operation, 4, "publish").is_err());
                hub.studio_finished(&operation, 3, "publish", false)
                    .unwrap();
                assert!(hub.studio_candidate(&header, &write, 3).is_err());
                assert!(!operation.live.load(Ordering::Acquire));
            } else {
                assert!(hub.studio_candidate(&header, &write, 3).is_err());
                hub.studio_console("revoke", &choice, 3).unwrap();
                assert!(hub.studio_current(&ticket, 3, "capabilities").is_err());
            }
        }
    }
}
