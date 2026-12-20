//! Optional, short-lived pairing before interactive sign-in. The only bearer
//! issued here is an unapproved tool credential. It cannot access a session,
//! application or object until a separate account-bound grant is accepted.
use super::*;
pub(crate) struct Candidate {
    pair: String,
    tool: Tool,
    proof: String,
}
impl Candidate {
    pub(crate) fn header(&self) -> String {
        URL_SAFE_NO_PAD.encode(json!({"pair":self.pair,"name":self.tool.label,"commitment":hash(self.proof.as_bytes())}).to_string())
    }
    pub(crate) fn display_label(&self) -> String {
        format!("AI「{}」（自报名称）· 配对号 {}", self.tool.label, self.pair)
    }
}
struct Selected {
    pair: String,
    proof: String,
}
#[derive(Default)]
pub(super) struct Login {
    waiting: Option<Instant>,
    selected: Option<Selected>,
}
impl Hub {
    fn waiting(&self) -> bool {
        cfg!(windows)
            && self
                .login
                .waiting
                .is_some_and(|until| until > Instant::now())
    }
    pub(super) fn wait_pair(&mut self, d: &Value) -> Outcome<Value> {
        if !self.waiting() {
            return Err(denied());
        }
        self.pair(d)
    }
    pub(crate) fn bind_login(&mut self, selection: Option<&Value>) -> Outcome<Option<Candidate>> {
        let mut pending = std::mem::take(self);
        let Some(id) = selection else { return Ok(None) };
        pending.expire();
        if !pending.waiting() {
            return Err(stale());
        }
        let pair = id.as_str().ok_or_else(bad)?.to_owned();
        let tool = pending
            .tools
            .remove(&pair)
            .filter(|t| t.grant.is_none())
            .ok_or_else(stale)?;
        let mut proof = [0u8; 32];
        SystemRandom::new()
            .fill(&mut proof)
            .map_err(|_| upstream())?;
        Ok(Some(Candidate {
            pair,
            tool,
            proof: URL_SAFE_NO_PAD.encode(proof),
        }))
    }
    pub(crate) fn complete_login(&mut self, selection: Option<Candidate>) {
        *self = Self::default();
        if let Some(Candidate {
            pair,
            mut tool,
            proof,
        }) = selection
        {
            tool.until = Instant::now() + Duration::from_secs(180);
            self.tools.insert(pair.clone(), tool);
            self.login.selected = Some(Selected { pair, proof });
        }
    }
    pub(crate) fn selected_label(&self) -> Option<String> {
        let item = self.login.selected.as_ref()?;
        let tool = self.tools.get(&item.pair)?;
        (tool.until > Instant::now())
            .then(|| format!("AI「{}」（自报名称）· 配对号 {}", tool.label, item.pair))
    }
    pub(super) fn proof(&self, id: &str) -> Option<&str> {
        let selected = self.login.selected.as_ref()?;
        let tool = self.tools.get(id)?;
        (selected.pair == id && tool.until > Instant::now()).then_some(selected.proof.as_str())
    }
    // A different resource needs a new explicit grant under the same pairing.
    // Destroy the old grant first. Only a pending, single-session tool remains.
    pub(super) fn change_object(&mut self, id: &str) -> Outcome<Value> {
        if self.proof(id).is_none() {
            return Err(denied());
        }
        let (_, grant) = self.grant(id)?;
        if grant.scope.object.is_none() || grant.inflight.is_some() || grant.expires.is_some() {
            return Err(denied());
        }
        self.pending_reads.remove(id);
        self.session_reads.remove(id);
        let tool = self.tools.get_mut(id).ok_or_else(stale)?;
        tool.grant = None;
        tool.until = Instant::now() + Duration::from_secs(180);
        self.log(id, "changeObject", "ok");
        Ok(json!({"ok":true,"waiting":true}))
    }
}
pub(crate) async fn console(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock
        .as_mut()
        .filter(|c| {
            cfg!(windows)
                && s.product == "traveler"
                && c.pending.is_none()
                && c.session.is_none()
                && !c.disconnected
        })
        .ok_or_else(denied)?;
    let hub = &mut c.automation;
    match text(&d, "op")? {
        "open" => {
            *hub = Hub::default();
            hub.login.waiting = Some(Instant::now() + Duration::from_secs(180))
        }
        "list" => {
            hub.expire();
            if !hub.waiting() {
                *hub = Hub::default()
            }
        }
        "stop" => *hub = Hub::default(),
        _ => return Err(bad()),
    }
    let tools = hub
        .tools
        .iter()
        .map(|(pair, t)| json!({"pair":pair,"name":t.label}))
        .collect::<Vec<_>>();
    Ok(Json(json!({"waiting":hub.waiting(),"tools":tools})))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn preselection_is_optional_expires_and_revokes_the_exact_pair() {
        let mut hub = Hub::default();
        assert!(hub.wait_pair(&json!({"caller":"Studio"})).is_err());
        hub.login.waiting = Some(Instant::now() + Duration::from_secs(20));
        let first = hub.wait_pair(&json!({"caller":"Studio"})).unwrap();
        hub.last_pair = None;
        let other = hub.wait_pair(&json!({"caller":"Studio"})).unwrap();
        let chosen = hub.bind_login(Some(&first["pairing"])).unwrap().unwrap();
        let id = first["pairing"].as_str().unwrap();
        assert!(hub.tools.is_empty());
        assert!(hub.proof(id).is_none());
        assert!(!chosen.header().contains(&chosen.proof));
        hub.complete_login(Some(chosen));
        assert!(hub.proof(other["pairing"].as_str().unwrap()).is_none());
        assert!(hub.grant(id).is_err());
        let proof = hub.proof(id).unwrap().to_string();
        let public = hub.status().to_string();
        assert!(
            !public.contains(&proof) && !public.contains(first["credential"].as_str().unwrap())
        );
        assert_eq!(hub.tools.len(), 1);
        assert!(hub.selected_label().unwrap().contains(id));
        hub.tools.get_mut(id).unwrap().until = Instant::now();
        assert!(hub.proof(id).is_none());
        hub.expire();
        assert!(hub.tools.is_empty());
        let another = hub.pair(&json!({"caller":"Studio"})).unwrap();
        assert!(hub.proof(another["pairing"].as_str().unwrap()).is_none());
        assert!(hub.bind_login(None).unwrap().is_none());
        assert!(hub.tools.is_empty());
        assert!(hub.bind_login(Some(&another["pairing"])).is_err());
    }
}
