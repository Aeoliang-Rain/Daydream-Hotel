//! Optional one-play handoff from a trusted account window to Windows.
//! The dream cannot request files or submit audio. A real local play action,
//! a fresh hotel decision and the owner's explicit choice are all required.
use super::*;
use std::sync::{OnceLock, Weak};
mod wave;
const CAP: &str = "backgroundMedia";
const TTL: Duration = Duration::from_secs(15);
#[derive(Default)]
pub(crate) struct Deck {
    pending: BTreeMap<String, (Instant, String, Value)>,
    active: BTreeMap<String, Track>,
}
struct Track {
    id: String,
    binding: Value,
    output: wave::Output,
}
impl Deck {
    pub(crate) fn stop(&mut self, app: &str) {
        self.pending.remove(app);
        self.active.remove(app);
    }
    pub(crate) fn hide(&mut self) {
        self.pending.clear();
    }
    fn current_handoff(&self, app: &str, grant: &str) -> bool {
        self.pending.get(app).is_some_and(|(at,key,_)|
            at.elapsed()<TTL && bool::from(key.as_bytes().ct_eq(grant.as_bytes())))
    }
    fn claim(&mut self,app:&str,grant:&str)->Outcome<String>{
        if !self.current_handoff(app,grant) {return Err(stale())}
        let id=id();
        self.pending.get_mut(app).ok_or_else(stale)?.1=id.clone();
        Ok(id)
    }
    pub(crate) fn contains(&self, app: &str) -> bool {
        self.active.get(app).is_some_and(|t| t.output.active())
    }
    pub(crate) fn invalidate(&mut self, app: &str, session: &Value) {
        if self
            .pending
            .get(app)
            .is_some_and(|(_, _, v)| v["session"] == *session)
        {
            self.pending.remove(app);
        }
        if self
            .active
            .get(app)
            .is_some_and(|t| t.binding["session"] == *session)
        {
            self.stop(app);
        }
    }
}
fn canonical(row: &Value) -> Outcome<Value> {
    let mut binding = manifest(row)?;
    binding["epoch"] = row["epoch"].clone();
    Ok(binding)
}
fn current(c: &Connection, app: &str, session: &Value) -> Outcome<Value> {
    if c.disconnected || !c.binding.policy.background {
        return Err(denied());
    }
    let row = c.runs.exposed(app, "ai").map_err(|_| stale())?;
    if row["session"] != *session {
        return Err(stale());
    }
    Ok(row)
}
fn same_approval(binding:&Value,decision:&Value)->bool{
    binding["epoch"]==decision["epoch"]
        && binding["mediaRevision"].as_str().is_some_and(|v|v.parse::<u64>().is_ok())
        && binding["mediaRevision"]==decision["result"]["revision"]
}
pub(crate) async fn effect(
    s: &Shared,
    session_gen: u64,
    d: &Value,
    result: &mut Value,
) -> Outcome<()> {
    let app = text(d, "dream")?.to_owned();
    let grant=id();
    let probe_plan = {
        let mut lock = s.connection.lock().await;
        let Some(c) = lock.as_mut().filter(|c| c.session_gen == session_gen) else {
            return Err(signed_out());
        };
        if result["media"] == "pause" || d["method"] == "release" {
            c.automation.deck.stop(&app);
            None
        } else if result["media"] == "play" {
            c.automation.deck.stop(&app);
            if d["continueOnce"] != true {
                return Ok(());
            }
            if c.automation.detached {
                return Err(denied());
            }
            let row = current(c, &app, &d["session"])?;
            let probe = probe(c, &canonical(&row)?, CAP, None)?;
            // Reserve before the network check so a concurrent pause, hide
            // or second play can invalidate this exact handoff.
            c.automation.deck.pending.retain(|_,(t,_,_)|t.elapsed()<TTL);
            c.automation.deck.pending.insert(app.clone(),(Instant::now(),grant.clone(),row.clone()));
            Some((probe, row))
        } else {
            None
        }
    };
    let Some((probe, row)) = probe_plan else {
        return Ok(());
    };
    let approval=verify_at_hotel(probe,CAP).await?;
    let mut row=row;
    row["mediaRevision"]=approval["result"]["revision"].clone();
    if !same_approval(&row,&approval) { return Err(stale()); }
    {
        let mut lock = s.connection.lock().await;
        let Some(c) = lock.as_mut().filter(|c| c.session_gen == session_gen) else {
            return Err(signed_out());
        };
        if c.automation.detached {
            return Err(denied());
        }
        let live = current(c, &app, &d["session"])?;
        if live["epoch"] != row["epoch"] || live["digest"] != row["digest"] {
            return Err(stale());
        }
        let deck=&mut c.automation.deck;
        if !deck.current_handoff(&app,&grant) { return Err(stale()); }
        deck.pending.get_mut(&app).ok_or_else(stale)?.2=row;
    }
    result["outputGrant"] = json!(grant);
    Ok(())
}
fn media_error() -> Fault {
    fail(StatusCode::CONFLICT, "OUTPUT_UNAVAILABLE")
}
pub(crate) async fn play(
    State(s): State<Shared>,
    h: HeaderMap,
    body: axum::body::Body,
) -> Outcome<Json<Value>> {
    static CAPACITY: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let field = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).ok_or_else(bad);
    if field("content-type")? != "application/octet-stream" {
        return Err(bad());
    }
    let n = field("content-length")?
        .parse::<usize>()
        .map_err(|_| bad())?;
    if !(4..=wave::MAX).contains(&n) || !n.is_multiple_of(4) {
        return Err(bad());
    }
    let app = field("x-dream-id")?
        .parse::<Uuid>()
        .map_err(|_| bad())?
        .to_string();
    let grant = field("x-dream-output")?;
    let (row, generation) = {
        let mut guard = s.connection.lock().await;
        let c = controls(&s, &h, &mut guard)?;
        let (t, key, row) = c.automation.deck.pending.get(&app).ok_or_else(denied)?;
        if c.automation.detached
            || t.elapsed() > TTL
            || !bool::from(key.as_bytes().ct_eq(grant.as_bytes()))
        {
            return Err(denied());
        }
        current(c, &app, &row["session"])?;
        (row.clone(), c.binding.generation.clone())
    };
    let cap = CAPACITY
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(3)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    let bytes = tokio::time::timeout(Duration::from_secs(8), axum::body::to_bytes(body, n))
        .await
        .map_err(|_| stale())?
        .map_err(|_| bad())?;
    if bytes.len() != n {
        return Err(bad());
    }
    let (check,handoff) = {
        let mut guard = s.connection.lock().await;
        let c = controls(&s, &h, &mut guard)?;
        if c.binding.generation != generation || c.automation.detached {
            return Err(stale());
        }
        let handoff=c.automation.deck.claim(&app,grant)?;
        let live = current(c, &app, &row["session"])?;
        if live["epoch"] != row["epoch"] || live["digest"] != row["digest"] {
            return Err(stale());
        }
        (probe(c, &canonical(&row)?, CAP, None)?,handoff)
    };
    if !same_approval(&row,&verify_at_hotel(check,CAP).await?) {
        return Err(stale());
    }
    let id = id();
    {
        let mut guard = s.connection.lock().await;
        let c = controls(&s, &h, &mut guard)?;
        if c.binding.generation != generation || c.automation.detached {
            return Err(stale());
        }
        let live = current(c, &app, &row["session"])?;
        if live["epoch"] != row["epoch"] || live["digest"] != row["digest"] {
            return Err(stale());
        }
        if !c.automation.deck.current_handoff(&app,&handoff) {return Err(stale())}
        c.automation.deck.pending.remove(&app);
        // Stop/pause cannot return in between the final check and the
        // actual handoff of this one bounded, non-looping buffer.
        let output=tokio::task::spawn_blocking(move||wave::Output::play(bytes.to_vec(),cap))
            .await.ok().flatten().ok_or_else(media_error)?;
        c.automation.deck.active.insert(
            app.clone(),
            Track {
                id: id.clone(),
                binding: row,
                output,
            },
        );
    }
    tokio::spawn(monitor(Arc::downgrade(&s), app, id));
    Ok(Json(json!({"playing":true})))
}
async fn monitor(local: Weak<Local>, app: String, id: String) {
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let Some(s) = local.upgrade() else { return };
        let request = {
            let guard = s.connection.lock().await;
            let Some(c) = guard.as_ref() else { return };
            let Some(t) = c.automation.deck.active.get(&app).filter(|t| t.id == id) else {
                return;
            };
            let binding = &t.binding;
            (|| {
                if !t.output.active() {
                    return None;
                }
                let row = current(c, &app, &binding["session"]).ok()?;
                let check = probe(c, &canonical(&row).ok()?, CAP, None).ok()?;
                if row["digest"]!=binding["digest"] || row["epoch"]!=binding["epoch"] { return None; }
                Some((check, json!({"epoch":row["epoch"],"mediaRevision":binding["mediaRevision"]})))
            })()
        };
        if let Some((check, binding)) = request
            && verify_at_hotel(check, CAP)
                .await
                .is_ok_and(|v| same_approval(&binding,&v))
        {
            continue;
        }
        let mut guard = s.connection.lock().await;
        if let Some(c) = guard.as_mut()
            && c.automation
                .deck
                .active
                .get(&app)
                .is_some_and(|t| t.id == id)
        {
            c.automation.deck.stop(&app)
        }
        return;
    }
}
pub(crate) async fn manage(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    let mut guard = s.connection.lock().await;
    let c = controls(&s, &h, &mut guard)?;
    let app = uuid(&d, "dream")?;
    match d["op"].as_str() {
        Some("stop") => c.automation.deck.stop(&app),
        Some("status") => {}
        _ => return Err(bad()),
    }
    Ok(Json(
        json!({"playing":c.automation.deck.contains(&app),"available":!c.disconnected&&c.binding.policy.background,"seconds":300}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playback_grant_is_single_use_and_stop_cancels_pending_handoff() {
        let mut deck=Deck::default();
        let app="one";
        let other="two";
        let started=Instant::now();
        for name in [app,other] {
            deck.pending.insert(name.into(),(started,"initial".into(),json!({"session":"active"})));
        }
        let handoff=deck.claim(app,"initial").unwrap();
        assert!(deck.claim(app,"initial").is_err());
        assert!(deck.current_handoff(app,&handoff));
        deck.stop(app);
        assert!(!deck.current_handoff(app,&handoff));
        assert!(deck.current_handoff(other,"initial"));
        deck.invalidate(other,&json!("another"));
        assert!(deck.current_handoff(other,"initial"));
        deck.invalidate(other,&json!("active"));
        assert!(!deck.current_handoff(other,"initial"));
        deck.pending.insert(app.into(),(started-TTL,"expired".into(),Value::Null));
        assert!(deck.claim(app,"expired").is_err());
    }
    #[test]
    fn playback_monitor_requires_the_original_approval_after_policy_changes() {
        let row=json!({"epoch":1,"mediaRevision":"130"});
        let mut check=json!({"epoch":1,"result":{"revision":"130"}});
        assert!(same_approval(&row,&check));
        check["result"]["revision"]=json!("131");
        assert!(!same_approval(&row,&check));
        check["result"]["revision"]=json!("130");
        check["epoch"]=json!(2);
        assert!(!same_approval(&row,&check));
        assert!(!same_approval(&Value::Null,&Value::Null));
    }
}
