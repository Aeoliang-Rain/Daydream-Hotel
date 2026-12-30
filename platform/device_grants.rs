//! A renewal may only repeat a probe from the same installed run and
//! attached frontend. The initial request is checked by verify_business.
//! No sample, clipboard value, payment identifier or token is sent to the hotel.
use super::*;

const TTL: Duration = Duration::from_secs(100);

#[derive(Default)]
pub(super) struct Grants(BTreeMap<Uuid, (Instant, Value)>);

fn nonce(raw: &Value) -> Result<Uuid> {
    let key = raw.as_str().ok_or(DENIED)?;
    let id = Uuid::parse_str(key).map_err(|_| DENIED)?;
    if id.get_version_num() != 4 || id.to_string() != key {
        return Err(DENIED);
    }
    Ok(id)
}

fn scope(v: &Value, selected: &str) -> Result<Value> {
    let mut kinds = ["locationProbe", "captureProbe", "clipboardProbe"]
        .into_iter()
        .filter(|name| v.get(*name).is_some());
    let kind = kinds.next().ok_or(DENIED)?;
    if kinds.next().is_some() || selected.is_empty() || v[kind]["source"] != selected
        || v["validationOnly"] != true
        || ["memberProbe", "delegationProbe", "limits"].iter().any(|key| v.get(*key).is_some())
    {
        return Err(DENIED);
    }
    let mut probe = v[kind].clone();
    if kind == "clipboardProbe" {
        // A paste has no known size until the user has selected one format.
        // The cloud still checks the actual byte count on each renewal.
        probe.as_object_mut().ok_or(DENIED)?.remove("bytes");
    }
    Ok(json!([kind, probe]))
}

impl Grants {
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
    pub(super) fn retire(&mut self,v:&Value, selected:&str)->Option<()> {
        let target=scope(v,selected).ok()?;
        self.0.retain(|_,(_,current)| *current!=target);
        Some(())
    }
    pub(super) fn check(&mut self, v: &mut Value, first: bool, selected: &str) -> Result<()> {
        let intent = scope(v, selected)?;
        let data = v.as_object_mut().ok_or(DENIED)?;
        self.0.retain(|_, (at, _)| at.elapsed() < TTL);
        let next = if first {
            if ["deviceSession", "nextDevice", "endDevice"].iter().any(|key| data.contains_key(*key)) {
                return Err(DENIED);
            }
            // A status query does not start a stream or need a continuation.
            let Some(start) = data.remove("startDevice") else { return Ok(()) };
            nonce(&start)?
        } else {
            if data.contains_key("dreamCall") || data.contains_key("startDevice") {
                return Err(DENIED);
            }
            let prev = nonce(&data.remove("deviceSession").ok_or(DENIED)?)?;
            let (_, approved) = self.0.remove(&prev).ok_or(DENIED)?;
            if approved != intent {
                return Err(DENIED);
            }
            if let Some(end) = data.remove("endDevice") {
                return if end == true && !data.contains_key("nextDevice") { Ok(()) } else { Err(DENIED) };
            }
            let next = nonce(&data.remove("nextDevice").ok_or(DENIED)?)?;
            if prev == next { return Err(DENIED); }
            next
        };
        if self.0.len() >= 64 || self.0.contains_key(&next) {
            return Err(DENIED);
        }
        self.0.insert(next, (Instant::now(), intent));
        Ok(())
    }
}

impl Sessions {
    pub(crate) fn device_session(&self, data: &mut Value, first: bool) -> Result<()> {
        let id = canonical_dream(text(data, "dream")?)?;
        let running = self.0.lock().map_err(|_| CLOSED)?
            .get(&id).map(|r| r.run.clone()).ok_or(CLOSED)?;
        let mut run = running.lock().map_err(|_| CLOSED)?;
        if !run.is_live() || data["epoch"] != run.epoch || data["digest"] != run.hash
            || data["version"] != run.package["version"] || data["sdk"] != run.package["sdk"]
        {
            return Err(CLOSED);
        }
        let selected = run.selected.clone();
        run.device_grants.check(data, first, &selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewals_are_single_use_and_bound_to_source_operation_precision_and_session() {
        let mut grants = Grants::default();
        let probe = json!({"source":"view","mode":"once","precision":"coarse"});
        let first = key();
        let mut start = json!({"locationProbe":probe,"startDevice":first,"validationOnly":true});
        grants.check(&mut start, true, "view").unwrap();
        assert!(start.get("startDevice").is_none());
        let next = key();
        let renew = json!({"locationProbe":probe,"deviceSession":first,"nextDevice":next,"validationOnly":true});
        assert!(Grants::default().check(&mut renew.clone(), false, "view").is_err());
        assert!(grants.check(&mut renew.clone(), false, "other").is_err());
        grants.check(&mut renew.clone(), false, "view").unwrap();
        assert!(grants.check(&mut renew.clone(), false, "view").is_err());
        let mut swap = json!({"locationProbe":probe,"deviceSession":next,"nextDevice":key(),"validationOnly":true});
        swap["locationProbe"]["precision"] = json!("precise");
        assert!(grants.check(&mut swap, false, "view").is_err());
        assert!(grants.0.is_empty());
    }

    #[test]
    fn paste_size_may_change_but_an_ended_or_expired_grant_cannot_resume() {
        let mut grants = Grants::default();
        let mut probe = json!({"source":"view","direction":"read","format":"file","bytes":0});
        let id = Uuid::new_v4();
        grants.check(&mut json!({"clipboardProbe":probe,"startDevice":id,"validationOnly":true}), true, "view").unwrap();
        probe["bytes"] = json!(128);
        let end = json!({"clipboardProbe":probe,"deviceSession":id,"endDevice":true,"validationOnly":true});
        grants.check(&mut end.clone(), false, "view").unwrap();
        assert!(grants.check(&mut end.clone(), false, "view").is_err());
        grants.check(&mut json!({"clipboardProbe":probe,"startDevice":id,"validationOnly":true}), true, "view").unwrap();
        grants.0.get_mut(&id).unwrap().0 = Instant::now() - TTL;
        assert!(grants.check(&mut end.clone(), false, "view").is_err());
    }
}
