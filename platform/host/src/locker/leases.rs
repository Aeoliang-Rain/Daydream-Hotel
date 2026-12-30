//! The lease is local to one authenticated connection. The resource key
//! includes the signed application's identity, package, channel and run.
//! A new unlock starts an independent absolute deadline.
use crate::device_runtime::vault_rules::Guard;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

#[derive(Debug)]
struct Lease {
    start: Instant,
    last: Instant,
    rule: Guard,
    epoch: u64,
}
impl Lease {
    fn live(&self, now: Instant, epoch: u64, rule: Guard) -> bool {
        let Guard::Timed { idle, limit } = rule else {
            return false;
        };
        epoch != 0
            && self.epoch == epoch
            && self.rule == rule
            && now
                .checked_duration_since(self.last)
                .is_some_and(|elapsed| elapsed < Duration::from_secs(idle))
            && limit
                .is_none_or(|seconds| now.duration_since(self.start) < Duration::from_secs(seconds))
    }
}
#[derive(Debug, Default)]
pub(crate) struct Leases {
    rows: BTreeMap<String, Lease>,
    revision: u64,
}
impl Leases {
    pub(super) fn generation(&self) -> u64 {
        self.revision
    }
    pub(crate) fn clear(&mut self) {
        self.rows.clear();
        self.revision = self.revision.wrapping_add(1);
    }
    pub(super) fn live(&mut self, id: &str, rule: Guard, epoch: u64, now: Instant) -> bool {
        self.rows.retain(|_, l| l.live(now, epoch, l.rule));
        if self.rows.get(id).is_some_and(|l| l.live(now, epoch, rule)) {
            return true;
        }
        self.rows.remove(id);
        false
    }
    pub(super) fn until(
        &mut self,
        id: &str,
        rule: Guard,
        epoch: u64,
        now: Instant,
    ) -> Option<Instant> {
        if !self.live(id, rule, epoch, now) {
            return None;
        }
        let l = self.rows.get(id)?;
        let Guard::Timed { idle, limit } = rule else {
            return None;
        };
        let end = l.last + Duration::from_secs(idle);
        Some(limit.map_or(end, |d| end.min(l.start + Duration::from_secs(d))))
    }
    // Called only for an actual, successful protected operation. Checking
    // status, revoking permission and automatic requests cannot renew it.
    pub(super) fn used(
        &mut self,
        id: String,
        rule: Guard,
        epoch: u64,
        now: Instant,
        verified: Option<Instant>,
    ) {
        if epoch == 0 || rule == Guard::Each {
            self.rows.remove(&id);
            return;
        }
        if let Some(at) = verified {
            let grant = Lease {
                start: at,
                last: at,
                rule,
                epoch,
            };
            if !grant.live(now, epoch, rule) {
                return;
            }
            if self.rows.len() >= 128 {
                self.rows.clear();
            }
            self.rows.insert(id, grant);
        } else if self.live(&id, rule, epoch, now)
            && let Some(row) = self.rows.get_mut(&id)
        {
            row.last = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(t: Instant, sec: u64) -> Instant {
        t + Duration::from_secs(sec)
    }
    const RULE: Guard = Guard::Timed {
        idle: 300,
        limit: None,
    };
    #[test]
    fn only_active_use_renews_and_absolute_expiry_wins() {
        let t = Instant::now();
        let mut s = Leases::default();
        for k in ["used", "idle"] {
            s.used(k.into(), RULE, 1, t, Some(t));
        }
        let capped = Guard::Timed {
            idle: 300,
            limit: Some(400),
        };
        s.used("cap".into(), capped, 1, t, Some(t));
        assert!(s.live("idle", RULE, 1, at(t, 240)));
        s.used("used".into(), RULE, 1, at(t, 240), None);
        s.used("cap".into(), capped, 1, at(t, 240), None);
        assert_eq!(s.until("cap", capped, 1, at(t, 299)), Some(at(t, 400)));
        assert_eq!(s.until("used", RULE, 1, at(t, 299)), Some(at(t, 540)));
        assert!(!s.live("idle", RULE, 1, at(t, 300)));
        assert!(s.live("cap", capped, 1, at(t, 399)));
        assert!(!s.live("cap", capped, 1, at(t, 400)));
        assert!(s.live("used", RULE, 1, at(t, 539)));
        assert!(!s.live("used", RULE, 1, at(t, 540)));
    }
    #[test]
    fn five_minute_default_starts_at_verification_and_never_survives_context_change() {
        let rule = Guard::parse(&serde_json::json!({"mode":"timed"})).unwrap();
        let mut leases = Leases::default();
        let t = Instant::now();
        // A protected call finishes later. The first window still starts at
        // the successful OS verification, not at delivery of its response.
        leases.used("book".into(), rule, 1, at(t, 12), Some(t));
        for tick in [60, 180, 299] {
            assert_eq!(leases.until("book", rule, 1, at(t,tick)), Some(at(t,300)));
        }
        assert!(!leases.live("book", rule, 1, at(t,300)));
        leases.used("book".into(), rule, 1, at(t,301), None);
        assert!(!leases.live("book", rule, 1, at(t,301)));
        leases.used("book".into(), rule, 1, at(t,303), Some(at(t,302)));
        leases.used("book".into(), rule, 1, at(t,500), None);
        assert_eq!(leases.until("book", rule, 1, at(t,501)), Some(at(t,800)));
        assert!(!leases.live("book",rule,2,at(t,502)));
        assert!(!leases.live("book",rule,1,at(t,503)));
        for epoch in 2..=4 {
            leases.used("book".into(),rule,epoch,at(t,510),Some(at(t,510)));
            let challenge = leases.generation();
            leases.clear();
            assert_ne!(challenge,leases.generation());
            assert!(!leases.live("book",rule,epoch,at(t,511)));
        }
    }

    #[test]
    fn immediate_lock_each_operation_and_context_boundary() {
        let mut s = Leases::default();
        let t = Instant::now();
        s.used("a".into(), Guard::Each, 4, t, Some(t));
        assert!(!s.live("a", RULE, 4, t));
        s.used("a".into(), RULE, 4, t, Some(t));
        assert!(!s.live("b", RULE, 4, t));
        assert!(!s.live("a", RULE, 5, t));
        assert!(!s.live("a", RULE, 4, t));
        s.used("a".into(), RULE, 4, t, Some(t));
        let old = s.generation();
        s.clear();
        assert_ne!(s.generation(), old);
        assert!(!s.live("a", RULE, 4, t));
        s.used("a".into(), RULE, 4, t, Some(t));
        assert!(!s.live("a", Guard::Each, 4, t));
        s.used("a".into(), RULE, 4, t, Some(t));
        assert!(!s.live("a", RULE, 0, t));
    }
}
