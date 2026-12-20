//! Device verification is separate from disclosure consent and data encryption.
//! All clocks are monotonic, leases are memory-only, and strictest wins.
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guard {
    Each,
    Timed { idle: u64, limit: Option<u64> },
}
impl Guard {
    pub(crate) fn parse(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        match v["mode"].as_str()? {
            "each" if obj.len() == 1 => Some(Self::Each),
            "timed"
                if obj
                    .keys()
                    .all(|k| matches!(k.as_str(), "mode" | "idleSeconds" | "maxSeconds")) =>
            {
                let idle = match obj.get("idleSeconds") {
                    None => 300,
                    Some(i) => i.as_u64().filter(|n| (1..=300).contains(n))?,
                };
                let limit = match obj.get("maxSeconds") {
                    None => None,
                    Some(i) => Some(i.as_u64().filter(|n| (1..=86400).contains(n))?),
                };
                Some(Self::Timed { idle, limit })
            }
            _ => None,
        }
    }
    pub(crate) fn restrict(self, other: Self) -> Self {
        match (self, other) {
            (Self::Timed { idle: a, limit: b }, Self::Timed { idle: c, limit: d }) => Self::Timed {
                idle: a.min(c),
                limit: b.into_iter().chain(d).min(),
            },
            _ => Self::Each,
        }
    }
}

// This native proof never comes from a wire field or from the guest.
pub(crate) struct Proof {
    pub(crate) scope: Value,
    pub(crate) valid: Box<dyn Fn() -> bool + Send>,
}
impl Proof {
    pub(super) fn accepts(&self, expected: &Value) -> bool {
        self.scope == *expected && (self.valid)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn strictest_policy_wins_and_ambiguous_values_fail() {
        let base = Guard::parse(&json!({"mode":"timed"})).unwrap();
        assert_eq!(
            base,
            Guard::Timed {
                idle: 300,
                limit: None
            }
        );
        let app = Guard::Timed {
            idle: 220,
            limit: Some(600),
        };
        let traveler = Guard::Timed {
            idle: 250,
            limit: Some(360),
        };
        assert_eq!(
            base.restrict(app).restrict(traveler),
            Guard::Timed {
                idle: 220,
                limit: Some(360)
            }
        );
        assert_eq!(Guard::Each.restrict(base), Guard::Each);
        assert_eq!(app.restrict(Guard::Each), Guard::Each);
        for bad in [
            json!({"mode":"off"}),
            json!({"mode":"each","idleSeconds":5}),
            json!({"mode":"timed","idleSeconds":301}),
            json!({"mode":"timed","maxSeconds":0}),
            json!({"mode":"timed","idleSeconds":null}),
            json!({"mode":"timed","maxSeconds":86401}),
        ] {
            assert!(Guard::parse(&bad).is_none());
        }
    }
}
