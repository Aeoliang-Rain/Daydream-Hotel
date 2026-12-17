use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Subject {
    Everyone,
    Group(Uuid),
    Role(Uuid),
    Person(Uuid),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
    Block,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Rule {
    pub who: Subject,
    pub effect: Effect,
}
pub struct Principal<'a> {
    pub id: Uuid,
    pub roles: &'a [Uuid],
    pub groups: &'a [Uuid],
}
impl Principal<'_> {
    pub fn allows(&self, rules: &[Rule], default: bool) -> bool {
        let mut best = (0, default);
        for r in rules {
            let rank = match r.who {
                Subject::Everyone => 1,
                Subject::Role(id) if self.roles.contains(&id) => 2,
                Subject::Group(id) if self.groups.contains(&id) => 2,
                Subject::Person(id) if self.id == id => 3,
                _ => continue,
            };
            if r.effect == Effect::Block {
                return false;
            }
            if rank > best.0 || (rank == best.0 && r.effect == Effect::Deny) {
                best = (rank, r.effect == Effect::Allow)
            }
        }
        best.1
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn narrowing() {
        let id = Uuid::new_v4();
        let p = Principal {
            id,
            roles: &[id],
            groups: &[id],
        };
        let mut rules = vec![
            Rule {
                who: Subject::Group(id),
                effect: Effect::Deny,
            },
            Rule {
                who: Subject::Role(id),
                effect: Effect::Allow,
            },
        ];
        assert!(!p.allows(&rules, true));
        rules.reverse();
        assert!(!p.allows(&rules, true));
        rules.push(Rule {
            who: Subject::Person(id),
            effect: Effect::Allow,
        });
        assert!(p.allows(&rules, false));
        rules.push(Rule {
            who: Subject::Everyone,
            effect: Effect::Block,
        });
        assert!(!p.allows(&rules, true));
    }
}
