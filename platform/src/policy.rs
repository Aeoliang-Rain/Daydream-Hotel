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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub who: Subject,
    pub effect: Effect,
}
pub struct Principal<'a> {
    pub id: Uuid,
    pub roles: &'a [Uuid],
    pub groups: &'a [Uuid],
}
#[derive(Serialize)]
pub struct Explanation<'a> {
    pub allowed: bool,
    pub level: &'static str,
    pub conflict: bool,
    pub matched: Vec<Match<'a>>,
}
#[derive(Serialize)]
pub struct Match<'a> {
    pub rule: &'a Rule,
    pub status: &'static str,
}
impl Principal<'_> {
    fn rank(&self, r: &Rule) -> u8 {
        match r.who {
            Subject::Everyone => 1,
            Subject::Role(id) if self.roles.contains(&id) => 2,
            Subject::Group(id) if self.groups.contains(&id) => 2,
            Subject::Person(id) if self.id == id => 3,
            _ => 0,
        }
    }
    pub fn explain<'a>(&self, rules: &'a [Rule], default: bool) -> Explanation<'a> {
        let mut best = 0;
        let mut yes = false;
        let mut no = false;
        for rule in rules {
            let rank = self.rank(rule);
            if rank == 0 {
                continue;
            }
            if rule.effect == Effect::Block {
                best = 4;
                yes = false;
                no = true;
                break;
            }
            if rank > best {
                best = rank;
                yes = false;
                no = false;
            }
            if rank == best {
                yes |= rule.effect == Effect::Allow;
                no |= rule.effect == Effect::Deny;
            }
        }
        let matched = rules
            .iter()
            .filter_map(|rule| {
                let rank = self.rank(rule);
                if rank == 0 {
                    return None;
                }
                let status = if rule.effect == Effect::Block {
                    "forced"
                } else if best == 4 {
                    "blocked"
                } else if rank < best {
                    "broader"
                } else if no && rule.effect == Effect::Allow {
                    "sameLevelDeny"
                } else {
                    "applied"
                };
                Some(Match { rule, status })
            })
            .collect();
        Explanation {
            allowed: if best == 0 { default } else { !no && yes },
            level: ["default", "everyone", "membership", "person", "forced"][best as usize],
            conflict: yes && no,
            matched,
        }
    }
    pub fn allows(&self, rules: &[Rule], default: bool) -> bool {
        self.explain(rules, default).allowed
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
