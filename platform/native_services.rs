//! Native route leases. The service policy can shorten a client's trust
//! interval or withdraw a service. It cannot assign a new HTTP destination.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Service {
    Business,
    Identity,
    Delivery,
    Repository,
}

impl Service {
    pub(crate) fn command(name: &str) -> Self {
        match name {
            "privacyRead" | "startPrivacyRun" | "openCloudManage" | "checkManagePrompt" => Self::Identity,
            "notifications" | "pushDevice" | "pushInbox" | "pushListen" | "watchEditions" | "versionChannel" => Self::Delivery,
            "previewForge" | "askForge" | "forgeState" | "forgeMode" => Self::Repository,
            _ => Self::Business,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub(crate) struct Rule {
    pub(crate) ttl_seconds: u64,
    pub(crate) revoked: bool,
    pub(crate) trust_revision: u64,
}

impl Default for Rule {
    fn default() -> Self {
        Self { ttl_seconds: 900, revoked: false, trust_revision: 1 }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    pub(crate) business: Rule,
    pub(crate) identity: Rule,
    pub(crate) delivery: Rule,
    pub(crate) repository: Rule,
}

impl Policy {
    pub(crate) fn service(&self, which: Service) -> Rule {
        match which {
            Service::Business => self.business,
            Service::Identity => self.identity,
            Service::Delivery => self.delivery,
            Service::Repository => self.repository,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        [self.business, self.identity, self.delivery, self.repository]
            .iter().all(|r| (30..=86400).contains(&r.ttl_seconds)
                && (1..=9_007_199_254_740_991).contains(&r.trust_revision))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_service_limits_do_not_widen_others() {
        let policy: Policy = serde_json::from_str(
            r#"{"identity":{"revoked":true},"delivery":{"ttlSeconds":60}}"#,
        ).unwrap();
        assert!(policy.valid());
        assert!(policy.service(Service::Identity).revoked);
        assert_eq!(policy.business, Rule::default());
        assert_eq!(policy.repository, Rule::default());
        assert_eq!(policy.delivery.ttl_seconds, 60);
        for invalid in [
            r#"{"business":{"ttlSeconds":0}}"#,
            r#"{"identity":{"trustRevision":0}}"#,
            r#"{"repository":{"ttlSeconds":86401}}"#,
        ] {
            assert!(!serde_json::from_str::<Policy>(invalid).unwrap().valid());
        }
        assert!(serde_json::from_str::<Policy>(r#"{"identity":{"origin":"https://elsewhere.test"}}"#).is_err());
        assert!(serde_json::from_str::<Policy>(r#"{"identity":{"revoked":"false"}}"#).is_err());
    }
}
