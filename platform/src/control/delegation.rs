use super::*;

/// Issued grants are finite. Retain share locks on both the project and
/// grant until the policy transaction commits, then recheck wall time at
/// the end of work in case a batch outlived its authority.
pub(super) struct Access {
    pub policy: bool,
    pub quota: bool,
    pub owner: bool,
    delegated: Option<(Uuid, Uuid, Uuid)>,
}

impl Access {
    pub fn full() -> Self {
        Self {
            policy: true,
            quota: true,
            owner: true,
            delegated: None,
        }
    }

    pub async fn load(
        t: &Transaction<'_>,
        app: Uuid,
        user: Uuid,
        command: &str,
        preview: bool,
    ) -> Res<Self> {
        let owner: Uuid = t
            .query_opt("SELECT owner_id FROM dream WHERE id=$1 FOR SHARE", &[&app])
            .await?
            .ok_or(DENY)?
            .get(0);
        if owner == user {
            return Ok(Self::full());
        }
        let grant=t.query_opt("SELECT issued,'policy'=ANY(permissions),'quota'=ANY(permissions)
            FROM studio_delegate WHERE dream=$1 AND actor=$2 AND grantor=$3 AND expires>clock_timestamp() FOR SHARE",
            &[&app,&user,&owner]).await?.ok_or(DENY)?;
        let policy = grant.get(1);
        let quota = grant.get(2);
        let allowed = match command {
            "sdkPolicy" if !preview => policy || quota,
            "sdkPolicy" | "setSdkPolicy" | "setMembership" => policy,
            "setQuota" => quota,
            _ => false,
        };
        if !allowed {
            return Err(DENY);
        }
        Ok(Self {
            policy,
            quota,
            owner: false,
            delegated: Some((app, user, grant.get(0))),
        })
    }

    pub async fn check(&self, t: &Transaction<'_>) -> Res<()> {
        if let Some((app,user,issued))=self.delegated && t.query_opt(
            "SELECT 1 FROM studio_delegate WHERE dream=$1 AND actor=$2 AND issued=$3 AND expires>clock_timestamp()",
            &[&app,&user,&issued]).await?.is_none(){
            return Err(DENY);
        }
        Ok(())
    }

    pub fn project(&self, result: &mut Value) {
        result["management"] = json!({"quota":self.quota,"policy":self.policy,"owner":self.owner});
        if self.owner {
            return;
        }
        let Some(map) = result.as_object_mut() else {
            return;
        };
        // Delegated editors cannot submit requests in the creator's name
        // or inspect access reasons from a previous creator.
        map.insert("access".into(), json!([]));
        if !self.policy {
            for field in ["directory", "memberships", "policies"] {
                map.remove(field);
            }
        }
        if !self.quota {
            for field in ["quotas", "budgets"] {
                map.remove(field);
            }
            if let Some(people) = map.get_mut("people").and_then(Value::as_array_mut) {
                for user in people {
                    if let Some(person) = user.as_object_mut() {
                        person.remove("used");
                        person.remove("reserved");
                    }
                }
            }
        }
        if let Some(audit) = map.get_mut("audit").and_then(Value::as_array_mut) {
            audit.retain(|e| match e["action"].as_str() {
                Some("setSdkPolicy" | "setMembership") => self.policy,
                Some("setQuota") => self.quota,
                _ => false,
            });
        }
    }
}
