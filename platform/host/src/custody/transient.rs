//! A per-connection device for sessions that do not retain device keys.
//! No namespace, file, platform keystore or persistent password guard is used.
use super::*;

pub(super) struct Device {
    session: (u64, String),
    identity: Value,
    vault: DeviceVault,
    guards: BTreeMap<String, UnlockGuard>,
}

impl Device {
    fn new(session: (u64, String), instance: &str, user: &str) -> Result<Self, CustodyError> {
        let vault = DeviceVault::new(instance, user, &Uuid::new_v4().to_string())
            .map_err(|_| CustodyError::Unavailable)?;
        let identity = serde_json::from_str(
            &vault.public_identity().map_err(|_| CustodyError::Unavailable)?,
        ).map_err(|_| CustodyError::Unavailable)?;
        Ok(Self { session, identity, vault, guards: BTreeMap::new() })
    }

    fn check(&self, session: &(u64, String), instance: &str, user: &str) -> Result<(), CustodyError> {
        if &self.session != session || self.identity["instanceId"] != instance || self.identity["userId"] != user {
            return Err(CustodyError::Unavailable);
        }
        Ok(())
    }

    fn check_guard(&self, key: &str, now: u64) -> Result<(), CustodyError> {
        if let Some(guard) = self.guards.get(key)
            && guard.check_allowed(now).is_err()
        {
            return Err(CustodyError::PasswordLocked {
                retry_after_secs: guard.locked_until_unix.saturating_sub(now),
            });
        }
        Ok(())
    }

    fn password(
        &mut self, op: &str, args: &Value, scope: &str, key: String,
        mut secret: Zeroizing<Vec<u8>>,
    ) -> Result<Value, CustodyError> {
        if secret.is_empty() || secret.len() > 1024 {
            return Err(CustodyError::Unavailable);
        }
        let now = current_unix_secs()?;
        let password = std::mem::take(&mut *secret);
        let raw = match op {
            "passwordSealPayloadPrompt" => {
                let mut data = secret_bytes(args, "plaintext", "plaintextB64", 0, 1_048_576, true)?;
                let value = self.vault.password_seal_payload(password, scope, std::mem::take(&mut *data))
                    .map_err(|_| CustodyError::Unavailable)?;
                return serde_json::from_str(&value).map_err(|_| CustodyError::Unavailable);
            }
            "passwordWrapKeyPrompt" => {
                let mut data = secret_bytes(args, "dataKey", "dataKeyB64", 32, 32, false)?;
                let value = self.vault.password_wrap_key(password, std::mem::take(&mut *data), scope)
                    .map_err(|_| CustodyError::Unavailable)?;
                return serde_json::from_str(&value).map_err(|_| CustodyError::Unavailable);
            }
            "passwordOpenPayloadPrompt" if args["sealed"].is_object() => {
                self.check_guard(&key, now)?;
                self.vault.password_open_payload(password, &args["sealed"].to_string(), scope)
            }
            "passwordUnwrapKeyPrompt" if args["wrapped"].is_object() => {
                self.check_guard(&key, now)?;
                self.vault.password_unwrap_key(password, &args["wrapped"].to_string(), scope)
            }
            _ => return Err(CustodyError::Unavailable),
        };
        let raw = match raw {
            Ok(data) => Zeroizing::new(data),
            Err(daydream_device::Error::ResourceLimit) => return Err(CustodyError::RecoveryResourceLimit),
            Err(_) => {
                if !self.guards.contains_key(&key) && self.guards.len() >= MAX_GUARD_ENTRIES {
                    return Err(CustodyError::Unavailable);
                }
                let _ = self.guards.entry(key).or_default().record_failure(now);
                return Err(CustodyError::Unavailable);
            }
        };
        self.guards.remove(&key);
        if op == "passwordUnwrapKeyPrompt" {
            return Ok(PendingOutput::SecretBytes(raw).into_value()?);
        }
        let text = std::str::from_utf8(&raw).map_err(|_| CustodyError::Unavailable)?;
        Ok(json!({ "text":text, "bytes":base64::engine::general_purpose::STANDARD.encode(&*raw) }))
    }
}

pub(super) fn operate(
    cache: &tokio::sync::Mutex<VaultSessionCache>,
    session: (u64, String),
    instance: &str,
    user: &str,
    v: &Value,
    prompted: bool,
) -> Result<Value, CustodyError> {
    let op = v["op"].as_str().ok_or(CustodyError::Unavailable)?;
    let args = &v["args"];
    let mut guard = cache.blocking_lock();
    if matches!(op, "status" | "create") {
        if guard.temporary.as_ref().is_some_and(|d| d.session != session) {
            guard.clear();
        }
        if guard.temporary.is_none() {
            guard.entry = None;
            guard.temporary = Some(Device::new(session.clone(), instance, user)?);
        }
        let d = guard.temporary.as_ref().ok_or(CustodyError::Unavailable)?;
        d.check(&session, instance, user)?;
        return Ok(json!({"generation":d.identity["deviceId"],"device":d.identity}));
    }
    let d = guard.temporary.as_mut().ok_or(CustodyError::Unavailable)?;
    d.check(&session, instance, user)?;
    if v["generation"] != d.identity["deviceId"]
        || matches!(op, "attest" | "clear")
        || (is_mls_or_password_op(op) && args["deviceId"] != d.identity["deviceId"]) {
        return Err(CustodyError::Unavailable);
    }
    if prompted {
        let (scope, scope_json) = parse_validated_password_scope(args, instance, user)?;
        let key = guard_scope_key(instance, user, &scope_json);
        let create = matches!(op, "passwordWrapKeyPrompt" | "passwordSealPayloadPrompt");
        if !create { d.check_guard(&key, current_unix_secs()?)?; }
        let summary = format!("临时设备 · 存储对象 {}（版本 {}，梦境 {}）",
            scope.resource_id,scope.key_version,display_dream_id(&scope.dream_id));
        drop(guard);
        let secret = {
            let _reserved = reserve_password_prompt(&PASSWORD_PROMPT_GATE)?;
            if create {
                choices::prompt_password_create(&summary)
            } else {
                choices::prompt_password_unlock(&summary)
            }.ok_or(CustodyError::PasswordCancelled)?
        };
        let mut state = cache.blocking_lock();
        let d = state.temporary.as_mut().ok_or(CustodyError::Unavailable)?;
        d.check(&session, instance, user)?;
        if v["generation"] != d.identity["deviceId"] { return Err(CustodyError::Unavailable); }
        return d.password(op, args, &scope_json, key, secret);
    }
    // Keep the prior MLS state and pending delivery on failed operations.
    let mut staged = decode(&encode(&d.vault)?)?;
    let result = if is_mls_or_password_op(op) {
        if op.starts_with("password") { return Err(CustodyError::Unavailable); }
        perform_mls_or_password(&mut staged, op, args, managed_room(v))?.into_value()?
    } else {
        apply_device(&mut staged, op, args, current_unix_secs()?)?
    };
    d.vault = staged;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_session_scoped_and_does_not_survive_clear() {
        let cache = tokio::sync::Mutex::new(VaultSessionCache::default());
        let instance = Uuid::new_v4().to_string();
        let owner = Uuid::new_v4().to_string();
        let read = |generation: u64, user: &str| operate(
            &cache, (generation, "context".into()), &instance, user, &json!({"op":"status"}), false,
        );
        let first = read(1, &owner).unwrap();
        assert_eq!(read(1, &owner).unwrap(), first);
        assert!(read(1, &Uuid::new_v4().to_string()).is_err());
        let sign = json!({"op":"attest","generation":first["generation"]});
        assert!(operate(&cache, (1,"context".into()), &instance, &owner, &sign, false).is_err());
        let switched = read(2, &owner).unwrap();
        assert_ne!(switched["generation"], first["generation"]);
        cache.blocking_lock().clear();
        assert!(cache.blocking_lock().is_empty());
        assert_ne!(read(2, &owner).unwrap()["generation"], switched["generation"]);
    }
}
