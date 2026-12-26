//! The local host keeps the unlock state. Nothing serialized by a guest
//! or sent to the hotel can be used as proof of device authentication.
use super::*;
use crate::device_runtime::vault_rules::{Guard, Proof};
use crate::system_verification as os;
use std::time::Instant;
mod leases;
pub(super) use leases::Leases;

type Error = (StatusCode, Json<Value>);
fn locked() -> Error {
    fail(StatusCode::FORBIDDEN, "VAULT_LOCKED")
}
fn unavailable() -> Error {
    fail(StatusCode::CONFLICT, "VAULT_UNAVAILABLE")
}
fn store(c: &Connection) -> Outcome<profiles::offline::Vault> {
    c.binding.vault().ok_or_else(unavailable)
}
pub(super) async fn load_preference(vault: profiles::offline::Vault) -> Outcome<Value> {
    let value = tokio::task::spawn_blocking(move || vault.load("vault-policy"))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?
        .unwrap_or_else(|| json!({"mode":"timed"}));
    Guard::parse(&value).ok_or_else(unavailable)?;
    Ok(value)
}
pub(super) async fn control(
    s: &Shared,
    h: &HeaderMap,
    cmd: &str,
    data: &Value,
) -> Outcome<Response> {
    let mut lock = s.connection.lock().await;
    check(s, h)?;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    c.binding.verify(h)?;
    if c.session.is_none() {
        return Err(signed_out());
    }
    if cmd == "lockVault" {
        c.choices.locks.clear();
        return Ok(Json(json!({"locked":true})).into_response());
    }
    let enabled = os::epoch() != 0 && c.binding.vault().is_some();
    if !enabled {
        return Err(unavailable());
    }
    let rule = if cmd == "setLocalVault" {
        Guard::parse(data).ok_or_else(bad)?;
        let generation = c.choices.locks.generation();
        let epoch = os::epoch();
        drop(lock);
        let confirmed = verify(s.port).await?;
        let vault = {
            let mut lock = s.connection.lock().await;
            check(s, h)?;
            let current = lock.as_mut().ok_or_else(signed_out)?;
            current.binding.verify(h)?;
            if current.session.is_none()
                || epoch == 0
                || epoch != os::epoch()
                || !os::foreground(s.port)
                || confirmed.elapsed() >= Duration::from_secs(15)
                || current.choices.locks.generation() != generation
            {
                return Err(locked());
            }
            current.choices.locks.clear();
            store(current)?
        };
        let to_save = data.clone();
        tokio::task::spawn_blocking(move || vault.save_vault_rule(to_save))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        data.clone()
    } else {
        drop(lock);
        availability().await?;
        let vault = {
            let lock = s.connection.lock().await;
            check(s, h)?;
            let current = lock.as_ref().ok_or_else(signed_out)?;
            current.binding.verify(h)?;
            if current.session.is_none() {
                return Err(signed_out());
            }
            store(current)?
        };
        load_preference(vault).await?
    };
    Ok(Json(json!({"enabled":enabled,"rule":rule})).into_response())
}
async fn availability() -> Outcome<()> {
    if tokio::task::spawn_blocking(os::available)
        .await
        .unwrap_or(false)
    {
        Ok(())
    } else {
        Err(unavailable())
    }
}
pub(super) async fn verify(port: u16) -> Outcome<Instant> {
    static PROMPT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let epoch = os::epoch();
    if epoch == 0 || !os::foreground(port) {
        return Err(locked());
    }
    tokio::task::spawn_blocking(move || {
        let _exclusive = PROMPT.try_lock().map_err(|_| locked())?;
        if !os::available() {
            return Err(unavailable());
        }
        if epoch != os::epoch()
            || !os::verify_for(port)
            || epoch != os::epoch()
            || !os::foreground(port)
        {
            return Err(locked());
        }
        Ok(Instant::now())
    })
    .await
    .map_err(|_| locked())?
}
pub(super) struct Pending {
    scope: Value,
    id: String,
    generation: u64,
    port: u16,
    rule: Guard,
    epoch: u64,
    needs_prompt: bool,
    fresh: Option<Instant>,
}
impl Pending {
    pub(super) fn inspect(
        c: &Connection,
        port: u16,
        v: &Value,
    ) -> Outcome<Option<(Value, profiles::offline::Vault, u64)>> {
        let Some(scope) = c
            .runs
            .vault_scope(v)
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?
        else {
            return Ok(None);
        };
        let epoch = os::epoch();
        if epoch == 0 {
            return Err(unavailable());
        }
        if v["userActivation"] != true || !os::foreground(port) {
            return Err(locked());
        }
        Ok(Some((scope, store(c)?, epoch)))
    }
    pub(super) fn prepare_with_pref(
        c: &mut Connection,
        port: u16,
        scope: Value,
        epoch: u64,
        pref: &Value,
    ) -> Outcome<Self> {
        if epoch == 0 || os::epoch() != epoch || !os::foreground(port) {
            return Err(locked());
        }
        let rule = Guard::parse(&scope["app"])
            .ok_or_else(unavailable)?
            .restrict(Guard::parse(&scope["policy"]["rule"]).ok_or_else(unavailable)?)
            .restrict(Guard::parse(pref).ok_or_else(unavailable)?);
        let mut key = scope.clone();
        key.as_object_mut().ok_or_else(locked)?.remove("request");
        let id = key.to_string();
        let locks = &mut c.choices.locks;
        let needs_prompt = !locks.live(&id, rule, epoch, Instant::now());
        Ok(Self {
            scope,
            id,
            port,
            epoch,
            rule,
            generation: locks.generation(),
            needs_prompt,
            fresh: None,
        })
    }
    pub(super) async fn approve(&mut self) -> Outcome<()> {
        if self.needs_prompt {
            self.fresh = Some(verify(self.port).await?);
        } else {
            availability().await?;
        }
        Ok(())
    }
    fn proof(&self, c: &mut Connection) -> Outcome<Proof> {
        let port = self.port;
        let epoch = self.epoch;
        let locks = &mut c.choices.locks;
        let now = Instant::now();
        if self.generation != locks.generation() || !os::foreground(port) || os::epoch() != epoch {
            return Err(locked());
        }
        let until = if let Some(verified) = self.fresh {
            let secs = match self.rule {
                Guard::Each => 15,
                Guard::Timed { idle, limit } => idle.min(limit.unwrap_or(15)).min(15),
            };
            verified + Duration::from_secs(secs)
        } else {
            locks
                .until(&self.id, self.rule, epoch, now)
                .ok_or_else(locked)?
        };
        Ok(Proof {
            scope: self.scope.clone(),
            valid: Box::new(move || {
                Instant::now() < until && os::epoch() == epoch && os::foreground(port)
            }),
        })
    }
}
pub(super) async fn execute(
    c: &mut Connection,
    v: Value,
    permission: Option<(Value, bool)>,
    guard: Option<Pending>,
) -> Outcome<Value> {
    let proof = guard.as_ref().map(|pending| pending.proof(c)).transpose()?;
    let answer = c
        .runs
        .call_verified(v, permission, proof)
        .await
        .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
    if let Some(g) = guard {
        if os::epoch() != g.epoch || !os::foreground(g.port) {
            return Err(locked());
        }
        c.choices
            .locks
            .used(g.id, g.rule, g.epoch, Instant::now(), g.fresh);
    }
    Ok(answer)
}
