//! Keep only the membership facts needed by this one local call. A renderer
//! cannot turn its own list of devices into permission to remove members.
use super::*;

const MAX_REMOVALS: usize = 256;
const MAX_ATTEMPTS: u8 = 5;

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(DENIED) }
}
fn id(v: &Value) -> Result<Uuid> {
    let s = v.as_str().ok_or(DENIED)?;
    let id = Uuid::parse_str(s).map_err(|_| DENIED)?;
    require(!id.is_nil() && id.to_string() == s)?;
    Ok(id)
}
fn epoch(v: &Value) -> Result<u64> {
    v.as_u64().filter(|n| *n <= 9_007_199_254_740_991).ok_or(DENIED)
}

#[derive(Default)]
struct Removals {
    epoch: u64,
    remaining: BTreeSet<Uuid>,
    completed: BTreeSet<Uuid>,
    pending: Option<Uuid>,
    retry: Option<Uuid>,
    attempts: u8,
}

impl Removals {
    fn refresh(&mut self, reply: &Value, sender: Uuid) -> Result<()> {
        let next = epoch(&reply["epoch"])?;
        require(next >= self.epoch && (self.pending.is_none() || next > self.epoch))?;
        let list = reply["revokedDeviceIds"].as_array().ok_or(DENIED)?;
        require(list.len() + self.completed.len() <= MAX_REMOVALS)?;
        let mut remaining = BTreeSet::new();
        for v in list {
            let device = id(v)?;
            require(device != sender && !self.completed.contains(&device) && remaining.insert(device))?;
        }
        if self.pending.is_some() || self.retry.is_some() {
            require(remaining == self.remaining)?;
        }
        self.retry = self.pending.take().or(self.retry);
        if self.retry.is_none() {
            self.attempts = 0;
        }
        self.epoch = next;
        self.remaining = remaining;
        Ok(())
    }

    fn begin(&mut self, device: Uuid, expected: u64) -> Result<()> {
        require(self.pending.is_none()
            && self.retry.is_none_or(|d| d == device)
            && self.attempts < MAX_ATTEMPTS
            && expected == self.epoch
            && self.remaining.contains(&device))?;
        self.pending = Some(device);
        self.attempts += 1;
        Ok(())
    }

    fn confirm(&mut self, m: &Value, reply: &Value) -> Result<()> {
        let device = self.pending.ok_or(DENIED)?;
        require(m["removedDevices"] == json!([device])
            && m["expectedEpoch"] == self.epoch
            && epoch(&reply["epoch"])? == self.epoch + 1
            && reply["treeHash"] == m["nextTreeHash"])?;
        self.remaining.remove(&device);
        self.completed.insert(device);
        self.epoch += 1;
        self.pending = None;
        self.retry = None;
        self.attempts = 0;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Authority {
    sender: Option<Uuid>,
    history_prepared: bool,
    pair: Option<Uuid>,
    pair_ready: bool,
    claim: Option<(Uuid, Uuid)>,
    removals: Option<Removals>,
}

fn scoped(verb: &str) -> bool {
    matches!(verb, "post" | "encrypt" | "addMember" | "removeMember" | "selfUpdate" | "shareHistory")
}

impl Authority {
    /// Only a validated, one-device cleanup replaces the ordinary once-only
    /// commit guard. Other updates still consume their original command slot.
    pub(super) fn command(
        &mut self, verb: &str, cmd: &str, args: &Value, m: &Value, flags: &Value,
    ) -> Result<bool> {
        if !scoped(verb) {
            return Ok(false);
        }
        let sender = id(&m["deviceId"])?;
        require(self.sender.is_none_or(|v| v == sender))?;
        let group = id(&args["groupId"])?;
        let history = verb == "shareHistory";
        let automatic = matches!(verb, "post" | "encrypt");
        if history {
            match cmd {
                "mlsPrepareHistory" => require(!self.history_prepared)?,
                "mlsCreateGroup" => require(self.history_prepared && self.pair.is_none()
                    && id(&m["groupId"])? != group)?,
                "mlsClaimKeyPackage" => require(self.pair.is_some() && !self.pair_ready)?,
                "mlsSubmitCommit" => require(self.pair == Some(id(&m["groupId"])?)
                    && !self.pair_ready && m["expectedEpoch"] == 0)?,
                "mlsGroupStatus" | "mlsFetchCommits" => {
                    require(self.pair_ready && self.pair == Some(id(&m["groupId"])?))?
                }
                "mlsPostMessage" => {
                    require(self.pair_ready && self.pair == Some(id(&m["transportGroup"])?))?
                }
                _ => {}
            }
        }
        if cmd == "mlsPostMessage" && verb == "post" {
            let grant = self.removals.as_ref().ok_or(DENIED)?;
            require(grant.pending.is_none() && grant.remaining.is_empty() && m["epoch"] == grant.epoch)?;
        }
        if cmd == "mlsSubmitCommit" {
            let added = m["addedDevices"].as_array().ok_or(DENIED)?;
            let removed = m["removedDevices"].as_array().ok_or(DENIED)?;
            if history || verb == "addMember" {
                let (device, traveler) = self.claim.ok_or(DENIED)?;
                let mode = if history { "after_join" } else {
                    args["historyMode"].as_str().unwrap_or("after_join")
                };
                require(removed.is_empty() && added.len() == 1
                    && added[0]["deviceId"] == json!(device)
                    && added[0]["travelerId"] == json!(traveler)
                    && added[0]["historyMode"] == mode)?;
            } else {
                require(added.is_empty() && m["welcomeB64"].is_null())?;
                if verb == "selfUpdate" {
                    require(removed.is_empty())?;
                } else {
                    require(removed.len() == 1 && includes(flags, "members"))?;
                    let device = id(&removed[0])?;
                    if automatic {
                        self.removals.as_mut().ok_or(DENIED)?.begin(device, epoch(&m["expectedEpoch"])?)?;
                        return Ok(true);
                    }
                    let target = args.get("targetDevice").unwrap_or(&args["target"]["deviceId"]);
                    require(verb == "removeMember" && device == id(target)? && device != sender)?;
                }
            }
        }
        self.sender = Some(sender);
        Ok(false)
    }

    fn accepted(&mut self, verb: &str, cmd: &str, args: &Value, m: &Value, result: &Value) -> Result<()> {
        if !scoped(verb) {
            return Ok(());
        }
        let sender = id(&m["deviceId"])?;
        require(self.sender == Some(sender))?;
        match cmd {
            "mlsGroupStatus" if matches!(verb, "post" | "encrypt") => {
                require(m["groupId"] == args["groupId"] && result["groupId"] == m["groupId"])?;
                if let Some(grant) = self.removals.as_mut() {
                    grant.refresh(result, sender)?;
                } else {
                    let mut grant = Removals::default();
                    grant.refresh(result, sender)?;
                    self.removals = Some(grant);
                }
            }
            "mlsSubmitCommit" if matches!(verb, "post" | "encrypt") => {
                require(m["groupId"] == args["groupId"])?;
                self.removals.as_mut().ok_or(DENIED)?.confirm(m, result)?;
            }
            "mlsPrepareHistory" if verb == "shareHistory" => {
                require(!self.history_prepared && result["targetDeviceId"] == args["targetDeviceId"]
                    && result["source"]["id"] == args["sourceId"])?;
                if !result["transportGroup"].is_null() {
                    self.pair = Some(id(&result["transportGroup"])?);
                    self.pair_ready = true;
                }
                self.history_prepared = true;
            }
            "mlsCreateGroup" if verb == "shareHistory" => {
                require(self.history_prepared && self.pair.is_none() && result["groupId"] == m["groupId"])?;
                self.pair = Some(id(&result["groupId"])?);
            }
            "mlsClaimKeyPackage" => {
                require(result["deviceId"] == m["targetDevice"])?;
                self.claim = Some((id(&result["deviceId"])?, id(&result["travelerId"])?));
            }
            "mlsSubmitCommit" if verb == "shareHistory" => {
                require(self.pair == Some(id(&m["groupId"])?) && result["epoch"] == 1)?;
                self.pair_ready = true;
            }
            _ => {}
        }
        Ok(())
    }
}

impl Sessions {
    pub(crate) fn mls_ticket(cmd: &str, request: &Value) -> Option<String> {
        if matches!(cmd, "mlsGroupStatus" | "mlsSubmitCommit" | "mlsPrepareHistory"
            | "mlsCreateGroup" | "mlsClaimKeyPackage" | "mlsFetchWelcomes"
            | "mlsFetchMessages" | "mlsFetchCommits" | "mlsPostMessage")
            || (cmd == "sealed" && commands::protected(cmd, request)) {
            request["dreamCall"].as_str().map(str::to_owned)
        } else {
            None
        }
    }

    /// Called only after a successful hotel response and the transport's
    /// account-generation check. Never accept a receipt from the renderer.
    pub(crate) fn accepted_mls(&self, ticket: &str, cmd: &str, d: &Value, reply: &Value) -> Result<()> {
        self.mls_response(ticket, cmd, d, reply, false)
    }

    /// The transport received an explicit submit's HTTP 409 response. Unrelated
    /// failures do not grant permission to discard a pending local commit.
    pub(crate) fn mls_conflict(&self, ticket: &str, d: &Value, reply: &Value) -> Result<()> {
        self.mls_response(ticket, "mlsSubmitCommit", d, reply, true)
    }

    fn mls_response(&self, ticket: &str, cmd: &str, d: &Value, reply: &Value, conflict: bool) -> Result<()> {
        let app = canonical_dream(text(d, "dream")?)?;
        let run = self.0.lock().map_err(|_| CLOSED)?.get(&app)
            .map(|slot| slot.run.clone()).ok_or(CLOSED)?;
        let mut run = run.lock().map_err(|_| CLOSED)?;
        require(d["epoch"] == run.epoch && d["digest"] == run.hash)?;
        if !conflict {
            require(matches!(reply["state"].as_str(), Some("CURRENT" | "UPDATE_AVAILABLE"))
                && reply["epoch"] == run.epoch)?;
        }
        run.verify(run.business.active.get(ticket).ok_or(DENIED)?)?;
        let Running { business, package, .. } = &mut *run;
        let tx = business.active.get_mut(ticket).ok_or(DENIED)?;
        require(d["source"] == tx.module && (cmd == "mlsPostMessage" || !tx.steps.contains_key("mlsPostMessage")))?;
        if cmd == "sealed" {
            return tx.room.accepted(&mut business.rooms, &tx.module, &tx.call, d, &reply["result"]);
        }
        let verb = text(&tx.call, "name")?.strip_prefix("secure.mls.").ok_or(DENIED)?;
        // Reject before the host stages any membership change in its vault.
        if cmd == "mlsGroupStatus"
            && matches!(verb, "post" | "encrypt")
            && reply["result"]["revokedDeviceIds"].as_array().is_some_and(|list| !list.is_empty())
        {
            require(includes(&package["layers"][&tx.module]["secure"], "members"))?;
        }
        let winner;
        let result = if conflict {
            let Some(accepted) = tx.room.explicit.conflict_receipt(&d["mls"], reply)? else {
                return Ok(());
            };
            winner = accepted;
            &winner
        } else {
            &reply["result"]
        };
        tx.mls.accepted(verb, cmd, &tx.call["input"], &d["mls"], result)?;
        tx.room.explicit.result(verb, cmd, &tx.call["input"], &d["mls"], result)
    }
}
