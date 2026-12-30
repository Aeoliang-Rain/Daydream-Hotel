//! Explicit MLS uses the actual business call, independently of managed-room
//! handles. A receipt authorizes only the next matching local operation.
use super::*;
use std::collections::VecDeque;

fn tree(v: &Value) -> Result<String> {
    let s = v.as_str().ok_or(DENIED)?;
    require(s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Ok(s.to_ascii_lowercase())
}
fn raw(a: &Value, key: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(a[key].as_str().ok_or(DENIED)?)
        .map_err(|_| DENIED)
}
fn address(input: &Value, a: &Value, history: bool) -> Result<Uuid> {
    let bytes = raw(a, "aadB64")?;
    let coordinates: Value = serde_json::from_slice(&bytes).map_err(|_| DENIED)?;
    let message = id(&coordinates[3])?;
    let route = text(input, "route")?;
    require(
        route.len() <= 64
            && route.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && route.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
            }),
    )?;
    let (source, target) = if history {
        (
            Some(id(&input["sourceId"])?),
            Some(id(&input["targetDeviceId"])?),
        )
    } else {
        (None, None)
    };
    let encoded = json!([
        "daydream.delivery/1",
        id(&input["groupId"])?,
        route,
        message,
        source,
        target
    ])
    .to_string();
    require(a["aadB64"] == STANDARD.encode(encoded))?;
    Ok(message)
}
fn keys(a: &Value, op: &str, web: bool) -> Result<()> {
    let allowed: &[&str] = match op {
        "mlsGenerateKeyPackages" => &["count"],
        "mlsGroupSummary" | "mlsCreateGroup" => &["groupIdB64"],
        "mlsJoinFromWelcome" => &["groupIdB64", "epoch", "welcomeB64"],
        "mlsOpenDelivery" => &["groupIdB64", "ciphertextB64", "historySource"],
        "mlsDecryptApplication" if web => &["groupIdB64", "ciphertextHash"],
        "mlsDecryptApplication" => &["groupIdB64", "ciphertextB64"],
        "mlsEncryptApplication" if web => &["groupIdB64", "plaintextHash", "aadHash"],
        "mlsPrepareDelivery" if web => &[
            "groupIdB64",
            "plaintextHash",
            "aadB64",
            "delivery",
            "historySource",
        ],
        "mlsEncryptApplication" | "mlsPrepareDelivery" => &["groupIdB64", "plaintextB64", "aadB64"],
        "mlsExportSecret" => &["groupIdB64", "labelB64", "contextB64", "len"],
        "mlsProcessCommit" => &["groupIdB64", "commitB64", "treeHash"],
        "mlsPrepareAddMember" => &["groupIdB64", "packageB64"],
        "mlsPrepareRemoveMember" => &["groupIdB64", "target"],
        "mlsPrepareSelfUpdate" => &["groupIdB64"],
        "mlsConfirmPendingCommit" => &["groupIdB64", "commitB64", "treeHash", "epoch"],
        "mlsDiscardPendingCommit" => &["groupIdB64", "commitB64"],
        _ => return Err(DENIED),
    };
    require(a.as_object().is_some_and(|o| {
        o.keys().all(|k| {
            allowed.contains(&k.as_str())
                || (web && k == "bundle" && preparing(op))
                || (!web && matches!(k.as_str(), "dream" | "deviceId"))
        })
    }))
}
fn preparing(op: &str) -> bool {
    matches!(
        op,
        "mlsPrepareAddMember" | "mlsPrepareRemoveMember" | "mlsPrepareSelfUpdate"
    )
}
#[derive(PartialEq, Eq)]
enum Stage {
    Prepared,
    Sent,
    Confirmed,
    Conflict,
}
struct Proposal {
    group: Uuid,
    epoch: u64,
    commit: String,
    hash: String,
    welcome: Value,
    target: Option<Uuid>,
    stage: Stage,
}
struct Replay {
    group: Uuid,
    commit: String,
    hash: String,
    epoch: u64,
}
struct Conflict {
    group: Uuid,
    epoch: u64,
    through: u64,
}
struct Status {
    group: Uuid,
    epoch: u64,
    revoked: BTreeSet<Uuid>,
}
#[derive(Default)]
pub(in super::super) struct Authority {
    sender: Option<Uuid>,
    created: Option<Uuid>,
    pair: Option<Uuid>,
    new_pair: bool,
    created_receipt: bool,
    claim: Value,
    pending: Option<Proposal>,
    status: Option<Status>,
    welcomes: BTreeMap<Uuid, Value>,
    packets: BTreeMap<String, Uuid>,
    readable: BTreeSet<Uuid>,
    once: BTreeSet<String>,
    replay: VecDeque<Replay>,
    caught_up: BTreeSet<Uuid>,
    conflict: Option<Conflict>,
    delivery: Value,
    stored: Value,
    // Native custody supplies the actual result synchronously. No application
    // plaintext, exported secrets or file keys are retained.
    preparing: Option<(Uuid, Option<Uuid>)>,
    source_hash: Option<String>,
}
impl Authority {
    fn consume(&mut self, key: &str) -> Result<()> {
        require(self.once.insert(key.into()))
    }
    fn sender_id(&mut self, v: &Value) -> Result<Uuid> {
        let who = id(v)?;
        require(self.sender.is_none_or(|p| p == who))?;
        self.sender = Some(who);
        Ok(who)
    }
    fn group(&self, verb: &str, input: &Value, group: Uuid) -> bool {
        match verb {
            "fetch" | "syncWelcomes" => {
                self.readable.contains(&group)
                    || self.welcomes.values().any(|w| w["groupId"] == json!(group))
            }
            "shareHistory" => self.pair == Some(group),
            _ => input["groupId"] == json!(group),
        }
    }
    pub(in super::super) fn command(
        &mut self,
        verb: &str,
        cmd: &str,
        input: &Value,
        m: &Value,
    ) -> Result<()> {
        self.sender_id(&m["deviceId"])?;
        require(!self.once.contains("posted"))?;
        match cmd {
            "mlsCreateGroup" => require(Some(id(&m["groupId"])?) == self.created)?,
            "mlsPublishKeyPackages" => {
                require(self.once.contains("packages") && list(&m["packagesB64"], 16)?.len() == 16)?
            }
            "mlsFetchWelcomes" if verb == "fetch" => require(self.once.contains("messages"))?,
            "mlsAckWelcome" => {
                let key = id(&m["welcomeId"])?;
                let w = self.welcomes.get(&key).ok_or(DENIED)?;
                require(self.caught_up.contains(&id(&w["groupId"])?) && self.replay.is_empty())?;
                self.consume(&format!("ack:{key}"))?;
            }
            "mlsGroupStatus" => require(
                self.group(verb, input, id(&m["groupId"])?)
                    && self.pending.is_none()
                    && self.conflict.is_none(),
            )?,
            "mlsFetchCommits" => {
                let group = id(&m["groupId"])?;
                let after = num(&m["afterEpoch"])?;
                require(
                    self.group(verb, input, group)
                        && self.pending.is_none()
                        && self.replay.is_empty(),
                )?;
                if let Some(c) = &self.conflict {
                    require(c.group == group && c.epoch == after)?
                } else {
                    require(!matches!(verb, "addMember" | "removeMember" | "selfUpdate"))?
                }
                if verb == "syncCommits"
                    && !self.once.contains("page")
                    && input.get("afterEpoch").is_some()
                {
                    require(input["afterEpoch"] == after)?;
                }
                self.once.insert("page".into());
            }
            "mlsClaimKeyPackage" => require(
                self.claim.is_null()
                    && self.pending.is_none()
                    && self.conflict.is_none()
                    && !self.once.contains("changed"),
            )?,
            "mlsSubmitCommit" => {
                let p = self.pending.as_ref().ok_or(DENIED)?;
                require(
                    p.stage == Stage::Prepared
                        && p.group == id(&m["groupId"])?
                        && p.commit == text(m, "commitB64")?
                        && p.epoch == num(&m["expectedEpoch"])?
                        && p.hash == tree(&m["nextTreeHash"])?
                        && m["welcomeB64"] == p.welcome,
                )?;
                if let Some(target) = p.target {
                    let requested = if p.welcome.is_null() {
                        &m["removedDevices"][0]
                    } else {
                        &m["addedDevices"][0]["deviceId"]
                    };
                    require(id(requested)? == target)?;
                }
            }
            "mlsPostMessage" => require(
                !self.delivery.is_null()
                    && self.delivery["id"] == m["id"]
                    && self.delivery["epoch"] == m["epoch"]
                    && self.delivery["ciphertextB64"] == m["ciphertextB64"]
                    && self.delivery["group"] == m["transportGroup"],
            )?,
            _ => {}
        }
        Ok(())
    }
    pub(in super::super) fn issued(&mut self, cmd: &str) -> Result<()> {
        if cmd == "mlsSubmitCommit" {
            let p = self.pending.as_mut().ok_or(DENIED)?;
            require(p.stage == Stage::Prepared)?;
            p.stage = Stage::Sent;
        }
        if cmd == "mlsPostMessage" {
            self.consume("posted")?
        }
        Ok(())
    }
    fn commits(group: Uuid, mut after: u64, items: &Value) -> Result<VecDeque<Replay>> {
        let mut next = VecDeque::new();
        for c in list(items, 128)? {
            after += 1;
            require(num(&c["epoch"])? == after)?;
            id(&c["actorDevice"])?;
            next.push_back(Replay {
                group,
                commit: text(c, "commitB64")?.into(),
                hash: tree(&c["treeHash"])?,
                epoch: after,
            });
        }
        Ok(next)
    }
    pub(in super::super) fn conflict_receipt(
        &mut self,
        m: &Value,
        result: &Value,
    ) -> Result<Option<Value>> {
        let p = self.pending.as_mut().ok_or(DENIED)?;
        let through = num(&result["currentEpoch"])?;
        require(
            p.stage == Stage::Sent
                && p.commit == text(m, "commitB64")?
                && p.epoch == m["expectedEpoch"].as_u64().ok_or(DENIED)?
                && p.group == id(&m["groupId"])?
                && p.hash == tree(&m["nextTreeHash"])?
                && self.sender == Some(id(&m["deviceId"])?)
                && result["error"] == "MLS_EPOCH_CONFLICT"
                && through > p.epoch,
        )?;
        let page = Self::commits(p.group, p.epoch, &result["missingCommits"])?;
        let first = page.front().ok_or(DENIED)?;
        require(page.back().is_some_and(|p| p.epoch <= through))?;
        if first.commit == p.commit {
            require(
                p.hash == first.hash && result["missingCommits"][0]["actorDevice"] == m["deviceId"],
            )?;
            return Ok(Some(
                json!({"epoch":first.epoch,"treeHash":m["nextTreeHash"]}),
            ));
        }
        p.stage = Stage::Conflict;
        self.conflict = Some(Conflict {
            group: p.group,
            epoch: p.epoch,
            through,
        });
        self.replay = page;
        Ok(None)
    }
    pub(in super::super) fn result(
        &mut self,
        verb: &str,
        cmd: &str,
        input: &Value,
        m: &Value,
        result: &Value,
    ) -> Result<()> {
        let device = self.sender_id(&m["deviceId"])?;
        match cmd {
            "mlsCreateGroup" => {
                require(
                    result["groupId"] == m["groupId"]
                        && Some(id(&result["groupId"])?) == self.created,
                )?;
                self.created_receipt = true;
                if verb == "shareHistory" {
                    self.pair = self.created;
                }
            }
            "mlsFetchWelcomes" => {
                // Only manual sync may consume the entire device inbox. A fetch
                // may join its own group and this page's directed transports.
                let mut grants = BTreeMap::new();
                for w in list(&result["welcomes"], 64)? {
                    let group = id(&w["groupId"])?;
                    text(w, "welcomeB64")?;
                    num(&w["epoch"])?;
                    let key = id(&w["id"])?;
                    if verb == "syncWelcomes"
                        || (verb == "fetch"
                            && self.once.contains("messages")
                            && (w["groupId"] == input["groupId"] || self.readable.contains(&group)))
                    {
                        grants.insert(key, w.clone());
                    }
                }
                self.welcomes = grants;
                self.once.insert("welcomes".into());
            }
            "mlsFetchMessages" | "mlsPrepareHistory" => {
                let history = cmd == "mlsPrepareHistory";
                let mut packets = BTreeMap::new();
                let items = if history {
                    std::slice::from_ref(&result["source"])
                } else {
                    list(&result["messages"], 16)?
                };
                for item in items {
                    let group = id(&item["transportGroup"])?;
                    require(
                        item["groupId"] == input["groupId"] && item["route"] == input["route"],
                    )?;
                    id(&item["id"])?;
                    if group == id(&item["groupId"])? {
                        require(
                            item.get("sourceId") == Some(&Value::Null)
                                && item.get("targetDeviceId") == Some(&Value::Null),
                        )?;
                    } else {
                        id(&item["sourceId"])?;
                        require(!history && id(&item["targetDeviceId"])? == device)?;
                    }
                    if history {
                        require(
                            item["id"] == input["sourceId"]
                                && result["targetDeviceId"] == input["targetDeviceId"],
                        )?
                    }
                    packets.insert(text(item, "ciphertextB64")?.to_owned(), group);
                }
                if history {
                    self.new_pair = result.get("transportGroup") == Some(&Value::Null);
                    if !self.new_pair {
                        let pair = id(&result["transportGroup"])?;
                        require(pair != id(&input["groupId"])?)?;
                        self.pair = Some(pair);
                    }
                } else {
                    // An empty authenticated page still covers the requested group.
                    id(&input["groupId"])?;
                    self.consume("messages")?;
                }
                for (cipher, group) in packets {
                    self.packets.insert(cipher, group);
                    self.readable.insert(group);
                }
            }
            "mlsFetchCommits" => {
                let group = id(&m["groupId"])?;
                let page = Self::commits(group, num(&m["afterEpoch"])?, &result["commits"])?;
                if let Some(c) = &self.conflict {
                    require(page.back().is_some_and(|last| last.epoch <= c.through))?
                }
                self.replay = page;
                self.caught_up.remove(&group);
                if result["hasMore"] != true {
                    self.caught_up.insert(group);
                }
            }
            "mlsClaimKeyPackage" => {
                require(result["deviceId"] == m["targetDevice"])?;
                id(&result["travelerId"])?;
                text(result, "packageB64")?;
                self.claim = result.clone();
            }
            "mlsGroupStatus" => {
                let group = id(&m["groupId"])?;
                require(result["groupId"] == m["groupId"])?;
                let mut revoked = BTreeSet::new();
                for raw in list(&result["revokedDeviceIds"], 256)? {
                    let target = id(raw)?;
                    require(target != device && revoked.insert(target))?;
                }
                self.status = Some(Status {
                    group,
                    epoch: num(&result["epoch"])?,
                    revoked,
                });
            }
            "mlsSubmitCommit" => {
                let p = self.pending.as_mut().ok_or(DENIED)?;
                require(
                    p.stage == Stage::Sent
                        && p.group == id(&m["groupId"])?
                        && p.commit == text(m, "commitB64")?
                        && result["epoch"] == p.epoch + 1
                        && tree(&result["treeHash"])? == p.hash,
                )?;
                p.stage = Stage::Confirmed;
            }
            "mlsPostMessage" => {
                require(
                    !self.delivery.is_null()
                        && result["stored"] == true
                        && result["id"] == self.delivery["id"]
                        && result["groupId"] == input["groupId"]
                        && result["route"] == input["route"]
                        && result["transportGroup"] == self.delivery["group"]
                        && result["epoch"] == self.delivery["epoch"]
                        && num(&result["seq"])? > 0,
                )?;
                self.stored = result.clone();
            }
            _ => {}
        }
        Ok(())
    }
    pub(super) fn presentation(&self, name: &str, input: &Value, value: &Value) -> Result<()> {
        if !matches!(name, "mls.post" | "mls.shareHistory") {
            return Ok(());
        }
        if value["error"].is_string() {
            return fields(value, &["error"]);
        }
        require(
            !self.stored.is_null()
                && value["stored"] == true
                && value["id"] == self.stored["id"]
                && value["seq"] == self.stored["seq"]
                && value["groupId"] == self.stored["groupId"]
                && (name != "mls.shareHistory" || value["sourceId"] == input["sourceId"]),
        )
    }

    fn remember_bundle(
        &mut self,
        op: &str,
        group: Uuid,
        b: &Value,
        target: Option<Uuid>,
        send: bool,
        web: bool,
    ) -> Result<()> {
        if web {
            fields(
                b,
                &[
                    "expectedEpoch",
                    "commitB64",
                    "nextTreeHashHex",
                    "welcomeB64",
                ],
            )?
        }
        let epoch = num(&b["expectedEpoch"])?;
        if !web {
            require(group_id(b)? == group && b["nextEpoch"] == epoch + 1)?
        }
        if send {
            require(self.status.as_ref().is_some_and(|s| s.epoch == epoch))?
        }
        let welcome = b["welcomeB64"].clone();
        if op == "mlsPrepareAddMember" {
            text(b, "welcomeB64")?;
        } else {
            require(welcome.is_null())?;
        }
        self.pending = Some(Proposal {
            group,
            target,
            epoch,
            commit: text(b, "commitB64")?.to_owned(),
            hash: tree(&b["nextTreeHashHex"])?,
            welcome,
            stage: Stage::Prepared,
        });
        self.claim = Value::Null;
        Ok(())
    }
    fn remember_delivery(&mut self, group: Uuid, message: Uuid, output: &Value) -> Result<()> {
        fields(output, &["epoch", "ciphertextB64"])?;
        let epoch = num(&output["epoch"])?;
        let cipher = text(output, "ciphertextB64")?;
        require(
            self.delivery.is_null()
                && self
                    .status
                    .as_ref()
                    .is_some_and(|s| s.group == group && s.epoch == epoch),
        )?;
        self.delivery = json!({"id":message,"group":group,"epoch":epoch,"ciphertextB64":cipher});
        Ok(())
    }

    pub(super) fn device(
        &mut self,
        rooms: &Registry,
        verb: &str,
        input: &Value,
        op: &str,
        d: &Value,
        a: &Value,
        web: bool,
    ) -> Result<()> {
        keys(a, op, web)?;
        require(
            ["ref", "permission", "session", "ticket"]
                .iter()
                .all(|k| d.get(*k).is_none())
                && !self.once.contains("posted"),
        )?;
        let device = self.sender_id(&d["device"])?;
        if op == "mlsGenerateKeyPackages" {
            require(
                a["count"] == 16
                    && match verb {
                        "ensureKeyPackages" => true,
                        "createGroup" | "shareHistory" => self.created_receipt,
                        "syncWelcomes" | "fetch" => self.once.contains("welcomes"),
                        _ => false,
                    },
            )?;
            return self.consume("packages");
        }
        let group = group_id(a)?;
        require(!rooms.known(&json!(group)))?;
        let direct = input["groupId"] == json!(group);
        let send = matches!(verb, "post" | "encrypt");
        let history = verb == "shareHistory";
        let valid = self.group(verb, input, group);
        match op {
            "mlsCreateGroup" => {
                require(
                    (verb == "createGroup" && (input.get("groupId").is_none() || direct))
                        || (history && !direct && self.new_pair && self.once.contains("source")),
                )?;
                self.consume(op)?;
                self.created = Some(group);
                return Ok(());
            }
            "mlsJoinFromWelcome" => {
                require(matches!(verb, "fetch" | "syncWelcomes"))?;
                let key = self
                    .welcomes
                    .iter()
                    .find(|(_, w)| {
                        w["groupId"] == json!(group)
                            && w["epoch"] == a["epoch"]
                            && w["welcomeB64"] == a["welcomeB64"]
                    })
                    .map(|(k, _)| *k)
                    .ok_or(DENIED)?;
                return self.consume(&format!("join:{key}"));
            }
            "mlsGroupSummary" => {
                require(
                    valid
                        && (send
                            || history
                            || matches!(verb, "summary" | "fetch" | "syncWelcomes")
                            || verb == "removeMember" && input.get("targetDevice").is_some()
                            || verb == "syncCommits" && input.get("afterEpoch").is_none()),
                )?;
                if !send && !history && !matches!(verb, "fetch" | "syncWelcomes") {
                    self.consume(op)?
                }
                return Ok(());
            }
            "mlsDecryptApplication" => {
                let cipher = text(input, "ciphertextB64")?;
                require(
                    direct
                        && verb == "decrypt"
                        && if web {
                            a["ciphertextHash"] == digest(cipher.as_bytes())
                        } else {
                            a["ciphertextB64"] == cipher
                        },
                )?;
                return self.consume(op);
            }
            "mlsExportSecret" => {
                require(
                    direct
                        && verb == "exportSnapshotKey"
                        && a["len"] == 32
                        && a["labelB64"] == STANDARD.encode("ddh-snapshot")
                        && a["contextB64"] == STANDARD.encode(num(&input["epoch"])?.to_be_bytes()),
                )?;
                return self.consume(op);
            }
            "mlsOpenDelivery" => {
                let cipher = text(a, "ciphertextB64")?;
                require(self.packets.get(cipher) == Some(&group))?;
                if history {
                    require(direct && a["historySource"] == true)?;
                    self.consume("source")?;
                } else {
                    require(verb == "fetch" && a.get("historySource").is_none())?
                }
                self.packets.remove(cipher);
                return Ok(());
            }
            "mlsProcessCommit" => {
                let item = self.replay.front().ok_or(DENIED)?;
                require(
                    self.pending.is_none()
                        && item.group == group
                        && item.commit == text(a, "commitB64")?
                        && item.hash == tree(&a["treeHash"])?,
                )?;
                if let Some(c) = &mut self.conflict {
                    c.epoch = item.epoch;
                    if c.epoch == c.through {
                        self.conflict = None;
                    }
                }
                self.replay.pop_front();
                return Ok(());
            }
            "mlsConfirmPendingCommit" => {
                let p = self.pending.as_ref().ok_or(DENIED)?;
                require(
                    p.stage == Stage::Confirmed
                        && p.group == group
                        && p.commit == text(a, "commitB64")?
                        && a["epoch"] == p.epoch + 1
                        && p.hash == tree(&a["treeHash"])?,
                )?;
                if send {
                    let s = self.status.as_mut().ok_or(DENIED)?;
                    require(s.group == group && s.revoked.remove(&p.target.ok_or(DENIED)?))?;
                    s.epoch = p.epoch + 1;
                } else {
                    self.once.insert("changed".into());
                }
                self.pending = None;
                return Ok(());
            }
            "mlsDiscardPendingCommit" => {
                let p = self.pending.as_ref().ok_or(DENIED)?;
                require(
                    p.stage == Stage::Conflict
                        && p.group == group
                        && p.commit == text(a, "commitB64")?,
                )?;
                self.pending = None;
                if send {
                    self.status = None;
                }
                return Ok(());
            }
            _ => {}
        }
        require(
            valid
                && self.pending.is_none()
                && self.preparing.is_none()
                && self.conflict.is_none()
                && self.replay.is_empty(),
        )?;
        if matches!(op, "mlsEncryptApplication" | "mlsPrepareDelivery") {
            require(
                self.status
                    .as_ref()
                    .is_some_and(|s| s.group == group && s.revoked.is_empty()),
            )?;
            if op == "mlsEncryptApplication" {
                require(verb == "encrypt")?;
                let body = input["text"].as_str().ok_or(DENIED)?.as_bytes();
                let aad = input["aad"].as_str().unwrap_or_default().as_bytes();
                require(if web {
                    a["plaintextHash"] == digest(body) && a["aadHash"] == digest(aad)
                } else {
                    a["plaintextB64"] == STANDARD.encode(body)
                        && a["aadB64"] == STANDARD.encode(aad)
                })?;
            } else {
                if history {
                    require(self.once.contains("source"))?;
                    if web {
                        require(a["historySource"] == true && a.get("plaintextHash").is_none())?
                    } else {
                        require(
                            self.source_hash.as_ref() == Some(&digest(&raw(a, "plaintextB64")?)),
                        )?
                    }
                } else {
                    let body = input["text"].as_str().ok_or(DENIED)?.as_bytes();
                    require(
                        verb == "post"
                            && a.get("historySource").is_none()
                            && if web {
                                a["plaintextHash"] == digest(body)
                            } else {
                                a["plaintextB64"] == STANDARD.encode(body)
                            },
                    )?;
                }
                let message = address(input, a, history)?;
                if web {
                    self.remember_delivery(group, message, &a["delivery"])?
                }
            }
            return self.consume(op);
        }
        require(!self.once.contains("changed"))?;
        let target = match op {
            "mlsPrepareAddMember" => {
                require(
                    (verb == "addMember" || history && self.new_pair)
                        && self.claim["packageB64"] == text(a, "packageB64")?,
                )?;
                let device = id(&self.claim["deviceId"])?;
                require(
                    device
                        == id(if history {
                            &input["targetDeviceId"]
                        } else {
                            &input["targetDevice"]
                        })?,
                )?;
                Some(device)
            }
            "mlsPrepareRemoveMember" => {
                let t = &a["target"];
                fields(t, &["instanceId", "userId", "deviceId"])?;
                let target = id(&t["deviceId"])?;
                id(&t["userId"])?;
                id(&t["instanceId"])?;
                require(target != device)?;
                if send {
                    require(
                        self.status
                            .as_ref()
                            .is_some_and(|s| s.group == group && s.revoked.contains(&target)),
                    )?
                } else {
                    require(
                        verb == "removeMember"
                            && if let Some(expected) = input.get("targetDevice") {
                                target == id(expected)?
                            } else {
                                t == &input["target"]
                            },
                    )?;
                }
                Some(target)
            }
            "mlsPrepareSelfUpdate" => {
                require(verb == "selfUpdate")?;
                None
            }
            _ => return Err(DENIED),
        };
        if web {
            self.remember_bundle(op, group, &a["bundle"], target, send, true)?
        } else {
            self.preparing = Some((group, target));
        }
        Ok(())
    }
    pub(super) fn accepted_device(
        &mut self,
        verb: &str,
        input: &Value,
        op: &str,
        d: &Value,
        a: &Value,
        reply: &Value,
    ) -> Result<()> {
        require(self.sender == Some(id(&d["device"])?))?;
        if preparing(op) {
            let (group, target) = self.preparing.take().ok_or(DENIED)?;
            require(group == group_id(a)?)?;
            return self.remember_bundle(
                op,
                group,
                reply,
                target,
                matches!(verb, "post" | "encrypt"),
                false,
            );
        }
        let history = verb == "shareHistory";
        match op {
            "mlsOpenDelivery" if history => {
                require(
                    self.once.contains("source")
                        && self.source_hash.is_none()
                        && a["historySource"] == true,
                )?;
                self.source_hash = Some(digest(&raw(reply, "plaintextB64")?));
            }
            "mlsPrepareDelivery" => {
                require(self.once.contains(op))?;
                self.remember_delivery(group_id(a)?, address(input, a, history)?, reply)?;
            }
            _ => {}
        }
        Ok(())
    }
}
