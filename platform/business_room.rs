//! Local authority for managed rooms. The renderer may relay a reference,
//! but only an authenticated hotel reply can populate a grant, roster,
//! welcome, commit, readable delivery or settlement receipt.
use super::*;
use base64::engine::general_purpose::STANDARD;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "business_explicit.rs"]
pub(super) mod explicit;

const SEND: &str = "e2eeSend";
const READ: &str = "e2eeRead";

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(DENIED) }
}
fn id(v: &Value) -> Result<Uuid> {
    let s = v.as_str().ok_or(DENIED)?;
    let value = Uuid::parse_str(s).map_err(|_| DENIED)?;
    require(!value.is_nil() && value.to_string() == s)?;
    Ok(value)
}
fn num(v: &Value) -> Result<u64> {
    v.as_u64()
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or(DENIED)
}
fn list(v: &Value, max: usize) -> Result<&[Value]> {
    v.as_array()
        .filter(|a| a.len() <= max)
        .map(Vec::as_slice)
        .ok_or(DENIED)
}
fn fields(v: &Value, keys: &[&str]) -> Result<()> {
    require(
        v.as_object()
            .is_some_and(|o| o.keys().all(|k| keys.contains(&k.as_str()))),
    )
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CLOSED)?
        .as_secs())
}
fn group_b64(group: Uuid) -> String {
    STANDARD.encode(group.as_bytes())
}
fn group_id(a: &Value) -> Result<Uuid> {
    let bytes = STANDARD
        .decode(text(a, "groupIdB64")?)
        .map_err(|_| DENIED)?;
    let group = Uuid::from_slice(&bytes).map_err(|_| DENIED)?;
    require(!group.is_nil() && a["groupIdB64"] == group_b64(group))?;
    Ok(group)
}
fn outbox(name: &str) -> bool {
    matches!(name, "messages.pending" | "messages.discard")
}

fn pending_list(items: &Value) -> Result<()> {
    let mut prior = Uuid::nil();
    for item in list(items, 32)? {
        fields(item, &["id", "attachment"])?;
        let next = id(&item["id"])?;
        require(next > prior && item["attachment"].is_boolean())?;
        prior = next;
    }
    Ok(())
}

fn supports_status(name: &str) -> bool {
    matches!(
        name,
        "sessions.open"
            | "sessions.watch"
            | "messages.send"
            | "messages.retry"
            | "messages.list"
            | "messages.read"
            | "history.status"
            | "attachments.prepare"
            | "attachments.open"
            | "members.invite"
            | "members.remove"
    )
}
fn managed_name(call: &Value) -> Result<&str> {
    text(call, "name")?.strip_prefix("secure.").ok_or(DENIED)
}

#[derive(Default)]
pub(super) struct Registry(BTreeMap<Uuid, Grant>);
struct Grant {
    group: Uuid,
    device: Uuid,
    module: String,
    permission: String,
    ticket: String,
    expires: u64,
}
impl Registry {
    pub(super) fn known(&self, group: &Value) -> bool {
        self.0.values().any(|g| *group == json!(g.group))
    }
    fn remember(&mut self, s: &Value, module: &str, result: &Value) -> Result<()> {
        let key = id(&s["ref"])?;
        let g = Grant {
            group: id(&s["session"])?,
            device: id(&s["device"])?,
            permission: text(s, "permission")?.to_owned(),
            module: module.to_owned(),
            ticket: text(result, "ticket")?.to_owned(),
            expires: num(&result["expires"])?,
        };
        let time = now()?;
        self.0.retain(|_, p| {
            p.expires > time
                && (p.group != g.group || p.device != g.device || p.permission != g.permission)
        });
        require(g.expires > time && self.0.len() < 512 && !self.0.contains_key(&key))?;
        self.0.insert(key, g);
        Ok(())
    }
}

#[derive(PartialEq, Eq, Default)]
enum DeliveryState {
    #[default]
    None,
    Sent,
    Lost,
    Checking,
    Retry,
    Received,
    Settling,
    Settled,
}

#[derive(Default)]
enum Outbox {
    #[default]
    Idle,
    Listing,
    // Web requests authorization without uploading the list. The native
    // custody callback can additionally bind the exact result to this call.
    Listed(Option<Value>),
    LookingUp,
    Missing,
    Ready(String),
    Discarding(String),
    Discarded,
}

#[derive(Default)]
pub(super) struct Authority {
    spent: BTreeSet<String>,
    calls: usize,
    reference: Option<Uuid>,
    device: Option<Uuid>,
    group: Option<Uuid>,
    choices: BTreeSet<Uuid>,
    challenge: Value,
    signature: Option<String>,
    status: Value,
    devices: BTreeMap<Uuid, Uuid>,
    revoked: BTreeSet<Uuid>,
    epoch: Option<u64>,
    tree: Value,
    claim: Value,
    prepared: Option<Uuid>,
    recover: Value,
    submitted: Value,
    confirmed: Value,
    welcomes: BTreeMap<Uuid, Value>,
    commits: BTreeMap<String, String>,
    inbox: BTreeMap<String, (Uuid, Option<Uuid>)>,
    file: Option<(Uuid, Uuid, bool)>,
    queued: Value,
    delivery: Value,
    stored: Value,
    outbox: Outbox,
    outbox_grant: Value,
    pub(super) explicit: explicit::Authority,
    pending_status: usize,
    welcome_checked: bool,
    sent: Value,
    stage: DeliveryState,
}

impl Authority {
    fn count(&mut self) -> Result<()> {
        self.calls += 1;
        require(self.calls <= 2048)
    }
    fn once(&mut self, key: &str) -> Result<()> {
        require(self.spent.insert(key.to_owned()))
    }
    fn bound<'a>(
        &self,
        rooms: &'a Registry,
        module: &str,
        name: &str,
        args: &Value,
        s: &Value,
    ) -> Result<&'a Grant> {
        let key = if name == "sessions.open" {
            self.reference.ok_or(DENIED)?
        } else {
            id(&args["ref"])?
        };
        let g = rooms.0.get(&key).ok_or(DENIED)?;
        require(
            g.expires > now()?
                && g.module == module
                && id(&s["ref"])? == key
                && id(&s["session"])? == g.group
                && id(&s["device"])? == g.device
                && s["ticket"] == g.ticket
                && s["permission"] == g.permission,
        )?;
        match name {
            "messages.list" | "messages.read" | "attachments.open" | "history.status" => {
                require(g.permission == READ)?
            }
            "messages.send"
            | "messages.retry"
            | "messages.pending"
            | "messages.discard"
            | "messages.retract"
            | "attachments.prepare"
            | "members.invite"
            | "members.remove" => require(g.permission == SEND)?,
            _ => {}
        }
        Ok(g)
    }
    fn manages_room(&self, g: &Grant) -> bool {
        g.permission == SEND
            && self.status["manager"] == true
            && self.status["managerAvailable"] == true
            && (if self.status["initialized"] == false {
                self.status["owner"] == true
            } else {
                self.status["joined"] == true
            })
    }
    fn manager(&self, g: &Grant) -> bool {
        self.manages_room(g)
            && (self.status["owner"] == true || (self.welcome_checked && self.welcomes.is_empty()))
    }
    fn sync(&self, name: &str, g: &Grant) -> Result<()> {
        require(
            self.status.is_object()
                && supports_status(name)
                && (!matches!(name, "sessions.watch" | "members.invite" | "members.remove")
                    || self.manages_room(g)),
        )
    }

    fn lost_receipt(
        &mut self,
        rooms: &Registry,
        module: &str,
        call: &Value,
        d: &Value,
    ) -> Result<()> {
        let s = &d["sealed"];
        require(
            d["source"] == module
                && s["action"] == "send"
                && self.stage == DeliveryState::Sent
                && *s == self.sent
                && self.pending_status == 0,
        )?;
        self.bound(rooms, module, managed_name(call)?, &call["input"], s)?;
        self.stage = DeliveryState::Lost;
        Ok(())
    }
    pub(super) fn presentation(
        &self,
        rooms: &Registry,
        module: &str,
        call: &Value,
        value: &Value,
    ) -> Result<()> {
        let Some(name) = call["name"]
            .as_str()
            .and_then(|v| v.strip_prefix("secure."))
        else {
            return Ok(());
        };
        self.explicit.presentation(name, &call["input"], value)?;
        if name == "history.requestRecovery" {
            return require(
                value.as_object().is_some_and(|o| o.len() == 1)
                    && (value["completed"] == false || value["error"].is_string()),
            );
        }
        if outbox(name) {
            if value["error"].is_string() {
                require(value["error"] != "DELIVERY_UNCONFIRMED")?;
                return fields(value, &["error"]);
            }
            if name == "messages.discard"
                && value["completed"] == false
                && !matches!(self.outbox, Outbox::Discarded)
            {
                return fields(value, &["completed"]);
            }
            self.bound(rooms, module, name, &call["input"], &self.outbox_grant)?;
            return match (&self.outbox, name) {
                (Outbox::Listed(verified), "messages.pending") => {
                    fields(value, &["pending"])?;
                    pending_list(&value["pending"])?;
                    require(verified.as_ref().is_none_or(|v| v == &value["pending"]))
                }
                (Outbox::Discarded, "messages.discard") => {
                    require(*value == json!({"completed":true}))
                }
                _ => Err(DENIED),
            };
        }
        let delivery = matches!(
            name,
            "messages.send" | "messages.retry" | "attachments.prepare"
        );
        if value.get("retryId").is_some() || value["error"] == "DELIVERY_UNCONFIRMED" {
            fields(value, &["error", "retryId"])?;
            require(
                delivery
                    && self.stage == DeliveryState::Retry
                    && value["error"] == "DELIVERY_UNCONFIRMED"
                    && id(&value["retryId"])? == id(&self.queued["id"])?,
            )?;
        } else if !delivery {
            return Ok(());
        } else if name == "attachments.prepare" && value.is_null() && self.queued.is_null() {
            // The trusted picker can be cancelled before any delivery exists.
            return Ok(());
        } else if value["error"].is_string() {
            return fields(value, &["error"]);
        } else {
            // Only the two public fields of this exact stored delivery may be
            // displayed. Sequence numbers are canonical decimal strings.
            require(self.stage == DeliveryState::Settled && value == &self.stored)?;
        }
        self.bound(rooms, module, name, &call["input"], &self.sent)?;
        Ok(())
    }

    pub(super) fn command(
        &mut self,
        rooms: &Registry,
        module: &str,
        name: &str,
        args: &Value,
        d: &Value,
    ) -> Result<()> {
        self.count()?;
        require(!name.starts_with("mls.") && d.get("mls").is_none() && d["source"] == module)?;
        let s = &d["sealed"];
        let action = text(s, "action")?;
        let device = id(&s["device"])?;
        if action == "member" {
            require(name == "members.self")?;
            return self.once(action);
        }
        if matches!(action, "rooms" | "create" | "begin" | "confirm") {
            let permission = match args["access"].as_str() {
                Some("send") => SEND,
                Some("read") => READ,
                _ => return Err(DENIED),
            };
            let key = id(&s["ref"])?;
            require(
                name == "sessions.open"
                    && if action == "create" {
                        permission == SEND
                    } else {
                        s["permission"] == permission
                    },
            )?;
            if action == "rooms" {
                self.once(action)?;
                self.reference = Some(key);
                self.device = Some(device);
                return Ok(());
            }
            require(
                self.reference == Some(key)
                    && self.device == Some(device)
                    && self.spent.contains("rooms:ok"),
            )?;
            if action == "create" {
                require(self.group.is_none())?;
                return self.once(action);
            }
            let group = id(&s["session"])?;
            if action == "begin" {
                require(self.choices.contains(&group) && s["purpose"] == args["purpose"])?;
                self.once(action)?;
                self.group = Some(group);
                return Ok(());
            }
            let signature = text(s, "signature")?;
            require(
                self.group == Some(group)
                    && self.challenge.is_object()
                    && self.spent.contains("permit")
                    && self.signature.as_deref().is_none_or(|x| x == signature),
            )?;
            return self.once(action);
        }
        let g = self.bound(rooms, module, name, args, s)?;
        if outbox(name) {
            require(action == "status" && self.outbox_grant.is_null())?;
            if name == "messages.pending" {
                fields(args, &["ref"])?;
            } else {
                fields(args, &["ref", "id"])?;
                id(&args["id"])?;
            }
            self.outbox_grant = s.clone();
            self.pending_status += 1;
            return Ok(());
        }
        require(
            self.stage == DeliveryState::None
                || (action == "status" && self.stage == DeliveryState::Lost),
        )?;
        match action {
            "close" => {
                require(name == "sessions.close")?;
                return self.once(action);
            }
            "status" => {
                require(supports_status(name))?;
                if self.stage == DeliveryState::Lost {
                    self.stage = DeliveryState::Checking;
                }
                self.pending_status += 1;
                return Ok(());
            }
            "mls" => {
                self.sync(name, g)?;
                if matches!(name, "members.invite" | "members.remove") {
                    require(matches!(
                        text(s, "command")?,
                        "mlsFetchWelcomes" | "mlsAckWelcome" | "mlsGroupStatus" | "mlsFetchCommits"
                    ))?;
                }
                return self.control(g, name, text(s, "command")?, &s["mls"]);
            }
            "invite" | "remove" => {
                require(
                    name == format!("members.{action}")
                        && id(&s["member"])? == id(&args["member"])?
                        && self.manager(g)
                        && (self.status["initialized"] == false || self.epoch.is_some()),
                )?;
                return self.once(action);
            }
            "retract" => {
                require(name == "messages.retract" && id(&s["message"])? == id(&args["id"])?)?;
                return self.once(action);
            }
            _ => {}
        }
        require(self.status.is_object())?;
        match action {
            "list" => {
                let after = text(s, "after")?;
                require(
                    matches!(
                        name,
                        "messages.list" | "messages.read" | "history.status" | "attachments.open"
                    ) && after.len() <= 19
                        && after.bytes().all(|b| b.is_ascii_digit()),
                )?;
                if matches!(name, "messages.list" | "history.status") {
                    require(after == args["after"].as_str().unwrap_or("0"))?;
                }
            }
            "fileRead" | "fileExport" => {
                let message = id(&s["message"])?;
                let file = id(&s["id"])?;
                require(
                    name == "attachments.open"
                        && message == id(&args["id"])?
                        && self
                            .inbox
                            .values()
                            .any(|entry| *entry == (message, Some(file))),
                )?;
                let part = num(&s["part"])?;
                if action == "fileExport" {
                    require(args["action"] == "export" && part == 0)?;
                    self.once(action)?;
                }
            }
            "fileBegin" => {
                require(
                    name == "attachments.prepare"
                        && s["name"] == "sealed.bin"
                        && s["kind"] == "application/ciphertext",
                )?;
                id(&s["request"])?;
                self.once(action)?;
            }
            "filePart" | "fileCommit" | "fileAbort" => {
                require(
                    name == "attachments.prepare"
                        && self.file == Some((id(&s["id"])?, id(&s["request"])?, false))
                        && !self.spent.contains("fileAbort"),
                )?;
                if action == "filePart" {
                    num(&s["part"])?;
                    require(!self.spent.contains("fileCommit"))?;
                } else {
                    self.once(action)?;
                }
            }
            "send" => {
                let m = &s["delivery"];
                fields(
                    m,
                    &[
                        "id",
                        "groupId",
                        "route",
                        "transportGroup",
                        "epoch",
                        "ciphertextB64",
                        "fileId",
                    ],
                )?;
                require(
                    matches!(
                        name,
                        "messages.send" | "messages.retry" | "attachments.prepare"
                    ) && self.pending_status == 0
                        && self.status["joined"] == true
                        && self.status["managerAvailable"] == true
                        && self.revoked.is_empty()
                        && s["roster"] == self.status["context"]["roster"]
                        && id(&m["groupId"])? == g.group
                        && m["groupId"] == m["transportGroup"]
                        && m["route"] == "room"
                        && self.delivery.is_object()
                        && self.queued["id"] == m["id"]
                        && ["epoch", "ciphertextB64", "fileId"]
                            .iter()
                            .all(|k| m[*k] == self.delivery[*k]),
                )?;
                self.once(action)?;
                self.sent = s.clone();
                self.stage = DeliveryState::Sent;
            }
            _ => return Err(DENIED),
        }
        Ok(())
    }

    fn control(&mut self, g: &Grant, name: &str, cmd: &str, m: &Value) -> Result<()> {
        require(
            id(&m["deviceId"])? == g.device
                && m.get("groupId").is_none_or(|x| *x == json!(g.group)),
        )?;
        match cmd {
            "mlsPublishKeyPackages" => {
                require(
                    name == "sessions.open"
                        && self.spent.contains("mlsGenerateKeyPackages")
                        && list(&m["packagesB64"], 2)?.len() == 2,
                )?;
                return self.once(cmd);
            }
            "mlsFetchWelcomes" => return Ok(()),
            "mlsAckWelcome" => {
                let welcome = id(&m["welcomeId"])?;
                require(self.welcomes.contains_key(&welcome))?;
                return self.once(&format!("ack:{welcome}"));
            }
            "mlsClaimKeyPackage" => {
                let target = id(&m["targetDevice"])?;
                require(
                    self.manager(g)
                        && self.epoch.is_some()
                        && self.revoked.is_empty()
                        && target != g.device
                        && self.devices.contains_key(&target),
                )?;
                self.claim = Value::Null;
                return Ok(());
            }
            _ => {}
        }
        require(id(&m["groupId"])? == g.group)?;
        if matches!(cmd, "mlsGroupStatus" | "mlsFetchCommits") {
            return Ok(());
        }
        require(self.manager(g))?;
        if cmd == "mlsCreateGroup" {
            require(self.status["initialized"] == false)?;
            return self.once("cloud:create");
        }
        require(
            cmd == "mlsSubmitCommit"
                && self.submitted.is_null()
                && Some(num(&m["expectedEpoch"])?) == self.epoch,
        )?;
        self.check_transition(g, m)?;
        if self.recover.is_object() {
            require(
                [
                    "commitB64",
                    "nextTreeHash",
                    "addedDevices",
                    "removedDevices",
                    "welcomeB64",
                ]
                .iter()
                .all(|k| m[*k] == self.recover[*k]),
            )?;
        } else if let Some(add) = m["addedDevices"].get(0) {
            require(
                self.prepared == Some(id(&add["deviceId"])?)
                    && self.claim["deviceId"] == add["deviceId"]
                    && self.claim["travelerId"] == add["travelerId"],
            )?;
        } else {
            require(self.prepared == Some(id(&m["removedDevices"][0])?))?;
        }
        self.submitted = m.clone();
        self.claim = Value::Null;
        self.prepared = None;
        self.recover = Value::Null;
        Ok(())
    }
    fn check_transition(&self, g: &Grant, m: &Value) -> Result<()> {
        text(m, "commitB64")?;
        text(m, "nextTreeHash")?;
        let add = list(&m["addedDevices"], 1)?;
        let remove = list(&m["removedDevices"], 1)?;
        require(add.len() + remove.len() == 1)?;
        if let Some(item) = add.first() {
            let target = id(&item["deviceId"])?;
            text(m, "welcomeB64")?;
            require(
                self.revoked.is_empty()
                    && target != g.device
                    && self.devices.get(&target) == Some(&id(&item["travelerId"])?)
                    && item["historyMode"] == "after_join",
            )
        } else {
            require(m["welcomeB64"].is_null() && self.revoked.contains(&id(&remove[0])?))
        }
    }

    pub(super) fn accepted(
        &mut self,
        rooms: &mut Registry,
        module: &str,
        call: &Value,
        d: &Value,
        result: &Value,
    ) -> Result<()> {
        let name = managed_name(call)?;
        let s = &d["sealed"];
        let action = text(s, "action")?;
        match action {
            "rooms" => {
                for item in list(result, 512)? {
                    self.choices.insert(id(&item["session"])?);
                }
                return self.once("rooms:ok");
            }
            "create" => {
                self.choices.insert(id(&result["session"])?);
                return Ok(());
            }
            "begin" => {
                let scope = &result["scope"];
                require(
                    scope["app"] == d["dream"]
                        && scope["package"] == d["digest"]
                        && scope["generation"] == d["epoch"].to_string()
                        && Some(id(&scope["session"])?) == self.group
                        && Some(id(&scope["device"])?) == self.device
                        && scope["permission"] == s["permission"]
                        && scope["purpose"] == s["purpose"],
                )?;
                self.challenge = result.clone();
                return Ok(());
            }
            "confirm" => {
                require(
                    Some(id(&s["session"])?) == self.group
                        && Some(id(&s["ref"])?) == self.reference
                        && Some(id(&s["device"])?) == self.device,
                )?;
                rooms.remember(s, module, result)?;
                self.challenge = Value::Null;
                return Ok(());
            }
            "close" => {
                let grant = self.bound(rooms, module, name, &call["input"], s)?;
                let group = grant.group;
                let device = grant.device;
                rooms
                    .0
                    .retain(|_, g| g.group != group || g.device != device || g.module != module);
                return Ok(());
            }
            "status" | "mls" | "fileBegin" | "fileCommit" | "list" | "send" => {}
            _ => return Ok(()),
        }
        let g = self.bound(rooms, module, name, &call["input"], s)?;
        match action {
            "status" => {
                require(self.pending_status > 0)?;
                self.pending_status -= 1;
                let ctx = &result["context"];
                require(
                    ctx["app"] == d["dream"]
                        && id(&ctx["session"])? == g.group
                        && ctx["epoch"] == d["epoch"].to_string(),
                )?;
                text(ctx, "roster")?;
                let mut devices = BTreeMap::new();
                for device in list(&result["devices"], 1024)? {
                    devices.insert(id(&device["deviceId"])?, id(&device["userId"])?);
                }
                if self.status["context"]["roster"] != ctx["roster"] {
                    self.epoch = None;
                    self.tree = Value::Null;
                    self.recover = Value::Null;
                    self.claim = Value::Null;
                    self.prepared = None;
                    self.inbox.clear();
                    self.welcome_checked = false;
                    self.welcomes.clear();
                }
                self.devices = devices;
                self.status = result.clone();
                if self.stage == DeliveryState::Checking
                    && result["joined"] == true
                    && result["managerAvailable"] == true
                    && self.devices.contains_key(&g.device)
                    && ctx["roster"] == self.sent["roster"]
                {
                    self.stage = DeliveryState::Retry;
                }
            }
            "mls" => return self.accept_control(g, text(s, "command")?, &s["mls"], result),
            "fileBegin" => {
                self.file = Some((
                    id(&result["id"])?,
                    id(&s["request"])?,
                    result["committed"] == true,
                ))
            }
            "fileCommit" => {
                let (file, request, staged) = self.file.as_mut().ok_or(DENIED)?;
                require(
                    *file == id(&s["id"])?
                        && *request == id(&s["request"])?
                        && result["staged"] == true,
                )?;
                *staged = true;
            }
            "send" => {
                let m = &s["delivery"];
                require(self.stage == DeliveryState::Sent && self.sent == *s)?;
                let sequence = num(&result["seq"])?;
                require(
                    result["stored"] == true
                        && sequence > 0
                        && ["id", "groupId", "route", "transportGroup", "epoch"]
                            .iter()
                            .all(|k| m[*k] == result[*k])
                        && self.queued["id"] == m["id"]
                        && self.delivery["ciphertextB64"] == m["ciphertextB64"],
                )?;
                self.stored = json!({"id":m["id"],"sequence":sequence.to_string()});
                self.stage = DeliveryState::Received;
            }
            "list" => {
                let mut inbox = BTreeMap::new();
                for item in list(&result["items"], 128)? {
                    if item["state"] != "SEALED" || item["delivery"].is_null() {
                        continue;
                    }
                    let m = &item["delivery"];
                    require(
                        m["id"] == item["message"]
                            && id(&m["groupId"])? == g.group
                            && m["transportGroup"] == m["groupId"]
                            && m["route"] == "room",
                    )?;
                    let file = m.get("fileId").map(id).transpose()?;
                    inbox.insert(text(m, "ciphertextB64")?.to_owned(), (id(&m["id"])?, file));
                }
                self.inbox = inbox;
            }
            _ => return Err(DENIED),
        }
        Ok(())
    }
    fn accept_control(&mut self, g: &Grant, cmd: &str, m: &Value, result: &Value) -> Result<()> {
        match cmd {
            "mlsGroupStatus" => {
                require(id(&result["groupId"])? == g.group)?;
                let mut revoked = BTreeSet::new();
                for item in list(&result["revokedDeviceIds"], 256)? {
                    let target = id(item)?;
                    require(target != g.device && revoked.insert(target))?;
                }
                self.revoked = revoked;
                self.epoch = Some(num(&result["epoch"])?);
                self.tree = json!(text(result, "treeHash")?);
            }
            "mlsCreateGroup" => {
                require(id(&result["groupId"])? == g.group)?;
            }
            "mlsClaimKeyPackage" => {
                require(
                    result["deviceId"] == m["targetDevice"]
                        && self.devices.get(&id(&result["deviceId"])?)
                            == Some(&id(&result["travelerId"])?),
                )?;
                text(result, "packageB64")?;
                self.claim = result.clone();
            }
            "mlsFetchWelcomes" => {
                self.accept_welcomes(result, Some(g.group))?;
                self.welcome_checked = true;
            }
            "mlsAckWelcome" => {
                require(
                    result["completed"] == true
                        && self.welcomes.remove(&id(&m["welcomeId"])?).is_some(),
                )?;
            }
            "mlsFetchCommits" => self.accept_commits(&result["commits"])?,
            "mlsSubmitCommit" => {
                require(self.submitted == *m)?;
                let next = num(&m["expectedEpoch"])? + 1;
                if result["error"] == "MLS_EPOCH_CONFLICT" {
                    self.accept_commits(&result["missingCommits"])?;
                    self.epoch = Some(num(&result["currentEpoch"])?);
                    self.tree = Value::Null;
                    if self.commits.get(text(m, "commitB64")?).map(String::as_str)
                        != Some(text(m, "nextTreeHash")?)
                    {
                        self.once(&format!("conflict:{}", text(m, "commitB64")?))?;
                        return Ok(());
                    }
                } else {
                    require(
                        num(&result["epoch"])? == next && result["treeHash"] == m["nextTreeHash"],
                    )?;
                    self.epoch = Some(next);
                    self.tree = result["treeHash"].clone();
                }
                if let Some(target) = m["removedDevices"].get(0) {
                    self.revoked.remove(&id(target)?);
                }
                self.confirmed = self.submitted.take();
            }
            _ => {}
        }
        Ok(())
    }
    fn accept_commits(&mut self, items: &Value) -> Result<()> {
        let mut commits = BTreeMap::new();
        for item in list(items, 256)? {
            commits.insert(
                text(item, "commitB64")?.to_owned(),
                text(item, "treeHash")?.to_owned(),
            );
        }
        self.commits = commits;
        Ok(())
    }
    fn accept_welcomes(&mut self, result: &Value, group: Option<Uuid>) -> Result<()> {
        let mut welcomes = BTreeMap::new();
        for item in list(&result["welcomes"], 256)? {
            let target = id(&item["groupId"])?;
            require(group.is_none_or(|g| g == target))?;
            welcomes.insert(id(&item["id"])?, item.clone());
        }
        self.welcomes = welcomes;
        Ok(())
    }
    fn join(&mut self, group: Uuid, args: &Value) -> Result<()> {
        let welcome = text(args, "welcomeB64")?;
        let epoch = num(&args["epoch"])?;
        let key = self
            .welcomes
            .iter()
            .find(|(_, w)| {
                w["groupId"] == json!(group) && w["welcomeB64"] == welcome && w["epoch"] == epoch
            })
            .map(|(key, _)| *key)
            .ok_or(DENIED)?;
        self.once(&format!("welcome:{key}"))
    }
    // Browser custody sends a short, per-operation allowlist of metadata.
    // In particular there is no plaintext, application key or file descriptor.
    fn web_args(op: &str, d: &Value, a: &Value, explicit: bool) -> Result<()> {
        fields(
            d,
            &[
                "dream",
                "source",
                "digest",
                "version",
                "hostSdkVersion",
                "sdk",
                "protocolVersion",
                "manifestVersion",
                "epoch",
                "dreamCall",
                "ref",
                "session",
                "device",
                "ticket",
                "permission",
                "op",
                "nonce",
                "args",
            ],
        )?;
        id(&d["nonce"])?;
        // Explicit commands use their own per-operation list (including
        // hashes and the public proposal). Managed calls never accept it.
        if explicit { return Ok(()); }
        let keys: &[&str] = match op {
            "permit" => &["challenge", "approved"],
            "mlsGenerateKeyPackages" => &["count"],
            "mlsCreateGroup" | "mlsGroupSummary" => &["groupIdB64"],
            "mlsJoinFromWelcome" => &["groupIdB64", "welcomeB64", "epoch"],
            "mlsProcessCommit" => &["groupIdB64", "commitB64", "treeHash"],
            "mlsPrepareAddMember" => &["groupIdB64", "packageB64"],
            "mlsPrepareRemoveMember" => &["groupIdB64", "target"],
            "mlsConfirmPendingCommit" => &["groupIdB64", "commitB64", "treeHash", "epoch"],
            "mlsDiscardPendingCommit" => &["groupIdB64", "commitB64"],
            "mlsPendingMembership" => &["groupIdB64", "epoch", "treeHash", "pending"],
            "mlsOpenDelivery" => &["groupIdB64", "ciphertextB64"],
            "mlsListPendingDeliveries" => &["groupIdB64"],
            "mlsSettleDelivery" | "mlsDiscardDelivery" => &["groupIdB64", "id", "ciphertextB64"],
            "mlsQueueDelivery" => &[
                "groupIdB64",
                "id",
                "plaintextHash",
                "aadB64",
                "fileId",
                "delivery",
            ],
            "mlsPendingDelivery" => &["groupIdB64", "id", "delivery"],
            _ => return Err(DENIED),
        };
        fields(a, keys)
    }
    fn outbox_lookup(&mut self, result: &Value) -> Result<()> {
        if result.is_null() {
            self.outbox = Outbox::Missing;
        } else {
            fields(result, &["epoch", "ciphertextB64", "fileId"])?;
            num(&result["epoch"])?;
            if let Some(file) = result.get("fileId") {
                id(file)?;
            }
            self.outbox = Outbox::Ready(text(result, "ciphertextB64")?.to_owned());
        }
        Ok(())
    }

    fn outbox_device(
        &mut self,
        name: &str,
        input: &Value,
        g: &Grant,
        op: &str,
        a: &Value,
        web: bool,
    ) -> Result<()> {
        require(
            self.outbox_grant.is_object()
                && self.pending_status == 0
                && self.status["joined"] == true
                && self.devices.contains_key(&g.device)
                && group_id(a)? == g.group,
        )?;
        if name == "messages.pending" {
            fields(a, &["groupIdB64", "deviceId", "dream"])?;
            require(op == "mlsListPendingDeliveries" && matches!(self.outbox, Outbox::Idle))?;
            self.outbox = if web {
                Outbox::Listed(None)
            } else {
                Outbox::Listing
            };
            return Ok(());
        }
        require(id(&a["id"])? == id(&input["id"])?)?;
        match op {
            "mlsPendingDelivery" => {
                require(matches!(self.outbox, Outbox::Idle))?;
                if web {
                    self.outbox_lookup(&a["delivery"])?;
                } else {
                    fields(a, &["groupIdB64", "id", "deviceId", "dream"])?;
                    self.outbox = Outbox::LookingUp;
                }
            }
            "mlsDiscardDelivery" => {
                fields(
                    a,
                    &["groupIdB64", "id", "ciphertextB64", "deviceId", "dream"],
                )?;
                let Outbox::Ready(cipher) = &self.outbox else {
                    return Err(DENIED);
                };
                require(a["ciphertextB64"] == *cipher)?;
                self.outbox = if web {
                    Outbox::Discarded
                } else {
                    Outbox::Discarding(cipher.clone())
                };
            }
            _ => return Err(DENIED),
        }
        Ok(())
    }

    fn device(
        &mut self,
        rooms: &Registry,
        module: &str,
        call: &Value,
        op: &str,
        d: &Value,
        a: &Value,
        web: bool,
    ) -> Result<()> {
        self.count()?;
        let name = managed_name(call)?;
        let input = &call["input"];
        require(
            d["source"] == module
                && a.get("dream").is_none_or(|v| *v == d["dream"])
                && a.get("deviceId").is_none_or(|v| *v == d["device"]),
        )?;
        id(&d["device"])?;
        if web {
            Self::web_args(op, d, a, name.starts_with("mls."))?;
        }
        if let Some(verb) = name.strip_prefix("mls.") {
            return self.explicit.device(rooms, verb, input, op, d, a, web);
        }
        if op == "permit" {
            require(
                name == "sessions.open"
                    && self.challenge.is_object()
                    && Some(id(&d["ref"])?) == self.reference
                    && Some(id(&d["device"])?) == self.device
                    && Some(id(&d["session"])?) == self.group
                    && d["permission"] == self.challenge["scope"]["permission"]
                    && a["challenge"] == self.challenge
                    && a["approved"] == self.challenge["scope"],
            )?;
            return self.once(op);
        }
        let g = self.bound(rooms, module, name, input, d)?;
        if outbox(name) {
            return self.outbox_device(name, input, g, op, a, web);
        }
        self.sync(name, g)?;
        require(
            self.stage == DeliveryState::None
                || (op == "mlsSettleDelivery" && self.stage == DeliveryState::Received),
        )?;
        if matches!(name, "members.invite" | "members.remove") {
            require(matches!(
                op,
                "mlsGroupSummary" | "mlsJoinFromWelcome" | "mlsProcessCommit"
            ))?;
        }
        if op == "mlsGenerateKeyPackages" {
            require(
                name == "sessions.open" && num(&self.status["available"])? < 2 && a["count"] == 2,
            )?;
            return self.once(op);
        }
        require(group_id(a)? == g.group)?;
        match op {
            "mlsCreateGroup" => {
                require(self.manager(g) && self.status["initialized"] == false)?;
                self.once(op)?;
            }
            "mlsGroupSummary" => {}
            "mlsJoinFromWelcome" => self.join(g.group, a)?,
            "mlsProcessCommit" => {
                let commit = text(a, "commitB64")?;
                require(
                    self.commits.get(commit).map(String::as_str) == Some(text(a, "treeHash")?),
                )?;
                self.commits.remove(commit);
            }
            "mlsPendingMembership" => {
                require(
                    self.manager(g)
                        && self.epoch == Some(num(&a["epoch"])?)
                        && self.tree.is_string()
                        && self.tree == a["treeHash"],
                )?;
                if web {
                    self.remember_pending(g, &a["pending"])?;
                }
            }
            "mlsPrepareAddMember" => {
                require(
                    self.manager(g)
                        && self.revoked.is_empty()
                        && self.claim.is_object()
                        && self.claim["packageB64"] == a["packageB64"],
                )?;
                self.prepared = Some(id(&self.claim["deviceId"])?);
            }
            "mlsPrepareRemoveMember" => {
                let target = &a["target"];
                fields(target, &["instanceId", "userId", "deviceId"])?;
                let device = id(&target["deviceId"])?;
                require(self.manager(g) && self.revoked.contains(&device))?;
                self.prepared = Some(device);
            }
            "mlsConfirmPendingCommit" => {
                require(
                    self.confirmed.is_object()
                        && a["commitB64"] == self.confirmed["commitB64"]
                        && a["treeHash"] == self.confirmed["nextTreeHash"]
                        && num(&a["epoch"])? == num(&self.confirmed["expectedEpoch"])? + 1,
                )?;
                self.confirmed = Value::Null;
            }
            "mlsDiscardPendingCommit" => {
                require(
                    self.submitted.is_object()
                        && a["commitB64"] == self.submitted["commitB64"]
                        && self
                            .spent
                            .contains(&format!("conflict:{}", text(a, "commitB64")?)),
                )?;
                self.submitted = Value::Null;
            }
            "mlsOpenDelivery" => {
                let (message, file) = self.inbox.get(text(a, "ciphertextB64")?).ok_or(DENIED)?;
                require(
                    name == "history.status"
                        || (id(&input["id"])? == *message
                            && ((name == "messages.read" && file.is_none())
                                || (name == "attachments.open" && file.is_some()))),
                )?;
            }
            "mlsSettleDelivery" => {
                require(
                    self.stored.is_object()
                        && a["id"] == self.stored["id"]
                        && a["ciphertextB64"] == self.delivery["ciphertextB64"],
                )?;
                self.once(op)?;
                // The Web worker requests approval for this exact settlement
                // and persists it before returning. Native custody reports
                // completion to accepted_device under the same ticket.
                self.stage = if web {
                    DeliveryState::Settled
                } else {
                    DeliveryState::Settling
                };
            }
            "mlsQueueDelivery" | "mlsPendingDelivery" => {
                require(
                    self.status["joined"] == true
                        && self.status["managerAvailable"] == true
                        && self.epoch.is_some()
                        && self.revoked.is_empty(),
                )?;
                let message = id(&a["id"])?;
                if op == "mlsPendingDelivery" {
                    require(name == "messages.retry" && id(&input["id"])? == message)?;
                } else {
                    if name == "messages.send" {
                        require(
                            input.get("id").is_none_or(|v| *v == a["id"])
                                && a.get("fileId").is_none(),
                        )?;
                        let body = text(input, "text")?.as_bytes();
                        if web {
                            require(a["plaintextHash"] == digest(body))?;
                        } else {
                            require(a["plaintextB64"] == STANDARD.encode(body))?;
                        }
                    } else {
                        let (file, _, staged) = self.file.ok_or(DENIED)?;
                        require(
                            name == "attachments.prepare" && staged && id(&a["fileId"])? == file,
                        )?;
                    }
                    let mut aad =
                        json!(["daydream.delivery/1", g.group, "room", message, null, null]);
                    if let Some(file) = a.get("fileId") {
                        aad.as_array_mut().ok_or(DENIED)?.push(file.clone());
                    }
                    require(a["aadB64"] == STANDARD.encode(aad.to_string().as_bytes()))?;
                }
                self.once("queue")?;
                self.queued = json!({"id":message,"fileId":a["fileId"]});
                if web {
                    self.remember_delivery(op, &a["delivery"])?;
                }
            }
            _ => return Err(DENIED),
        }
        Ok(())
    }
    fn remember_delivery(&mut self, op: &str, result: &Value) -> Result<()> {
        if op == "mlsPendingDelivery" && result.is_null() {
            return Ok(());
        }
        fields(result, &["epoch", "ciphertextB64", "fileId"])?;
        text(result, "ciphertextB64")?;
        let epoch = num(&result["epoch"])?;
        if let Some(file) = result.get("fileId") {
            id(file)?;
        }
        // A retry may refer to an earlier epoch if a previous submit was
        // accepted and its response was lost. Only the cloud can deduplicate it.
        if op == "mlsQueueDelivery" {
            require(self.epoch == Some(epoch) && result["fileId"] == self.queued["fileId"])?;
        }
        self.delivery = result.clone();
        Ok(())
    }
    fn remember_pending(&mut self, g: &Grant, result: &Value) -> Result<()> {
        if !result.is_null() {
            fields(
                result,
                &[
                    "commitB64",
                    "nextTreeHash",
                    "welcomeB64",
                    "addedDevices",
                    "removedDevices",
                ],
            )?;
            self.check_transition(g, result)?;
        }
        self.recover = result.clone();
        Ok(())
    }
    fn accepted_device(
        &mut self,
        rooms: &Registry,
        module: &str,
        call: &Value,
        op: &str,
        d: &Value,
        args: &Value,
        reply: &Value,
    ) -> Result<()> {
        let name = managed_name(call)?;
        require(d["source"] == module)?;
        if let Some(verb) = name.strip_prefix("mls.") {
            return self.explicit.accepted_device(verb, &call["input"], op, d, args, reply);
        }
        if op == "permit" {
            require(self.challenge == args["challenge"] && self.spent.contains(op))?;
            self.signature = Some(reply.as_str().ok_or(DENIED)?.to_owned());
            return Ok(());
        }
        let g = self.bound(rooms, module, name, &call["input"], d)?;
        if outbox(name) {
            require(group_id(args)? == g.group)?;
            return match (&self.outbox, op) {
                (Outbox::Listing, "mlsListPendingDeliveries") => {
                    pending_list(reply)?;
                    self.outbox = Outbox::Listed(Some(reply.clone()));
                    Ok(())
                }
                (Outbox::LookingUp, "mlsPendingDelivery") if args["id"] == call["input"]["id"] => {
                    self.outbox_lookup(reply)
                }
                (Outbox::Discarding(cipher), "mlsDiscardDelivery") => {
                    require(
                        reply == &Value::Bool(true)
                            && args["id"] == call["input"]["id"]
                            && args["ciphertextB64"] == *cipher,
                    )?;
                    self.outbox = Outbox::Discarded;
                    Ok(())
                }
                _ => Err(DENIED),
            };
        }
        match op {
            "mlsSettleDelivery" => {
                require(
                    self.stage == DeliveryState::Settling
                        && reply == &Value::Bool(true)
                        && group_id(args)? == g.group
                        && args["id"] == self.stored["id"]
                        && args["ciphertextB64"] == self.delivery["ciphertextB64"],
                )?;
                self.stage = DeliveryState::Settled;
                Ok(())
            }
            "mlsQueueDelivery" | "mlsPendingDelivery" => {
                require(self.queued["id"] == args["id"] && self.delivery.is_null())?;
                self.remember_delivery(op, reply)
            }
            "mlsPendingMembership" => {
                require(
                    self.manager(g)
                        && self.epoch == Some(num(&args["epoch"])?)
                        && self.tree == args["treeHash"],
                )?;
                if reply.is_null() {
                    return self.remember_pending(g, reply);
                }
                let b = &reply["bundle"];
                self.remember_pending(g,&json!({"commitB64":b["commitB64"],"nextTreeHash":b["nextTreeHashHex"],
                    "welcomeB64":b["welcomeB64"],"addedDevices":reply["addedDevices"],"removedDevices":reply["removedDevices"]}))
            }
            _ => Ok(()),
        }
    }
}

impl Sessions {
    /// Only trusted transports call this hook. An HTTP rejection, cancellation,
    /// malformed reply, or renderer error must never reach it.
    pub(crate) fn lost_room_receipt(&self, ticket: &str, d: &Value) -> Result<()> {
        let mut local = d.clone();
        local["dreamCall"] = json!(ticket);
        self.with_room_device(&local, |tx, rooms| {
            tx.room.lost_receipt(rooms, &tx.module, &tx.call, d)
        })
    }
    fn with_room_device(
        &self,
        d: &Value,
        visit: impl FnOnce(&mut Transaction, &Registry) -> Result<()>,
    ) -> Result<()> {
        let app = canonical_dream(text(d, "dream")?)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&app)
            .map(|s| s.run.clone())
            .ok_or(CLOSED)?;
        let mut run = run.lock().map_err(|_| CLOSED)?;
        require(
            d["digest"] == run.hash
                && d["epoch"] == run.epoch
                && d.get("version")
                    .is_none_or(|v| *v == run.package["version"])
                && d.get("hostSdkVersion").is_none_or(|v| *v == run.host_sdk),
        )?;
        let key = text(d, "dreamCall")?;
        run.verify(run.business.active.get(key).ok_or(DENIED)?)?;
        let business = &mut run.business;
        visit(business.active.get_mut(key).ok_or(DENIED)?, &business.rooms)
    }
    #[allow(dead_code)]
    pub(crate) fn verify_room_device(
        &self,
        op: &str,
        business: &Value,
        args: &Value,
    ) -> Result<()> {
        self.with_room_device(business, |tx, rooms| {
            tx.room
                .device(rooms, &tx.module, &tx.call, op, business, args, false)
        })
    }
    #[allow(dead_code)]
    pub(crate) fn verify_web_room_device(
        &self,
        op: &str,
        business: &Value,
        args: &Value,
    ) -> Result<()> {
        // Here the local business module runs on the compatibility server.
        // A snapshot key must never enter its presentation or service reply.
        // Browser-local custody is checked in the local TS backend instead.
        require(op != "mlsExportSecret")?;
        self.with_room_device(business, |tx, rooms| {
            tx.room
                .device(rooms, &tx.module, &tx.call, op, business, args, true)
        })
    }
    #[allow(dead_code)]
    pub(crate) fn accepted_room_device(
        &self,
        op: &str,
        business: &Value,
        args: &Value,
        reply: &Value,
    ) -> Result<()> {
        self.with_room_device(business, |tx, rooms| {
            tx.room
                .accepted_device(rooms, &tx.module, &tx.call, op, business, args, reply)
        })
    }
}
