//! Translate a client transport operation back to the exact request produced
//! by a running module. Management and lifecycle traffic never confer business
//! authority. A multipart transfer or a prompt may advance one transaction.
use super::*;

fn device_probe(v: &Value) -> bool {
    ["captureProbe", "locationProbe", "clipboardProbe"]
        .iter()
        .any(|k| v.get(k).is_some())
}
pub(crate) fn protected(cmd: &str, d: &Value) -> bool {
    match cmd {
        "local" => {
            d["method"] == "resource"
                || (d["method"] == "compute"
                    && d["operation"] == "compute.load"
                    && d.get("processing").is_some())
        }
        "peer" => matches!(
            d["op"].as_str(),
            Some("choices" | "discover" | "file" | "prepare" | "invoke" | "finish")
        ),
        "check" => device_probe(d) || d.get("memberProbe").is_some() || d["limits"] == true,
        "records" | "callFunction" | "studioContent" | "privacyRead" | "syncCachedRead" => true,
        // A passive sync fetch obtains only ciphertext, never a decryption key.
        "syncPull" => d.get("dreamCall").is_some(),
        "network" => {
            matches!(
                d["op"].as_str(),
                Some("status" | "acquire" | "claim" | "deliver")
            ) || (d["op"] == "pulse" && d.get("bytes").is_some_and(|n| n != 0))
        }
        "netIO" => matches!(d["operation"].as_str(), Some("open" | "read" | "write")),
        "notifications" => matches!(
            d["op"].as_str(),
            Some("consent" | "send" | "cancel" | "listScheduled")
        ),
        "backgroundRun" => matches!(
            d["backgroundProbe"]["op"].as_str(),
            Some("review" | "start")
        ),
        "sealed" => d["sealed"]["action"] != "close" || d["sealed"].get("ref").is_some(),
        s if s.starts_with("mls") => true,
        _ => false,
    }
}
fn uuid(v: &Value) -> bool {
    v.as_str().is_some_and(|s| Uuid::parse_str(s).is_ok())
}
fn same_effect(actual: &Value, expected: &Value) -> bool {
    if actual == expected {
        return true;
    }
    if expected["kind"] != "commit"
        || expected.get("request").is_some()
        || !uuid(&actual["request"])
    {
        return false;
    }
    let mut a = actual.clone();
    if let Some(fields) = a.as_object_mut() {
        fields.remove("request");
    }
    a == *expected
}
fn check(pred: bool) -> Result<()> {
    if pred { Ok(()) } else { Err(DENIED) }
}
impl Transaction {
    fn background_target(&self, target: &Value) -> bool {
        let input = &self.call["input"];
        self.call["name"] == "background.start"
            && self.call["version"] == 1
            && target["source"] == self.source
            && target["module"] == self.module
            && ["module", "action", "mode", "version"]
                .iter()
                .all(|k| target[*k] == input[*k])
    }
    fn once(&mut self, stage: &str) -> Result<()> {
        check(!self.steps.contains_key(stage) && self.steps.len() < 256)?;
        self.steps.insert(stage.to_owned(), String::new());
        Ok(())
    }
    fn bind_once(&mut self, stage: &str, id: &str) -> Result<()> {
        self.once(stage)?;
        self.steps.insert(stage.to_owned(), id.to_owned());
        Ok(())
    }
    fn repeat(&mut self, stage: &str, max: u32) -> Result<()> {
        let n = self.steps.entry(stage.to_owned()).or_default();
        let count = n.parse::<u32>().unwrap_or_default();
        check(count < max)?;
        *n = (count + 1).to_string();
        Ok(())
    }
    fn privacy(&mut self, d: &Value, stage: &str) -> Result<()> {
        let id = text(d, "request")?;
        check(uuid(&d["request"]))?;
        let fingerprint = digest(
            json!([id, d["run"], d["resource"], d["operation"]])
                .to_string()
                .as_bytes(),
        );
        if d.get("prompt").is_some() {
            check(self.steps.get(stage) == Some(&fingerprint))?;
            self.repeat("poll", 180)
        } else {
            self.bind_once(stage, &fingerprint)
        }
    }
    fn records(&mut self, p: &Value, cmd: &str, d: &Value) -> Result<()> {
        let call = self.call.clone();
        let args = &call["input"];
        let op = &d["operation"];
        if call["name"] == "clipboard.upload" {
            check(
                matches!(cmd, "records" | "privacyRead")
                    && d["resource"] == args["resource"]
                    && self.steps.contains_key("clipboard"),
            )?;
            let verb = text(op, "command")?;
            let req = text(op, "request")?;
            check(uuid(&op["request"]))?;
            if verb == "fileBegin" {
                check(
                    op["name"] == format!("clipboard-{}", text(args, "format")?)
                        && op["bytes"].as_u64().is_some_and(|n| n > 0),
                )?;
                if d.get("prompt").is_none() {
                    self.bind_once("upload", req)?
                }
            } else {
                check(
                    matches!(verb, "filePart" | "fileCommit" | "fileAbort")
                        && self.steps.get("upload").is_some_and(|s| s == req)
                        && uuid(&op["id"]),
                )?;
                let id = text(op, "id")?;
                if self.steps.get("uploadId").is_none() {
                    self.bind_once("uploadId", id)?
                }
                check(self.steps.get("uploadId").is_some_and(|v| v == id))?;
            }
            let key = format!("{}:{}", verb, op["part"]);
            return if cmd == "privacyRead" {
                self.privacy(d, &key)
            } else {
                self.once(&key)
            };
        }
        if cmd == "privacyRead" && call["name"] != "records.request" {
            let a = p["actions"]
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|a| a["name"] == call["name"] && a["version"] == call["version"])
                })
                .ok_or(DENIED)?;
            check(
                a["cloud"]["operation"] == "readOwn"
                    && a["cloud"]["resource"] == d["resource"]
                    && *op
                        == json!({"kind":"readOwn","name":call["name"],"actionVersion":call["version"]}),
            )?;
            return self.privacy(d, "readOwn");
        }
        check(call["name"] == "records.request" && d["resource"] == args["resource"])?;
        let r = p["resources"]
            .as_array()
            .and_then(|a| {
                a.iter()
                    .find(|r| r["id"] == d["resource"] && r["access"] == "owner")
            })
            .ok_or(DENIED)?;
        let expected = &args["operation"];
        let kind = operation_name(expected).ok_or(DENIED)?;
        if cmd == "local" {
            check(
                r["location"] == "local"
                    && d["method"] == "resource"
                    && op["object"] == expected["object"],
            )?;
            if r["encrypted"] == true {
                match (kind, operation_name(op)) {
                    ("put", Some("put")) => {
                        check(expected["parent"] == op["parent"] && op.get("value").is_some())?
                    }
                    ("pick", Some("pick")) => check(expected["revision"] == op["parent"])?,
                    ("pick" | "preview", Some("part" | "cancel")) | ("pick", Some("finish")) => {
                        check(self.steps.contains_key("resource") && uuid(&op["transfer"]))?;
                        return self.once(&format!("file/{}:{}", op["kind"], op["offset"]));
                    }
                    _ => check(*op == *expected)?,
                }
            } else {
                check(*op == *expected)?
            }
            return self.bind_once("resource", text(d, "request")?);
        }
        check(r["location"] == "cloud")?;
        match cmd {
            "syncPull" => {
                check(kind == "syncPull" && uuid(&d["pullId"]))?;
                let id = text(d, "pullId")?;
                if self.steps.contains_key("pull") {
                    check(self.steps.get("pull").is_some_and(|v| v == id))?
                } else {
                    self.bind_once("pull", id)?
                }
                self.repeat("pages", 4096)
            }
            "syncCachedRead" => {
                check(kind == "syncCachedRead" && d["localDigest"] == self.module_digest)?;
                if let Some(request) = d.get("cacheRequest") {
                    check(
                        expected["authorize"] != false
                            && request.as_str().is_some_and(|s| {
                                self.steps.get("cacheRequest").is_some_and(|v| v == s)
                            }),
                    )?;
                    self.once("cacheOpened")
                } else {
                    self.once("cacheInitial")
                }
            }
            "records" => {
                check(r["encrypted"] != true && same_effect(op, expected))?;
                self.once("records")
            }
            "privacyRead" if kind == "syncCachedRead" => {
                check(
                    expected["authorize"] != false && *op == json!({"kind":"authorizeCacheRead"}),
                )?;
                if d.get("prompt").is_none() {
                    self.bind_once("cacheRequest", text(d, "request")?)?
                }
                self.privacy(d, "cacheApproval")
            }
            "privacyRead" if r["encrypted"] == true => {
                let action = text(op, "command")?;
                if action.starts_with("vault") {
                    check(
                        op["item"] == expected["object"]
                            && op["ownerMember"] == expected["ownerMember"],
                    )?;
                }
                check(match (kind, action) {
                    ("put", "vaultPrepare") => op["parent"] == expected["parent"],
                    ("pick", "vaultPrepare") => op["parent"] == expected["revision"],
                    ("put" | "pick", "vaultPut") => true,
                    ("get" | "preview" | "share", "vaultGet") => {
                        op["revision"] == expected["revision"]
                    }
                    ("membership", "vaultGet") => op.get("revision").is_none(),
                    ("membership", "vaultManage") => {
                        op["member"] == expected["member"]
                            && op["history"] == expected["history"]
                            && op["historyWindow"] == expected["historyWindow"]
                    }
                    ("share", "vaultTargets" | "vaultRelease") => {
                        op["revision"] == expected["revision"] && op["member"] == expected["member"]
                    }
                    ("remove", "vaultDelete") => op["revision"] == expected["revision"],
                    ("pick", "fileBegin" | "filePart" | "fileCommit" | "fileAbort") => {
                        r["kind"] == "folder"
                    }
                    _ => false,
                })?;
                self.privacy(d, &format!("{}:{}", action, op["part"]))
            }
            "privacyRead" => {
                if kind == "fileShare" && op["command"] == "filePolicy" {
                    check(op["id"] == expected["id"])?;
                    return self.privacy(d, "filePolicy");
                }
                check(same_effect(op, expected))?;
                self.privacy(d, "read")
            }
            _ => Err(DENIED),
        }
    }
    fn check_probe(&mut self, package: &Value, d: &Value, name: &str, args: &Value) -> Result<()> {
        let probes = [
            "captureProbe",
            "locationProbe",
            "clipboardProbe",
            "memberProbe",
            "delegationProbe",
        ];
        check(
            probes.iter().filter(|k| d.get(**k).is_some()).count()
                + usize::from(d["limits"] == true)
                == 1,
        )?;
        if d["limits"] == true {
            check(name == "env.getLimits")?;
            return self.once("limits");
        }
        if matches!(name, "capture.status" | "location.status" | "clipboard.status") {
            check(d.get("startDevice").is_none())?;
        }
        if let Some(p) = d.get("captureProbe") {
            check(
                p["source"] == self.source
                    && p["device"] == args["device"]
                    && p["background"] == args["background"]
                    && match name {
                        "capture.process" => p["processor"] == self.module,
                        "capture.start" => p.get("processor").is_none(),
                        "capture.status" => package["capture"].as_array().is_some_and(|rows| {
                            rows.iter().any(|r| {
                                r["layer"] == self.source
                                    && r["device"] == p["device"]
                                    && match r.get("processor") {
                                        Some(spec) => p["processor"] == spec["layer"],
                                        None => p.get("processor").is_none(),
                                    }
                            })
                        }),
                        _ => false,
                    },
            )?;
            return self.once("capture");
        }
        if let Some(p) = d.get("locationProbe") {
            check(
                p["source"] == self.source
                    && matches!(name, "location.once" | "location.watch" | "location.status")
                    && p["mode"] == args["mode"]
                    && p["precision"] == args["precision"],
            )?;
            return self.once("location");
        }
        if let Some(p) = d.get("clipboardProbe") {
            let dir = text(p, "direction")?;
            check(
                p["source"] == self.source
                    && p["format"] == args["format"]
                    && matches!(dir, "read" | "write")
                    && (name == format!("clipboard.{dir}")
                        || (name == "clipboard.status" && args["direction"] == dir)
                        || (name == "clipboard.upload" && dir == "read")),
            )?;
            return self.once("clipboard");
        }
        let p = &d["memberProbe"];
        check(p["source"] == self.source)?;
        match (name, text(p, "op")?) {
            ("members.me", "me") => self.once("members.me"),
            ("members.list", "list") => {
                check(p["after"] == args["after"])?;
                self.once("members.list")
            }
            ("members.pick", "picker") => self.repeat("picker", 128),
            ("members.pick", "choose") => {
                check(self.steps.contains_key("picker"))?;
                self.once("choose")
            }
            _ => Err(DENIED),
        }
    }
    fn peer(&mut self, d: &Value, name: &str, args: &Value) -> Result<()> {
        check(d["from"]["layer"] == self.source)?;
        let op = text(d, "op")?;
        if name == "dream.discover" {
            return match op {
                "choices" => {
                    check(d["target"] == args["target"] && d["name"] == args["name"])?;
                    self.once("choices")
                }
                "discover" => {
                    check(self.steps.contains_key("choices"))?;
                    self.once(&format!("peer/{}", text(d, "id")?))
                }
                _ => Err(DENIED),
            };
        }
        check(matches!(name, "dream.invoke" | "dream.file") && d["id"] == args["id"])?;
        match op {
            "discover" => self.once("discover"),
            "file" if name == "dream.file" => self.once("file"),
            "prepare" | "invoke" if name == "dream.invoke" => {
                check(d["input"] == args["input"] && d["file"] == args["file"])?;
                self.once(op)
            }
            "finish" if name == "dream.invoke" && self.steps.contains_key("invoke") => {
                self.once("finish")
            }
            _ => Err(DENIED),
        }
    }
    fn secure(&mut self, package: &Value, cmd: &str, d: &Value, name: &str, args: &Value, rooms: &room::Registry) -> Result<()> {
        check(d["source"] == self.module)?;
        let name = name.strip_prefix("secure.").ok_or(DENIED)?;
        if cmd != "sealed" {
            let verb = name.strip_prefix("mls.").ok_or(DENIED)?;
            let m = &d["mls"];
            check(d.get("sealed").is_none() && !rooms.known(&m["groupId"]) && !rooms.known(&m["transportGroup"]))?;
            check(match cmd {
                "mlsPublishKeyPackages" => matches!(
                    verb,
                    "ensureKeyPackages" | "createGroup" | "syncWelcomes" | "fetch" | "shareHistory"
                ),
                "mlsCreateGroup" => matches!(verb, "createGroup" | "shareHistory"),
                "mlsClaimKeyPackage" => matches!(verb, "addMember" | "shareHistory"),
                "mlsSubmitCommit" => matches!(
                    verb,
                    "addMember"
                        | "removeMember"
                        | "selfUpdate"
                        | "encrypt"
                        | "post"
                        | "shareHistory"
                ),
                "mlsFetchWelcomes" | "mlsAckWelcome" => matches!(verb, "syncWelcomes" | "fetch"),
                "mlsFetchCommits" if matches!(verb, "addMember" | "removeMember" | "selfUpdate") => true,
                "mlsFetchCommits" | "mlsGroupStatus" => matches!(
                    verb,
                    "syncCommits"
                        | "syncWelcomes"
                        | "summary"
                        | "encrypt"
                        | "post"
                        | "shareHistory"
                        | "fetch"
                ),
                "mlsPostMessage" => matches!(verb, "post" | "shareHistory"),
                "mlsPrepareHistory" => verb == "shareHistory",
                "mlsFetchMessages" => verb == "fetch",
                _ => false,
            })?;
            if matches!(
                cmd,
                "mlsPostMessage" | "mlsFetchMessages" | "mlsPrepareHistory"
            ) {
                check(m["groupId"] == args["groupId"] && m["route"] == args["route"])?;
                if verb == "fetch" {
                    check(
                        m["after"].as_u64().unwrap_or_default()
                            == args["after"].as_u64().unwrap_or_default(),
                    )?
                }
                if verb == "shareHistory" {
                    check(
                        m["sourceId"] == args["sourceId"]
                            && m["targetDeviceId"] == args["targetDeviceId"]
                            && (cmd == "mlsPrepareHistory"
                                || self.steps.contains_key("mlsPrepareHistory")),
                    )?;
                }
                if verb == "post" {
                    check(
                        m.get("sourceId").is_none()
                            && m.get("targetDeviceId").is_none()
                            && m["transportGroup"] == args["groupId"],
                    )?
                }
            } else if cmd == "mlsClaimKeyPackage" {
                let target = if verb == "shareHistory" {
                    &args["targetDeviceId"]
                } else {
                    &args["targetDevice"]
                };
                check(m["targetDevice"] == *target)?
            } else if !matches!(verb, "shareHistory" | "fetch" | "syncWelcomes")
                && args.get("groupId").is_some()
                && !matches!(
                    cmd,
                    "mlsFetchWelcomes" | "mlsAckWelcome" | "mlsPublishKeyPackages"
                )
            {
                check(m["groupId"] == args["groupId"])?
            }
            check(!self.steps.contains_key("mlsPostMessage"))?;
            let flags = &package["layers"][&self.module]["secure"];
            self.room.explicit.command(verb, cmd, args, m)?;
            if !self.mls.command(verb, cmd, args, m, flags)? {
                match cmd {
                    "mlsSubmitCommit" | "mlsClaimKeyPackage" => self.repeat(cmd, 5)?,
                    "mlsFetchCommits" | "mlsAckWelcome" | "mlsGroupStatus" => self.repeat(cmd, 64)?,
                    _ => self.once(cmd)?,
                }
            }
            return self.room.explicit.issued(cmd);
        }
        self.room.command(rooms, &self.module, name, args, d)
    }
    pub(super) fn consume(&mut self, p: &Value, cmd: &str, d: &Value, rooms: &room::Registry) -> Result<()> {
        let call = self.call.clone();
        let name = text(&call, "name")?;
        let input = &call["input"];
        match cmd {
            "callFunction" => {
                check(
                    d["name"] == name
                        && d["source"] == self.source
                        && d["actionVersion"] == call["version"]
                        && d["input"] == *input
                        && uuid(&d["request"])
                        && p["actions"].as_array().is_some_and(|a| {
                            a.iter()
                                .any(|a| a["name"] == name && a["cloud"].is_object())
                        }),
                )?;
                self.once(cmd)
            }
            "local" if d["method"] == "compute" => {
                let cap = &d["processing"];
                check(
                    name == "capture.process"
                        && cap["device"] == input["device"]
                        && cap["background"] == input["background"]
                        && d["operation"] == "compute.load"
                        && d["input"]["mode"] == "session"
                        && d["input"].get("module").is_none_or(|id| id == &self.module)
                        && self.steps.contains_key("capture"),
                )?;
                self.once("processor")
            }
            "local" | "records" | "privacyRead" | "syncCachedRead" | "syncPull" => {
                self.records(p, cmd, d)
            }
            "peer" => self.peer(d, name, input),
            "check" => self.check_probe(p, d, name, input),
            "studioContent" => {
                check(
                    name == "content.request"
                        && d["type"] == input["type"]
                        && d["asset"] == input["asset"]
                        && d["offset"] == input["offset"]
                        && (d["thumbnail"] == true) == (input["thumbnail"] == true),
                )?;
                self.once(cmd)
            }
            "network" | "netIO" => {
                let op = if cmd == "network" {
                    text(d, "op")?
                } else {
                    text(d, "operation")?
                };
                check(d["source"] == self.source)?;
                if matches!(op, "open" | "status" | "acquire" | "claim") {
                    check(
                        (name == "net.request" || (op == "status" && name == "net.status"))
                            && d["service"] == input["service"]
                            && d["provider"] == input["provider"]
                            && (op != "open"
                                || d["text"].as_str().unwrap_or("")
                                    == input["text"].as_str().unwrap_or("")),
                    )?;
                    return self.once(op);
                }
                if op == "deliver" {
                    check(
                        (name == "net.request"
                            && self.steps.contains_key("claim")
                            && d["service"] == input["service"]
                            && d["provider"] == input["provider"])
                            || (name == "net.read" && d["channel"] == input["channel"]),
                    )?;
                    return self.repeat("deliver", 256);
                }
                if op == "read" && name == "net.request" && self.steps.contains_key("open") {
                    return self.repeat("read", 256);
                }
                check(
                    name == format!("net.{op}")
                        && d["channel"] == input["channel"]
                        && (op != "write"
                            || (d["text"] == input["text"]
                                && (d["finish"] == true) == (input["finish"] == true))),
                )?;
                self.once(op)
            }
            "notifications" => {
                let op = text(d, "op")?;
                check(d["source"] == self.source && input["category"] == d["category"])?;
                check(match (name, op) {
                    ("notifications.send", "send" | "consent") => {
                        d["member"] == input["member"]
                            && d["kind"]
                                == if input.get("member").is_some() {
                                    "remote"
                                } else {
                                    "instant"
                                }
                    }
                    ("notifications.schedule", "send" | "consent") => {
                        d["kind"] == "scheduled"
                            && (if input.get("at").is_some() {
                                d["at"] == input["at"]
                            } else {
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map_err(|_| DENIED)?
                                    .as_secs();
                                input["delay"].as_u64().zip(d["at"].as_u64()).is_some_and(
                                    |(n, at)| now.saturating_add(n).abs_diff(at) <= TTL.as_secs(),
                                )
                            })
                    }
                    ("notifications.cancel", "cancel") => d["id"] == input["id"],
                    ("notifications.listScheduled", "listScheduled") => true,
                    _ => false,
                })?;
                self.once(if op == "consent" {
                    "notification-consent"
                } else {
                    cmd
                })
            }
            "backgroundRun" => {
                let probe = &d["backgroundProbe"];
                check(self.background_target(probe))?;
                self.once(text(probe, "op")?)
            }
            s if s == "sealed" || s.starts_with("mls") => self.secure(p, cmd, d, name, input, rooms),
            _ => Err(DENIED),
        }
    }
}
impl Sessions {
    /// Public HTTP entry points invoke this before any device prompt, local
    /// side effect, or forwarding to the hotel cloud. The ticket is opaque and
    /// only valid in the account's live run. Never serialize it upstream.
    pub(crate) fn verify_business(&self, cmd: &str, data: &mut Value) -> Result<()> {
        let ticket = data.as_object_mut().and_then(|o| o.remove("dreamCall"));
        if matches!(cmd, "privacyRead" | "syncPull" | "syncCachedRead")
            && let Some(fields) = data.as_object_mut()
        {
            fields.remove("issuingModule");
        }
        if cmd == "network" {
            if let Some(fields) = data.as_object_mut() {
                fields.remove("requestTag");
                fields.remove("networkRun");
            }
            if data["op"] == "pulse" {
                let id = canonical_dream(text(data, "dream")?)?;
                let run = self
                    .0
                    .lock()
                    .map_err(|_| CLOSED)?
                    .get(&id)
                    .map(|r| r.run.clone())
                    .ok_or(CLOSED)?;
                let run = run.lock().map_err(|_| CLOSED)?;
                check(
                    run.is_live()
                        && !run.selected.is_empty()
                        && data["source"] == run.selected
                        && data["digest"] == run.hash
                        && data["epoch"] == run.epoch
                        && data["localSession"] == run.session
                        && data["localChannel"] == run.channel
                        && data["bytes"] == 0,
                )?;
                let tag = run.business.network_run.as_ref().ok_or(DENIED)?;
                let fields = data.as_object_mut().ok_or(DENIED)?;
                fields.remove("localSession");
                fields.remove("localChannel");
                fields.insert("networkRun".into(), json!(tag));
                return Ok(());
            }
        }
        if !protected(cmd, data) && !(cmd == "syncPull" && ticket.is_some()) {
            return Ok(());
        }
        let device = cmd == "check" && device_probe(data);
        if device && data.get("deviceSession").is_some() {
            check(
                ticket.is_none()
                    && data.get("startDevice").is_none()
                    && data.get("memberProbe").is_none()
                    && data.get("delegationProbe").is_none()
                    && data["limits"] != true,
            )?;
            return self.device_session(data, false);
        }
        let key = ticket
            .as_ref()
            .and_then(Value::as_str)
            .ok_or("LOCAL_BACKEND_REQUIRED")?;
        let identity = if cmd == "peer" { &data["from"] } else { &*data };
        let id = canonical_dream(text(identity, "dream")?)?;
        let run = self
            .0
            .lock()
            .map_err(|_| CLOSED)?
            .get(&id)
            .map(|r| r.run.clone())
            .ok_or(CLOSED)?;
        {
            let mut run = run.lock().map_err(|_| CLOSED)?;
            check(
                identity["digest"] == run.hash
                    && identity["epoch"] == run.epoch
                    && identity
                        .get("version")
                        .is_none_or(|v| *v == run.package["version"])
                    && identity
                        .get("hostSdkVersion")
                        .is_none_or(|v| *v == run.host_sdk),
            )?;
            if device {
                check(
                    data["version"] == run.package["version"] && data["sdk"] == run.package["sdk"],
                )?
            }
            if cmd == "local" {
                run.identity(data)?;
                check(data["channel"] == run.channel)?
            }
            if matches!(cmd, "network" | "netIO") {
                check(data["localSession"] == run.session && data["localChannel"] == run.channel)?
            }
            run.business.prune();
            let tx = run.business.active.get(key).ok_or(DENIED)?;
            run.verify(tx)?;
            let Running {
                business, package, ..
            } = &mut *run;
            let tx = business.active.get_mut(key).ok_or(DENIED)?;
            tx.consume(package, cmd, data, &business.rooms)?;
            if matches!(cmd, "privacyRead" | "syncPull" | "syncCachedRead") {
                data["issuingModule"] = json!(tx.module);
            }
            if cmd == "network"
                && tx.call["name"] == "net.request"
                && matches!(data["op"].as_str(), Some("acquire" | "claim" | "deliver"))
            {
                let tag = tx
                    .steps
                    .entry("requestTag".into())
                    .or_insert_with(super::key);
                data["requestTag"] = json!(tag);
            }
            if cmd == "network" {
                let tag = business.network_run.get_or_insert_with(super::key);
                let fields = data.as_object_mut().ok_or(DENIED)?;
                fields.remove("localSession");
                fields.remove("localChannel");
                fields.insert("networkRun".into(), json!(tag));
            }
            if cmd == "netIO" {
                // Remains inside this process for the channel ownership check.
                data["dreamCall"] = json!(key);
            }
            if cmd == "local" && data["method"] == "resource" {
                // Kept only in-process for the independent privacy prompt and
                // its second validation immediately before the local read.
                data["dreamCall"] = json!(key);
            }
            if device {
                // Creating a continuation under this same lock prevents a
                // close/reattach from transferring a verified probe to a new run.
                let source = run.selected.clone();
                run.device_grants.check(data, true, &source)?;
            }
        }
        Ok(())
    }
}
// Only a verified reply to the same local transaction can authorize a
// window-independent task. These receipts never travel with a scheduled job.
#[cfg(windows)]
impl Running {
    fn background_transaction(&mut self, ticket: &str) -> Result<&mut Transaction> {
        self.verify(self.business.active.get(ticket).ok_or(DENIED)?)?;
        self.business.active.get_mut(ticket).ok_or(DENIED)
    }

    pub(crate) fn background_review(&mut self, ticket: &str, probe: &Value) -> Result<()> {
        let tx = self.background_transaction(ticket)?;
        check(tx.background_target(probe)
            && tx.steps.get("reviewReceipt").is_some_and(|review| probe["review"] == *review))
    }

    pub(crate) fn background_reply(
        &mut self,
        ticket: &str,
        probe: &Value,
        result: &Value,
    ) -> Result<()> {
        let tx = self.background_transaction(ticket)?;
        let op = text(probe, "op")?;
        check(tx.background_target(probe) && tx.steps.contains_key(op))?;
        match op {
            "review" => {
                let review = text(result, "review")?;
                check(!review.is_empty() && review.len() <= 128)?;
                tx.bind_once("reviewReceipt", review)
            }
            "start" => {
                check(tx.steps.get("reviewReceipt").is_some_and(|review| probe["review"] == *review)
                    && uuid(&result["id"]))?;
                tx.bind_once("backgroundLease", text(result, "id")?)
            }
            _ => Err(DENIED),
        }
    }

    pub(crate) fn start_hosted_business(
        &mut self,
        ticket: &str,
        lease: &str,
        target: &Value,
        input: &Value,
    ) -> Result<()> {
        let tx = self.background_transaction(ticket)?;
        check(tx.background_target(target)
            && tx.call["input"]["input"] == *input
            && tx.steps.get("backgroundLease").is_some_and(|id| id == lease))?;
        tx.once("hosted")
    }

    pub(crate) fn read_hosted_business(&mut self, ticket: &str, target: &Value) -> Result<()> {
        let tx = self.background_transaction(ticket)?;
        check(tx.call["name"] == "background.status"
            && tx.call["version"] == 1
            && target["source"] == tx.source
            && target["module"] == tx.module)?;
        tx.once("hostedStatus")
    }

    // The notes fixture implements the compute action but has no SDK command
    // dispatcher. Feed its test decision into the actual module registrar.
    #[cfg(test)]
    pub(crate) fn test_background_ticket(&mut self, target: &Value, input: Option<&Value>) -> Result<String> {
        let call = if let Some(input) = input {
            json!({"name":"background.start","version":1,"input":{
                "module":target["module"],"action":target["action"],"version":target["version"],
                "mode":target["mode"],"input":input}})
        } else {
            json!({"name":"background.status","version":1,"input":{}})
        };
        self.register_business(
            text(target, "module")?.to_owned(),
            Value::Null,
            call,
            Some(json!("all")),
            None,
        )
    }
}

impl Running {
    pub(crate) fn object_actor(&self, v: &Value) -> Result<(&str, &str)> {
        let ticket = text(v, "dreamCall")?;
        let tx = self.business.active.get(ticket).ok_or(DENIED)?;
        self.verify(tx)?;
        let mut expected = tx.call["input"]["operation"].clone();
        let actual = &v["operation"];
        if tx.call["input"]["resource"] != v["resource"]
            || expected["object"] != actual["object"]
            || !tx.steps.contains_key("resource")
        {
            return Err(DENIED);
        }
        if !matches!(actual["kind"].as_str(), Some("part" | "finish" | "cancel"))
            && tx
                .steps
                .get("resource")
                .is_none_or(|id| v["request"] != *id)
        {
            return Err(DENIED);
        }
        if actual["kind"] == "put"
            && self.package["resources"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|r| r["id"] == v["resource"] && r["encrypted"] == true)
            })
        {
            expected["value"] = actual["value"].clone();
        }
        if !matches!(
            actual["kind"].as_str(),
            Some("part" | "finish" | "cancel" | "pick")
        ) && expected != *actual
        {
            return Err(DENIED);
        }
        Ok((&tx.module, &tx.module_digest))
    }
}
