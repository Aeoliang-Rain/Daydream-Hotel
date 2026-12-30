//! One approved foreground SDK operation per step. A guest cannot access
//! host objects or make an ambient import. Only the installed shell completes
//! a challenge, via the very same signed layer and action.
use super::*;

fn cap<'a>(name: &str, args: &'a Value) -> Result<&'a str> {
    match name {
        "net.status" | "net.request" => text(args, "service"),
        "records.request" => text(args, "resource"),
        "notifications.status"
        | "notifications.send"
        | "notifications.schedule"
        | "notifications.cancel"
        | "notifications.listScheduled" => text(args, "category"),
        "clipboard.read" | "clipboard.write" | "clipboard.status" => text(args, "format"),
        "secure.sessions.open" => text(args, "access"),
        "dream.discover" => text(args, "name"),
        "dream.invoke" | "dream.file" => text(args, "id"),
        "location.once"
        | "location.status"
        | "members.me"
        | "members.list"
        | "members.pick"
        | "secure.devices.status"
        | "secure.devices.requestVerification"
        | "secure.sessions.close"
        | "secure.sessions.watch"
        | "secure.members.self"
        | "secure.members.invite"
        | "secure.members.remove"
        | "secure.history.status"
        | "secure.history.requestRecovery"
        | "secure.messages.read"
        | "secure.messages.list"
        | "secure.messages.send"
        | "secure.messages.pending"
        | "secure.messages.retry"
        | "secure.messages.discard"
        | "secure.messages.retract"
        | "secure.attachments.open"
        | "secure.attachments.prepare"
        | "env.getLimits" => Ok(""),
        _ => Err(DENIED),
    }
}

fn enabled(pkg: &Value, module: &str, source: &str, op: &str, scope: &str) -> bool {
    let front = &pkg["layers"][source];
    if front["role"] != "frontend" {
        return false;
    }
    let has = |list: &str, f: &dyn Fn(&Value) -> bool| {
        pkg[list].as_array().is_some_and(|rows| rows.iter().any(f))
    };
    let probe = json!({"resource":scope,"service":scope,"category":scope,"name":scope,"id":scope,"access":scope,"format":scope});
    if cap(op, &probe) != Ok(scope) {
        return false;
    }
    match op {
        "net.request" | "net.status" => has("connections", &|r| {
            r["id"] == scope
                && includes(&r["layers"], source)
                && (op == "net.status" || r["protocol"] == "request")
        }),
        "records.request" => has("resources", &|r| r["id"] == scope && r["access"] == "owner"),
        "members.me" | "env.getLimits" => true,
        "members.list" | "members.pick" => has("members", &|r| {
            r["layer"] == source
                && r[if op == "members.pick" {
                    "select"
                } else {
                    "directory"
                }] == true
        }),
        "location.once" | "location.status" => has("location", &|r| {
            r["layer"] == source && includes(&r["modes"], "once")
        }),
        "dream.discover" => includes(&front["imports"], scope),
        "dream.invoke" | "dream.file" => {
            !scope.is_empty() && front["imports"].as_array().is_some_and(|a| !a.is_empty())
        }
        "clipboard.read" | "clipboard.write" | "clipboard.status" => {
            matches!(scope, "text" | "rich")
                && has("clipboard", &|r| {
                    r["layer"] == source
                        && match op {
                            "clipboard.read" => includes(&r["read"], scope),
                            "clipboard.write" => includes(&r["write"], scope),
                            _ => includes(&r["read"], scope) || includes(&r["write"], scope),
                        }
                })
        }
        s if s.starts_with("notifications.") => has("notifications", &|r| {
            r["id"] == scope && includes(&r["layers"], source)
        }),
        s if s.starts_with("secure.") => {
            let local = &pkg["layers"][module];
            if local["role"] != "local"
                || front["requires"][module] != local["interface"]
            {
                return false;
            }
            let Some(flags) = local.get("secure").filter(|a| a.as_array().is_some_and(|v| !v.is_empty())) else {
                return false;
            };
            match s {
                "secure.sessions.open" => {
                    matches!(scope, "read" | "send") && includes(flags, scope)
                }
                "secure.messages.read" | "secure.messages.list" | "secure.history.status"
                | "secure.history.requestRecovery" => {
                    includes(flags, "read")
                }
                "secure.messages.send" | "secure.messages.retract" | "secure.messages.retry"
                | "secure.messages.pending" | "secure.messages.discard" => {
                    includes(flags, "send")
                }
                _ if s.starts_with("secure.members.") => includes(flags, "members"),
                _ if s.starts_with("secure.attachments.") => includes(flags, "media"),
                _ => includes(flags, "read") || includes(flags, "send"),
            }
        }
        _ => false,
    }
}

pub(crate) fn validate(pkg: &Value) -> Result<()> {
    let mut total = 0;
    for (id, layer) in pkg["layers"].as_object().ok_or(INVALID)? {
        let Some(rows) = layer.get("services") else {
            continue;
        };
        let rows = rows.as_array().ok_or(INVALID)?;
        total += rows.len();
        if layer["role"] != "local"
            || rows.is_empty()
            || total > 64
            || pkg["requirements"]["localState"].is_string()
        {
            return Err(DENIED);
        }
        let mut unique = BTreeSet::new();
        for row in rows {
            let op = text(row, "operation")?;
            let scope = row["scope"].as_str().ok_or(INVALID)?;
            let source = text(row, "source")?;
            let action = text(row, "action")?;
            let purpose = text(row, "purpose")?;
            let front = &pkg["layers"][source];
            if row.as_object().is_none_or(|o|o.len()!=5) || !unique.insert((op,scope,source,action))
                || !(4..=160).contains(&purpose.chars().count()) || purpose!=purpose.trim()
                || scope.len()>96 || !scope.bytes().all(|b| b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'_'))
                || purpose.chars().any(|c|c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
                || !enabled(pkg,id,source,op,scope)
                || !includes(&front["allow"],action) || front["requires"][id]!=layer["interface"]
                || !pkg["actions"].as_array().is_some_and(|a| a.iter().any(|v|v["layer"]==*id
                    && v["name"]==action && v["permission"]=="compute" && v["risk"]=="low"
                    && v["audience"]==json!(["ui"])))
            {return Err(DENIED)}
        }
    }
    Ok(())
}

pub(super) struct Challenge {
    pub(super) approved: bool,
    pub(super) ticket: String,
    pub(super) command: Value,
    pub(super) call: Value,
    pub(super) bytes: usize,
}

pub(super) fn declarations(pkg: &Value, module: &str, source: &str) -> Vec<Value> {
    pkg["layers"][module]["services"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["source"] == source)
        .cloned()
        .collect()
}

pub(super) fn offer(
    pkg: &Value,
    source: &str,
    module: &str,
    command: &Value,
    request: &Value,
) -> Result<(Challenge, Value)> {
    let op = text(request, "name")?;
    let args = &request["input"];
    if !args.is_object() || request.as_object().is_none_or(|o| o.len() != 2) {
        return Err(DENIED);
    }
    if let Some(name) = op.strip_prefix("secure.")
        && !business::secure_allowed(&pkg["layers"][module]["secure"], name, args)
    {
        return Err(DENIED);
    }
    let scope = cap(op, args)?;
    let declaration = declarations(pkg, module, source)
        .into_iter()
        .find(|r| r["action"] == command["name"] && r["operation"] == op && r["scope"] == scope)
        .ok_or("MODULE_UNDECLARED")?;
    if !enabled(pkg, module, source, op, scope) {
        return Err(DENIED);
    }
    let ticket = key();
    let bytes = serde_json::to_vec(command).map_err(|_| INVALID)?.len() + ticket.len() + serde_json::to_vec(request).map_err(|_|INVALID)?.len();
    let prompt = json!({"access":{"id":command["id"],"ticket":ticket,"module":module,
        "digest":pkg["layers"][module]["sha256"],"declaration":declaration,
        "call":{"name":op,"input":args,"version":1}}});
    Ok((
        Challenge {
            approved: false,
            ticket,
            command: command.clone(),
            call: prompt["access"]["call"].clone(),
            bytes,
        },
        prompt,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn outbox_requires_local_send_and_exact_session_input() {
        let mut p = json!({
            "layers": {
                "ui":{"role":"frontend","allow":["chat.manage"],"requires":{"writer":1}},
                "writer":{"role":"local","interface":1,"secure":["send"],"services":[
                    {"source":"ui","action":"chat.manage","operation":"","scope":"","purpose":"管理本机待送消息"}
                ]}
            },
            "actions":[{"layer":"writer","name":"chat.manage","risk":"low","permission":"compute","audience":["ui"]}]
        });
        let cmd = json!({"name":"chat.manage","id":key()});
        for (op, args) in [
            ("secure.messages.pending", json!({"ref":key()})),
            ("secure.messages.discard", json!({"ref":key(),"id":key()})),
        ] {
            let req = json!({"name":op,"input":args});
            let call = json!({"name":op,"input":args,"version":1});
            p["layers"]["writer"]["services"][0]["operation"] = json!(op);
            validate(&p).unwrap();
            let (challenge, _) = offer(&p, "ui", "writer", &cmd, &req).unwrap();
            assert_eq!(challenge.call, call);
            assert!(!challenge.approved);
            assert!(offer(&p, "ui", "ui", &cmd, &req).is_err());
            assert!(offer(&p, "ui", "writer", &json!({"name":"chat.other"}), &req).is_err());
            for flags in [json!([]), json!(["read","members","media"])] {
                p["layers"]["writer"]["secure"] = flags;
                assert!(validate(&p).is_err());
                assert!(offer(&p, "ui", "writer", &cmd, &req).is_err());
            }
            p["layers"]["writer"]["secure"] = json!(["send"]);
            for field in ["ref", "id", "fileId"] {
                let mut extra = req.clone();
                extra["input"][field] = json!(Uuid::nil().to_string());
                assert!(offer(&p, "ui", "writer", &cmd, &extra).is_err());
                if args.get(field).is_some() {
                    extra["input"].as_object_mut().unwrap().remove(field);
                    assert!(offer(&p, "ui", "writer", &cmd, &extra).is_err());
                }
            }
        }
    }
    #[test]
    fn history_help_is_an_empty_read_only_request() {
        let op = "secure.history.requestRecovery";
        let mut p = json!({
            "layers":{
                "ui":{"role":"frontend","allow":["sample.help"],"requires":{"reader":1}},
                "reader":{"role":"local","interface":1,"secure":["read"],"services":[
                    {"source":"ui","action":"sample.help","operation":op,"scope":"","purpose":"查看历史恢复条件"}
                ]}
            },
            "actions":[{"layer":"reader","name":"sample.help","risk":"low","permission":"compute","audience":["ui"]}]
        });
        let cmd=json!({"name":"sample.help","id":key()});
        let req=json!({"name":op,"input":{}});
        assert!(validate(&p).is_ok());
        assert!(offer(&p,"ui","reader",&cmd,&req).is_ok());
        assert!(offer(&p,"ui","reader",&cmd,&json!({"name":op,"input":{"device":key()}})).is_err());
        for flags in [json!(["send"]),json!(["members","media"])] {
            p["layers"]["reader"]["secure"]=flags;
            assert!(validate(&p).is_err());
            assert!(offer(&p,"ui","reader",&cmd,&req).is_err());
        }
    }
    #[test]
    fn grant_is_specific_to_receiver_service_and_caller() {
        let mut m = json!({
            "layers":{
                "ui":{"role":"frontend","allow":["sample.fetch"],"requires":{"fetcher":1}},
                "fetcher":{"role":"local","sha256":"checked","interface":1,"secure":["read"],"services":[
                    {"source":"ui","action":"sample.fetch","operation":"net.request","scope":"forecast","purpose":"查询手选城市天气"}
                ]}
            },
            "actions":[{"layer":"fetcher","name":"sample.fetch","risk":"low","permission":"compute","audience":["ui"]}],
            "connections":[{"id":"forecast","protocol":"request","layers":["ui"]}]
        });
        let command = json!({"name":"sample.fetch","id":key()});
        let request =
            json!({"name":"net.request","input":{"service":"forecast","provider":"instance"}});
        validate(&m).unwrap();
        let (pending, prompt) = offer(&m, "ui", "fetcher", &command, &request).unwrap();
        assert_eq!(pending.ticket, prompt["access"]["ticket"].as_str().unwrap());
        for (source, layer) in [("ui", "other"), ("other", "fetcher")] {
            assert!(offer(&m, source, layer, &command, &request).is_err());
        }
        for forbidden in [
            "net.read",
            "secure.messages.read",
            "secure.messages.send",
            "records.request",
            "admin",
            "git",
            "agent",
        ] {
            assert!(
                offer(
                    &m,
                    "ui",
                    "fetcher",
                    &command,
                    &json!({"name":forbidden,"input":{}})
                )
                .is_err()
            );
        }
        assert!(
            offer(
                &m,
                "ui",
                "fetcher",
                &command,
                &json!({"name":"net.request","input":{"service":"other"}})
            )
            .is_err()
        );
        m["connections"][0]["layers"] = json!(["other"]);
        assert!(validate(&m).is_err());
        m["layers"]["fetcher"]["services"][0]["operation"] = json!("secure.messages.read");
        m["layers"]["fetcher"]["services"][0]["scope"] = json!("");
        validate(&m).unwrap();
        m["layers"]["fetcher"]["services"][0]["operation"] = json!("secure.messages.send");
        assert!(validate(&m).is_err());

        // SEC-28: a sibling local module without `secure` cannot impersonate another module's `secure` flags.
        let mut sibling = json!({
            "layers": {
                "ui": {"role":"frontend","allow":["a.run","b.run"],"requires":{"modA":1,"modB":1}},
                "modA": {"role":"local","sha256":"a","interface":1,"secure":["read","send"]},
                "modB": {"role":"local","sha256":"b","interface":1,"secure":[],"services":[
                    {"source":"ui","action":"b.run","operation":"secure.messages.read","scope":"","purpose":"读取安全会话消息"}
                ]}
            },
            "actions": [
                {"layer":"modA","name":"a.run","risk":"low","permission":"compute","audience":["ui"]},
                {"layer":"modB","name":"b.run","risk":"low","permission":"compute","audience":["ui"]}
            ]
        });
        assert!(validate(&sibling).is_err());
        let cmd_b = json!({"name":"b.run","id":key()});
        assert!(offer(&sibling, "ui", "modB", &cmd_b, &json!({"name":"secure.messages.read","input":{}})).is_err());
        sibling["layers"]["modB"]["secure"] = json!(["read"]);
        assert!(validate(&sibling).is_ok());
    }
}
