//! Business pages can prepare a proposal or stop work. Only the independent
//! native dialog can authorize an operation. Rebuild its summary after the
//! dialog before acting so a device, tool or account change invalidates it.
use super::*;

#[derive(PartialEq)]
pub(super) struct Review {
    session: u64,
    context: String,
    title: &'static str,
    details: String,
    key: String,
    #[cfg(test)]
    authorized: Option<bool>,
}

fn identity(c: &Connection, id: &str, title: &'static str) -> Outcome<Review> {
    let mut details = format!("酒店 {}\n旅者 {}\n", c.instance, account(c)?);
    let key = if !id.is_empty() {
        let tool = c.automation.tools.get(id).ok_or_else(stale)?;
        details.push_str(&format!("工具「{}」（名称由工具自报）\n配对编号 {id}\n", tool.label));
        tool.key.clone()
    } else {
        String::new()
    };
    Ok(Review {
        title, details, key,
        session: c.session_gen,
        context: c.binding.generation.clone(),
        #[cfg(test)]
        authorized: c.automation.test_confirmation.as_ref().map(|v| v.load(Ordering::Acquire)),
    })
}

fn describe(details: &mut String, scope: &Scope) -> Outcome<()> {
    let binding = &scope.binding;
    details.push_str(&format!(
        "梦境 {} · 版本 {}\n发布摘要 {}\n",
        text(binding,"dream")?, text(binding,"version")?, text(binding,"digest")?,
    ));
    for action in scope.actions.values() {
        let effect = match action["sideEffect"].as_str() {
            Some("write") => "写入",
            Some("device") => "设备操作",
            Some("none") => "读取或计算",
            _ => return Err(denied()),
        };
        details.push_str(&format!(
            "动作 {} · v{} · {effect}\n仅限参数 {}\n",
            text(action, "name")?, action["version"], action["boundInput"],
        ));
        if let Some(resource) = action["localState"].as_str() {
            details.push_str(&format!("使用当前账号的本机账本「{resource}」，与手动操作共用。\n"));
        }
    }
    for v in &scope.views {
        let label = match v.as_str() {
            "open" => "启动目标梦境",
            "read" => "读取梦境控件",
            "control" => "操作梦境控件",
            "visual" => "查看梦境画面",
            "point" => "点按梦境画面",
            microphone::KIND => "向前台梦境发起一次麦克风请求",
            _ => return Err(denied()),
        };
        details.push_str(&format!("界面能力 · {label}\n"));
    }
    if let Some(obj) = &scope.object {
        details.push_str(&format!("仅读取指定对象 {}\n",obj["selection"]));
    }
    Ok(())
}

pub(super) fn proposal(c: &Connection, d: &Value, scope: &Scope) -> Outcome<Review> {
    let id = uuid(d, "id")?;
    let mut review = identity(c, &id, "工具授权确认")?;
    if c.automation.tools.get(&id).is_none_or(|t| t.grant.is_some())
        || d.get("approved").is_some() || d.get("allow").is_some()
        || action_map(c, &scope.binding, &d["actions"])? != scope.actions
    {
        return Err(denied());
    }
    if let Some(obj) = &scope.object {
        let source = object::sources(c, &scope.binding);
        if source["session"] != obj["session"]
            || !source["resources"].as_array().is_some_and(|rows| rows.contains(&obj["resource"]))
            || d["object"] != obj["selection"]
        {
            return Err(stale());
        }
    }
    let period = match text(d, "duration")? {
        "once" => "仅一次请求，十分钟内".to_owned(),
        "timed" => format!("限时 {} 秒", d["seconds"].as_u64().filter(|s| (1..=86400).contains(s)).ok_or_else(bad)?),
        "session" => "仅当前登录".to_owned(),
        "persistent" => "长期授权，最长一年。重新打开客户端仍可能有效".to_owned(),
        _ => return Err(bad()),
    };
    let rate = d["perMinute"].as_u64().filter(|n| (1..=60).contains(n)).ok_or_else(bad)?;
    review.details.push_str(&format!("期限 · {period}\n频率 · 每分钟最多 {rate} 次\n"));
    describe(&mut review.details, scope)?;
    review.details.push_str("请核对配对编号。工具将收到所选操作的输出，不能代答受保护的确认窗口。");
    Ok(review)
}

pub(super) fn change(c: &Connection, d: &Value) -> Outcome<Option<Review>> {
    let title = match text(d,"op")? {
        "revoke" => "撤销工具授权",
        "resume" => "恢复工具授权",
        "resumeViews" => "恢复工具界面操作",
        "changeObject" => "撤销原对象并重新选择",
        // Stop and pause are immediate safety controls, never authority.
        _ => return Ok(None),
    };
    if d["op"] == "resumeViews" {
        let mut review = identity(c, "", title)?;
        for (id,tool) in &c.automation.tools {
            if let Some(g) = &tool.grant && !g.paused && !g.scope.views.is_empty() {
                review.details.push_str(&format!("工具 {} · 配对编号 {id}\n", tool.label));
                describe(&mut review.details, &g.scope)?;
            }
        }
        return Ok(Some(review));
    }
    let id = uuid(d,"id")?;
    let mut review = identity(c, &id, title)?;
    if let Some(grant) = &c.automation.tools.get(&id).ok_or_else(stale)?.grant {
        describe(&mut review.details, &grant.scope)?;
        review.details.push_str(&format!("每分钟最多 {} 次。\n",grant.frequency));
    }
    Ok(Some(review))
}

impl Review {
    pub(super) async fn confirm(&self) -> Outcome<()> {
        #[cfg(test)]
        let accepted = self.authorized.unwrap_or(false);
        #[cfg(not(test))]
        let accepted = choices::confirm_action(self.title, &self.details).await;
        if !accepted {
            return Err(fail(StatusCode::FORBIDDEN, "PERSONAL_CONFIRMATION_CANCELLED"));
        }
        Ok(())
    }
}
