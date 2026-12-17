use super::*;

fn valid_mode(mode: &str) -> Res<()> {
    if !matches!(mode, "open" | "specified" | "disabled" | "approval") {
        return Err(BAD);
    }
    Ok(())
}
pub(super) async fn update(
    t: &Transaction<'_>,
    uid: Uuid,
    scope: Option<Uuid>,
    d: &Value,
) -> Res<Value> {
    let cap = text(d, "cap")?;
    let caps = match d.get("caps") {
        None => vec![cap],
        Some(v) => v
            .as_array()
            .ok_or(BAD)?
            .iter()
            .map(|op| op.as_str().ok_or(BAD))
            .collect::<Res<Vec<_>>>()?,
    };
    if !caps.contains(&cap)
        || caps.len() > OPS.len()
        || caps.iter().collect::<std::collections::BTreeSet<_>>().len() != caps.len()
    {
        return Err(BAD);
    }
    let targeted = if d.get("forDream").is_some() {
        if scope.is_some() {
            return Err(DENY);
        }
        let app = id(d, "forDream")?;
        target(t, "open", app).await?;
        Some(app)
    } else {
        None
    };
    let mode = if scope.is_none() && targeted.is_none() {
        text(d, "mode")?
    } else {
        "open"
    };
    valid_mode(mode)?;
    let rules = serde_json::to_value(directory::rules(t, scope, &d["rules"], true).await?)
        .map_err(|_| BAD)?;
    for op in &caps {
        if !OPS.contains(op) || ((scope.is_some() || targeted.is_some()) && !DREAM.contains(op)) {
            return Err(DENY);
        }
        if let Some(app) = targeted {
            if rules == json!([]) {
                t.execute(
                    "DELETE FROM sdk_dream_rule WHERE dream=$1 AND cap=$2",
                    &[&app, op],
                )
                .await?;
            } else {
                t.execute("INSERT INTO sdk_dream_rule VALUES($1,$2,$3) ON CONFLICT(dream,cap) DO UPDATE SET rules=excluded.rules",&[&app,op,&rules]).await?;
            }
            continue;
        }
        if scope.is_none() {
            let old = t
                .query_opt(
                    "SELECT mode FROM sdk_policy WHERE dream IS NULL AND cap=$1",
                    &[op],
                )
                .await?;
            if old.as_ref().map_or("open", |r| r.get::<_, &str>(0)) != mode {
                if *op == "e2eeRead" {
                    t.execute("DELETE FROM secure_reader", &[]).await?;
                }
                t.execute("UPDATE sdk_access SET status='revoked',changed=now(),actor=$2 WHERE cap=$1 AND status IN ('approved','pending','specified')",&[op,&uid]).await?;
            }
        }
        t.execute("INSERT INTO sdk_policy VALUES($1,$2,$3,$4) ON CONFLICT(dream,cap) DO UPDATE SET mode=excluded.mode,rules=excluded.rules",&[&scope,op,&mode,&rules]).await?;
    }
    Ok(json!({"caps":caps,"mode":mode,"rules":rules,"forDream":targeted}))
}
struct Draft {
    scope: Option<Uuid>,
    targeted: bool,
    mode: String,
    rules: Vec<Rule>,
}
struct Verdict {
    denied: Option<&'static str>,
    detail: Value,
}

async fn evaluate(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Option<Uuid>,
    op: &str,
    draft: Option<&Draft>,
    explain: bool,
) -> Res<Verdict> {
    if !OPS.contains(&op) || app.is_some() != DREAM.contains(&op) {
        return Err(DENY);
    }
    let who = app.unwrap_or(uid);
    let rows=t.query(
    "WITH layers AS (SELECT NULL::uuid AS dream UNION ALL SELECT $4::uuid WHERE $4 IS NOT NULL)
     SELECT l.dream,coalesce(p.mode,'open'),coalesce(p.rules,'[]'::jsonb),
        ARRAY(SELECT DISTINCT role_id FROM sdk_group_role g
          WHERE g.dream IS NOT DISTINCT FROM l.dream AND g.group_id=ANY(m.groups)) || coalesce(m.roles,'{}'::uuid[]),
        coalesce(m.groups,'{}'::uuid[]),a.status,am.member,coalesce(h.rules,'[]'::jsonb)
     FROM layers l LEFT JOIN sdk_policy p ON p.dream IS NOT DISTINCT FROM l.dream AND p.cap=$3
     LEFT JOIN app_member am ON am.dream=l.dream AND am.account=$1
     LEFT JOIN sdk_membership m ON m.dream IS NOT DISTINCT FROM l.dream AND m.person=CASE WHEN l.dream IS NULL THEN $1 ELSE am.member END
     LEFT JOIN sdk_access a ON a.target=$2 AND a.cap=$3
     LEFT JOIN sdk_dream_rule h ON h.dream=$4 AND h.cap=$3 AND l.dream IS NULL
     ORDER BY l.dream NULLS FIRST",
     &[&uid,&who,&op,&app]).await?;
    let mut details = json!({});
    let mut denied = None;
    for r in rows {
        let scope: Option<Uuid> = r.get(0);
        let original: &str = r.get(1);
        let mut mode = original;
        let mut rules: Vec<Rule> = serde_json::from_value(r.get(2)).map_err(|_| DENY)?;
        let mut targeted: Vec<Rule> = serde_json::from_value(r.get(7)).map_err(|_| DENY)?;
        if let Some(next) = draft.filter(|d| d.scope == scope) {
            if next.targeted {
                targeted = next.rules.clone()
            } else {
                rules = next.rules.clone();
                mode = &next.mode;
            }
        }
        if scope.is_none() {
            let status = if mode == original {
                r.get::<_, Option<&str>>(5)
            } else {
                None
            };
            denied = match (mode, status) {
                ("open", _) | ("approval", Some("approved")) | ("specified", Some("specified")) => {
                    None
                }
                ("approval", _) => Some("APPROVAL_REQUIRED"),
                _ => Some("CAPABILITY_DISABLED"),
            };
            if explain {
                details["mode"] = json!(mode);
                details["admission"] = json!(denied.is_none());
            }
        }
        rules.extend(targeted);
        let id = if scope.is_some() {
            r.get::<_, Option<Uuid>>(6).unwrap_or(Uuid::nil())
        } else {
            uid
        };
        let roles: Vec<Uuid> = r.get(3);
        let groups: Vec<Uuid> = r.get(4);
        let user = Principal {
            id,
            roles: &roles,
            groups: &groups,
        };
        let accepted = if explain {
            let result = user.explain(&rules, true);
            details[if scope.is_some() {
                "application"
            } else {
                "instance"
            }] = json!(&result);
            result.allowed
        } else {
            user.allows(&rules, true)
        };
        if !accepted && denied.is_none() {
            denied = Some("POLICY_DENIED");
        }
    }
    Ok(Verdict {
        denied,
        detail: details,
    })
}
pub(super) async fn check(t: &Transaction<'_>, uid: Uuid, app: Option<Uuid>, op: &str) -> Res<()> {
    let result = evaluate(t, uid, app, op, None, false).await?;
    if let Some(reason) = result.denied {
        return Err(Fault(403, reason));
    }
    Ok(())
}

pub(super) async fn preview(t: &Transaction<'_>, scope: Option<Uuid>, d: &Value) -> Res<Value> {
    let target_user = id(d, "person")?;
    let cap = text(d, "cap")?;
    let (uid, app) = if let Some(app) = scope {
        let uid = t
            .query_opt(
                "SELECT account FROM app_member WHERE dream=$1 AND member=$2",
                &[&app, &target_user],
            )
            .await?
            .ok_or(DENY)?
            .get(0);
        (uid, Some(app))
    } else {
        person(t, None, target_user).await?;
        let app = if DREAM.contains(&cap) {
            let app = id(d, "target")?;
            target(t, "open", app).await?;
            Some(app)
        } else {
            None
        };
        (target_user, app)
    };
    let describe = |verdict: Verdict| {
        // Scope administrators cannot see the other layer's directory.
        let details = verdict.detail;
        let (here, other) = if scope.is_some() {
            ("application", "instance")
        } else {
            ("instance", "application")
        };
        json!({"allowed":verdict.denied.is_none(),"reason":verdict.denied,"admission":details["admission"],
         "mode":details["mode"],"layer":details[here],"otherAllowed":details[other]["allowed"]})
    };
    let current = describe(evaluate(t, uid, app, cap, None, true).await?);
    let mut result = json!({"current":current});
    if let Some(proposed) = d.get("draft") {
        let targeted = proposed["targeted"] == true;
        if targeted && (app.is_none() || scope.is_some()) {
            return Err(DENY);
        }
        let mode = if targeted || scope.is_some() {
            "open"
        } else {
            text(proposed, "mode")?
        };
        valid_mode(mode)?;
        let draft = Draft {
            scope,
            targeted,
            mode: mode.to_owned(),
            rules: directory::rules(t, scope, &proposed["rules"], false).await?,
        };
        result["proposed"] = describe(evaluate(t, uid, app, cap, Some(&draft), true).await?);
    }
    Ok(result)
}
