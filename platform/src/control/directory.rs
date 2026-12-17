use super::*;
use std::collections::BTreeSet;

fn ids(d: &Value, key: &str) -> Res<Vec<Uuid>> {
    let all: Vec<Uuid> = serde_json::from_value(d[key].clone()).map_err(|_| BAD)?;
    if all.len() > 128
        || all.iter().any(Uuid::is_nil)
        || all.iter().collect::<BTreeSet<_>>().len() != all.len()
    {
        return Err(BAD);
    }
    Ok(all)
}
async fn register(t: &Transaction<'_>, scope: Option<Uuid>, kind: &str, items: &[Uuid]) -> Res<()> {
    t.execute("INSERT INTO sdk_subject(dream,kind,id,label) SELECT $1,$2,k,k::text FROM unnest($3::uuid[]) k
       ON CONFLICT DO NOTHING",&[&scope,&kind,&items]).await?;
    Ok(())
}
pub(super) async fn set(t: &Transaction<'_>, scope: Option<Uuid>, d: &Value) -> Res<Value> {
    if let Some(entry) = d.get("directory") {
        let key = id(entry, "id")?;
        let kind = text(entry, "kind")?;
        let label = text(entry, "label")?.trim();
        if key.is_nil()
            || !matches!(kind, "role" | "group")
            || label.is_empty()
            || label.chars().count() > 96
            || label.chars().any(char::is_control)
        {
            return Err(BAD);
        }
        let roles = ids(entry, "roles")?;
        if kind == "role" && !roles.is_empty() {
            return Err(BAD);
        }
        t.execute("INSERT INTO sdk_subject VALUES($1,$2,$3,$4) ON CONFLICT(dream,kind,id) DO UPDATE SET label=excluded.label",&[&scope,&kind,&key,&label]).await?;
        if kind == "group" {
            let count:i64=t.query_one("SELECT count(*) FROM sdk_subject WHERE dream IS NOT DISTINCT FROM $1 AND kind='role' AND id=ANY($2)",&[&scope,&roles]).await?.get(0);
            if count as usize != roles.len() {
                return Err(DENY);
            }
            t.execute(
                "DELETE FROM sdk_group_role WHERE dream IS NOT DISTINCT FROM $1 AND group_id=$2",
                &[&scope, &key],
            )
            .await?;
            t.execute(
                "INSERT INTO sdk_group_role SELECT $1,$2,r FROM unnest($3::uuid[]) r",
                &[&scope, &key, &roles],
            )
            .await?;
        }
        return Ok(json!({"id":key,"kind":kind,"label":label,"roles":roles}));
    }
    let people = if d.get("people").is_some() {
        ids(d, "people")?
    } else {
        vec![id(d, "person")?]
    };
    if people.is_empty() {
        return Err(BAD);
    }
    for who in &people {
        person(t, scope, *who).await?;
    }
    let roles = ids(d, "roles")?;
    let groups = ids(d, "groups")?;
    register(t, scope, "role", &roles).await?;
    register(t, scope, "group", &groups).await?;
    t.execute(
        "INSERT INTO sdk_membership SELECT $1,x,$3,$4 FROM unnest($2::uuid[]) x
        ON CONFLICT(dream,person) DO UPDATE SET roles=excluded.roles,groups=excluded.groups",
        &[&scope, &people, &roles, &groups],
    )
    .await?;
    Ok(json!({"people":people,"roles":roles,"groups":groups}))
}
pub(super) async fn read(t: &Transaction<'_>, scope: Option<Uuid>, result: &mut Value) -> Res<()> {
    result["directory"]=list(t.query("SELECT jsonb_build_object('id',s.id,'label',s.label,'kind',s.kind,'roles',
         ARRAY(SELECT r.role_id FROM sdk_group_role r WHERE r.dream IS NOT DISTINCT FROM s.dream AND r.group_id=s.id AND s.kind='group' ORDER BY r.role_id))
         FROM sdk_subject s WHERE s.dream IS NOT DISTINCT FROM $1 ORDER BY s.kind,s.label,s.id LIMIT 1000",&[&scope]).await?);
    if scope.is_none() {
        result["targets"] = list(
            t.query(
                "SELECT to_jsonb(r) FROM sdk_dream_rule r ORDER BY dream,cap LIMIT 2000",
                &[],
            )
            .await?,
        );
    }
    result["audit"]=list(t.query("SELECT jsonb_build_object('at',at,'action',action,'revision',detail->'revision','cap',detail->'cap','change',detail->'change')
        FROM event_log WHERE (detail->>'dream') IS NOT DISTINCT FROM $1::text
        AND action IN ('setSdkPolicy','setMembership','setQuota','trustReader','decideAccess','requestAccess')
        ORDER BY n DESC LIMIT 50",&[&scope.map(|id|id.to_string())]).await?);
    Ok(())
}
pub(super) async fn rules(
    t: &Transaction<'_>,
    scope: Option<Uuid>,
    source: &Value,
    save: bool,
) -> Res<Vec<Rule>> {
    let rules: Vec<Rule> = serde_json::from_value(source.clone()).map_err(|_| BAD)?;
    if rules.len() > 128 {
        return Err(BAD);
    }
    let mut roles = BTreeSet::new();
    let mut groups = BTreeSet::new();
    for rule in &rules {
        match rule.who {
            Subject::Person(who) => person(t, scope, who).await?,
            Subject::Role(who) if !who.is_nil() => {
                roles.insert(who);
            }
            Subject::Group(who) if !who.is_nil() => {
                groups.insert(who);
            }
            Subject::Everyone => (),
            _ => return Err(BAD),
        }
    }
    if save {
        register(t, scope, "role", &roles.into_iter().collect::<Vec<_>>()).await?;
        register(t, scope, "group", &groups.into_iter().collect::<Vec<_>>()).await?;
    }
    Ok(rules)
}
