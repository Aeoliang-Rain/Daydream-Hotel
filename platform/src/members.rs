//! Stable aliases are scoped to a dream. Only a successful launch creates an
//! app_member. A one-time introduction can reserve an alias, never a membership.
use super::*;
use serde::Deserialize;
use serde_json::Value;
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

const BAD: Fault = Fault(400, "INVALID_MEMBER_REQUEST");
const DENIED: Fault = Fault(403, "MEMBER_ACCESS_DENIED");
const MISSING: Fault = Fault(404, "MEMBER_UNAVAILABLE");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declaration {
    layer: String,
    directory: bool,
    select: bool,
}

fn declarations(m: &Value) -> Res<Vec<Declaration>> {
    let Some(v) = m.get("members") else {
        return Ok(vec![]);
    };
    let entries: Vec<Declaration> = serde_json::from_value(v.clone()).map_err(|_| BAD)?;
    let mut seen = std::collections::BTreeSet::new();
    if entries.len() > 10
        || entries.iter().any(|d| {
            (!d.directory && !d.select)
                || m["layers"][&d.layer]["role"] != "frontend"
                || !seen.insert(&d.layer)
        })
    {
        return Err(BAD);
    }
    Ok(entries)
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    declarations(m).map(drop)
}

async fn reserve(t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<Uuid> {
    if let Some(row) = t
        .query_opt(
            "SELECT member FROM member_card WHERE dream=$1 AND account=$2",
            &[&app, &uid],
        )
        .await?
    {
        return Ok(row.get(0));
    }
    let r=t.query_one(
        "INSERT INTO member_card(dream,account,member)
         VALUES ($1,$2,coalesce((SELECT member FROM app_member WHERE dream=$1 AND account=$2),gen_random_uuid()))
         ON CONFLICT (dream,account) DO UPDATE SET member=member_card.member RETURNING member",
        &[&app,&uid]).await?;
    Ok(r.get(0))
}

pub(crate) async fn join(t: &Transaction<'_>, uid: Uuid, app: Uuid, activate: bool) -> Res<()> {
    let member = reserve(t, uid, app).await?;
    t.execute("INSERT INTO app_member(dream,account,member) VALUES ($1,$2,$3) ON CONFLICT (dream,account) DO NOTHING",
        &[&app,&uid,&member]).await?;
    if !activate {
        return Ok(());
    }
    t.execute(
        "UPDATE member_card SET joined=true WHERE dream=$1 AND account=$2 AND NOT joined",
        &[&app, &uid],
    )
    .await?;
    Ok(())
}

pub(crate) async fn leave(t: &Transaction<'_>, uid: Uuid, app: Uuid) -> Res<()> {
    t.execute("UPDATE member_card SET joined=false,nickname=NULL,avatar=NULL,edition=NULL,revision=revision+1 WHERE dream=$1 AND account=$2",
        &[&app,&uid]).await?;
    t.execute(
        "DELETE FROM member_invite WHERE dream=$1 AND account=$2",
        &[&app, &uid],
    )
    .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Setting {
    Status,
    Share {
        revision: i64,
        nickname: bool,
        name: Option<String>,
        avatar: Option<String>,
        digest: String,
    },
    Withdraw,
    Issue,
    Cancel,
}

// Called only by the traveler shell. Intentionally separate from the SDK.
pub(crate) async fn settings(t: &Transaction<'_>, uid: Uuid, v: &Value) -> Res<Value> {
    let app = hotel::id(v, "dream")?;
    let op: Setting = serde_json::from_value(v["change"].clone()).map_err(|_| BAD)?;
    let active = t
        .query_opt(
            "SELECT d.current_digest,u.name FROM dream d JOIN traveler u ON u.id=$2
        WHERE d.id=$1 AND u.enabled FOR SHARE OF d,u",
            &[&app, &uid],
        )
        .await?
        .ok_or(MISSING)?;
    let current: Option<&str> = active.get(0);
    let mut code = None;
    match op {
        Setting::Status => (),
        Setting::Cancel => {
            t.execute(
                "DELETE FROM member_invite WHERE dream=$1 AND account=$2",
                &[&app, &uid],
            )
            .await?;
        }
        Setting::Withdraw => {
            t.execute("UPDATE member_card SET nickname=NULL,avatar=NULL,edition=NULL,revision=revision+1 WHERE dream=$1 AND account=$2",&[&app,&uid]).await?;
        }
        Setting::Share {
            revision,
            nickname,
            name,
            avatar,
            digest,
        } => {
            if nickname && name.as_deref() != Some(active.get::<_, &str>(1)) {
                return Err(Fault(409, "MEMBER_CHANGED"));
            }
            if current != Some(digest.as_str())
                || avatar
                    .as_deref()
                    .is_some_and(|key| !matches!(key, "whale" | "moon" | "train" | "star"))
                || (!nickname && avatar.is_none())
            {
                return Err(BAD);
            }
            control::allowed(t, uid, Some(app), "open").await?;
            control::allowed(t, uid, Some(app), "memberProfile").await?;
            let name = nickname.then_some(active.get::<_, &str>(1));
            if t.execute("UPDATE member_card SET nickname=$3,avatar=$4,edition=$5,revision=revision+1
                WHERE dream=$1 AND account=$2 AND joined AND revision=$6
                  AND EXISTS (SELECT FROM grants_v2 WHERE traveler_id=$2 AND dream_id=$1 AND cap='open')",
                &[&app,&uid,&name,&avatar,&digest,&revision]).await?!=1{return Err(Fault(409,"MEMBER_CHANGED"))}
        }
        Setting::Issue => {
            if current.is_none() {
                return Err(MISSING);
            }
            control::allowed(t, uid, Some(app), "open").await?;
            control::allowed(t, uid, Some(app), "memberSelect").await?;
            reserve(t, uid, app).await?;
            t.execute(
                "DELETE FROM member_invite WHERE account=$1 AND expires<=now()",
                &[&uid],
            )
            .await?;
            let token = secret();
            t.execute("INSERT INTO member_invite(dream,account,hash,expires,epoch,edition)
                SELECT $1,$2,$3,now()+interval '10 minutes',epoch,$4 FROM hotel_instance
                ON CONFLICT (dream,account) DO UPDATE SET hash=excluded.hash,expires=excluded.expires,epoch=excluded.epoch,edition=excluded.edition",
                &[&app,&uid,&digest(token.as_bytes()),&current]).await?;
            code = Some(token);
        }
    }
    let r=t.query_one("SELECT c.member,c.revision,c.joined AND g.cap IS NOT NULL,c.nickname,c.avatar,c.edition,
        EXISTS(SELECT FROM member_invite i WHERE i.dream=$1 AND i.account=$2 AND i.expires>now()
                AND i.epoch=(SELECT epoch FROM hotel_instance) AND i.edition=$3)
        FROM (SELECT 1) x LEFT JOIN member_card c ON c.dream=$1 AND c.account=$2
        LEFT JOIN grants_v2 g ON g.dream_id=$1 AND g.traveler_id=$2 AND g.cap='open'",&[&app,&uid,&current]).await?;
    let joined = r.get::<_, Option<bool>>(2) == Some(true);
    let shares = joined && current.is_some() && current == r.get::<_, Option<&str>>(5);
    Ok(
        json!({"member":r.get::<_,Option<Uuid>>(0),"revision":r.get::<_,Option<i64>>(1),
        "joined":joined,"digest":current,"name":active.get::<_,&str>(1),
        "nickname":shares && r.get::<_,Option<&str>>(3).is_some_and(|n|n==active.get::<_,&str>(1)),
        "avatar":if shares{r.get::<_,Option<&str>>(4)}else{None},
        "outstanding":r.get::<_,bool>(6),"code":code}),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Probe {
    source: String,
    op: String,
    after: Option<Uuid>,
    member: Option<Uuid>,
    code: Option<String>,
}

const PAGE:&str="SELECT m.member,m.account,c.nickname,c.avatar,u.name,c.edition
 FROM app_member m JOIN member_card c ON c.dream=m.dream AND c.account=m.account AND c.member=m.member AND c.joined
 JOIN traveler u ON m.account=u.id AND u.enabled
 JOIN grants_v2 g ON m.dream=g.dream_id AND m.account=g.traveler_id AND g.cap='open'
 WHERE m.dream=$1 AND ($2::uuid IS NULL OR m.member>$2) AND ($3::uuid IS NULL OR m.member=$3)
 ORDER BY m.member LIMIT 21 FOR SHARE OF c,u,g";

async fn card(t: &Transaction<'_>, app: Uuid, hash: &str, row: &Row, can_view: bool) -> Res<Value> {
    let mut output = json!({"member":row.get::<_,Uuid>(0)});
    if can_view
        && row.get::<_, Option<&str>>(5) == Some(hash)
        && control::allowed(t, row.get(1), Some(app), "memberProfile")
            .await
            .is_ok()
    {
        if let Some(n) = row.get::<_, Option<&str>>(2)
            && n == row.get::<_, &str>(4)
        {
            output["nickname"] = json!(n);
        }
        if let Some(a) = row.get::<_, Option<&str>>(3) {
            output["avatar"] = json!(a);
        }
    }
    Ok(output)
}

pub(crate) async fn check(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    hash: &str,
    m: &Value,
    v: &Value,
) -> Res<Value> {
    let p: Probe = serde_json::from_value(v.clone()).map_err(|_| BAD)?;
    if m["layers"][&p.source]["role"] != "frontend" {
        return Err(DENIED);
    }
    let own = t
        .query_opt(
            "SELECT member FROM member_card WHERE dream=$1 AND account=$2 AND joined FOR SHARE",
            &[&app, &uid],
        )
        .await?
        .ok_or(DENIED)?
        .get::<_, Uuid>(0);
    let can_view = control::allowed(t, uid, Some(app), "memberProfile")
        .await
        .is_ok();
    if p.op == "me" {
        let row = t
            .query_opt(PAGE, &[&app, &Option::<Uuid>::None, &own])
            .await?
            .ok_or(DENIED)?;
        return card(t, app, hash, &row, can_view).await;
    }
    let spec = declarations(m)?
        .into_iter()
        .find(|d| d.layer == p.source)
        .ok_or(DENIED)?;
    let cap = match p.op.as_str() {
        "list" if spec.directory => "memberDirectory",
        "picker" | "choose" if spec.select => "memberSelect",
        _ => return Err(DENIED),
    };
    control::allowed(t, uid, Some(app), cap).await?;
    if p.op == "choose" {
        if p.after.is_some() {
            return Err(BAD);
        }
        if let Some(code) = p.code {
            if p.member.is_some() || code.len() != 43 {
                return Err(BAD);
            }
            let r=t.query_opt("DELETE FROM member_invite i USING member_card c, traveler u
              WHERE i.dream=$1 AND i.hash=$2 AND i.account<>$3 AND i.edition=$4 AND i.expires>clock_timestamp()
              AND i.epoch=(SELECT epoch FROM hotel_instance) AND c.account=i.account AND c.dream=i.dream
              AND u.id=i.account AND u.enabled RETURNING c.member,i.account",
              &[&app,&digest(code.as_bytes()),&uid,&hash]).await?.ok_or(MISSING)?;
            control::allowed(t, r.get(1), Some(app), "memberSelect").await?;
            return Ok(json!({"member":r.get::<_,Uuid>(0)}));
        }
        let target = p.member.filter(|member| *member != own).ok_or(BAD)?;
        let row = t
            .query_opt(PAGE, &[&app, &Option::<Uuid>::None, &target])
            .await?
            .ok_or(MISSING)?;
        return card(t, app, hash, &row, can_view).await;
    }
    if p.member.is_some() || p.code.is_some() {
        return Err(BAD);
    }
    let rows = t
        .query(PAGE, &[&app, &p.after, &Option::<Uuid>::None])
        .await?;
    let next = (rows.len() > 20).then(|| rows[19].get::<_, Uuid>(0));
    let mut items = vec![];
    for row in rows.iter().take(20) {
        if p.op != "picker" || row.get::<_, Uuid>(0) != own {
            items.push(card(t, app, hash, row, can_view).await?);
        }
    }
    Ok(json!({"items":items,"next":next}))
}
