//! Rights tickets carry a short user-supplied description. Neither user detail nor
//! the response is copied to the general audit log. Closing an account is not a
//! certificate of deletion of third-party data or of all retained backups.
use super::*;
const CONFLICT: Fault = Fault(409, "RIGHTS_REVIEW_REQUIRED");

async fn close(t: &Transaction<'_>, account: Uuid) -> Res<()> {
    // A creator must transfer operational ownership before requesting closure.
    if t.query_opt("SELECT 1 FROM traveler WHERE id=$1 AND enabled AND NOT operator AND NOT EXISTS(SELECT 1 FROM dream WHERE owner_id=$1) FOR UPDATE",&[&account]).await?.is_none(){return Err(CONFLICT)}
    cancel(t, account, None).await?;
    for sql in [
        "DELETE FROM member_card WHERE account=$1",
        "DELETE FROM device_challenge WHERE traveler_id=$1",
        "DELETE FROM device_recovery WHERE traveler_id=$1",
        "UPDATE device_identity SET state='revoked',changed=now() WHERE traveler_id=$1 AND state<>'revoked'",
        "DELETE FROM cloud_preference WHERE actor=$1",
        "DELETE FROM push_binding WHERE actor=$1",
        "DELETE FROM review WHERE traveler_id=$1",
        "UPDATE traveler SET enabled=false,creator=false,revision=revision+1,name='已注销旅者',favorites='{}' WHERE id=$1",
    ] {
        t.execute(sql, &[&account]).await?;
    }
    // Covers older checkpoint selections, including erased values that might otherwise
    // be selected during a restore. Never select the creator's published content.
    t.execute("INSERT INTO erase_barrier SELECT traveler_id,dream_id,k,max(change_id) FROM journal WHERE traveler_id=$1 AND k NOT LIKE '@content/%' GROUP BY traveler_id,dream_id,k
 ON CONFLICT(traveler_id,dream_id,k) DO UPDATE SET through_id=greatest(erase_barrier.through_id,excluded.through_id)",&[&account]).await?;
    Ok(())
}
fn recent(auth: Option<u64>) -> Res<()> {
    if !auth.is_some_and(|at| at <= now() + 5 && now().saturating_sub(at) <= 300) {
        return Err(Fault(403, "REAUTH_REQUIRED"));
    }
    Ok(())
}
async fn extract(t: &Transaction<'_>, uid: Uuid) -> Res<Value> {
    let value:Value=t.query_one("SELECT jsonb_build_object('id',id,'name',name,'favorites',favorites,
 'members',coalesce((SELECT jsonb_agg(jsonb_build_object('dream',dream,'member',member,'nickname',nickname,'avatar',avatar,'joined',joined) ORDER BY dream) FROM member_card WHERE account=$1),'[]'),
 'decisions',coalesce((SELECT jsonb_agg(jsonb_build_object('scope',i.scope,'revision',i.revision,'issue',e.issue,'purpose',e.purpose,'action',e.action,'at',e.recorded) ORDER BY e.sequence)
 FROM legal_event e JOIN legal_issue i ON e.issue=i.digest WHERE e.account=$1),'[]')) FROM traveler WHERE id=$1",&[&uid]).await?.get(0);
    if value.to_string().len() > 800000 {
        return Err(Fault(413, "RIGHTS_EXPORT_TOO_LARGE"));
    }
    Ok(value)
}
async fn queue(t: &Transaction<'_>, uid: Uuid, admin: bool) -> Res<Value> {
    Ok(list(t.query("SELECT jsonb_build_object('id',c.id,'kind',c.kind,'status',c.status,'reason',c.reason,
 'revision',c.revision,'requested',c.requested,'due',c.due,'late',c.due<clock_timestamp(),'updated',c.updated,
 'response',c.response,'mine',account=$1,'previousReviewer',coalesce(c.reviewer=$1,false),
 'account',CASE WHEN $2 THEN c.account ELSE NULL END)
 FROM legal_case c WHERE $2 OR account=$1 ORDER BY c.updated DESC,c.id LIMIT 100",&[&uid,&admin]).await?))
}
fn text<'a>(v: &'a Value, key: &str) -> Res<&'a str> {
    field(v, key, 1200).and_then(|s| {
        if s.chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r'))
        {
            Err(INVALID)
        } else {
            Ok(s)
        }
    })
}
pub(crate) async fn handle(
    t: &Transaction<'_>,
    uid: Uuid,
    operator: bool,
    data: &Value,
    auth: Option<u64>,
) -> Res<Value> {
    let op = field(data, "op", 32)?;
    if op == "list" {
        return queue(t, uid, false).await;
    }
    if op == "queue" {
        if !operator {
            return Err(DENIED);
        }
        return queue(t, uid, true).await;
    }
    if op == "export" {
        recent(auth)?;
        return extract(t, uid).await;
    }
    let id = if op == "request" {
        let kind = field(data, "kind", 24)?;
        if !matches!(
            kind,
            "access" | "correct" | "erase" | "restrict" | "object" | "close" | "complaint"
        ) {
            return Err(INVALID);
        }
        if matches!(kind, "close" | "restrict") {
            recent(auth)?;
            if data["confirm"] != kind {
                return Err(CONFLICT);
            }
        }
        let details = text(data, "reason")?;
        if t.query_one("SELECT count(*)>=10 FROM legal_case WHERE account=$1 AND requested>now()-interval '1 day'",&[&uid]).await?.get::<_,bool>(0){return Err(Fault(429,"RIGHTS_LIMIT"))}
        t.query_one("INSERT INTO legal_case(account,kind,reason,due) VALUES($1,$2,$3,now()+interval '7 days') RETURNING id",&[&uid,&kind,&details]).await?.get::<_,Uuid>(0)
    } else {
        let request = id(data, "id")?;
        let row=t.query_opt("SELECT account,kind,status,revision,reviewer FROM legal_case WHERE id=$1 AND ($2 OR account=$3) FOR UPDATE",&[&request,&operator,&uid]).await?.ok_or(DENIED)?;
        let account: Uuid = row.get(0);
        let kind: String = row.get(1);
        let stage: String = row.get(2);
        let reviewed: Option<Uuid> = row.get(4);
        if data["revision"] != row.get::<_, i64>(3) {
            return Err(CONFLICT);
        }
        let owner = uid == account;
        let review = operator && !owner;
        let next = match (op, stage.as_str()) {
            ("cancel", "new" | "verified" | "appeal") if owner => "cancelled",
            ("appeal", "refused" | "resolved") if owner => "appeal",
            ("verify", "new") if review => "verified",
            ("verify", "appeal") if review && reviewed != Some(uid) => "verified",
            ("refuse", "verified") if review && reviewed == Some(uid) => "refused",
            ("complete", "verified") if review && reviewed == Some(uid) => {
                if matches!(kind.as_str(), "close" | "restrict") {
                    recent(auth)?;
                    if data["confirm"] != kind {
                        return Err(CONFLICT);
                    }
                    // Other calls lock their own account before the policy lock.
                    // Never wait for that account while holding the exclusive policy lock.
                    if t.query_opt(
                        "SELECT id FROM traveler WHERE id=$1 AND enabled FOR UPDATE SKIP LOCKED",
                        &[&account],
                    )
                    .await?
                    .is_none()
                    {
                        return Err(CONFLICT);
                    }
                    if kind == "close" {
                        close(t, account).await?
                    } else {
                        cancel(t, account, None).await?;
                    }
                    t.execute(
                        "INSERT INTO legal_restriction(account,request,kind) VALUES($1,$2,$3)",
                        &[&account, &request, &kind],
                    )
                    .await?;
                    "limited"
                } else {
                    "resolved"
                }
            }
            _ => return Err(DENIED),
        };
        let response = if review {
            Some(text(data, "response")?)
        } else {
            None
        };
        let reviewer = if review { Some(uid) } else { reviewed };
        t.execute("UPDATE legal_case SET revision=revision+1,updated=now(),status=$2,reviewer=$3,response=coalesce($4,response),
 due=CASE WHEN $2='appeal' THEN now()+interval '7 days' ELSE due END WHERE id=$1",&[&request,&next,&reviewer,&response]).await?;
        request
    };
    let audit = json!({"id":id,"operation":op});
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'legalCase',$2)",
        &[&uid, &audit],
    )
    .await?;
    Ok(audit)
}
