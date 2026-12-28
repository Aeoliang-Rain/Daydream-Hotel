//! Rights tickets carry a short user-supplied description. Neither user detail nor
//! the response is copied to the general audit log. Closing an account is not a
//! certificate of deletion of third-party data or of all retained backups.
use super::*;
const CONFLICT: Fault = Fault(409, "RIGHTS_REVIEW_REQUIRED");

const CLOSE_STATEMENTS: &[&str] = &[
    // Revoke both directions of sharing. Membership aliases referenced by
    // audit/charge receipts are not reissued or treated as active profiles.
    "DELETE FROM member_card WHERE account=$1",
    "DELETE FROM recovery_delegate WHERE actor=$1",
    "DELETE FROM managed_receipt WHERE actor=$1",
    "DELETE FROM net_endpoint WHERE layer='traveler' AND actor=$1",
    "UPDATE connector_key SET sealed=NULL WHERE payer='traveler' AND account=$1 AND sealed IS NOT NULL",
    "DELETE FROM sdk_membership WHERE person=$1 OR person IN (SELECT member FROM app_member WHERE account=$1)",
    "UPDATE managed_item SET grant_version=grant_version+1,readers='{}',writers='{}' WHERE owner=$1",
    "UPDATE managed_item i SET grant_version=i.grant_version+1,readers=array_remove(i.readers,m.member),writers=array_remove(i.writers,m.member)
       FROM app_member m WHERE m.account=$1 AND m.dream=i.dream AND m.member=ANY(i.readers)",
    "UPDATE managed_file_permission p SET revision=p.revision+1,independent='{}',ceiling='{}',linked=NULL
       FROM attachment a WHERE p.file_id=a.id AND a.traveler_id=$1",
    "UPDATE managed_file_permission p SET revision=p.revision+1,independent=array_remove(p.independent,m.member),ceiling=array_remove(p.ceiling,m.member)
       FROM attachment a JOIN app_member m ON m.dream=a.dream_id WHERE p.file_id=a.id AND m.account=$1
        AND (m.member=ANY(p.independent) OR m.member=ANY(p.ceiling))",
    "DELETE FROM encrypted_release r USING encrypted_edition e WHERE r.version=e.version
       AND (e.owner=$1 OR r.recipient IN (SELECT id FROM device_identity WHERE traveler_id=$1))",
    "DELETE FROM encrypted_recipient WHERE actor=$1 OR owner=$1",
    "DELETE FROM secure_consent WHERE device IN (SELECT id FROM device_identity WHERE traveler_id=$1)",
    "DELETE FROM secure_prekey WHERE device IN (SELECT id FROM device_identity WHERE traveler_id=$1)",
    "DELETE FROM secure_envelope e USING device_identity d WHERE d.traveler_id=$1 AND (d.id=e.sender OR d.id=e.recipient)",
    "UPDATE secure_message m SET retracted=true FROM device_identity d WHERE d.id=m.sender AND d.traveler_id=$1 AND NOT m.retracted",
    "UPDATE secure_room SET revision=revision+1,edits=edits+1 WHERE id IN(SELECT room FROM secure_member WHERE account=$1 AND admitted)",
    "UPDATE secure_member SET admitted=false WHERE account=$1 AND admitted",
    // Append deletion markers, never rewrite a checkpoint or destroy objects
    // that may have another owner. Existing triggers close links and indices.
    "WITH heads AS MATERIALIZED (
      SELECT DISTINCT ON (dream_id,k) dream_id,k,digest FROM journal WHERE traveler_id=$1 AND k NOT LIKE '@content/%'
        ORDER BY dream_id,k,change_id DESC
    ) INSERT INTO journal(traveler_id,dream_id,k,request_id)
      SELECT $1,dream_id,k,gen_random_uuid() FROM heads WHERE digest IS NOT NULL",
    "DELETE FROM device_challenge WHERE traveler_id=$1",
    "DELETE FROM device_recovery WHERE traveler_id=$1",
    "UPDATE device_identity SET state='revoked',changed=now() WHERE traveler_id=$1 AND state<>'revoked'",
    "UPDATE sync_object_key SET revoked_at=clock_timestamp() WHERE actor=$1 AND revoked_at IS NULL",
    "DELETE FROM cloud_preference WHERE actor=$1",
    "DELETE FROM push_binding WHERE actor=$1",
    "DELETE FROM review WHERE traveler_id=$1",
    "UPDATE traveler SET enabled=false,creator=false,revision=revision+1,name='已注销旅者',favorites='{}' WHERE id=$1",
];

async fn close(t: &Transaction<'_>, account: Uuid) -> Res<()> {
    // A creator must transfer operational ownership before requesting closure.
    if t.query_opt("SELECT 1 FROM traveler WHERE id=$1 AND enabled AND NOT operator AND NOT EXISTS(SELECT 1 FROM dream WHERE owner_id=$1) FOR UPDATE",&[&account]).await?.is_none(){return Err(CONFLICT)}
    cancel(t, account, None).await?;
    for &sql in CLOSE_STATEMENTS {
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
 'preserve',(SELECT jsonb_build_object('categories',array_agg(category ORDER BY category),'basis',min(basis),
    'until',extract(epoch FROM max(expires))::bigint,'active',max(expires)>now())
    FROM legal_preservation WHERE request=c.id AND account=c.account HAVING count(*)>0),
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
async fn preserve(
    t: &Transaction<'_>,
    uid: Uuid,
    account: Uuid,
    request: Uuid,
    input: &Value,
) -> Res<()> {
    if input.is_null() {
        return Ok(());
    }
    let basis = text(input, "basis")?;
    let until = input["until"]
        .as_i64()
        .filter(|&v| v % 86400 == 0 && v > now() as i64 && v <= 253402214400)
        .ok_or(INVALID)?;
    let groups = input["categories"]
        .as_array()
        .filter(|g| !g.is_empty() && g.len() <= 3)
        .ok_or(INVALID)?;
    if basis.chars().count() > 600 || basis.trim().is_empty() {
        return Err(INVALID);
    }
    let mut seen = std::collections::BTreeSet::new();
    for value in groups {
        let kind = value
            .as_str()
            .filter(|v| matches!(*v, "records" | "files" | "profiles"))
            .ok_or(INVALID)?;
        if !seen.insert(kind) {
            return Err(INVALID);
        }
        t.execute(
            "INSERT INTO legal_preservation(account,request,reviewer,category,basis,expires)
         VALUES($1,$2,$3,$4,$5,to_timestamp($6::bigint::double precision))",
            &[&account, &request, &uid, &kind, &basis, &until],
        )
        .await?;
    }
    Ok(())
}
pub(crate) async fn handle(
    t: &Transaction<'_>,
    uid: Uuid,
    operator: bool,
    data: &Value,
    auth: Option<u64>,
    limited_account: &mut Option<Uuid>,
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
                        // Close and preservation share the boundary lock used by
                        // capture, compaction, file retirement and business recovery.
                        t.execute("SELECT pg_advisory_xact_lock(208001)", &[])
                            .await?;
                        preserve(t, uid, account, request, &data["preserve"]).await?;
                        close(t, account).await?
                    } else {
                        cancel(t, account, None).await?;
                    }
                    t.execute(
                        "INSERT INTO legal_restriction(account,request,kind) VALUES($1,$2,$3)",
                        &[&account, &request, &kind],
                    )
                    .await?;
                    *limited_account = Some(account);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_closure_revokes_sync_object_keys_and_devices() {
        assert!(CLOSE_STATEMENTS.iter().any(|sql| {
            sql.contains("UPDATE sync_object_key")
                && sql.contains("SET revoked_at=clock_timestamp()")
                && sql.contains("actor=$1")
                && sql.contains("revoked_at IS NULL")
        }));
        assert!(CLOSE_STATEMENTS.iter().any(|sql| {
            sql.contains("UPDATE device_identity") && sql.contains("state='revoked'")
        }));
        assert!(CLOSE_STATEMENTS.iter().all(|sql| sql.contains("$1")));
    }
}
