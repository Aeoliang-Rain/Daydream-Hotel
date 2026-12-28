use super::*;
use deadpool_postgres::Pool;
use std::{sync::Arc, time::Duration};
struct Gateway {
    url: reqwest::Url,
    bearer: String,
}
pub(crate) struct Adapters {
    http: reqwest::Client,
    system: Option<Gateway>,
    hosted: Option<Gateway>,
}
fn gateway(kind: &str) -> Option<Gateway> {
    let url = env::var(format!("PUSH_{kind}_URL")).ok();
    let token = env::var(format!("PUSH_{kind}_KEY")).ok();
    if url.is_none() && token.is_none() {
        return None;
    }
    let url = reqwest::Url::parse(&url.unwrap_or_default()).expect("invalid push adapter URL");
    let bearer = token.unwrap_or_default();
    assert!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none()
            && bearer.len() >= 32
            && bearer.bytes().all(|b| b.is_ascii_graphic()),
        "invalid push adapter"
    );
    Some(Gateway { url, bearer })
}
impl Adapters {
    pub(crate) fn configure() -> Self {
        let mut http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4));
        if let Some(file) = env::var_os("PUSH_ADAPTER_CA") {
            let pem = std::fs::read(file).expect("read private push gateway certificate");
            let cert =
                reqwest::Certificate::from_pem(&pem).expect("private push gateway certificate");
            http = http.add_root_certificate(cert);
        }
        Self {
            system: gateway("SYSTEM"),
            hosted: gateway("HOSTED"),
            http: http.build().expect("push adapter"),
        }
    }
    fn route(&self, c: &str) -> Option<&Gateway> {
        match c {
            "system" => self.system.as_ref(),
            "selfHosted" => self.hosted.as_ref(),
            _ => None,
        }
    }
    pub(crate) async fn configure_channel(&self, t: &Transaction<'_>, d: &Value) -> Res<Value> {
        let channel = channel(d)?;
        let enabled = d["enabled"].as_bool().ok_or(BAD)?;
        if enabled && channel != "hotel" && self.route(channel).is_none() {
            return Err(Fault(409, "ADAPTER_DISABLED"));
        }
        t.execute(
            "UPDATE push_channel SET enabled=$1 WHERE channel=$2",
            &[&enabled, &channel],
        )
        .await?;
        if !enabled {
            t.execute("DELETE FROM push_binding WHERE channel=$1", &[&channel])
                .await?;
        }
        Ok(json!({"saved":true}))
    }
    pub(crate) async fn binding(
        &self,
        t: &Transaction<'_>,
        uid: Uuid,
        envelope: &Value,
    ) -> Res<Value> {
        let d = &envelope["data"];
        let visit = id(envelope, "pushSession")?;
        match d["op"].as_str() {
            Some("list") => {
                let mut choices = vec![];
                for r in t
                    .query(
                        "SELECT channel,enabled FROM push_channel ORDER BY channel",
                        &[],
                    )
                    .await?
                {
                    let channel: &str = r.get(0);
                    choices.push(json!({"channel":channel,"configured":channel=="hotel"||self.route(channel).is_some(),"enabled":r.get::<_,bool>(1)}))
                }
                let selected=t.query_opt("SELECT channel FROM push_binding WHERE actor=$1 AND visit=$2 AND expires>clock_timestamp()",&[&uid,&visit]).await?.map(|r|r.get::<_,String>(0));
                Ok(json!({"channels":choices,"selected":selected}))
            }
            Some("forget") => {
                t.execute(
                    "DELETE FROM push_binding WHERE actor=$1 AND visit=$2",
                    &[&uid, &visit],
                )
                .await?;
                Ok(json!({"forgotten":true}))
            }
            Some("bind") => {
                let c = channel(d)?;
                if c != "hotel" && self.route(c).is_none() {
                    return Err(DENY);
                }
                let route = if c == "hotel" {
                    ""
                } else {
                    d["registration"]
                        .as_str()
                        .filter(|s| {
                            (32..=512).contains(&s.len())
                                && s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                        })
                        .ok_or(BAD)?
                };
                let expiry = envelope["visitExpires"]
                    .as_i64()
                    .filter(|x| *x > now() as i64)
                    .ok_or(DENY)?;
                if t.query_opt(
                    "SELECT 1 FROM push_channel WHERE channel=$1 AND enabled FOR SHARE",
                    &[&c],
                )
                .await?
                .is_none()
                {
                    return Err(DENY);
                }
                t.execute(
                    "DELETE FROM push_binding WHERE actor=$1 AND expires<=now()",
                    &[&uid],
                )
                .await?;
                if t.query_one(
                    "SELECT count(*) FROM push_binding WHERE actor=$1 AND visit<>$2",
                    &[&uid, &visit],
                )
                .await?
                .get::<_, i64>(0)
                    >= 32
                {
                    return Err(Fault(429, "DEVICE_LIMIT"));
                }
                t.execute("INSERT INTO push_binding(actor,visit,channel,route,expires) VALUES($1,$2,$3,$4,least(to_timestamp($5::bigint),now()+interval '30 days')) ON CONFLICT(actor,visit) DO UPDATE SET channel=$3,route=$4,renewed=clock_timestamp(),expires=excluded.expires",&[&uid,&visit,&c,&route,&expiry]).await.map_err(|_|STALE)?;
                Ok(json!({"channel":c}))
            }
            _ => Err(BAD),
        }
    }
}
fn channel(d: &Value) -> Res<&str> {
    d["channel"]
        .as_str()
        .filter(|c| CHANNELS.contains(c))
        .ok_or(BAD)
}
pub(crate) fn start(pool: Pool, adapters: Arc<Adapters>) {
    if adapters.hosted.is_none() && adapters.system.is_none() {
        return;
    }
    tokio::spawn(async move {
        let mut after = None;
        loop {
            if sweep(&pool, &adapters, &mut after).await.is_err() {
                eprintln!("push reconciliation unavailable")
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}
async fn sweep(pool: &Pool, a: &Adapters, after: &mut Option<(Uuid, Uuid)>) -> Res<()> {
    let db = pool.get().await.map_err(|_| STALE)?;
    // Round-robin by the binding primary key. Scanning must never renew a
    // registration or let a page of muted/ineligible visits starve the next.
    let (actor, visit) = after.unzip();
    let jobs = db.query(
        "SELECT b.actor,b.visit FROM push_binding b JOIN push_channel USING(channel)
         WHERE channel<>'hotel' AND enabled AND expires>clock_timestamp()
         AND ($1::uuid IS NULL OR (b.actor,b.visit)>($1,$2::uuid))
         AND EXISTS (
           SELECT FROM push_notice n
           LEFT JOIN push_receipt r ON r.notice=n.id AND r.visit=b.visit
           WHERE n.actor=b.actor AND NOT n.acknowledged AND n.expires>clock_timestamp()
           AND n.epoch=(SELECT epoch FROM hotel_instance)
           AND (r.notice IS NULL OR (NOT r.delivered AND r.attempts<4 AND r.retry<=clock_timestamp())))
         ORDER BY b.actor,b.visit LIMIT 64",
        &[&actor, &visit],
    ).await?;
    drop(db);
    *after = jobs.get(63).map(|row| (row.get(0), row.get(1)));
    for job in jobs {
        let uid: Uuid = job.get(0);
        let visit: Uuid = job.get(1);
        let mut db = pool.get().await.map_err(|_| STALE)?;
        let t = db.transaction().await?;
        control::lock(&t, false).await?;
        let Some(row)=t.query_opt("SELECT channel,route FROM push_binding b JOIN push_channel c USING(channel)
 WHERE b.actor=$1 AND b.visit=$2 AND b.channel<>'hotel' AND c.enabled AND b.expires>clock_timestamp()
 FOR UPDATE OF b SKIP LOCKED",&[&uid,&visit]).await? else {continue};
        let c: &str = row.get(0);
        let Some(g) = a.route(c) else { continue };
        let next = delivery::pending(&t, uid, visit, None, true).await?;
        let Some(event) = next.first() else {
            t.commit().await?;
            continue;
        };
        let n = id(event, "id")?;
        let Some(reservation) = t
            .query_opt(
                "INSERT INTO push_receipt(visit,notice,attempts,retry)
             VALUES($1,$2,1,clock_timestamp()+interval '1 minute')
             ON CONFLICT(visit,notice) DO UPDATE SET attempts=push_receipt.attempts+1,
               retry=clock_timestamp()+interval '1 minute'
             WHERE NOT push_receipt.delivered AND push_receipt.attempts<4
               AND push_receipt.retry<=clock_timestamp() RETURNING attempts",
                &[&visit, &n],
            )
            .await?
        else {
            continue;
        };
        let attempt: i32 = reservation.get(0);
        t.commit().await?;
        drop(db);
        // A new, fixed-origin request without browser headers, cookies or proxy
        // inheritance. Gateways can only deliver a constant wake-up signal.
        let sent = a
            .http
            .post(g.url.clone())
            .bearer_auth(&g.bearer)
            .json(&json!({"registration":row.get::<_,&str>(1),"wake":true}))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if sent {
            let db = pool.get().await.map_err(|_| STALE)?;
            db.execute(
                "UPDATE push_receipt SET retry=NULL WHERE visit=$1 AND notice=$2
                 AND attempts=$3 AND retry IS NOT NULL AND NOT delivered",
                &[&visit, &n, &attempt],
            )
            .await?;
        }
    }
    Ok(())
}
