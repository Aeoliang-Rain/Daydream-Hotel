//! Native community access uses the Studio session but never transmits
//! that cookie to Forgejo. The target comes exclusively from hotel config.
use super::*;
const REJECT: Fault = Fault(403, "COMMUNITY_DENIED");

pub(super) async fn route(
    State(s): State<Shared>,
    mut request: axum::extract::Request,
) -> Res<Response> {
    let h = request.headers();
    if s.product != "studio" || request.uri().query().is_some() {
        return Err(REJECT);
    }
    s.source(h)?;
    let id = digest(cookie(h, &s.name("session"))?.as_bytes());
    let session = git::live(&s, &id)?;
    let packed = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&(s.instance, &session.subject, session.expires)).map_err(|_| REJECT)?,
    );
    let out = s
        .http
        .get(format!("{}/private/forge-ui", s.upstream))
        .header("x-hotel-key", &s.key)
        .header("x-hotel-community", packed);
    if !channel_server::requested(&request) {
        if h.contains_key(header::UPGRADE) {
            return Err(REJECT);
        }
        let res = out.send().await?;
        if res.status() != 200 {
            return Err(REJECT);
        }
        let value: Value = res.json().await?;
        let origin = value["origin"].as_str().ok_or(REJECT)?;
        for url in [&s.origin, &s.issuer, &s.authorize, &s.token] {
            if web_url(url)?.origin().ascii_serialization() == origin {
                return Err(REJECT);
            }
        }
        return Ok(
            Json(json!({"origin":origin,"remaining":session.expires.saturating_sub(now())}))
                .into_response(),
        );
    }
    let lease = session
        .community
        .acquire(Duration::from_secs(session.expires.saturating_sub(now())))
        .ok_or(REJECT)?;
    let mut upstream = tls_channel::open(out).await.ok_or(REJECT)?;
    if git::live(&s, &id)?.push != session.push {
        return Err(REJECT);
    }
    let upgrade = hyper::upgrade::on(&mut request);
    let login = session.push;
    tokio::spawn(lease.run(async move{
    let Ok(stream)=upgrade.await else{return};
    let mut stream=hyper_util::rt::TokioIo::new(stream);
    let retired=async{
        loop{
            tokio::time::sleep(Duration::from_secs(1)).await;
            if !git::live(&s,&id).is_ok_and(|v|v.push==login){return}
        }
    };
    tokio::select!{_=retired=>{},_=tokio::io::copy_bidirectional(&mut stream,&mut upstream)=>{}}
 }));
    Ok(channel_server::switching())
}
