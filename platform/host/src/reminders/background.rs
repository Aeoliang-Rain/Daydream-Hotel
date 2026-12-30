//! The tray can listen only for a previously authorized hotel's wakes while
//! the account window is closed. No device registration or guest execution.
use super::*;
pub(crate) struct Background(tokio::task::JoinHandle<()>);
impl Drop for Background {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Login {
    local: Shared,
    generation: String,
    account: String,
}
impl Login {
    fn capture(s: &Shared, c: &Connection) -> Option<Self> {
        if s.product != "traveler"
            || c.disconnected
            || c.session.is_none()
            || !c.binding.policy.background
        {
            return None;
        }
        Some(Self {
            local: s.clone(),
            generation: c.binding.generation.clone(),
            account: owner(c).ok()?,
        })
    }
    fn current<'a>(&self, state: &'a Option<Connection>) -> Option<&'a Connection> {
        state.as_ref().filter(|c| {
            c.binding.generation == self.generation
                && c.binding.policy.background
                && !c.disconnected
                && c.session.is_some()
                && owner(c).is_ok_and(|u| u == self.account)
        })
    }
    async fn request(&self, command: &str, data: Value) -> Option<reqwest::RequestBuilder> {
        let lock = self.local.connection.lock().await;
        let c = self.current(&lock)?;
        c.binding.services.require(crate::Service::Delivery).ok()?;
        let cookie = combine(&c.routing, c.session.as_ref()?).ok()?;
        Some(
            c.http
                .post(format!("{}/client/rpc", c.entry))
                .header(header::COOKIE, cookie)
                .header("origin", &c.entry)
                .header("x-daydream", "4")
                .json(&json!({"command":command,"data":data})),
        )
    }
    async fn inbox(&self, data: Value) -> Option<Value> {
        let res = self
            .request("pushInbox", data)
            .await?
            .timeout(Duration::from_secs(8))
            .send()
            .await
            .ok()?;
        if !res.status().is_success() {
            return None;
        }
        parse(res).await.ok()
    }
    // Recheck each delivered id before presentation. The server checks package,
    // membership, app rights, notification preferences and the data generation.
    async fn authorize(&self, item: &Value) -> Option<Value> {
        let app = item["dream"].as_str()?.parse::<Uuid>().ok()?;
        let id = item["id"].as_str()?.parse::<Uuid>().ok()?;
        if self
            .inbox(json!({"op":"click","id":id.to_string()}))
            .await?
            != *item
        {
            return None;
        }
        let state = self.local.connection.lock().await;
        let c = self.current(&state)?;
        complete_job(
            c,
            app,
            json!({"op":"wake","owner":compact(&self.account),"app":compact(&app.to_string())}),
            item,
        )
        .ok()
    }
    async fn listen(&self) -> Option<bool> {
        let mut r = self
            .request("pushListen", json!({}))
            .await?
            .timeout(Duration::from_secs(90))
            .send()
            .await
            .ok()?;
        if matches!(r.status().as_u16(), 401 | 403 | 409) {
            return Some(false);
        }
        if !r.status().is_success() || r.headers().get(header::CONTENT_TYPE)? != "text/event-stream"
        {
            return None;
        }
        let mut parser = Wake::default();
        loop {
            let data = tokio::time::timeout(Duration::from_secs(18), r.chunk())
                .await
                .ok()?
                .ok()??;
            if self.current(&*self.local.connection.lock().await).is_none() {
                return Some(false);
            }
            if !parser.accept(&data)? {
                continue;
            }
            if !enabled().await {
                return Some(false);
            }
            let envelope = self.inbox(json!({"op":"pull"})).await?;
            for item in envelope["items"].as_array()?.iter().take(16) {
                let app=item["dream"].as_str()?.parse::<Uuid>().ok()?;
                let pending=begin(&json!({"owner":compact(&self.account),
                    "app":compact(&app.to_string()),"category":category(&item["category"]).ok()?,
                    "kind":"remote","basis":"saved"})).ok()?;
                if let Some(job) = self.authorize(item).await {
                    let lock = self.local.connection.lock().await;
                    self.current(&lock)?;
                    if pending.live.load(Ordering::Acquire) {
                        let _ = device(job).await.ok()?;
                    }
                }
            }
        }
    }
}
async fn enabled() -> bool {
    device(json!({"op":"status"}))
        .await
        .is_ok_and(|Json(v)| matches!(v["instant"].as_str(), Some("AUTHORIZED" | "SYSTEM_MANAGED")))
}
pub(crate) fn background(s: &Shared, c: &Connection) -> Option<Background> {
    let login = Login::capture(s, c)?;
    Some(Background(tokio::spawn(async move {
        let mut delay = 1;
        while enabled().await {
            let start = std::time::Instant::now();
            if login.listen().await == Some(false)
                || login
                    .current(&*login.local.connection.lock().await)
                    .is_none()
            {
                break;
            }
            if start.elapsed().as_secs() > 20 {
                delay = 1;
            }
            tokio::time::sleep(Duration::from_secs(delay)).await;
            delay = (delay * 2).min(60);
        }
    })))
}
// No payload beyond the constant 1. Handle arbitrary read boundaries.
#[derive(Default)]
struct Wake(Vec<u8>);
impl Wake {
    fn accept(&mut self, chunk: &[u8]) -> Option<bool> {
        let mut wake = false;
        for &b in chunk {
            if self.0.len() >= 128 {
                return None;
            }
            if b == b'\r' {
                continue;
            }
            self.0.push(b);
            if self.0.ends_with(b"\n\n") {
                match self.0.as_slice() {
                    b"event: wake\ndata: 1\n\n" | b"event:wake\ndata:1\n\n" => wake = true,
                    b": live\n\n" | b":live\n\n" => (),
                    _ => return None,
                }
                self.0.clear();
            }
        }
        Some(wake)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::sse::{Event, Sse};
    use std::convert::Infallible;
    #[test]
    fn only_complete_constant_wakes_are_accepted() {
        let mut p = Wake::default();
        assert_eq!(p.accept(b": live\r\n\r\neven"), Some(false));
        assert_eq!(p.accept(b"t: wake\ndata: 1\n\n"), Some(true));
        assert_eq!(p.accept(b"event: wake\ndata: open a dream\n\n"), None);
        assert_eq!(Wake::default().accept(&[0; 129]), None);
    }
    #[tokio::test]
    async fn tray_wake_requires_active_session_and_rechecks_each_id() {
        let fixture = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry = format!("http://{}", fixture.local_addr().unwrap());
        let guest = Uuid::new_v4();
        let app = Uuid::new_v4();
        let event = json!({"id":Uuid::new_v4().to_string(),"dream":app.to_string(),"category":"timer","epoch":7,"digest":"d".repeat(64)});
        let expected = event.clone();
        let router = Router::new().route(
            "/client/rpc",
            post(
                move |headers: HeaderMap, Json(body): Json<Value>| async move {
                    assert_eq!(headers["cookie"], "hotel=qa; session=local");
                    assert_eq!(headers["x-daydream"], "4");
                    match (body["command"].as_str(), body["data"]["op"].as_str()) {
                        (Some("pushListen"), _) => Sse::new(futures_util::stream::iter([
                            Ok::<_, Infallible>(Event::default().comment("live")),
                            Ok(Event::default().event("wake").data("1")),
                        ]))
                        .into_response(),
                        (Some("notifications"), Some("status"))
                            if body["data"]["category"] == "timer"
                                && body["data"]["source"] == "main"
                                && body["data"]["epoch"] == 7 =>
                        {
                            Json(json!({"scheduled":"AUTHORIZED","instant":"MUTED"}))
                                .into_response()
                        }
                        (Some("pushInbox"), Some("pull")) => {
                            Json(json!({"items":[expected]})).into_response()
                        }
                        (Some("pushInbox"), Some("click"))
                            if body["data"]["id"] == expected["id"] =>
                        {
                            Json(expected).into_response()
                        }
                        _ => StatusCode::FORBIDDEN.into_response(),
                    }
                },
            ),
        );
        let server = tokio::spawn(async move { axum::serve(fixture, router).await.unwrap() });
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: entry.clone(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(guest.to_string());
        let hotel = Uuid::new_v4().to_string();
        let c = Connection {
            disconnected: false,
            choices: Default::default(),
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            surfaces: None,
            entry,
            routing: "hotel=qa; ".into(),
            instance: hotel.clone(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("session=local".into()),
            modes: vec![],
            legal: serde_json::Value::Null,
            session_gen: 1,
            verified_custody: None,
            custody_cache: Default::default(),
        };
        let s = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("new")),
            port: 0,
            product: "traveler".into(),
            connection: Mutex::new(Some(c)),
        });
        let login = Login::capture(&s, s.connection.lock().await.as_ref().unwrap()).unwrap();
        let mut stream = login
            .request("pushListen", json!({}))
            .await
            .unwrap()
            .send()
            .await
            .unwrap();
        let mut wakes = Wake::default();
        let mut count = 0;
        while let Some(chunk) = stream.chunk().await.unwrap() {
            if wakes.accept(&chunk).unwrap() {
                count += 1
            }
        }
        assert_eq!(count, 1);
        let pulled = login.inbox(json!({"op":"pull"})).await.unwrap();
        let job = login.authorize(&pulled["items"][0]).await.unwrap();
        assert_eq!(
            job["_activation"]["account"],
            json!([hotel, guest.to_string()]).to_string()
        );
        assert_eq!(job["_activation"]["item"], event);
        let state = s.connection.lock().await;
        let c = state.as_ref().unwrap();
        let verified =
            activation::verify(c, c.session.as_ref().unwrap(), job["_activation"].clone())
                .await
                .unwrap();
        assert_eq!(verified.0, event);
        let cookie = c.session.as_ref().unwrap();
        let mut view = event.clone();
        view["source"] = json!("main");
        let local = complete_job(c, app, json!({"op":"scheduled"}), &view).unwrap();
        let mut scope = local["_activation"].clone();
        let Json(scheduled) = activation::verify(c, cookie, scope.clone()).await.unwrap();
        assert_eq!(scheduled["category"], "timer");
        assert_eq!(scheduled["id"], "");
        scope["kind"] = json!("instant");
        assert!(activation::verify(c, cookie, scope.clone()).await.is_err());
        scope["kind"] = json!("scheduled");
        scope["query"]["epoch"] = json!(6);
        assert!(activation::verify(c, cookie, scope).await.is_err());
        drop(state);
        assert!(job.get("digest").is_none());
        let mut wrong = event.clone();
        wrong["epoch"] = json!(8);
        assert!(login.authorize(&wrong).await.is_none());
        wrong["id"] = json!(Uuid::new_v4().to_string());
        assert!(login.authorize(&wrong).await.is_none());
        {
            let mut lock = s.connection.lock().await;
            let c = lock.as_mut().unwrap();
            c.binding.policy.background = false;
            assert!(Login::capture(&s, c).is_none());
            c.binding.policy.background = true;
            c.binding.generation = Uuid::new_v4().to_string();
        }
        assert!(login.authorize(&event).await.is_none());
        assert!(login.request("pushListen", json!({})).await.is_none());
        server.abort();
    }
}
