use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, protocol::Message as Ws},
};

// The same identity and monotonic cutoff apply before and after the provider
// returns. Android uses elapsedRealtime, which also counts suspended time.
pub(super) struct ShareRead {
    os: Arc<dyn Platform>,
    instance: String,
    user: String,
    epoch: String,
    generation: u64,
    #[cfg(any(test, target_os = "android"))]
    mime: String,
    deadline: u64,
}
impl ShareRead {
    fn live(&self) -> bool {
        self.os.share_clock() < self.deadline
    }
    fn validate(&self, s: &State) -> Res<()> {
        s.check(self.generation)?;
        let session = s.session.as_ref().ok_or(DENY)?;
        require(
            s.active()?.instance_id == self.instance
                && s.profiles.active == self.instance
                && session.user == self.user
                && session.epoch == self.epoch
                && self.live(),
        )
    }
}
pub(super) struct Share {
    ticket: Value,
    bytes: Vec<u8>,
    source: ShareRead,
    pub(super) expires: i64,
}
impl Drop for Share {
    fn drop(&mut self) {
        self.bytes.zeroize()
    }
}
impl State {
    pub fn emit(&mut self, os: &dyn Platform, event: Value) {
        if event["generation"] != self.generation {
            return;
        }
        if self.subscriptions.is_empty() {
            if let Some(id) = event["socketId"].as_str() {
                let buffered: Vec<_> = self.queue.iter().filter(|e| e["socketId"] == id).collect();
                let bytes = |v: &Value| v["payloadJson"].as_str().map_or(0, str::len);
                if buffered.len() >= 256
                    || buffered.iter().map(|v| bytes(v)).sum::<usize>() + bytes(&event) > 4194304
                {
                    self.sockets.remove(id);
                    self.queue.retain(|e| e["socketId"] != id);
                    self.queue.push_back(json!({"kind":"chat_ws_closed","socketId":id,"generation":self.generation,"code":1009,"reason":"OVERFLOW"}));
                    return;
                }
            }
            self.queue.push_back(event);
        } else {
            for id in &self.subscriptions {
                os.post(json!({"subscriptionId":id,"event":event}), self.generation)
            }
        }
    }
    pub(super) fn prune(&mut self) {
        self.share_reads.retain(|id, read| {
            if read.live() {
                return true;
            }
            read.os.cancel_read(id);
            false
        });
        self.shares
            .retain(|_, v| v.expires > now() && v.source.live());
        self.queue.retain(|e| {
            e["kind"] != "share_quarantined"
                || e["ticket"]["quarantineId"]
                    .as_str()
                    .is_some_and(|id| self.shares.contains_key(id))
        });
    }
    pub(super) fn remove_share(&mut self, id: &str) -> Option<Share> {
        if let Some(read) = self.share_reads.remove(id) {
            read.os.cancel_read(id);
        }
        self.queue
            .retain(|e| e["kind"] != "share_quarantined" || e["ticket"]["quarantineId"] != id);
        self.shares.remove(id)
    }
    pub(super) fn clear_shares(&mut self) {
        for (id, read) in self.share_reads.drain() {
            read.os.cancel_read(&id);
        }
        self.shares.clear();
        self.prune();
    }
    pub fn share_command(&mut self, m: &Message) -> Res<Value> {
        self.prune();
        let id = m.args.first().and_then(Value::as_str).unwrap_or("");
        let value = match m.method.as_str() {
            "listPendingQuarantinedShares" => {
                Value::Array(self.shares.values().map(|v| v.ticket.clone()).collect())
            }
            "inspectQuarantinedShare" => self
                .shares
                .get(id)
                .map_or(Value::Null, |v| v.ticket.clone()),
            "discardQuarantinedShare" => {
                let reading = self.share_reads.contains_key(id);
                require(self.remove_share(id).is_some() || reading)?;
                Value::Null
            }
            "claimQuarantinedShareBytes" => {
                // Consume before validation. Drop wipes the buffer even on rejection.
                let item = self.remove_share(id).ok_or(DENY)?;
                item.source.validate(self)?;
                require(
                    m.args.get(3).and_then(Value::as_u64) == Some(self.generation)
                        && m.args.get(1) == item.ticket.get("instanceId")
                        && m.args.get(2).and_then(Value::as_str) == Some(&item.source.user),
                )?;
                json!({"ticket":item.ticket,"bytesBase64":STANDARD.encode(&item.bytes)})
            }
            _ => return Err(DENY),
        };
        self.prune();
        Ok(value)
    }
}
fn socket_url(origin: &str, seq: Option<&str>) -> Res<Url> {
    let mut url = transport::route(origin, "/api/v1/chat/ws")?;
    let scheme = match url.scheme() {
        "https" => "wss",
        "http" => "ws",
        _ => return Err(DENY),
    };
    url.set_scheme(scheme).map_err(|_| DENY)?;
    if let Some(seq) = seq {
        require(!seq.is_empty() && seq.len() <= 20 && seq.bytes().all(|v| v.is_ascii_digit()))?;
        url.query_pairs_mut().append_pair("lastEventSeq", seq);
    }
    Ok(url)
}
impl Host {
    #[cfg(any(test, target_os = "android"))]
    pub(super) fn begin_share(
        self: &Arc<Self>,
        id: &str,
        g: u64,
        mime: &str,
        deadline: u64,
    ) -> Res<()> {
        let mut s = self.at(g)?;
        s.prune();
        let session = s.session.as_ref().ok_or(DENY)?;
        let remaining = deadline.saturating_sub(self.os.share_clock());
        require(
            (1..=300_000).contains(&remaining)
                && matches!(mime, "image/png" | "image/jpeg" | "image/webp")
                && s.shares.len() + s.share_reads.len() < 8
                && !s.share_reads.contains_key(id)
                && !s.shares.contains_key(id),
        )?;
        let read = ShareRead {
            os: self.os.clone(),
            instance: s.active()?.instance_id.clone(),
            user: session.user.clone(),
            epoch: session.epoch.clone(),
            generation: g,
            mime: mime.into(),
            deadline,
        };
        s.share_reads.insert(id.into(), read);
        let weak = Arc::downgrade(self);
        let id = id.to_owned();
        let until = tokio::time::Instant::now() + Duration::from_millis(remaining);
        tokio::spawn(async move {
            tokio::time::sleep_until(until).await;
            if let Some(host) = weak.upgrade() {
                host.lock().remove_share(&id);
            }
        });
        Ok(())
    }

    // Serialize the JNI copy, one-shot handoff, final checks and event with
    // invalidation. A rejected copy is wiped before releasing the state lock.
    #[cfg(any(test, target_os = "android"))]
    pub(super) fn finish_share(&self, id: &str, copy: impl FnOnce() -> Res<Vec<u8>>) -> Res<()> {
        let mut s = self.lock();
        let source = s.share_reads.remove(id).ok_or(DENY)?;
        let data = source
            .validate(&s)
            .and_then(|()| copy())
            .inspect_err(|_| self.os.cancel_read(id))?;
        let mut bytes = zeroize::Zeroizing::new(data);
        require(self.os.take_read(id))?;
        require(!bytes.is_empty() && bytes.len() <= 10 * 1024 * 1024)?;
        let g = source.generation;
        let remaining = source.deadline.saturating_sub(self.os.share_clock());
        let expires = now() + remaining.div_ceil(1000) as i64;
        let ticket = json!({"instanceId":source.instance,"expectedConnectionGeneration":g,"quarantineId":id,"byteLength":bytes.len(),"expiresAt":iso(expires)?,"mimeType":source.mime});
        source.validate(&s)?;
        s.shares.insert(
            id.into(),
            Share {
                ticket: ticket.clone(),
                bytes: std::mem::take(&mut *bytes),
                source,
                expires,
            },
        );
        s.emit(
            &*self.os,
            json!({"kind":"share_quarantined","generation":g,"ticket":ticket}),
        );
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn quarantine(self: &Arc<Self>, g: u64, mime: &str, bytes: Vec<u8>) -> Res<String> {
        let mut bytes = zeroize::Zeroizing::new(bytes);
        let id = random()?;
        self.begin_share(&id, g, mime, self.os.share_clock() + 300_000)?;
        self.finish_share(&id, || Ok(std::mem::take(&mut *bytes)))?;
        Ok(id)
    }
    pub(super) async fn open_socket(self: &Arc<Self>, g: u64, seq: Option<&str>) -> Res<Value> {
        let api = self.api(g)?;
        let url = socket_url(&api.profile.services.platform_origin, seq)?;
        let mut request = url.as_str().into_client_request().map_err(|_| DENY)?;
        let mut stop = {
            let s = self.at(g)?;
            require(s.session.is_some())?;
            let headers = request.headers_mut();
            headers.insert(
                "authorization",
                format!("Bearer {}", api.session.as_ref().ok_or(DENY)?.token)
                    .parse()
                    .map_err(|_| DENY)?,
            );
            headers.insert("x-daydream-client", "native-rust/2".parse().unwrap());
            for h in &api.custom_headers {
                headers.insert(
                    reqwest::header::HeaderName::from_bytes(h.name.as_bytes())
                        .map_err(|_| DENY)?,
                    h.value.parse().map_err(|_| DENY)?,
                );
            }
            s.stop.subscribe()
        };
        let connected = tokio::select! {
            biased;
            _ = stop.changed() => return Err(CHANGED),
            r = tokio::time::timeout(Duration::from_secs(30),connect_async(request)) => r.map_err(|_| NET)?
        };
        let (mut socket, _) = connected.map_err(|err| match err {
            tokio_tungstenite::tungstenite::Error::Http(r) if r.status() == 401 => "UNAUTHORIZED",
            _ => NET,
        })?;
        let (tx, mut rx) = mpsc::channel::<String>(256);
        let id = random()?;
        {
            let mut s = self.at(g)?;
            require(s.sockets.len() < 4 && s.queue.len() < 1024)?;
            s.sockets.insert(id.clone(), tx);
        }
        let key = id.clone();
        let host = self.clone();
        tokio::spawn(async move {
            let mut code = 1006;
            loop {
                tokio::select! {biased;
                _ = stop.changed()=>return,
                msg=rx.recv()=>match msg{
                    Some(msg)=>tokio::select!{
                        biased;
                        _=stop.changed()=>return,
                        result=socket.send(Ws::Text(msg.into()))=>if result.is_err(){break},
                    },
                    None=>break
                },
                frame=socket.next()=>match frame{
                Some(Ok(Ws::Text(text))) if text.len()<=4*1024*1024&&serde_json::from_str::<Value>(&text).is_ok()=>{
                let Ok(mut s)=host.at(g)else{return};
                if !s.sockets.contains_key(&key){return}
                s.emit(&*host.os,json!({"kind":"chat_ws_frame","generation":g,"socketId":key,"payloadJson":text.as_str()}));
                }
                Some(Ok(Ws::Close(Some(close))))=>{code=u16::from(close.code);break}
                Some(Ok(Ws::Ping(_)|Ws::Pong(_)))=>continue,
                _=>break
                }}
            }
            if matches!(code, 4001 | 4401 | 4403) {
                let _ = host.revoke(g, "revoked");
                return;
            }
            if let Ok(mut s) = host.at(g) {
                s.sockets.remove(&key);
                s.emit(&*host.os,json!({"kind":"chat_ws_closed","generation":g,"socketId":key,"code":code,"reason":"CLOSED"}));
            }
        });
        Ok(json!({"socketId":id}))
    }
}

#[cfg(test)]
mod checks {
    use super::*;

    #[test]
    fn websocket_url_matches_platform_role_and_prefix() {
        assert_eq!(
            socket_url("http://127.0.0.1:8080/hotel/", None)
                .unwrap()
                .as_str(),
            "ws://127.0.0.1:8080/hotel/api/v1/chat/ws"
        );
        let u = socket_url("https://[::1]:9443/prefix", Some("42")).unwrap();
        assert_eq!(u.scheme(), "wss");
        assert_eq!(u.path(), "/prefix/api/v1/chat/ws");
        assert_eq!(u.query(), Some("lastEventSeq=42"));
        assert!(socket_url("https://host/prefix/", Some("x")).is_err());
        assert!(socket_url("http://host/prefix/", Some("")).is_err());
    }
}
