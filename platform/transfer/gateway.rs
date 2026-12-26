//! One signed package, one separately approved recipient. SSH controls the
//! transport. Device authentication protects against other loopback callers.
use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use service::Gate;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(75);
const MAX_CONNECTIONS: usize = 64;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    permit: PathBuf,
    package: PathBuf,
    authority: PathBuf,
    instance: Uuid,
    device_key: PathBuf,
    ticket_hash: String,
    port: u16,
    hotel_schema: String,
    operation: Option<PathBuf>,
    action: Option<String>,
}

struct Inventory {
    index: archive::Index,
    raw: Vec<u8>,
    blocks: PathBuf,
}
enum Job {
    Waiting,
    Working,
    Finished(Result<Value>),
}
struct Progress {
    job: Job,
    catalog: Option<Arc<Inventory>>,
    acknowledged: bool,
}
struct Endpoint {
    gate: Gate,
    package: Uuid,
    instance: Uuid,
    operation: Option<service::Config>,
    authority: [u8; 32],
    status: Mutex<Progress>,
    // Index installation and job start are exclusive. Independent blocks
    // can be persisted concurrently, with a bounded number held in memory.
    writes: Arc<tokio::sync::RwLock<()>>,
    stripes: [Mutex<()>; 64],
    root: PathBuf,
    key: [u8; 32],
    ticket_hash: String,
    seen: Mutex<BTreeMap<Uuid, u64>>,
    db: Option<database::Source>,
}
fn field<'a>(headers: &'a HeaderMap, k: &str) -> Result<&'a str> {
    require(headers.get_all(k).iter().count() == 1, FORBIDDEN)?;
    headers
        .get(k)
        .and_then(|v| v.to_str().ok())
        .ok_or(FORBIDDEN)
}
impl Endpoint {
    async fn allowed(&self) -> Result<()> {
        self.gate.check()?;
        let Some(db) = &self.db else { return Ok(()) };
        database::live_operator(
            std::slice::from_ref(db),
            self.instance,
            self.gate.permit.actor,
        )
        .await
    }
    fn authorize(&self, method: &Method, path: &str, headers: &HeaderMap) -> Result<()> {
        self.gate.check()?;
        require(
            !headers.contains_key("origin") && !headers.contains_key("cookie"),
            FORBIDDEN,
        )?;
        let auth = field(headers, "authorization")?
            .strip_prefix("Bearer ")
            .ok_or(FORBIDDEN)?;
        require(
            auth.len() == 43
                && daydream_platform::ct_eq_str(&digest(auth.as_bytes()), &self.ticket_hash),
            FORBIDDEN,
        )?;
        let nonce: Uuid = field(headers, "x-transfer-nonce")?
            .parse()
            .map_err(|_| FORBIDDEN)?;
        let timestamp: u64 = field(headers, "x-transfer-time")?
            .parse()
            .map_err(|_| FORBIDDEN)?;
        let current = now();
        require(current.abs_diff(timestamp) <= 30, FORBIDDEN)?;
        let payload = format!(
            "daydream/transfer/request/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.gate.permit.generation,
            self.package,
            method,
            path,
            nonce,
            timestamp,
            self.ticket_hash
        );
        let sig = B64
            .decode(field(headers, "x-transfer-signature")?)
            .map_err(|_| FORBIDDEN)?;
        UnparsedPublicKey::new(&ED25519, self.key)
            .verify(payload.as_bytes(), &sig)
            .map_err(|_| FORBIDDEN)?;
        let mut seen = self.seen.lock().map_err(|_| FORBIDDEN)?;
        seen.retain(|_, time| time.saturating_add(30) >= current);
        require(seen.len() < 32768 && !seen.contains_key(&nonce), FORBIDDEN)?;
        seen.insert(nonce, timestamp);
        Ok(())
    }

    fn inventory(&self, raw: Vec<u8>) -> Result<Inventory> {
        let index = archive::Signed::parse(&raw, &self.authority)?.index;
        require(
            index.instance == self.instance && index.package == self.package,
            CONFIG,
        )?;
        Ok(Inventory {
            index,
            raw,
            blocks: self.root.join("blocks"),
        })
    }
    fn load(&self) -> Result<Inventory> {
        let mut inventory = self.inventory(read_file(
            &self.root.join("index.json"),
            archive::LIMIT,
            false,
        )?)?;
        inventory.blocks = directory(&inventory.blocks)?;
        Ok(inventory)
    }
    fn restore(&self) -> bool {
        self.gate.permit.scope == "restore"
    }
    fn start(self: &Arc<Self>, runtime: tokio::runtime::Handle) -> Result<()> {
        let op = self.operation.as_ref().ok_or(CONFIG)?;
        let restore_catalog = {
            let status = self.status.lock().map_err(|_| IO)?;
            if !matches!(status.job, Job::Waiting) {
                return Ok(());
            }
            if self.restore() {
                Some(status.catalog.clone().ok_or(CONFIG)?)
            } else {
                None
            }
        };
        if let Some(i) = restore_catalog {
            // Perform completeness checks and fsync outside the status mutex so
            // /v1/status and /v1/cancel remain live on large archives.
            require(
                i.index.blocks.iter().all(|(id, n)| {
                    check_file(&i.blocks.join(id), false).is_ok_and(|s| s.len() == *n as u64)
                }),
                "INCOMPLETE",
            )?;
            sync_dir(&i.blocks)?;
            save(&self.root.join("index.json"), &i.raw)?;
            sync_dir(&self.root)?;
        }
        let mut status = self.status.lock().map_err(|_| IO)?;
        if !matches!(status.job, Job::Waiting) {
            return Ok(());
        }
        status.job = Job::Working;
        let endpoint = Arc::clone(self);
        let op = op.clone();
        // Archive IO is blocking and the COPY stream borrows the writer. Keep
        // it on a dedicated thread so /cancel and policy checks remain live.
        let work = std::thread::Builder::new()
            .name("transfer".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let summary = runtime.block_on(service::run(&op, &endpoint.gate))?;
                    let next = if endpoint.restore() {
                        None
                    } else {
                        Some(Arc::new(endpoint.load()?))
                    };
                    endpoint.gate.check()?;
                    Ok((summary, next))
                }))
                .unwrap_or(Err("WORKER_FAILED"));
                if let Ok(mut state) = endpoint.status.lock() {
                    let result = outcome.map(|(summary, catalog)| {
                        if let Some(c) = catalog {
                            state.catalog = Some(c);
                        }
                        summary
                    });
                    state.job = Job::Finished(result);
                }
            });
        if work.is_err() {
            status.job = Job::Finished(Err("WORKER_FAILED"));
            return Err(IO);
        }
        Ok(())
    }
    fn progress(&self) -> Result<Value> {
        let state = self.status.lock().map_err(|_| IO)?;
        let phase = match &state.job {
            Job::Waiting => "waiting",
            Job::Working => "working",
            Job::Finished(Ok(_)) => "complete",
            Job::Finished(Err(_)) => "failed",
        };
        let result = match &state.job {
            Job::Finished(r) => Some(r),
            _ => None,
        };
        Ok(
            json!({"phase":phase,"instance":self.instance,"package":self.package,"generation":self.gate.permit.generation,
           "actor":self.gate.permit.actor,"action":self.gate.permit.scope,"target":self.gate.permit.target,
           "result":result.and_then(|v|v.as_ref().ok()),"error":result.and_then(|v|v.as_ref().err())}),
        )
    }
    fn put(&self, path: &str, data: &[u8]) -> Result<Value> {
        self.gate.check()?;
        if path == "/v1/index" {
            let existing = {
                let state = self.status.lock().map_err(|_| IO)?;
                require(
                    self.restore() && matches!(state.job, Job::Waiting),
                    FORBIDDEN,
                )?;
                state.catalog.clone()
            };
            let catalog = if let Some(i) = existing {
                require(i.raw == data, BAD)?;
                i
            } else {
                // Parse, verify signature, check space, and create directories
                // outside the status mutex so /v1/status never stalls.
                let i = self.inventory(data.to_vec())?;
                require(
                    i.index.revision == BUILD
                        && i.index.channel == CHANNEL
                        && i.index.version == VERSION,
                    "VERSION_MISMATCH",
                )?;
                let needed = i.index.blocks.values().map(|n| *n as u64).sum::<u64>();
                require(
                    fs2::available_space(self.root.parent().ok_or(IO)?).map_err(|_| IO)?
                        > needed + data.len() as u64,
                    "INSUFFICIENT_SPACE",
                )?;
                create_dir(&self.root)?;
                create_dir(&i.blocks)?;
                let installed = Arc::new(i);
                let mut state = self.status.lock().map_err(|_| IO)?;
                require(
                    self.restore() && matches!(state.job, Job::Waiting),
                    FORBIDDEN,
                )?;
                if let Some(prior) = &state.catalog {
                    require(prior.raw == data, BAD)?;
                    prior.clone()
                } else {
                    state.catalog = Some(installed.clone());
                    installed
                }
            };
            let received = scan_received_blocks(&catalog.blocks, &catalog.index.blocks)?;
            return Ok(json!({"received": received}));
        }
        let id = path.strip_prefix("/v1/blocks/").ok_or(BAD)?;
        let i = {
            let state = self.status.lock().map_err(|_| IO)?;
            require(
                self.restore() && matches!(state.job, Job::Waiting),
                FORBIDDEN,
            )?;
            state.catalog.clone().ok_or(BAD)?
        };
        require(
            i.index.blocks.get(id) == Some(&data.len()) && digest(data) == id,
            INTEGRITY,
        )?;
        // Repeated delivery of a block must observe the complete, synced
        // file. Select a stripe only after validating its exact digest.
        let stripe =
            u8::from_str_radix(&id[..2], 16).map_err(|_| BAD)? as usize % self.stripes.len();
        let _guard = self.stripes[stripe].lock().map_err(|_| IO)?;
        self.gate.check()?;
        let p = i.blocks.join(id);
        if !p.try_exists().map_err(|_| IO)? {
            save(&p, data)?;
        }
        archive::ciphertext(&i.blocks, &i.index, id)?;
        Ok(json!({"received":true}))
    }
    async fn content(
        self: &Arc<Self>,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<Response> {
        self.authorize(method, path, headers)?;
        self.allowed().await?;
        let reply = if method == Method::POST && path == "/v1/cancel" {
            self.gate.revoke()?;
            return Ok(StatusCode::NO_CONTENT.into_response());
        } else if method == Method::GET && path == "/v1/status" {
            axum::Json(self.progress()?).into_response()
        } else if method == Method::POST && path == "/v1/finish" {
            let mut state = self.status.lock().map_err(|_| IO)?;
            require(matches!(state.job, Job::Finished(Ok(_))), FORBIDDEN)?;
            state.acknowledged = true;
            StatusCode::NO_CONTENT.into_response()
        } else if method == Method::POST && path == "/v1/start" && self.operation.is_some() {
            let exclusive = self.writes.clone().write_owned().await;
            self.gate.check()?;
            let endpoint = Arc::clone(self);
            let runtime = tokio::runtime::Handle::current();
            let progress = tokio::task::spawn_blocking(move || {
                let _finished = exclusive;
                endpoint.start(runtime)?;
                endpoint.progress()
            })
            .await
            .map_err(|_| IO)??;
            axum::Json(progress).into_response()
        } else if method == Method::PUT && self.restore() {
            if path == "/v1/index" {
                let exclusive = self.writes.clone().write_owned().await;
                let bytes =
                    tokio::time::timeout(Duration::from_secs(60), to_bytes(body, archive::LIMIT))
                        .await
                        .map_err(|_| IO)?
                        .map_err(|_| BAD)?;
                let endpoint = Arc::clone(self);
                let reply = tokio::task::spawn_blocking(move || {
                    let _exclusive = exclusive;
                    endpoint.put("/v1/index", &bytes)
                })
                .await
                .map_err(|_| IO)??;
                axum::Json(reply).into_response()
            } else {
                let lane = self.writes.clone().read_owned().await;
                let data =
                    tokio::time::timeout(Duration::from_secs(60), to_bytes(body, 1024 * 1024 + 33))
                        .await
                        .map_err(|_| IO)?
                        .map_err(|_| BAD)?;
                let endpoint = Arc::clone(self);
                let path = path.to_owned();
                // Keep the lane through fsync and read-back even if the peer
                // disconnects. Neither start nor a retried index may race it.
                let reply = tokio::task::spawn_blocking(move || {
                    let _held = lane;
                    endpoint.put(&path, &data)
                })
                .await
                .map_err(|_| IO)??;
                axum::Json(reply).into_response()
            }
        } else {
            require(method == Method::GET && !self.restore(), FORBIDDEN)?;
            let catalog = self
                .status
                .lock()
                .map_err(|_| IO)?
                .catalog
                .clone()
                .ok_or(FORBIDDEN)?;
            let (kind, data) = if path == "/v1/index" {
                ("application/json", catalog.raw.clone())
            } else {
                let id = path.strip_prefix("/v1/blocks/").ok_or(FORBIDDEN)?.to_owned();
                let bytes = tokio::task::spawn_blocking(move || {
                    archive::ciphertext(&catalog.blocks, &catalog.index, &id)
                })
                .await
                .map_err(|_| IO)??;
                ("application/octet-stream", bytes)
            };
            ([("content-type", kind)], data).into_response()
        };
        self.gate.check()?;
        Ok((
            [
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
            ],
            reply,
        )
            .into_response())
    }
}

/// Lists already-received blocks by reading the directory once instead of issuing
/// up to 700,000 individual `symlink_metadata` syscalls for absent blocks.
fn scan_received_blocks(blocks_dir: &Path, expected: &BTreeMap<String, usize>) -> Result<Vec<String>> {
    let mut received = Vec::new();
    for entry in fs::read_dir(blocks_dir).map_err(|_| IO)? {
        let entry = entry.map_err(|_| IO)?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(&expected_len) = expected.get(&name) else {
            continue;
        };
        if check_file(&entry.path(), false).is_ok_and(|m| m.len() == expected_len as u64) {
            received.push(name);
        }
    }
    received.sort_unstable();
    Ok(received)
}
async fn route(
    State(e): State<Arc<Endpoint>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if uri.query().is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match e.content(&method, uri.path(), &headers, body).await {
        Ok(r) => r,
        Err(FORBIDDEN) => StatusCode::FORBIDDEN.into_response(),
        Err("INSUFFICIENT_SPACE") => StatusCode::INSUFFICIENT_STORAGE.into_response(),
        Err(BAD | INTEGRITY | CONFIG | "VERSION_MISMATCH" | "INCOMPLETE") => {
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn serve_http(
    listener: tokio::net::TcpListener,
    app: Router,
    header_timeout: Duration,
    request_timeout: Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    let app = app.layer(TimeoutLayer::with_status_code(
        StatusCode::REQUEST_TIMEOUT,
        request_timeout,
    ));
    let limit = Arc::new(Semaphore::new(max_connections.max(1)));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let svc = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}
pub async fn serve(path: PathBuf) -> Result<Value> {
    let cfg: Config = decode(&read_file(&path, 65536, true)?)?;
    let action = cfg.action.as_deref().unwrap_or("serve");
    let gate = Gate::open(&cfg.permit, action, cfg.instance)?;
    gate.remote()?;
    let authority = key_file(&cfg.authority)?;
    let key = key_file(&cfg.device_key)?;
    let package = gate.permit.package.ok_or(CONFIG)?;
    require(
        cfg.port >= 1024
            && !package.is_nil()
            && cfg.package.is_absolute()
            && key != authority
            && valid_hash(&cfg.ticket_hash)
            && gate.permit.device_hash.as_deref() == Some(&digest(&key))
            && gate.permit.ticket_hash.as_deref() == Some(&cfg.ticket_hash),
        CONFIG,
    )?;
    let operation = cfg
        .operation
        .as_deref()
        .map(service::Config::open)
        .transpose()?;
    if let Some(op) = &operation {
        op.accepts(
            &gate,
            &authority,
            cfg.instance,
            &cfg.package,
            &cfg.hotel_schema,
        )?;
        require(!cfg.package.try_exists().map_err(|_| IO)?, CONFIG)?;
    } else {
        require(action == "serve", CONFIG)?;
    }
    let db = if action == "restore" {
        None
    } else {
        Some(database::operator_source(cfg.hotel_schema).await?)
    };
    let mut endpoint = Endpoint {
        gate,
        instance: cfg.instance,
        package,
        root: cfg.package,
        authority,
        key,
        operation,
        ticket_hash: cfg.ticket_hash,
        seen: Mutex::new(BTreeMap::new()),
        writes: Arc::new(tokio::sync::RwLock::with_max_readers((), 8)),
        stripes: std::array::from_fn(|_| Mutex::new(())),
        db,
        status: Mutex::new(Progress {
            job: Job::Waiting,
            catalog: None,
            acknowledged: false,
        }),
    };
    if action == "serve" {
        endpoint.root = directory(&endpoint.root)?;
        let i = endpoint.load()?;
        endpoint.status = Mutex::new(Progress {
            job: Job::Finished(Ok(i.index.summary())),
            catalog: Some(Arc::new(i)),
            acknowledged: false,
        });
    }
    let state = Arc::new(endpoint);
    state.allowed().await?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .map_err(|_| IO)?;
    state.gate.claim()?;
    let app = Router::new()
        .route("/v1/status", get(route))
        .route("/v1/start", post(route))
        .route("/v1/finish", post(route))
        .route("/v1/index", get(route).put(route))
        .route("/v1/blocks/{id}", get(route).put(route))
        .route("/v1/cancel", post(route))
        .with_state(state.clone());
    let server = serve_http(
        listener,
        app,
        HEADER_READ_TIMEOUT,
        REQUEST_TIMEOUT,
        MAX_CONNECTIONS,
    );
    tokio::pin!(server);
    let result = loop {
        tokio::select! {
            done=&mut server=>break done.map(|_|json!({"closed":true})).map_err(|_|IO),
            _=tokio::time::sleep(Duration::from_millis(250))=>{
                let progress=state.status.lock().map_err(|_|IO)?;
                if !matches!(progress.job,Job::Working){
                    if state.gate.check().is_err(){break Err(FORBIDDEN);}
                    if progress.acknowledged && let Job::Finished(r)=&progress.job {break r.clone();}
                }
            }
        }
    };
    state.gate.audit(&result)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn slowloris_header_times_out_and_connection_cap_and_request_timeout_hold() {
        let app = Router::new()
            .route("/fast", get(|| async { "ok" }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    "late"
                }),
            );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve_http(
            listener,
            app,
            Duration::from_millis(200),
            Duration::from_millis(250),
            2,
        ));

        // 1. Incomplete HTTP/1 headers (Slowloris) closed promptly by header_read_timeout.
        let mut slowloris = tokio::net::TcpStream::connect(addr).await.unwrap();
        slowloris
            .write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(2), slowloris.read(&mut buf))
            .await
            .expect("slowloris socket should close within timeout");
        assert!(matches!(closed, Ok(0) | Err(_)));

        // 2. TimeoutLayer returns 408 Request Timeout for slow handler.
        let mut slow_req = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow_req
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), slow_req.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 408 "),
            "expected 408, got: {}",
            String::from_utf8_lossy(&resp)
        );

        // 3. Connection cap semaphore drops 3rd simultaneous connection while 2 slots are occupied.
        let mut h1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut h2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        h1.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        h2.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut excess = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = excess
            .write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut excess_resp = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(1), excess.read_to_end(&mut excess_resp))
                .await
                .unwrap();
        assert!(
            read_res.is_err() || excess_resp.is_empty(),
            "excess connection beyond cap should be dropped without serving"
        );

        task.abort();
    }

    #[test]
    fn scan_received_blocks_filters_by_size_sorts_deterministically_and_ignores_extra_files() {
        let dir = std::env::temp_dir().join(format!("ddh-gateway-scan-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let mut expected = BTreeMap::new();
        let id_b = "b".repeat(64);
        let id_a = "a".repeat(64);
        let id_missing = "c".repeat(64);
        let id_wrong_size = "d".repeat(64);
        expected.insert(id_b.clone(), 5);
        expected.insert(id_a.clone(), 3);
        expected.insert(id_missing.clone(), 4);
        expected.insert(id_wrong_size.clone(), 10);

        fs::write(dir.join(&id_b), b"12345").unwrap();
        fs::write(dir.join(&id_a), b"abc").unwrap();
        fs::write(dir.join(&id_wrong_size), b"short").unwrap();
        fs::write(dir.join("unexpected"), b"noise").unwrap();

        let received = scan_received_blocks(&dir, &expected).unwrap();
        assert_eq!(received, vec![id_a, id_b]);

        fs::remove_dir_all(&dir).unwrap();
    }
}
