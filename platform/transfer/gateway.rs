//! One signed package, one separately approved recipient. SSH controls the
//! transport. Device authentication protects against other loopback callers.
use super::*;
use axum::{
    Router,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use service::Gate;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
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
}
struct Endpoint {
    gate: Gate,
    index: archive::Index,
    raw: Vec<u8>,
    root: PathBuf,
    key: [u8; 32],
    ticket_hash: String,
    seen: Mutex<BTreeMap<Uuid, u64>>,
    db: database::Source,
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
        database::live_operator(
            std::slice::from_ref(&self.db),
            self.index.instance,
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
                && bool::from(
                    digest(auth.as_bytes())
                        .as_bytes()
                        .ct_eq(self.ticket_hash.as_bytes()),
                ),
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
            self.index.package,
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
    async fn content(&self, method: &Method, path: &str, headers: &HeaderMap) -> Result<Response> {
        self.authorize(method, path, headers)?;
        self.allowed().await?;
        if method == Method::POST && path == "/v1/cancel" {
            self.gate.revoke()?;
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        require(method == Method::GET, FORBIDDEN)?;
        let (kind, data) = if path == "/v1/index" {
            ("application/json", self.raw.clone())
        } else {
            let id = path.strip_prefix("/v1/blocks/").ok_or(FORBIDDEN)?;
            (
                "application/octet-stream",
                archive::ciphertext(&self.root, &self.index, id)?,
            )
        };
        self.gate.check()?;
        Ok((
            [
                ("content-type", kind),
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
            ],
            data,
        )
            .into_response())
    }
}
async fn route(
    State(e): State<Arc<Endpoint>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    if uri.query().is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match e.content(&method, uri.path(), &headers).await {
        Ok(r) => r,
        Err(FORBIDDEN) => StatusCode::FORBIDDEN.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
pub async fn serve(path: PathBuf) -> Result<Value> {
    let cfg: Config = decode(&read_file(&path, 65536, true)?)?;
    let gate = Gate::open(&cfg.permit, "serve", cfg.instance)?;
    let root = directory(&cfg.package)?;
    let raw = read_file(&root.join("index.json"), archive::LIMIT, false)?;
    let authority = key_file(&cfg.authority)?;
    let index = archive::Signed::parse(&raw, &authority)?.index;
    let key = key_file(&cfg.device_key)?;
    require(
        cfg.port >= 1024
            && index.instance == cfg.instance
            && gate.permit.package == Some(index.package)
            && key != authority
            && valid_hash(&cfg.ticket_hash)
            && gate.permit.device_hash.as_deref() == Some(&digest(&key))
            && gate.permit.ticket_hash.as_deref() == Some(&cfg.ticket_hash),
        CONFIG,
    )?;
    let db = database::operator_source(cfg.hotel_schema).await?;
    let state = Arc::new(Endpoint {
        gate,
        index,
        raw,
        root: directory(&root.join("blocks"))?,
        key,
        ticket_hash: cfg.ticket_hash,
        seen: Mutex::new(BTreeMap::new()),
        db,
    });
    state.allowed().await?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .map_err(|_| IO)?;
    state.gate.claim()?;
    let app = Router::new()
        .route("/v1/index", get(route))
        .route("/v1/blocks/{id}", get(route))
        .route("/v1/cancel", post(route))
        .with_state(state.clone());
    let server = axum::serve(listener, app).into_future();
    tokio::pin!(server);
    let result = loop {
        tokio::select! {
           done=&mut server=>break done.map(|_|json!({"closed":true})).map_err(|_|IO),
           _=tokio::time::sleep(Duration::from_millis(250))=>{
             if state.gate.check().is_err(){break Err(FORBIDDEN);}
           }
        }
    };
    state.gate.audit(&result)?;
    result
}
