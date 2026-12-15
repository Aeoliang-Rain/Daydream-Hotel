use super::*;
use crate::oidc_proxy;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use sha2::Sha512;
use tokio::net::TcpListener;
const CLIENT: &str = "daydream-native";
const CALLBACK: &str = "/oauth/callback";

#[derive(Clone, PartialEq)]
pub(super) struct Transaction {
    #[allow(dead_code)]
    tx_id: String,
    instance_id: String,
    expected_connection_generation: u64,
    exact_redirect_uri: String,
    state: String,
    nonce: String,
    pkce_verifier_s256: String,
    expires_at: i64,
}
impl Transaction {
    pub fn new(instance_id: String, g: u64, uri: String) -> Res<Self> {
        Ok(Self {
            instance_id,
            expected_connection_generation: g,
            exact_redirect_uri: uri,
            tx_id: random()?,
            state: random()?,
            nonce: random()?,
            pkce_verifier_s256: random()?,
            expires_at: now() + 300,
        })
    }
    fn authorization(&self, mut endpoint: Url,with_email:bool) -> String {
        let challenge = B64.encode(Sha256::digest(self.pkce_verifier_s256.as_bytes()));
        endpoint.query_pairs_mut().extend_pairs([
            ("client_id", CLIENT),
            ("response_type", "code"),
            ("scope", if with_email {"openid profile email"}else{"openid profile"}),
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
            ("redirect_uri", &self.exact_redirect_uri),
        ]);
        endpoint.into()
    }
    pub fn consume(&self, s: &mut State, callback: &str) -> Res<String> {
        s.check(self.expected_connection_generation)?;
        require(s.active()?.instance_id == self.instance_id && s.tx.as_ref() == Some(self))?;
        s.tx = None;
        require(
            now() < self.expires_at
                && callback
                    .split_once('?')
                    .is_some_and(|(u, _)| u == self.exact_redirect_uri)
                && !callback.contains('#'),
        )?;
        let url = Url::parse(callback).map_err(|_| DENY)?;
        let mut map: HashMap<String, String> = HashMap::new();
        for (k, v) in url.query_pairs() {
            require(map.insert(k.into_owned(), v.into_owned()).is_none())?
        }
        require(
            !map.contains_key("error")
                && map.get("state").is_some_and(|x| eq(x, &self.state))
                && map
                    .get("iss")
                    .is_none_or(|v| v == &s.active().unwrap().oidc_issuer_url)
                && map.get("instanceId").is_none_or(|v| v == &self.instance_id),
        )?;
        map.remove("code").filter(|c| !c.is_empty()).ok_or(DENY)
    }
}
pub(super) async fn listen() -> Res<(TcpListener, String)> {
    let l = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|_| NET)?;
    let port = l.local_addr().map_err(|_| NET)?.port();
    require(port >= 1024)?;
    Ok((l, format!("http://127.0.0.1:{port}{CALLBACK}")))
}
fn with_auth(
    mut req: reqwest::RequestBuilder,
    headers: &[CustomHeader],
) -> reqwest::RequestBuilder {
    for header in headers {
        req = req.header(header.name.as_str(), header.value.as_str());
    }
    req
}

fn exchange_error(error: &'static str) -> &'static str {
    match error {
        "UNAUTHORIZED" => "AUTH_FAILED",
        "CONNECTION_CHANGED" | "LOGIN_CANCELLED" | "LOGIN_TIMEOUT" | "OIDC_DISCOVERY_FAILED"
        | "AUTH_FAILED" | "GATEWAY_ERROR" | "INVITE_TARGET_MISMATCH" => error,
        _ => "GATEWAY_ERROR",
    }
}
fn parse_issuer(issuer: &str) -> Res<Url> {
    let url = Url::parse(issuer).map_err(|_| DENY)?;
    require(
        url.as_str() == issuer
            && issuer.ends_with('/')
            && matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
    )?;
    Ok(url)
}
fn url_target(url: &Url) -> Res<String> {
    let path = url.path();
    require(path.starts_with('/') && !path.contains(['\r', '\n', '\\', '#']))?;
    let mut target = path.to_owned();
    if let Some(query) = url.query() {
        require(!query.chars().any(|c| c.is_control() || c == '#'))?;
        target.push('?');
        target.push_str(query);
    }
    Ok(target)
}
pub(super) fn resolve_endpoint(
    discovery: &Value,
    key: &str,
    issuer: &Url,
    auth_origin: &str,
) -> Res<(Url, Url)> {
    let raw = field(discovery, key)?;
    let declared = Url::parse(raw).map_err(|_| DENY)?;
    let auth = Url::parse(auth_origin).map_err(|_| DENY)?;
    let origin = declared.origin().ascii_serialization();
    require(
        raw == declared.as_str()
            && matches!(declared.scheme(), "http" | "https")
            && declared.username().is_empty()
            && declared.password().is_none()
            && declared.query().is_none()
            && declared.fragment().is_none()
            && !declared.path().contains('%')
            && declared.path().starts_with(issuer.path())
            && (origin == issuer.origin().ascii_serialization()
                || origin == auth.origin().ascii_serialization()),
    )?;
    let actual = transport::route(auth_origin, declared.path())?;
    Ok((declared, actual))
}
fn decode(s: &str) -> Res<Vec<u8>> {
    B64.decode(s).map_err(|_| DENY)
}
fn jwt(raw: &str, jwks: &Value, issuer: &str) -> Res<(Value, String)> {
    let (input, signature) = raw.rsplit_once('.').ok_or(DENY)?;
    let (head, payload) = input.split_once('.').ok_or(DENY)?;
    let h: Value = serde_json::from_slice(&decode(head)?).map_err(|_| DENY)?;
    let alg = field(&h, "alg")?;
    let kid = field(&h, "kid")?;
    require(h.get("crit").is_none())?;
    let mut keys = jwks["keys"]
        .as_array()
        .ok_or(DENY)?
        .iter()
        .filter(|k| k["kid"] == kid);
    let key = keys.next().ok_or(DENY)?;
    require(
        keys.next().is_none()
            && (key["use"].is_null() || key["use"] == "sig")
            && (key["alg"].is_null() || key["alg"] == alg),
    )?;
    let sig = decode(signature)?;
    match alg {
        "EdDSA" if key["kty"] == "OKP" && key["crv"] == "Ed25519" => {
            let pk = ed25519_dalek::VerifyingKey::from_bytes(
                &decode(field(key, "x")?)?.try_into().map_err(|_| DENY)?,
            )
            .map_err(|_| DENY)?;
            pk.verify_strict(
                input.as_bytes(),
                &ed25519_dalek::Signature::from_slice(&sig).map_err(|_| DENY)?,
            )
            .map_err(|_| DENY)?;
        }
        "ES256" if key["kty"] == "EC" && key["crv"] == "P-256" => {
            let x = decode(field(key, "x")?)?;
            let y = decode(field(key, "y")?)?;
            require(x.len() == 32 && y.len() == 32)?;
            let point = [&[4u8][..], &x, &y].concat();
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                point,
            )
            .verify(input.as_bytes(), &sig)
            .map_err(|_| DENY)?;
        }
        "RS256" if key["kty"] == "RSA" => {
            RsaPublicKeyComponents {
                n: decode(field(key, "n")?)?,
                e: decode(field(key, "e")?)?,
            }
            .verify(&RSA_PKCS1_2048_8192_SHA256, input.as_bytes(), &sig)
            .map_err(|_| DENY)?;
        }
        _ => return Err(DENY),
    }
    let c: Value = serde_json::from_slice(&decode(payload)?).map_err(|_| DENY)?;
    let now = now();
    require(
        c["iss"] == issuer
            && field(&c, "sub").is_ok()
            && c["exp"].as_i64().is_some_and(|e| e > now)
            && c["iat"].as_i64().is_some_and(|i| i <= now + 30),
    )?;
    if let Some(nbf) = c.get("nbf") {
        let start = nbf.as_i64().ok_or(DENY)?;
        if start > now {
            return Err(if start <= now + 5 {
                "TOKEN_PENDING"
            } else {
                "LOGIN_CLOCK_SKEW"
            });
        }
    }
    Ok((c, alg.into()))
}

// An issuer a few seconds ahead can return a correctly signed token before
// its nbf. Wait locally, never use it early or replay the authorization code.
// The enclosing login select cancels this wait on a connection change.
async fn verify_when_active(
    id: &str,
    access: &str,
    keys: &Value,
    issuer: &str,
    nonce: &str,
) -> Res<()> {
    for attempt in 0..=5 {
        match verify(id, access, keys, issuer, nonce) {
            Err("TOKEN_PENDING") if attempt < 5 => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err("TOKEN_PENDING") => return Err("LOGIN_CLOCK_SKEW"),
            result => return result,
        }
    }
    Err("LOGIN_CLOCK_SKEW")
}
pub(super) fn verify(id: &str, access: &str, keys: &Value, issuer: &str, nonce: &str) -> Res<()> {
    let (a, alg) = jwt(id, keys, issuer)?;
    let (b, _) = jwt(access, keys, issuer)?;
    let hash = if alg == "EdDSA" {
        B64.encode(&Sha512::digest(access)[..32])
    } else {
        B64.encode(&Sha256::digest(access)[..16])
    };
    require(
        a["aud"] == CLIENT
            && b["sub"] == a["sub"]
            && eq(field(&a, "nonce")?, nonce)
            && (b["azp"].is_null() || b["azp"] == CLIENT),
    )?;
    if !eq(field(&a, "at_hash")?, &hash) {
        return Err("TOKEN_PAIR_MISMATCH");
    }
    Ok(())
}
impl Host {
    pub(super) async fn login(&self, g: u64, id: &str) -> Res<Value> {
        self.login_with_invite(g,id,None).await
    }
    pub(super) async fn login_with_invite(&self,g:u64,id:&str,invite:Option<&str>)->Res<Value>{
        let result = self.login_inner(g, id,invite).await;
        if result.is_err() {
            if let Ok(mut s) = self.at(g) {
                let binding = s.active().ok().map(Profile::binding);
                if binding.is_some_and(|binding| {
                    s.profiles.discoveries.remove(&binding).is_some()
                }) {
                    if let Ok(bytes) = serde_json::to_vec(&s.profiles) {
                        let _ = persist(&self.os.path(), "profiles.json", &bytes);
                    }
                }
            }
        }
        result
    }
    async fn login_inner(&self, g: u64, id: &str,invite:Option<&str>) -> Res<Value> {
        let mut api = self.api(g)?;
        api.session = None;
        let p = &api.profile;
        require(id == p.instance_id)?;
        let auth_headers =
            self.at(g)?
                .effective_headers(p, "auth", &p.services.auth_origin)?;
        // Prove that a write/read/delete round trip works before opening a window.
        let probe = random()?;
        self.os.write(&probe, Some(&probe))?;
        let available = self.os.read(&probe);
        self.os.write(&probe, None)?;
        require(available?.as_ref() == Some(&probe))?;
        let issuer = &p.oidc_issuer_url;
        let issuer_url = parse_issuer(issuer).map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        let auth = &self.net.auth;
        let discovery_path = format!("{}.well-known/openid-configuration", issuer_url.path());
        let discovery_url = transport::route(&p.services.auth_origin, &discovery_path)
            .map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        let discovery = transport::json_response(with_auth(
            auth.get(discovery_url),
            &auth_headers,
        ))
        .await
        .map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        require(discovery["issuer"] == *issuer).map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        let (auth_declared, _) = resolve_endpoint(
            &discovery,
            "authorization_endpoint",
            &issuer_url,
            &p.services.auth_origin,
        )
        .map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        let (_, token) = resolve_endpoint(
            &discovery,
            "token_endpoint",
            &issuer_url,
            &p.services.auth_origin,
        )
        .map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        let (_, keys) = resolve_endpoint(
            &discovery,
            "jwks_uri",
            &issuer_url,
            &p.services.auth_origin,
        )
        .map_err(|_| "OIDC_DISCOVERY_FAILED")?;
        let mut stop = self.at(g)?.stop.subscribe();
        require(self.at(g)?.tx.is_none())?;
        let (listener, redirect_uri) = listen().await?;
        let tx = Transaction::new(id.into(), g, redirect_uri.clone())?;
        let authorize_url = tx.authorization(auth_declared.clone(),invite.is_some());
        let authorize_url = Url::parse(&authorize_url).map_err(|_| DENY)?;
        let start_target = url_target(&authorize_url)?;
        let auth_origin_url = Url::parse(&p.services.auth_origin).map_err(|_| DENY)?;
        let mut public_origins = vec![
            issuer_url.origin().ascii_serialization(),
            auth_origin_url.origin().ascii_serialization(),
        ];
        let endpoint_origin = auth_declared.origin().ascii_serialization();
        if !public_origins.contains(&endpoint_origin) {
            public_origins.push(endpoint_origin.clone());
        }
        public_origins.sort();
        public_origins.dedup();
        let config = oidc_proxy::Config {
            redirect_uri: redirect_uri.clone(),
            start_target,
            auth_origin: p.services.auth_origin.clone(),
            public_origin: endpoint_origin,
            public_origins,
            state: tx.state.clone(),
            issuer: issuer.as_str().to_owned(),
            instance_id: id.to_owned(),
            client: self.net.auth.clone(),
            mode: oidc_proxy::ProxyMode::Oidc,
            custom_headers: auth_headers.clone(),
            excluded_bases: Vec::new(),
            window_ticket: None,
            forgejo_login_path: None,
        };
        let (handle, callback) = oidc_proxy::start(listener, config).await?;
        {
            let mut s = self.at(g)?;
            require(s.tx.is_none())?;
            s.tx = Some(tx.clone());
        }
        let on_exit = Arc::new(tokio::sync::Notify::new());
        let result = match self.os.launch(handle.entry_url(), on_exit.clone()) {
            Ok(()) => tokio::select! {
                biased;
                _ = stop.changed() => Err(CHANGED),
                r = tokio::time::timeout(Duration::from_secs(300), callback) => match r {
                    Ok(Ok(Ok(value))) => Ok(value),
                    Ok(Ok(Err(code))) => Err(code),
                    Ok(Err(_)) => Err("LOGIN_CANCELLED"),
                    Err(_) => Err("LOGIN_TIMEOUT"),
                },
                _ = on_exit.notified() => Err("LOGIN_CANCELLED"),
            },
            Err(error) => Err(error),
        };
        handle.shutdown().await;
        let callback_url = match result {
            Ok(url) => url,
            Err(error) => {
                if let Ok(mut s) = self.at(g) {
                    if s.tx.as_ref() == Some(&tx) {
                        s.tx = None;
                    }
                }
                return Err(error);
            }
        };
        let code = {
            let mut s = self.at(g)?;
            match tx.consume(&mut s, &callback_url) {
                Ok(code) => code,
                Err(error) if error == CHANGED => return Err(CHANGED),
                Err(_) => return Err("AUTH_FAILED"),
            }
        };
        let exchange = async {
            let data = transport::json_response(with_auth(
                auth.post(token).form(&[
                    ("grant_type", "authorization_code"),
                    ("client_id", CLIENT),
                    ("code", &code),
                    ("redirect_uri", &redirect_uri),
                    ("code_verifier", &tx.pkce_verifier_s256),
                ]),
                &auth_headers,
            ))
            .await
            .map_err(exchange_error)?;
            let id_token = field(&data, "id_token").map_err(|_| "AUTH_FAILED")?;
            let access = field(&data, "access_token").map_err(|_| "AUTH_FAILED")?;
            let jwks = transport::json_response(with_auth(auth.get(keys), &auth_headers))
                .await
                .map_err(exchange_error)?;
            match verify_when_active(id_token, access, &jwks, issuer, &tx.nonce).await {
                Ok(()) => {}
                Err(code @ ("TOKEN_PAIR_MISMATCH" | "LOGIN_CLOCK_SKEW")) => return Err(code),
                Err(_) => return Err("AUTH_FAILED"),
            }
            drop(self.at(g)?);
            let mut payload = json!({"instanceId":id,"idToken":id_token,"accessToken":access});
            if let Some(code)=invite { payload["invite"]=json!(code); }
            let session = api
                .call(
                    "POST",
                    "/api/v1/auth/native/session",
                    Some(payload),
                )
                .await
                .map_err(|error| match error {
                    "UNAUTHORIZED" => "AUTH_FAILED",
                    other => exchange_error(other),
                })?;
            let user = &session["user"];
            if user["instanceId"] != id || user["status"] != "active" {
                return Err("AUTH_FAILED");
            }
            let login = Session {
                user: field(user, "userId").map_err(|_| "AUTH_FAILED")?.into(),
                epoch: field(user, "authzRevocationEpoch")
                    .map_err(|_| "AUTH_FAILED")?
                    .into(),
                token: field(&session, "nativeSessionToken")
                    .map_err(|_| "AUTH_FAILED")?
                    .into(),
            };
            let mut s = self.at(g)?;
            let stored = StoredSession {
                nonce: random()?,
                session: login,
            };
            let key = p.key("session");
            let raw = json!(stored).to_string();
            self.os.write(&key, Some(&raw))?;
            if self.os.read(&key)?.as_ref() != Some(&raw) {
                return Err(STORE);
            }
            s.session = Some(stored.session);
            Ok(s.invalidate(&*self.os, "logged_in"))
        };
        tokio::select! {biased;_ = stop.changed()=>Err(CHANGED),result=exchange=>result}
    }
}
