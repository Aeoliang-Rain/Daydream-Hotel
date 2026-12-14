use super::*;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use sha2::Sha512;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};
const CLIENT: &str = "daydream-native";
const CALLBACK: &str = "/oauth/callback";

#[derive(Clone, PartialEq)]
pub(super) struct Transaction {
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
    fn authorization(&self, mut endpoint: Url) -> String {
        let challenge = B64.encode(Sha256::digest(self.pkce_verifier_s256.as_bytes()));
        endpoint.query_pairs_mut().extend_pairs([
            ("client_id", CLIENT),
            ("response_type", "code"),
            ("scope", "openid profile"),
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
        let mut map = HashMap::new();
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
async fn receive(l: TcpListener) -> Res<String> {
    let addr = l.local_addr().map_err(|_| NET)?;
    let (mut stream, peer) = l.accept().await.map_err(|_| NET)?;
    require(peer.ip().is_loopback())?;
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        require(data.len() < 8192)?;
        data.push(stream.read_u8().await.map_err(|_| NET)?);
    }
    let mut lines = std::str::from_utf8(&data).map_err(|_| DENY)?.split("\r\n");
    let path = lines
        .next()
        .and_then(|s| s.strip_prefix("GET "))
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        .ok_or(DENY)?;
    let hosts: Vec<_> = lines
        .filter_map(|s| s.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .collect();
    require(hosts == [addr.to_string()] && path.starts_with("/oauth/callback?"))?;
    let _=stream.write_all(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\nReturn to the app.").await;
    Ok(format!("http://{addr}{path}"))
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
            && c["iat"].as_i64().is_some_and(|i| i <= now + 30)
            && (c.get("nbf").is_none() || c["nbf"].as_i64().is_some_and(|n| n <= now)),
    )?;
    Ok((c, alg.into()))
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
        let mut api = self.api(g)?;
        api.session = None;
        let p = &api.profile;
        require(id == p.instance_id)?;
        if p.has_custom_headers.get("auth") == Some(&true) || self.header(p, "auth")?.is_some() {
            return Err("EXTERNAL_BROWSER_INCOMPATIBLE");
        }
        // Prove that a write/read/delete round trip works before opening a browser.
        let probe = random()?;
        self.os.write(&probe, Some(&probe))?;
        let available = self.os.read(&probe);
        self.os.write(&probe, None)?;
        require(available?.as_ref() == Some(&probe))?;
        let issuer = &p.oidc_issuer_url;
        let auth = &self.net.auth;
        let discovery = transport::json_response(auth.get(format!(
            "{}/.well-known/openid-configuration",
            issuer.strip_suffix('/').ok_or(DENY)?
        )))
        .await?;
        require(discovery["issuer"] == *issuer)?;
        let endpoint = |k| -> Res<Url> {
            let raw = field(&discovery, k)?;
            let url = Url::parse(raw).map_err(|_| DENY)?;
            require(
                raw.starts_with(issuer)
                    && url.as_str() == raw
                    && url.origin().ascii_serialization() == p.services.auth_origin
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && !url.path().contains('%'),
            )?;
            Ok(url)
        };
        let token = endpoint("token_endpoint")?;
        let keys = endpoint("jwks_uri")?;
        let mut stop = self.at(g)?.stop.subscribe();
        let mut android_callback = None;
        let (tx, callback) = if cfg!(target_os = "android") {
            let uri = self.os.app_link()?;
            let u = Url::parse(&uri).map_err(|_| DENY)?;
            require(
                uri == format!("{}{CALLBACK}", u.origin().ascii_serialization())
                    && u.scheme() == "https",
            )?;
            let (send, rx) = oneshot::channel();
            android_callback = Some(send);
            (
                Transaction::new(id.into(), g, uri)?,
                Box::pin(async { rx.await.map_err(|_| DENY) })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = Res<String>> + Send>>,
            )
        } else {
            let (l, uri) = listen().await?;
            (
                Transaction::new(id.into(), g, uri)?,
                Box::pin(receive(l))
                    as std::pin::Pin<Box<dyn std::future::Future<Output = Res<String>> + Send>>,
            )
        };
        let url = tx.authorization(endpoint("authorization_endpoint")?);
        {
            let mut s = self.at(g)?;
            require(s.tx.is_none())?;
            *self.callback.lock().map_err(|_| DENY)? = android_callback;
            s.tx = Some(tx.clone());
        }
        let result = match self.os.launch(&url) {
            Ok(()) => tokio::select! {
                biased;
                _ = stop.changed() => Err(CHANGED),
                r = tokio::time::timeout(Duration::from_secs(300), callback) => r.map_err(|_| DENY).and_then(|v|v)
            },
            Err(error) => Err(error),
        };
        let code = {
            let mut s = self.at(g)?;
            self.callback.lock().map_err(|_| DENY)?.take();
            tx.consume(&mut s, result.as_deref().unwrap_or(""))?
        };
        let exchange = async {
            let data = transport::json_response(auth.post(token).form(&[
                ("grant_type", "authorization_code"),
                ("client_id", CLIENT),
                ("code", &code),
                ("redirect_uri", &tx.exact_redirect_uri),
                ("code_verifier", &tx.pkce_verifier_s256),
            ]))
            .await?;
            let (id_token, access) = (field(&data, "id_token")?, field(&data, "access_token")?);
            let jwks = transport::json_response(auth.get(keys)).await?;
            verify(id_token, access, &jwks, issuer, &tx.nonce)?;
            self.at(g)?.check(g)?;
            let session = api
                .call(
                    "POST",
                    "/api/v1/auth/native/session",
                    Some(json!({"instanceId":id,"idToken":id_token,"accessToken":access})),
                )
                .await?;
            let user = &session["user"];
            require(user["instanceId"] == id && user["status"] == "active")?;
            let login = Session {
                user: field(user, "userId")?.into(),
                epoch: field(user, "authzRevocationEpoch")?.into(),
                token: field(&session, "nativeSessionToken")?.into(),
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
