//! A web gateway can authenticate cloud calls without executing a local module.
//! The same-origin worker gets a fresh challenge on script load. It binds its
//! own non-exportable key to the active account generation, never to a page ID.
//! Fetch Metadata is a browser boundary, not remote attestation. The site, its
//! service worker, and the HTTPS deployment remain trusted.
use super::*;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use std::sync::OnceLock;

const DENIED: Fault = Fault(403, "BROWSER_BACKEND_REQUIRED");
const WORKER: &str = "x-daydream-worker";
const MAX_WORKERS: usize = 32768;

#[derive(Default)]
struct Window {
    highest: u64,
    used: u128,
}

impl Window {
    // Permit parallel replies in any order without accepting the same request twice.
    fn consume(&mut self, counter: u64) -> Res<()> {
        if counter == 0 || counter > 9_007_199_254_740_991 {
            return Err(DENIED);
        }
        if counter > self.highest {
            self.used = self.used.checked_shl((counter - self.highest).min(128) as u32).unwrap_or(0);
            self.highest = counter;
        }
        let behind = self.highest - counter;
        if behind >= 128 || self.used & (1u128 << behind) != 0 {
            return Err(DENIED);
        }
        self.used |= 1u128 << behind;
        Ok(())
    }
}

struct Worker {
    product: &'static str,
    instance: Uuid,
    expires: u64,
    binding: Option<(Uuid, Vec<u8>)>,
    replay: Window,
}

fn workers() -> &'static Mutex<HashMap<String, Worker>> {
    static WORKERS: OnceLock<Mutex<HashMap<String, Worker>>> = OnceLock::new();
    WORKERS.get_or_init(Mutex::default)
}

pub(super) async fn bootstrap(State(s): State<Shared>, h: HeaderMap) -> Res<Response> {
    if !s.web.browser() || s.client.is_empty() {
        return Err(DENIED);
    }
    check(&h, "sec-fetch-dest", "worker")?;
    check(&h, "sec-fetch-site", "same-origin")?;
    if !matches!(h.get("sec-fetch-mode").and_then(|v| v.to_str().ok()), Some("same-origin" | "cors")) {
        return Err(DENIED);
    }
    let token = secret();
    let credential = digest(token.as_bytes());
    let mut pool = workers().lock().map_err(|_| DENIED)?;
    let time = now();
    pool.retain(|_, worker| worker.expires > time);
    if pool.len() >= MAX_WORKERS {
        return Err(Fault(429, "BUSY"));
    }
    pool.insert(credential, Worker {
        product:s.product, instance:s.instance, expires:time + 600,
        binding:None, replay:Window::default()
    });
    // An absolute, fixed module path under this site's public prefix is
    // essential. Never interpolate a module path or a secret from the URL.
    let body = format!(
        "import '../device/browser.worker.js';\nglobalThis.startHotelBackend('{token}');\n"
    );
    Ok(([
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ], body).into_response())
}

fn field<'a>(headers: &'a HeaderMap, name: &str) -> Res<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = match values.next() {
        None => "",
        Some(raw) => raw.to_str().map_err(|_| DENIED)?,
    };
    if values.next().is_some() || value.len() > 512 {
        return Err(DENIED);
    }
    Ok(value)
}

pub(super) fn verify(
    s: &Site, headers: &HeaderMap, body: &[u8], generation: Uuid,
    cmd: &str, expires: u64,
) -> Res<()> {
    let wire = field(headers, WORKER)?;
    let parts: Vec<_> = wire.split('.').collect();
    let [token, key, seq, signature] = parts.as_slice() else { return Err(DENIED); };
    if token.len() != 43 || key.len() != 87 || signature.len() != 86 {
        return Err(DENIED);
    }
    let raw_key = URL_SAFE_NO_PAD.decode(key).map_err(|_| DENIED)?;
    let sig = URL_SAFE_NO_PAD.decode(signature).map_err(|_| DENIED)?;
    let counter = seq.parse::<u64>().map_err(|_| DENIED)?;
    let context = field(headers,"x-daydream-context")?;
    let route = field(headers,"x-daydream-route")?;
    if (cmd != "me" || !context.is_empty()) && context != generation.to_string() {
        return Err(Fault(409,"ACCOUNT_CHANGED"));
    }
    let proof = format!(
        "ddh.browser.v1\n{}\n{token}\n{key}\n{seq}\n{context}\n{route}\n{}",
        s.product, digest(body)
    );
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &raw_key)
        .verify(proof.as_bytes(), &sig).map_err(|_| DENIED)?;
    let mut pool = workers().lock().map_err(|_| DENIED)?;
    let worker = pool.get_mut(&digest(token.as_bytes())).ok_or(DENIED)?;
    if worker.product != s.product || worker.instance != s.instance || worker.expires <= now() {
        return Err(DENIED);
    }
    match &worker.binding {
        None if cmd == "me" => {
            worker.binding = Some((generation,raw_key));
            worker.expires = expires;
        }
        Some((account,known)) if *account == generation && known == &raw_key => {}
        _ => return Err(DENIED),
    }
    worker.replay.consume(counter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_browser_requests_are_single_use() {
        let mut w = Window::default();
        for seq in [4,2,1,3,128,130] { assert!(w.consume(seq).is_ok()); }
        for seq in [0,1,2,3,4,130,u64::MAX] { assert!(w.consume(seq).is_err()); }
        assert!(w.consume(129).is_ok());
        assert!(w.consume(129).is_err());
        assert!(w.consume(300).is_ok());
        assert!(w.consume(150).is_err());
    }

    #[test]
    fn routing_headers_have_one_interpretation() {
        let mut headers = HeaderMap::new();
        headers.append("x-daydream-route",HeaderValue::from_static("first"));
        assert_eq!(field(&headers,"x-daydream-route").unwrap(), "first");
        headers.append("x-daydream-route",HeaderValue::from_static("second"));
        assert!(field(&headers,"x-daydream-route").is_err());
    }
}
