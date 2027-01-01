//! A protected renderer never has a client cookie, a proxy or a choice of
//! destination. Only the app process owns a View. Each call is checked again
//! there even though the IPC endpoint has already verified its peer.
use axum::http::{Request, header};
use url::Url;
use zeroize::Zeroizing;

const OPEN: u8 = 1;
const RESOURCE: u8 = 2;
const IDENTITY_READ: u8 = 3;
const SUBMIT: u8 = 4;
const RETURN: u8 = 5;
const AUTHORIZE: &str = "/auth/v1/oidc/authorize";
const MAX_INPUT: usize = 1024 * 1024 + 256;
type Input = Request<Zeroizing<Vec<u8>>>;

fn identity_post(path: &str) -> bool {
    matches!(path, AUTHORIZE | "/auth/v1/pow")
        || matches!(
            path.strip_prefix("/auth/v1/hotel/"),
            Some(
                "account"
                    | "confirm"
                    | "factor"
                    | "password"
                    | "recovery"
                    | "registration"
                    | "reset"
                    | "revoke-mail"
                    | "terms"
            )
        )
}

fn asset(path: &str, login: bool) -> bool {
    if !login {
        return matches!(
            path,
            "/_ddh/privacy-assets/logo.svg" | "/_ddh/privacy-assets/hotel.woff2"
        );
    }
    matches!(
        path.strip_prefix("/auth/v1/hotel/"),
        Some(
            "day.svg"
                | "night.svg"
                | "access.js"
                | "catalog.js"
                | "connections.js"
                | "access.css"
                | "cloud.svg"
                | "hotel.woff2"
                | "proof.js"
                | "spow-wasm_bg.js"
                | "spow-wasm_bg.wasm"
        )
    )
}

// Only the path is decoded as text. In particular the password is never
// converted to a Java String or a JSON value in the Android adapter.
fn input(start: &Url, login: bool, data: &[u8]) -> Option<(u8, Input)> {
    if data.len() > MAX_INPUT || start.scheme() != "https" {
        return None;
    }
    let (&op, payload) = data.split_first()?;
    let origin = start.origin().ascii_serialization();
    let mut request = Request::builder().header(header::ACCEPT, "*/*");
    let (url, body) = match op {
        OPEN if payload.is_empty() => (start.clone(), &[][..]),
        RETURN if login && payload.len() <= 8 * 1024 + 64 && payload.is_ascii() => {
            let raw = std::str::from_utf8(payload).ok()?;
            let url = Url::parse(raw).ok()?;
            if url.as_str() != raw
                || url.scheme() != "http"
                || url.host_str() != Some("127.0.0.1")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.port()? < 1024
                || url.path() != "/client/callback"
                || url.fragment().is_some()
                || !(1..=8192).contains(&url.query()?.len())
            {
                return None;
            }
            (url, &[][..])
        }
        RESOURCE | IDENTITY_READ if payload.len() <= 128 => {
            let path = std::str::from_utf8(payload).ok()?;
            if op == IDENTITY_READ {
                if !login
                    || !matches!(
                        path,
                        "/auth/v1/hotel/registration" | "/auth/v1/hotel/federation"
                    )
                {
                    return None;
                }
                request = request.header("x-hotel-identity", "1");
            } else if !asset(path, login) {
                return None;
            }
            (start.join(path).ok()?, &[][..])
        }
        SUBMIT => {
            let end = payload.iter().take(129).position(|&b| b == b'\n')?;
            let path = std::str::from_utf8(&payload[..end]).ok()?;
            let body = &payload[end + 1..];
            request = request.method("POST").header(header::ORIGIN, &origin);
            if login {
                if !identity_post(path)
                    || body.len() > 1024 * 1024
                    || (path == "/auth/v1/pow") != body.is_empty()
                {
                    return None;
                }
                request = request.header("x-hotel-identity", "1");
                if !body.is_empty() {
                    request = request.header(header::CONTENT_TYPE, "application/json");
                }
            } else {
                if path != start.path() || body.is_empty() || body.len() > 4096 {
                    return None;
                }
                request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            }
            (start.join(path).ok()?, body)
        }
        _ => return None,
    };
    if op != RETURN && url.origin() != start.origin() {
        return None;
    }
    Some((
        op,
        request
            .uri(url.as_str())
            .body(Zeroizing::new(body.to_vec()))
            .ok()?,
    ))
}

fn next_document(start: &Url, location: &str) -> Option<Url> {
    let next = start.join(location).ok()?;
    (location.len() <= 16384
        && next.scheme() == "https"
        && next.origin() == start.origin()
        && next.username().is_empty()
        && next.password().is_none()
        && next.fragment().is_none()
        && next.path() == AUTHORIZE
        && next.query().is_some_and(|q| !q.is_empty()))
    .then_some(next)
}

fn package(
    response: axum::http::Response<axum::body::Bytes>,
    document: Option<&Url>,
) -> Option<Zeroizing<Vec<u8>>> {
    let (parts, body) = response.into_parts();
    if parts.status.is_redirection()
        || parts.status.is_informational()
        || body.len() > 4 * 1024 * 1024
    {
        return None;
    }
    let mut headers = serde_json::Map::new();
    for key in [
        "content-type",
        "content-security-policy",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-resource-policy",
        "x-content-type-options",
        "x-frame-options",
    ] {
        let mut values = parts.headers.get_all(key).iter();
        if let Some(value) = values.next() {
            if values.next().is_some() {
                return None;
            }
            headers.insert(key.to_owned(), value.to_str().ok()?.into());
        }
    }
    if document.is_some()
        && (parts.status != 200
            || !headers.contains_key("content-security-policy")
            || !headers
                .get("content-type")?
                .as_str()?
                .split(';')
                .next()?
                .eq_ignore_ascii_case("text/html"))
    {
        return None;
    }
    let metadata = serde_json::to_vec(&serde_json::json!({
        "status":parts.status.as_u16(), "headers":headers, "document":document.map(Url::as_str)
    }))
    .ok()?;
    if metadata.len() > 32768 {
        return None;
    }
    let mut result = Zeroizing::new(Vec::with_capacity(metadata.len() + 1 + body.len()));
    result.extend_from_slice(&metadata);
    result.push(b'\n');
    result.extend_from_slice(&body);
    Some(result)
}

#[cfg(target_os = "android")]
pub(crate) use bridge::open;
#[cfg(target_os = "android")]
pub(super) use bridge::retire_stale;

#[cfg(target_os = "android")]
mod bridge {
    use super::*;
    use crate::protected::{Kind, View};
    use jni::{
        JNIEnv,
        objects::{JByteArray, JClass, JString},
        sys::{jbyteArray, jint},
    };
    use std::sync::Mutex;
    use uuid::Uuid;

    struct Active {
        generation: u64,
        operation: Uuid,
        view: View,
    }
    static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

    fn detach(id: Uuid) {
        let previous = ACTIVE.lock().ok().and_then(|mut slot| {
            if slot.as_ref()?.operation == id {
                slot.take()
            } else {
                None
            }
        });
        if let Some(previous) = previous {
            previous.view.close();
        }
    }

    pub(in crate::android) fn retire_stale() {
        let Ok(runtime) = super::super::SLOT.lock() else {
            return;
        };
        let stale = ACTIVE.lock().ok().and_then(|slot| {
            let active = slot.as_ref()?;
            runtime
                .active_at(active.generation)
                .is_none()
                .then_some(active.operation)
        });
        drop(runtime);
        if let Some(id) = stale {
            detach(id);
        }
    }

    pub(crate) fn open(view: View) -> Result<(), ()> {
        let login = match view.kind() {
            Kind::Login => true,
            Kind::Privacy => false,
            _ => return Err(()),
        };
        let operation = Uuid::new_v4();
        {
            let runtime = super::super::SLOT.lock().map_err(|_| ())?;
            let generation = runtime.latest_generation;
            runtime.active_at(generation).ok_or(())?;
            let mut active = ACTIVE.lock().map_err(|_| ())?;
            if !view.active() || active.as_ref().is_some_and(|v| v.view.active()) {
                return Err(());
            }
            *active = Some(Active {
                generation,
                operation,
                view: view.clone(),
            });
        }
        let started = super::super::jni_bridge::launch_window(
            &operation.to_string(),
            login,
            if login { view.attempt() } else { 0 },
        );
        if started.is_err() {
            detach(operation);
        }
        started
    }

    fn id(env: &mut JNIEnv<'_>, raw: &JString<'_>) -> Option<Uuid> {
        let value = String::from(env.get_string(raw).ok()?);
        Uuid::parse_str(&value)
            .ok()
            .filter(|id| id.to_string() == value)
    }

    fn lookup(id: Uuid) -> Option<View> {
        let runtime = super::super::SLOT.lock().ok()?;
        let slot = ACTIVE.lock().ok()?;
        let item = slot.as_ref()?;
        runtime.active_at(item.generation)?;
        (item.operation == id).then(|| item.view.clone())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_daydream_nativeapp_ProtectedChannel_status(
        mut env: JNIEnv<'_>,
        _: JClass<'_>,
        operation: JString<'_>,
    ) -> jint {
        match id(&mut env, &operation).and_then(lookup) {
            Some(view) if view.completing() => 2,
            Some(view) if view.active() => 1,
            _ => 0,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_daydream_nativeapp_ProtectedChannel_release(
        mut env: JNIEnv<'_>,
        _: JClass<'_>,
        operation: JString<'_>,
    ) {
        if let Some(id) = id(&mut env, &operation) {
            detach(id);
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_daydream_nativeapp_ProtectedChannel_exchange(
        mut env: JNIEnv<'_>,
        _: JClass<'_>,
        operation: JString<'_>,
        contents: JByteArray<'_>,
    ) -> jbyteArray {
        let result = (|| {
            let view = lookup(id(&mut env, &operation)?)?;
            let size = usize::try_from(env.get_array_length(&contents).ok()?).ok()?;
            if !view.active() || !(1..=MAX_INPUT).contains(&size) {
                return None;
            }
            let bytes = Zeroizing::new(env.convert_byte_array(&contents).ok()?);
            env.set_byte_array_region(&contents, 0, &vec![0; size])
                .ok()?;
            let login = matches!(view.kind(), Kind::Login);
            let (op, request) = input(view.url(), login, &bytes)?;
            drop(bytes);
            // This runs on the private endpoint's Binder thread. Never block
            // the Android looper or a Tokio worker. Let an accepted callback
            // finish even after the renderer has been dismissed.
            let reply = view
                .runtime()
                .block_on(dispatch(&view, op, request, login))?;
            Some(env.byte_array_from_slice(&reply).ok()?.into_raw())
        })();
        result.unwrap_or(std::ptr::null_mut())
    }

    async fn dispatch(
        view: &View,
        op: u8,
        request: Input,
        login: bool,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let mut response = view.request(request).await.ok()?;
        if op == RETURN {
            return Some(Zeroizing::new(vec![1]));
        }
        let mut document = view.url().clone();
        if op == OPEN && login {
            // WebResourceResponse cannot represent 3xx safely. Resolve the
            // single start redirect here, before giving the page to WebView.
            if response.status() != 303 {
                return None;
            }
            let mut locations = response.headers().get_all(header::LOCATION).iter();
            document = next_document(view.url(), locations.next()?.to_str().ok()?)?;
            if locations.next().is_some() || !view.allows(&document) {
                return None;
            }
            let request = Request::get(document.as_str())
                .header(header::ACCEPT, "text/html")
                .body(Zeroizing::new(Vec::new()))
                .ok()?;
            response = view.request(request).await.ok()?;
        }
        if !view.active() {
            return None;
        }
        package(
            response,
            (op == OPEN || (!login && op == SUBMIT)).then_some(&document),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn start() -> Url {
        Url::parse("https://identity.example.test:8443/_ddh/start/one").unwrap()
    }

    #[test]
    fn renderer_has_fixed_operations_and_no_header_or_destination_override() {
        let start = start();
        let (_, request) = input(&start, true, b"\x04/auth/v1/oidc/authorize\n{}").unwrap();
        assert_eq!(request.method(), "POST");
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "identity.example.test:8443"
        );
        assert_eq!(
            request.headers()["origin"],
            "https://identity.example.test:8443"
        );
        assert_eq!(request.headers()["x-hotel-identity"], "1");
        assert_eq!(request.body().as_slice(), b"{}");
        assert!(input(&start, true, b"\x04/auth/v1/pow\n").is_some());
        assert!(input(&start, true, b"\x02/auth/v1/hotel/proof.js").is_some());
        assert!(input(&start, true, b"\x02/auth/v1/hotel/spow-wasm_bg.wasm").is_some());
        assert!(input(&start, true, b"\x03/auth/v1/hotel/registration").is_some());
        assert!(
            input(
                &start,
                true,
                b"\x05http://127.0.0.1:4589/client/callback?state=s&code=c"
            )
            .is_some()
        );
        for invalid in [
            b"\x01data".as_slice(),
            b"\x04//elsewhere.example.test/\n{}",
            b"\x04/auth/v1/pow\n{}",
            b"\x02/auth/v1/hotel/registration",
            b"\x03/auth/v1/hotel/proof.js",
            b"\x04/auth/v1/hotel/account\r\n{}",
            b"\x04/auth/v1/hotel/federation\n{}",
            b"\x04/auth/v1/oidc/token\n{}",
            b"\x05http://127.0.0.1:4589/client/callback/done?code=c",
            b"\x05http://127.0.0.1:4589/client/callback?code=c#f",
            b"\x05http://other.example.test:4589/client/callback?code=c",
        ] {
            assert!(input(&start, true, invalid).is_none());
        }
    }

    #[test]
    fn approval_is_bound_to_this_form_and_size_limit() {
        let form = Url::parse("https://id.example.test/_ddh/privacy/first").unwrap();
        let (_, r) = input(&form, false, b"\x04/_ddh/privacy/first\na=b").unwrap();
        assert_eq!(
            r.headers()["content-type"],
            "application/x-www-form-urlencoded"
        );
        assert!(r.headers().get("x-hotel-identity").is_none());
        assert!(input(&form, false, b"\x04/_ddh/privacy/second\na=b").is_none());
        assert!(input(&form, false, b"\x04/auth/v1/pow\n").is_none());
        assert!(input(&form, false, b"\x02/auth/v1/hotel/access.js").is_none());
        let mut request = b"\x04/_ddh/privacy/first\n".to_vec();
        request.extend(vec![b'a'; 4096]);
        assert!(input(&form, false, &request).is_some());
        request.push(b'a');
        assert!(input(&form, false, &request).is_none());
    }

    #[test]
    fn only_the_approved_redirect_becomes_a_document() {
        assert!(next_document(&start(), "/auth/v1/oidc/authorize?state=a").is_some());
        for route in [
            "/",
            "https://other.example/auth/v1/oidc/authorize?state=a",
            "https://identity.example.test/auth/v1/oidc/authorize?state=a",
            "/auth/v1/oidc/authorize?state=a#q",
            "/auth/v1/oidc/authorize",
        ] {
            assert!(next_document(&start(), route).is_none());
        }
        let make = |status| {
            axum::http::Response::builder()
                .status(status)
                .header("set-cookie", "internal=test")
                .header("x-unexpected", "test")
                .header("content-security-policy", "default-src 'none'")
                .header("content-type", "text/html")
                .body(axum::body::Bytes::from_static(b"page"))
                .unwrap()
        };
        assert!(package(make(303), None).is_none());
        let output = package(make(200), Some(&start())).unwrap();
        let raw = std::str::from_utf8(&output).unwrap();
        assert!(!raw.contains("internal=test"));
        assert!(!raw.contains("x-unexpected"));
        assert!(raw.contains("content-security-policy"));
        assert!(raw.ends_with("\npage"));
    }
}
