//! Optional, authenticated by a private filesystem socket. No compiler or
//! source tree is installed on the API host. Only the signer contacts the node.
use super::*;
use tokio_postgres::Transaction;
const NODE: Fault = Fault(503, "RUST_NODE");
const POLICY: Fault = Fault(400, "BUILD_SETTINGS");
const LOCK: &str = "6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c";
const GUEST: &str = "2c44a5cbd85eab7d1283d110e9dd80874dce7f13f65757b1d5262032f5f73e26";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source<'a> {
    format: &'a str,
    lock: &'a str,
    sdk: &'a str,
    toolchain: &'a str,
    lib: String,
    bindings: Option<String>,
}
const BANNED_RUST_IDENTS: &[&str] = &[
    "include",
    "include_bytes",
    "include_str",
    "env",
    "option_env",
    "path",
    "link",
    "link_section",
    "link_args",
    "link_arg",
    "macro_rules",
];

fn strip_rust_comments(src: &str) -> Option<String> {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        // Line comment: // ... \n
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Nested block comment: /* ... /* ... */ ... */
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < b.len() && depth > 0 {
                if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return None;
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r#"..."# / br#"..."#
        let raw_start = if b[i] == b'r' {
            Some(i + 1)
        } else if b[i] == b'b' && i + 1 < b.len() && b[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < b.len() && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < b.len() && b[j] == b'"' {
                out.push_str(&src[i..=j]);
                j += 1;
                let mut closed = false;
                while j < b.len() {
                    if b[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0;
                        while matched < hashes && k < b.len() && b[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            out.push_str(&src[i + (j - i)..k]);
                            i = k;
                            closed = true;
                            break;
                        }
                    }
                    let ch = src[j..].chars().next()?;
                    out.push(ch);
                    j += ch.len_utf8();
                }
                if !closed {
                    return None;
                }
                continue;
            }
        }
        // Standard string literal: "..."
        if b[i] == b'"' {
            out.push('"');
            i += 1;
            let mut closed = false;
            while i < b.len() {
                let ch = src[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < b.len() {
                    let esc = src[i..].chars().next()?;
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return None;
            }
            continue;
        }
        // Character literal (not lifetime)
        if b[i] == b'\'' {
            let after = i + 1;
            if after < b.len() && b[after] == b'\\' {
                let mut j = after + 1;
                while j < b.len() && b[j] != b'\'' && b[j] != b'\n' {
                    j += 1;
                }
                if j < b.len() && b[j] == b'\'' {
                    out.push_str(&src[i..=j]);
                    i = j + 1;
                    continue;
                }
            } else if after < b.len() {
                if let Some(ch) = src[after..].chars().next() {
                    let end = after + ch.len_utf8();
                    if end < b.len() && b[end] == b'\'' {
                        out.push_str(&src[i..=end]);
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        let ch = src[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

fn safe_rust_source(src: &str, allow_bindings_include: bool) -> bool {
    let Some(stripped) = strip_rust_comments(src) else {
        return false;
    };
    let b = stripped.as_bytes();
    let mut i = 0;
    while i < b.len() {
        // Skip string literals so normal text does not false-positive.
        let raw_start = if b[i] == b'r' {
            Some(i + 1)
        } else if b[i] == b'b' && i + 1 < b.len() && b[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < b.len() && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < b.len() && b[j] == b'"' {
                j += 1;
                while j < b.len() {
                    if b[j] == b'"'
                        && j + 1 + hashes <= b.len()
                        && b[j + 1..j + 1 + hashes].iter().all(|&c| c == b'#')
                    {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if b[i] == b'"' {
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i = (i + 2).min(b.len());
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &stripped[start..i];
            if BANNED_RUST_IDENTS.contains(&ident) {
                if ident == "include" && allow_bindings_include {
                    let rest = stripped[i..].trim_start();
                    if let Some(after_bang) = rest.strip_prefix('!') {
                        let after_bang = after_bang.trim_start();
                        if let Some(after_open) = after_bang.strip_prefix('(') {
                            let after_open = after_open.trim_start();
                            if let Some(after_lit) = after_open.strip_prefix("\"bindings.rs\"") {
                                if after_lit.trim_start().starts_with(')') {
                                    continue;
                                }
                            }
                        }
                    }
                }
                return false;
            }
            continue;
        }
        i += 1;
    }
    true
}

pub(crate) fn valid(raw: &[u8]) -> bool {
    raw.len() <= 192 * 1024
        && serde_json::from_slice::<Source<'_>>(raw).is_ok_and(|s| {
            let has_bindings = s.bindings.is_some();
            s.format == "daydream.rust/1"
                && s.lock == LOCK
                && s.sdk == "0.5.0"
                && s.toolchain == "1.100.1"
                && !s.lib.is_empty()
                && !s.lib.contains('\0')
                && safe_rust_source(&s.lib, has_bindings)
                && s.bindings.is_none_or(|b| {
                    !b.is_empty() && !b.contains('\0') && safe_rust_source(&b, false)
                })
        })
}
pub(crate) async fn policy(t: &Transaction<'_>, user: Uuid, change: Option<&Value>) -> Res<Value> {
    if let Some(v) = change {
        let wasm = v["allowWasm"].as_bool().ok_or(POLICY)?;
        let rust = v["allowRust"].as_bool().ok_or(POLICY)?;
        let rev = v["revision"].as_i64().ok_or(POLICY)?;
        if t.execute("UPDATE hotel_instance SET allow_wasm=$1, allow_rust=$2, build_revision=build_revision+1 WHERE build_revision=$3",&[&wasm,&rust,&rev]).await?!=1{return Err(Fault(409,"BUILD_SETTINGS_CHANGED"))}
        t.execute(
            "INSERT INTO event_log(actor,action,detail) VALUES($1,'setBuildPolicy',$2)",
            &[
                &user,
                &json!({"allowWasm":wasm,"allowRust":rust,"revision":rev+1}),
            ],
        )
        .await?;
    }
    Ok(t.query_one("SELECT jsonb_build_object('allowWasm',allow_wasm,'allowRust',allow_rust,'revision',build_revision,'rustOnline',coalesce(rust_seen BETWEEN clock_timestamp()-interval '45 seconds' AND clock_timestamp(),false)) FROM hotel_instance",&[]).await?.get(0))
}
pub(super) async fn gate(t: &Transaction<'_>, input: &Value) -> Res<i64> {
    let row = t
        .query_one(
            "SELECT allow_wasm,allow_rust,build_revision FROM hotel_instance FOR SHARE",
            &[],
        )
        .await?;
    if let Some(layers) = input["layers"].as_object() {
        for l in layers.values() {
            if l["kind"] == "wasm" && !row.get::<_, bool>(0) {
                return Err(Fault(403, "WASM_DISABLED"));
            }
            if l["kind"] == "rust" && !row.get::<_, bool>(1) {
                return Err(Fault(403, "RUST_DISABLED"));
            }
        }
    }
    Ok(row.get(2))
}
// No source rewrite is permitted besides a rust -> wasm conversion. The
// signed candidate and the exact immutable source snapshot are both checked.
pub(crate) fn matches(mut input: Value, compiled: &Value) -> Res<bool> {
    if let Some(layers) = input.get_mut("layers").and_then(Value::as_object_mut) {
        for (id, layer) in layers {
            if layer["kind"] == "rust" {
                let out = &compiled["layers"][id];
                if out["kind"] != "wasm" {
                    return Ok(false);
                }
                for key in ["kind", "sha256", "body"] {
                    layer[key] = out[key].clone();
                }
            }
        }
    }
    Ok(&input == compiled)
}
pub(crate) async fn publication(t: &Transaction<'_>, app: Uuid, h: &str, m: &Value) -> Res<()> {
    let row=t.query_opt("SELECT f.content,f.hash,b.published FROM build_job b JOIN build_source f ON f.job=b.id WHERE b.dream_id=$1 AND b.digest=$2 AND b.status='verified' FOR SHARE OF f,b",&[&app,&h]).await?.ok_or(invalid())?;
    let raw: Vec<u8> = row.get(0);
    if digest(&raw) != row.get::<_, String>(1) {
        return Err(invalid());
    }
    let input = compile_source(&raw)?;
    if !row.get::<_, bool>(2) {
        gate(t, &input).await?;
    }
    if !matches(input, m)? {
        return Err(invalid());
    }
    Ok(())
}
#[cfg(unix)]
async fn exchange(challenge: &str, src: &[u8]) -> Res<Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let path = isolated::socket_for("BUILDER_RUST_SOCKET").map_err(|_| NODE)?;
    let mut wire = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|_| NODE)?;
    wire.write_u32(src.len() as u32).await.map_err(|_| NODE)?;
    wire.write_all(challenge.as_bytes())
        .await
        .map_err(|_| NODE)?;
    wire.write_all(src).await.map_err(|_| NODE)?;
    let len = wire.read_u32().await.map_err(|_| NODE)?;
    if len > 525_312 {
        return Err(NODE);
    }
    let mut data = vec![0u8; len as usize];
    wire.read_exact(&mut data).await.map_err(|_| NODE)?;
    serde_json::from_slice(&data).map_err(|_| NODE)
}
#[cfg(not(unix))]
async fn exchange(_challenge: &str, _src: &[u8]) -> Res<Value> {
    Err(NODE)
}
pub(super) async fn monitor(pool: Pool) {
    loop {
        let nonce = digest(secret().as_bytes());
        if let Ok(Ok(reply)) =
            tokio::time::timeout(Duration::from_secs(4), exchange(&nonce, &[])).await
            && reply["challenge"] == nonce
            && reply["status"] == "ready"
            && reply["lock"] == LOCK
            && reply["sdk"] == GUEST
            && let Ok(db) = pool.get().await
        {
            let _ = db
                .execute(
                    "UPDATE hotel_instance SET rust_seen=clock_timestamp() WHERE allow_rust",
                    &[],
                )
                .await;
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}
async fn module(
    stage: &str,
    id: &str,
    src: &[u8],
    diagnostic: &mut Option<String>,
) -> Res<(Value, String)> {
    let challenge = digest(json!([stage, id, digest(src)]).to_string().as_bytes());
    let reply = tokio::time::timeout(Duration::from_secs(17), exchange(&challenge, src))
        .await
        .map_err(|_| Fault(504, "RUST_TIMEOUT"))??;
    if reply["challenge"] != challenge || reply["input"] != digest(src) {
        return Err(NODE);
    }
    match reply["status"].as_str() {
        Some("ok") => {}
        Some("RUST_TIMEOUT") => return Err(Fault(504, "RUST_TIMEOUT")),
        Some("RUST_SOURCE") => return Err(Fault(400, "RUST_SOURCE")),
        Some("RUST_LOCK") => return Err(Fault(400, "RUST_LOCK")),
        Some("RUST_OUTPUT") => return Err(Fault(400, "RUST_OUTPUT")),
        Some("RUST_FAILED") => return Err(Fault(400, "RUST_FAILED")),
        Some(s)
            if s.len() == 5 && s.starts_with('E') && s[1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            *diagnostic = Some(s.to_owned());
            return Err(Fault(400, "RUST_FAILED"));
        }
        _ => return Err(NODE),
    }
    let body = reply["wasm"].as_str().ok_or(NODE)?;
    let bytes = URL_SAFE_NO_PAD.decode(body).map_err(|_| NODE)?;
    if bytes.len() > 384 * 1024
        || reply["sha256"] != digest(&bytes)
        || reply["sdk"] != GUEST
        || reply["lock"] != LOCK
    {
        return Err(NODE);
    }
    Ok((
        json!({"toolchain":"1.100.1","target":"wasm32-unknown-unknown","lock":LOCK,"sdk":GUEST,"source":digest(src),"wasm":digest(&bytes)}),
        body.to_owned(),
    ))
}
pub(super) async fn assemble(
    input: &Value,
    stage: &str,
    recipe: &mut Value,
    diagnostic: &mut Option<String>,
) -> Res<Value> {
    let mut out = input.clone();
    if let Some(layers) = out.get_mut("layers").and_then(Value::as_object_mut) {
        for (id, l) in layers {
            if l["kind"] == "wasm" {
                recipe["layers"][id] = json!({"wasm":l["sha256"]});
            }
            if l["kind"] != "rust" {
                continue;
            }
            let src = URL_SAFE_NO_PAD
                .decode(l["body"].as_str().ok_or(invalid())?)
                .map_err(|_| invalid())?;
            let (record, body) = module(stage, id, &src, diagnostic).await?;
            l["kind"] = json!("wasm");
            l["body"] = json!(body);
            l["sha256"] = record["wasm"].clone();
            recipe["layers"][id] = record;
        }
    }
    let m = compile(&serde_json::to_vec(&out).map_err(|_| invalid())?)?;
    if !matches(input.clone(), &m)? {
        return Err(invalid());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(lib: &str, bindings: Option<&str>) -> Vec<u8> {
        let mut obj = json!({
            "format": "daydream.rust/1",
            "lock": LOCK,
            "sdk": "0.5.0",
            "toolchain": "1.100.1",
            "lib": lib,
        });
        if let Some(b) = bindings {
            obj["bindings"] = json!(b);
        }
        serde_json::to_vec(&obj).unwrap()
    }

    #[test]
    fn rejects_comment_injected_rust_directives_and_banned_idents() {
        assert!(valid(&pack("pub fn ok() -> i32 { 42 }", None)));
        assert!(valid(&pack(
            "include!(\"bindings.rs\"); pub fn ok() -> i32 { 1 }",
            Some("pub const X: i32 = 1;")
        )));
        // Exact include!("bindings.rs") disallowed without bindings field.
        assert!(!valid(&pack("include!(\"bindings.rs\");", None)));
        for bad in [
            "const S: &[u8] = include_bytes/*c*/!(\"/proc/self/mountinfo\");",
            "const S: &str = include_str/*a/*b*/c*/!(\"/etc/passwd\");",
            "#[path/*c*/=\"/etc/hosts\"] mod m;",
            "const E: &str = env // comment\n !(\"HOME\");",
            "const E: Option<&str> = option_env/*x*/!(\"SECRET\");",
            "#[link(name = \"c\")] extern \"C\" {}",
            "#[link_section = \".init_array\"] static X: usize = 0;",
            "macro_rules! sneaky { () => {} }",
            "include!(\"other.rs\");",
            "/* unclosed comment",
        ] {
            assert!(!valid(&pack(bad, Some("pub const X: i32 = 1;"))), "{bad}");
        }
    }
}
