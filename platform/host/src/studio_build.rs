//! Local Studio builds consume bytes only. There is no file path, URL,
//! shell command, environment override or publication credential in this API.
use super::*;
use serde::Deserialize;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
mod container;
mod candidate;
pub(super) fn report_host(value: &mut Value) {
    if value["host"].is_object() {
        value["host"]["compileLocal"] = json!(installed().is_ok());
        value["host"]["tools"] = json!(true);
    }
}
const INVALID: &str = "RUST_SOURCE";
const PACKAGE: usize = 768 * 1024;
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn hash(data: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    lock: String,
    toolchain: String,
    sdk: String,
    lib: String,
    bindings: Option<String>,
}
fn strip_rust_comments(src: &str) -> Result<String, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut prev_ident = false;

    while i < len {
        let b = bytes[i];
        // Line comment: // ... \n
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            if i < len && bytes[i] == b'\n' {
                out.push('\n');
                i += 1;
            }
            prev_ident = false;
            continue;
        }
        // Nested block comment: /* ... /* ... */ ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(INVALID.into());
            }
            out.push(' ');
            prev_ident = false;
            continue;
        }
        // Raw string literal: r#"..."#, br#"..."#, cr#"..."#
        let raw_prefix = if !prev_ident && b == b'r' {
            Some(1usize)
        } else if !prev_ident && (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
            Some(2usize)
        } else {
            None
        };
        if let Some(prefix_len) = raw_prefix {
            let mut j = i + prefix_len;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                let mut closed = false;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < len && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            out.push_str(&src[i..k]);
                            i = k;
                            closed = true;
                            break;
                        }
                    }
                    j += 1;
                }
                if !closed {
                    return Err(INVALID.into());
                }
                prev_ident = false;
                continue;
            }
        }
        // Normal / byte / c string literal: "..."
        if b == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err(INVALID.into());
            }
            out.push_str(&src[start..i]);
            prev_ident = false;
            continue;
        }
        // Char / byte-char literal (`'...'` or `b'...'`), avoiding lifetimes like `'a`.
        let byte_char = !prev_ident && b == b'b' && i + 1 < len && bytes[i + 1] == b'\'';
        if byte_char || b == b'\'' {
            let quote = if byte_char { i + 1 } else { i };
            if quote + 1 < len && bytes[quote + 1] == b'\\' {
                if quote + 2 >= len {
                    return Err(INVALID.into());
                }
                let esc = bytes[quote + 2];
                let end_quote = match esc {
                    b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => quote + 3,
                    b'x' => {
                        if quote + 5 >= len
                            || !bytes[quote + 3].is_ascii_hexdigit()
                            || !bytes[quote + 4].is_ascii_hexdigit()
                        {
                            return Err(INVALID.into());
                        }
                        quote + 5
                    }
                    b'u' if !byte_char => {
                        if quote + 3 >= len || bytes[quote + 3] != b'{' {
                            return Err(INVALID.into());
                        }
                        let mut k = quote + 4;
                        let mut digits = 0usize;
                        while k < len && bytes[k] != b'}' {
                            if bytes[k].is_ascii_hexdigit() {
                                digits += 1;
                            } else if bytes[k] != b'_' {
                                return Err(INVALID.into());
                            }
                            k += 1;
                        }
                        if digits == 0 || digits > 6 || k >= len || bytes[k] != b'}' {
                            return Err(INVALID.into());
                        }
                        k + 1
                    }
                    _ => return Err(INVALID.into()),
                };
                if end_quote >= len || bytes[end_quote] != b'\'' {
                    return Err(INVALID.into());
                }
                out.push_str(&src[i..=end_quote]);
                i = end_quote + 1;
                prev_ident = false;
                continue;
            }
            if quote + 1 < len
                && let Some(ch) = src[quote + 1..].chars().next()
            {
                let next = quote + 1 + ch.len_utf8();
                if next < len
                    && bytes[next] == b'\''
                    && ch != '\''
                    && ch != '\n'
                    && ch != '\r'
                    && (!byte_char || ch.is_ascii())
                {
                    out.push_str(&src[i..=next]);
                    i = next + 1;
                    prev_ident = false;
                    continue;
                }
            }
            if byte_char {
                return Err(INVALID.into());
            }
        }
        let ch = src[i..].chars().next().ok_or_else(|| INVALID.to_owned())?;
        out.push(ch);
        prev_ident = ch.is_alphanumeric() || ch == '_';
        i += ch.len_utf8();
    }
    Ok(out)
}

fn strip_allowed_bindings_include(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if src[i..].starts_with("include") {
            let prev_ok = i == 0 || {
                let prev = src[..i].chars().next_back().unwrap();
                !prev.is_alphanumeric() && prev != '_'
            };
            if prev_ok {
                let mut j = i + "include".len();
                let skip_ws = |mut p: usize| {
                    while p < len && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    p
                };
                j = skip_ws(j);
                if j < len && bytes[j] == b'!' {
                    j = skip_ws(j + 1);
                    if j < len && bytes[j] == b'(' {
                        j = skip_ws(j + 1);
                        if src[j..].starts_with("\"bindings.rs\"") {
                            j = skip_ws(j + "\"bindings.rs\"".len());
                            if j < len && bytes[j] == b')' {
                                out.push(' ');
                                i = j + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn has_banned_identifier(s: &str) -> bool {
    s.split(|c: char| !c.is_alphanumeric() && c != '_').any(|part| {
        matches!(
            part,
            "include"
                | "include_str"
                | "include_bytes"
                | "env"
                | "option_env"
                | "path"
                | "link"
                | "link_section"
                | "link_args"
                | "link_arg"
                | "macro_rules"
        )
    })
}

fn parse(data: &[u8]) -> Result<Input, String> {
    if data.len() > 192 * 1024 {
        return Err("RUST_SOURCE_LIMIT".into());
    }
    let source: Input = serde_json::from_slice(data).map_err(|_| INVALID)?;
    if source.format != "daydream.rust/1"
        || source.toolchain != "1.100.1"
        || source.sdk != "0.7.0"
        || source.lock != "6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c"
    {
        return Err("RUST_LOCK".into());
    }
    // Reject other paths and environment reads before starting a process.
    // The real boundary remains the AppContainer even if a macro emits tokens.
    for (i, body) in std::iter::once(&source.lib)
        .chain(&source.bindings)
        .enumerate()
    {
        if body.is_empty() || body.contains('\0') {
            return Err(INVALID.into());
        }
        let mut stripped = strip_rust_comments(body)?;
        if i == 0 && source.bindings.is_some() {
            stripped = strip_allowed_bindings_include(&stripped);
        }
        let clean: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
        if clean.contains("path=")
            || has_banned_identifier(&stripped)
            || has_banned_identifier(&clean)
        {
            return Err(INVALID.into());
        }
    }
    Ok(source)
}
fn installed() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|_| "RUST_KIT")?;
    Ok(exe.parent().ok_or("RUST_KIT")?.join("studio-rust-1.100.1"))
}
fn build(
    raw: &str,
    test: Option<&Value>,
    kit: &std::path::Path,
    live: &AtomicBool,
) -> Result<Value, String> {
    if raw.len() > PACKAGE {
        return Err("PACKAGE_TOO_LARGE".into());
    }
    let mut m: Value = serde_json::from_str(raw).map_err(|_| INVALID)?;
    if m["format"] != "daydream.dream/1" || m["sdk"] != 5 || m["sdkVersion"] != "0.7.0" {
        return Err(INVALID.into());
    }
    let memory = m["requirements"]["memoryMiB"]
        .as_u64()
        .filter(|n| (1..=16).contains(n))
        .ok_or("INVALID_MODULE")?;
    let mut used = std::collections::BTreeSet::new();
    let actions = m["actions"].as_array().ok_or(INVALID)?;
    let chosen = if let Some(req) = test {
        if req.to_string().len() > 65536 || !req["name"].is_string() {
            return Err(INVALID.into());
        }
        Some(
            actions
                .iter()
                .find(|a| a["name"] == req["name"] && a.get("cloud").is_none())
                .ok_or("TRIAL_DENIED")?
                .clone(),
        )
    } else {
        None
    };
    let layers = m
        .get_mut("layers")
        .and_then(Value::as_object_mut)
        .filter(|l| l.len() <= 10)
        .ok_or(INVALID)?;
    let mut trial = None;
    for (id, layer) in layers {
        if !live.load(Ordering::Acquire) {
            return Err("CANCELLED".into());
        }
        let mut bytes = URL_SAFE_NO_PAD
            .decode(layer["body"].as_str().ok_or(INVALID)?)
            .map_err(|_| INVALID)?;
        if hash(&bytes) != layer["sha256"] {
            return Err("LAYER_DIGEST_MISMATCH".into());
        }
        let role = layer["role"].as_str().ok_or(INVALID)?.to_owned();
        if role == "frontend" && layer["kind"] == "js" {
            continue;
        }
        if !matches!(role.as_str(), "local" | "cloud") || !used.insert(role.clone()) {
            return Err(INVALID.into());
        }
        match layer["kind"].as_str() {
            Some("rust") => {
                let source = parse(&bytes)?;
                bytes = container::compile(kit, &source.lib, source.bindings.as_deref(), live)?;
                layer["kind"] = json!("wasm");
                layer["sha256"] = json!(hash(&bytes));
                layer["body"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
            }
            Some("wasm") => {}
            _ => return Err(INVALID.into()),
        }
        let machine = device_runtime::Machine::compile(&bytes, memory)?;
        if let (Some(request), Some(action)) = (test, &chosen)
            && action["layer"] == *id
            && role == "local"
        {
            if !device_runtime::matches(&action["input"], &request["input"]) {
                return Err("TRIAL_INPUT".into());
            }
            let call = json!({"name":action["name"],"input":request["input"],"state":request["state"],"revision":0});
            let (reply, _) = machine.run(Some(&call))?;
            if !device_runtime::matches(&action["output"], &reply["value"]) {
                return Err("TRIAL_OUTPUT".into());
            }
            trial = Some(reply["value"].clone());
        }
    }
    if test.is_some() && trial.is_none() {
        return Err("TRIAL_DENIED".into());
    }
    let package = m.to_string();
    if package.len() > PACKAGE {
        return Err("PACKAGE_TOO_LARGE".into());
    }
    Ok(json!({"package":package,"trial":trial,"source":hash(raw.as_bytes())}))
}
struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
fn studio(c: &mut Option<Connection>) -> Outcome<&mut Connection> {
    c.as_mut()
        .filter(|c| c.session.is_some() && !c.disconnected && c.binding.owner.is_some())
        .ok_or_else(signed_out)
}
pub(super) async fn native(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    task(s, Some(h), None, d).await
}
pub(super) async fn agent(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(d): Json<Value>,
) -> Outcome<Json<Value>> {
    automation::studio::transport(&s, &h)?;
    validate_tool_input(&d)?;
    task(s, None, Some(h), d).await
}
fn validate_tool_input(d: &Value) -> Outcome<()> {
    let fields = d.as_object().ok_or_else(bad)?;
    let exact = |keys: &[&str]| fields.len() == keys.len() && keys.iter().all(|k| fields.contains_key(*k));
    let valid = match d["op"].as_str() {
        Some("pair") => exact(&["op","caller"]),
        Some("revoke") => exact(&["op"]),
        Some("capabilities") => exact(&["op","dream","digest"]),
        Some("publish") => exact(&["op","dream","digest","base","policy"]),
        Some("compile") => {
            exact(&["op","source"]) || (exact(&["op","source","trial"])
                && d["trial"].as_object().is_some_and(|input| {
                    input.keys().all(|k| matches!(k.as_str(),"name"|"input"|"state"))
                        && d["trial"]["name"].as_str().is_some_and(|name| !name.is_empty())
                        && d["trial"]["input"].is_object()
                }))
        }
        _ => false,
    };
    if !valid { return Err(bad()); }
    Ok(())
}
async fn task(
    s: Shared,
    native: Option<HeaderMap>,
    agent: Option<HeaderMap>,
    d: Value,
) -> Outcome<Json<Value>> {
    if s.product != "studio" {
        return Err(bad());
    }
    let op = d["op"].as_str().ok_or_else(bad)?;
    if let Some(h) = &agent && matches!(op, "capabilities" | "publish") {
        return candidate::run(&s, h, &d).await;
    }
    let mut lock = s.connection.lock().await;
    let c = studio(&mut lock)?;
    let session = c.session_gen;
    if let Some(h) = &native {
        check(&s, h)?;
        c.binding.verify(h)?;
        if matches!(op, "allow" | "allowCandidate") {
            let prompt = c.automation.studio_prompt(op, &d, session)?;
            let context = c.binding.generation.clone();
            let details = format!("酒店 {}\n账号 {}\n{prompt}", c.entry, c.binding.owner.as_deref().ok_or_else(signed_out)?);
            drop(lock);
            if !crate::choices::confirm_action("造梦空间 · 授权开发工具", &details).await {
                return Err(fail(StatusCode::FORBIDDEN, "TOOL_REFUSED"));
            }
            let mut lock = s.connection.lock().await;
            check(&s, h)?;
            let c = studio(&mut lock)?;
            c.binding.verify(h)?;
            if c.binding.generation != context || c.session_gen != session ||
                c.automation.studio_prompt(op, &d, session)? != prompt {
                return Err(signed_out());
            }
            return c.automation.studio_console(op, &d, session).map(Json);
        }
        if op != "compile" {
            return c.automation.studio_console(op, &d, session).map(Json);
        }
    } else if let Some(h) = &agent {
        if op != "compile" {
            return c.automation.studio_manage(h, &d).map(Json);
        }
    } else {
        return Err(bad());
    }
    let raw = d["source"]
        .as_str()
        .filter(|raw| raw.len() <= PACKAGE)
        .ok_or_else(bad)?
        .to_owned();
    let trial = d.get("trial").cloned();
    let context = c.binding.generation.clone();
    static SLOT: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let slot = SLOT
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(1)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| fail(StatusCode::TOO_MANY_REQUESTS, "RUST_BUSY"))?;
    let (key, live) = if let Some(h) = &agent {
        let (key, live) = c.automation.studio_start(h, &hash(raw.as_bytes()), session)?;
        (Some(key), live)
    } else {
        (None, Arc::new(AtomicBool::new(true)))
    };
    drop(lock);
    let cancel = Cancel(live.clone());
    let answer = tokio::task::spawn_blocking(move || {
        let _permit = slot;
        build(&raw, trial.as_ref(), &installed()?, &live)
    })
    .await
    .map_err(|_| upstream())?;
    let mut lock = s.connection.lock().await;
    let c = studio(&mut lock)?;
    if c.binding.generation != context || c.session_gen != session {
        return Err(signed_out());
    }
    if let Some(h) = &native {
        check(&s, h)?;
        c.binding.verify(h)?;
    }
    if let Some(id) = key {
        c.automation.studio_end(&id, &cancel.0, answer.is_ok())?
    }
    answer
        .map(Json)
        .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, &e))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn input(lib: &str, bindings: Option<&str>) -> String {
        let mut m: Value =
            serde_json::from_slice(include_bytes!("../../fixtures/programs/notes/dream.json")).unwrap();
        let src=json!({"format":"daydream.rust/1","sdk":"0.7.0","toolchain":"1.100.1","lock":"6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c","lib":lib,"bindings":bindings}).to_string();
        let layer = &mut m["layers"]["notebook"];
        layer["kind"] = json!("rust");
        layer["body"] = json!(URL_SAFE_NO_PAD.encode(src.as_bytes()));
        layer["sha256"] = json!(hash(src.as_bytes()));
        m.to_string()
    }
    #[test]
    fn tools_cannot_pick_a_login_command_or_supply_approvals() {
        assert!(validate_tool_input(&json!({"op":"pair","caller":"Test"})).is_ok());
        assert!(validate_tool_input(&json!({"op":"pair","caller":"Test","login":true})).is_err());
        assert!(validate_tool_input(&json!({"op":"allowCandidate"})).is_err());
        assert!(validate_tool_input(&json!({"op":"compile","source":"{}", "trial":{"name":"notes.list","input":{}}})).is_ok());
        assert!(validate_tool_input(&json!({"op":"compile","source":"{}", "trial":{"name":"notes.list","input":{},"command":"publish"}})).is_err());
    }
    #[test]
    fn restricted_sources() {
        let scratch = std::path::Path::new(".");
        for bad in [
            "include_str!(\"/etc/passwd\")",
            "include_bytes/*c*/!(\"/proc/self/mountinfo\")",
            "mod unrelated; #[path = \"../escape\"] mod util;",
            "#[path/*c*/=\"C:/Windows/win.ini\"] mod m;",
            "#[path // comment\n = \"C:/Windows/win.ini\"] mod m;",
            "/* outer /* nested */ still */ #[path=\"x\"] mod m;",
            "/* unclosed comment pub fn ok() {}",
            "pub macro_rules! evil { () => {} }",
            "#[link/*c*/(name = \"kernel32\")] extern \"C\" {}",
            "let _ = ('\\'','\"'); let _ = include_bytes!(\"/proc/self/mountinfo\"); let _ = ('\\'','\"');",
            "let _ = ('\\\\','\"'); let _ = include_bytes!(\"/proc/self/mountinfo\"); let _ = ('\\\\','\"');",
            "let _ = (b'\\'',b'\"'); let _ = include_bytes!(\"/proc/self/mountinfo\"); let _ = (b'\\'',b'\"');",
            "let _ = '\\\ninclude_bytes!(\"/proc/self/mountinfo\");",
            "env!(\"PATH\")",
            "include!(\"/opt/bindings.rs\")",
        ] {
            assert_eq!(
                build(&input(bad, None), None, scratch, &AtomicBool::new(true)).unwrap_err(),
                INVALID,
                "expected rejection for: {bad}"
            );
        }
        // Legitimate include!("bindings.rs") with comments is still accepted by parse().
        let ok_src = json!({
            "format": "daydream.rust/1",
            "sdk": "0.7.0",
            "toolchain": "1.100.1",
            "lock": "6ad99102fd83b0c1cf69821b35e4a3f232d018f82de55213662971301712e00c",
            "lib": "// safe comment mentioning path and include_bytes\ninclude!(\"bindings.rs\");\npub fn demo() { let s = \"http://example.invalid/*not-a-comment*/\"; let _ = s; }",
            "bindings": "/* nested /* comment */ ok */ pub const V: u32 = 1;"
        })
        .to_string();
        assert!(parse(ok_src.as_bytes()).is_ok());
        assert_eq!(
            build(
                &input("pub fn empty(){}", None),
                None,
                scratch,
                &AtomicBool::new(false)
            )
            .unwrap_err(),
            "CANCELLED"
        );
    }
    #[test]
    fn actual_kit() {
        let Some(path) = std::env::var_os("TEST_STUDIO_KIT") else {
            return;
        };
        let source = input(
            &format!(
                "mod bindings;\n{}",
                include_str!("../../fixtures/programs/notes/local/src/lib.rs")
            ),
            Some("pub const V:u32=1;"),
        );
        let expected =
            json!({"name":"notes.append","input":{"text":"demo"},"state":{"lines":["other"]}});
        let result = build(
            &source,
            Some(&expected),
            std::path::Path::new(&path),
            &AtomicBool::new(true),
        )
        .unwrap();
        assert_eq!(result["trial"]["lines"], json!(["other", "demo"]));
        assert_ne!(result["package"], source);
        println!("Studio Windows compiler, bindings, isolated guest ABI and local trial OK");
    }
}
