//! Encrypted local folders. A transfer lives only in the active, verified
//! runtime and never creates a plaintext staging file. The host atomically
//! replaces the protected descriptor and its DHCM1 file as a single unit.
use super::*;

const CHUNK: usize = 512 * 1024;
const MAX: usize = 16 * 1024 * 1024;
const DAMAGED: &str = "ENCRYPTED_OBJECT_UNREADABLE";

pub(super) struct Transfer {
    _slot: OwnedSemaphorePermit,
    key: String,
    ticket: String,
    expires: Instant,
    offset: usize,
    bytes: Vec<u8>,
    total: usize,
    parent: Option<String>,
    write: bool,
}
fn header(body: &[u8]) -> Result<()> {
    let size = |i: usize| u32::from_be_bytes(body[i..i + 4].try_into().unwrap()) as usize;
    if body.len() < 14
        || body.len() > MAX
        || &body[..5] != b"DHCM1"
        || body[5] > 1
        || size(6) < 29
        || size(6) > MAX
        || size(10) > 256 * 1024
        || (body[5] == 0 && size(10) != 0)
        || (body[5] == 1 && size(10) < 29)
        || 14 + size(6) + size(10) != body.len()
    {
        return Err(DAMAGED);
    }
    Ok(())
}
pub(super) fn applies(resource: &Value, op: &Value) -> bool {
    resource["kind"] == "folder"
        && resource["encrypted"] == true
        && matches!(
            op["kind"].as_str(),
            Some("pick" | "preview" | "part" | "finish" | "cancel" | "remove")
        )
}
fn slot() -> Result<OwnedSemaphorePermit> {
    static FILES: OnceLock<Arc<Semaphore>> = OnceLock::new();
    FILES
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| "FILE_BUSY")
}
pub(super) fn access(
    active: &mut Option<Transfer>,
    journal: &dyn Journal,
    dream: &str,
    folder: &str,
    object: &str,
    op: &Value,
) -> Result<Value> {
    // Keep the legacy digest intact. The host uses the opaque prefix to
    // account all folders of the same verified dream together.
    let owner = digest(dream.as_bytes());
    let object_key = digest(format!("{folder}/{object}").as_bytes());
    let name = format!("{owner}-{object_key}");
    let command = text(op, "kind")?;
    if command == "remove" {
        let expected = Uuid::parse_str(text(op, "revision")?)
            .map_err(|_| DENIED)?
            .to_string();
        *active = None;
        journal.replace_file(&name, Some(&expected), None)?;
        return Ok(json!({"removed":true}));
    }
    if command == "pick" || command == "preview" {
        *active = None;
        let mut state = Transfer {
            _slot: slot()?,
            key: name,
            ticket: key(),
            expires: Instant::now(),
            offset: 0,
            bytes: vec![],
            total: 0,
            parent: None,
            write: command == "pick",
        };
        let mut result = json!({"transfer":state.ticket});
        if state.write {
            let n = op["size"].as_u64().ok_or(DENIED)?;
            if n > MAX as u64 || n < 43 {
                return Err("OBJECT_LIMIT");
            }
            state.total = n as usize;
            if !op["parent"].is_null() {
                state.parent = Some(
                    Uuid::parse_str(text(op, "parent")?)
                        .map_err(|_| DENIED)?
                        .to_string(),
                );
            }
        } else {
            let (meta, bytes) = journal.read_file(&state.key)?;
            header(&bytes)?;
            if !op["revision"].is_null() && op["revision"] != meta["revision"] {
                return Err("LOCAL_WRITE_CONFLICT");
            }
            state.total = bytes.len();
            state.bytes = bytes;
            result["size"] = json!(state.total);
            result["value"] = meta["value"].clone();
            result["revision"] = meta["revision"].clone();
        }
        *active = Some(state);
        return Ok(result);
    }
    let mut state = active.take().ok_or(DENIED)?;
    if state.key != name || op["transfer"] != state.ticket || state.expires.elapsed() > LIFETIME {
        return Err(DENIED);
    }
    if command == "cancel" {
        return Ok(json!({}));
    }
    if command == "finish" {
        if !state.write || state.total != state.offset {
            return Err(DAMAGED);
        }
        header(&state.bytes)?;
        let value = &op["value"];
        if !value.is_object() || serde_json::to_vec(value).map_err(|_| INVALID)?.len() > 65536 {
            return Err(INVALID);
        }
        let revision = key();
        let meta = json!({"revision":revision,"value":value});
        journal.replace_file(
            &state.key,
            state.parent.as_deref(),
            Some((&meta, &state.bytes)),
        )?;
        return Ok(json!({"revision":revision}));
    }
    if command != "part"
        || op["offset"].as_u64() != Some(state.offset as u64)
        || state.offset == state.total
    {
        return Err(DAMAGED);
    }
    let amount = CHUNK.min(state.total - state.offset);
    let mut response = json!({});
    if state.write {
        let chunk = text(op, "data")?;
        if chunk.len() > (CHUNK * 4).div_ceil(3) {
            return Err("OBJECT_LIMIT");
        }
        let data = URL_SAFE_NO_PAD.decode(chunk).map_err(|_| DAMAGED)?;
        if data.len() != amount {
            return Err(DAMAGED);
        }
        state.bytes.extend_from_slice(&data);
    } else {
        response["data"] =
            json!(URL_SAFE_NO_PAD.encode(&state.bytes[state.offset..state.offset + amount]));
    }
    state.offset += amount;
    if state.write || state.offset < state.total {
        *active = Some(state)
    }
    Ok(response)
}

const LIFETIME: Duration = Duration::from_secs(90);
// A cancelled channel drops the transfer immediately. Also reclaim abandoned
// transfers when a renderer goes silent without sending detach or cancel.
pub(super) fn expire(run: &Arc<Mutex<Running>>, ticket: &str) {
    let owner = Arc::downgrade(run);
    let expected = ticket.to_owned();
    tokio::spawn(async move {
        tokio::time::sleep(LIFETIME).await;
        let _ = tokio::task::spawn_blocking(move || {
            let Some(owner) = owner.upgrade() else { return };
            if let Ok(mut active) = owner.lock()
                && active
                    .transfer
                    .as_ref()
                    .is_some_and(|t| t.ticket == expected)
            {
                active.transfer = None;
            }
        })
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Empty;
    impl Journal for Empty {
        fn read(&self, _: &str) -> Result<(u64, Value)> {
            panic!("no descriptor before consent")
        }
        fn commit(&self, _: &str, _: u64, _: &Value) -> Result<()> {
            panic!("no record side path")
        }
        fn replace_file(&self, _: &str, _: Option<&str>, _: Option<(&Value, &[u8])>) -> Result<()> {
            panic!("no partial file published")
        }
    }
    #[test]
    fn cancelled_incomplete_expired_or_cross_object_stream_is_abandoned() {
        let mut active = None;
        let object = key();
        let pick = |a: &mut Option<Transfer>| {
            access(
                a,
                &Empty,
                "dream",
                "folder",
                &object,
                &json!({"kind":"pick","size":43}),
            )
            .unwrap()["transfer"]
                .clone()
        };
        for (op, other, expired) in [
            ("cancel", false, false),
            ("part", true, false),
            ("part", false, true),
            ("part", false, false),
            ("finish", false, false),
        ] {
            let ticket = pick(&mut active);
            if expired {
                active.as_mut().unwrap().expires = Instant::now() - Duration::from_secs(95)
            }
            let path = if other { key() } else { object.clone() };
            let reply = access(
                &mut active,
                &Empty,
                "dream",
                "folder",
                &path,
                &json!({"kind":op,"transfer":ticket,"offset":0,"data":"AQ"}),
            );
            if other || expired {
                assert_eq!(reply, Err(DENIED))
            } else if op == "cancel" {
                assert!(reply.is_ok())
            } else {
                assert_eq!(reply, Err(DAMAGED))
            }
            assert!(active.is_none());
            assert_eq!(
                access(
                    &mut active,
                    &Empty,
                    "dream",
                    "folder",
                    &object,
                    &json!({"kind":"part","transfer":ticket,"offset":0})
                ),
                Err(DENIED)
            );
        }
        let ticket = pick(&mut active);
        access(&mut active,&Empty,"dream", "folder",&object,&json!({"kind":"part","transfer":ticket,"offset":0,"data":URL_SAFE_NO_PAD.encode([1;43])})).unwrap();
        assert_eq!(
            access(
                &mut active,
                &Empty,
                "dream",
                "folder",
                &object,
                &json!({"kind":"finish","transfer":ticket,"value":{}})
            ),
            Err(DAMAGED)
        );
        assert!(active.is_none());
        assert_eq!(
            access(
                &mut active,
                &Empty,
                "dream",
                "folder",
                &object,
                &json!({"kind":"pick","size":MAX+1})
            ),
            Err("OBJECT_LIMIT")
        );
    }
}
