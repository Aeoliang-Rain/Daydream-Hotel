//! Count LF bytes incrementally. Only this run owns the temporary input.
use daydream_guest::{Value, json, module};
mod bindings;
use bindings::{op_scan_dbegin as begin, op_scan_dcancel as cancel, op_scan_dstep as step};
module!(dispatch);

fn sextet(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    } as u32)
}

fn scan(q: &Value) -> Option<Value> {
    if let Some(input) = begin::Input::parse(q) {
        let s = input.f_file;
        if s.is_empty() || s.len() > 10923 {
            return begin::fail("FILE_LIMIT");
        }
        let remainder = s.len() % 4;
        if remainder == 1 || !s.bytes().all(|c| sextet(c).is_some()) {
            return begin::fail("BAD_FILE");
        }
        let last = sextet(*s.as_bytes().last()?)?;
        if remainder == 2 && last & 15 != 0 || remainder == 3 && last & 3 != 0 {
            return begin::fail("BAD_FILE");
        }
        let mut answer = begin::Output {
            f_active: true,
            f_done: 0,
            f_lines: 0,
            f_total: (s.len() * 3 / 4) as i64,
        }
        .reply()?;
        answer["state"] = json!({"file":s,"pos":0,"lines":0});
        return Some(answer);
    }
    if cancel::Input::parse(q).is_some() {
        let mut answer = cancel::Output {
            f_active: false,
            f_done: 0,
            f_lines: 0,
            f_total: 0,
        }
        .reply()?;
        answer["state"] = json!({});
        return Some(answer);
    }
    step::Input::parse(q)?;
    let state = &q["state"];
    let Some(s) = state["file"].as_str() else {
        return step::fail("NO_TASK");
    };
    let start = usize::try_from(state["pos"].as_u64()?).ok()?;
    let end = start.checked_add(2048)?.min(s.len());
    let mut lines = state["lines"].as_i64()?;
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in s.get(start..end)?.bytes() {
        buffer = (buffer << 6) | sextet(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if (buffer >> bits) as u8 == b'\n' {
                lines = lines.checked_add(1)?
            }
        }
    }
    let more = end < s.len();
    let mut result = step::Output {
        f_active: more,
        f_done: (end * 3 / 4) as i64,
        f_total: (s.len() * 3 / 4) as i64,
        f_lines: lines,
    }
    .reply()?;
    result["state"] = if more {
        json!({"file":s,"pos":end,"lines":lines})
    } else {
        json!({})
    };
    Some(result)
}
pub fn dispatch(q: Value) -> Value {
    scan(&q).unwrap_or_else(|| json!({"error":"UNSUPPORTED"}))
}
