use daydream_guest::{Value, json, module};
module!(dispatch);
pub fn dispatch(call: Value) -> Value {
    let count = call["state"]["plays"].as_u64().unwrap_or(0);
    let active = call["state"]["playing"].as_bool().unwrap_or(false);
    let name = call["name"].as_str().unwrap_or_default();
    let (playing, plays) = match name {
        "music.status" => return json!({"value":{"playing":active,"plays":count}}),
        "music.play" => (true, count + u64::from(!active)),
        "music.pause" => (false, count),
        "music.export" => return json!({"value":{"history":[format!("{} 次播放",count)]}}),
        _ => return json!({"error":"UNSUPPORTED"}),
    };
    let state = json!({"playing":playing,"plays":plays});
    json!({"state":state,"value":state,"media":if playing{"play"}else{"pause"}})
}
