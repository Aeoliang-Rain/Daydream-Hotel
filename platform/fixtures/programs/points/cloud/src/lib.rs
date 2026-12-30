//! The hotel supplies all membership, calendar and reward inputs.
//! A guest cannot adjust a balance or issue a direct database request.
use daydream_guest::{Value, json, module};

fn award(call: Value) -> Value {
    let actor = &call["identity"];
    let state = &call["state"];
    if actor["member"].as_str().is_none()
        || actor["dream"].as_str().is_none()
        || actor["instance"].as_str().is_none()
        || actor["name"] != "points.claim"
        || call["input"] != json!({})
    {
        return json!({"error":"INVALID_CONTEXT"});
    }
    let first = state["claimed"] == false;
    let amount = if first {
        call["configuration"]["amount"].as_i64().unwrap()
    } else {
        0
    };
    let balance = state["balance"].as_i64().unwrap() + amount;
    json!({"value":{"balance":balance,"amount":amount,"awarded":first,"day":actor["day"]}})
}

module!(award);
