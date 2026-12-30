use daydream_guest::{Value, json, module, request_service, service_result};

fn report(call: Value) -> Value {
    let action = call["name"].as_str().unwrap_or_default();
    let answer = match service_result(&call) {
        Some(v) => v,
        None => {
            return match action {
                "check.capacity" => request_service("env.getLimits", json!({})),
                "check.weather" => request_service(
                    "net.status",
                    json!({"provider":"instance","service":"weather"}),
                ),
                "check.trust" => request_service("secure.devices.status", json!({})),
                "check.location" => request_service(
                    "location.status",
                    json!({"mode":"once","precision":"coarse"}),
                ),
                _ => json!({"error":"UNSUPPORTED"}),
            };
        }
    };
    if answer.get("error").is_some() {
        return json!({"error":"UNAVAILABLE"});
    }
    // Only the summary crosses into the guest UI.
    let message = match action {
        "check.capacity" => format!(
            "可用计算槽位上限为 {}",
            answer["computeSlots"].as_u64().unwrap_or_default()
        ),
        "check.weather" => "实例已提供天气服务入口".to_owned(),
        "check.trust" => "已读取当前设备信任状态".to_owned(),
        "check.location" => "已读取定位可用性".to_owned(),
        _ => return json!({"error":"UNSUPPORTED"}),
    };
    json!({"value":{"message":message}})
}
module!(report);
