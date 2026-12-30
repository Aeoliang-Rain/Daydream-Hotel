//! The hotel sees only the declared device class, never samples, platform
//! device IDs or screen/window identifiers. Playback cannot enable capture.
use super::{Fault, Res, control};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use uuid::Uuid;

const BAD: Fault = Fault(400, "INVALID_CAPTURE");
const DENY: Fault = Fault(403, "UNDECLARED_OPERATION");
#[derive(Deserialize, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
enum Device {
    Microphone,
    Camera,
    Screen,
}
impl Device {
    fn permissions(self) -> (&'static str, &'static str) {
        match self {
            Device::Microphone => ("captureMicrophone", "captureBackgroundMicrophone"),
            Device::Camera => ("captureCamera", "captureBackgroundCamera"),
            Device::Screen => ("captureScreen", "captureBackgroundScreen"),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Processor {
    layer: String,
    action: String,
    purpose: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Declaration {
    #[serde(default)]
    processor: Option<Processor>,
    layer: String,
    device: Device,
    background: bool,
    purpose: String,
}
fn declarations(m: &Value) -> Res<Vec<Declaration>> {
    let Some(raw) = m.get("capture") else {
        return Ok(Vec::new());
    };
    let entries: Vec<Declaration> = serde_json::from_value(raw.clone()).map_err(|_| BAD)?;
    let mut seen = std::collections::BTreeSet::new();
    if entries.len() > 30 {
        return Err(BAD);
    }
    for spec in &entries {
        if let Some(p) = &spec.processor {
            let layer = &m["layers"][&p.layer];
            let frontend = &m["layers"][&spec.layer];
            if layer["role"] != "local" || layer["kind"] != "wasm"
                || m["requirements"].get("localState").is_some()
                || frontend["requires"][&p.layer]!=layer["interface"]
                || !frontend["allow"].as_array().is_some_and(|a|a.iter().any(|v|v==&p.action))
                || p.purpose.trim()!=p.purpose || !(4..=160).contains(&p.purpose.chars().count())
                || p.purpose.chars().any(|c|c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
                || !m["actions"].as_array().is_some_and(|actions| actions.iter().any(|a|
                    a["name"]==p.action && a["layer"]==p.layer && a["permission"]=="compute"
                    && a["risk"]=="low" && a["version"]==1
                    && a["audience"]==json!(["ui"])
                    && a["input"]==json!({"bytesBase64":"string","sequence":"integer","mime":"string"})
                )) { return Err(BAD); }
        }
        if m["layers"][&spec.layer]["role"]!="frontend"||!seen.insert((&spec.layer,spec.device))||
   spec.purpose.trim()!=spec.purpose||!(4..=160).contains(&spec.purpose.chars().count())||
   spec.purpose.chars().any(|c|c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')){
   return Err(BAD)
  }
    }
    Ok(entries)
}
pub(crate) fn validate(m: &Value) -> Res<()> {
    declarations(m).map(drop)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    #[serde(default)]
    processor: Option<String>,
    source: String,
    device: Device,
    background: bool,
}
fn required(m: &Value, probe: &Value) -> Res<(&'static str, Option<&'static str>)> {
    let req: Probe = serde_json::from_value(probe.clone()).map_err(|_| BAD)?;
    if !declarations(m)?.iter().any(|s| {
        s.layer == req.source
            && s.device == req.device
            && (!req.background || s.background)
            && s.processor.as_ref().map(|p| &p.layer) == req.processor.as_ref()
    }) {
        return Err(DENY);
    }
    let (start, extra) = req.device.permissions();
    Ok((start, req.background.then_some(extra)))
}

pub(crate) async fn check(
    t: &Transaction<'_>,
    uid: Uuid,
    app: Uuid,
    m: &Value,
    probe: &Value,
) -> Res<Value> {
    let (start, extra) = required(m, probe)?;
    control::allowed(t, uid, Some(app), start).await?;
    if let Some(background) = extra {
        control::allowed(t, uid, Some(app), background).await?;
    }
    let mut caps = vec![start];
    if let Some(background) = extra { caps.push(background); }
    let revision = control::device_revision(t, uid, app, &caps, 0).await?;
    Ok(json!({"allowed":true,"revision":revision}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capture_is_scoped_to_one_frontend_and_its_own_device() {
        let mut m = json!({"layers":{"main":{"role":"frontend"},"other":{"role":"frontend"}},"capture":[{"layer":"main","device":"microphone","purpose":"记录自己的声音","background":false}]});
        let mut probe = json!({"source":"main","device":"microphone","background":false});
        assert_eq!(required(&m, &probe).unwrap(), ("captureMicrophone", None));
        probe["background"] = json!(true);
        assert!(required(&m, &probe).is_err());
        m["capture"][0]["background"] = json!(true);
        assert_eq!(
            required(&m, &probe).unwrap().1,
            Some("captureBackgroundMicrophone")
        );
        for device in ["screen", "camera", "audio", "playback"] {
            probe["device"] = json!(device);
            assert!(required(&m, &probe).is_err());
        }
        probe["device"] = json!("microphone");
        probe["source"] = json!("other");
        assert!(required(&m, &probe).is_err());
        probe["source"] = json!("main");
        probe["automaticDevice"] = json!(true);
        assert!(required(&m, &probe).is_err());
        let duplicate = m["capture"][0].clone();
        m["capture"].as_array_mut().unwrap().push(duplicate);
        assert!(validate(&m).is_err());
    }
}

#[cfg(test)]
mod processor_tests {
    use super::*;
    #[test]
    fn signed_processor_requires_a_separate_declaration_and_matching_receiver() {
        let mut m = json!({
            "layers":{"ui":{"role":"frontend","requires":{"asr":1},"allow":["speech.packet"]},"asr":{"role":"local","kind":"wasm","interface":1}},
            "actions":[{"name":"speech.packet","layer":"asr","version":1,"risk":"low","permission":"compute","audience":["ui"],
                "input":{"bytesBase64":"string","sequence":"integer","mime":"string"}}],
            "capture":[{"device":"microphone","layer":"ui","purpose":"记录口述文字","background":false}]
        });
        let mut query = json!({"device":"microphone","source":"ui","background":false});
        assert!(required(&m, &query).is_ok());
        query["processor"] = json!("asr");
        assert!(required(&m, &query).is_err());
        m["capture"][0]["processor"] =
            json!({"layer":"asr","purpose":"在设备端转换为文字","action":"speech.packet"});
        assert!(required(&m, &query).is_ok());
        for (field, value) in [
            ("source", json!("other")),
            ("device", json!("camera")),
            ("background", json!(true)),
            ("processor", Value::Null),
            ("processor", json!("not-asr")),
        ] {
            let mut other = query.clone();
            other[field] = value;
            assert!(required(&m, &other).is_err());
        }
        for (field, value) in [("layer", "ui"), ("purpose", ""), ("action", "other.action")] {
            let mut broken = m.clone();
            broken["capture"][0]["processor"][field] = json!(value);
            assert!(validate(&broken).is_err());
        }
        m["actions"][0]["audience"] = json!(["ai", "ui"]);
        assert!(validate(&m).is_err());
    }
}
