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
pub(crate) struct Declaration {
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
    source: String,
    device: Device,
    background: bool,
}
fn required(m: &Value, probe: &Value) -> Res<(&'static str, Option<&'static str>)> {
    let req: Probe = serde_json::from_value(probe.clone()).map_err(|_| BAD)?;
    if !declarations(m)?.iter().any(|s| {
        s.layer == req.source && s.device == req.device && (!req.background || s.background)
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
    let revision: i64 = t
        .query_one("SELECT policy_revision FROM hotel_instance", &[])
        .await?
        .get(0);
    Ok(json!({"allowed":true,"revision":revision.to_string()}))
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
