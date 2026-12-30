use super::*;
use ::windows::{
    Data::Xml::Dom::XmlDocument,
    Foundation::DateTime,
    UI::Notifications::{
        NotificationSetting, ScheduledToastNotification as Schedule, ToastNotification,
        ToastNotificationManager as Manager,
    },
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    core::{HSTRING, Result as WinResult},
};
const WINDOWS_EPOCH: i64 = 11644473600;
pub(super) fn apply(job: &Value) -> Result<Value, ()> {
    // SAFETY: initialize only this blocking worker, balancing every successful
    // call after the last apartment-bound notification object has been dropped.
    unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.map_err(|_| ())?;
    let result = operate(job);
    unsafe { RoUninitialize() };
    #[cfg(test)]
    if let Err(e) = &result {
        eprintln!("WinRT notification error {e:?}")
    }
    result.map_err(|_| ())
}
fn operate(j: &Value) -> WinResult<Value> {
    let preview = std::env::current_exe().ok().is_some_and(|p| {
        p.file_stem()
            .is_some_and(|s| s.to_string_lossy().ends_with("-preview"))
    });
    let app_id = HSTRING::from(if preview {
        "org.daydream.hotel.preview"
    } else {
        "org.daydream.hotel"
    });
    let notifier = Manager::CreateToastNotifierWithId(&app_id)?;
    // A desktop AUMID may be installed before its first notification
    // setting is materialized. Report that state separately from permission.
    let setting = || -> WinResult<&'static str> {
        match notifier.Setting() {
            Ok(NotificationSetting::Enabled) => Ok("AUTHORIZED"),
            Ok(_) => Ok("SYSTEM_DENIED"),
            Err(e) if e.code() == ::windows::core::HRESULT(0x80070490_u32 as i32) => {
                Ok("SYSTEM_MANAGED")
            }
            Err(e) => Err(e),
        }
    };
    let op = j["op"].as_str().unwrap_or_default();
    let text = |name: &str| HSTRING::from(j[name].as_str().unwrap_or_default());
    if matches!(op, "status" | "permission") {
        let status = setting()?;
        return Ok(json!({"instant":status,"scheduled":status}));
    }
    let group = text("owner");
    // One tag per notification lets an individual cancellation remove
    // its own history item without affecting a different category or mode.
    let tag = text("id");
    let id = tag.clone();
    if matches!(op, "listScheduled" | "cancel" | "clear") {
        let pending = notifier.GetScheduledToastNotifications()?;
        let mut list = vec![];
        let all = op == "clear" && j["app"].is_null() && j["basis"].is_null();
        let Some(ids) = j["ids"].as_array() else { return Ok(Value::Null); };
        for item in pending {
            if item.Group()? != group { continue; }
            let current = item.Id()?;
            if !all && !ids.iter().any(|id| id == &current.to_string()) { continue; }
            if op == "listScheduled" {
                list.push(json!({"id":current.to_string(),"at":item.DeliveryTime()?.UniversalTime/10_000_000-WINDOWS_EPOCH}))
            } else if op == "clear" || id == current {
                notifier.RemoveFromSchedule(&item)?
            }
        }
        if matches!(op, "clear" | "cancel") {
            if all {
                Manager::History()?.RemoveGroupWithId(&group, &app_id)?
            } else {
                for current in ids.iter().filter_map(Value::as_str) {
                    Manager::History()?.RemoveGroupedTagWithId(&HSTRING::from(current), &group, &app_id)?;
                }
            }
        }
        return Ok(json!({"items":list}));
    }
    if setting()? == "SYSTEM_DENIED" {
        return Ok(Value::Null);
    }
    let doc = XmlDocument::new()?;
    // origin is built entirely from UUID prefixes by the broker.
    let origin = text("origin").to_string();
    if !origin
        .chars()
        .all(|c| c.is_ascii_hexdigit() || matches!(c, ' ' | '·'))
    {
        return Ok(Value::Null);
    }
    let target = j["target"].as_str().unwrap_or_default();
    if !crate::shortcut::valid_target(target) {
        return Ok(Value::Null);
    }
    let Some((ticket, _)) = target.split_once('.') else {
        return Ok(Value::Null);
    };
    if activation::parse_ticket(ticket).is_none() {
        return Ok(Value::Null);
    }
    let scheme = if preview {
        "daydream-hotel-preview"
    } else {
        "daydream-hotel"
    };
    doc.LoadXml(&HSTRING::from(format!(r#"<toast activationType="protocol" launch="{scheme}://notice/{ticket}"><visual><binding template="ToastGeneric"><text>白日梦酒店 · 新提醒</text><text>酒店 · 旅者 · 梦境</text><text>{origin}</text></binding></visual></toast>"#)))?;
    if op == "scheduled" {
        let at = j["at"].as_i64().unwrap_or_default();
        let scheduled = Schedule::CreateScheduledToastNotification(
            &doc,
            DateTime {
                UniversalTime: (at + WINDOWS_EPOCH) * 10_000_000,
            },
        )?;
        scheduled.SetId(&id)?;
        scheduled.SetTag(&tag)?;
        scheduled.SetGroup(&group)?;
        notifier.AddToSchedule(&scheduled)?;
        let mut accepted = false;
        for item in notifier.GetScheduledToastNotifications()? {
            if item.Id()? == id && item.Group()? == group && item.Tag()? == tag {
                accepted = true;
                break;
            }
        }
        if !accepted {
            return Ok(Value::Null);
        }
        return Ok(json!({"scheduled":true,"id":id.to_string(),"at":at}));
    }
    let item = ToastNotification::CreateToastNotification(&doc)?;
    item.SetTag(&tag)?;
    item.SetGroup(&group)?;
    notifier.Show(&item)?;
    Ok(json!({"sent":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires installed Windows application ID and Windows notifications enabled"]
    fn system_schedule_can_be_enumerated_and_cancelled() {
        let owner = compact(&Uuid::new_v4().to_string());
        let app = compact(&Uuid::new_v4().to_string());
        let id = compact(&Uuid::new_v4().to_string())[..12].to_owned();
        let at = stamp() + 86400;
        let mut job = json!({"op":"scheduled","owner":owner,"app":app,"id":id,"at":at,"origin":"ffffff · 123456 · abcdef","target":target("qa",activation::token())});
        let result = apply(&job);
        job["op"] = json!("listScheduled");
        job["ids"] = json!([id]);
        let items = apply(&job);
        let other = apply(
            &json!({"op":"listScheduled","app":app,"ids":[id],"owner":compact(&Uuid::new_v4().to_string())}),
        );
        job["op"] = json!("cancel");
        apply(&job).unwrap();
        job["op"] = json!("listScheduled");
        assert_eq!(apply(&job).unwrap()["items"], json!([]));
        assert_eq!(result.unwrap()["scheduled"], true);
        assert_eq!(items.unwrap()["items"], json!([{"id":id,"at":at}]));
        assert_eq!(other.unwrap()["items"], json!([]));
    }
}
