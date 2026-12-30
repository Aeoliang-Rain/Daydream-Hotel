use super::*;
use policy::{AccountRetention, LoginPermission, LoginPreset};

const DISABLED: Fault = Fault(403, "WEB_CAPABILITY_DISABLED");
const DENIED: Fault = Fault(403, "LOCAL_PERMISSION_DENIED");

const GROUPS: &[(&str, &str)] = &[
    ("dreams", "打开梦境与使用梦境大厅"),
    ("localCompute", "运行梦境本地模块"),
    ("localState", "读写梦境本地数据"),
    ("mediaPlayback", "媒体播放"),
    ("files", "选取和读取文件"),
    ("fileUpload", "上传文件到酒店"),
    ("notifications", "收发通知"),
    ("backgroundRun", "后台运行"),
    ("camera", "浏览器摄像头"),
    ("microphone", "浏览器麦克风"),
    ("clipboard", "浏览器剪贴板"),
    ("location", "浏览器定位"),
    ("screenCapture", "浏览器屏幕共享"),
    ("records", "读写酒店受管数据"),
    ("functions", "调用酒店云函数和已授权服务"),
    ("delegation", "跨梦境委托"),
    ("privacy", "访问另行授权的隐私数据"),
    ("network", "浏览器对外联网"),
    ("devices", "管理可信设备"),
    ("studio", "造梦空间业务"),
    ("admin", "酒店管理业务"),
];

pub(super) fn label(k: &str) -> &'static str {
    GROUPS.iter().find(|(key, _)| *key == k).map(|v| v.1).unwrap_or("")
}

pub(super) fn available(product: &str, architecture: &str, site: &str) -> BTreeSet<String> {
    let configured = env::var("WEB_CAPABILITIES").ok();
    site_groups(product, architecture, site, configured.as_deref())
}

fn site_groups(product: &str, architecture: &str, site: &str, configured: Option<&str>) -> BTreeSet<String> {
    let unrestricted = architecture == "browser" && site == "hotel" && configured.is_none();
    let mut groups = BTreeSet::new();
    let selected = configured.unwrap_or("").split(',').map(str::trim)
        .filter(|s| !s.is_empty()).collect::<Vec<_>>();
    assert!(selected.iter().all(|k| !label(k).is_empty()), "invalid WEB_CAPABILITIES");
    for &(group, _) in GROUPS {
        let applicable = match product {
            "studio" => matches!(group, "studio" | "devices" | "privacy"),
            "admin" => matches!(group, "admin" | "devices" | "privacy"),
            _ => !matches!(group, "studio" | "admin"),
        };
        if applicable && (unrestricted || selected.contains(&group)) {
            groups.insert(group.to_string());
        }
    }
    groups
}

#[derive(Clone)]
pub(in crate::client) struct Access {
    pub(super) enabled: BTreeSet<String>,
    pub(super) local: BTreeSet<LoginPermission>,
    pub(super) revoked: BTreeSet<LoginPermission>,
    pub(super) preset: LoginPreset,
    pub(super) retention: AccountRetention,
    pub(super) isolation: Option<String>,
    pub(super) visit: Option<String>,
    revision: Uuid,
    pub(super) attempt: Option<String>,
    pub(super) review: Uuid,
    review_expires: u64,
    cancelled: bool,
    changed: BTreeSet<LoginPermission>,
}

pub(super) fn for_permission(perm: LoginPermission) -> Option<&'static str> {
    Some(match perm {
        LoginPermission::Notifications => "notifications",
        LoginPermission::ForegroundCamera => "camera",
        LoginPermission::ForegroundMicrophone => "microphone",
        LoginPermission::SingleLocation | LoginPermission::ContinuousLocation => "location",
        LoginPermission::BackgroundRun => "backgroundRun",
        LoginPermission::ClipboardWrite => "clipboard",
        LoginPermission::LocalPrivacyRead => "privacy",
        LoginPermission::OutboundNetwork => "network",
        _ => return None,
    })
}

impl Access {
    pub(super) fn new(
        enabled: BTreeSet<String>, local: BTreeSet<LoginPermission>,
        preset: LoginPreset, retention: AccountRetention, isolation: Option<String>,
    ) -> Self {
        Self {
            enabled, local, preset, retention, isolation, visit: None,
            revoked: BTreeSet::new(), revision: Uuid::new_v4(),
            review: Uuid::new_v4(), review_expires:0, changed:BTreeSet::new(), cancelled:false,
            attempt:None,
        }
    }

    fn require(&self, key: &str) -> Res<()> {
        if self.enabled.contains(key) { Ok(()) } else { Err(DISABLED) }
    }
    fn device_management(&self, product: &str, cmd: &str, data: &Value) -> Option<Res<()>> {
        let review = if cmd == "openCloudManage" { data["kind"].as_str() } else { None };
        if matches!(cmd, "deviceRecoveries" | "recoverDevice") || review == Some("recovery") {
            // An operator reviews another user's device. The hotel independently
            // checks their role, recent authentication and personal confirmation.
            if product != "admin" { return Some(Err(DISABLED)); }
            return Some(self.require("admin").and_then(|_| self.require("devices")));
        }
        if matches!(cmd, "devices" | "beginDevice" | "confirmDevice" | "clearDevice")
            || matches!(review, Some("device" | "clearDevice"))
        {
            if product != "traveler" { return Some(Err(DISABLED)); }
            // Temporary keys live in the browser's per-visit worker. They can
            // never enroll as the first trusted device or modify retained keys.
            if cmd != "devices" && !self.retention.retain_device_keys {
                return Some(Err(DENIED));
            }
            return Some(self.require("devices"));
        }
        None
    }
    pub(in crate::client) fn expired_visit(&self, s: &Site, h: &HeaderMap) -> bool {
        self.visit.is_some() && !self.current(s,h)
    }
    pub(in crate::client) fn auto_login(&self) -> bool { self.retention.auto_login }
    pub(in crate::client) fn keep(&self) -> bool {
        self.retention.keep_logged_in && self.retention.remember_account
    }
    pub(in crate::client) fn remember(&self) -> bool { self.retention.remember_account }
    pub(in crate::client) fn current(&self, s: &Site, h: &HeaderMap) -> bool {
        self.visit.as_ref().is_some_and(|hash| cookie(h, &s.name("visit"))
            .is_ok_and(|v| ct_eq_str(&digest(v.as_bytes()), hash)))
    }
    pub(in crate::client) fn suspend(&mut self) {
        self.local.clear();
        self.revoked.clear();
        self.preset = if self.retention == AccountRetention::for_preset(LoginPreset::Personal) {
            LoginPreset::Personal
        } else { LoginPreset::Custom };
        self.visit = None;
        self.isolation = None;
        self.attempt = None;
        self.finish_review(true);
        self.revision = Uuid::new_v4();
    }
    pub(super) fn withdraw(&mut self, perm: LoginPermission) -> Res<()> {
        if !self.local.remove(&perm) { return Err(CHANGED); }
        self.revoked.insert(perm);
        self.changed.insert(perm);
        self.preset = LoginPreset::Custom;
        self.revision = Uuid::new_v4();
        Ok(())
    }
    pub(in crate::client) fn unchanged(&self, previous: &Self) -> bool {
        self.revision == previous.revision
    }
    pub(in crate::client) fn describe(&self, me: &mut Value) {
        let choices = &mut me["loginChoices"];
        choices["localAllowed"] = json!(self.local);
        // Withdrawn login shortcuts only. The operation's own policy is separate.
        choices["localDenied"] = json!(self.revoked);
        choices["retention"] = json!(self.retention);
        if choices["preset"] != "custom" { choices["preset"] = json!(self.preset); }
        choices["localPrivacy"] = json!(self.local.contains(&LoginPermission::LocalPrivacyRead));
        me["webCapabilities"] = json!(self.enabled);
    }
    pub(super) fn finish_review(&mut self, cancelled:bool) {
        self.cancelled = cancelled;
        self.review_expires = 0;
        self.review = Uuid::new_v4();
        if cancelled { self.changed.clear(); }
    }
    pub(in crate::client) fn management(&mut self, data: &Value) -> Res<Response> {
        if data.get("object").is_some() { return Err(Fault(403, "NATIVE_REQUIRED")); }
        if data["status"] != true {
            self.changed.clear();
            self.cancelled = self.local.is_empty();
            self.review = Uuid::new_v4();
            self.review_expires = if self.cancelled { 0 } else { now()+120 };
        } else if self.review_expires > 0 && self.review_expires <= now() {
            self.finish_review(true);
        }
        let state = if self.cancelled { "cancelled" }
            else if self.review_expires > 0 { "pending" }
            else { "completed" };
        Ok(Json(json!({
            "state":state,
            "changed":!self.changed.is_empty(),
            "revoked":self.changed,
            "url":"./client/permissions",
        })).into_response())
    }
    pub(in crate::client) fn check_package(&self, package: &Value) -> Res<()> {
        for feature in program::features(package) {
            capability(self,feature)?;
        }
        Ok(())
    }
    pub(in crate::client) fn studio(&self) -> Res<()> { self.require("studio") }
}

fn capability(access: &Access, k: &str) -> Res<()> {
    access.require(match k {
        "open" => "dreams",
        "read" | "write" => "records",
        "fileDelete" => "files",
        "localCompute" | "localState" | "mediaPlayback" | "fileUpload" => k,
        _ => return Err(DISABLED),
    })
}

fn device(request: &Value) -> Res<Option<(&'static str, Option<LoginPermission>)>> {
    let count = ["captureProbe", "locationProbe", "clipboardProbe"]
        .iter().filter(|k| request.get(**k).is_some()).count();
    if count > 1 { return Err(DENIED); }
    if let Some(probe) = request.get("captureProbe") {
        let (group, perm) = match probe["device"].as_str() {
            Some("camera") => ("camera", Some(LoginPermission::ForegroundCamera)),
            Some("microphone") => ("microphone", Some(LoginPermission::ForegroundMicrophone)),
            Some("screen") => ("screenCapture", None),
            _ => return Err(DENIED),
        };
        return Ok(Some((group, if probe["background"] == false { perm } else { None })));
    }
    if let Some(probe) = request.get("locationProbe") {
        let perm = match (probe["mode"].as_str(), probe["precision"].as_str()) {
            (Some("once"), Some("coarse")) => Some(LoginPermission::SingleLocation),
            (Some("foreground"), Some("coarse")) => Some(LoginPermission::ContinuousLocation),
            _ => None,
        };
        return Ok(Some(("location", perm)));
    }
    if let Some(probe) = request.get("clipboardProbe") {
        let perm = (probe["direction"] == "write").then_some(LoginPermission::ClipboardWrite);
        return Ok(Some(("clipboard", perm)));
    }
    Ok(None)
}

pub(in crate::client) fn device_answer(session: &Session, data: &Value, reply: &mut Value) -> Res<()> {
    let Some(access) = &session.web_access else { return Ok(()) };
    apply_device_login(access, data, reply)
}

fn apply_device_login(access: &Access, data: &Value, reply: &mut Value) -> Res<()> {
    if data["validationOnly"] != true { return Ok(()); }
    if let Some((group, perm)) = device(data)?
        && let Some(result) = reply["result"].as_object_mut()
    {
        access.require(group)?;
        // Preserve the hotel's operation decision. Loss of automatic approval
        // ends an automatic stream, while a fresh action can ask the traveler.
        let automatic = result.get("allowed") == Some(&json!(true))
            && perm.is_some_and(|v| access.local.contains(&v) && !access.revoked.contains(&v));
        result.insert("automaticDevice".into(), json!(automatic));
    }
    Ok(())
}

pub(in crate::client) fn check_access(
    s: &Site, actor: &Session, h: &HeaderMap, cmd: &str, data: &Value,
) -> Res<()> {
    let Some(route) = &actor.web_route else { return Ok(()) };
    let access = actor.web_access.as_ref().ok_or(EXPIRED)?;
    if cmd == "me" && let Some(attempt) = data.get("loginAttempt")
        && !attempt.as_str().zip(access.attempt.as_deref()).is_some_and(|(a,b)| ct_eq_str(a,b))
    { return Err(Fault(409,"LOGIN_SUPERSEDED")); }
    if h.get_all("x-daydream-route").iter().count() > 1 { return Err(CHANGED); }
    if (s.web.browser() && cmd != "me") || h.contains_key("x-daydream-route") {
        check(h, "x-daydream-route", &route.id).map_err(|_| CHANGED)?;
    }
    if let Some(result) = access.device_management(s.product, cmd, data) { return result; }
    if matches!(cmd,
        "me" | "deviceNotices" | "catalog" | "listingDetails" | "reviews" | "myReports"
        | "legalRead" | "legalRights" | "legalWithdraw" | "legalAccept" | "legalChoice"
        | "checkManagePrompt" | "manageLocalPermissions" | "cancelPrivacy" | "endPrivacyRun"
        | "close" | "permissions" | "revoke" | "capabilities" | "privacyPreferences"
        | "releaseNetwork" | "fileAbort"
    ) { return Ok(()); }
    if cmd == "openCloudManage" {
        match data["kind"].as_str() {
            None | Some("login" | "privacy" | "all") => return Ok(()),
            Some("payment" | "outboundSend") if s.product == "traveler" => return access.require("functions"),
            _ => {}
        }
    }
    if cmd == "pushDevice" && data["op"] == "forget" { return Ok(()); }
    if s.product != "traveler" { return access.require(s.product); }

    // Unknown business operations are not an implicit grant. New interfaces
    // must be assigned to an operator-controlled group before web exposure.
    let group = match cmd {
        "allowProgram" => {
            for cap in data["allow"].as_array().ok_or(DENIED)? {
                capability(access, cap.as_str().ok_or(DENIED)?)?;
            }
            "dreams"
        }
        "grant" => return capability(access, data["cap"].as_str().ok_or(DENIED)?),
        "check" => {
            if let Some((group, _)) = device(data)? { access.require(group)?; }
            for (k, group) in [
                ("delegationProbe", "delegation"), ("networkProbe", "network"),
                ("notificationProbe", "notifications"), ("backgroundProbe", "backgroundRun"),
                ("fileProbe", "files"), ("uploadProbe", "fileUpload"),
            ] {
                if data.get(k).is_some() { access.require(group)?; }
            }
            "dreams"
        }
        "local" | "peer" if s.web.browser() => return Err(Fault(403, "BROWSER_RUNTIME_REQUIRED")),
        "local" if matches!(data["method"].as_str(), Some("detach" | "release")) => return Ok(()),
        "local" if data["method"] == "resource" => "localState",
        "local" => "localCompute",
        "peer" => "delegation",
        "open" | "review" | "deleteReview" | "report" | "memberSettings" | "sdkPolicy" | "favorites"
        | "requestAccess" | "versionChannel" | "studioContent" => "dreams",
        "files" | "fileRead" | "fileDelete" | "fileList" => "files",
        "fileBegin" | "filePart" | "fileCommit" | "consentUpload" => "fileUpload",
        "read" | "write" | "delete" | "records" => "records",
        "listConnectors" | "connectorAccess" | "offerConnector" | "reviewConnector"
        | "setServiceKey" | "revokeServiceKey" | "connectorCharges" | "functionAccess"
        | "allowFunction" | "callFunction" => "functions",
        "roomDevice" if data.get("ref").is_none() => "records",
        "privacyRead" | "startPrivacyRun" | "checkPrivacyPrompt"
        | "sealed" | "roomDevice" | "syncPull" | "openCloudManage" => "privacy",
        "pushListen" | "pushDevice" | "pushInbox" => "notifications",
        "notifications" => {
            if matches!(data["op"].as_str(), Some("consent" | "send"))
                && data["decision"] == "login"
                && !access.local.contains(&LoginPermission::Notifications)
            { return Err(DENIED); }
            "notifications"
        }
        "backgroundRun" | "backgroundSettings" => "backgroundRun",
        "network" | "networkSettings" => "network",
        cmd if crate::mls::is_mls_command(cmd) => "records",
        _ => return Err(DISABLED),
    };
    access.require(group)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected(groups: &[&str], preset: LoginPreset) -> Access {
        Access::new(groups.iter().map(|g| g.to_string()).collect(), BTreeSet::new(),
            preset, AccountRetention::for_preset(preset), None)
    }

    #[test]
    fn capabilities_are_scoped_to_the_runtime_site_and_product() {
        for product in ["traveler", "studio", "admin"] {
            for site in ["hotel", "universal"] {
                assert!(site_groups(product, "compatibility", site, None).is_empty());
                assert!(site_groups(product, "browser", site, Some("")).is_empty());
            }
            assert!(site_groups(product, "browser", "universal", None).is_empty());
        }
        let configured = Some("camera,devices,studio,admin");
        assert_eq!(site_groups("traveler", "compatibility", "hotel", configured),
            BTreeSet::from(["camera".to_owned(), "devices".to_owned()]));
        assert_eq!(site_groups("admin", "compatibility", "universal", configured),
            BTreeSet::from(["admin".to_owned(), "devices".to_owned()]));
    }

    #[test]
    fn private_browser_keys_cannot_become_long_term_trust() {
        let private = selected(&["devices"], LoginPreset::Incognito);
        let temporary = selected(&["devices"], LoginPreset::Temporary);
        let disabled = selected(&[], LoginPreset::Personal);
        let check = |a: &Access, cmd, kind| {
            a.device_management("traveler", cmd, &json!({"kind":kind})).unwrap()
        };
        assert!(check(&private, "devices", "").is_ok());
        assert!(check(&disabled, "devices", "").is_err());
        for (cmd, kind) in [
            ("beginDevice", ""), ("confirmDevice", ""), ("clearDevice", ""),
            ("openCloudManage", "device"), ("openCloudManage", "clearDevice"),
        ] {
            assert!(check(&private, cmd, kind).is_err());
            assert!(check(&disabled, cmd, kind).is_err());
            assert!(check(&temporary, cmd, kind).is_ok());
        }
        assert!(private.device_management("traveler", "openCloudManage", &json!({"kind":"login"})).is_none());
    }

    #[test]
    fn recovery_requires_both_grants_independently_of_the_reviewers_local_keys() {
        for cmd in ["deviceRecoveries", "openCloudManage", "recoverDevice"] {
            let target = json!({"kind":"recovery"});
            for groups in [&["devices"][..], &["admin"][..], &[][..]] {
                let limited = selected(groups, LoginPreset::Personal);
                assert!(limited.device_management("admin", cmd, &target).unwrap().is_err());
            }
            let review = selected(&["admin", "devices"], LoginPreset::Incognito);
            assert!(review.device_management("admin", cmd, &target).unwrap().is_ok());
            assert!(review.device_management("traveler", cmd, &target).unwrap().is_err());
        }
    }

    #[test]
    fn local_preapproval_is_specific_to_the_exact_action() {
        use LoginPermission::*;
        assert_eq!(device(&json!({"locationProbe":{"mode":"once","precision":"coarse"}})).unwrap(), Some(("location", Some(SingleLocation))));
        assert_eq!(device(&json!({"locationProbe":{"mode":"once","precision":"fine"}})).unwrap(), Some(("location", None)));
        assert_eq!(device(&json!({"captureProbe":{"device":"camera","background":true}})).unwrap(), Some(("camera", None)));
        assert_eq!(device(&json!({"clipboardProbe":{"direction":"read"}})).unwrap(), Some(("clipboard", None)));
        assert!(device(&json!({"clipboardProbe":{},"locationProbe":{}})).is_err());
    }

    #[test]
    fn withdrawing_login_device_approval_preserves_the_operation_decision() {
        use LoginPermission::*;
        for (group, permission, mut data) in [
            ("camera", ForegroundCamera, json!({"captureProbe":{"device":"camera","background":false}})),
            ("microphone", ForegroundMicrophone, json!({"captureProbe":{"device":"microphone","background":false}})),
            ("location", SingleLocation, json!({"locationProbe":{"mode":"once","precision":"coarse"}})),
            ("location", ContinuousLocation, json!({"locationProbe":{"mode":"foreground","precision":"coarse"}})),
            ("clipboard", ClipboardWrite, json!({"clipboardProbe":{"direction":"write"}})),
        ] {
            data["validationOnly"] = json!(true);
            let mut access = selected(&[group], LoginPreset::Custom);
            let check = |access: &Access, allowed: bool, automatic: bool| {
                let mut reply = json!({"result":{"allowed":allowed,"revision":"4","automaticDevice":true}});
                apply_device_login(access, &data, &mut reply).unwrap();
                assert_eq!(reply["result"], json!({
                    "allowed":allowed,"revision":"4","automaticDevice":automatic
                }));
            };
            check(&access, true, false);
            access.local.insert(permission);
            check(&access, true, true);
            check(&access, false, false);
            access.withdraw(permission).unwrap();
            check(&access, true, false);
            check(&access, false, false);
            access.enabled.clear();
            let mut reply = json!({"result":{"allowed":true}});
            assert!(apply_device_login(&access, &data, &mut reply).is_err());
        }
    }

    #[test]
    fn site_capability_and_login_preapproval_are_separate() {
        let mut access = Access::new(
            BTreeSet::from(["notifications".to_string()]),
            BTreeSet::from([LoginPermission::Notifications]),
            LoginPreset::Personal, AccountRetention::for_preset(LoginPreset::Personal), None,
        );
        assert!(access.require("notifications").is_ok());
        assert!(access.require("localCompute").is_err());
        let before = access.clone();
        assert!(access.withdraw(LoginPermission::Notifications).is_ok());
        assert!(!access.unchanged(&before));
        assert!(access.local.is_empty());
        assert!(access.require("notifications").is_ok());
        let mut me = json!({"loginChoices":{}});
        access.describe(&mut me);
        assert_eq!(me["loginChoices"]["localDenied"], json!(["notifications"]));
        access.suspend();
        assert!(access.revoked.is_empty());
        access.describe(&mut me);
        assert_eq!(me["loginChoices"]["localDenied"], json!([]));
        assert_eq!(me["loginChoices"]["localAllowed"], json!([]));
    }
}
