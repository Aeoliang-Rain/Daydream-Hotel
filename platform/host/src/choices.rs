//! Local and device choices never go into the account vault or an RPC to the hotel.
//! Only a fresh interactive callback can schedule the native confirmation.
use crate::login_policy::{
    AccountRetention, HandshakeState, LoginPermission, LoginPreset, PermissionAuthority,
    UnifiedLoginPolicy,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) const CANCELLED: i32 = -1;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn preset_label(preset: LoginPreset) -> &'static str {
    match preset {
        LoginPreset::Personal => "个人",
        LoginPreset::Temporary => "临时",
        LoginPreset::Incognito => "无痕",
        LoginPreset::Script => "脚本",
        LoginPreset::Custom => "自定义",
    }
}

pub(super) fn preset_for_retention(retention: AccountRetention) -> LoginPreset {
    for candidate in [
        LoginPreset::Personal,
        LoginPreset::Temporary,
        LoginPreset::Incognito,
    ] {
        if AccountRetention::for_preset(candidate) == retention {
            return candidate;
        }
    }
    LoginPreset::Custom
}

pub(super) fn parse_preset(raw: Option<&str>, fallback: AccountRetention) -> LoginPreset {
    match raw {
        Some("personal") => LoginPreset::Personal,
        Some("temporary") => LoginPreset::Temporary,
        Some("incognito") => LoginPreset::Incognito,
        Some("script") => LoginPreset::Script,
        Some("custom") => LoginPreset::Custom,
        _ => preset_for_retention(fallback),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HandshakeResolution {
    Confirmed {
        policy: UnifiedLoginPolicy,
    },
    RolledBack {
        cloud_session_to_revoke: Option<String>,
        reason: &'static str,
    },
    Ignored,
}

#[derive(Default)]
pub(super) struct Choices {
    #[cfg(any(windows, target_os = "android"))]
    pub(super) locks: crate::locker::Leases,
    pending: Option<(uuid::Uuid, Instant)>,
    shown: bool,
    privacy: bool,
    device: bool,
    denied: [bool; 2],
    policy: Option<UnifiedLoginPolicy>,
    handshake: Option<HandshakeState>,
}
impl Choices {
    #[cfg(test)]
    pub(super) fn interactive() -> Self {
        Self {
            pending: Some((
                uuid::Uuid::new_v4(),
                Instant::now() + Duration::from_secs(120),
            )),
            ..Self::default()
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn stage_handshake(
        operation_id: uuid::Uuid,
        product: &str,
        cloud_session_id: String,
        chosen_preset: LoginPreset,
        retention: AccountRetention,
        cloud_granted: BTreeSet<LoginPermission>,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<Self, &'static str> {
        let clamped_ttl = ttl_secs.clamp(30, 300);
        let mut state = HandshakeState::start(operation_id.to_string(), product).complete_cloud(
            cloud_session_id,
            chosen_preset,
            cloud_granted,
            now_secs,
            clamped_ttl,
        )?;
        if let HandshakeState::AwaitingLocalConfirmation {
            staged_policy, ..
        } = &mut state
        {
            staged_policy.set_retention(retention)?;
            staged_policy.validate()?;
        }
        Ok(Self {
            pending: Some((operation_id, Instant::now() + Duration::from_secs(clamped_ttl))),
            handshake: Some(state),
            ..Self::default()
        })
    }
    pub(super) fn staged_preset(&self) -> LoginPreset {
        match &self.handshake {
            Some(HandshakeState::AwaitingLocalConfirmation { staged_policy, .. }) => {
                staged_policy.preset
            }
            Some(HandshakeState::Active { policy, .. }) => policy.preset,
            _ => self
                .policy
                .as_ref()
                .map_or(LoginPreset::Personal, |p| p.preset),
        }
    }
    #[cfg(test)]
    pub(super) fn handshake_state(&self) -> Option<&HandshakeState> {
        self.handshake.as_ref()
    }
    pub(super) fn begin(&mut self) -> Option<uuid::Uuid> {
        let (id, until) = self.pending?;
        if self.shown || until <= Instant::now() {
            return None;
        }
        self.shown = true;
        Some(id)
    }
    fn finish(&mut self, id: uuid::Uuid, result: i32) {
        if !self.shown || !self.pending.is_some_and(|(op, _)| op == id) {
            return;
        }
        let (_, until) = self.pending.take().unwrap();
        if until <= Instant::now() || !(0..=3).contains(&result) {
            return;
        }
        self.privacy = result & 1 == 1 && !self.denied[0];
        self.device = result & 2 == 2 && !self.denied[1];
    }
    pub(super) fn complete_staged_confirmation(
        &mut self,
        id: uuid::Uuid,
        result: i32,
        now_secs: u64,
    ) -> HandshakeResolution {
        if !self.shown || !self.pending.is_some_and(|(op, _)| op == id) {
            return HandshakeResolution::Ignored;
        }
        let (_, until) = self.pending.take().unwrap();
        if until <= Instant::now() {
            let sid = self.cancel_local_confirmation_with_reason(None, "LOCAL_CONFIRM_TIMEOUT");
            return HandshakeResolution::RolledBack {
                cloud_session_to_revoke: sid,
                reason: "LOCAL_CONFIRM_TIMEOUT",
            };
        }
        if !(0..=3).contains(&result) {
            let sid = self.cancel_local_confirmation(None);
            return HandshakeResolution::RolledBack {
                cloud_session_to_revoke: sid,
                reason: "LOCAL_CONFIRM_CANCELLED",
            };
        }
        let Some(state) = self.handshake.take() else {
            self.privacy = result & 1 == 1 && !self.denied[0];
            self.device = result & 2 == 2 && !self.denied[1];
            return HandshakeResolution::Ignored;
        };
        let HandshakeState::AwaitingLocalConfirmation {
            ref staged_policy, ..
        } = state
        else {
            self.handshake = Some(state);
            return HandshakeResolution::Ignored;
        };
        let mut finalized = staged_policy.clone();
        let allow_privacy = result & 1 == 1 && !self.denied[0];
        let allow_device = result & 2 == 2 && !self.denied[1];
        let _ = finalized.set_local_permission(LoginPermission::LocalPrivacyRead, allow_privacy);
        for &perm in LoginPermission::NORMAL_SDK_PERMISSIONS {
            let _ = finalized.set_local_permission(perm, allow_device);
        }
        match state.confirm_local(finalized, now_secs) {
            Ok(active @ HandshakeState::Active { .. }) => {
                let policy = match &active {
                    HandshakeState::Active { policy, .. } => policy.clone(),
                    _ => unreachable!(),
                };
                self.apply_unified_policy(policy.clone());
                self.handshake = Some(active);
                HandshakeResolution::Confirmed { policy }
            }
            Ok(rolled @ HandshakeState::RolledBack { .. }) => {
                let (sid, reason) = match &rolled {
                    HandshakeState::RolledBack {
                        cloud_session_to_revoke,
                        reason,
                        ..
                    } => (cloud_session_to_revoke.clone().filter(|s| !s.is_empty()), *reason),
                    _ => unreachable!(),
                };
                self.privacy = false;
                self.device = false;
                self.denied = [true, true];
                self.policy = None;
                self.handshake = Some(rolled);
                HandshakeResolution::RolledBack {
                    cloud_session_to_revoke: sid,
                    reason,
                }
            }
            Ok(other) => {
                self.handshake = Some(other);
                let sid = self.cancel_local_confirmation(None);
                HandshakeResolution::RolledBack {
                    cloud_session_to_revoke: sid,
                    reason: "LOCAL_CONFIRM_CANCELLED",
                }
            }
            Err(_) => {
                let sid = self.cancel_local_confirmation(None);
                HandshakeResolution::RolledBack {
                    cloud_session_to_revoke: sid,
                    reason: "LOCAL_CONFIRM_CANCELLED",
                }
            }
        }
    }
    pub(super) fn close(&mut self, scope: &str) {
        if matches!(scope, "all" | "localPrivacy") {
            self.privacy = false;
            self.denied[0] = true;
            if let Some(p) = &mut self.policy {
                p.revoke(LoginPermission::LocalPrivacyRead);
            }
        }
        if matches!(scope, "all" | "device") {
            self.device = false;
            self.denied[1] = true;
            if let Some(p) = &mut self.policy {
                let to_remove: Vec<LoginPermission> = p
                    .local_allowed
                    .iter()
                    .copied()
                    .filter(|perm| *perm != LoginPermission::LocalPrivacyRead)
                    .collect();
                for perm in to_remove {
                    p.revoke(perm);
                }
            }
        }
        if scope == "all"
            && let Some(p) = &mut self.policy
        {
            p.revoke_all();
        }
        if self.denied == [true, true] {
            self.pending = None;
        }
    }
    pub(super) fn allows_private(&self) -> bool {
        self.privacy
    }
    /// Only for the app prompt of an already permitted, foreground request.
    /// A system grant, the active user gesture and capability policy are
    /// independent checks. No permission is transferred to another agent.
    pub(super) fn allows_device(&self) -> bool {
        self.pending.is_none() && self.device && !self.denied[1]
    }
    pub(super) fn status(&self, cloud: bool) -> Value {
        json!({"cloudPrivacy":cloud,"localPrivacy":self.privacy,"device":self.allows_device(),
          "pending":self.pending.is_some_and(|(_,until)|until>Instant::now())})
    }
    pub(super) fn apply_unified_policy(&mut self, policy: UnifiedLoginPolicy) {
        self.privacy = policy
            .local_allowed
            .contains(&LoginPermission::LocalPrivacyRead)
            && !self.denied[0];
        self.device = policy.local_allowed.iter().any(|p| {
            p.authority() == PermissionAuthority::Local
                && !matches!(p, LoginPermission::LocalPrivacyRead)
        }) && !self.denied[1];
        self.policy = Some(policy);
    }
    pub(super) fn policy_summary(&self, cloud: bool) -> Value {
        let mut v = self.status(cloud);
        if let Some(p) = &self.policy {
            v["preset"] = json!(p.preset);
            v["localAllowed"] = json!(p.local_allowed);
            if !p.cloud_allowed.is_empty() {
                v["cloudAllowed"] = json!(p.cloud_allowed);
            }
        }
        v
    }
    pub(super) fn cancel_local_confirmation(
        &mut self,
        cloud_session_id: Option<String>,
    ) -> Option<String> {
        self.cancel_local_confirmation_with_reason(cloud_session_id, "LOCAL_CONFIRM_CANCELLED")
    }
    pub(super) fn cancel_local_confirmation_with_reason(
        &mut self,
        cloud_session_id: Option<String>,
        reason: &'static str,
    ) -> Option<String> {
        let state = self.handshake.take().unwrap_or_else(|| {
            let staged_policy = self.policy.clone().unwrap_or_else(|| {
                UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler")
                    .expect("personal traveler preset is always valid")
            });
            HandshakeState::AwaitingLocalConfirmation {
                operation_id: "local-confirm".to_owned(),
                cloud_session_id: cloud_session_id.unwrap_or_default(),
                staged_policy,
                deadline_unix: 0,
            }
        });
        let outcome = state.cancel_or_timeout_local(reason);
        self.pending = None;
        self.privacy = false;
        self.device = false;
        self.denied = [true, true];
        self.policy = None;
        let revoke = match &outcome {
            HandshakeState::RolledBack {
                cloud_session_to_revoke,
                ..
            } => cloud_session_to_revoke.clone().filter(|s| !s.is_empty()),
            _ => None,
        };
        self.handshake = Some(outcome);
        revoke
    }
}
pub(super) fn private(summary: &str) -> i32 {
    #[cfg(windows)]
    {
        dialog::private(summary)
    }
    #[cfg(target_os = "android")]
    {
        super::android::private(summary).unwrap_or_default()
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = summary;
        0
    }
}
fn format_summary(s: &super::Shared, c: &super::Connection, reply: &Value) -> String {
    // Never render untrusted multiline strings as part of a system prompt.
    let label = |v: &str| {
        v.chars()
            .filter(|ch| {
                !ch.is_control()
                    && !matches!(*ch,
            '\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'|'&')
            })
            .take(40)
            .collect::<String>()
    };
    let product = match s.product.as_str() {
        "admin" => "白日梦酒店后台",
        "studio" => "造梦空间",
        _ => "白日梦酒店",
    };
    let origin = url::Url::parse(&c.entry)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    let name = label(reply["name"].as_str().unwrap_or_default());
    let user = label(reply["id"].as_str().unwrap_or_default());
    let preset = preset_label(c.choices.staged_preset());
    #[cfg(any(windows, target_os = "android"))]
    let tool = c
        .staged
        .as_ref()
        .and_then(|st| st.tool.as_ref().map(|t| t.display_label()))
        .or_else(|| c.automation.selected_label());
    #[cfg(not(any(windows, target_os = "android")))]
    let tool: Option<String> = None;
    let scope = tool
        .map(|name| format!("含另行授权的{name}。请核对编号。"))
        .unwrap_or_else(|| "不包含 AI。".into());
    format!(
        "{product} · {origin}\n旅者 {name} · {user}\n登录预设：{preset}（个人/临时/无痕/脚本/自定义）\n仅限本次登录。只对已有授权的梦境免除应用内询问。系统权限仍需单独确认。{scope}\n取消或关闭窗口将中止本次登录并撤销云端会话。"
    )
}

pub(super) async fn resolve_staged_confirmation(
    s: &super::Shared,
    id: uuid::Uuid,
    answer: i32,
    now_secs: u64,
) -> HandshakeResolution {
    let (resolution, revoke_target) = {
        let mut guard = s.connection.lock().await;
        let Some(current) = guard.as_mut() else {
            return HandshakeResolution::Ignored;
        };
        let Some(staged) = current.staged.as_ref().filter(|st| st.operation_id == id) else {
            return HandshakeResolution::Ignored;
        };
        let fallback_session = staged.session.clone();
        let resolution = current
            .choices
            .complete_staged_confirmation(id, answer, now_secs);
        match &resolution {
            HandshakeResolution::Confirmed { policy } => {
                let staged = current.staged.take().unwrap();
                #[cfg(any(windows, target_os = "android"))]
                {
                    current.automation.complete_login(staged.tool);
                    current.binding.policy = policy.retention.into();
                }
                #[cfg(not(any(windows, target_os = "android")))]
                let _ = policy;
                current.session = Some(staged.session);
                current.visit = staged.visit;
                current.privacy = staged.privacy;
                (resolution, None)
            }
            HandshakeResolution::RolledBack {
                cloud_session_to_revoke,
                ..
            } => {
                current.staged = None;
                current.session = None;
                current.visit = None;
                current.privacy = None;
                let sid = cloud_session_to_revoke
                    .clone()
                    .unwrap_or(fallback_session);
                let revoke = if sid.is_empty() {
                    None
                } else {
                    Some((
                        current.http.clone(),
                        current.entry.clone(),
                        current.routing.clone(),
                        sid,
                    ))
                };
                (resolution, revoke)
            }
            HandshakeResolution::Ignored => (resolution, None),
        }
    };
    if let Some((http, entry, routing, sid)) = revoke_target {
        let _ = super::revoke_cloud_session(&http, &entry, &routing, &sid).await;
    }
    resolution
}

pub(super) fn begin_staged_confirmation(
    s: &super::Shared,
    c: &mut super::Connection,
    me_preview: &Value,
) {
    if let Some(id) = c.choices.begin() {
        let summary = format_summary(s, c, me_preview);
        let weak = std::sync::Arc::downgrade(s);
        tokio::spawn(async move {
            let answer = tokio::task::spawn_blocking(move || ask(&summary))
                .await
                .unwrap_or(CANCELLED);
            if let Some(shared) = weak.upgrade() {
                let _ = resolve_staged_confirmation(&shared, id, answer, now_unix()).await;
            }
        });
    }
}

pub(super) fn confirm(s: &super::Shared, c: &mut super::Connection, reply: &mut Value) {
    #[cfg(windows)]
    if let Some(name) = c.automation.selected_label() {
        reply["loginTool"] = json!(name);
    }
    if let Some(id) = c.choices.begin() {
        let summary = format_summary(s, c, reply);
        let weak = std::sync::Arc::downgrade(s);
        tokio::spawn(async move {
            let answer = tokio::task::spawn_blocking(move || ask(&summary))
                .await
                .unwrap_or(CANCELLED);
            if let Some(shared) = weak.upgrade() {
                let revoke_target = {
                    let mut guard = shared.connection.lock().await;
                    if let Some(current) = guard.as_mut() {
                        if current.staged.is_some() {
                            drop(guard);
                            let _ =
                                resolve_staged_confirmation(&shared, id, answer, now_unix()).await;
                            return;
                        }
                        if !(0..=3).contains(&answer) {
                            let sid = current
                                .choices
                                .cancel_local_confirmation(current.session.take());
                            current.visit = None;
                            current.privacy = None;
                            sid.map(|cookie| {
                                (
                                    current.http.clone(),
                                    current.entry.clone(),
                                    current.routing.clone(),
                                    cookie,
                                )
                            })
                        } else {
                            current.choices.finish(id, answer);
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some((http, entry, routing, sid)) = revoke_target {
                    let _ = super::revoke_cloud_session(&http, &entry, &routing, &sid).await;
                }
            }
        });
    }
    reply["loginChoices"] = c
        .choices
        .policy_summary(c.visit.is_some() && reply["loginChoices"]["cloudPrivacy"] == true);
}
#[cfg(target_os = "android")]
fn ask(summary: &str) -> i32 {
    super::android::choose(summary).unwrap_or(CANCELLED)
}
#[cfg(not(any(windows, target_os = "android")))]
fn ask(_: &str) -> i32 {
    0
}
#[cfg(windows)]
fn ask(summary: &str) -> i32 {
    dialog::show(summary)
}
#[cfg(windows)]
mod dialog {
    use windows::Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::WindowsAndMessaging::*,
    };
    // Standard Win32 dialog resource in DWORD-aligned storage. Native
    // buttons stay outside the browser and cannot receive DOM events.
    struct Template(Vec<u32>, usize);
    impl Template {
        fn word(&mut self, n: u16) {
            if self.1.is_multiple_of(2) {
                self.0.push(n as u32)
            } else {
                *self.0.last_mut().unwrap() |= (n as u32) << 16
            }
            self.1 += 1;
        }
        fn long(&mut self, n: u32) {
            self.word(n as u16);
            self.word((n >> 16) as u16);
        }
        fn text(&mut self, s: &str) {
            for c in s.encode_utf16() {
                self.word(c)
            }
            self.word(0)
        }
        fn control(&mut self, id: u16, box_: [u16; 4], style: u32, title: &str) {
            if self.1 % 2 == 1 {
                self.word(0);
            }
            self.long(WS_CHILD.0 | WS_VISIBLE.0 | style);
            self.long(0);
            for n in box_ {
                self.word(n)
            }
            self.word(id);
            self.word(0xffff);
            self.word(match id {
                100 => 0x82,
                105 => 0x81,
                _ => 0x80,
            });
            self.text(title);
            self.word(0);
        }
    }
    #[test]
    fn native_dialog_starts_empty_and_maps_both_checkboxes() {
        // The dialog closes synchronously during initialization, before display.
        unsafe extern "system" fn exercise(
            window: HWND,
            msg: u32,
            param: WPARAM,
            l: LPARAM,
        ) -> isize {
            // SAFETY: only test-owned controls of this thread's new dialog.
            unsafe {
                if msg == WM_INITDIALOG {
                    for (id, mask) in [(101, 1), (102, 2)] {
                        if SendDlgItemMessageW(window, id, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 != 0
                        {
                            let _ = EndDialog(window, 0);
                            return 1;
                        }
                        if l.0 & mask != 0 {
                            SendDlgItemMessageW(window, id, BM_SETCHECK, WPARAM(1), LPARAM(0));
                        }
                    }
                    return events(
                        window,
                        WM_COMMAND,
                        WPARAM(if l.0 == 7 { 2 } else { 1 }),
                        LPARAM(0),
                    );
                }
                events(window, msg, param, l)
            }
        }
        for value in [0, 1, 2, 3, 7] {
            assert_eq!(
                open("本机权限测试", Some(exercise), value),
                if value == 7 { super::CANCELLED } else { value as i32 }
            );
        }
    }
    unsafe extern "system" fn events(window: HWND, msg: u32, param: WPARAM, _: LPARAM) -> isize {
        // SAFETY: the system supplies a live handle on the owning UI thread.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 110000, None) == 0 {
                        let _ = EndDialog(window, super::CANCELLED as isize);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    let _ = EndDialog(window, super::CANCELLED as isize);
                }
                WM_COMMAND if param.0 & 0xffff == 2 => {
                    let _ = EndDialog(window, super::CANCELLED as isize);
                }
                WM_COMMAND if param.0 & 0xffff == 1 => {
                    let checked = |id| {
                        isize::from(
                            SendDlgItemMessageW(window, id, BM_GETCHECK, WPARAM(0), LPARAM(0)).0
                                == 1,
                        )
                    };
                    let _ = EndDialog(window, checked(101) + 2 * checked(102));
                }
                _ => return 0,
            }
        }
        1
    }
    unsafe extern "system" fn private_event(
        window: HWND,
        msg: u32,
        param: WPARAM,
        _: LPARAM,
    ) -> isize {
        // SAFETY: only the native dialog's own controls may complete a read.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 110000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND => {
                    let id = param.0 & 0xffff;
                    if id == 2 {
                        let _ = EndDialog(window, 0);
                    } else if (201..=203).contains(&id) {
                        let _ = EndDialog(window, (id - 200) as isize);
                    } else {
                        return 0;
                    }
                }
                _ => return 0,
            }
        }
        1
    }
    pub(super) fn private(summary: &str) -> i32 {
        present(summary, Some(private_event), 0)
    }
    fn present(summary: &str, handler: DLGPROC, init: isize) -> i32 {
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [4, 0, 0, 338, 226, 0, 0] {
            t.word(n)
        }
        t.text("白日梦酒店 · 即将读取本地隐私数据");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(
            105,
            [12, 10, 314, 165],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &summary.replace('\n', "\r\n"),
        );
        for (i, title) in ["单次", "单运行", "永久（危险：不再问）"]
            .into_iter()
            .enumerate()
        {
            t.control(
                201 + i as u16,
                [12 + 107 * i as u16, 186, 100, 26],
                WS_TABSTOP.0,
                title,
            );
        }
        // SAFETY: aligned template, valid until the synchronous dialog exits.
        let choice = unsafe {
            DialogBoxIndirectParamW(None, t.0.as_ptr().cast(), None, handler, LPARAM(init))
        };
        if (1..=3).contains(&choice) {
            choice as i32
        } else {
            0
        }
    }
    #[test]
    fn local_privacy_has_no_automatic_affirmative_default() {
        unsafe extern "system" fn verify(w: HWND, m: u32, p: WPARAM, l: LPARAM) -> isize {
            // SAFETY: test closes the just-created dialog before display.
            unsafe {
                if m == WM_INITDIALOG {
                    return private_event(w, WM_COMMAND, WPARAM(l.0 as usize), LPARAM(0));
                }
                private_event(w, m, p, l)
            }
        }
        for id in [2, 201, 202, 203] {
            assert_eq!(
                present("样例", Some(verify), id),
                if id == 2 { 0 } else { id as i32 - 200 }
            );
        }
    }
    pub(super) fn show(summary: &str) -> i32 {
        open(summary, Some(events), 0)
    }
    fn open(summary: &str, handler: DLGPROC, init: isize) -> i32 {
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        let extra = if summary.contains("配对号") { 74 } else { 0 };
        for n in [5, 0, 0, 306, 207 + extra, 0, 0] {
            t.word(n)
        }
        t.text("本次登录的本机权限");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(100, [14, 12, 278, 92 + extra], 0x80, summary);
        let checkbox = WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32;
        t.control(
            101,
            [14, 107 + extra, 278, 21],
            checkbox,
            "自动允许本地隐私数据读取",
        );
        t.control(
            102,
            [14, 131 + extra, 278, 21],
            checkbox,
            "自动允许设备权限",
        );
        t.control(2, [112, 167 + extra, 88, 25], WS_TABSTOP.0, "取消登录");
        t.control(
            1,
            [207, 167 + extra, 85, 25],
            WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
            "确认继续",
        );
        // SAFETY: aligned, complete DLGTEMPLATE and five items, with
        // NUL-terminated UTF-16 strings. The Vec outlives the modal loop.
        let result = unsafe {
            DialogBoxIndirectParamW(None, t.0.as_ptr().cast(), None, handler, LPARAM(init))
        };
        if (0..=3).contains(&result) {
            result as i32
        } else {
            super::CANCELLED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eight_states_revoke_independently_and_never_restore() {
        for cloud in [false, true] {
            for bits in 0..4 {
                let mut c = Choices::interactive();
                let id = c.begin().unwrap();
                assert!(!c.allows_device());
                assert!(c.begin().is_none());
                c.finish(id, bits);
                assert_eq!(
                    c.status(cloud),
                    json!({"cloudPrivacy":cloud,"localPrivacy":bits&1==1,"device":bits&2==2,"pending":false})
                );
                assert_eq!(c.allows_device(), bits & 2 == 2);
                c.close("device");
                c.finish(id, 3);
                assert!(!c.allows_device());
                assert_eq!(c.privacy, bits & 1 == 1);
                c.close("all");
                assert!(!c.privacy && !c.device);
                assert!(Choices::default().begin().is_none());
            }
        }
    }
    #[test]
    fn revoke_while_pending_and_ignore_late_or_unrelated_answers() {
        let mut a = Choices::interactive();
        let mut b = Choices::interactive();
        let id = a.begin().unwrap();
        b.begin();
        b.finish(id, 3);
        assert!(!b.privacy && !b.device);
        a.close("localPrivacy");
        a.finish(id, 3);
        assert!(!a.privacy && a.device);
        let mut c = Choices::interactive();
        let id = c.begin().unwrap();
        c.pending = Some((id, Instant::now()));
        c.finish(id, 3);
        assert!(!c.device && !c.privacy);
    }

    #[test]
    fn staged_local_cancel_and_timeout_roll_back_and_yield_cloud_session() {
        let mut cloud = BTreeSet::new();
        cloud.insert(LoginPermission::CloudPrivacyRead);

        // Cancel path
        let op1 = uuid::Uuid::new_v4();
        let mut c1 = Choices::stage_handshake(
            op1,
            "traveler",
            "__Host-ddh-traveler-session=cancel-sess".into(),
            LoginPreset::Script,
            AccountRetention::for_preset(LoginPreset::Script),
            cloud.clone(),
            1000,
            120,
        )
        .unwrap();
        assert_eq!(c1.begin(), Some(op1));
        assert_eq!(
            c1.complete_staged_confirmation(op1, CANCELLED, 1010),
            HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some("__Host-ddh-traveler-session=cancel-sess".into()),
                reason: "LOCAL_CONFIRM_CANCELLED",
            }
        );
        assert!(matches!(
            c1.handshake_state(),
            Some(HandshakeState::RolledBack {
                cloud_session_to_revoke: Some(sid),
                reason: "LOCAL_CONFIRM_CANCELLED",
                ..
            }) if sid == "__Host-ddh-traveler-session=cancel-sess"
        ));
        assert!(!c1.allows_private() && !c1.allows_device());
        assert!(c1.pending.is_none() && c1.policy.is_none());

        // Deadline timeout path (HandshakeState::confirm_local timeout)
        let op2 = uuid::Uuid::new_v4();
        let mut c2 = Choices::stage_handshake(
            op2,
            "traveler",
            "__Host-ddh-traveler-session=timeout-sess".into(),
            LoginPreset::Personal,
            AccountRetention::for_preset(LoginPreset::Personal),
            BTreeSet::new(),
            1000,
            60,
        )
        .unwrap();
        assert_eq!(c2.begin(), Some(op2));
        assert_eq!(
            c2.complete_staged_confirmation(op2, 3, 1061),
            HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some("__Host-ddh-traveler-session=timeout-sess".into()),
                reason: "LOCAL_CONFIRM_TIMEOUT",
            }
        );
        assert!(matches!(
            c2.handshake_state(),
            Some(HandshakeState::RolledBack {
                cloud_session_to_revoke: Some(sid),
                reason: "LOCAL_CONFIRM_TIMEOUT",
                ..
            }) if sid == "__Host-ddh-traveler-session=timeout-sess"
        ));
        assert!(!c2.allows_private() && !c2.allows_device());
        assert!(c2.pending.is_none() && c2.policy.is_none());

        // Local monotonic timer expiry path
        let op3 = uuid::Uuid::new_v4();
        let mut c3 = Choices::stage_handshake(
            op3,
            "traveler",
            "__Host-ddh-traveler-session=mono-timeout".into(),
            LoginPreset::Temporary,
            AccountRetention::for_preset(LoginPreset::Temporary),
            BTreeSet::new(),
            1000,
            60,
        )
        .unwrap();
        assert_eq!(c3.begin(), Some(op3));
        c3.pending = Some((op3, Instant::now()));
        assert_eq!(
            c3.complete_staged_confirmation(op3, 1, 1005),
            HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some("__Host-ddh-traveler-session=mono-timeout".into()),
                reason: "LOCAL_CONFIRM_TIMEOUT",
            }
        );
        assert!(!c3.allows_private() && !c3.allows_device());

        // Confirm path transitions to Active and exposes preset + localAllowed in policy_summary
        assert_eq!(preset_label(LoginPreset::Personal), "个人");
        assert_eq!(preset_label(LoginPreset::Temporary), "临时");
        assert_eq!(preset_label(LoginPreset::Incognito), "无痕");
        assert_eq!(preset_label(LoginPreset::Script), "脚本");
        assert_eq!(preset_label(LoginPreset::Custom), "自定义");
        let op4 = uuid::Uuid::new_v4();
        let mut c4 = Choices::stage_handshake(
            op4,
            "traveler",
            "__Host-ddh-traveler-session=active-sess".into(),
            LoginPreset::Personal,
            AccountRetention::for_preset(LoginPreset::Personal),
            cloud,
            1000,
            120,
        )
        .unwrap();
        // Adding high-risk CloudPrivacyRead over Personal automatically switches staged preset to Custom.
        assert_eq!(preset_label(c4.staged_preset()), "自定义");
        assert_eq!(c4.begin(), Some(op4));
        let res = c4.complete_staged_confirmation(op4, 3, 1010);
        assert!(matches!(res, HandshakeResolution::Confirmed { .. }));
        assert!(matches!(
            c4.handshake_state(),
            Some(HandshakeState::Active { .. })
        ));
        assert!(c4.allows_private() && c4.allows_device());
        let summary = c4.policy_summary(true);
        assert_eq!(summary["localPrivacy"], true);
        assert_eq!(summary["device"], true);
        assert_eq!(summary["cloudPrivacy"], true);
        assert_eq!(summary["preset"], "custom");
        assert!(summary["localAllowed"].as_array().is_some_and(|a| !a.is_empty()));
    }
}
