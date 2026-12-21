//! Local and device choices never go into the account vault or an RPC to the hotel.
//! Only a fresh interactive callback can schedule the native confirmation.
use crate::login_policy::{
    AccountRetention, HandshakeState, LoginPermission, LoginPreset, PermissionAuthority,
    UnifiedLoginPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
pub(super) const CANCELLED: i32 = -1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LocalLoginRequest {
    pub summary: String,
    pub product: String,
    pub preset: LoginPreset,
    pub retention: AccountRetention,
    pub cloud_allowed: BTreeSet<LoginPermission>,
    pub local_allowed: BTreeSet<LoginPermission>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LocalLoginDecision {
    pub retention: AccountRetention,
    pub local_allowed: BTreeSet<LoginPermission>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LocalManagePreferenceItem {
    pub object: String,
    pub dream: String,
    pub resource: String,
    pub label: String,
    pub purpose: String,
    pub contents: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LocalManageRequest {
    pub summary: String,
    pub preset: LoginPreset,
    pub active_local: BTreeSet<LoginPermission>,
    pub local_preferences: Vec<LocalManagePreferenceItem>,
    pub focus_object: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LocalManageDecision {
    pub revoke_permissions: Vec<String>,
    pub forget_local_objects: Vec<String>,
}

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
    denied_local: BTreeSet<LoginPermission>,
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
    #[cfg(test)]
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
    pub(super) fn finish_decision(
        &mut self,
        id: uuid::Uuid,
        decision: LocalLoginDecision,
    ) -> Result<UnifiedLoginPolicy, &'static str> {
        if !self.shown || !self.pending.is_some_and(|(op, _)| op == id) {
            return Err("IGNORED");
        }
        let (_, until) = self.pending.take().unwrap();
        if until <= Instant::now() {
            return Err("LOCAL_CONFIRM_TIMEOUT");
        }
        if decision.retention.validate().is_err()
            || decision
                .local_allowed
                .iter()
                .any(|p| p.authority() != PermissionAuthority::Local)
        {
            return Err("LOCAL_CONFIRM_CANCELLED");
        }
        let mut finalized = match &self.policy {
            Some(p) => p.clone(),
            None => UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler")
                .map_err(|_| "LOCAL_CONFIRM_CANCELLED")?,
        };
        finalized
            .set_retention(decision.retention)
            .map_err(|_| "LOCAL_CONFIRM_CANCELLED")?;
        for &perm in LoginPermission::ALL_LOCAL_PERMISSIONS {
            let blocked = self.denied_local.contains(&perm)
                || (perm == LoginPermission::LocalPrivacyRead && self.denied[0])
                || (perm != LoginPermission::LocalPrivacyRead && self.denied[1]);
            let enabled = decision.local_allowed.contains(&perm) && !blocked;
            finalized
                .set_local_permission(perm, enabled)
                .map_err(|_| "LOCAL_CONFIRM_CANCELLED")?;
        }
        self.apply_unified_policy(finalized.clone());
        Ok(finalized)
    }
    pub(super) fn staged_request(&self, summary: String) -> LocalLoginRequest {
        if let Some(HandshakeState::AwaitingLocalConfirmation { staged_policy, .. }) = &self.handshake
        {
            return LocalLoginRequest {
                summary,
                product: staged_policy.product.clone(),
                preset: staged_policy.preset,
                retention: staged_policy.retention,
                cloud_allowed: staged_policy.cloud_allowed.clone(),
                local_allowed: staged_policy.local_allowed.clone(),
            };
        }
        if let Some(p) = &self.policy {
            return LocalLoginRequest {
                summary,
                product: p.product.clone(),
                preset: p.preset,
                retention: p.retention,
                cloud_allowed: p.cloud_allowed.clone(),
                local_allowed: p.local_allowed.clone(),
            };
        }
        LocalLoginRequest {
            summary,
            product: "traveler".into(),
            preset: LoginPreset::Personal,
            retention: AccountRetention::for_preset(LoginPreset::Personal),
            cloud_allowed: BTreeSet::new(),
            local_allowed: BTreeSet::new(),
        }
    }
    #[cfg(test)]
    pub(super) fn complete_staged_confirmation(
        &mut self,
        id: uuid::Uuid,
        result: i32,
        now_secs: u64,
    ) -> HandshakeResolution {
        let decision = if !(0..=3).contains(&result) {
            None
        } else {
            let retention = match &self.handshake {
                Some(HandshakeState::AwaitingLocalConfirmation { staged_policy, .. }) => {
                    staged_policy.retention
                }
                _ => AccountRetention::for_preset(LoginPreset::Personal),
            };
            let mut local_allowed = BTreeSet::new();
            if result & 1 == 1 {
                local_allowed.insert(LoginPermission::LocalPrivacyRead);
            }
            if result & 2 == 2 {
                for &perm in LoginPermission::NORMAL_SDK_PERMISSIONS {
                    local_allowed.insert(perm);
                }
            }
            Some(LocalLoginDecision {
                retention,
                local_allowed,
            })
        };
        self.complete_staged_decision(id, decision, now_secs)
    }
    pub(super) fn complete_staged_decision(
        &mut self,
        id: uuid::Uuid,
        decision: Option<LocalLoginDecision>,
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
        let Some(decision) = decision else {
            let sid = self.cancel_local_confirmation(None);
            return HandshakeResolution::RolledBack {
                cloud_session_to_revoke: sid,
                reason: "LOCAL_CONFIRM_CANCELLED",
            };
        };
        // Local confirmation may NEVER supply a cloud permission or invalid retention.
        if decision.retention.validate().is_err()
            || decision
                .local_allowed
                .iter()
                .any(|p| p.authority() != PermissionAuthority::Local)
        {
            let sid = self.cancel_local_confirmation(None);
            return HandshakeResolution::RolledBack {
                cloud_session_to_revoke: sid,
                reason: "LOCAL_CONFIRM_CANCELLED",
            };
        }
        let Some(state) = self.handshake.take() else {
            self.privacy = decision
                .local_allowed
                .contains(&LoginPermission::LocalPrivacyRead)
                && !self.denied[0]
                && !self.denied_local.contains(&LoginPermission::LocalPrivacyRead);
            self.device = decision.local_allowed.iter().any(|p| {
                *p != LoginPermission::LocalPrivacyRead
                    && !self.denied[1]
                    && !self.denied_local.contains(p)
            });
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
        if finalized.set_retention(decision.retention).is_err() {
            self.handshake = Some(state);
            let sid = self.cancel_local_confirmation(None);
            return HandshakeResolution::RolledBack {
                cloud_session_to_revoke: sid,
                reason: "LOCAL_CONFIRM_CANCELLED",
            };
        }
        for &perm in LoginPermission::ALL_LOCAL_PERMISSIONS {
            let blocked = self.denied_local.contains(&perm)
                || (perm == LoginPermission::LocalPrivacyRead && self.denied[0])
                || (perm != LoginPermission::LocalPrivacyRead && self.denied[1]);
            let enabled = decision.local_allowed.contains(&perm) && !blocked;
            if finalized.set_local_permission(perm, enabled).is_err() {
                self.handshake = Some(state);
                let sid = self.cancel_local_confirmation(None);
                return HandshakeResolution::RolledBack {
                    cloud_session_to_revoke: sid,
                    reason: "LOCAL_CONFIRM_CANCELLED",
                };
            }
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
                    } => (
                        cloud_session_to_revoke
                            .clone()
                            .filter(|s| !s.is_empty()),
                        *reason,
                    ),
                    _ => unreachable!(),
                };
                self.privacy = false;
                self.device = false;
                self.denied = [true, true];
                self.denied_local
                    .extend(LoginPermission::ALL_LOCAL_PERMISSIONS.iter().copied());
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
    pub(super) fn close(&mut self, scope: &str) -> bool {
        let mut matched = false;
        if matches!(scope, "all" | "localPrivacy") {
            matched = true;
            self.privacy = false;
            self.denied[0] = true;
            self.denied_local.insert(LoginPermission::LocalPrivacyRead);
            if let Some(p) = &mut self.policy {
                p.revoke(LoginPermission::LocalPrivacyRead);
            }
        }
        if matches!(scope, "all" | "device") {
            matched = true;
            self.device = false;
            self.denied[1] = true;
            for &perm in LoginPermission::ALL_LOCAL_PERMISSIONS {
                if perm != LoginPermission::LocalPrivacyRead {
                    self.denied_local.insert(perm);
                }
            }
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
        if scope == "cloudPrivacy" {
            matched = true;
            if let Some(p) = &mut self.policy {
                p.revoke(LoginPermission::CloudPrivacyRead);
            }
        }
        if scope == "all" {
            matched = true;
            if let Some(p) = &mut self.policy {
                p.revoke_all();
            }
        }
        if !matched && let Ok(perm) = LoginPermission::from_wire_name(scope) {
            matched = true;
            if perm.authority() == PermissionAuthority::Local {
                self.denied_local.insert(perm);
                if perm == LoginPermission::LocalPrivacyRead {
                    self.privacy = false;
                    self.denied[0] = true;
                }
            }
            if let Some(p) = &mut self.policy {
                p.revoke(perm);
                self.sync_derived_flags();
            } else if perm != LoginPermission::LocalPrivacyRead
                && perm.authority() == PermissionAuthority::Local
            {
                let any_left = LoginPermission::NORMAL_SDK_PERMISSIONS
                    .iter()
                    .any(|p| !self.denied_local.contains(p));
                if !any_left {
                    self.device = false;
                    self.denied[1] = true;
                }
            }
        }
        if self.denied == [true, true] {
            self.pending = None;
        }
        matched
    }
    fn sync_derived_flags(&mut self) {
        if let Some(p) = &self.policy {
            self.privacy = p.local_allowed.contains(&LoginPermission::LocalPrivacyRead)
                && !self.denied[0]
                && !self.denied_local.contains(&LoginPermission::LocalPrivacyRead);
            self.device = p.local_allowed.iter().any(|perm| {
                perm.authority() == PermissionAuthority::Local
                    && *perm != LoginPermission::LocalPrivacyRead
                    && !self.denied[1]
                    && !self.denied_local.contains(perm)
            });
        }
    }
    pub(super) fn is_local_denied(&self, perm: LoginPermission) -> bool {
        self.denied_local.contains(&perm)
            || (perm == LoginPermission::LocalPrivacyRead && self.denied[0])
            || (perm != LoginPermission::LocalPrivacyRead
                && perm.authority() == PermissionAuthority::Local
                && self.denied[1])
    }
    pub(super) fn active_local_permissions(&self) -> BTreeSet<LoginPermission> {
        LoginPermission::ALL_LOCAL_PERMISSIONS
            .iter()
            .copied()
            .filter(|&perm| self.allows_local_permission(perm))
            .collect()
    }
    pub(super) fn allows_local_permission(&self, perm: LoginPermission) -> bool {
        if perm.authority() != PermissionAuthority::Local
            || self.pending.is_some()
            || self.denied_local.contains(&perm)
        {
            return false;
        }
        if perm == LoginPermission::LocalPrivacyRead {
            if self.denied[0] {
                return false;
            }
            return self
                .policy
                .as_ref()
                .map_or(self.privacy, |p| p.local_allowed.contains(&perm));
        }
        if self.denied[1] {
            return false;
        }
        if let Some(p) = &self.policy {
            p.local_allowed.contains(&perm)
        } else {
            self.device && LoginPermission::NORMAL_SDK_PERMISSIONS.contains(&perm)
        }
    }
    pub(super) fn allows_private(&self) -> bool {
        self.allows_local_permission(LoginPermission::LocalPrivacyRead)
    }
    /// Checks whether a specific foreground/background capture request is pre-allowed
    /// by the user's per-permission Stage 2 login policy.
    pub(super) fn allows_capture(&self, device: &str, background: bool) -> bool {
        let perm = match (device, background) {
            ("camera", false) => LoginPermission::ForegroundCamera,
            ("camera", true) => LoginPermission::BackgroundCamera,
            ("microphone", false) => LoginPermission::ForegroundMicrophone,
            ("microphone", true) => LoginPermission::BackgroundMicrophone,
            ("screen", _) => LoginPermission::ScreenCapture,
            _ => return false,
        };
        self.allows_local_permission(perm)
    }
    /// Checks whether a single-shot or continuous location request is pre-allowed.
    pub(super) fn allows_location(&self, continuous: bool) -> bool {
        self.allows_local_permission(if continuous {
            LoginPermission::ContinuousLocation
        } else {
            LoginPermission::SingleLocation
        })
    }
    /// Legacy aggregate check retained for callers that only query whether any
    /// non-privacy local device permission is active.
    pub(super) fn allows_device(&self) -> bool {
        if self.pending.is_some() || self.denied[1] {
            return false;
        }
        if let Some(p) = &self.policy {
            p.local_allowed.iter().any(|perm| {
                perm.authority() == PermissionAuthority::Local
                    && *perm != LoginPermission::LocalPrivacyRead
                    && !self.denied_local.contains(perm)
            })
        } else {
            self.device
        }
    }
    pub(super) fn status(&self, cloud: bool) -> Value {
        json!({"cloudPrivacy":cloud,"localPrivacy":self.allows_private(),"device":self.allows_device(),
          "pending":self.pending.is_some_and(|(_,until)|until>Instant::now())})
    }
    pub(super) fn apply_unified_policy(&mut self, policy: UnifiedLoginPolicy) {
        self.policy = Some(policy);
        self.sync_derived_flags();
    }
    pub(super) fn policy_summary(&self, cloud: bool) -> Value {
        let mut v = self.status(cloud);
        if let Some(p) = &self.policy {
            v["preset"] = json!(p.preset);
            v["retention"] = json!(p.retention);
            let local_allowed: Vec<LoginPermission> = p
                .local_allowed
                .iter()
                .copied()
                .filter(|perm| !self.denied_local.contains(perm))
                .collect();
            v["localAllowed"] = json!(local_allowed);
            v["cloudAllowed"] = json!(p.cloud_allowed);
        } else {
            v["preset"] = json!(LoginPreset::Personal);
            let local_allowed: Vec<LoginPermission> = self.active_local_permissions().into_iter().collect();
            v["localAllowed"] = json!(local_allowed);
            let mut cloud_allowed = Vec::new();
            if cloud {
                cloud_allowed.push(LoginPermission::CloudPrivacyRead);
            }
            v["cloudAllowed"] = json!(cloud_allowed);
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

#[cfg(test)]
pub(super) async fn resolve_staged_confirmation(
    s: &super::Shared,
    id: uuid::Uuid,
    answer: i32,
    now_secs: u64,
) -> HandshakeResolution {
    let decision = if !(0..=3).contains(&answer) {
        None
    } else {
        let retention = {
            let guard = s.connection.lock().await;
            guard
                .as_ref()
                .map(|c| c.choices.staged_request(String::new()).retention)
                .unwrap_or_else(|| AccountRetention::for_preset(LoginPreset::Personal))
        };
        let mut local_allowed = BTreeSet::new();
        if answer & 1 == 1 {
            local_allowed.insert(LoginPermission::LocalPrivacyRead);
        }
        if answer & 2 == 2 {
            for &perm in LoginPermission::NORMAL_SDK_PERMISSIONS {
                local_allowed.insert(perm);
            }
        }
        Some(LocalLoginDecision {
            retention,
            local_allowed,
        })
    };
    resolve_staged_decision(s, id, decision, now_secs).await
}

pub(super) async fn resolve_staged_decision(
    s: &super::Shared,
    id: uuid::Uuid,
    decision: Option<LocalLoginDecision>,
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
            .complete_staged_decision(id, decision, now_secs);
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
        let request = c.choices.staged_request(summary);
        let weak = std::sync::Arc::downgrade(s);
        tokio::spawn(async move {
            let decision = tokio::task::spawn_blocking(move || ask_login(&request))
                .await
                .unwrap_or(None);
            if let Some(shared) = weak.upgrade() {
                let _ = resolve_staged_decision(&shared, id, decision, now_unix()).await;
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
        let request = c.choices.staged_request(summary);
        let weak = std::sync::Arc::downgrade(s);
        tokio::spawn(async move {
            let decision = tokio::task::spawn_blocking(move || ask_login(&request))
                .await
                .unwrap_or(None);
            if let Some(shared) = weak.upgrade() {
                let revoke_target = {
                    let mut guard = shared.connection.lock().await;
                    if let Some(current) = guard.as_mut() {
                        if current.staged.is_some() {
                            drop(guard);
                            let _ =
                                resolve_staged_decision(&shared, id, decision, now_unix()).await;
                            return;
                        }
                        if let Some(chosen) = decision {
                            match current.choices.finish_decision(id, chosen) {
                                Ok(policy) => {
                                    #[cfg(any(windows, target_os = "android"))]
                                    {
                                        current.binding.policy = policy.retention.into();
                                    }
                                    #[cfg(not(any(windows, target_os = "android")))]
                                    let _ = policy;
                                    None
                                }
                                Err("IGNORED") => None,
                                Err(_) => {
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
                                }
                            }
                        } else {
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
    let hotel_choices = reply["loginChoices"].clone();
    let mut merged = c
        .choices
        .policy_summary(c.visit.is_some() && hotel_choices["cloudPrivacy"] == true);
    if c.visit.is_some() {
        if let Some(arr) = hotel_choices.get("cloudAllowed").filter(|v| v.is_array()) {
            merged["cloudAllowed"] = arr.clone();
        }
        if let Some(exp) = hotel_choices.get("expires").filter(|v| v.is_u64()) {
            merged["expires"] = exp.clone();
        }
        if c.choices.policy.is_none()
            && let Some(preset) = hotel_choices.get("preset").filter(|v| v.is_string())
        {
            merged["preset"] = preset.clone();
        }
    } else {
        merged["cloudAllowed"] = json!([]);
        if let Some(exp) = hotel_choices.get("expires").filter(|v| v.is_u64()) {
            merged["expires"] = exp.clone();
        }
    }
    reply["loginChoices"] = merged;
}
pub const PASSWORD_LOSS_WARNING: &str = "密码仅用于本机派生密钥，平台无法找回；丢失密码将导致此存储对象数据永久丢失，且备份无法恢复。";

#[cfg(target_os = "android")]
pub(super) fn prompt_password_create(summary: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    super::android::prompt_password(summary, true)
        .ok()
        .flatten()
}
#[cfg(target_os = "android")]
pub(super) fn prompt_password_unlock(summary: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    super::android::prompt_password(summary, false)
        .ok()
        .flatten()
}
#[cfg(not(any(windows, target_os = "android")))]
pub(super) fn prompt_password_create(_: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    None
}
#[cfg(not(any(windows, target_os = "android")))]
pub(super) fn prompt_password_unlock(_: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    None
}
#[cfg(windows)]
pub(super) fn prompt_password_create(summary: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    dialog::password_create(summary)
}
#[cfg(windows)]
pub(super) fn prompt_password_unlock(summary: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    dialog::password_unlock(summary)
}
#[cfg(target_os = "android")]
fn ask_login(request: &LocalLoginRequest) -> Option<LocalLoginDecision> {
    let encoded = serde_json::to_string(request).ok()?;
    let raw = super::android::choose_login(&encoded).ok()??;
    serde_json::from_str::<LocalLoginDecision>(&raw).ok()
}
#[cfg(not(any(windows, target_os = "android")))]
fn ask_login(request: &LocalLoginRequest) -> Option<LocalLoginDecision> {
    Some(LocalLoginDecision {
        retention: request.retention,
        local_allowed: request.local_allowed.clone(),
    })
}
#[cfg(windows)]
fn ask_login(request: &LocalLoginRequest) -> Option<LocalLoginDecision> {
    if std::env::var_os("DAYDREAM_NATIVE_WIN32_DIALOG").is_none()
        && let Ok(result) = isolated_modal::show_login(request)
    {
        return result;
    }
    dialog::show_login(request)
}

pub(super) fn ask_manage(request: &LocalManageRequest) -> Option<LocalManageDecision> {
    #[cfg(windows)]
    {
        if std::env::var_os("DAYDREAM_NATIVE_WIN32_DIALOG").is_none()
            && let Ok(result) = isolated_modal::show_manage(request)
        {
            return result;
        }
        dialog::show_manage(request)
    }
    #[cfg(target_os = "android")]
    {
        let encoded = serde_json::to_string(request).ok()?;
        let raw = super::android::manage_local(&encoded).ok()??;
        serde_json::from_str::<LocalManageDecision>(&raw).ok()
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = request;
        None
    }
}

#[cfg(any(windows, test))]
mod isolated_modal {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn html_escape(input: &str) -> String {
        input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    }

    pub(super) fn render_html(req: &LocalLoginRequest, action_path: &str, csrf: &str) -> String {
        let cloud_text = if req.cloud_allowed.is_empty() {
            "无（仅普通登录）".to_owned()
        } else {
            req.cloud_allowed
                .iter()
                .map(|p| p.label_zh())
                .collect::<Vec<_>>()
                .join("、")
        };
        let retention_items = [
            ("rememberAccount", "记住账号", req.retention.remember_account),
            ("retainLocalData", "保留本地数据与缓存", req.retention.retain_local_data),
            ("keepLoggedIn", "保持登录状态", req.retention.keep_logged_in),
            ("autoLogin", "下次自动登录", req.retention.auto_login),
            ("backgroundOnline", "允许后台保持在线", req.retention.background_online),
            ("retainDeviceKeys", "保留本机设备密钥", req.retention.retain_device_keys),
        ];
        let mut retention_html = String::new();
        for (name, label, checked) in retention_items {
            let ck = if checked { " checked" } else { "" };
            retention_html.push_str(&format!(
                "<label class=\"row\"><input type=\"checkbox\" name=\"ret_{name}\" id=\"ret_{name}\" value=\"1\"{ck}><span>{label}</span></label>\n"
            ));
        }
        let mut normal_html = String::new();
        for &perm in LoginPermission::NORMAL_SDK_PERMISSIONS {
            let wire = perm.wire_name();
            let ck = if req.local_allowed.contains(&perm) {
                " checked"
            } else {
                ""
            };
            normal_html.push_str(&format!(
                "<label class=\"row\"><input type=\"checkbox\" name=\"perm\" value=\"{wire}\"{ck}><span>{}</span></label>\n",
                perm.label_zh()
            ));
        }
        let mut high_html = String::new();
        for &perm in LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS {
            let wire = perm.wire_name();
            let ck = if req.local_allowed.contains(&perm) {
                " checked"
            } else {
                ""
            };
            high_html.push_str(&format!(
                "<label class=\"row warn\"><input type=\"checkbox\" name=\"perm\" value=\"{wire}\"{ck}><span>{}</span></label>\n",
                perm.label_zh()
            ));
        }
        let preset_name = preset_label(req.preset);
        let init_json = serde_json::to_string(&json!({
            "preset": req.preset,
            "retention": req.retention,
            "localAllowed": req.local_allowed,
        }))
        .unwrap_or_else(|_| "{}".into());
        format!(
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>白日梦酒店 · 本次登录的本机权限确认</title>\
<style>\
:root{{color-scheme:light dark;font-family:\"Segoe UI\",\"Noto Sans SC\",sans-serif;}}\
body{{margin:0;padding:18px;background:Canvas;color:CanvasText;line-height:1.5;}}\
main{{max-width:620px;margin:0 auto;}}\
h1{{font-size:18px;margin:0 0 8px;}}\
pre.summary{{white-space:pre-wrap;font-family:inherit;background:Field;border:1px solid GrayText;border-radius:8px;padding:10px 12px;margin:0 0 12px;}}\
.badge{{display:inline-block;padding:2px 10px;border-radius:999px;border:1px solid GrayText;font-weight:600;}}\
fieldset{{border:1px solid GrayText;border-radius:8px;padding:10px 12px;margin:10px 0;}}\
legend{{font-weight:600;padding:0 6px;}}\
.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 12px;}}\
.row{{display:flex;align-items:center;gap:8px;padding:4px 2px;cursor:pointer;}}\
.actions{{display:flex;justify-content:flex-end;gap:10px;margin-top:14px;}}\
button{{padding:8px 16px;border-radius:6px;cursor:pointer;font-size:14px;}}\
@media (prefers-reduced-motion:reduce){{*{{transition:none!important;animation:none!important;}}}}\
</style></head><body><main>\
<h1>本次登录的本机权限确认（第二段隔离确认）</h1>\
<p>当前预设：<span id=\"presetBadge\" class=\"badge\" aria-live=\"polite\">{preset_name}</span>　·　第一段云端已确认（只读）：<strong>{}</strong></p>\
<pre class=\"summary\">{}</pre>\
<form method=\"post\" action=\"{action_path}\" id=\"f\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<fieldset><legend>账号保留方式（修改任一项将切换为自定义）</legend><div class=\"grid\">{retention_html}</div></fieldset>\
<fieldset><legend>普通本机 SDK 能力（仅脚本预设默认开启）</legend><div class=\"grid\">{normal_html}</div></fieldset>\
<fieldset><legend>高风险本机权限（所有预设默认关闭）</legend><div class=\"grid\">{high_html}</div></fieldset>\
<p id=\"hint\" aria-live=\"polite\">登录与二次验证、设备管理、授权管理与加强保护区永不可预选；本地确认不可扩大云端权限。</p>\
<div class=\"actions\">\
<button type=\"submit\" name=\"action\" value=\"cancel\">取消登录</button>\
<button type=\"submit\" name=\"action\" value=\"confirm\" autofocus>确认继续</button>\
</div></form>\
<script>const INIT={init_json};const f=document.getElementById('f');const b=document.getElementById('presetBadge');\
const rem=document.getElementById('ret_rememberAccount');const data=document.getElementById('ret_retainLocalData');\
const stay=document.getElementById('ret_keepLoggedIn');const auto=document.getElementById('ret_autoLogin');\
const keys=document.getElementById('ret_retainDeviceKeys');\
function sync(){{if(!rem.checked){{data.checked=false;stay.checked=false;auto.checked=false;keys.checked=false;}}\
if(!stay.checked){{auto.checked=false;}}\
const perms=[...f.querySelectorAll('input[name=perm]:checked')].map(e=>e.value).sort();\
const initPerms=(INIT.localAllowed||[]).slice().sort();\
const sameRet=rem.checked===INIT.retention.rememberAccount&&data.checked===INIT.retention.retainLocalData&&\
stay.checked===INIT.retention.keepLoggedIn&&auto.checked===INIT.retention.autoLogin&&\
document.getElementById('ret_backgroundOnline').checked===INIT.retention.backgroundOnline&&keys.checked===INIT.retention.retainDeviceKeys;\
const samePerm=perms.length===initPerms.length&&perms.every((v,i)=>v===initPerms[i]);\
b.textContent=(sameRet&&samePerm)?'{preset_name}':'自定义';}}\
f.addEventListener('change',sync);</script></main></body></html>",
            html_escape(&cloud_text),
            html_escape(&req.summary)
        )
    }

    pub(super) fn parse_post(
        body: &str,
        expected_csrf: &str,
    ) -> Result<Option<LocalLoginDecision>, &'static str> {
        let mut csrf = None;
        let mut action = None;
        let mut retention = AccountRetention {
            remember_account: false,
            retain_local_data: false,
            keep_logged_in: false,
            auto_login: false,
            background_online: false,
            retain_device_keys: false,
        };
        let mut local_allowed = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
            match k.as_ref() {
                "csrf" => csrf = Some(v.into_owned()),
                "action" => action = Some(v.into_owned()),
                "ret_rememberAccount" => retention.remember_account = v == "1",
                "ret_retainLocalData" => retention.retain_local_data = v == "1",
                "ret_keepLoggedIn" => retention.keep_logged_in = v == "1",
                "ret_autoLogin" => retention.auto_login = v == "1",
                "ret_backgroundOnline" => retention.background_online = v == "1",
                "ret_retainDeviceKeys" => retention.retain_device_keys = v == "1",
                "perm" => {
                    let perm = LoginPermission::from_wire_name(&v)?;
                    if perm.authority() != PermissionAuthority::Local {
                        return Err("CLOUD_PERMISSION_IMMUTABLE_LOCALLY");
                    }
                    local_allowed.insert(perm);
                }
                _ => {}
            }
        }
        if csrf.as_deref() != Some(expected_csrf) {
            return Err("CSRF_MISMATCH");
        }
        if action.as_deref() != Some("confirm") {
            return Ok(None);
        }
        if !retention.remember_account {
            retention.retain_local_data = false;
            retention.keep_logged_in = false;
            retention.auto_login = false;
            retention.retain_device_keys = false;
        }
        if !retention.keep_logged_in {
            retention.auto_login = false;
        }
        retention.validate()?;
        Ok(Some(LocalLoginDecision {
            retention,
            local_allowed,
        }))
    }

    const MAX_HTTP_BYTES: usize = 64 * 1024;
    const MAX_HTTP_BODY_BYTES: usize = 32 * 1024;

    pub(super) fn read_http_request(stream: &mut TcpStream) -> Option<String> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length: usize = 0;

        while Instant::now() < deadline {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > MAX_HTTP_BYTES {
                        return None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let headers = std::str::from_utf8(&buf[..pos]).ok()?;
                        for line in headers.lines().skip(1) {
                            if let Some((name, val)) = line.split_once(':') {
                                let key = name.trim();
                                if key.eq_ignore_ascii_case("transfer-encoding") {
                                    return None;
                                }
                                if key.eq_ignore_ascii_case("content-length") {
                                    let len = val.trim().parse::<usize>().ok()?;
                                    if len > MAX_HTTP_BODY_BYTES {
                                        return None;
                                    }
                                    content_length = len;
                                }
                            }
                        }
                        header_end = Some(pos + 4);
                    }
                    if let Some(start) = header_end
                        && buf.len() >= start + content_length
                    {
                        buf.truncate(start + content_length);
                        return Some(String::from_utf8_lossy(&buf).into_owned());
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if let Some(start) = header_end
                        && buf.len() >= start + content_length
                    {
                        buf.truncate(start + content_length);
                        return Some(String::from_utf8_lossy(&buf).into_owned());
                    }
                    break;
                }
                Err(_) => return None,
            }
        }
        let start = header_end?;
        if buf.len() < start + content_length {
            return None;
        }
        buf.truncate(start + content_length);
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    pub(super) fn render_manage_html(
        req: &LocalManageRequest,
        action_path: &str,
        csrf: &str,
    ) -> String {
        let mut perms_html = String::new();
        if req.active_local.is_empty() {
            perms_html.push_str("<p>当前没有已开启的本次登录本机预选权限。</p>");
        } else {
            for &perm in &req.active_local {
                let wire = perm.wire_name();
                perms_html.push_str(&format!(
                    "<label class=\"row\"><input type=\"checkbox\" name=\"revokePerm\" value=\"{wire}\"><span>撤销：{}</span></label>\n",
                    html_escape(perm.label_zh())
                ));
            }
        }
        let mut prefs_html = String::new();
        if req.local_preferences.is_empty() {
            prefs_html.push_str("<p>当前没有记住的本机永久免提醒偏好。</p>");
        } else {
            for item in &req.local_preferences {
                let checked = if req.focus_object.as_deref() == Some(item.object.as_str()) {
                    " checked"
                } else {
                    ""
                };
                let contents = html_escape(&item.contents.join("、"));
                prefs_html.push_str(&format!(
                    "<label class=\"row warn\"><input type=\"checkbox\" name=\"forgetObject\" value=\"{}\"{checked}><span>清除永久免提醒：{}（{} · {}）</span></label>\n",
                    html_escape(&item.object),
                    html_escape(&item.label),
                    html_escape(&item.purpose),
                    contents
                ));
            }
        }
        let preset_name = preset_label(req.preset);
        format!(
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>白日梦酒店 · 独立本机权限与隐私管理</title>\
<style>\
:root{{color-scheme:light dark;font-family:\"Segoe UI\",\"Noto Sans SC\",sans-serif;}}\
body{{margin:0;padding:18px;background:Canvas;color:CanvasText;line-height:1.5;}}\
main{{max-width:620px;margin:0 auto;}}\
h1{{font-size:18px;margin:0 0 8px;}}\
pre.summary{{white-space:pre-wrap;font-family:inherit;background:Field;border:1px solid GrayText;border-radius:8px;padding:10px 12px;margin:0 0 12px;}}\
.badge{{display:inline-block;padding:2px 10px;border-radius:999px;border:1px solid GrayText;font-weight:600;}}\
fieldset{{border:1px solid GrayText;border-radius:8px;padding:10px 12px;margin:10px 0;}}\
legend{{font-weight:600;padding:0 6px;}}\
.row{{display:flex;align-items:center;gap:8px;padding:4px 2px;cursor:pointer;}}\
.actions{{display:flex;justify-content:flex-end;gap:10px;margin-top:14px;flex-wrap:wrap;}}\
button{{padding:8px 16px;border-radius:6px;cursor:pointer;font-size:14px;}}\
</style></head><body><main>\
<h1>独立本机权限与隐私管理（高一级受信界面）</h1>\
<p>当前预设：<span class=\"badge\">{preset_name}</span>（仅限本次登录；普通业务前端无权直接修改）</p>\
<pre class=\"summary\">{}</pre>\
<form method=\"post\" action=\"{action_path}\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<fieldset><legend>本次登录已开启的本机权限（勾选即立即撤销）</legend>{perms_html}</fieldset>\
<fieldset><legend>本机永久免提醒偏好（勾选即清除并恢复读取提醒）</legend>{prefs_html}</fieldset>\
<div class=\"actions\">\
<button type=\"submit\" name=\"action\" value=\"cancel\">关闭</button>\
<button type=\"submit\" name=\"action\" value=\"revoke_all_local\">一键关闭全部本机预选</button>\
<button type=\"submit\" name=\"action\" value=\"apply\" autofocus>应用所选撤销</button>\
</div></form></main></body></html>",
            html_escape(&req.summary)
        )
    }

    pub(super) fn parse_manage_post(
        body: &str,
        expected_csrf: &str,
    ) -> Result<Option<LocalManageDecision>, &'static str> {
        let mut csrf = None;
        let mut action = None;
        let mut revoke_permissions = Vec::new();
        let mut forget_local_objects = Vec::new();
        for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
            match k.as_ref() {
                "csrf" => csrf = Some(v.into_owned()),
                "action" => action = Some(v.into_owned()),
                "revokePerm" => {
                    let perm = LoginPermission::from_wire_name(&v)?;
                    if perm.authority() != PermissionAuthority::Local {
                        return Err("CLOUD_PERMISSION_IMMUTABLE_LOCALLY");
                    }
                    revoke_permissions.push(perm.wire_name().to_owned());
                }
                "forgetObject" => {
                    let obj = v.trim();
                    if !obj.is_empty() && obj.len() <= 128 && obj.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                        forget_local_objects.push(obj.to_owned());
                    }
                }
                _ => {}
            }
        }
        if csrf.as_deref() != Some(expected_csrf) {
            return Err("CSRF_MISMATCH");
        }
        match action.as_deref() {
            Some("revoke_all_local") => Ok(Some(LocalManageDecision {
                revoke_permissions: vec!["localPrivacy".to_owned(), "device".to_owned()],
                forget_local_objects,
            })),
            Some("apply") => Ok(Some(LocalManageDecision {
                revoke_permissions,
                forget_local_objects,
            })),
            _ => Ok(None),
        }
    }

    #[cfg(windows)]
    fn write_response(stream: &mut TcpStream, status: &str, body: &str) {
        let response = format!(
            "HTTP/1.1 {status}\r\n\
Content-Type: text/html; charset=utf-8\r\n\
Cache-Control: no-store\r\n\
X-Frame-Options: DENY\r\n\
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    #[cfg(windows)]
    pub(super) fn show_login(req: &LocalLoginRequest) -> Result<Option<LocalLoginDecision>, ()> {
        let edge = ["ProgramFiles(x86)", "ProgramFiles"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|v| std::path::PathBuf::from(v).join("Microsoft/Edge/Application/msedge.exe"))
            .find(|v| v.is_file())
            .ok_or(())?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| ())?;
        let port = listener.local_addr().map_err(|_| ())?.port();
        listener.set_nonblocking(true).map_err(|_| ())?;
        let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let csrf = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let path = format!("/_ddh/local-confirm/{token}");
        let url = format!("http://127.0.0.1:{port}{path}");
        let profile = std::env::temp_dir().join(format!("ddh-local-confirm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&profile).map_err(|_| ())?;
        let mut child = std::process::Command::new(edge)
            .args([
                "--inprivate",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--window-size=680,760",
            ])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--app={url}"))
            .spawn()
            .map_err(|_| {
                let _ = std::fs::remove_dir_all(&profile);
            })?;
        let html = render_html(req, &path, &csrf);
        let deadline = Instant::now() + Duration::from_secs(118);
        let mut outcome: Option<LocalLoginDecision> = None;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(raw) = read_http_request(&mut stream) else {
                        write_response(&mut stream, "400 Bad Request", "Bad request");
                        continue;
                    };
                    let first_line = raw.lines().next().unwrap_or("");
                    if first_line.starts_with(&format!("GET {path} HTTP/")) {
                        write_response(&mut stream, "200 OK", &html);
                    } else if first_line.starts_with(&format!("POST {path} HTTP/")) {
                        let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        match parse_post(body, &csrf) {
                            Ok(decision) => {
                                outcome = decision;
                                write_response(
                                    &mut stream,
                                    "200 OK",
                                    "<!doctype html><meta charset=\"utf-8\"><p>已收到本机确认结果，可关闭窗口。</p><script>window.close();</script>",
                                );
                                break;
                            }
                            Err(_) => {
                                write_response(&mut stream, "403 Forbidden", "Invalid request");
                            }
                        }
                    } else {
                        write_response(&mut stream, "404 Not Found", "Not found");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(60));
                }
                Err(_) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&profile);
        Ok(outcome)
    }

    #[cfg(windows)]
    pub(super) fn show_manage(req: &LocalManageRequest) -> Result<Option<LocalManageDecision>, ()> {
        let edge = ["ProgramFiles(x86)", "ProgramFiles"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|v| std::path::PathBuf::from(v).join("Microsoft/Edge/Application/msedge.exe"))
            .find(|v| v.is_file())
            .ok_or(())?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| ())?;
        let port = listener.local_addr().map_err(|_| ())?.port();
        listener.set_nonblocking(true).map_err(|_| ())?;
        let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let csrf = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        let path = format!("/_ddh/local-manage/{token}");
        let url = format!("http://127.0.0.1:{port}{path}");
        let profile = std::env::temp_dir().join(format!("ddh-local-manage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&profile).map_err(|_| ())?;
        let mut child = std::process::Command::new(edge)
            .args([
                "--inprivate",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--window-size=680,720",
            ])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--app={url}"))
            .spawn()
            .map_err(|_| {
                let _ = std::fs::remove_dir_all(&profile);
            })?;
        let html = render_manage_html(req, &path, &csrf);
        let deadline = Instant::now() + Duration::from_secs(118);
        let mut outcome: Option<LocalManageDecision> = None;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(raw) = read_http_request(&mut stream) else {
                        write_response(&mut stream, "400 Bad Request", "Bad request");
                        continue;
                    };
                    let first_line = raw.lines().next().unwrap_or("");
                    if first_line.starts_with(&format!("GET {path} HTTP/")) {
                        write_response(&mut stream, "200 OK", &html);
                    } else if first_line.starts_with(&format!("POST {path} HTTP/")) {
                        let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        match parse_manage_post(body, &csrf) {
                            Ok(decision) => {
                                outcome = decision;
                                write_response(
                                    &mut stream,
                                    "200 OK",
                                    "<!doctype html><meta charset=\"utf-8\"><p>已更新本机权限与隐私偏好，可关闭窗口。</p><script>window.close();</script>",
                                );
                                break;
                            }
                            Err(_) => {
                                write_response(&mut stream, "403 Forbidden", "Invalid request");
                            }
                        }
                    } else {
                        write_response(&mut stream, "404 Not Found", "Not found");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(60));
                }
                Err(_) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&profile);
        Ok(outcome)
    }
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
                100 | 304 | 440 | 451..=453 => 0x82,
                105 | 301 | 302 => 0x81,
                _ => 0x80,
            });
            self.text(title);
            self.word(0);
        }
    }
    struct LoginDialogState<'a> {
        request: &'a super::LocalLoginRequest,
        decision: Option<super::LocalLoginDecision>,
    }

    fn set_check(window: HWND, id: i32, checked: bool) {
        // SAFETY: valid dialog handle and control id.
        unsafe {
            SendDlgItemMessageW(
                window,
                id,
                BM_SETCHECK,
                WPARAM(usize::from(checked)),
                LPARAM(0),
            );
        }
    }

    fn is_checked(window: HWND, id: i32) -> bool {
        // SAFETY: valid dialog handle and control id.
        unsafe { SendDlgItemMessageW(window, id, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1 }
    }

    fn read_login_decision(window: HWND) -> super::LocalLoginDecision {
        let mut retention = super::AccountRetention {
            remember_account: is_checked(window, 401),
            retain_local_data: is_checked(window, 402),
            keep_logged_in: is_checked(window, 403),
            auto_login: is_checked(window, 404),
            background_online: is_checked(window, 405),
            retain_device_keys: is_checked(window, 406),
        };
        if !retention.remember_account {
            retention.retain_local_data = false;
            retention.keep_logged_in = false;
            retention.auto_login = false;
            retention.retain_device_keys = false;
        }
        if !retention.keep_logged_in {
            retention.auto_login = false;
        }
        let mut local_allowed = std::collections::BTreeSet::new();
        for (idx, &perm) in super::LoginPermission::NORMAL_SDK_PERMISSIONS
            .iter()
            .enumerate()
        {
            if is_checked(window, 411 + idx as i32) {
                local_allowed.insert(perm);
            }
        }
        for (idx, &perm) in super::LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS
            .iter()
            .enumerate()
        {
            if is_checked(window, 421 + idx as i32) {
                local_allowed.insert(perm);
            }
        }
        super::LocalLoginDecision {
            retention,
            local_allowed,
        }
    }

    fn sync_login_controls(window: HWND, req: &super::LocalLoginRequest) {
        if !is_checked(window, 401) {
            for id in [402, 403, 404, 406] {
                set_check(window, id, false);
            }
        }
        if !is_checked(window, 403) {
            set_check(window, 404, false);
        }
        let current = read_login_decision(window);
        let unchanged =
            current.retention == req.retention && current.local_allowed == req.local_allowed;
        let label = format!(
            "当前预设：{}（修改任一保留项或权限即转为自定义）",
            if unchanged {
                super::preset_label(req.preset)
            } else {
                "自定义"
            }
        );
        let wide: Vec<u16> = label.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated UTF-16 string for static label id 440.
        unsafe {
            let _ = SetDlgItemTextW(window, 440, windows::core::PCWSTR(wide.as_ptr()));
        }
    }

    unsafe extern "system" fn login_events(
        window: HWND,
        msg: u32,
        param: WPARAM,
        lparam: LPARAM,
    ) -> isize {
        // SAFETY: state pointer is stack-pinned for the entire synchronous DialogBoxIndirectParamW call.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    SetWindowLongPtrW(window, GWLP_USERDATA, lparam.0);
                    if SetTimer(Some(window), 1, 118_000, None) == 0 {
                        let _ = EndDialog(window, 0);
                        return 1;
                    }
                    let ptr = lparam.0 as *const LoginDialogState<'_>;
                    if let Some(state) = ptr.as_ref() {
                        let r = state.request.retention;
                        for (id, val) in [
                            (401, r.remember_account),
                            (402, r.retain_local_data),
                            (403, r.keep_logged_in),
                            (404, r.auto_login),
                            (405, r.background_online),
                            (406, r.retain_device_keys),
                        ] {
                            set_check(window, id, val);
                        }
                        for (idx, &perm) in super::LoginPermission::NORMAL_SDK_PERMISSIONS
                            .iter()
                            .enumerate()
                        {
                            set_check(
                                window,
                                411 + idx as i32,
                                state.request.local_allowed.contains(&perm),
                            );
                        }
                        for (idx, &perm) in super::LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS
                            .iter()
                            .enumerate()
                        {
                            set_check(
                                window,
                                421 + idx as i32,
                                state.request.local_allowed.contains(&perm),
                            );
                        }
                        sync_login_controls(window, state.request);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND => {
                    let id = (param.0 & 0xffff) as i32;
                    if id == 2 {
                        let _ = EndDialog(window, 0);
                    } else if id == 1 {
                        let ptr = GetWindowLongPtrW(window, GWLP_USERDATA)
                            as *mut LoginDialogState<'_>;
                        if let Some(state) = ptr.as_mut() {
                            let decision = read_login_decision(window);
                            if decision.retention.validate().is_ok() {
                                state.decision = Some(decision);
                                let _ = EndDialog(window, 1);
                            }
                        } else {
                            let _ = EndDialog(window, 0);
                        }
                    } else if (401..=430).contains(&id) {
                        let ptr = GetWindowLongPtrW(window, GWLP_USERDATA)
                            as *const LoginDialogState<'_>;
                        if let Some(state) = ptr.as_ref() {
                            sync_login_controls(window, state.request);
                        }
                    } else {
                        return 0;
                    }
                }
                _ => return 0,
            }
        }
        1
    }

    pub(super) fn show_login(
        request: &super::LocalLoginRequest,
    ) -> Option<super::LocalLoginDecision> {
        run_login_dialog(request, Some(login_events))
    }

    fn present_manage(summary: &str, handler: DLGPROC) -> i32 {
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [3, 0, 0, 338, 210, 0, 0] {
            t.word(n)
        }
        t.text("白日梦酒店 · 独立本机权限与隐私管理");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(
            105,
            [12, 10, 314, 152],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &summary.replace('\n', "\r\n"),
        );
        t.control(2, [144, 172, 86, 24], WS_TABSTOP.0, "取消");
        t.control(
            1,
            [238, 172, 88, 24],
            WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
            "确认撤销",
        );
        // SAFETY: aligned template valid until DialogBoxIndirectParamW returns.
        unsafe { DialogBoxIndirectParamW(None, t.0.as_ptr().cast(), None, handler, LPARAM(0)) as i32 }
    }

    pub(super) fn show_manage(
        request: &super::LocalManageRequest,
    ) -> Option<super::LocalManageDecision> {
        let mut lines = vec![request.summary.clone()];
        if let Some(obj) = &request.focus_object
            && let Some(item) = request.local_preferences.iter().find(|p| &p.object == obj)
        {
            lines.push(format!(
                "即将清除本机永久免提醒：{}（{}）",
                item.label, item.purpose
            ));
            let text = lines.join("\n");
            let choice = present_manage(&text, Some(manage_confirm_events));
            return if choice == 1 {
                Some(super::LocalManageDecision {
                    revoke_permissions: Vec::new(),
                    forget_local_objects: vec![obj.clone()],
                })
            } else {
                None
            };
        }
        if !request.active_local.is_empty() {
            let names = request
                .active_local
                .iter()
                .map(|p| p.label_zh())
                .collect::<Vec<_>>()
                .join("、");
            lines.push(format!("已开启的本机预选权限：{names}"));
        }
        if !request.local_preferences.is_empty() {
            lines.push(format!(
                "已记住的本机永久免提醒对象数：{}",
                request.local_preferences.len()
            ));
        }
        lines.push("点击「确认撤销」将关闭所有本机预选并清除聚焦对象。".into());
        let text = lines.join("\n");
        let choice = present_manage(&text, Some(manage_confirm_events));
        if choice == 1 {
            Some(super::LocalManageDecision {
                revoke_permissions: vec!["localPrivacy".into(), "device".into()],
                forget_local_objects: request
                    .local_preferences
                    .iter()
                    .map(|p| p.object.clone())
                    .collect(),
            })
        } else {
            None
        }
    }

    unsafe extern "system" fn manage_confirm_events(
        window: HWND,
        msg: u32,
        param: WPARAM,
        _: LPARAM,
    ) -> isize {
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 118_000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND => match (param.0 & 0xffff) as i32 {
                    1 => {
                        let _ = EndDialog(window, 1);
                    }
                    2 => {
                        let _ = EndDialog(window, 0);
                    }
                    _ => return 0,
                },
                _ => return 0,
            }
        }
        1
    }

    fn run_login_dialog(
        request: &super::LocalLoginRequest,
        handler: DLGPROC,
    ) -> Option<super::LocalLoginDecision> {
        let mut state = LoginDialogState {
            request,
            decision: None,
        };
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [29, 0, 0, 396, 338, 0, 0] {
            t.word(n);
        }
        t.text("本次登录的本机权限确认");
        t.word(9);
        t.text("MS Shell Dlg 2");
        t.control(
            100,
            [12, 8, 372, 46],
            0x80,
            &request.summary.replace('\n', "\r\n"),
        );
        t.control(
            440,
            [12, 56, 372, 14],
            0x80,
            &format!("当前预设：{}", super::preset_label(request.preset)),
        );
        let checkbox = WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32;
        t.control(451, [12, 74, 372, 12], 0x80, "账号保留方式：");
        for (idx, title) in [
            "记住账号",
            "保留本地数据",
            "保持登录",
            "自动登录",
            "后台在线",
            "保留设备密钥",
        ]
        .into_iter()
        .enumerate()
        {
            let col = (idx % 3) as u16;
            let row = (idx / 3) as u16;
            t.control(
                401 + idx as u16,
                [14 + col * 124, 88 + row * 16, 120, 14],
                checkbox,
                title,
            );
        }
        t.control(
            452,
            [12, 124, 372, 12],
            0x80,
            "普通本机 SDK 能力（仅脚本预设默认开启）：",
        );
        for (idx, &perm) in super::LoginPermission::NORMAL_SDK_PERMISSIONS
            .iter()
            .enumerate()
        {
            let col = (idx % 3) as u16;
            let row = (idx / 3) as u16;
            t.control(
                411 + idx as u16,
                [14 + col * 124, 138 + row * 16, 120, 14],
                checkbox,
                perm.label_zh(),
            );
        }
        t.control(
            453,
            [12, 174, 372, 12],
            0x80,
            "高风险本机权限（所有预设默认关闭）：",
        );
        for (idx, &perm) in super::LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS
            .iter()
            .enumerate()
        {
            let col = (idx % 2) as u16;
            let row = (idx / 2) as u16;
            t.control(
                421 + idx as u16,
                [14 + col * 184, 188 + row * 16, 180, 14],
                checkbox,
                perm.label_zh(),
            );
        }
        t.control(2, [196, 304, 88, 24], WS_TABSTOP.0, "取消登录");
        t.control(
            1,
            [292, 304, 92, 24],
            WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
            "确认继续",
        );
        // SAFETY: aligned DLGTEMPLATE with exact 29 items and stack-pinned LoginDialogState.
        let code = unsafe {
            DialogBoxIndirectParamW(
                None,
                t.0.as_ptr().cast(),
                None,
                handler,
                LPARAM(&mut state as *mut LoginDialogState<'_> as isize),
            )
        };
        if code == 1 { state.decision } else { None }
    }

    #[test]
    fn native_login_dialog_preserves_per_item_permissions_and_script_minus_mic() {
        // Headless exercise: Script preset starts with 6 normal SDK perms ON and 10 high-risk OFF.
        // Unchecking ONLY ForegroundMicrophone (414) keeps the other 5 normal perms ON and all 10 high-risk OFF.
        unsafe extern "system" fn uncheck_mic(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            // SAFETY: synchronously verifies checkbox states before closing test dialog.
            unsafe {
                if msg == WM_INITDIALOG {
                    login_events(window, msg, param, lparam);
                    for id in 411..=416 {
                        assert!(is_checked(window, id), "normal perm {id} should start checked for Script");
                    }
                    for id in 421..=430 {
                        assert!(!is_checked(window, id), "high-risk perm {id} must start unchecked");
                    }
                    // Uncheck ONLY ForegroundMicrophone (414)
                    set_check(window, 414, false);
                    login_events(window, WM_COMMAND, WPARAM(414), LPARAM(0));
                    return login_events(window, WM_COMMAND, WPARAM(1), LPARAM(0));
                }
                login_events(window, msg, param, lparam)
            }
        }
        unsafe extern "system" fn cancel_dialog(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            unsafe {
                if msg == WM_INITDIALOG {
                    login_events(window, msg, param, lparam);
                    return login_events(window, WM_COMMAND, WPARAM(2), LPARAM(0));
                }
                login_events(window, msg, param, lparam)
            }
        }
        let policy = super::UnifiedLoginPolicy::from_preset(super::LoginPreset::Script, "traveler").unwrap();
        let req = super::LocalLoginRequest {
            summary: "本机权限逐项测试".into(),
            product: "traveler".into(),
            preset: policy.preset,
            retention: policy.retention,
            cloud_allowed: policy.cloud_allowed,
            local_allowed: policy.local_allowed,
        };
        let decision = run_login_dialog(&req, Some(uncheck_mic)).expect("confirmed");
        assert!(!decision.local_allowed.contains(&super::LoginPermission::ForegroundMicrophone));
        for perm in [
            super::LoginPermission::Notifications,
            super::LoginPermission::BackgroundRun,
            super::LoginPermission::ForegroundCamera,
            super::LoginPermission::SingleLocation,
            super::LoginPermission::ClipboardWrite,
        ] {
            assert!(decision.local_allowed.contains(&perm), "expected {perm:?} still enabled");
        }
        for &perm in super::LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS {
            assert!(!decision.local_allowed.contains(&perm));
        }
        assert!(run_login_dialog(&req, Some(cancel_dialog)).is_none());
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
    struct PasswordDialogState {
        create: bool,
        password: Option<zeroize::Zeroizing<Vec<u8>>>,
    }

    fn read_edit_utf8(window: HWND, id: i32) -> zeroize::Zeroizing<Vec<u8>> {
        let mut wide = zeroize::Zeroizing::new(vec![0u16; 1026]);
        // SAFETY: wide buffer is valid for its full capacity; Win32 writes at most cap-1 UTF-16 units + NUL.
        let len = unsafe { GetDlgItemTextW(window, id, &mut wide) } as usize;
        let text = String::from_utf16_lossy(&wide[..len.min(1025)]);
        zeroize::Zeroizing::new(text.into_bytes())
    }

    fn wipe_edit(window: HWND, id: i32) {
        let empty = [0u16];
        // SAFETY: NUL-terminated UTF-16 string clearing control text buffer.
        unsafe {
            let _ = SetDlgItemTextW(window, id, windows::core::PCWSTR(empty.as_ptr()));
        }
    }

    fn set_status(window: HWND, text: &str) {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated UTF-16 string for dialog status label.
        unsafe {
            let _ = SetDlgItemTextW(window, 304, windows::core::PCWSTR(wide.as_ptr()));
        }
    }

    unsafe extern "system" fn password_events(
        window: HWND,
        msg: u32,
        param: WPARAM,
        lparam: LPARAM,
    ) -> isize {
        // SAFETY: state pointer lives on the caller's stack for the entire synchronous DialogBoxIndirectParamW call.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    SetWindowLongPtrW(window, GWLP_USERDATA, lparam.0);
                    if SetTimer(Some(window), 1, 110_000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    wipe_edit(window, 301);
                    wipe_edit(window, 302);
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND if param.0 & 0xffff == 2 => {
                    wipe_edit(window, 301);
                    wipe_edit(window, 302);
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND if param.0 & 0xffff == 1 => {
                    let ptr = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut PasswordDialogState;
                    if ptr.is_null() {
                        let _ = EndDialog(window, 0);
                        return 1;
                    }
                    let state = &mut *ptr;
                    if state.create {
                        let checked =
                            SendDlgItemMessageW(window, 303, BM_GETCHECK, WPARAM(0), LPARAM(0)).0
                                == 1;
                        if !checked {
                            set_status(window, "请先勾选不可恢复风险确认");
                            return 1;
                        }
                        let p1 = read_edit_utf8(window, 301);
                        let p2 = read_edit_utf8(window, 302);
                        if p1.is_empty() || p1.len() > 1024 {
                            set_status(window, "密码长度需为 1–1024 字节");
                            return 1;
                        }
                        if *p1 != *p2 {
                            set_status(window, "两次输入的密码不一致");
                            return 1;
                        }
                        wipe_edit(window, 301);
                        wipe_edit(window, 302);
                        state.password = Some(p1);
                        let _ = EndDialog(window, 1);
                    } else {
                        let p1 = read_edit_utf8(window, 301);
                        if p1.is_empty() || p1.len() > 1024 {
                            set_status(window, "请输入有效密码（1–1024 字节）");
                            return 1;
                        }
                        wipe_edit(window, 301);
                        state.password = Some(p1);
                        let _ = EndDialog(window, 1);
                    }
                }
                _ => return 0,
            }
        }
        1
    }

    pub(super) fn password_create(summary: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        run_password_create(summary, Some(password_events))
    }

    fn run_password_create(
        summary: &str,
        handler: DLGPROC,
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let mut state = PasswordDialogState {
            create: true,
            password: None,
        };
        let prompt = format!("{summary}\r\n\r\n{}", super::PASSWORD_LOSS_WARNING);
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [7, 0, 0, 340, 212, 0, 0] {
            t.word(n);
        }
        t.text("白日梦酒店 · 设置本机加密密码");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(100, [14, 10, 312, 54], 0x80, &prompt);
        let pw_style = WS_TABSTOP.0 | WS_BORDER.0 | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
        t.control(301, [14, 70, 312, 18], pw_style, "");
        t.control(302, [14, 94, 312, 18], pw_style, "");
        t.control(
            303,
            [14, 118, 312, 24],
            WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
            "我已确认：密码丢失后数据永久丢失且备份不可恢复",
        );
        t.control(304, [14, 146, 312, 16], 0x80, "");
        t.control(2, [142, 174, 84, 24], WS_TABSTOP.0, "取消");
        t.control(
            1,
            [234, 174, 92, 24],
            WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
            "确认设置密码",
        );
        // SAFETY: aligned template and stack-pinned state outlive synchronous dialog call.
        let code = unsafe {
            DialogBoxIndirectParamW(
                None,
                t.0.as_ptr().cast(),
                None,
                handler,
                LPARAM(&mut state as *mut PasswordDialogState as isize),
            )
        };
        if code == 1 { state.password } else { None }
    }

    pub(super) fn password_unlock(summary: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        run_password_unlock(summary, Some(password_events))
    }

    fn run_password_unlock(
        summary: &str,
        handler: DLGPROC,
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let mut state = PasswordDialogState {
            create: false,
            password: None,
        };
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [5, 0, 0, 320, 146, 0, 0] {
            t.word(n);
        }
        t.text("白日梦酒店 · 输入本机加密密码解锁");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(100, [14, 12, 292, 42], 0x80, &summary.replace('\n', "\r\n"));
        let pw_style = WS_TABSTOP.0 | WS_BORDER.0 | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
        t.control(301, [14, 60, 292, 18], pw_style, "");
        t.control(304, [14, 84, 292, 16], 0x80, "");
        t.control(2, [132, 110, 80, 24], WS_TABSTOP.0, "取消");
        t.control(
            1,
            [220, 110, 86, 24],
            WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
            "解锁",
        );
        // SAFETY: aligned template and stack-pinned state outlive synchronous dialog call.
        let code = unsafe {
            DialogBoxIndirectParamW(
                None,
                t.0.as_ptr().cast(),
                None,
                handler,
                LPARAM(&mut state as *mut PasswordDialogState as isize),
            )
        };
        if code == 1 { state.password } else { None }
    }

    #[test]
    fn password_create_requires_warning_checkbox_and_matching_passwords() {
        unsafe extern "system" fn exercise(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            // SAFETY: synchronously exercises validation before closing the test dialog.
            unsafe {
                if msg == WM_INITDIALOG {
                    password_events(window, msg, param, lparam);
                    let p1: Vec<u16> = "correct-horse-99\0".encode_utf16().collect();
                    let bad: Vec<u16> = "wrong-confirm\0".encode_utf16().collect();
                    let _ = SetDlgItemTextW(window, 301, windows::core::PCWSTR(p1.as_ptr()));
                    let _ = SetDlgItemTextW(window, 302, windows::core::PCWSTR(p1.as_ptr()));
                    // 1. Clicking OK without checking warning checkbox must NOT accept.
                    password_events(window, WM_COMMAND, WPARAM(1), LPARAM(0));
                    let state =
                        &*(GetWindowLongPtrW(window, GWLP_USERDATA) as *const PasswordDialogState);
                    assert!(state.password.is_none());
                    // 2. Check box, but mismatched confirm password must NOT accept.
                    SendDlgItemMessageW(window, 303, BM_SETCHECK, WPARAM(1), LPARAM(0));
                    let _ = SetDlgItemTextW(window, 302, windows::core::PCWSTR(bad.as_ptr()));
                    password_events(window, WM_COMMAND, WPARAM(1), LPARAM(0));
                    let state =
                        &*(GetWindowLongPtrW(window, GWLP_USERDATA) as *const PasswordDialogState);
                    assert!(state.password.is_none());
                    // 3. Matching confirm + checked warning accepts and wipes edit controls.
                    let _ = SetDlgItemTextW(window, 302, windows::core::PCWSTR(p1.as_ptr()));
                    return password_events(window, WM_COMMAND, WPARAM(1), LPARAM(0));
                }
                password_events(window, msg, param, lparam)
            }
        }
        let pw = run_password_create("日记加密仓", Some(exercise)).expect("password accepted");
        assert_eq!(&*pw, b"correct-horse-99");
    }

    #[test]
    fn password_unlock_returns_password_and_cancel_returns_none() {
        unsafe extern "system" fn ok_proc(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            unsafe {
                if msg == WM_INITDIALOG {
                    password_events(window, msg, param, lparam);
                    let p1: Vec<u16> = "unlock-secret\0".encode_utf16().collect();
                    let _ = SetDlgItemTextW(window, 301, windows::core::PCWSTR(p1.as_ptr()));
                    return password_events(window, WM_COMMAND, WPARAM(1), LPARAM(0));
                }
                password_events(window, msg, param, lparam)
            }
        }
        unsafe extern "system" fn cancel_proc(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            unsafe {
                if msg == WM_INITDIALOG {
                    password_events(window, msg, param, lparam);
                    return password_events(window, WM_COMMAND, WPARAM(2), LPARAM(0));
                }
                password_events(window, msg, param, lparam)
            }
        }
        let got = run_password_unlock("解锁日记", Some(ok_proc)).expect("unlock accepted");
        assert_eq!(&*got, b"unlock-secret");
        assert!(run_password_unlock("解锁日记", Some(cancel_proc)).is_none());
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

    #[test]
    fn script_minus_microphone_and_single_item_edits_and_revocation() {
        // Minimal reproducer from R11 Plan §A:
        // Start with Script preset (6 normal SDK perms ON, all high-risk & privacy OFF),
        // uncheck ONLY ForegroundMicrophone -> other 5 remain ON, preset transitions to Custom.
        let op = uuid::Uuid::new_v4();
        let mut c = Choices::stage_handshake(
            op,
            "traveler",
            "__Host-ddh-traveler-session=script-minus-mic".into(),
            LoginPreset::Script,
            AccountRetention::for_preset(LoginPreset::Script),
            BTreeSet::new(),
            1000,
            120,
        )
        .unwrap();
        assert_eq!(c.begin(), Some(op));
        let req = c.staged_request("脚本减麦克风测试".into());
        assert_eq!(req.preset, LoginPreset::Script);
        assert_eq!(req.local_allowed.len(), 6);
        let mut edited = req.local_allowed.clone();
        assert!(edited.remove(&LoginPermission::ForegroundMicrophone));
        let res = c.complete_staged_decision(
            op,
            Some(LocalLoginDecision {
                retention: req.retention,
                local_allowed: edited,
            }),
            1010,
        );
        let HandshakeResolution::Confirmed { policy } = res else {
            panic!("expected Confirmed, got {res:?}");
        };
        assert_eq!(policy.preset, LoginPreset::Custom);
        assert!(!c.allows_local_permission(LoginPermission::ForegroundMicrophone));
        assert!(!c.allows_capture("microphone", false));
        assert!(!c.allows_capture("microphone", true));
        assert!(c.allows_capture("camera", false));
        assert!(!c.allows_capture("camera", true));
        assert!(!c.allows_capture("screen", false));
        assert!(c.allows_location(false));
        assert!(!c.allows_location(true));
        assert!(c.allows_local_permission(LoginPermission::Notifications));
        assert!(c.allows_local_permission(LoginPermission::BackgroundRun));
        assert!(c.allows_local_permission(LoginPermission::ClipboardWrite));
        assert!(!c.allows_private());
        for &perm in LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS {
            assert!(!c.allows_local_permission(perm));
        }

        // Revoking a single local permission turns off ONLY that one permission.
        assert!(c.close("notifications"));
        assert!(!c.allows_local_permission(LoginPermission::Notifications));
        assert!(c.allows_capture("camera", false));
        assert!(c.allows_location(false));
        assert!(c.allows_local_permission(LoginPermission::BackgroundRun));
        assert!(c.allows_local_permission(LoginPermission::ClipboardWrite));
        assert!(c.allows_device());

        // Policy summary exposes exact retention & remaining 4 localAllowed items.
        let summary = c.policy_summary(false);
        assert_eq!(summary["preset"], "custom");
        assert_eq!(summary["retention"]["rememberAccount"], true);
        let items: Vec<&str> = summary["localAllowed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(items.len(), 4);
        assert!(!items.contains(&"notifications"));
        assert!(!items.contains(&"foregroundMicrophone"));
        assert!(items.contains(&"foregroundCamera"));
        assert!(items.contains(&"singleLocation"));

        // Modifying ONLY retention over Personal switches preset to Custom.
        let op2 = uuid::Uuid::new_v4();
        let mut c2 = Choices::stage_handshake(
            op2,
            "traveler",
            "__Host-ddh-traveler-session=ret-only".into(),
            LoginPreset::Personal,
            AccountRetention::for_preset(LoginPreset::Personal),
            BTreeSet::new(),
            2000,
            120,
        )
        .unwrap();
        assert_eq!(c2.begin(), Some(op2));
        let mut ret2 = AccountRetention::for_preset(LoginPreset::Personal);
        ret2.auto_login = false;
        let HandshakeResolution::Confirmed { policy: p2 } = c2.complete_staged_decision(
            op2,
            Some(LocalLoginDecision {
                retention: ret2,
                local_allowed: BTreeSet::new(),
            }),
            2005,
        ) else {
            panic!("expected Confirmed");
        };
        assert_eq!(p2.preset, LoginPreset::Custom);
        assert!(!p2.retention.auto_login);
        assert!(p2.local_allowed.is_empty());

        // Enabling ONLY LocalPrivacyRead over Personal switches preset to Custom,
        // keeps all other 15 local perms OFF and cloud_allowed unchanged.
        let op3 = uuid::Uuid::new_v4();
        let mut c3 = Choices::stage_handshake(
            op3,
            "traveler",
            "__Host-ddh-traveler-session=priv-only".into(),
            LoginPreset::Personal,
            AccountRetention::for_preset(LoginPreset::Personal),
            BTreeSet::new(),
            3000,
            120,
        )
        .unwrap();
        assert_eq!(c3.begin(), Some(op3));
        let mut only_priv = BTreeSet::new();
        only_priv.insert(LoginPermission::LocalPrivacyRead);
        let HandshakeResolution::Confirmed { policy: p3 } = c3.complete_staged_decision(
            op3,
            Some(LocalLoginDecision {
                retention: AccountRetention::for_preset(LoginPreset::Personal),
                local_allowed: only_priv,
            }),
            3005,
        ) else {
            panic!("expected Confirmed");
        };
        assert_eq!(p3.preset, LoginPreset::Custom);
        assert!(c3.allows_private());
        assert!(!c3.allows_device());
        assert!(p3.cloud_allowed.is_empty());

        // Attempting to smuggle a cloud permission via Stage 2 local confirmation rolls back!
        let op4 = uuid::Uuid::new_v4();
        let mut c4 = Choices::stage_handshake(
            op4,
            "traveler",
            "__Host-ddh-traveler-session=smuggle-cloud".into(),
            LoginPreset::Personal,
            AccountRetention::for_preset(LoginPreset::Personal),
            BTreeSet::new(),
            4000,
            120,
        )
        .unwrap();
        assert_eq!(c4.begin(), Some(op4));
        let mut smuggled = BTreeSet::new();
        smuggled.insert(LoginPermission::Payment);
        assert_eq!(
            c4.complete_staged_decision(
                op4,
                Some(LocalLoginDecision {
                    retention: AccountRetention::for_preset(LoginPreset::Personal),
                    local_allowed: smuggled,
                }),
                4005,
            ),
            HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some("__Host-ddh-traveler-session=smuggle-cloud".into()),
                reason: "LOCAL_CONFIRM_CANCELLED",
            }
        );
    }

    #[test]
    fn isolated_modal_renders_and_parses_granular_permissions_and_rejects_csrf_and_cloud_smuggling() {
        let base = UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
        let req = LocalLoginRequest {
            summary: "白日梦酒店 · 隔离弹窗测试".into(),
            product: "traveler".into(),
            preset: base.preset,
            retention: base.retention,
            cloud_allowed: BTreeSet::new(),
            local_allowed: base.local_allowed,
        };
        let html = isolated_modal::render_html(&req, "/_ddh/local-confirm/tok", "csrf123");
        assert!(html.contains("当前预设：<span id=\"presetBadge\""));
        assert!(html.contains("value=\"foregroundMicrophone\" checked"));
        assert!(html.contains("value=\"localPrivacyRead\">"));
        assert!(!html.contains("value=\"localPrivacyRead\" checked"));
        assert!(html.contains("aria-live=\"polite\""));

        // Confirm Script minus ForegroundMicrophone
        let body = "csrf=csrf123&action=confirm&ret_rememberAccount=1&ret_retainLocalData=1&ret_keepLoggedIn=1&ret_autoLogin=1&ret_backgroundOnline=1&ret_retainDeviceKeys=1&perm=notifications&perm=backgroundRun&perm=foregroundCamera&perm=singleLocation&perm=clipboardWrite";
        let decision = isolated_modal::parse_post(body, "csrf123")
            .unwrap()
            .expect("confirmed");
        assert!(!decision.local_allowed.contains(&LoginPermission::ForegroundMicrophone));
        assert_eq!(decision.local_allowed.len(), 5);
        assert!(decision.retention.auto_login);

        // Cancel returns Ok(None)
        assert!(
            isolated_modal::parse_post("csrf=csrf123&action=cancel", "csrf123")
                .unwrap()
                .is_none()
        );
        // Wrong CSRF rejected
        assert_eq!(
            isolated_modal::parse_post(body, "other-csrf").unwrap_err(),
            "CSRF_MISMATCH"
        );
        // Cloud permission or forbidden capability smuggled via POST rejected
        assert_eq!(
            isolated_modal::parse_post("csrf=csrf123&action=confirm&perm=studioPublish", "csrf123")
                .unwrap_err(),
            "CLOUD_PERMISSION_IMMUTABLE_LOCALLY"
        );
        assert_eq!(
            isolated_modal::parse_post("csrf=csrf123&action=confirm&perm=strongVault", "csrf123")
                .unwrap_err(),
            "FORBIDDEN_PREALLOW_CAPABILITY"
        );
    }

    #[test]
    fn isolated_modal_reads_split_tcp_header_and_body_and_parses_manage_post() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = "csrf=tok999&action=apply&revokePerm=foregroundMicrophone&forgetObject=obj-123";
        let header = format!(
            "POST /_ddh/local-manage/abc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let client = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(header.as_bytes()).unwrap();
            s.flush().unwrap();
            std::thread::sleep(Duration::from_millis(40));
            s.write_all(&body.as_bytes()[..20]).unwrap();
            s.flush().unwrap();
            std::thread::sleep(Duration::from_millis(40));
            s.write_all(&body.as_bytes()[20..]).unwrap();
            s.flush().unwrap();
        });
        let (mut server, _) = listener.accept().unwrap();
        let raw = isolated_modal::read_http_request(&mut server).expect("full HTTP request");
        client.join().unwrap();
        let (_, parsed_body) = raw.split_once("\r\n\r\n").unwrap();
        assert_eq!(parsed_body, body);

        let decision = isolated_modal::parse_manage_post(parsed_body, "tok999")
            .unwrap()
            .expect("applied");
        assert_eq!(decision.revoke_permissions, vec!["foregroundMicrophone"]);
        assert_eq!(decision.forget_local_objects, vec!["obj-123"]);

        // Reject cloud permission tampering and wrong CSRF
        assert_eq!(
            isolated_modal::parse_manage_post("csrf=tok999&action=apply&revokePerm=payment", "tok999")
                .unwrap_err(),
            "CLOUD_PERMISSION_IMMUTABLE_LOCALLY"
        );
        assert_eq!(
            isolated_modal::parse_manage_post(parsed_body, "wrong").unwrap_err(),
            "CSRF_MISMATCH"
        );
    }
}
