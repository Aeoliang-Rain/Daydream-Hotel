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

pub(super) fn product_label(product: &str) -> &'static str {
    match product {
        "studio" => "造梦空间",
        "admin" => "酒店后台",
        _ => "白日梦酒店",
    }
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

/// Computes the staged `(preset, retention)` for Stage 2 without letting a default/prior
/// `Personal` binding policy silently overwrite `Incognito` or `Temporary` zero-retention
/// choices selected in Stage 1 (`SEC-08`), while intersecting stricter local settings.
pub(super) fn effective_staged_retention(
    raw_preset: Option<&str>,
    binding_retention: AccountRetention,
) -> (LoginPreset, AccountRetention) {
    let explicit = match raw_preset {
        Some("personal") => Some(LoginPreset::Personal),
        Some("temporary") => Some(LoginPreset::Temporary),
        Some("incognito") => Some(LoginPreset::Incognito),
        Some("script") => Some(LoginPreset::Script),
        Some("custom") => Some(LoginPreset::Custom),
        _ => None,
    };
    match explicit {
        Some(
            preset @ (LoginPreset::Personal
            | LoginPreset::Temporary
            | LoginPreset::Incognito
            | LoginPreset::Script),
        ) => {
            let base = AccountRetention::for_preset(preset);
            let mut ret = AccountRetention {
                remember_account: base.remember_account && binding_retention.remember_account,
                retain_local_data: base.retain_local_data && binding_retention.retain_local_data,
                keep_logged_in: base.keep_logged_in && binding_retention.keep_logged_in,
                auto_login: base.auto_login && binding_retention.auto_login,
                background_online: base.background_online && binding_retention.background_online,
                retain_device_keys: base.retain_device_keys && binding_retention.retain_device_keys,
            };
            if !ret.remember_account {
                ret.retain_local_data = false;
                ret.keep_logged_in = false;
                ret.auto_login = false;
                ret.background_online = false;
                ret.retain_device_keys = false;
            }
            if !ret.keep_logged_in {
                ret.auto_login = false;
                ret.background_online = false;
            }
            (preset, ret)
        }
        Some(LoginPreset::Custom) => (LoginPreset::Custom, binding_retention),
        None => (parse_preset(raw_preset, binding_retention), binding_retention),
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
    pub(super) fn rollback_notice(&self) -> Option<&'static str> {
        match self.handshake.as_ref()? {
            HandshakeState::RolledBack {
                reason: "LOCAL_CONFIRM_TIMEOUT",
                ..
            } => Some("LOGIN_EXPIRED"),
            HandshakeState::RolledBack { .. } => Some("LOGIN_CANCELLED"),
            _ => None,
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
/// Only the native dialog can return an affirmative decision. The caller
/// must bind the displayed operation and re-check the session on return.
pub(crate) async fn confirm_action(title: &str, details: &str) -> bool {
    if title.is_empty() || title.chars().count() > 80 || title.contains('\n')
        || details.is_empty() || details.encode_utf16().count() > 24_000
        || title.chars().chain(details.chars()).any(|ch| {
            (ch.is_control() && ch != '\n')
                || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return false;
    }
    static ACTIVE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let Ok(permit) = ACTIVE.try_acquire() else { return false; };
    let title = title.to_owned();
    let details = details.to_owned();
    let issued = Instant::now();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        #[cfg(windows)]
        let approved = dialog::confirm_action(&title, &details);
        #[cfg(target_os = "android")]
        let approved = super::android::confirm_action(&format!("{title}\n{details}")).unwrap_or(false);
        #[cfg(not(any(windows, target_os = "android")))]
        let approved = { let _ = (&title, &details); false };
        approved && issued.elapsed() < Duration::from_secs(90)
    }).await.unwrap_or(false)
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
fn short_user_id(raw_user: &str) -> String {
    if uuid::Uuid::parse_str(raw_user).is_ok() {
        raw_user.chars().take(8).collect()
    } else {
        raw_user.to_owned()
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
    let product = product_label(&s.product);
    let origin = url::Url::parse(&c.entry)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    let name = label(reply["name"].as_str().unwrap_or_default());
    let raw_user = label(reply["id"].as_str().unwrap_or_default());
    let user = short_user_id(&raw_user);
    let traveler_line = match (name.is_empty(), user.is_empty()) {
        (false, false) => format!("旅者 {name} · {user}"),
        (false, true) => format!("旅者 {name}"),
        (true, false) => format!("旅者 {user}"),
        (true, true) => "旅者".into(),
    };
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
        "{product} · {origin}\n{traveler_line}\n登录预设：{preset}\n预允许仅在本次登录中对符合条件的梦境有效。未勾选可按需申请。系统权限和本人确认仍须单独核对。{scope}\n取消或关闭窗口将中止本次登录并撤销云端会话。"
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
    #[cfg(windows)]
    let mut auth_browser_to_close: Option<std::sync::Arc<crate::SpawnedBrowser>> = None;
    let (resolution, revoke_target, should_focus) = {
        let mut guard = s.connection.lock().await;
        let Some(current) = guard.as_mut() else {
            return HandshakeResolution::Ignored;
        };
        let Some(staged) = current.staged.as_ref().filter(|st| st.operation_id == id) else {
            return HandshakeResolution::Ignored;
        };
        let fallback_session = staged.session.clone();
        let mut resolution = current
            .choices
            .complete_staged_decision(id, decision, now_secs);
        let mut delivered = None;
        if matches!(&resolution, HandshakeResolution::Confirmed { .. }) {
            // Keep the accepted permissions private until the product has
            // acknowledged this exact attempt. Cancellation can still win.
            let mut approved = std::mem::take(&mut current.choices);
            let request = super::staged_request(
                &current.http, &current.entry, &current.routing, &staged.session,
                staged.visit.as_ref(), staged.privacy.as_ref(), "native-confirm",
            );
            #[cfg(any(windows, target_os = "android"))]
            let request = current.binding.services.require(super::Service::Identity).and(request);
            let route = (current.http.clone(), current.entry.clone(), current.routing.clone());
            drop(guard);
            let result = super::confirm_staged(request, &s.product).await;
            guard = s.connection.lock().await;
            let Some(current) = guard.as_mut().filter(|c| {
                c.staged.as_ref().is_some_and(|st| st.operation_id == id)
            }) else {
                drop(guard);
                if let Ok(cookie) = result {
                    let _ = super::revoke_cloud_session(&route.0, &route.1, &route.2, &cookie).await;
                }
                return HandshakeResolution::Ignored;
            };
            match result {
                Ok(cookie) => {
                    if let Some(HandshakeState::Active { cloud_session_id, .. }) = &mut approved.handshake {
                        *cloud_session_id = cookie.clone();
                    }
                    current.choices = approved;
                    delivered = Some(cookie);
                }
                Err(_) => {
                    let reason = "LOCAL_CONFIRM_FAILED";
                    let revoke = current.choices.cancel_local_confirmation_with_reason(
                        Some(fallback_session.clone()), reason,
                    );
                    resolution = HandshakeResolution::RolledBack {
                        cloud_session_to_revoke: revoke,
                        reason,
                    };
                }
            }
        }
        let current = guard.as_mut().unwrap();
        match &resolution {
            HandshakeResolution::Confirmed { policy } => {
                let staged = current.staged.take().unwrap();
                #[cfg(windows)]
                {
                    auth_browser_to_close = staged.auth_browser;
                }
                #[cfg(any(windows, target_os = "android"))]
                {
                    current.automation.complete_login(staged.tool);
                    current.binding.policy = policy.retention.into();
                }
                #[cfg(not(any(windows, target_os = "android")))]
                let _ = policy;
                current.session = delivered;
                current.visit = staged.visit;
                current.privacy = staged.privacy;
                (resolution, None, true)
            }
            HandshakeResolution::RolledBack {
                cloud_session_to_revoke,
                ..
            } => {
                #[cfg(windows)]
                {
                    auth_browser_to_close = current.staged.take().and_then(|st| st.auth_browser);
                }
                #[cfg(not(windows))]
                {
                    current.staged = None;
                }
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
                (resolution, revoke, true)
            }
            HandshakeResolution::Ignored => (resolution, None, false),
        }
    };
    if let Some((http, entry, routing, sid)) = revoke_target {
        let _ = super::revoke_cloud_session(&http, &entry, &routing, &sid).await;
    }
    #[cfg(windows)]
    {
        if let Some(browser) = auth_browser_to_close {
            browser.close();
        }
        if should_focus {
            let _ = crate::system_verification::focus_window(s.port);
        }
    }
    #[cfg(not(windows))]
    let _ = should_focus;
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
            let decision = tokio::time::timeout(
                Duration::from_secs(120),
                tokio::task::spawn_blocking(move || ask_login(&request)),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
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
#[cfg(windows)]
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
#[cfg(all(not(any(windows, target_os = "android")), test))]
fn ask_login(request: &LocalLoginRequest) -> Option<LocalLoginDecision> {
    Some(LocalLoginDecision {
        retention: request.retention,
        local_allowed: request.local_allowed.clone(),
    })
}
#[cfg(all(not(any(windows, target_os = "android")), not(test)))]
fn ask_login(_request: &LocalLoginRequest) -> Option<LocalLoginDecision> {
    None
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

const BRAND_EMBLEM_SVG: &str = concat!(
    "<svg class=\"emblem\" width=\"32\" height=\"32\" viewBox=\"0 0 256 256\" aria-hidden=\"true\">",
    "<defs>",
    "<linearGradient id=\"ddhSq\" x1=\".15\" y1=\".01\" x2=\".75\" y2=\".95\">",
    "<stop offset=\"0\" stop-color=\"#4A599D\"/><stop offset=\".5\" stop-color=\"#222E61\"/><stop offset=\"1\" stop-color=\"#141C40\"/>",
    "</linearGradient>",
    "<linearGradient id=\"ddhOc\" x1=\".1\" y1=\".7\" x2=\".85\" y2=\".22\">",
    "<stop offset=\"0\" stop-color=\"#99E5FE\"/><stop offset=\".5\" stop-color=\"#A1C3FF\"/><stop offset=\"1\" stop-color=\"#BDACFF\"/>",
    "</linearGradient>",
    "<linearGradient id=\"ddhFn\" x1=\".1\" y1=\".7\" x2=\".85\" y2=\".22\">",
    "<stop offset=\"0\" stop-color=\"#C9F2FF\"/><stop offset=\"1\" stop-color=\"#7BA3EC\"/>",
    "</linearGradient>",
    "</defs>",
    "<rect width=\"256\" height=\"256\" rx=\"60\" fill=\"url(#ddhSq)\"/>",
    "<g transform=\"translate(9 14) scale(.88)\">",
    "<path fill=\"url(#ddhOc)\" fill-rule=\"evenodd\" d=\"M24 156C22 114 69 90 120 102C155 111 181 114 191 82C170 82 149 72 145 46C165 48 185 48 197 66C204 42 226 35 242 32C242 62 224 76 209 82C209 146 174 188 116 198C75 204 26 191 24 156ZM36 162C58 182 113 183 161 152C133 181 68 201 36 162ZM66 139a6 6 0 1 0 12 0a6 6 0 1 0-12 0Z\"/>",
    "<path fill=\"url(#ddhFn)\" fill-rule=\"evenodd\" d=\"M98 161C116 162 135 197 138 221C111 217 88 196 88 177Q88 160 98 161Z\"/>",
    "<path fill=\"#FFE4A7\" fill-rule=\"evenodd\" d=\"M27 111C32 84 51 61 75 54Q82 52 77 60C56 68 40 86 27 111Z\"/>",
    "<g transform=\"translate(108 49) scale(1.167)\"><path fill=\"#FFDA89\" fill-rule=\"evenodd\" d=\"M0-24C3-7 7-3 23 0C7 3 3 7 0 24C-3 7-7 3-23 0C-7-3-3-7 0-24Z\"/></g>",
    "<circle cx=\"48\" cy=\"48\" r=\"4.4\" fill=\"#FFDA89\"/>",
    "</g></svg>"
);

const ICON_SHIELD: &str = "<svg width=\"16\" height=\"16\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><path d=\"M10 2.5 16.5 5v4.5c0 4.2-2.7 7.1-6.5 8.5-3.8-1.4-6.5-4.3-6.5-8.5V5L10 2.5Z\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linejoin=\"round\"/><path d=\"m7.2 10.2 1.9 1.9 3.7-4\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>";

const FAVICON_LINK: &str = "<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'%3E%3Cdefs%3E%3ClinearGradient id='s' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%23234688'/%3E%3Cstop offset='100%25' stop-color='%23507ee4'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='256' height='256' rx='60' fill='url(%23s)'/%3E%3Cg transform='translate(9 14) scale(.88)'%3E%3Cpath fill='%23eef4ff' fill-rule='evenodd' d='M24 156C22 114 69 90 120 102C155 111 181 114 191 82C170 82 149 72 145 46C165 48 185 48 197 66C204 42 226 35 242 32C242 62 224 76 209 82C209 146 174 188 116 198C75 204 26 191 24 156ZM66 139a6 6 0 1 0 12 0a6 6 0 1 0-12 0Z'/%3E%3Cpath fill='%23ffda89' d='M108 21l3 24 24 3-24 3-3 24-3-24-24-3 24-3z'/%3E%3C/g%3E%3C/svg%3E\">";

pub(super) fn render_callback_done_html() -> String {
    format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"referrer\" content=\"no-referrer\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
<meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"theme-color\" content=\"#eaf0fb\" media=\"(prefers-color-scheme: light)\">\
<meta name=\"theme-color\" content=\"#191e3c\" media=\"(prefers-color-scheme: dark)\">\
{FAVICON_LINK}\
<title>认证已完成 · 白日梦酒店</title>\
<style>\
:root{{color-scheme:light dark;\
--ddh-canvas:#f5f8ff;--ddh-surface:#ffffff;--ddh-tint:#e4edff;\
--ddh-text:#1d3358;--ddh-muted:#425976;--ddh-line:#d7e2f3;\
--ddh-primary:#37598d;--ddh-success:#176747;--ddh-success-bg:#eaf7f1;--ddh-success-line:#b6e0cc;\
--ddh-shadow:0 0 2px rgb(29 51 88 / 0.12),0 16px 32px rgb(29 51 88 / 0.14);}}\
@media (prefers-color-scheme:dark){{:root{{\
--ddh-canvas:#151935;--ddh-surface:#202747;--ddh-tint:#2a3356;\
--ddh-text:#faf6ff;--ddh-muted:#c7cfe9;--ddh-line:#394365;\
--ddh-primary:#ffdca2;--ddh-success:#8ae4bc;--ddh-success-bg:#1c3638;--ddh-success-line:#2e5b59;\
--ddh-shadow:0 0 2px rgb(0 0 0 / 0.34),0 16px 32px rgb(0 0 0 / 0.44);}}}}\
*{{box-sizing:border-box;}}\
body{{margin:0;min-height:100dvh;padding:24px 16px;display:grid;place-items:center;\
background:linear-gradient(150deg,var(--ddh-canvas) 0%,var(--ddh-tint) 100%);\
color:var(--ddh-text);font:400 14px/1.55 \"Segoe UI Variable Text\",\"Segoe UI\",\"Microsoft YaHei UI\",\"Noto Sans SC\",sans-serif;}}\
main.card{{width:min(440px,100%);background:var(--ddh-surface);border:1px solid var(--ddh-line);\
border-radius:16px;box-shadow:var(--ddh-shadow);padding:28px 26px;display:flex;flex-direction:column;align-items:center;text-align:center;gap:14px;}}\
.emblem{{width:48px;height:48px;border-radius:12px;}}\
.status-pill{{display:inline-flex;align-items:center;gap:6px;padding:4px 12px;border-radius:999px;\
background:var(--ddh-success-bg);border:1px solid var(--ddh-success-line);color:var(--ddh-success);font-size:12.5px;font-weight:600;}}\
h1{{margin:0;font-size:20px;line-height:1.3;font-weight:600;color:var(--ddh-text);}}\
p.lead{{margin:0;font-size:14.5px;font-weight:500;color:var(--ddh-text);}}\
p.sub{{margin:0;font-size:12.5px;color:var(--ddh-muted);line-height:1.55;}}\
@media (prefers-reduced-motion:reduce){{*,*::before,*::after{{transition:none!important;animation:none!important;}}}}\
@media (forced-colors:active){{:root{{--ddh-canvas:Canvas;--ddh-surface:Canvas;--ddh-tint:Canvas;\
--ddh-text:CanvasText;--ddh-muted:CanvasText;--ddh-line:CanvasText;--ddh-success:CanvasText;\
--ddh-success-bg:Canvas;--ddh-success-line:CanvasText;--ddh-shadow:none;}}}}\
</style></head><body><main class=\"card\">\
{BRAND_EMBLEM_SVG}\
<div class=\"status-pill\">{ICON_SHIELD}<span>白日梦酒店 · 认证已完成</span></div>\
<h1>认证已完成</h1>\
<p class=\"lead\">认证已完成，您可以安全关闭此标签页</p>\
<p class=\"sub\">请返回白日梦酒店客户端继续本机确认。若使用内置认证窗口，完成确认后将自动关闭。</p>\
</main></body></html>"
    )
}

#[cfg(any(windows, test))]
mod isolated_modal {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    use subtle::ConstantTimeEq;

    const MAX_MODAL_WORKERS: usize = 16;

    fn ct_eq(a: &str, b: &str) -> bool {
        a.as_bytes().ct_eq(b.as_bytes()).into()
    }

    const ICON_RETENTION: &str = "<svg width=\"18\" height=\"18\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><rect x=\"3\" y=\"4\" width=\"14\" height=\"12\" rx=\"2.5\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M7 8.5h6M7 11.5h4\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\"/></svg>";
    const ICON_SDK: &str = "<svg width=\"18\" height=\"18\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><rect x=\"3\" y=\"3\" width=\"6\" height=\"6\" rx=\"1.5\" stroke=\"currentColor\" stroke-width=\"1.5\"/><rect x=\"11\" y=\"3\" width=\"6\" height=\"6\" rx=\"1.5\" stroke=\"currentColor\" stroke-width=\"1.5\"/><rect x=\"3\" y=\"11\" width=\"6\" height=\"6\" rx=\"1.5\" stroke=\"currentColor\" stroke-width=\"1.5\"/><rect x=\"11\" y=\"11\" width=\"6\" height=\"6\" rx=\"1.5\" stroke=\"currentColor\" stroke-width=\"1.5\"/></svg>";
    const ICON_WARN: &str = "<svg width=\"18\" height=\"18\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><path d=\"M10 3.2 17.2 16a1 1 0 0 1-.87 1.5H3.67A1 1 0 0 1 2.8 16L10 3.2Z\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linejoin=\"round\"/><path d=\"M10 7.8v4.2M10 14.4h.01\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\"/></svg>";
    const ICON_CLOCK: &str = "<svg width=\"15\" height=\"15\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"10\" cy=\"10\" r=\"7.2\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M10 6v4.2l2.8 1.6\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>";
    const ICON_INFO: &str = "<svg width=\"16\" height=\"16\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><circle cx=\"10\" cy=\"10\" r=\"7.2\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M10 9v4.2M10 6.5h.01\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\"/></svg>";
    const ICON_KEY: &str = "<svg width=\"18\" height=\"18\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><path d=\"M10 2.5 16.5 5v4.5c0 4.2-2.7 7.1-6.5 8.5-3.8-1.4-6.5-4.3-6.5-8.5V5L10 2.5Z\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linejoin=\"round\"/><path d=\"M10 7.2v3.6M10 13.3h.01\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\"/></svg>";
    const ICON_CHEVRON: &str = "<svg class=\"chevron\" width=\"16\" height=\"16\" viewBox=\"0 0 20 20\" fill=\"none\" aria-hidden=\"true\"><path d=\"m5.5 7.75 4.5 4.5 4.5-4.5\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>";

    const MODAL_CSS: &str = concat!(
        ":root{color-scheme:light dark;",
        "--ddh-canvas:#f5f8ff;--ddh-surface:#ffffff;--ddh-tint:#e4edff;",
        "--ddh-text:#1d3358;--ddh-muted:#425976;--ddh-line:#d7e2f3;--ddh-stroke:#697f9e;",
        "--ddh-primary:#37598d;--ddh-hover:#294875;--ddh-pressed:#193760;--ddh-on-primary:#ffffff;",
        "--ddh-focus:#234b93;--ddh-link:#234f9a;--ddh-success:#176747;--ddh-warning:#875009;",
        "--ddh-danger:#aa283d;--ddh-on-danger:#ffffff;--ddh-danger-bg:#fdf2f4;--ddh-danger-bg-hover:#f9e3e7;--ddh-danger-line:#e4b5be;",
        "--ddh-preset-line:#b4c8e8;--ddh-footer-bg:rgb(255 255 255 / 0.88);",
        "--ddh-shadow-card:0 0 2px rgb(29 51 88 / 0.12),0 14px 28px rgb(29 51 88 / 0.14);}",
        "@media (prefers-color-scheme:dark){:root{",
        "--ddh-canvas:#151935;--ddh-surface:#202747;--ddh-tint:#2a3356;",
        "--ddh-text:#faf6ff;--ddh-muted:#c7cfe9;--ddh-line:#394365;--ddh-stroke:#97a6c9;",
        "--ddh-primary:#ffdca2;--ddh-hover:#ffe9c7;--ddh-pressed:#ffc571;--ddh-on-primary:#1b203c;",
        "--ddh-focus:#a8daff;--ddh-link:#a8d9ff;--ddh-success:#8ae4bc;--ddh-warning:#ffda87;",
        "--ddh-danger:#ffa7b7;--ddh-on-danger:#1b203c;--ddh-danger-bg:#32233b;--ddh-danger-bg-hover:#3e2a47;--ddh-danger-line:#6b435a;",
        "--ddh-preset-line:#566389;--ddh-footer-bg:rgb(32 39 71 / 0.88);",
        "--ddh-shadow-card:0 0 2px rgb(0 0 0 / 0.34),0 14px 28px rgb(0 0 0 / 0.44);}}",
        "*{box-sizing:border-box;}",
        "body{margin:0;min-height:100dvh;padding:12px 14px;display:flex;flex-direction:column;align-items:center;",
        "background:linear-gradient(150deg,var(--ddh-canvas) 0%,var(--ddh-tint) 100%);",
        "color:var(--ddh-text);font:400 14px/1.45 \"Segoe UI Variable Text\",\"Segoe UI\",\"Microsoft YaHei UI\",\"Noto Sans SC\",sans-serif;}",
        "main.card{width:min(700px,100%);margin:auto 0;background:var(--ddh-surface);border:1px solid var(--ddh-line);",
        "border-radius:16px;box-shadow:var(--ddh-shadow-card);padding:18px 20px 0;display:flex;flex-direction:column;gap:12px;min-width:0;}",
        ".head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;padding-bottom:10px;border-bottom:1px solid var(--ddh-line);}",
        ".brand{display:flex;align-items:center;gap:12px;min-width:0;}",
        ".emblem{width:32px;height:32px;flex:none;border-radius:8px;}",
        ".eyebrow{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:2px;font-size:12px;font-weight:600;color:var(--ddh-muted);}",
        ".trust-pill{display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;background:var(--ddh-tint);color:var(--ddh-primary);border:1px solid var(--ddh-line);font-size:11.5px;line-height:16px;font-weight:600;}",
        "h1{font-size:19px;line-height:1.3;font-weight:600;margin:0;color:var(--ddh-text);}",
        ".preset-wrap{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--ddh-muted);font-weight:500;padding-top:2px;}",
        ".badge{display:inline-flex;align-items:center;gap:6px;padding:4px 12px;border-radius:999px;font-size:12.5px;line-height:18px;font-weight:600;}",
        ".badge-preset{background:var(--ddh-tint);color:var(--ddh-primary);border:1px solid var(--ddh-preset-line);}",
        ".context-card{border-radius:12px;background:var(--ddh-canvas);border:1px solid var(--ddh-line);padding:10px 14px;display:flex;flex-direction:column;gap:8px;}",
        ".cloud-strip{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12.5px;color:var(--ddh-muted);padding-bottom:8px;border-bottom:1px solid var(--ddh-line);}",
        ".cloud-strip svg{color:var(--ddh-primary);flex:none;}",
        ".cloud-val{display:inline-flex;align-items:center;padding:2px 10px;border-radius:999px;background:var(--ddh-surface);border:1px solid var(--ddh-line);color:var(--ddh-text);font-size:12px;font-weight:600;}",
        ".cloud-val.has-risk{background:var(--ddh-danger-bg);border-color:var(--ddh-danger-line);color:var(--ddh-danger);}",
        ".summary{display:flex;flex-direction:column;gap:3px;overflow-wrap:anywhere;}",
        ".sum-lead{margin:0;font-size:13px;font-weight:600;color:var(--ddh-text);line-height:1.4;}",
        ".sum-line{margin:0;font-size:12px;color:var(--ddh-muted);line-height:1.45;}",
        "form{display:flex;flex-direction:column;gap:10px;margin:0;}",
        ".group{border-radius:12px;border:1px solid var(--ddh-line);background:var(--ddh-surface);overflow:hidden;transition:border-color 140ms ease,box-shadow 140ms ease;}",
        ".group-head{display:flex;align-items:flex-start;gap:10px;padding:9px 14px;background:var(--ddh-canvas);border-bottom:1px solid var(--ddh-line);}",
        ".group-head svg{color:var(--ddh-primary);flex:none;margin-top:1px;}",
        ".group-head h2{margin:0;font-size:13.5px;line-height:20px;font-weight:600;color:var(--ddh-text);}",
        ".group-sub{margin:2px 0 0;font-size:12px;line-height:1.38;color:var(--ddh-muted);}",
        ".group-body{padding:10px 14px 11px;}",
        ".group-danger{border-color:var(--ddh-danger-line);}",
        ".group-danger .group-head{background:var(--ddh-danger-bg);border-bottom-color:var(--ddh-danger-line);}",
        ".group-danger .group-head svg,.group-danger .group-head h2{color:var(--ddh-danger);}",
        ".group-danger .group-sub{color:var(--ddh-muted);}",
        "details.group-danger:not([open]) .group-head{border-bottom:none;}",
        "details.group-danger.has-active{border:1.5px solid var(--ddh-danger);box-shadow:0 0 0 2px rgb(170 40 61 / 0.14);}",
        "summary.high-risk-toggle{list-style:none;cursor:pointer;user-select:none;align-items:center;}",
        "summary.high-risk-toggle::-webkit-details-marker{display:none;}",
        "summary.high-risk-toggle:hover{background:var(--ddh-danger-bg-hover);}",
        "summary.high-risk-toggle:focus-visible{outline:2px solid var(--ddh-focus);outline-offset:-2px;border-radius:10px;}",
        ".toggle-title{flex:1;min-width:0;}",
        ".toggle-meta{display:inline-flex;align-items:center;gap:8px;flex:none;margin-left:auto;}",
        ".risk-count-badge{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:12px;line-height:16px;font-weight:600;background:var(--ddh-surface);border:1px solid var(--ddh-danger-line);color:var(--ddh-danger);}",
        ".risk-count-badge.active{background:var(--ddh-danger);border-color:var(--ddh-danger);color:var(--ddh-on-danger);}",
        ".chevron{transition:transform 150ms ease;color:var(--ddh-danger);}",
        "details[open] .chevron{transform:rotate(180deg);}",
        ".grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px;}",
        ".grid-3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;}",
        ".stack{display:flex;flex-direction:column;gap:7px;}",
        ".row{display:flex;align-items:center;gap:10px;min-height:36px;padding:6px 10px;border-radius:8px;border:1px solid var(--ddh-line);background:var(--ddh-canvas);color:var(--ddh-text);font-size:13px;font-weight:500;line-height:1.35;cursor:pointer;transition:background-color 120ms ease,border-color 120ms ease;}",
        ".row:hover{background:var(--ddh-surface);border-color:var(--ddh-stroke);}",
        ".row:has(input:checked){background:var(--ddh-tint);border-color:var(--ddh-primary);font-weight:600;}",
        ".row.warn:has(input:checked){background:var(--ddh-danger-bg);border-color:var(--ddh-danger);font-weight:600;}",
        ".row:has(input:focus-visible){outline:2px solid var(--ddh-focus);outline-offset:2px;}",
        ".row:has(input:disabled){opacity:0.48;cursor:not-allowed;background:var(--ddh-canvas);border-color:var(--ddh-line);}",
        ".row input[type=\"checkbox\"]{appearance:none;-webkit-appearance:none;flex:none;width:18px;height:18px;margin:0;padding:0;border-radius:4px;border:1.5px solid var(--ddh-stroke);background:var(--ddh-surface);display:inline-grid;place-items:center;cursor:inherit;transition:background-color 120ms ease,border-color 120ms ease;}",
        ".row input[type=\"checkbox\"]:focus-visible{outline:none;}",
        ".row input[type=\"checkbox\"]::after{content:\"\";width:5px;height:9px;border-right:2px solid transparent;border-bottom:2px solid transparent;transform:translateY(-1px) rotate(42deg);}",
        ".row input[type=\"checkbox\"]:checked{background:var(--ddh-primary);border-color:var(--ddh-primary);}",
        ".row input[type=\"checkbox\"]:checked::after{border-right-color:var(--ddh-on-primary);border-bottom-color:var(--ddh-on-primary);}",
        ".row.warn input[type=\"checkbox\"]:checked{background:var(--ddh-danger);border-color:var(--ddh-danger);}",
        ".row.warn input[type=\"checkbox\"]:checked::after{border-right-color:var(--ddh-on-danger);border-bottom-color:var(--ddh-on-danger);}",
        ".row-text{display:flex;flex-direction:column;gap:2px;min-width:0;}",
        ".row-meta{font-size:12px;font-weight:400;color:var(--ddh-muted);line-height:1.4;}",
        ".empty-note{margin:0;display:flex;align-items:center;gap:8px;padding:10px 12px;border-radius:8px;background:var(--ddh-canvas);color:var(--ddh-muted);font-size:13px;}",
        ".empty-note svg{color:var(--ddh-success);flex:none;}",
        ".hint-strip{margin:0;display:flex;align-items:flex-start;gap:8px;padding:8px 12px;border-radius:8px;background:var(--ddh-canvas);border:1px solid var(--ddh-line);font-size:12px;line-height:1.45;color:var(--ddh-muted);}",
        ".hint-strip svg{color:var(--ddh-primary);flex:none;margin-top:1px;}",
        ".footer,.actions{position:sticky;bottom:0;z-index:10;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;",
        "margin:2px -20px 0;padding:12px 20px 14px;background:var(--ddh-footer-bg);",
        "backdrop-filter:blur(16px) saturate(1.2);-webkit-backdrop-filter:blur(16px) saturate(1.2);",
        "border-top:1px solid var(--ddh-line);border-radius:0 0 16px 16px;}",
        "@supports not (backdrop-filter:blur(1px)){.footer,.actions{background:var(--ddh-surface);}}",
        ".countdown-pill{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:999px;background:var(--ddh-canvas);border:1px solid var(--ddh-line);color:var(--ddh-muted);font-size:12.5px;font-weight:600;font-variant-numeric:tabular-nums;}",
        ".countdown-pill svg{flex:none;}",
        ".countdown-pill.urgent{background:var(--ddh-danger-bg);border-color:var(--ddh-danger-line);color:var(--ddh-danger);}",
        ".btns{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-left:auto;}",
        "button{font:600 14px/1.25 inherit;min-height:38px;padding:7px 18px;border-radius:8px;cursor:pointer;border:1px solid transparent;transition:background-color 120ms ease,border-color 120ms ease,color 120ms ease;}",
        "button:focus-visible{outline:3px solid var(--ddh-focus);outline-offset:2px;}",
        "button:disabled{opacity:0.48;cursor:not-allowed;}",
        ".btn-secondary{background:var(--ddh-surface);border-color:var(--ddh-stroke);color:var(--ddh-text);}",
        ".btn-secondary:hover:not(:disabled){background:var(--ddh-tint);border-color:var(--ddh-primary);}",
        ".btn-danger-outline{background:var(--ddh-danger-bg);border-color:var(--ddh-danger);color:var(--ddh-danger);}",
        ".btn-danger-outline:hover:not(:disabled){background:var(--ddh-danger-bg-hover);}",
        ".btn-primary{background:var(--ddh-primary);color:var(--ddh-on-primary);}",
        ".btn-primary:hover:not(:disabled){background:var(--ddh-hover);}",
        ".btn-primary:active:not(:disabled){background:var(--ddh-pressed);}",
        "@media (pointer:coarse){.row,button{min-height:44px;}}",
        "@media (max-width:600px){.grid-3{grid-template-columns:repeat(2,minmax(0,1fr));}}",
        "@media (max-width:540px){body{padding:10px;}main.card{padding:16px 14px 0;}.grid,.grid-3{grid-template-columns:1fr;}.footer,.actions{margin:2px -14px 0;padding:12px 14px 14px;flex-direction:column;align-items:stretch;}.btns{margin-left:0;flex-direction:column;}.btns button{width:100%;}.countdown-pill{justify-content:center;}}",
        "@media (prefers-reduced-motion:reduce){*,*::before,*::after{transition:none!important;animation:none!important;}}",
        "@media (forced-colors:active){:root{",
        "--ddh-canvas:Canvas;--ddh-surface:Canvas;--ddh-tint:Canvas;--ddh-text:CanvasText;--ddh-muted:CanvasText;",
        "--ddh-line:CanvasText;--ddh-stroke:CanvasText;--ddh-primary:Highlight;--ddh-hover:Highlight;--ddh-pressed:Highlight;",
        "--ddh-on-primary:HighlightText;--ddh-focus:Highlight;--ddh-link:LinkText;--ddh-success:CanvasText;--ddh-warning:CanvasText;",
        "--ddh-danger:CanvasText;--ddh-on-danger:HighlightText;--ddh-danger-bg:Canvas;--ddh-danger-bg-hover:Canvas;--ddh-danger-line:CanvasText;",
        "--ddh-preset-line:CanvasText;--ddh-footer-bg:Canvas;--ddh-shadow-card:none;}",
        ".footer,.actions{backdrop-filter:none;-webkit-backdrop-filter:none;}",
        ".row input[type=\"checkbox\"]{appearance:auto;-webkit-appearance:auto;}",
        "button{border:1px solid ButtonText;}.btn-primary{background:Highlight;color:HighlightText;border-color:Highlight;}}"
    );

    fn html_escape(input: &str) -> String {
        input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    }

    fn sanitize_product_slugs(summary: &str) -> String {
        summary
            .replace("白日梦酒店（traveler）", "白日梦酒店")
            .replace("白日梦酒店（studio）", "造梦空间")
            .replace("白日梦酒店（admin）", "酒店后台")
            .replace("（traveler）", "")
            .replace("（studio）", "")
            .replace("（admin）", "")
    }

    fn format_summary_html(summary: &str) -> String {
        let cleaned = sanitize_product_slugs(summary);
        let mut out = String::new();
        for (idx, line) in cleaned
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .enumerate()
        {
            let cls = if idx == 0 { "sum-lead" } else { "sum-line" };
            out.push_str(&format!("<p class=\"{cls}\">{}</p>", html_escape(line)));
        }
        if out.is_empty() {
            out.push_str("<p class=\"sum-line\">白日梦酒店</p>");
        }
        out
    }

    #[cfg(windows)]
    fn render_done_html(message: &str, nonce: &str) -> String {
        format!(
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"referrer\" content=\"strict-origin\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"theme-color\" content=\"#eaf0fb\" media=\"(prefers-color-scheme: light)\">\
<meta name=\"theme-color\" content=\"#191e3c\" media=\"(prefers-color-scheme: dark)\">\
{FAVICON_LINK}\
<title>白日梦酒店</title>\
<style>{MODAL_CSS}main.done-card{{width:min(420px,100%);text-align:center;align-items:center;padding:28px 24px;}}p.done-msg{{margin:0;font-size:15px;font-weight:600;color:var(--ddh-text);}}</style>\
</head><body><main class=\"card done-card\">{BRAND_EMBLEM_SVG}<p class=\"done-msg\">{}</p>\
<script nonce=\"{nonce}\">window.close();</script></main></body></html>",
            html_escape(message)
        )
    }

    pub(super) fn render_html(
        req: &LocalLoginRequest,
        action_path: &str,
        csrf: &str,
        nonce: &str,
    ) -> String {
        let cloud_has_risk = !req.cloud_allowed.is_empty();
        let cloud_text = if !cloud_has_risk {
            "无（仅普通登录）".to_owned()
        } else {
            req.cloud_allowed
                .iter()
                .map(|p| p.label_zh())
                .collect::<Vec<_>>()
                .join("、")
        };
        let cloud_cls = if cloud_has_risk {
            "cloud-val has-risk"
        } else {
            "cloud-val"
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
        let mut high_checked_count = 0usize;
        for &perm in LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS {
            let wire = perm.wire_name();
            let is_checked = req.local_allowed.contains(&perm);
            if is_checked {
                high_checked_count += 1;
            }
            let ck = if is_checked { " checked" } else { "" };
            high_html.push_str(&format!(
                "<label class=\"row warn\"><input type=\"checkbox\" name=\"perm\" value=\"{wire}\"{ck}><span>{}</span></label>\n",
                perm.label_zh()
            ));
        }
        let product_name = product_label(&req.product);
        let high_open_attr = if high_checked_count > 0 { " open" } else { "" };
        let high_active_cls = if high_checked_count > 0 {
            " has-active"
        } else {
            ""
        };
        let high_badge_cls = if high_checked_count > 0 {
            "risk-count-badge active"
        } else {
            "risk-count-badge"
        };
        let high_badge_text = if high_checked_count > 0 {
            format!("已开启 {high_checked_count} 项")
        } else {
            "默认全部关闭".to_owned()
        };
        let preset_name = preset_label(req.preset);
        let init_json = serde_json::to_string(&json!({
            "preset": req.preset,
            "retention": req.retention,
            "localAllowed": req.local_allowed,
        }))
        .unwrap_or_else(|_| "{}".into());
        let summary_html = format_summary_html(&req.summary);
        format!(
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"referrer\" content=\"strict-origin\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
<meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"theme-color\" content=\"#eaf0fb\" media=\"(prefers-color-scheme: light)\">\
<meta name=\"theme-color\" content=\"#191e3c\" media=\"(prefers-color-scheme: dark)\">\
{FAVICON_LINK}\
<title>{product_name} · 本次登录的本机权限确认</title>\
<style>{MODAL_CSS}</style></head><body><main class=\"card\">\
<header class=\"head\">\
<div class=\"brand\">{BRAND_EMBLEM_SVG}<div>\
<div class=\"eyebrow\"><span>{product_name}</span><span class=\"trust-pill\">第二段本机确认</span></div>\
<h1>本次登录的本机权限确认</h1>\
</div></div>\
<div class=\"preset-wrap\">当前预设：<span id=\"presetBadge\" class=\"badge badge-preset\" aria-live=\"polite\">{preset_name}</span></div>\
</header>\
<section class=\"context-card\" aria-label=\"本次登录摘要\">\
<div class=\"cloud-strip\">{ICON_SHIELD}<span>第一段云端已确认（只读）</span><strong class=\"{cloud_cls}\">{}</strong></div>\
<div class=\"summary\" role=\"note\">{summary_html}</div>\
</section>\
<form method=\"post\" action=\"{action_path}\" id=\"f\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<section class=\"group\" role=\"group\" aria-labelledby=\"g-ret\">\
<div class=\"group-head\">{ICON_RETENTION}<div><h2 id=\"g-ret\">账号保留方式</h2><p class=\"group-sub\">修改任一项将自动切换为自定义</p></div></div>\
<div class=\"group-body\"><div class=\"grid-3\">{retention_html}</div></div>\
</section>\
<section class=\"group\" role=\"group\" aria-labelledby=\"g-sdk\">\
<div class=\"group-head\">{ICON_SDK}<div><h2 id=\"g-sdk\">普通本机 SDK 能力</h2><p class=\"group-sub\">仅脚本预设默认开启，其余预设默认关闭</p></div></div>\
<div class=\"group-body\"><div class=\"grid-3\">{normal_html}</div></div>\
</section>\
<details class=\"group group-danger{high_active_cls}\" id=\"highRiskGroup\" role=\"group\" aria-labelledby=\"g-high\"{high_open_attr}>\
<summary class=\"group-head high-risk-toggle\">{ICON_WARN}<div class=\"toggle-title\"><h2 id=\"g-high\">高风险本机权限</h2><p class=\"group-sub\">所有预设默认关闭。开启后仍须遵守系统、业务授权及本人确认要求</p></div><span class=\"toggle-meta\"><span id=\"highRiskCount\" class=\"{high_badge_cls}\" aria-live=\"polite\">{high_badge_text}</span>{ICON_CHEVRON}</span></summary>\
<div class=\"group-body\"><div class=\"grid\">{high_html}</div></div>\
</details>\
<p id=\"hint\" class=\"hint-strip\" aria-live=\"polite\">{ICON_INFO}<span>登录与二次验证、设备管理、授权管理与加强保护区永不可预选；本地确认不可扩大云端权限。按 Esc 取消登录。</span></p>\
<div class=\"actions footer\">\
<span class=\"countdown-pill\" id=\"countdownWrap\">{ICON_CLOCK}<span id=\"countdown\" aria-live=\"off\">剩余 118 秒</span></span>\
<div class=\"btns\">\
<button type=\"submit\" name=\"action\" value=\"cancel\" id=\"cancelBtn\" class=\"btn-secondary\">取消登录</button>\
<button type=\"submit\" name=\"action\" value=\"confirm\" id=\"confirmBtn\" class=\"btn-primary\">确认继续</button>\
</div></div></form>\
<script nonce=\"{nonce}\">const INIT={init_json};const f=document.getElementById('f');const b=document.getElementById('presetBadge');\
const rem=document.getElementById('ret_rememberAccount');const data=document.getElementById('ret_retainLocalData');\
const stay=document.getElementById('ret_keepLoggedIn');const auto=document.getElementById('ret_autoLogin');\
const bg=document.getElementById('ret_backgroundOnline');const keys=document.getElementById('ret_retainDeviceKeys');\
const hg=document.getElementById('highRiskGroup');const hc=document.getElementById('highRiskCount');\
function sync(){{if(!rem.checked){{data.checked=false;stay.checked=false;auto.checked=false;bg.checked=false;keys.checked=false;}}\
if(!stay.checked){{auto.checked=false;bg.checked=false;}}\
data.disabled=!rem.checked;stay.disabled=!rem.checked;keys.disabled=!rem.checked;\
auto.disabled=!rem.checked||!stay.checked;bg.disabled=!rem.checked||!stay.checked;\
const highOn=hg?hg.querySelectorAll('input[name=perm]:checked').length:0;\
if(hg){{hg.classList.toggle('has-active',highOn>0);if(highOn>0)hg.open=true;}}\
if(hc){{hc.textContent=highOn>0?'已开启 '+highOn+' 项':'默认全部关闭';hc.classList.toggle('active',highOn>0);}}\
const perms=[...f.querySelectorAll('input[name=perm]:checked')].map(e=>e.value).sort();\
const initPerms=(INIT.localAllowed||[]).slice().sort();\
const sameRet=rem.checked===INIT.retention.rememberAccount&&data.checked===INIT.retention.retainLocalData&&\
stay.checked===INIT.retention.keepLoggedIn&&auto.checked===INIT.retention.autoLogin&&\
bg.checked===INIT.retention.backgroundOnline&&keys.checked===INIT.retention.retainDeviceKeys;\
const samePerm=perms.length===initPerms.length&&perms.every((v,i)=>v===initPerms[i]);\
b.textContent=(sameRet&&samePerm)?'{preset_name}':'自定义';}}\
f.addEventListener('change',sync);sync();\
let sec=118;const cd=document.getElementById('countdown');const cw=document.getElementById('countdownWrap');\
const timer=setInterval(()=>{{sec=Math.max(0,sec-1);cd.textContent=sec>0?'剩余 '+sec+' 秒':'确认已超时，请重新登录';if(sec<=20)cw.classList.add('urgent');if(sec===0){{clearInterval(timer);document.getElementById('confirmBtn').disabled=true;}}}},1000);\
document.addEventListener('keydown',e=>{{if(e.key==='Escape'){{e.preventDefault();document.getElementById('cancelBtn').click();}}}});</script></main></body></html>",
            html_escape(&cloud_text)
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
        if !csrf.as_deref().is_some_and(|v| ct_eq(v, expected_csrf)) {
            return Err("CSRF_MISMATCH");
        }
        if action.as_deref() != Some("confirm") {
            return Ok(None);
        }
        if !retention.remember_account {
            retention.retain_local_data = false;
            retention.keep_logged_in = false;
            retention.auto_login = false;
            retention.background_online = false;
            retention.retain_device_keys = false;
        }
        if !retention.keep_logged_in {
            retention.auto_login = false;
            retention.background_online = false;
        }
        retention.validate()?;
        Ok(Some(LocalLoginDecision {
            retention,
            local_allowed,
        }))
    }

    const MAX_HTTP_BYTES: usize = 64 * 1024;
    const MAX_HTTP_BODY_BYTES: usize = 32 * 1024;

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct ParsedHttpRequest {
        pub method: String,
        pub path: String,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    impl ParsedHttpRequest {
        fn single_header(&self, name: &str) -> Result<Option<&str>, ()> {
            let mut found = None;
            for (k, v) in &self.headers {
                if k.eq_ignore_ascii_case(name) {
                    if found.is_some() {
                        return Err(());
                    }
                    found = Some(v.as_str());
                }
            }
            Ok(found)
        }
    }

    #[derive(Default)]
    pub(super) struct ModalSessionState {
        pub bootstrap_consumed: bool,
        pub get_consumed: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum ModalAction<'a> {
        RedirectToToken,
        ServeForm,
        Submit(&'a str),
    }

    pub(super) fn validate_modal_request<'a>(
        req: &'a ParsedHttpRequest,
        expected_host: &str,
        expected_origin: &str,
        expected_path: &str,
        state: &mut ModalSessionState,
    ) -> Result<ModalAction<'a>, (&'static str, &'static str)> {
        let host = req
            .single_header("host")
            .map_err(|_| ("403 Forbidden", "Invalid Host"))?
            .ok_or(("403 Forbidden", "Missing Host"))?;
        if !host.eq_ignore_ascii_case(expected_host) {
            return Err(("403 Forbidden", "Host mismatch"));
        }
        let origin = req
            .single_header("origin")
            .map_err(|_| ("403 Forbidden", "Duplicate Origin"))?;
        let fetch_site = req
            .single_header("sec-fetch-site")
            .map_err(|_| ("403 Forbidden", "Duplicate Sec-Fetch-Site"))?;

        if req.method == "GET" && req.path == "/" {
            if state.bootstrap_consumed {
                return Err(("404 Not Found", "Not found"));
            }
            if origin.is_some()
                || fetch_site.is_some_and(|v| !v.eq_ignore_ascii_case("none"))
            {
                return Err(("403 Forbidden", "Invalid navigation origin"));
            }
            state.bootstrap_consumed = true;
            return Ok(ModalAction::RedirectToToken);
        }
        if req.method == "GET" && ct_eq(&req.path, expected_path) {
            if state.get_consumed {
                return Err(("404 Not Found", "Not found"));
            }
            if origin.is_some()
                || fetch_site.is_some_and(|v| {
                    !v.eq_ignore_ascii_case("none") && !v.eq_ignore_ascii_case("same-origin")
                })
            {
                return Err(("403 Forbidden", "Invalid navigation origin"));
            }
            state.get_consumed = true;
            return Ok(ModalAction::ServeForm);
        }
        if req.method == "POST" && ct_eq(&req.path, expected_path) {
            if !state.get_consumed {
                return Err(("403 Forbidden", "Form not loaded"));
            }
            if origin != Some(expected_origin) {
                return Err(("403 Forbidden", "Origin mismatch"));
            }
            if !fetch_site.is_some_and(|v| v.eq_ignore_ascii_case("same-origin")) {
                return Err(("403 Forbidden", "Cross-site request blocked"));
            }
            return Ok(ModalAction::Submit(&req.body));
        }
        Err(("404 Not Found", "Not found"))
    }

    pub(super) fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
        type ParsedHead = (String, String, Vec<(String, String)>);
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length: usize = 0;
        let mut parsed_meta: Option<ParsedHead> = None;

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
                        let head = std::str::from_utf8(&buf[..pos]).ok()?;
                        let mut lines = head.split("\r\n");
                        let req_line = lines.next()?;
                        let mut parts = req_line.split(' ');
                        let method = parts.next()?.to_owned();
                        let path = parts.next()?.to_owned();
                        let version = parts.next()?;
                        if parts.next().is_some()
                            || !(version == "HTTP/1.1" || version == "HTTP/1.0")
                            || !matches!(method.as_str(), "GET" | "POST")
                        {
                            return None;
                        }
                        let mut seen_content_length = false;
                        let mut headers = Vec::new();
                        for line in lines {
                            let (name, val) = line.split_once(':')?;
                            let key = name.trim();
                            let value = val.trim();
                            if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
                                return None;
                            }
                            if key.eq_ignore_ascii_case("transfer-encoding") {
                                return None;
                            }
                            if key.eq_ignore_ascii_case("content-length") {
                                // Strictly reject duplicate Content-Length headers (SEC-01).
                                if seen_content_length
                                    || value.is_empty()
                                    || !value.bytes().all(|b| b.is_ascii_digit())
                                {
                                    return None;
                                }
                                seen_content_length = true;
                                let len = value.parse::<usize>().ok()?;
                                if len > MAX_HTTP_BODY_BYTES || (method == "GET" && len > 0) {
                                    return None;
                                }
                                content_length = len;
                            }
                            headers.push((key.to_ascii_lowercase(), value.to_owned()));
                        }
                        parsed_meta = Some((method, path, headers));
                        header_end = Some(pos + 4);
                    }
                    if let Some(start) = header_end
                        && buf.len() >= start + content_length
                    {
                        let (method, path, headers) = parsed_meta?;
                        let body = std::str::from_utf8(&buf[start..start + content_length])
                            .ok()?
                            .to_owned();
                        return Some(ParsedHttpRequest {
                            method,
                            path,
                            headers,
                            body,
                        });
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
                        let (method, path, headers) = parsed_meta?;
                        let body = std::str::from_utf8(&buf[start..start + content_length])
                            .ok()?
                            .to_owned();
                        return Some(ParsedHttpRequest {
                            method,
                            path,
                            headers,
                            body,
                        });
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
        let (method, path, headers) = parsed_meta?;
        let body = std::str::from_utf8(&buf[start..start + content_length])
            .ok()?
            .to_owned();
        Some(ParsedHttpRequest {
            method,
            path,
            headers,
            body,
        })
    }

    pub(super) fn render_manage_html(
        req: &LocalManageRequest,
        action_path: &str,
        csrf: &str,
        nonce: &str,
    ) -> String {
        let mut perms_html = String::new();
        if req.active_local.is_empty() {
            perms_html.push_str(&format!(
                "<p class=\"empty-note\">{ICON_SHIELD}<span>当前没有已开启的本次登录本机预选权限。</span></p>"
            ));
        } else {
            let wrap_cls = if req.active_local.len() == 1 {
                "stack"
            } else {
                "grid"
            };
            perms_html.push_str(&format!("<div class=\"{wrap_cls}\">"));
            for &perm in &req.active_local {
                let wire = perm.wire_name();
                perms_html.push_str(&format!(
                    "<label class=\"row\"><input type=\"checkbox\" name=\"revokePerm\" value=\"{wire}\"><span>撤销：{}</span></label>\n",
                    html_escape(perm.label_zh())
                ));
            }
            perms_html.push_str("</div>");
        }
        let mut prefs_html = String::new();
        if req.local_preferences.is_empty() {
            prefs_html.push_str(&format!(
                "<p class=\"empty-note\">{ICON_SHIELD}<span>当前没有记住的本机永久免提醒偏好。</span></p>"
            ));
        } else {
            prefs_html.push_str("<div class=\"stack\">");
            for item in &req.local_preferences {
                let checked = if req.focus_object.as_deref() == Some(item.object.as_str()) {
                    " checked"
                } else {
                    ""
                };
                let contents = html_escape(&item.contents.join("、"));
                prefs_html.push_str(&format!(
                    "<label class=\"row warn\"><input type=\"checkbox\" name=\"forgetObject\" value=\"{}\"{checked}><span class=\"row-text\"><span>清除永久免提醒：{}</span><span class=\"row-meta\">{} · {}</span></span></label>\n",
                    html_escape(&item.object),
                    html_escape(&item.label),
                    html_escape(&item.purpose),
                    contents
                ));
            }
            prefs_html.push_str("</div>");
        }
        let preset_name = preset_label(req.preset);
        let empty_disabled = if req.active_local.is_empty() && req.local_preferences.is_empty() {
            " disabled"
        } else {
            ""
        };
        let cleaned_summary = sanitize_product_slugs(&req.summary);
        let product_name = if cleaned_summary.contains("造梦空间") {
            "造梦空间"
        } else if cleaned_summary.contains("酒店后台") {
            "酒店后台"
        } else {
            "白日梦酒店"
        };
        let dedup_lines: Vec<&str> = cleaned_summary
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.ends_with("独立本机权限与隐私管理"))
            .collect();
        let display_summary = if dedup_lines.is_empty() {
            "撤销后立即生效并中止无其他授权的在途采集、联网或后台任务。".to_owned()
        } else {
            dedup_lines.join("\n")
        };
        let summary_html = format_summary_html(&display_summary);
        format!(
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"referrer\" content=\"strict-origin\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\
<meta name=\"color-scheme\" content=\"light dark\">\
<meta name=\"theme-color\" content=\"#eaf0fb\" media=\"(prefers-color-scheme: light)\">\
<meta name=\"theme-color\" content=\"#191e3c\" media=\"(prefers-color-scheme: dark)\">\
{FAVICON_LINK}\
<title>{product_name} · 独立本机权限与隐私管理</title>\
<style>{MODAL_CSS}</style></head><body><main class=\"card\">\
<header class=\"head\">\
<div class=\"brand\">{BRAND_EMBLEM_SVG}<div>\
<div class=\"eyebrow\"><span>{product_name}</span><span class=\"trust-pill\">高一级受信界面</span></div>\
<h1>独立本机权限与隐私管理</h1>\
</div></div>\
<div class=\"preset-wrap\">当前预设：<span id=\"presetBadge\" class=\"badge badge-preset\">{preset_name}</span></div>\
</header>\
<section class=\"context-card\" aria-label=\"管理范围说明\">\
<div class=\"cloud-strip\">{ICON_KEY}<span>仅限本次登录 · 普通业务前端无权直接修改，按 Esc 关闭</span></div>\
<div class=\"summary\" role=\"note\">{summary_html}</div>\
</section>\
<form method=\"post\" action=\"{action_path}\" id=\"f\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<section class=\"group\" role=\"group\" aria-labelledby=\"g-active\">\
<div class=\"group-head\">{ICON_SDK}<div><h2 id=\"g-active\">本次登录已开启的本机权限</h2><p class=\"group-sub\">勾选后提交即立即撤销对应本机预选权限</p></div></div>\
<div class=\"group-body\">{perms_html}</div>\
</section>\
<section class=\"group group-danger\" role=\"group\" aria-labelledby=\"g-prefs\">\
<div class=\"group-head\">{ICON_WARN}<div><h2 id=\"g-prefs\">本机永久免提醒偏好</h2><p class=\"group-sub\">勾选后提交即清除永久免提醒并恢复后续读取提醒</p></div></div>\
<div class=\"group-body\">{prefs_html}</div>\
</section>\
<div class=\"actions footer\">\
<span class=\"countdown-pill\" id=\"countdownWrap\">{ICON_CLOCK}<span id=\"countdown\" aria-live=\"off\">剩余 118 秒</span></span>\
<div class=\"btns\">\
<button type=\"submit\" name=\"action\" value=\"cancel\" id=\"cancelBtn\" class=\"btn-secondary\">关闭</button>\
<button type=\"submit\" name=\"action\" value=\"revoke_all_local\" id=\"revokeAllBtn\" class=\"btn-danger-outline\"{empty_disabled}>一键关闭全部本机预选</button>\
<button type=\"submit\" name=\"action\" value=\"apply\" id=\"applyBtn\" class=\"btn-primary\"{empty_disabled}>应用所选撤销</button>\
</div></div></form>\
<script nonce=\"{nonce}\">let sec=118;const cd=document.getElementById('countdown');const cw=document.getElementById('countdownWrap');\
const timer=setInterval(()=>{{sec=Math.max(0,sec-1);cd.textContent=sec>0?'剩余 '+sec+' 秒':'管理会话已超时';if(sec<=20)cw.classList.add('urgent');if(sec===0){{clearInterval(timer);document.getElementById('applyBtn').disabled=true;document.getElementById('revokeAllBtn').disabled=true;}}}},1000);\
document.addEventListener('keydown',e=>{{if(e.key==='Escape'){{e.preventDefault();document.getElementById('cancelBtn').click();}}}});</script></main></body></html>"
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
        if !csrf.as_deref().is_some_and(|v| ct_eq(v, expected_csrf)) {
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

    pub(super) fn format_response(status: &str, nonce: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n\
Content-Type: text/html; charset=utf-8\r\n\
Cache-Control: no-store\r\n\
Referrer-Policy: strict-origin\r\n\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Content-Security-Policy: default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n{body}",
            body.len()
        )
    }

    pub(super) fn format_redirect(location: &str) -> String {
        format!(
            "HTTP/1.1 303 See Other\r\n\
Location: {location}\r\n\
Cache-Control: no-store\r\n\
Referrer-Policy: no-referrer\r\n\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n"
        )
    }

    fn write_response(stream: &mut TcpStream, status: &str, nonce: &str, body: &str) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let response = format_response(status, nonce, body);
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    fn write_redirect(stream: &mut TcpStream, location: &str) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let response = format_redirect(location);
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    struct WorkerPermit(Arc<AtomicUsize>);
    impl WorkerPermit {
        fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
            let mut cur = active.load(Ordering::Acquire);
            while cur < limit {
                match active.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(Self(active.clone())),
                    Err(next) => cur = next,
                }
            }
            None
        }
    }
    impl Drop for WorkerPermit {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(super) struct ModalServerConfig {
        pub(super) port: u16,
        pub(super) expected_host: String,
        pub(super) expected_origin: String,
        pub(super) expected_path: String,
        pub(super) html: String,
        pub(super) done_html: String,
        pub(super) nonce: String,
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn serve_modal_loop<T, P, F, C>(
        listener: TcpListener,
        config: ModalServerConfig,
        deadline: Instant,
        peer_check: P,
        parse_submit: F,
        mut is_closed: C,
    ) -> Option<T>
    where
        T: Send + 'static,
        P: Fn(SocketAddr, u16) -> bool + Send + Sync + 'static,
        F: Fn(&str) -> Result<Option<T>, &'static str> + Send + Sync + 'static,
        C: FnMut() -> bool,
    {
        let cfg = Arc::new(config);
        let peer_check = Arc::new(peer_check);
        let parse_submit = Arc::new(parse_submit);
        let state = Arc::new(Mutex::new(ModalSessionState::default()));
        let finished = Arc::new(Mutex::new(false));
        let active_workers = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::sync_channel::<Option<T>>(1);

        while Instant::now() < deadline {
            if let Ok(result) = rx.try_recv() {
                return result;
            }
            match listener.accept() {
                Ok((mut stream, peer_addr)) => {
                    if *finished.lock().unwrap_or_else(|e| e.into_inner()) {
                        drop(stream);
                        if let Ok(result) = rx.try_recv() {
                            return result;
                        }
                        break;
                    }
                    let Some(permit) = WorkerPermit::try_acquire(&active_workers, MAX_MODAL_WORKERS)
                    else {
                        write_response(&mut stream, "503 Service Unavailable", &cfg.nonce, "Busy");
                        continue;
                    };
                    let cfg = cfg.clone();
                    let peer_check = peer_check.clone();
                    let parse_submit = parse_submit.clone();
                    let state = state.clone();
                    let finished = finished.clone();
                    let tx = tx.clone();
                    let _ = std::thread::Builder::new()
                        .name("modal-http".into())
                        .spawn(move || {
                            let _permit = permit;
                            if !peer_check(peer_addr, cfg.port) {
                                write_response(
                                    &mut stream,
                                    "403 Forbidden",
                                    &cfg.nonce,
                                    "Untrusted peer",
                                );
                                return;
                            }
                            let Some(parsed) = read_http_request(&mut stream) else {
                                write_response(
                                    &mut stream,
                                    "400 Bad Request",
                                    &cfg.nonce,
                                    "Bad request",
                                );
                                return;
                            };
                            enum Dispatch {
                                Redirect,
                                Form,
                                Submit(String),
                                Reject(&'static str, &'static str),
                            }
                            let action = {
                                let Ok(mut guard) = state.lock() else {
                                    write_response(
                                        &mut stream,
                                        "500 Internal Server Error",
                                        &cfg.nonce,
                                        "State error",
                                    );
                                    return;
                                };
                                match validate_modal_request(
                                    &parsed,
                                    &cfg.expected_host,
                                    &cfg.expected_origin,
                                    &cfg.expected_path,
                                    &mut guard,
                                ) {
                                    Ok(ModalAction::RedirectToToken) => Dispatch::Redirect,
                                    Ok(ModalAction::ServeForm) => Dispatch::Form,
                                    Ok(ModalAction::Submit(body)) => {
                                        Dispatch::Submit(body.to_owned())
                                    }
                                    Err((status, msg)) => Dispatch::Reject(status, msg),
                                }
                            };
                            match action {
                                Dispatch::Redirect => {
                                    write_redirect(&mut stream, &cfg.expected_path);
                                }
                                Dispatch::Form => {
                                    write_response(&mut stream, "200 OK", &cfg.nonce, &cfg.html);
                                }
                                Dispatch::Submit(body) => match parse_submit(&body) {
                                    Ok(decision) => {
                                        // Serialize close/timeout with publication. Once the
                                        // consumer can observe completion it must also be able
                                        // to receive the decision, even if the peer disconnects.
                                        let delivered = {
                                            let mut done = finished
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            if *done || Instant::now() >= deadline {
                                                false
                                            } else {
                                                *done = true;
                                                tx.try_send(decision).is_ok()
                                            }
                                        };
                                        if !delivered {
                                            write_response(
                                                &mut stream,
                                                "409 Conflict",
                                                &cfg.nonce,
                                                "Already submitted",
                                            );
                                            return;
                                        }
                                        write_response(
                                            &mut stream,
                                            "200 OK",
                                            &cfg.nonce,
                                            &cfg.done_html,
                                        );
                                    }
                                    Err(_) => {
                                        write_response(
                                            &mut stream,
                                            "403 Forbidden",
                                            &cfg.nonce,
                                            "Invalid request",
                                        );
                                    }
                                },
                                Dispatch::Reject(status, msg) => {
                                    write_response(&mut stream, status, &cfg.nonce, msg);
                                }
                            }
                        });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if is_closed() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
        *finished.lock().unwrap_or_else(|e| e.into_inner()) = true;
        rx.try_recv().ok().flatten()
    }

    #[cfg(windows)]
    fn run_isolated_edge_modal<T, F>(
        window_size: &str,
        profile_prefix: &str,
        path_prefix: &str,
        done_msg: &str,
        render: impl FnOnce(&str, &str, &str) -> String,
        parse_submit: F,
    ) -> Result<Option<T>, ()>
    where
        T: Send + 'static,
        F: Fn(&str, &str) -> Result<Option<T>, &'static str> + Send + Sync + 'static,
    {
        let edge = ["ProgramFiles(x86)", "ProgramFiles"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|v| std::path::PathBuf::from(v).join("Microsoft/Edge/Application/msedge.exe"))
            .find(|v| v.is_file())
            .ok_or(())?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| ())?;
        let port = listener.local_addr().map_err(|_| ())?.port();
        let _port_guard = crate::register_local_port(port);
        listener.set_nonblocking(true).map_err(|_| ())?;
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let csrf = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let nonce = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let path = format!("{path_prefix}/{token}");
        let expected_host = format!("127.0.0.1:{port}");
        let expected_origin = format!("http://127.0.0.1:{port}");
        // Avoid exposing the secret confirmation token in msedge.exe argv (`SEC-01`).
        let bootstrap_url = format!("{expected_origin}/");
        let profile = std::env::temp_dir().join(format!("{profile_prefix}-{}", uuid::Uuid::new_v4()));
        crate::create_private_temp_dir(&profile).map_err(|_| ())?;
        let (mut child, browser) = crate::SpawnedBrowser::prepare(
            std::process::Command::new(edge)
                .args([
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--disable-background-mode",
                    window_size,
                ])
                .args(crate::EDGE_UI_ARGS)
                .arg(format!("--user-data-dir={}", profile.display()))
                .arg(format!("--app={bootstrap_url}")),
            None,
        )
        .map_err(|_| {
            let _ = std::fs::remove_dir_all(&profile);
        })?;
        let html = render(&path, &csrf, &nonce);
        let done_html = render_done_html(done_msg, &nonce);
        let deadline = Instant::now() + Duration::from_secs(118);
        let peer_browser = browser.clone();
        let expected_csrf = csrf.clone();
        if browser.start().is_err() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&profile);
            return Err(());
        }
        let outcome = serve_modal_loop(
            listener,
            ModalServerConfig {
                port,
                expected_host,
                expected_origin,
                expected_path: path,
                html,
                done_html,
                nonce,
            },
            deadline,
            move |peer_addr, local_port| peer_browser.owns_tcp_peer(peer_addr, local_port),
            move |body| parse_submit(body, &expected_csrf),
            || matches!(child.try_wait(), Ok(Some(_))),
        );
        // Terminate the entire Edge Job Object before temp-dir cleanup so lingering
        // GPU/network children release profile locks immediately.
        browser.terminate_job();
        let _ = child.kill();
        let _ = child.wait();
        drop(browser);
        for _ in 0..8 {
            if std::fs::remove_dir_all(&profile).is_ok() || !profile.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        Ok(outcome)
    }

    #[cfg(windows)]
    pub(super) fn show_login(req: &LocalLoginRequest) -> Result<Option<LocalLoginDecision>, ()> {
        run_isolated_edge_modal(
            "--window-size=760,780",
            "ddh-local-confirm",
            "/_ddh/local-confirm",
            "已收到本机确认结果，可关闭窗口。",
            |path, csrf, nonce| render_html(req, path, csrf, nonce),
            parse_post,
        )
    }

    #[cfg(windows)]
    pub(super) fn show_manage(req: &LocalManageRequest) -> Result<Option<LocalManageDecision>, ()> {
        run_isolated_edge_modal(
            "--window-size=760,740",
            "ddh-local-manage",
            "/_ddh/local-manage",
            "已更新本机权限与隐私偏好，可关闭窗口。",
            |path, csrf, nonce| render_manage_html(req, path, csrf, nonce),
            parse_manage_post,
        )
    }
}
#[cfg(windows)]
mod dialog {
    use windows::Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::{Input::KeyboardAndMouse::EnableWindow, WindowsAndMessaging::*},
    };
    const EM_SETCUEBANNER: u32 = 0x1501;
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
        fn control_class(&mut self, id: u16, class: u16, box_: [u16; 4], style: u32, title: &str) {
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
            self.word(class);
            self.text(title);
            self.word(0);
        }
        fn control(&mut self, id: u16, box_: [u16; 4], style: u32, title: &str) {
            let class = match id {
                100 | 304 | 311 | 312 | 440 | 451..=453 => 0x82,
                105 | 301 | 302 => 0x81,
                _ => 0x80,
            };
            self.control_class(id, class, box_, style, title);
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

    fn set_enabled(window: HWND, id: i32, enabled: bool) {
        // SAFETY: valid dialog handle and control id.
        unsafe {
            if let Ok(ctrl) = GetDlgItem(Some(window), id) {
                let _ = EnableWindow(ctrl, enabled);
            }
        }
    }

    fn set_cue_banner(window: HWND, id: i32, hint: &str) {
        let wide: Vec<u16> = hint.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated UTF-16 string sent synchronously to edit control.
        unsafe {
            SendDlgItemMessageW(
                window,
                id,
                EM_SETCUEBANNER,
                WPARAM(1),
                LPARAM(wide.as_ptr() as isize),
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
            retention.background_online = false;
            retention.retain_device_keys = false;
        }
        if !retention.keep_logged_in {
            retention.auto_login = false;
            retention.background_online = false;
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
        let remember = is_checked(window, 401);
        if !remember {
            for id in [402, 403, 404, 405, 406] {
                set_check(window, id, false);
            }
        }
        let keep = remember && is_checked(window, 403);
        if !keep {
            for id in [404, 405] {
                set_check(window, id, false);
            }
        }
        for id in [402, 403, 406] {
            set_enabled(window, id, remember);
        }
        for id in [404, 405] {
            set_enabled(window, id, keep);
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

    fn present_manage(summary: &str, handler: DLGPROC, allow_confirm: bool) -> i32 {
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
            WS_TABSTOP.0,
            "确认撤销",
        );
        // SAFETY: aligned template valid until DialogBoxIndirectParamW returns.
        unsafe {
            DialogBoxIndirectParamW(
                None,
                t.0.as_ptr().cast(),
                None,
                handler,
                LPARAM(isize::from(allow_confirm)),
            ) as i32
        }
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
            lines.push("点击「确认撤销」将仅清除此本机永久免提醒偏好。".into());
            let text = lines.join("\n");
            let choice = present_manage(&text, Some(manage_confirm_events), true);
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
            let prefs = request
                .local_preferences
                .iter()
                .map(|p| format!("{}（{}）", p.label, p.purpose))
                .collect::<Vec<_>>()
                .join("、");
            lines.push(format!(
                "已记住的本机永久免提醒偏好（{} 项）：{prefs}",
                request.local_preferences.len()
            ));
        }
        let has_items = !request.active_local.is_empty() || !request.local_preferences.is_empty();
        if has_items {
            lines.push(
                "点击「确认撤销」将关闭本次登录的全部本机预选权限，并清除以上全部本机永久免提醒偏好。"
                    .into(),
            );
        } else {
            lines.push("当前没有已开启的本机预选权限或本机永久免提醒偏好。".into());
        }
        let text = lines.join("\n");
        let choice = present_manage(&text, Some(manage_confirm_events), has_items);
        if choice == 1 && has_items {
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
        lparam: LPARAM,
    ) -> isize {
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 118_000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                    if lparam.0 == 0 {
                        set_enabled(window, 1, false);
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
    unsafe extern "system" fn action_event(
        window: HWND, msg: u32, param: WPARAM, control: LPARAM,
    ) -> isize {
        // SAFETY: the dialog owns the timer and its two child controls.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 90_000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                }
                WM_CLOSE | WM_TIMER => { let _ = EndDialog(window, 0); }
                WM_COMMAND if param.0 & 0xffff == 2 => { let _ = EndDialog(window, 0); }
                WM_COMMAND if param.0 == 231 && control.0 != 0
                    && GetDlgItem(Some(window), 231).is_ok_and(|b| b.0 as isize == control.0) =>
                {
                    let _ = EndDialog(window, 1);
                }
                _ => return 0,
            }
        }
        1
    }

    pub(super) fn confirm_action(title: &str, details: &str) -> bool {
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [3, 0, 0, 362, 248, 0, 0] { t.word(n); }
        t.text(&format!("白日梦酒店 · {title}"));
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(2, [12, 211, 154, 24], WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32, "取消");
        t.control(
            105, [12, 10, 338, 190],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &details.replace('\n', "\r\n"),
        );
        t.control(231, [178, 211, 172, 24], WS_TABSTOP.0, "本人确认");
        // SAFETY: standard aligned template remains alive for the synchronous call.
        unsafe {
            DialogBoxIndirectParamW(None, t.0.as_ptr().cast(), None, Some(action_event), LPARAM(0)) == 1
        }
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
        for n in [5, 0, 0, 338, 256, 0, 0] {
            t.word(n)
        }
        t.text("白日梦酒店 · 即将读取本地隐私数据");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(
            105,
            [12, 10, 314, 156],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &summary.replace('\n', "\r\n"),
        );
        // Safe actions + dedicated visible Cancel button on upper row; dangerous permanent option
        // separated onto a full-width lower row so CJK text never clips (UI-05).
        t.control(201, [12, 176, 98, 24], WS_TABSTOP.0, "单次");
        t.control(202, [118, 176, 98, 24], WS_TABSTOP.0, "单运行");
        t.control(2, [224, 176, 102, 24], WS_TABSTOP.0, "取消");
        t.control(203, [12, 214, 314, 24], WS_TABSTOP.0, "永久（危险：不再问）");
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
                    let ptr = lparam.0 as *const PasswordDialogState;
                    if let Some(state) = ptr.as_ref() {
                        set_cue_banner(window, 301, "请输入本机加密密码");
                        if state.create {
                            set_cue_banner(window, 302, "请再次输入密码确认");
                        }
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
        for n in [9, 0, 0, 340, 244, 0, 0] {
            t.word(n);
        }
        t.text("白日梦酒店 · 设置本机加密密码");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control_class(
            100,
            0x81,
            [14, 10, 312, 62],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &prompt,
        );
        t.control(311, [14, 78, 312, 12], 0x80, "新密码：");
        let pw_style = WS_TABSTOP.0 | WS_BORDER.0 | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
        t.control(301, [14, 92, 312, 18], pw_style, "");
        t.control(312, [14, 114, 312, 12], 0x80, "确认密码：");
        t.control(302, [14, 128, 312, 18], pw_style, "");
        t.control(
            303,
            [14, 152, 312, 24],
            WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
            "我已确认：密码丢失后数据永久丢失且备份不可恢复",
        );
        t.control(304, [14, 180, 312, 16], 0x80, "");
        t.control(2, [142, 206, 84, 24], WS_TABSTOP.0, "取消");
        t.control(
            1,
            [234, 206, 92, 24],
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
        for n in [6, 0, 0, 320, 164, 0, 0] {
            t.word(n);
        }
        t.text("白日梦酒店 · 输入本机加密密码解锁");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control_class(
            100,
            0x81,
            [14, 10, 292, 48],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &summary.replace('\n', "\r\n"),
        );
        t.control(311, [14, 64, 292, 12], 0x80, "本机密码：");
        let pw_style = WS_TABSTOP.0 | WS_BORDER.0 | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
        t.control(301, [14, 78, 292, 18], pw_style, "");
        t.control(304, [14, 102, 292, 16], 0x80, "");
        t.control(2, [132, 126, 80, 24], WS_TABSTOP.0, "取消");
        t.control(
            1,
            [220, 126, 86, 24],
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

    #[test]
    fn ui05_and_ui06_win32_dialogs_have_labels_cancel_button_and_background_online_cascade() {
        use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;

        // 1. UI-05: Password create dialog exposes static labels 311/312 and scrollable edit 100.
        unsafe extern "system" fn check_pw_controls(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            unsafe {
                if msg == WM_INITDIALOG {
                    password_events(window, msg, param, lparam);
                    assert!(GetDlgItem(Some(window), 311).is_ok());
                    assert!(GetDlgItem(Some(window), 312).is_ok());
                    let warn = GetDlgItem(Some(window), 100).unwrap();
                    let style = GetWindowLongW(warn, GWL_STYLE) as u32;
                    assert_ne!(style & WS_VSCROLL.0, 0);
                    assert_ne!(style & (ES_READONLY as u32), 0);
                    assert_ne!(style & (ES_MULTILINE as u32), 0);
                    return password_events(window, WM_COMMAND, WPARAM(2), LPARAM(0));
                }
                password_events(window, msg, param, lparam)
            }
        }
        assert!(run_password_create("标签检查", Some(check_pw_controls)).is_none());

        // 2. UI-05: Local privacy dialog exposes a real visible Cancel button control id=2.
        unsafe extern "system" fn check_privacy_cancel(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            unsafe {
                if msg == WM_INITDIALOG {
                    private_event(window, msg, param, lparam);
                    assert!(GetDlgItem(Some(window), 2).is_ok());
                    return private_event(window, WM_COMMAND, WPARAM(2), LPARAM(0));
                }
                private_event(window, msg, param, lparam)
            }
        }
        assert_eq!(present("隐私取消检查", Some(check_privacy_cancel), 0), 0);

        // 3. UI-06: Unchecking keepLoggedIn (403) or rememberAccount (401) cascades backgroundOnline (405)
        // to false and disables dependent checkboxes.
        unsafe extern "system" fn check_cascade(
            window: HWND,
            msg: u32,
            param: WPARAM,
            lparam: LPARAM,
        ) -> isize {
            unsafe {
                if msg == WM_INITDIALOG {
                    login_events(window, msg, param, lparam);
                    assert!(is_checked(window, 405));
                    // Uncheck keepLoggedIn (403) -> 404 & 405 must uncheck and disable.
                    set_check(window, 403, false);
                    login_events(window, WM_COMMAND, WPARAM(403), LPARAM(0));
                    assert!(!is_checked(window, 404));
                    assert!(!is_checked(window, 405));
                    assert!(!IsWindowEnabled(GetDlgItem(Some(window), 404).unwrap()).as_bool());
                    assert!(!IsWindowEnabled(GetDlgItem(Some(window), 405).unwrap()).as_bool());
                    // Re-check 403 and 405, then uncheck rememberAccount (401) -> all 402..=406 uncheck & disable.
                    set_check(window, 403, true);
                    login_events(window, WM_COMMAND, WPARAM(403), LPARAM(0));
                    set_check(window, 405, true);
                    set_check(window, 401, false);
                    login_events(window, WM_COMMAND, WPARAM(401), LPARAM(0));
                    for id in 402..=406 {
                        assert!(!is_checked(window, id), "control {id} must uncheck");
                        assert!(
                            !IsWindowEnabled(GetDlgItem(Some(window), id).unwrap()).as_bool(),
                            "control {id} must disable"
                        );
                    }
                    return login_events(window, WM_COMMAND, WPARAM(1), LPARAM(0));
                }
                login_events(window, msg, param, lparam)
            }
        }
        let policy =
            super::UnifiedLoginPolicy::from_preset(super::LoginPreset::Personal, "traveler")
                .unwrap();
        let req = super::LocalLoginRequest {
            summary: "级联检查".into(),
            product: "traveler".into(),
            preset: policy.preset,
            retention: policy.retention,
            cloud_allowed: policy.cloud_allowed,
            local_allowed: policy.local_allowed,
        };
        let decision = run_login_dialog(&req, Some(check_cascade)).expect("confirmed");
        assert!(!decision.retention.remember_account);
        assert!(!decision.retention.background_online);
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
        let html = isolated_modal::render_html(&req, "/_ddh/local-confirm/tok", "csrf123", "nonce1");
        assert!(html.contains("当前预设：<span id=\"presetBadge\""));
        assert!(html.contains("value=\"foregroundMicrophone\" checked"));
        assert!(html.contains("value=\"localPrivacyRead\">"));
        assert!(!html.contains("value=\"localPrivacyRead\" checked"));
        assert!(html.contains("aria-live=\"polite\""));
        // UI-15: no autofocus on affirmative submit button, plus visible countdown & Escape cancel.
        assert!(!html.contains("autofocus"));
        assert!(html.contains("剩余 118 秒"));
        assert!(html.contains("e.key==='Escape'"));
        assert!(html.contains("<script nonce=\"nonce1\">"));
        // UI-06: JS cascades backgroundOnline when rememberAccount or keepLoggedIn unchecked.
        assert!(html.contains("bg.checked=false"));
        assert!(html.contains("bg.disabled=!rem.checked||!stay.checked"));

        // UI-06: parse_post cascades background_online=false when keepLoggedIn or rememberAccount unchecked.
        let body_no_keep = "csrf=csrf123&action=confirm&ret_rememberAccount=1&ret_backgroundOnline=1&ret_retainDeviceKeys=1";
        let dec_no_keep = isolated_modal::parse_post(body_no_keep, "csrf123")
            .unwrap()
            .expect("confirmed");
        assert!(!dec_no_keep.retention.keep_logged_in);
        assert!(!dec_no_keep.retention.background_online);

        let manage_html = isolated_modal::render_manage_html(
            &LocalManageRequest {
                summary: "管理弹窗".into(),
                preset: LoginPreset::Personal,
                active_local: BTreeSet::new(),
                local_preferences: Vec::new(),
                focus_object: None,
            },
            "/_ddh/local-manage/tok",
            "csrf123",
            "nonce2",
        );
        assert!(!manage_html.contains("autofocus"));
        assert!(manage_html.contains("剩余 118 秒"));
        assert!(manage_html.contains("e.key==='Escape'"));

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
            "POST /_ddh/local-manage/abc HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
            addr.port(),
            addr.port(),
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
        let parsed = isolated_modal::read_http_request(&mut server).expect("full HTTP request");
        client.join().unwrap();
        assert_eq!(parsed.body, body);

        let decision = isolated_modal::parse_manage_post(&parsed.body, "tok999")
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
            isolated_modal::parse_manage_post(&parsed.body, "wrong").unwrap_err(),
            "CSRF_MISMATCH"
        );
    }

    #[test]
    fn sec01_isolated_modal_rejects_duplicate_content_length_bad_host_origin_and_second_get() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        // 1. Duplicate Content-Length is rejected (returns None -> 400 Bad Request).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dup_req = format!(
            "POST /_ddh/local-confirm/tok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            addr.port(),
            addr.port()
        );
        let c = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(dup_req.as_bytes()).unwrap();
        });
        let (mut srv, _) = listener.accept().unwrap();
        assert!(isolated_modal::read_http_request(&mut srv).is_none());
        c.join().unwrap();

        // 2. Host/Origin/Sec-Fetch-Site/one-time GET enforcement.
        let host = "127.0.0.1:45555";
        let origin = "http://127.0.0.1:45555";
        let path = "/_ddh/local-confirm/tok";
        let mut state = isolated_modal::ModalSessionState::default();

        // POST before GET fails 403.
        let post_valid = isolated_modal::ParsedHttpRequest {
            method: "POST".into(),
            path: path.into(),
            headers: vec![
                ("host".into(), host.into()),
                ("origin".into(), origin.into()),
                ("sec-fetch-site".into(), "same-origin".into()),
            ],
            body: "csrf=x&action=confirm".into(),
        };
        assert_eq!(
            isolated_modal::validate_modal_request(&post_valid, host, origin, path, &mut state)
                .unwrap_err()
                .0,
            "403 Forbidden"
        );

        // First GET succeeds; 2nd GET is rejected with 404 (one-time token consumption).
        let get_valid = isolated_modal::ParsedHttpRequest {
            method: "GET".into(),
            path: path.into(),
            headers: vec![
                ("host".into(), host.into()),
                ("sec-fetch-site".into(), "none".into()),
            ],
            body: String::new(),
        };
        assert_eq!(
            isolated_modal::validate_modal_request(&get_valid, host, origin, path, &mut state),
            Ok(isolated_modal::ModalAction::ServeForm)
        );
        assert_eq!(
            isolated_modal::validate_modal_request(&get_valid, host, origin, path, &mut state)
                .unwrap_err()
                .0,
            "404 Not Found"
        );

        // Mismatched Host, Origin, or Sec-Fetch-Site on POST all return 403 Forbidden.
        for bad_headers in [
            vec![
                ("host".into(), "evil.example:45555".into()),
                ("origin".into(), origin.into()),
                ("sec-fetch-site".into(), "same-origin".into()),
            ],
            vec![
                ("host".into(), host.into()),
                ("origin".into(), "http://evil.example".into()),
                ("sec-fetch-site".into(), "same-origin".into()),
            ],
            vec![
                ("host".into(), host.into()),
                ("origin".into(), origin.into()),
                ("sec-fetch-site".into(), "cross-site".into()),
            ],
            vec![
                ("host".into(), host.into()),
                ("origin".into(), origin.into()),
            ],
        ] {
            let bad_post = isolated_modal::ParsedHttpRequest {
                method: "POST".into(),
                path: path.into(),
                headers: bad_headers,
                body: "csrf=x&action=confirm".into(),
            };
            assert_eq!(
                isolated_modal::validate_modal_request(&bad_post, host, origin, path, &mut state)
                    .unwrap_err()
                    .0,
                "403 Forbidden"
            );
        }

        // Valid POST after GET succeeds.
        assert_eq!(
            isolated_modal::validate_modal_request(&post_valid, host, origin, path, &mut state),
            Ok(isolated_modal::ModalAction::Submit("csrf=x&action=confirm"))
        );
    }

    #[test]
    fn sec08_staged_retention_preserves_incognito_and_temporary_over_personal_binding() {
        let personal_binding = AccountRetention::for_preset(LoginPreset::Personal);

        // Incognito MUST NOT be overwritten with Personal persistence.
        let (preset_inc, ret_inc) =
            effective_staged_retention(Some("incognito"), personal_binding);
        assert_eq!(preset_inc, LoginPreset::Incognito);
        assert_eq!(ret_inc, AccountRetention::for_preset(LoginPreset::Incognito));
        assert!(!ret_inc.remember_account && !ret_inc.retain_local_data && !ret_inc.keep_logged_in);
        assert!(!ret_inc.auto_login && !ret_inc.background_online && !ret_inc.retain_device_keys);

        let op1 = uuid::Uuid::new_v4();
        let staged_inc = Choices::stage_handshake(
            op1,
            "traveler",
            "__Host-ddh-traveler-session=inc".into(),
            preset_inc,
            ret_inc,
            BTreeSet::new(),
            1000,
            120,
        )
        .unwrap();
        let req_inc = staged_inc.staged_request("incognito".into());
        assert_eq!(req_inc.preset, LoginPreset::Incognito);
        assert_eq!(req_inc.retention, AccountRetention::for_preset(LoginPreset::Incognito));

        // Temporary MUST disable retain_local_data/keep_logged_in/auto_login/background_online.
        let (preset_tmp, ret_tmp) =
            effective_staged_retention(Some("temporary"), personal_binding);
        assert_eq!(preset_tmp, LoginPreset::Temporary);
        assert_eq!(ret_tmp, AccountRetention::for_preset(LoginPreset::Temporary));
        assert!(ret_tmp.remember_account && ret_tmp.retain_device_keys);
        assert!(
            !ret_tmp.retain_local_data
                && !ret_tmp.keep_logged_in
                && !ret_tmp.auto_login
                && !ret_tmp.background_online
        );

        // Stricter local binding policy is preserved (never loosened by Personal Stage-1 preset).
        let mut strict_binding = personal_binding;
        strict_binding.auto_login = false;
        strict_binding.background_online = false;
        let (preset_p, ret_p) = effective_staged_retention(Some("personal"), strict_binding);
        assert_eq!(preset_p, LoginPreset::Personal);
        assert!(!ret_p.auto_login && !ret_p.background_online);
    }

    #[test]
    fn isolated_modal_sends_strict_origin_referrer_policy_and_fluent2_tokens() {
        let base = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        let login_html = isolated_modal::render_html(
            &LocalLoginRequest {
                summary: "白日梦酒店 · https://hotel.example\n旅者 小梦 · u-1".into(),
                product: "traveler".into(),
                preset: base.preset,
                retention: base.retention,
                cloud_allowed: BTreeSet::new(),
                local_allowed: base.local_allowed,
            },
            "/_ddh/local-confirm/tok",
            "csrf-a",
            "nonce-a",
        );
        let manage_html = isolated_modal::render_manage_html(
            &LocalManageRequest {
                summary: "白日梦酒店 · 管理测试".into(),
                preset: LoginPreset::Personal,
                active_local: BTreeSet::new(),
                local_preferences: Vec::new(),
                focus_object: None,
            },
            "/_ddh/local-manage/tok",
            "csrf-b",
            "nonce-b",
        );
        for html in [&login_html, &manage_html] {
            let (head, _) = html.split_once("</head>").expect("head element");
            assert_eq!(head.matches("name=\"referrer\"").count(), 1);
            assert!(head.contains("<meta name=\"referrer\" content=\"strict-origin\">"));
            // Official Daydream Hotel Fluent 2 Day & Night tokens + a11y media rules.
            assert!(html.contains("--ddh-primary:#37598d"));
            assert!(html.contains("--ddh-primary:#ffdca2"));
            assert!(html.contains("--ddh-canvas:#151935"));
            assert!(html.contains("forced-colors:active"));
            assert!(html.contains("prefers-reduced-motion:reduce"));
            assert!(html.contains("<svg class=\"emblem\""));
            assert!(!html.contains("autofocus"));
        }

        let resp = isolated_modal::format_response("200 OK", "nonce-xyz", "<html>ok</html>");
        assert!(resp.contains("Referrer-Policy: strict-origin\r\n"));
        assert!(!resp.contains("Referrer-Policy: no-referrer"));
        assert!(resp.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(resp.contains("X-Frame-Options: DENY\r\n"));
        assert!(resp.contains("script-src 'nonce-nonce-xyz'"));
        assert!(resp.contains("form-action 'self'"));

        let redir = isolated_modal::format_redirect("/_ddh/local-confirm/tok");
        assert!(redir.contains("HTTP/1.1 303 See Other\r\n"));
        assert!(redir.contains("Location: /_ddh/local-confirm/tok\r\n"));
        assert!(redir.contains("Referrer-Policy: no-referrer\r\n"));
    }

    #[test]
    fn c1_isolated_modal_sticky_footer_pure_chinese_products_and_collapsible_high_risk() {
        assert_eq!(product_label("traveler"), "白日梦酒店");
        assert_eq!(product_label("studio"), "造梦空间");
        assert_eq!(product_label("admin"), "酒店后台");

        // 1. Default Personal preset: high-risk group collapsed (no `open` / `has-active`), sticky footer present.
        let base = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "studio").unwrap();
        let html_collapsed = isolated_modal::render_html(
            &LocalLoginRequest {
                summary: "造梦空间 · https://hotel.example\n旅者 造梦者 · u-2".into(),
                product: "studio".into(),
                preset: base.preset,
                retention: base.retention,
                cloud_allowed: BTreeSet::new(),
                local_allowed: base.local_allowed,
            },
            "/_ddh/local-confirm/tok",
            "csrf-1",
            "nonce-1",
        );
        assert!(html_collapsed.contains("position:sticky;bottom:0"));
        assert!(html_collapsed.contains("backdrop-filter:blur(16px)"));
        assert!(html_collapsed.contains("class=\"actions footer\""));
        assert!(html_collapsed.contains("<title>造梦空间 · 本次登录的本机权限确认</title>"));
        assert!(!html_collapsed.contains("（studio）"));
        assert!(!html_collapsed.contains("（traveler）"));
        assert!(!html_collapsed.contains("（admin）"));
        assert!(html_collapsed.contains(
            "<details class=\"group group-danger\" id=\"highRiskGroup\" role=\"group\" aria-labelledby=\"g-high\">"
        ));
        assert!(html_collapsed.contains("id=\"highRiskCount\" class=\"risk-count-badge\""));
        assert!(html_collapsed.contains("默认全部关闭"));

        // 2. High-risk permission checked: auto-expanded (`open`), highlighted (`has-active`), active count badge.
        let mut with_high = BTreeSet::new();
        with_high.insert(LoginPermission::LocalPrivacyRead);
        with_high.insert(LoginPermission::ScreenCapture);
        let html_expanded = isolated_modal::render_html(
            &LocalLoginRequest {
                summary: "酒店后台 · https://hotel.example".into(),
                product: "admin".into(),
                preset: LoginPreset::Custom,
                retention: AccountRetention::for_preset(LoginPreset::Personal),
                cloud_allowed: BTreeSet::new(),
                local_allowed: with_high,
            },
            "/_ddh/local-confirm/tok",
            "csrf-2",
            "nonce-2",
        );
        assert!(html_expanded.contains("<title>酒店后台 · 本次登录的本机权限确认</title>"));
        assert!(html_expanded.contains(
            "<details class=\"group group-danger has-active\" id=\"highRiskGroup\" role=\"group\" aria-labelledby=\"g-high\" open>"
        ));
        assert!(html_expanded.contains("class=\"risk-count-badge active\""));
        assert!(html_expanded.contains("已开启 2 项"));

        // 3. Manage modal strips any leaked English product slugs and renders sticky footer.
        for (raw_summary, expected_prod, leaked) in [
            ("白日梦酒店（traveler）· 独立本机权限与隐私管理", "白日梦酒店", "（traveler）"),
            ("白日梦酒店（studio）· 独立本机权限与隐私管理", "造梦空间", "（studio）"),
            ("白日梦酒店（admin）· 独立本机权限与隐私管理", "酒店后台", "（admin）"),
        ] {
            let manage_html = isolated_modal::render_manage_html(
                &LocalManageRequest {
                    summary: raw_summary.into(),
                    preset: LoginPreset::Personal,
                    active_local: BTreeSet::new(),
                    local_preferences: Vec::new(),
                    focus_object: None,
                },
                "/_ddh/local-manage/tok",
                "csrf-m",
                "nonce-m",
            );
            assert!(!manage_html.contains(leaked), "leaked {leaked} in manage html");
            assert!(manage_html.contains(&format!("<title>{expected_prod} · 独立本机权限与隐私管理</title>")));
            assert!(manage_html.contains("class=\"actions footer\""));
        }

        // 4. Callback done page has exact branded title, SVG emblem, theme-color, and Day/Night Fluent 2 tokens.
        let done_html = render_callback_done_html();
        assert!(done_html.contains("<title>认证已完成 · 白日梦酒店</title>"));
        assert!(done_html.contains("认证已完成，您可以安全关闭此标签页"));
        assert!(done_html.contains("<svg class=\"emblem\""));
        assert!(done_html.contains("prefers-color-scheme:dark"));
        assert!(done_html.contains("forced-colors:active"));
        assert!(done_html.contains("name=\"theme-color\" content=\"#eaf0fb\""));
        assert!(done_html.contains("name=\"theme-color\" content=\"#191e3c\""));
    }

    #[test]
    fn r2_shortens_uuid_in_summary_and_emits_theme_color_meta_in_modals() {
        assert_eq!(
            short_user_id("bcd544a3-a312-4ef9-b421-202b34fb29b2"),
            "bcd544a3"
        );
        assert_eq!(short_user_id("traveler-1"), "traveler-1");
        assert_eq!(short_user_id(""), "");

        let base = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        let login_html = isolated_modal::render_html(
            &LocalLoginRequest {
                summary: "白日梦酒店 · https://hotel.example\n旅者 云海 · bcd544a3".into(),
                product: "traveler".into(),
                preset: base.preset,
                retention: base.retention,
                cloud_allowed: BTreeSet::new(),
                local_allowed: base.local_allowed,
            },
            "/_ddh/local-confirm/tok",
            "csrf-t",
            "nonce-t",
        );
        let manage_html = isolated_modal::render_manage_html(
            &LocalManageRequest {
                summary: "白日梦酒店 · 独立本机权限与隐私管理".into(),
                preset: LoginPreset::Personal,
                active_local: BTreeSet::new(),
                local_preferences: Vec::new(),
                focus_object: None,
            },
            "/_ddh/local-manage/tok",
            "csrf-m",
            "nonce-m",
        );
        for html in [&login_html, &manage_html] {
            assert!(html.contains(
                "<meta name=\"theme-color\" content=\"#eaf0fb\" media=\"(prefers-color-scheme: light)\">"
            ));
            assert!(html.contains(
                "<meta name=\"theme-color\" content=\"#191e3c\" media=\"(prefers-color-scheme: dark)\">"
            ));
            assert!(html.contains("rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,"));
        }
        assert!(render_callback_done_html()
            .contains("rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,"));
        assert!(isolated_modal::format_response("200 OK", "n1", "<p>ok</p>").contains("img-src data:;"));

        // R5-UI-7: single active permission uses full-width stack and strips duplicate manage H1 from summary.
        let mut single = BTreeSet::new();
        single.insert(LoginPermission::Notifications);
        let single_html = isolated_modal::render_manage_html(
            &LocalManageRequest {
                summary: "白日梦酒店 · 独立本机权限与隐私管理\n仅限本次登录；撤销后立即生效。".into(),
                preset: LoginPreset::Custom,
                active_local: single,
                local_preferences: Vec::new(),
                focus_object: None,
            },
            "/_ddh/local-manage/tok",
            "csrf-s",
            "nonce-s",
        );
        assert!(single_html.contains("<div class=\"group-body\"><div class=\"stack\"><label class=\"row\">"));
        assert!(single_html.contains("<div class=\"summary\" role=\"note\"><p class=\"sum-lead\">仅限本次登录；撤销后立即生效。</p></div>"));

        let mut pair = BTreeSet::new();
        pair.insert(LoginPermission::Notifications);
        pair.insert(LoginPermission::BackgroundRun);
        let pair_html = isolated_modal::render_manage_html(
            &LocalManageRequest {
                summary: "白日梦酒店 · 独立本机权限与隐私管理".into(),
                preset: LoginPreset::Custom,
                active_local: pair,
                local_preferences: Vec::new(),
                focus_object: None,
            },
            "/_ddh/local-manage/tok",
            "csrf-p",
            "nonce-p",
        );
        assert!(pair_html.contains("<div class=\"group-body\"><div class=\"grid\"><label class=\"row\">"));
    }

    #[tokio::test]
    async fn modal_decision_is_delivered_before_close_and_late_submits_stay_cancelled() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        for finish in ["confirm", "cancel", "close", "timeout"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let origin = format!("http://127.0.0.1:{port}");
            let path = "/_ddh/local-confirm/decision-test";
            let cfg = isolated_modal::ModalServerConfig {
                port,
                expected_host: format!("127.0.0.1:{port}"),
                expected_origin: origin.clone(),
                expected_path: path.into(),
                html: "form".into(),
                done_html: "done".into(),
                nonce: "fixture".into(),
            };
            let closed = Arc::new(AtomicBool::new(false));
            let closing = closed.clone();
            let parsed = Arc::new(tokio::sync::Notify::new());
            let notify = parsed.clone();
            let (resume, hold) = std::sync::mpsc::channel();
            let hold = Mutex::new(hold);
            let paused = matches!(finish, "close" | "timeout");
            let server = std::thread::spawn(move || {
                let deadline = Duration::from_secs(if finish == "timeout" { 3 } else { 12 });
                isolated_modal::serve_modal_loop(
                    listener,
                    cfg,
                    Instant::now() + deadline,
                    move |addr, local| addr.ip().is_loopback() && local == port,
                    move |body| {
                        let decision = isolated_modal::parse_post(body, "fixture")?;
                        if paused {
                            // Hold an ordinary submit after parsing, before publication.
                            notify.notify_one();
                            hold.lock()
                                .unwrap()
                                .recv_timeout(Duration::from_secs(15))
                                .unwrap();
                        }
                        Ok(decision)
                    },
                    || closing.load(Ordering::Acquire),
                )
            });

            let url = format!("{origin}{path}");
            let page = client
                .get(&origin)
                .header("sec-fetch-site", "none")
                .send()
                .await
                .unwrap();
            assert_eq!(page.status().as_u16(), 303);
            let form = client
                .get(&url)
                .header("sec-fetch-site", "same-origin")
                .send()
                .await
                .unwrap();
            assert_eq!(form.status().as_u16(), 200);
            let action = if finish == "cancel" {
                "cancel"
            } else {
                "confirm"
            };
            let post = client
                .post(&url)
                .header("origin", &origin)
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!(
                    "csrf=fixture&action={action}&ret_rememberAccount=1"
                ));
            if paused {
                let reply = tokio::spawn(post.send());
                tokio::time::timeout(Duration::from_secs(10), parsed.notified())
                    .await
                    .unwrap();
                if finish == "close" {
                    closed.store(true, Ordering::Release);
                }
                let terminal = tokio::task::spawn_blocking(move || server.join().unwrap())
                    .await
                    .unwrap();
                resume.send(()).unwrap();
                assert!(terminal.is_none());
                assert_eq!(reply.await.unwrap().unwrap().status().as_u16(), 409);
            } else {
                let reply = post.send().await.unwrap();
                closed.store(true, Ordering::Release);
                assert_eq!(reply.status().as_u16(), 200);
                let terminal = server.join().unwrap();
                assert_eq!(terminal.is_some(), finish == "confirm");
            }
        }
    }

    #[test]
    fn concurrent_modal_accept_ignores_stalled_preconnect_sockets() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let path = "/_ddh/local-confirm/secret-token-concurrent-test".to_owned();
        let csrf = "csrf-concurrent-test".to_owned();
        let nonce = "nonce-concurrent-test".to_owned();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://127.0.0.1:{port}");
        let expected_csrf = csrf.clone();
        let path_clone = path.clone();

        let server = std::thread::spawn(move || {
            isolated_modal::serve_modal_loop(
                listener,
                isolated_modal::ModalServerConfig {
                    port,
                    expected_host: host,
                    expected_origin: origin,
                    expected_path: path_clone,
                    html: "<html>form</html>".into(),
                    done_html: "<html>done</html>".into(),
                    nonce,
                },
                Instant::now() + Duration::from_secs(10),
                |_addr, _port| true,
                move |body| isolated_modal::parse_post(body, &expected_csrf),
                || false,
            )
        });

        let started = Instant::now();
        // Open 4 silent speculative Chromium-style preconnect sockets that send nothing.
        let mut stalled = Vec::new();
        for _ in 0..4 {
            stalled.push(TcpStream::connect(("127.0.0.1", port)).unwrap());
        }
        std::thread::sleep(Duration::from_millis(30));

        // Perform full GET / -> GET /token -> POST /token while the 4 sockets stay silent.
        let exchange = |raw: &str| -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        };

        let r1 = exchange(&format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\n\r\n"
        ));
        assert!(r1.starts_with("HTTP/1.1 303 See Other\r\n"), "r1={r1}");

        let r2 = exchange(&format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\r\n"
        ));
        assert!(r2.starts_with("HTTP/1.1 200 OK\r\n"), "r2={r2}");

        let bad_body = "csrf=wrong-token&action=confirm&ret_rememberAccount=1";
        let r_bad = exchange(&format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        ));
        assert!(r_bad.starts_with("HTTP/1.1 403 Forbidden\r\n"), "r_bad={r_bad}");

        let good_body = format!(
            "csrf={csrf}&action=confirm&ret_rememberAccount=1&ret_keepLoggedIn=1&perm=notifications"
        );
        let r3 = exchange(&format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\n\r\n{good_body}",
            good_body.len()
        ));
        assert!(r3.starts_with("HTTP/1.1 200 OK\r\n"), "r3={r3}");

        let decision = server.join().unwrap().expect("must receive decision");
        assert!(decision.retention.remember_account);
        assert!(decision.retention.keep_logged_in);
        assert!(decision.local_allowed.contains(&LoginPermission::Notifications));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1200),
            "stalled preconnect sockets must not delay modal interaction; elapsed={elapsed:?}"
        );
        drop(stalled);
    }
}
