//! Unified 5-preset login policy, risk-tiered permission checklist, and atomic
//! two-stage login handshake state machine.
//!
//! Core invariants enforced in Rust types so UI/frontend layers cannot violate them:
//! 1. Five unified presets combine account retention + login permission defaults:
//!    `Personal`, `Temporary`, `Incognito`, `Script` (includes AI), `Custom`.
//! 2. `Script` defaults normal SDK permissions to `true` (user-editable; editing any
//!    field switches preset to `Custom`). `Personal`/`Temporary`/`Incognito` default all
//!    permissions to `false`.
//! 3. High-risk permissions (including `CloudPrivacyRead`, `LocalPrivacyRead`, background
//!    media/location, screen capture, clipboard read, LAN/localhost, plaintext HTTP/WS,
//!    outbound network, key export, payment, destructive delete, outbound send,
//!    cross-dream delegation, Studio-only `Publish`) are NEVER checked by any preset.
//! 4. `Login`, `DeviceManagement`, `AuthManagement`, and `MandatoryUserConfirmation`
//!    (including S4.7 strong vault) are structurally excluded and rejected if supplied.
//! 5. `Publish` is rejected on non-Studio products (`traveler`, `admin`).
//! 6. Cancelling or timing out local confirmation after cloud auth ALWAYS emits
//!    `HandshakeOutcome::RollbackCloudSession` (no half-logged-in state).
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LoginPreset {
    Personal,
    Temporary,
    Incognito,
    Script,
    Custom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRetention {
    pub remember_account: bool,
    pub retain_local_data: bool,
    pub keep_logged_in: bool,
    pub auto_login: bool,
    pub background_online: bool,
    pub retain_device_keys: bool,
}

impl AccountRetention {
    pub fn for_preset(preset: LoginPreset) -> Self {
        match preset {
            LoginPreset::Personal | LoginPreset::Script | LoginPreset::Custom => Self {
                remember_account: true,
                retain_local_data: true,
                keep_logged_in: true,
                auto_login: true,
                background_online: true,
                retain_device_keys: true,
            },
            LoginPreset::Temporary => Self {
                remember_account: true,
                retain_local_data: false,
                keep_logged_in: false,
                auto_login: false,
                background_online: false,
                retain_device_keys: true,
            },
            LoginPreset::Incognito => Self {
                remember_account: false,
                retain_local_data: false,
                keep_logged_in: false,
                auto_login: false,
                background_online: false,
                retain_device_keys: false,
            },
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if (self.auto_login && !self.keep_logged_in)
            || (!self.remember_account
                && (self.retain_local_data || self.keep_logged_in || self.retain_device_keys))
        {
            return Err("INVALID_RETENTION");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionRisk {
    Normal,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionAuthority {
    /// Decided & stored by hotel cloud service (rendered on external browser or isolated internal UI).
    Cloud,
    /// Decided & stored by hotel local backend (rendered independently by hotel local backend).
    Local,
}

/// Exhaustive set of permissions selectable in the login checklist.
/// Structurally excludes: `Login`, `DeviceManagement`, `AuthManagement`,
/// and `MandatoryUserConfirmation` (including S4.7 strong vault).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LoginPermission {
    // --- Normal SDK permissions (default checked ONLY in `Script` preset) ---
    Notifications,          // S4.2
    BackgroundRun,          // S4.4
    ForegroundCamera,       // S4.5 foreground
    ForegroundMicrophone,   // S4.5 foreground
    SingleLocation,         // S4.6 single-shot
    ClipboardWrite,         // S4.8 write

    // --- High-risk permissions (NEVER default checked in any preset) ---
    CloudPrivacyRead,       // Cross-object cloud privacy read (Cloud authority)
    LocalPrivacyRead,       // Cross-object local privacy read (Local authority)
    BackgroundCamera,       // S4.5 background
    BackgroundMicrophone,   // S4.5 background
    ScreenCapture,          // S4.5 screen
    ContinuousLocation,     // S4.6 foreground/background continuous
    ClipboardRead,          // S4.8 read
    LanAndLocalhost,        // S5.3
    PlaintextNetwork,       // S5.4 HTTP/WS
    OutboundNetwork,        // S5.1/S5.2 dream outbound internet
    KeyExport,              // Exporting keys/recovery material
    Payment,                // S3.5 / paid APIs / credits
    DestructiveDelete,      // Irreversible account/dream/storage/backup deletion
    OutboundSend,           // Sending messages/content on behalf of traveler
    CrossDreamDelegation,   // S1.6 cross-dream delegated invocation
    StudioPublish,          // Developer Studio ONLY: dream build/publish/release
}

impl LoginPermission {
    pub const NORMAL_SDK_PERMISSIONS: &'static [Self] = &[
        Self::Notifications,
        Self::BackgroundRun,
        Self::ForegroundCamera,
        Self::ForegroundMicrophone,
        Self::SingleLocation,
        Self::ClipboardWrite,
    ];

    pub const HIGH_RISK_LOCAL_PERMISSIONS: &'static [Self] = &[
        Self::LocalPrivacyRead,
        Self::BackgroundCamera,
        Self::BackgroundMicrophone,
        Self::ScreenCapture,
        Self::ContinuousLocation,
        Self::ClipboardRead,
        Self::LanAndLocalhost,
        Self::PlaintextNetwork,
        Self::OutboundNetwork,
        Self::KeyExport,
    ];

    pub const ALL_LOCAL_PERMISSIONS: &'static [Self] = &[
        Self::Notifications,
        Self::BackgroundRun,
        Self::ForegroundCamera,
        Self::ForegroundMicrophone,
        Self::SingleLocation,
        Self::ClipboardWrite,
        Self::LocalPrivacyRead,
        Self::BackgroundCamera,
        Self::BackgroundMicrophone,
        Self::ScreenCapture,
        Self::ContinuousLocation,
        Self::ClipboardRead,
        Self::LanAndLocalhost,
        Self::PlaintextNetwork,
        Self::OutboundNetwork,
        Self::KeyExport,
    ];

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Notifications => "通知",
            Self::BackgroundRun => "后台运行",
            Self::ForegroundCamera => "前台摄像",
            Self::ForegroundMicrophone => "前台麦克风",
            Self::SingleLocation => "单次粗略定位",
            Self::ClipboardWrite => "写入剪贴板",
            Self::CloudPrivacyRead => "云端隐私读取",
            Self::LocalPrivacyRead => "本地隐私读取",
            Self::BackgroundCamera => "后台摄像",
            Self::BackgroundMicrophone => "后台麦克风",
            Self::ScreenCapture => "屏幕采集",
            Self::ContinuousLocation => "前台连续粗略定位",
            Self::ClipboardRead => "读取剪贴板",
            Self::LanAndLocalhost => "局域网与本机服务",
            Self::PlaintextNetwork => "明文 HTTP/WS 网络",
            Self::OutboundNetwork => "对外联网",
            Self::KeyExport => "密钥导出",
            Self::Payment => "付费与扣费",
            Self::DestructiveDelete => "不可逆删除",
            Self::OutboundSend => "代为对外发送",
            Self::CrossDreamDelegation => "跨梦境委托",
            Self::StudioPublish => "造梦空间发布与上架",
        }
    }

    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Notifications => "notifications",
            Self::BackgroundRun => "backgroundRun",
            Self::ForegroundCamera => "foregroundCamera",
            Self::ForegroundMicrophone => "foregroundMicrophone",
            Self::SingleLocation => "singleLocation",
            Self::ClipboardWrite => "clipboardWrite",
            Self::CloudPrivacyRead => "cloudPrivacyRead",
            Self::LocalPrivacyRead => "localPrivacyRead",
            Self::BackgroundCamera => "backgroundCamera",
            Self::BackgroundMicrophone => "backgroundMicrophone",
            Self::ScreenCapture => "screenCapture",
            Self::ContinuousLocation => "continuousLocation",
            Self::ClipboardRead => "clipboardRead",
            Self::LanAndLocalhost => "lanAndLocalhost",
            Self::PlaintextNetwork => "plaintextNetwork",
            Self::OutboundNetwork => "outboundNetwork",
            Self::KeyExport => "keyExport",
            Self::Payment => "payment",
            Self::DestructiveDelete => "destructiveDelete",
            Self::OutboundSend => "outboundSend",
            Self::CrossDreamDelegation => "crossDreamDelegation",
            Self::StudioPublish => "studioPublish",
        }
    }

    pub fn from_wire_name(raw: &str) -> Result<Self, &'static str> {
        Self::reject_forbidden_name(raw)?;
        match raw {
            "notifications" => Ok(Self::Notifications),
            "backgroundRun" => Ok(Self::BackgroundRun),
            "foregroundCamera" => Ok(Self::ForegroundCamera),
            "foregroundMicrophone" => Ok(Self::ForegroundMicrophone),
            "singleLocation" => Ok(Self::SingleLocation),
            "clipboardWrite" => Ok(Self::ClipboardWrite),
            "cloudPrivacyRead" => Ok(Self::CloudPrivacyRead),
            "localPrivacyRead" => Ok(Self::LocalPrivacyRead),
            "backgroundCamera" => Ok(Self::BackgroundCamera),
            "backgroundMicrophone" => Ok(Self::BackgroundMicrophone),
            "screenCapture" => Ok(Self::ScreenCapture),
            "continuousLocation" => Ok(Self::ContinuousLocation),
            "clipboardRead" => Ok(Self::ClipboardRead),
            "lanAndLocalhost" => Ok(Self::LanAndLocalhost),
            "plaintextNetwork" => Ok(Self::PlaintextNetwork),
            "outboundNetwork" => Ok(Self::OutboundNetwork),
            "keyExport" => Ok(Self::KeyExport),
            "payment" => Ok(Self::Payment),
            "destructiveDelete" => Ok(Self::DestructiveDelete),
            "outboundSend" => Ok(Self::OutboundSend),
            "crossDreamDelegation" => Ok(Self::CrossDreamDelegation),
            "studioPublish" => Ok(Self::StudioPublish),
            _ => Err("UNKNOWN_LOGIN_PERMISSION"),
        }
    }

    pub fn risk(self) -> PermissionRisk {
        match self {
            Self::Notifications
            | Self::BackgroundRun
            | Self::ForegroundCamera
            | Self::ForegroundMicrophone
            | Self::SingleLocation
            | Self::ClipboardWrite => PermissionRisk::Normal,
            _ => PermissionRisk::High,
        }
    }

    pub fn authority(self) -> PermissionAuthority {
        match self {
            Self::CloudPrivacyRead
            | Self::Payment
            | Self::DestructiveDelete
            | Self::OutboundSend
            | Self::CrossDreamDelegation
            | Self::StudioPublish => PermissionAuthority::Cloud,
            _ => PermissionAuthority::Local,
        }
    }

    pub fn studio_only(self) -> bool {
        matches!(self, Self::StudioPublish)
    }

    /// Rejects strings naming permanently non-pre-allowable security actions.
    pub fn reject_forbidden_name(raw: &str) -> Result<(), &'static str> {
        const FORBIDDEN: &[&str] = &[
            "login",
            "reauth",
            "deviceManagement",
            "deviceEnroll",
            "authManagement",
            "permissionManagement",
            "mandatoryUserConfirmation",
            "strongVault",
            "vaultStrong",
        ];
        if FORBIDDEN.iter().any(|f| f.eq_ignore_ascii_case(raw)) {
            return Err("FORBIDDEN_PREALLOW_CAPABILITY");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedLoginPolicy {
    pub preset: LoginPreset,
    pub product: String,
    pub retention: AccountRetention,
    pub cloud_allowed: BTreeSet<LoginPermission>,
    pub local_allowed: BTreeSet<LoginPermission>,
}

impl UnifiedLoginPolicy {
    pub fn from_preset(preset: LoginPreset, product: &str) -> Result<Self, &'static str> {
        if !matches!(product, "traveler" | "studio" | "admin") {
            return Err("INVALID_PRODUCT");
        }
        let mut local_allowed = BTreeSet::new();
        if preset == LoginPreset::Script {
            for &p in LoginPermission::NORMAL_SDK_PERMISSIONS {
                local_allowed.insert(p);
            }
        }
        Ok(Self {
            preset,
            product: product.into(),
            retention: AccountRetention::for_preset(preset),
            cloud_allowed: BTreeSet::new(),
            local_allowed,
        })
    }

    // The preset seeds the local form. Applying the signed cloud choices
    // changes its label without replacing the other, still unconfirmed fields.
    pub fn for_local_review(
        initial: LoginPreset,
        product: &str,
        cloud_granted: BTreeSet<LoginPermission>,
    ) -> Result<Self, &'static str> {
        let mut policy = Self::from_preset(initial, product)?;
        for perm in cloud_granted {
            policy.set_cloud_permission(perm, true)?;
        }
        policy.validate()?;
        Ok(policy)
    }

    /// Applies a traveler edit during local confirmation:
    /// - Cannot enlarge `cloud_allowed` (cloud choices are finalized only by cloud UI).
    /// - Rejects `StudioPublish` on non-Studio products.
    /// - Transitions preset to `Custom` whenever fields diverge from the preset defaults.
    pub fn set_local_permission(
        &mut self,
        perm: LoginPermission,
        enabled: bool,
    ) -> Result<(), &'static str> {
        if perm.authority() != PermissionAuthority::Local {
            return Err("CLOUD_PERMISSION_IMMUTABLE_LOCALLY");
        }
        if enabled && perm.studio_only() && self.product != "studio" {
            return Err("STUDIO_ONLY_PERMISSION");
        }
        if enabled {
            self.local_allowed.insert(perm);
        } else {
            self.local_allowed.remove(&perm);
        }
        self.recompute_preset_tag();
        Ok(())
    }

    pub fn set_cloud_permission(
        &mut self,
        perm: LoginPermission,
        enabled: bool,
    ) -> Result<(), &'static str> {
        if perm.authority() != PermissionAuthority::Cloud {
            return Err("LOCAL_PERMISSION_NOT_CLOUD");
        }
        if enabled && perm.studio_only() && self.product != "studio" {
            return Err("STUDIO_ONLY_PERMISSION");
        }
        if enabled {
            self.cloud_allowed.insert(perm);
        } else {
            self.cloud_allowed.remove(&perm);
        }
        self.recompute_preset_tag();
        Ok(())
    }

    pub fn set_retention(&mut self, retention: AccountRetention) -> Result<(), &'static str> {
        retention.validate()?;
        self.retention = retention;
        self.recompute_preset_tag();
        Ok(())
    }

    pub fn revoke(&mut self, perm: LoginPermission) {
        self.cloud_allowed.remove(&perm);
        self.local_allowed.remove(&perm);
    }

    pub fn revoke_all(&mut self) {
        self.cloud_allowed.clear();
        self.local_allowed.clear();
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.retention.validate()?;
        for &p in &self.cloud_allowed {
            if p.authority() != PermissionAuthority::Cloud {
                return Err("MISPLACED_CLOUD_PERMISSION");
            }
            if p.studio_only() && self.product != "studio" {
                return Err("STUDIO_ONLY_PERMISSION");
            }
        }
        for &p in &self.local_allowed {
            if p.authority() != PermissionAuthority::Local {
                return Err("MISPLACED_LOCAL_PERMISSION");
            }
            if p.studio_only() && self.product != "studio" {
                return Err("STUDIO_ONLY_PERMISSION");
            }
        }
        Ok(())
    }

    fn recompute_preset_tag(&mut self) {
        for candidate in [
            LoginPreset::Personal,
            LoginPreset::Temporary,
            LoginPreset::Incognito,
            LoginPreset::Script,
        ] {
            if let Ok(base) = Self::from_preset(candidate, &self.product)
                && base.retention == self.retention
                && base.cloud_allowed == self.cloud_allowed
                && base.local_allowed == self.local_allowed
            {
                self.preset = candidate;
                return;
            }
        }
        self.preset = LoginPreset::Custom;
    }
}

/// Atomic two-stage login handshake (no half-logged-in state):
/// 1. Unified cloud login + cloud auth UI completes (`complete_cloud`).
/// 2. Hotel local backend confirms retention + local permissions (`confirm_local`).
/// 3. If local confirmation is cancelled or times out, `cancel_or_timeout_local`
///    ALWAYS mandates discarding the callback token AND revoking the cloud session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeState {
    AwaitingCloud {
        operation_id: String,
        product: String,
    },
    AwaitingLocalConfirmation {
        operation_id: String,
        cloud_session_id: String,
        staged_policy: UnifiedLoginPolicy,
        deadline_unix: u64,
    },
    Active {
        operation_id: String,
        cloud_session_id: String,
        policy: UnifiedLoginPolicy,
    },
    RolledBack {
        operation_id: String,
        cloud_session_to_revoke: Option<String>,
        reason: &'static str,
    },
}

impl HandshakeState {
    pub fn start(operation_id: impl Into<String>, product: impl Into<String>) -> Self {
        Self::AwaitingCloud {
            operation_id: operation_id.into(),
            product: product.into(),
        }
    }

    pub fn complete_cloud(
        self,
        cloud_session_id: String,
        chosen_preset: LoginPreset,
        cloud_granted: BTreeSet<LoginPermission>,
        now_unix: u64,
        local_confirm_ttl_secs: u64,
    ) -> Result<Self, &'static str> {
        let Self::AwaitingCloud {
            operation_id,
            product,
        } = self
        else {
            return Err("INVALID_HANDSHAKE_TRANSITION");
        };
        let policy = UnifiedLoginPolicy::for_local_review(chosen_preset, &product, cloud_granted)?;
        Ok(Self::AwaitingLocalConfirmation {
            operation_id,
            cloud_session_id,
            staged_policy: policy,
            deadline_unix: now_unix.saturating_add(local_confirm_ttl_secs.clamp(30, 300)),
        })
    }

    pub fn confirm_local(self, finalized: UnifiedLoginPolicy, now_unix: u64) -> Result<Self, &'static str> {
        let Self::AwaitingLocalConfirmation {
            operation_id,
            cloud_session_id,
            staged_policy,
            deadline_unix,
        } = self
        else {
            return Err("INVALID_HANDSHAKE_TRANSITION");
        };
        if now_unix > deadline_unix {
            return Ok(Self::RolledBack {
                operation_id,
                cloud_session_to_revoke: Some(cloud_session_id),
                reason: "LOCAL_CONFIRM_TIMEOUT",
            });
        }
        // Local confirmation can NEVER enlarge cloud permissions granted in stage 1.
        if !finalized.cloud_allowed.is_subset(&staged_policy.cloud_allowed)
            || finalized.product != staged_policy.product
        {
            return Err("CLOUD_PERMISSION_ESCALATION_DENIED");
        }
        finalized.validate()?;
        Ok(Self::Active {
            operation_id,
            cloud_session_id,
            policy: finalized,
        })
    }

    pub fn cancel_or_timeout_local(self, reason: &'static str) -> Self {
        match self {
            Self::AwaitingLocalConfirmation {
                operation_id,
                cloud_session_id,
                ..
            } => Self::RolledBack {
                operation_id,
                cloud_session_to_revoke: Some(cloud_session_id),
                reason,
            },
            Self::AwaitingCloud { operation_id, .. } => Self::RolledBack {
                operation_id,
                cloud_session_to_revoke: None,
                reason,
            },
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_presets_match_exact_defaults_and_custom_downgrade() {
        let personal = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        assert!(personal.local_allowed.is_empty());
        assert!(personal.cloud_allowed.is_empty());
        assert!(personal.retention.retain_local_data);

        let temp = UnifiedLoginPolicy::from_preset(LoginPreset::Temporary, "traveler").unwrap();
        assert!(!temp.retention.retain_local_data);
        assert!(temp.retention.retain_device_keys);
        assert!(temp.local_allowed.is_empty());

        let incog = UnifiedLoginPolicy::from_preset(LoginPreset::Incognito, "traveler").unwrap();
        assert!(!incog.retention.remember_account);
        assert!(!incog.retention.retain_device_keys);
        assert!(incog.local_allowed.is_empty());

        let mut script = UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
        assert_eq!(script.local_allowed.len(), LoginPermission::NORMAL_SDK_PERMISSIONS.len());
        assert!(!script.local_allowed.contains(&LoginPermission::LocalPrivacyRead));
        assert!(!script.local_allowed.contains(&LoginPermission::OutboundNetwork));
        assert!(!script.cloud_allowed.contains(&LoginPermission::CloudPrivacyRead));
        // Unchecking one normal permission turns preset into Custom
        script
            .set_local_permission(LoginPermission::ForegroundCamera, false)
            .unwrap();
        assert_eq!(script.preset, LoginPreset::Custom);
    }

    #[test]
    fn cloud_edits_preserve_unconfirmed_retention_and_local_choices() {
        for initial in [
            LoginPreset::Personal, LoginPreset::Temporary, LoginPreset::Incognito,
            LoginPreset::Script, LoginPreset::Custom,
        ] {
            let base = UnifiedLoginPolicy::from_preset(initial, "traveler").unwrap();
            for cloud in [BTreeSet::new(), BTreeSet::from([LoginPermission::CloudPrivacyRead])] {
                let state = HandshakeState::start("review", "traveler")
                    .complete_cloud("session".into(), initial, cloud.clone(), 1000, 120)
                    .unwrap();
                let HandshakeState::AwaitingLocalConfirmation { staged_policy, .. } = &state else {
                    panic!("local review required");
                };
                assert_eq!(staged_policy.preset, if cloud.is_empty() { initial } else { LoginPreset::Custom });
                assert_eq!(staged_policy.cloud_allowed, cloud);
                assert_eq!(staged_policy.retention, base.retention);
                assert_eq!(staged_policy.local_allowed, base.local_allowed);
                let mut selected = staged_policy.clone();
                selected.set_local_permission(LoginPermission::Notifications, false).unwrap();
                let HandshakeState::Active { policy, .. } = state.confirm_local(selected, 1010).unwrap() else {
                    panic!("local confirmation required");
                };
                assert!(!policy.local_allowed.contains(&LoginPermission::Notifications));
                assert_eq!(policy.cloud_allowed, cloud);
                assert_eq!(policy.retention, base.retention);
            }
        }
    }

    #[test]
    fn studio_publish_and_forbidden_capabilities_are_enforced() {
        let mut traveler = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        assert_eq!(
            traveler.set_cloud_permission(LoginPermission::StudioPublish, true),
            Err("STUDIO_ONLY_PERMISSION")
        );
        let mut studio = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "studio").unwrap();
        assert!(studio.set_cloud_permission(LoginPermission::StudioPublish, true).is_ok());

        for forbidden in ["login", "deviceEnroll", "authManagement", "strongVault"] {
            assert_eq!(
                LoginPermission::reject_forbidden_name(forbidden),
                Err("FORBIDDEN_PREALLOW_CAPABILITY")
            );
        }
    }

    #[test]
    fn cancelling_or_timing_out_local_step_rolls_back_entire_login() {
        let mut cloud = BTreeSet::new();
        cloud.insert(LoginPermission::CloudPrivacyRead);

        // Cancel path
        let st = HandshakeState::start("op-1", "traveler")
            .complete_cloud("sess-1".into(), LoginPreset::Script, cloud.clone(), 1000, 120)
            .unwrap();
        let rolled = st.cancel_or_timeout_local("USER_CANCELLED_LOCAL");
        assert_eq!(
            rolled,
            HandshakeState::RolledBack {
                operation_id: "op-1".into(),
                cloud_session_to_revoke: Some("sess-1".into()),
                reason: "USER_CANCELLED_LOCAL",
            }
        );

        // Timeout path
        let st2 = HandshakeState::start("op-2", "traveler")
            .complete_cloud("sess-2".into(), LoginPreset::Personal, BTreeSet::new(), 1000, 60)
            .unwrap();
        let policy = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        let timed_out = st2.confirm_local(policy, 1061).unwrap();
        assert!(matches!(
            timed_out,
            HandshakeState::RolledBack {
                cloud_session_to_revoke: Some(_),
                reason: "LOCAL_CONFIRM_TIMEOUT",
                ..
            }
        ));

        // Local escalation of cloud permissions rejected
        let st3 = HandshakeState::start("op-3", "traveler")
            .complete_cloud("sess-3".into(), LoginPreset::Personal, BTreeSet::new(), 1000, 120)
            .unwrap();
        let mut forged = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        forged.set_cloud_permission(LoginPermission::CloudPrivacyRead, true).unwrap();
        assert_eq!(
            st3.confirm_local(forged, 1010),
            Err("CLOUD_PERMISSION_ESCALATION_DENIED")
        );
    }
}
