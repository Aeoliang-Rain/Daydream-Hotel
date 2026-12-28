//! User-password re-encryption of storage keys.
//!
//! Security properties:
//! - Uses RFC 9106 Argon2id (v0x13) with strict minimum cost floor (`m >= 65536 KiB`,
//!   `t >= 3`, `p >= 1`) to resist offline brute-force and KDF downgrade attacks.
//! - Wraps the 32-byte data key with AES-256-GCM bound to AAD containing
//!   `(instanceId, userId, dreamId, resourceId, location, keyVersion, mCostKib, tCost, pCost, saltB64)`.
//! - Passwords and derived KEKs are stored in `Zeroizing` buffers and scrubbed on drop.
//! - Includes `UnlockGuard` anti-bruteforce exponential backoff / lockout tracker.
//! - Password input MUST occur exclusively inside the trusted hotel local backend UI;
//!   cloud functions and backups CANNOT decrypt data protected by a lost password.
use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroizing;

pub const MIN_M_COST_KIB: u32 = 65_536; // 64 MiB
pub const MIN_T_COST: u32 = 3;
pub const MIN_P_COST: u32 = 1;
pub const MAX_M_COST_KIB: u32 = 524_288; // 512 MiB cap against DoS
pub const MAX_T_COST: u32 = 16;
pub const MAX_P_COST: u32 = 8;
const AAD_DOMAIN: &[u8] = b"daydream-password-key-wrap-v1\0";

fn default_scope_location() -> String {
    "cloud".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordWrapScope {
    pub instance_id: String,
    pub user_id: String,
    pub dream_id: String,
    pub resource_id: String,
    #[serde(default = "default_scope_location")]
    pub location: String,
    pub key_version: u32,
}

impl PasswordWrapScope {
    fn validate(&self) -> Result<()> {
        require(
            label(&self.instance_id)
                && label(&self.user_id)
                && label(&self.dream_id)
                && label(&self.resource_id)
                && matches!(self.location.as_str(), "local" | "cloud")
                && self.key_version > 0,
            Error::Invalid,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordWrappedKey {
    pub format: String,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
    pub scope: PasswordWrapScope,
}

fn check_params(m_cost_kib: u32, t_cost: u32, p_cost: u32, enforce_prod_floor: bool) -> Result<Params> {
    require(
        m_cost_kib <= MAX_M_COST_KIB && t_cost <= MAX_T_COST && p_cost <= MAX_P_COST,
        Error::ResourceLimit,
    )?;
    if enforce_prod_floor {
        require(
            (MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost_kib)
                && (MIN_T_COST..=MAX_T_COST).contains(&t_cost)
                && (MIN_P_COST..=MAX_P_COST).contains(&p_cost),
            Error::Untrusted,
        )?;
    } else {
        require(
            (8..=MAX_M_COST_KIB).contains(&m_cost_kib)
                && (1..=MAX_T_COST).contains(&t_cost)
                && (1..=MAX_P_COST).contains(&p_cost),
            Error::Invalid,
        )?;
    }
    Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|_| Error::Invalid)
}

// Reuse the existing maximum allocation as an aggregate budget for this
// process (or Wasm worker). A single supported record remains compatible.
static IN_USE_KIB: AtomicU32 = AtomicU32::new(0);

struct RecoveryReservation<'a> {
    used: &'a AtomicU32,
    kib: u32,
}

impl<'a> RecoveryReservation<'a> {
    fn reserve(used: &'a AtomicU32, kib: u32) -> Result<Self> {
        used.try_update(Ordering::Relaxed, Ordering::Relaxed, |prior| {
            prior.checked_add(kib).filter(|n| *n <= MAX_M_COST_KIB)
        })
        .map_err(|_| Error::ResourceLimit)?;
        Ok(Self { used, kib })
    }
}

impl Drop for RecoveryReservation<'_> {
    fn drop(&mut self) {
        self.used.fetch_sub(self.kib, Ordering::Relaxed);
    }
}

fn derive_kek(password: &[u8], salt: &[u8; 16], params: Params) -> Result<Zeroizing<[u8; 32]>> {
    require(!password.is_empty() && password.len() <= 1024, Error::Invalid)?;
    let _reservation = RecoveryReservation::reserve(&IN_USE_KIB, params.m_cost())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, kek.as_mut())
        .map_err(|err| match err {
            argon2::Error::OutOfMemory => Error::ResourceLimit,
            _ => Error::Invalid,
        })?;
    Ok(kek)
}

fn build_aad(
    scope: &PasswordWrapScope,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: &str,
) -> Result<Vec<u8>> {
    input(
        AAD_DOMAIN,
        &serde_json::json!({
            "instanceId": scope.instance_id,
            "userId": scope.user_id,
            "dreamId": scope.dream_id,
            "resourceId": scope.resource_id,
            "location": scope.location,
            "keyVersion": scope.key_version,
            "mCostKib": m_cost_kib,
            "tCost": t_cost,
            "pCost": p_cost,
            "saltB64": salt_b64,
        }),
    )
}

/// Wraps a 32-byte storage key with a user password using production Argon2id parameters.
pub fn wrap_key_with_password(
    password: &[u8],
    data_key: &[u8; 32],
    scope: PasswordWrapScope,
) -> Result<PasswordWrappedKey> {
    wrap_key_with_params(password, data_key, scope, MIN_M_COST_KIB, MIN_T_COST, MIN_P_COST, true)
}

fn wrap_key_with_params(
    password: &[u8],
    data_key: &[u8; 32],
    scope: PasswordWrapScope,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    enforce_prod_floor: bool,
) -> Result<PasswordWrappedKey> {
    scope.validate()?;
    let params = check_params(m_cost_kib, t_cost, p_cost, enforce_prod_floor)?;
    let salt = random::<16>()?;
    let nonce_bytes = random::<12>()?;
    let kek = derive_kek(password, &salt, params)?;
    let salt_b64 = encode(*salt);
    let aad = build_aad(&scope, m_cost_kib, t_cost, p_cost, &salt_b64)?;
    let cipher = Aes256Gcm::new_from_slice(kek.as_ref()).map_err(|_| Error::Invalid)?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(*nonce_bytes),
            Payload {
                msg: data_key,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Invalid)?;
    Ok(PasswordWrappedKey {
        format: "daydream.pwdwrap/1".into(),
        kdf: "argon2id-v19".into(),
        m_cost_kib,
        t_cost,
        p_cost,
        salt_b64,
        nonce_b64: encode(*nonce_bytes),
        wrapped_key_b64: encode(&ciphertext),
        scope,
    })
}

/// Unwraps a 32-byte storage key using the user's password and verifies scope + KDF floor.
pub fn unwrap_key_with_password(
    password: &[u8],
    wrapped: &PasswordWrappedKey,
    expected_scope: &PasswordWrapScope,
) -> Result<Zeroizing<[u8; 32]>> {
    unwrap_key_internal(password, wrapped, expected_scope, true)
}

fn unwrap_key_internal(
    password: &[u8],
    wrapped: &PasswordWrappedKey,
    expected_scope: &PasswordWrapScope,
    enforce_prod_floor: bool,
) -> Result<Zeroizing<[u8; 32]>> {
    expected_scope.validate()?;
    require(
        wrapped.format == "daydream.pwdwrap/1"
            && wrapped.kdf == "argon2id-v19"
            && &wrapped.scope == expected_scope,
        Error::Untrusted,
    )?;
    let params = check_params(
        wrapped.m_cost_kib,
        wrapped.t_cost,
        wrapped.p_cost,
        enforce_prod_floor,
    )?;
    let salt = decode::<16>(&wrapped.salt_b64)?;
    let nonce_bytes = decode::<12>(&wrapped.nonce_b64)?;
    // The wrapped key has a fixed 32-byte body and a 16-byte tag.
    let ciphertext = decode::<48>(&wrapped.wrapped_key_b64)?;
    let kek = derive_kek(password, &salt, params)?;
    let aad = build_aad(
        expected_scope,
        wrapped.m_cost_kib,
        wrapped.t_cost,
        wrapped.p_cost,
        &wrapped.salt_b64,
    )?;
    let cipher = Aes256Gcm::new_from_slice(kek.as_ref()).map_err(|_| Error::Invalid)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Integrity)?,
    );
    require(plain.len() == 32, Error::Integrity)?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Anti-bruteforce backoff and lockout tracker enforced by the hotel local backend
/// before invoking `unwrap_key_with_password`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlockGuard {
    pub consecutive_failures: u32,
    pub locked_until_unix: u64,
}

impl UnlockGuard {
    pub fn check_allowed(&self, now_unix: u64) -> Result<()> {
        require(now_unix >= self.locked_until_unix, Error::Expired)
    }

    pub fn record_failure(&mut self, now_unix: u64) -> u64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay_secs = match self.consecutive_failures {
            0..=2 => 0,
            3 => 5,
            4 => 15,
            5 => 60,
            6..=9 => 300,
            _ => 900,
        };
        self.locked_until_unix = now_unix.saturating_add(delay_secs);
        delay_secs
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.locked_until_unix = 0;
    }
}

const PAYLOAD_AAD_DOMAIN: &[u8] = b"daydream-pwstorage-v1\0";
const MAX_PASSWORD_PAYLOAD_BYTES: usize = 1_048_576;

/// Complete password-protected storage envelope (`V44`):
/// random 256-bit data key wrapped with Argon2id + AES-256-GCM (`wrapped_key`),
/// paired with the payload encrypted under that data key and bound to `scope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordSealedPayload {
    pub format: String,
    pub wrapped_key: PasswordWrappedKey,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn seal_payload_with_password(
    password: &[u8],
    scope: PasswordWrapScope,
    plaintext: &[u8],
) -> Result<PasswordSealedPayload> {
    require(plaintext.len() <= MAX_PASSWORD_PAYLOAD_BYTES, Error::Invalid)?;
    let data_key = random::<32>()?;
    let wrapped_key = wrap_key_with_password(password, &data_key, scope.clone())?;
    let nonce_bytes = random::<12>()?;
    let aad = input(PAYLOAD_AAD_DOMAIN, &scope)?;
    let cipher = Aes256Gcm::new_from_slice(data_key.as_ref()).map_err(|_| Error::Invalid)?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(*nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Invalid)?;
    Ok(PasswordSealedPayload {
        format: "daydream.pwstorage/1".into(),
        wrapped_key,
        nonce_b64: encode(*nonce_bytes),
        ciphertext_b64: encode(&ciphertext),
    })
}

pub fn open_payload_with_password(
    password: &[u8],
    sealed: &PasswordSealedPayload,
    expected_scope: &PasswordWrapScope,
) -> Result<Zeroizing<Vec<u8>>> {
    require(sealed.format == "daydream.pwstorage/1", Error::Untrusted)?;
    // Validate the outer frame before requesting any password work.
    let nonce_bytes = decode::<12>(&sealed.nonce_b64)?;
    let ciphertext = bounded(&sealed.ciphertext_b64, MAX_PASSWORD_PAYLOAD_BYTES + 16)?;
    require(ciphertext.len() >= 16, Error::Invalid)?;
    let data_key = unwrap_key_with_password(password, &sealed.wrapped_key, expected_scope)?;
    let aad = input(PAYLOAD_AAD_DOMAIN, expected_scope)?;
    let cipher = Aes256Gcm::new_from_slice(data_key.as_ref()).map_err(|_| Error::Invalid)?;
    let plain = cipher
        .decrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Integrity)?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scope() -> PasswordWrapScope {
        PasswordWrapScope {
            instance_id: "inst-1".into(),
            user_id: "user-1".into(),
            dream_id: "dream-1".into(),
            resource_id: "diary".into(),
            location: "local".into(),
            key_version: 1,
        }
    }

    #[test]
    fn prod_argon2id_wrap_unwrap_and_tamper_checks() {
        let key = [0x42u8; 32];
        let scope = sample_scope();
        let wrapped = wrap_key_with_password(b"correct-horse-battery", &key, scope.clone()).unwrap();
        let recovered =
            unwrap_key_with_password(b"correct-horse-battery", &wrapped, &scope).unwrap();
        assert_eq!(*recovered, key);

        // Wrong password fails integrity
        assert_eq!(
            unwrap_key_with_password(b"wrong-password", &wrapped, &scope).unwrap_err(),
            Error::Integrity
        );

        // Wrong resource scope fails Untrusted
        let mut other_scope = scope.clone();
        other_scope.resource_id = "health".into();
        assert_eq!(
            unwrap_key_with_password(b"correct-horse-battery", &wrapped, &other_scope).unwrap_err(),
            Error::Untrusted
        );

        // Cross-location unwrap (local envelope claimed as cloud) fails Untrusted
        let mut cloud_scope = scope.clone();
        cloud_scope.location = "cloud".into();
        assert_eq!(
            unwrap_key_with_password(b"correct-horse-battery", &wrapped, &cloud_scope).unwrap_err(),
            Error::Untrusted
        );

        // Mutating wrapped.scope.location to match cloud_scope fails AAD Integrity
        let mut relocated = wrapped.clone();
        relocated.scope.location = "cloud".into();
        assert_eq!(
            unwrap_key_with_password(b"correct-horse-battery", &relocated, &cloud_scope)
                .unwrap_err(),
            Error::Integrity
        );

        // Invalid location rejected
        let mut bad_loc = scope.clone();
        bad_loc.location = "offline".into();
        assert_eq!(
            wrap_key_with_password(b"correct-horse-battery", &key, bad_loc).unwrap_err(),
            Error::Invalid
        );

        // Legacy JSON omitting `location` defaults conservatively to `"cloud"`
        let legacy: PasswordWrapScope = serde_json::from_str(
            r#"{"instanceId":"inst-1","userId":"user-1","dreamId":"dream-1","resourceId":"diary","keyVersion":1}"#,
        )
        .unwrap();
        assert_eq!(legacy.location, "cloud");

        // Downgraded weak KDF params rejected on production unwrap
        let weak = wrap_key_with_params(b"pw", &key, scope.clone(), 1024, 1, 1, false).unwrap();
        assert_eq!(
            unwrap_key_with_password(b"pw", &weak, &scope).unwrap_err(),
            Error::Untrusted
        );
    }

    #[test]
    fn resource_budget_is_checked_and_released_without_allocating_a_large_fixture() {
        let used = AtomicU32::default();
        let one = RecoveryReservation::reserve(&used, MIN_M_COST_KIB).unwrap();
        assert!(matches!(
            RecoveryReservation::reserve(&used, MAX_M_COST_KIB),
            Err(Error::ResourceLimit)
        ));
        assert_eq!(used.load(Ordering::Relaxed), MIN_M_COST_KIB);
        drop(one);
        drop(RecoveryReservation::reserve(&used, MAX_M_COST_KIB).unwrap());
        assert_eq!(used.load(Ordering::Relaxed), 0);
        let scope = sample_scope();
        let wrapped = PasswordWrappedKey {
            format: "daydream.pwdwrap/1".into(),
            kdf: "argon2id-v19".into(),
            m_cost_kib: MAX_M_COST_KIB + 1,
            t_cost: MIN_T_COST,
            p_cost: MIN_P_COST,
            salt_b64: encode([1; 16]),
            nonce_b64: encode([2; 12]),
            wrapped_key_b64: encode([3; 48]),
            scope: scope.clone(),
        };
        let mut sealed = PasswordSealedPayload {
            format: "daydream.pwstorage/1".into(),
            wrapped_key: wrapped,
            nonce_b64: encode([4; 12]),
            ciphertext_b64: encode([0; 16]),
        };
        assert_eq!(
            open_payload_with_password(b"fixture", &sealed, &scope).unwrap_err(),
            Error::ResourceLimit
        );
        // Invalid outer data fails before the inner work budget is touched.
        sealed.ciphertext_b64 = encode([1; 15]);
        assert_eq!(
            open_payload_with_password(b"fixture", &sealed, &scope).unwrap_err(),
            Error::Invalid
        );
        sealed.ciphertext_b64 = "A".repeat((MAX_PASSWORD_PAYLOAD_BYTES + 16).div_ceil(3) * 4 + 4);
        assert_eq!(
            open_payload_with_password(b"fixture", &sealed, &scope).unwrap_err(),
            Error::Invalid
        );
        sealed.wrapped_key.m_cost_kib = MIN_M_COST_KIB;
        sealed.wrapped_key.wrapped_key_b64 = encode([9; 47]);
        assert_eq!(
            unwrap_key_with_password(b"fixture", &sealed.wrapped_key, &scope).unwrap_err(),
            Error::Invalid
        );
    }

    #[test]
    fn unlock_guard_enforces_exponential_backoff_and_resets_on_success() {
        let mut g = UnlockGuard::default();
        assert!(g.check_allowed(1000).is_ok());
        assert_eq!(g.record_failure(1000), 0);
        assert_eq!(g.record_failure(1001), 0);
        assert_eq!(g.record_failure(1002), 5);
        assert_eq!(g.check_allowed(1006).unwrap_err(), Error::Expired);
        assert!(g.check_allowed(1007).is_ok());
        for _ in 0..7 {
            g.record_failure(2000);
        }
        assert_eq!(g.locked_until_unix, 2900);
        g.record_success();
        assert_eq!(g.consecutive_failures, 0);
        assert!(g.check_allowed(2001).is_ok());
    }

    #[test]
    fn seal_and_open_payload_roundtrip_and_tamper_checks() {
        let scope = sample_scope();
        let sealed = seal_payload_with_password(
            b"strong-passphrase-44",
            scope.clone(),
            br#"{"note":"v44-secret-entry"}"#,
        )
        .unwrap();
        assert_eq!(sealed.format, "daydream.pwstorage/1");
        assert!(!sealed.ciphertext_b64.contains("v44-secret-entry"));
        let plain =
            open_payload_with_password(b"strong-passphrase-44", &sealed, &scope).unwrap();
        assert_eq!(&*plain, br#"{"note":"v44-secret-entry"}"#);
        assert_eq!(
            open_payload_with_password(b"wrong-pass", &sealed, &scope).unwrap_err(),
            Error::Integrity
        );
        let mut tampered = sealed.clone();
        tampered.ciphertext_b64 = encode(b"corrupted-ciphertext-bytes");
        assert_eq!(
            open_payload_with_password(b"strong-passphrase-44", &tampered, &scope).unwrap_err(),
            Error::Integrity
        );
    }
}
