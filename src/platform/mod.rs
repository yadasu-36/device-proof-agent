use std::sync::atomic::{AtomicBool, Ordering};

use device_proof_agent::diagnostics as log;
use device_proof_agent::{
    ChallengeAction, ChallengeClaims, DeviceKeyStore, HardwareSnapshot, KeyIdentity, KeyProtection,
    KeyStoreError,
};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::EncodePublicKey;

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod native;
#[cfg(windows)]
#[path = "windows.rs"]
mod native;
#[cfg(any(windows, test))]
mod smbios;
#[cfg(target_os = "macos")]
pub use native::{
    DEVICE_KEY_ACCOUNT, DEVICE_KEY_SERVICE, KEY_SOURCE, device_key_self_check,
    disable_keychain_prompts,
};
pub use native::{HARDWARE_SOURCE, MAC_SOURCE};

pub fn key_source() -> &'static str {
    #[cfg(windows)]
    let source = match native::key_protection() {
        Ok(protection) => protection.as_str(),
        Err(_) => return "unavailable",
    };
    #[cfg(target_os = "macos")]
    let source = native::KEY_SOURCE;
    log::ok("key.provider", source);
    source
}

pub struct PlatformStore;
static READY: AtomicBool = AtomicBool::new(false);

pub fn signing_ready() -> bool {
    READY.load(Ordering::Relaxed)
}

pub fn record_proof_result(success: bool) {
    READY.store(success, Ordering::Relaxed);
}

fn identity_from_point(
    point: &[u8],
    protection: KeyProtection,
) -> Result<KeyIdentity, KeyStoreError> {
    let key = VerifyingKey::from_sec1_bytes(point).map_err(|_| KeyStoreError::Unavailable)?;
    let public = key
        .to_public_key_der()
        .map_err(|_| KeyStoreError::Unavailable)?;
    Ok(KeyIdentity {
        public_key_spki: public.as_bytes().to_vec(),
        protection,
    })
}

impl DeviceKeyStore for PlatformStore {
    fn confirm_user_action(&self, claims: &ChallengeClaims) -> Result<(), KeyStoreError> {
        if !claims.action.requires_confirmation() {
            return Ok(());
        }
        let remaining = claims.expires_at.saturating_sub(crate::unix_time()).min(90);
        if remaining == 0 {
            return Err(KeyStoreError::UserDenied);
        }
        let message = format!(
            "是否恢复此账号在当前电脑上的设备授权？\n站点：{}\n账号：{}\n恢复成功后原密钥将失效。若非本人操作，请取消。",
            claims.origin, claims.account_display
        );
        native::confirm(&message, remaining as u32)
    }

    fn identity(&self, _action: &ChallengeAction) -> Result<KeyIdentity, KeyStoreError> {
        native::identity(true)
    }

    fn hardware_snapshot(&self) -> Result<HardwareSnapshot, KeyStoreError> {
        native::hardware()
    }

    fn sign_device_proof(&self, message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        native::sign(message)
    }
}
