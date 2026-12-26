use std::ffi::{CString, c_char};
use std::fmt;
use std::ptr;

use device_proof_agent::diagnostics as log;
use device_proof_agent::{HardwareSnapshot, KeyIdentity, KeyProtection, KeyStoreError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const KEY_SOURCE: &str = "macos_secure_enclave";
pub const HARDWARE_SOURCE: &str = "IOPlatformExpertDevice";
pub const MAC_SOURCE: &str = "IOKit.IOMACAddress";
pub const DEVICE_KEY_SERVICE: &str = "org.deviceproof.agent.signing";
pub const DEVICE_KEY_ACCOUNT: &str = "enclave-v1";
pub const DEVICE_KEY_SELF_CHECK_MESSAGE: &[u8] = b"DPA-DEVICE-KEY-CHECK-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKeySelfCheckError {
    Missing,
    AccessDenied,
    AuthorizationIncomplete,
    Corrupt,
    SystemUnavailable,
    SignatureFailed,
}

impl DeviceKeySelfCheckError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::AccessDenied => "access_denied",
            Self::AuthorizationIncomplete => "authorization_incomplete",
            Self::Corrupt => "corrupt",
            Self::SystemUnavailable => "system_unavailable",
            Self::SignatureFailed => "signature_failed",
        }
    }
}

impl fmt::Display for DeviceKeySelfCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for DeviceKeySelfCheckError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeySelfCheck {
    pub public_key_spki: Vec<u8>,
    pub public_key_sha256: String,
    pub wrapped_key_sha256: String,
    pub signature: Vec<u8>,
}

unsafe extern "C" {
    fn dpa_create_key(output: *mut u8, capacity: usize) -> usize;
    fn dpa_use_key(
        wrapped: *const u8,
        count: usize,
        message: *const u8,
        message_length: usize,
        output: *mut u8,
        capacity: usize,
    ) -> usize;
    fn dpa_use_key_diagnostic(
        wrapped: *const u8,
        count: usize,
        message: *const u8,
        message_length: usize,
        output: *mut u8,
        capacity: usize,
    ) -> isize;
    fn dpa_snapshot(output: *mut u8, capacity: usize) -> usize;
    fn dpa_confirm(text: *const c_char, seconds: u32) -> i32;
}

fn new_key() -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let mut wrapped = Zeroizing::new(vec![0; 4096]);
    let size = unsafe { dpa_create_key(wrapped.as_mut_ptr(), wrapped.len()) };
    if size == 0 || size > wrapped.len() {
        log::fail("secure_enclave", "create_failed");
        return Err(KeyStoreError::Unavailable);
    }
    wrapped.truncate(size);
    Ok(wrapped)
}

fn key_store_error(code: &'static str) -> KeyStoreError {
    log::fail("keychain", code);
    KeyStoreError::Unavailable
}

fn signing_service() -> &'static str {
    // The standalone development window has its own signing identity and must
    // not prompt for access to a key owned by a different development binary.
    if crate::deployment::SERVICE_MODE.is_none()
        && std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new("--development-window"))
    {
        "org.deviceproof.agent.dev.window.signing"
    } else {
        DEVICE_KEY_SERVICE
    }
}

fn load_key(create: bool) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let entry = crate::transport::credential_for(signing_service(), "enclave-v1")
        .map_err(|_| key_store_error("open_failed"))?;
    match entry.get_secret() {
        Ok(wrapped) => Ok(Zeroizing::new(wrapped)),
        Err(keyring::Error::NoEntry) if create => {
            entry
                .set_secret(&new_key()?)
                .map_err(|_| key_store_error("write_failed"))?;
            entry
                .get_secret()
                .map(Zeroizing::new)
                .map_err(|_| key_store_error("reread_failed"))
        }
        Err(keyring::Error::NoEntry) => Err(key_store_error("missing")),
        Err(_) => Err(key_store_error("read_failed")),
    }
}

fn classify_keychain_error(error: keyring::Error) -> DeviceKeySelfCheckError {
    match error {
        keyring::Error::NoEntry => DeviceKeySelfCheckError::Missing,
        keyring::Error::NoStorageAccess(_) => DeviceKeySelfCheckError::SystemUnavailable,
        keyring::Error::BadEncoding(_)
        | keyring::Error::TooLong(_, _)
        | keyring::Error::Invalid(_, _)
        | keyring::Error::Ambiguous(_) => DeviceKeySelfCheckError::Corrupt,
        keyring::Error::PlatformFailure(error) => {
            let message = error.to_string().to_ascii_lowercase();
            if message.contains("interaction is not allowed")
                || message.contains("user interaction")
                || message.contains("authorization")
            {
                DeviceKeySelfCheckError::AuthorizationIncomplete
            } else if message.contains("denied")
                || message.contains("authentication")
                || message.contains("permission")
            {
                DeviceKeySelfCheckError::AccessDenied
            } else {
                DeviceKeySelfCheckError::SystemUnavailable
            }
        }
        _ => DeviceKeySelfCheckError::SystemUnavailable,
    }
}

pub fn disable_keychain_prompts() -> bool {
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> i32;
    }
    // Process-local setting for the separate background access probe only.
    unsafe { SecKeychainSetUserInteractionAllowed(0) == 0 }
}

fn load_existing_key_for_check() -> Result<Zeroizing<Vec<u8>>, DeviceKeySelfCheckError> {
    let entry = keyring::Entry::new_with_target("System", DEVICE_KEY_SERVICE, DEVICE_KEY_ACCOUNT)
        .map_err(|_| DeviceKeySelfCheckError::SystemUnavailable)?;
    entry
        .get_secret()
        .map(Zeroizing::new)
        .map_err(classify_keychain_error)
}

fn use_key_for_check(
    wrapped: &[u8],
    message: Option<&[u8]>,
) -> Result<Vec<u8>, DeviceKeySelfCheckError> {
    let mut output = [0; 80];
    let (data, length) = message.map_or((ptr::null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
    let result = unsafe {
        dpa_use_key_diagnostic(
            wrapped.as_ptr(),
            wrapped.len(),
            data,
            length,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    if result < 0 {
        return Err(match result {
            -2 | -25293 => DeviceKeySelfCheckError::AccessDenied,
            -128 | -25308 => DeviceKeySelfCheckError::AuthorizationIncomplete,
            -3 | -4 if message.is_some() => DeviceKeySelfCheckError::SignatureFailed,
            -3 | -4 => DeviceKeySelfCheckError::Corrupt,
            _ => DeviceKeySelfCheckError::SystemUnavailable,
        });
    }
    let size = usize::try_from(result).map_err(|_| DeviceKeySelfCheckError::SystemUnavailable)?;
    output
        .get(..size)
        .filter(|bytes| !bytes.is_empty())
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            log::fail(
                "secure_enclave",
                if message.is_some() {
                    "self_check_sign_failed"
                } else {
                    "self_check_open_failed"
                },
            );
            if message.is_some() {
                DeviceKeySelfCheckError::SignatureFailed
            } else {
                DeviceKeySelfCheckError::Corrupt
            }
        })
}

pub fn device_key_self_check() -> Result<DeviceKeySelfCheck, DeviceKeySelfCheckError> {
    let wrapped = load_existing_key_for_check()?;
    let point = use_key_for_check(&wrapped, None)?;
    let identity = super::identity_from_point(&point, KeyProtection::MacosSecureEnclave)
        .map_err(|_| DeviceKeySelfCheckError::Corrupt)?;
    let signature = use_key_for_check(&wrapped, Some(DEVICE_KEY_SELF_CHECK_MESSAGE))?;
    crate::installation::verify_device_key_signature(
        &identity.public_key_spki,
        DEVICE_KEY_SELF_CHECK_MESSAGE,
        &signature,
    )
    .map_err(|_| DeviceKeySelfCheckError::SignatureFailed)?;
    if crate::installation::verify_device_key_signature(
        &identity.public_key_spki,
        b"DPA-DEVICE-KEY-CHECK-V1-modified",
        &signature,
    )
    .is_ok()
    {
        log::fail("secure_enclave", "self_check_accepts_modified_message");
        return Err(DeviceKeySelfCheckError::SignatureFailed);
    }
    Ok(DeviceKeySelfCheck {
        public_key_sha256: format!("{:x}", Sha256::digest(&identity.public_key_spki)),
        wrapped_key_sha256: format!("{:x}", Sha256::digest(&wrapped)),
        public_key_spki: identity.public_key_spki,
        signature,
    })
}

fn use_key(wrapped: &[u8], message: Option<&[u8]>) -> Result<Vec<u8>, KeyStoreError> {
    let mut output = [0; 80];
    let (data, length) = message.map_or((ptr::null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
    let size = unsafe {
        dpa_use_key(
            wrapped.as_ptr(),
            wrapped.len(),
            data,
            length,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    output
        .get(..size)
        .filter(|bytes| !bytes.is_empty())
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            log::fail(
                "secure_enclave",
                if message.is_some() {
                    "sign_failed"
                } else {
                    "open_failed"
                },
            );
            KeyStoreError::Unavailable
        })
}

pub fn identity(create: bool) -> Result<KeyIdentity, KeyStoreError> {
    let point = use_key(&load_key(create)?, None)?;
    super::identity_from_point(&point, KeyProtection::MacosSecureEnclave)
}

pub fn sign(message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    use_key(&load_key(false)?, Some(message))
}

pub fn hardware() -> Result<HardwareSnapshot, KeyStoreError> {
    let mut bytes = Zeroizing::new(vec![0; 32 * 1024]);
    let size = unsafe { dpa_snapshot(bytes.as_mut_ptr(), bytes.len()) };
    if size == 0 || size > bytes.len() {
        log::fail("iokit", "snapshot_failed");
        return Err(KeyStoreError::Unavailable);
    }
    serde_json::from_slice(&bytes[..size]).map_err(|_| {
        log::fail("iokit", "invalid_snapshot");
        KeyStoreError::Unavailable
    })
}

pub fn confirm(message: &str, seconds: u32) -> Result<(), KeyStoreError> {
    let text = CString::new(message).map_err(|_| KeyStoreError::ConsentUiUnavailable)?;
    match unsafe { dpa_confirm(text.as_ptr(), seconds) } {
        1 => Ok(()),
        0 => Err(KeyStoreError::UserDenied),
        _ => Err(KeyStoreError::ConsentUiUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use device_proof_agent::envelope::{SealedProof, recipient_hash};
    use device_proof_agent::{
        ChallengeAction, ChallengeClaims, DeviceAgent, DeviceKeyStore, LoginMode, SignedChallenge,
    };
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    use p256::ecdsa::{SigningKey, signature::Signer};
    use p256::elliptic_curve::rand_core::{OsRng, RngCore};

    struct TemporaryEnclave(Zeroizing<Vec<u8>>);

    impl DeviceKeyStore for TemporaryEnclave {
        fn identity(&self, _: &ChallengeAction) -> Result<KeyIdentity, KeyStoreError> {
            super::super::identity_from_point(
                &use_key(&self.0, None)?,
                KeyProtection::MacosSecureEnclave,
            )
        }

        fn hardware_snapshot(&self) -> Result<HardwareSnapshot, KeyStoreError> {
            hardware()
        }

        fn sign_device_proof(&self, message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
            use_key(&self.0, Some(message))
        }
    }

    #[test]
    #[ignore = "requires a physical Mac with Secure Enclave"]
    fn enclave_reopens_for_both_login_modes_and_seals_real_hardware() {
        let signing = SigningKey::random(&mut OsRng);
        let recipient = p256::SecretKey::random(&mut OsRng);
        let public = recipient.public_key().into();
        let origin = "https://login.example.test";
        let wrapped = new_key().unwrap();
        let trusted = VerifyingKey::from_sec1_bytes(&use_key(&wrapped, None).unwrap()).unwrap();
        let agent = DeviceAgent::new(
            [origin.to_owned()],
            *signing.verifying_key(),
            TemporaryEnclave(wrapped),
        )
        .unwrap();
        for (login_mode, action) in [
            (LoginMode::Password, ChallengeAction::FirstBind),
            (LoginMode::LinkQr, ChallengeAction::Login),
            (LoginMode::LinkQr, ChallengeAction::FirstBind),
            (LoginMode::Password, ChallengeAction::Login),
        ] {
            let mut nonce = [0; 32];
            OsRng.fill_bytes(&mut nonce);
            let now = crate::unix_time();
            let claims = ChallengeClaims {
                protocol_version: 1,
                challenge_id: URL_SAFE_NO_PAD.encode(&nonce[..16]),
                transaction_id: URL_SAFE_NO_PAD.encode(&nonce[16..]),
                account_binding_hash: "a".repeat(64),
                proof_key_hash: recipient_hash(&public).unwrap(),
                account_display: "00001234".into(),
                login_mode,
                action,
                nonce: URL_SAFE_NO_PAD.encode(nonce),
                origin: origin.into(),
                issued_at: now,
                expires_at: now + 90,
            };
            let signature: Signature = signing.sign(&claims.canonical_bytes());
            let challenge = SignedChallenge {
                claims,
                server_signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            };
            let proof = agent.prove(origin, &challenge, crate::unix_time).unwrap();
            let sealed = SealedProof::encrypt(&proof, &public).unwrap();
            let wire = serde_json::to_vec(&sealed).unwrap();
            let response: SealedProof = serde_json::from_slice(&wire).unwrap();
            let received = response
                .open_and_verify(&recipient, &challenge.claims, &trusted, crate::unix_time())
                .unwrap();
            assert!(received == proof);
        }
    }

    #[test]
    #[ignore = "requires a physical Mac with Secure Enclave"]
    fn enclave_reopens_signs_and_collects_physical_hardware() {
        let wrapped = new_key().expect("create Secure Enclave key");
        let point = use_key(&wrapped, None).expect("reopen Secure Enclave key");
        let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let message = b"DPA-LOCAL-HARDWARE-CHECK";
        let signature = use_key(&wrapped, Some(message)).expect("sign with Secure Enclave");
        let signature = Signature::from_der(&signature).unwrap();
        key.verify(message, &signature).unwrap();
        assert!(key.verify(b"modified", &signature).is_err());
        let snapshot = hardware().unwrap();
        assert!(snapshot.platform_uuid.is_some());
        assert!(snapshot.serial_number.is_some());
        assert!(
            snapshot
                .mac_addresses
                .iter()
                .all(|record| record.source == MAC_SOURCE)
        );
    }
}
