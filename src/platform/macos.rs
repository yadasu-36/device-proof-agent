use std::ffi::{CString, c_char};
use std::ptr;

use device_proof_agent::diagnostics as log;
use device_proof_agent::{HardwareSnapshot, KeyIdentity, KeyProtection, KeyStoreError};
use zeroize::Zeroizing;

pub const KEY_SOURCE: &str = "macos_secure_enclave";
pub const HARDWARE_SOURCE: &str = "IOPlatformExpertDevice";
pub const MAC_SOURCE: &str = "IOKit.IOMACAddress";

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

fn keychain_error(code: &'static str) -> KeyStoreError {
    log::fail("keychain", code);
    KeyStoreError::Unavailable
}

fn load_key(create: bool) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    // The standalone development window has its own signing identity and must
    // not prompt for access to a key owned by a different development binary.
    let service = if crate::deployment::SERVICE_MODE.is_none()
        && std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new("--development-window"))
    {
        "org.deviceproof.agent.dev.window.signing"
    } else {
        "org.deviceproof.agent.signing"
    };
    let entry = crate::transport::credential_for(service, "enclave-v1")
        .map_err(|_| keychain_error("open_failed"))?;
    match entry.get_secret() {
        Ok(wrapped) => Ok(Zeroizing::new(wrapped)),
        Err(keyring::Error::NoEntry) if create => {
            entry
                .set_secret(&new_key()?)
                .map_err(|_| keychain_error("write_failed"))?;
            entry
                .get_secret()
                .map(Zeroizing::new)
                .map_err(|_| keychain_error("reread_failed"))
        }
        Err(keyring::Error::NoEntry) => Err(keychain_error("missing")),
        Err(_) => Err(keychain_error("read_failed")),
    }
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
    #[ignore = "requires a physical Mac with Secure Enclave and a built-in network controller"]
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
    #[ignore = "requires a physical Mac with Secure Enclave and a built-in network controller"]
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
        assert!(!snapshot.mac_addresses.is_empty());
        assert!(
            snapshot
                .mac_addresses
                .iter()
                .all(|record| record.source == MAC_SOURCE)
        );
    }
}
