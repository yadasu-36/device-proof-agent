use std::ffi::{CString, c_char};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use device_proof_agent::diagnostics as log;
use device_proof_agent::{HardwareSnapshot, KeyIdentity, KeyProtection, KeyStoreError};
use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
use zeroize::Zeroizing;

pub const KEY_SOURCE: &str = "macos_secure_enclave";
pub const HARDWARE_SOURCE: &str = "IOPlatformExpertDevice";
pub const MAC_SOURCE: &str = "IOKit.IOMACAddress";
const DEVICE_SERVICE: &str = "org.deviceproof.agent.signing";
const DEVICE_ACCOUNT: &str = "enclave-v1";
const INSTALLED_AGENT: &str =
    "/Library/Application Support/Device Proof Agent/bin/device-proof-agent";
static INSTALL_KEY_VERIFIED: AtomicBool = AtomicBool::new(false);

pub fn install_key_verified() -> bool {
    INSTALL_KEY_VERIFIED.load(Ordering::Relaxed)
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
        status: *mut i32,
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
        DEVICE_SERVICE
    };
    let executable = std::env::current_exe().map_err(|_| keychain_error("executable_unknown"))?;
    let domain = if executable == Path::new(INSTALLED_AGENT) {
        SecPreferencesDomain::System
    } else {
        SecPreferencesDomain::User
    };
    let keychain =
        SecKeychain::default_for_domain(domain).map_err(|_| keychain_error("open_failed"))?;
    match keychain.find_generic_password(service, DEVICE_ACCOUNT) {
        Ok((wrapped, _)) => Ok(Zeroizing::new(wrapped.to_vec())),
        Err(error) if error.code() == -25300 && create && !install_key_verified() => {
            // Add only. If a concurrent request inserted the identity, never
            // overwrite it with a second key.
            keychain
                .add_generic_password(service, DEVICE_ACCOUNT, &new_key()?)
                .map_err(|_| keychain_error("write_failed"))?;
            keychain
                .find_generic_password(service, DEVICE_ACCOUNT)
                .map(|(wrapped, _)| Zeroizing::new(wrapped.to_vec()))
                .map_err(|_| keychain_error("reread_failed"))
        }
        Err(error) if error.code() == -25300 => Err(keychain_error("missing")),
        Err(_) => Err(keychain_error("read_failed")),
    }
}

fn use_key(wrapped: &[u8], message: Option<&[u8]>) -> Result<Vec<u8>, KeyStoreError> {
    let mut output = [0; 80];
    let mut status = 0;
    let (data, length) = message.map_or((ptr::null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
    let size = unsafe {
        dpa_use_key(
            wrapped.as_ptr(),
            wrapped.len(),
            data,
            length,
            output.as_mut_ptr(),
            output.len(),
            &mut status,
        )
    };
    output
        .get(..size)
        .filter(|bytes| !bytes.is_empty())
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            log::system_error(
                "secure_enclave",
                if message.is_some() {
                    "sign_failed"
                } else {
                    "open_failed"
                },
                status,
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

#[derive(Debug, PartialEq, Eq)]
enum DeviceCheckError {
    AccessDenied,
    AuthorizationFailed,
    Read,
    Open,
    Signature,
    Verification,
}

fn classify_key_read(code: i32) -> DeviceCheckError {
    // errSecInteractionNotAllowed, errSecInteractionRequired and the legacy
    // CSSMERR_CSP_NO_USER_INTERACTION. Never infer an ACL issue from a SEP error.
    match code {
        -25308 | -25315 | -2147415840 => DeviceCheckError::AccessDenied,
        // errSecAuthFailed and CSSMERR_CSP_OPERATION_AUTH_DENIED are ambiguous.
        // Only a separately confirmed empty application list can be repaired.
        -25293 | -2147416032 => DeviceCheckError::AuthorizationFailed,
        _ => DeviceCheckError::Read,
    }
}

fn device_key_self_check() -> Result<(), DeviceCheckError> {
    // Use the same System domain as the installed agent even when diagnosing
    // from a package. Never search the login keychain or create an identity.
    let keychain = SecKeychain::default_for_domain(SecPreferencesDomain::System).map_err(|e| {
        log::system_error("keychain", "open_failed", e.code());
        eprintln!("System Keychain open failed (OSStatus {}).", e.code());
        DeviceCheckError::Read
    })?;
    let (wrapped, _item) = keychain
        .find_generic_password(DEVICE_SERVICE, DEVICE_ACCOUNT)
        .map_err(|e| {
            log::system_error("keychain", "read_failed", e.code());
            eprintln!("Existing device key read failed (OSStatus {}).", e.code());
            classify_key_read(e.code())
        })?;
    verify_wrapped_key(&wrapped)
}

fn verify_wrapped_key(wrapped: &[u8]) -> Result<(), DeviceCheckError> {
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    use rand_core::{OsRng, TryRngCore};

    let point = use_key(wrapped, None).map_err(|_| DeviceCheckError::Open)?;
    let key = VerifyingKey::from_sec1_bytes(&point).map_err(|_| DeviceCheckError::Open)?;
    // The challenge is generated locally. Callers cannot supply data to sign
    // and neither the signature nor the device identifier leaves this process.
    let mut nonce = [0; 32];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| DeviceCheckError::Verification)?;
    let message = [b"DPA-DEVICE-KEY-CHECK-V1\0".as_slice(), &nonce].concat();
    let encoded = use_key(wrapped, Some(&message)).map_err(|_| DeviceCheckError::Signature)?;
    let signature = Signature::from_der(&encoded).map_err(|_| DeviceCheckError::Verification)?;
    key.verify(&message, &signature)
        .map_err(|_| DeviceCheckError::Verification)
}

fn disable_interaction() -> Result<(), KeyStoreError> {
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> i32;
        fn SecKeychainGetUserInteractionAllowed(allowed: *mut u8) -> i32;
    }
    let mut allowed = 1;
    if unsafe { SecKeychainSetUserInteractionAllowed(0) } != 0
        || unsafe { SecKeychainGetUserInteractionAllowed(&mut allowed) } != 0
        || allowed != 0
    {
        return Err(keychain_error("interaction_control_failed"));
    }
    Ok(())
}

// Independent, read-only diagnostic in the calling security session. It cannot
// acknowledge an installation or request a migration on behalf of launchd.
pub fn check_existing_device_key() -> Result<(), ()> {
    disable_interaction().map_err(|_| eprintln!("Could not disable Keychain interaction."))?;
    device_key_self_check().map_err(|error| {
        eprintln!("Existing System device key check failed at {error:?}.");
    })?;
    println!(
        "Existing System device key verified (Secure Enclave P-256, fresh challenge, local process)."
    );
    Ok(())
}

// Only the installed service calls this, before opening any listeners. A
// PackageKit child may have a different security session from the LaunchDaemon.
pub fn prepare_service() -> Result<(), KeyStoreError> {
    let home = Path::new("/Library/Application Support/Device Proof Agent");
    let executable = std::env::current_exe().map_err(|_| keychain_error("executable_unknown"))?;
    if executable != Path::new(INSTALLED_AGENT) {
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err(keychain_error("service_requires_root"));
    }
    disable_interaction()?;
    let verified = check_installation_at(&home.join("previous"), device_key_self_check)?;
    INSTALL_KEY_VERIFIED.store(verified, Ordering::Relaxed);
    Ok(())
}

fn check_installation_at(
    directory: &Path,
    mut check: impl FnMut() -> Result<(), DeviceCheckError>,
) -> Result<bool, KeyStoreError> {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;

    let marker = directory.join("device-key-state");
    let metadata = match fs::symlink_metadata(directory) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        result => result.map_err(|_| keychain_error("state_unreadable"))?,
    };
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
        return Err(keychain_error("unsafe_state_directory"));
    }
    let metadata = match fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        result => result.map_err(|_| keychain_error("state_unreadable"))?,
    };
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 8
    {
        return Err(keychain_error("unsafe_state_file"));
    }
    match fs::read(marker).as_deref() {
        Ok(b"absent\n") => return Ok(false),
        Ok(b"present\n") => {}
        _ => return Err(keychain_error("invalid_state")),
    }
    let mut outcome = check();
    let migration = match outcome {
        Err(DeviceCheckError::AccessDenied) => Some("access_denied"),
        Err(DeviceCheckError::AuthorizationFailed) => Some("auth_failed"),
        _ => None,
    };
    if let Some(reason) = migration {
        publish_result(directory, reason)?;
        // Only the installer may acknowledge a completed ACL migration. Keep
        // the same launchd process, and do not start serving while waiting.
        let deadline = Instant::now() + Duration::from_secs(150);
        let report = directory.join("device-key-result");
        while report
            .try_exists()
            .map_err(|_| keychain_error("result_unreadable"))?
        {
            if Instant::now() >= deadline {
                return Err(keychain_error("migration_timeout"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        outcome = check();
    }
    match outcome {
        Ok(()) => {
            publish_result(directory, "verified")?;
            log::ok("device_key", "service_signature_verified");
            Ok(true)
        }
        Err(reason) => {
            let status = match reason {
                DeviceCheckError::AccessDenied | DeviceCheckError::AuthorizationFailed => {
                    "still_denied"
                }
                DeviceCheckError::Read => "read_failed",
                DeviceCheckError::Open => "open_failed",
                DeviceCheckError::Signature => "signature_failed",
                DeviceCheckError::Verification => "verification_failed",
            };
            log::fail("device_key", status);
            publish_result(directory, status)?;
            Err(KeyStoreError::Unavailable)
        }
    }
}

fn publish_result(directory: &Path, status: &str) -> Result<(), KeyStoreError> {
    use std::io::Write;

    // The installer only accepts the result from launchd's current service PID.
    let mut report = tempfile::NamedTempFile::new_in(directory)
        .map_err(|_| keychain_error("result_create_failed"))?;
    writeln!(report, "{status} {}", std::process::id())
        .map_err(|_| keychain_error("result_write_failed"))?;
    report
        .persist(directory.join("device-key-result"))
        .map_err(|_| keychain_error("result_publish_failed"))?;
    Ok(())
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

    #[test]
    fn install_checks_existing_key_before_reporting_ready() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("device-key-state");
        let result = dir.path().join("device-key-result");
        assert!(!check_installation_at(dir.path(), || panic!("not installing")).unwrap());
        assert!(!result.exists());
        std::fs::write(&marker, b"absent\n").unwrap();
        assert!(!check_installation_at(dir.path(), || panic!("no device identity")).unwrap());
        assert!(!result.exists());

        std::fs::write(&marker, b"present\n").unwrap();
        let pid = std::process::id();
        assert!(check_installation_at(dir.path(), || Err(DeviceCheckError::Signature)).is_err());
        assert_eq!(
            std::fs::read_to_string(&result).unwrap(),
            format!("signature_failed {pid}\n")
        );
        assert_eq!(std::fs::read(&marker).unwrap(), b"present\n");
        assert!(check_installation_at(dir.path(), || Ok(())).unwrap());
        assert_eq!(
            std::fs::read_to_string(&result).unwrap(),
            format!("verified {pid}\n")
        );
        std::fs::write(&marker, b"damaged").unwrap();
        assert!(check_installation_at(dir.path(), || panic!("invalid state")).is_err());
    }

    #[test]
    fn general_authorization_failure_is_not_an_interaction_error() {
        for code in [-25308, -25315, -2147415840] {
            assert_eq!(classify_key_read(code), DeviceCheckError::AccessDenied);
        }
        for code in [-25293, -2147416032] {
            assert_eq!(
                classify_key_read(code),
                DeviceCheckError::AuthorizationFailed
            );
        }
        for code in [-25300, -25291, -128, -536362989] {
            assert_eq!(classify_key_read(code), DeviceCheckError::Read);
        }
    }

    #[test]
    fn migration_waits_for_installer_and_rechecks_exactly_once() {
        for (code, first, retry, expected) in [
            (-25308, "access_denied", Ok(()), "verified"),
            (
                -25308,
                "access_denied",
                Err(DeviceCheckError::AccessDenied),
                "still_denied",
            ),
            (
                -25308,
                "access_denied",
                Err(DeviceCheckError::Signature),
                "signature_failed",
            ),
            (-25293, "auth_failed", Ok(()), "verified"),
            (
                -2147416032,
                "auth_failed",
                Err(DeviceCheckError::AuthorizationFailed),
                "still_denied",
            ),
            (
                -25293,
                "auth_failed",
                Err(DeviceCheckError::Verification),
                "verification_failed",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let result = dir.path().join("device-key-result");
            std::fs::write(dir.path().join("device-key-state"), b"present\n").unwrap();
            let pid = std::process::id();
            let mut checks = [Err(classify_key_read(code)), retry].into_iter();
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    check_installation_at(dir.path(), || checks.next().expect("unexpected retry"))
                });
                let deadline = Instant::now() + Duration::from_secs(5);
                while !result.exists() && Instant::now() < deadline && !worker.is_finished() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                let initial = std::fs::read_to_string(&result).unwrap();
                std::fs::remove_file(&result).unwrap();
                assert_eq!(initial, format!("{first} {pid}\n"));
                assert_eq!(worker.join().unwrap() == Ok(true), expected == "verified");
            });
            assert_eq!(checks.len(), 0);
            assert_eq!(
                std::fs::read_to_string(&result).unwrap(),
                format!("{expected} {pid}\n")
            );
        }
    }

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
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("device-key-state"), b"present\n").unwrap();
        check_installation_at(directory.path(), || verify_wrapped_key(&wrapped)).unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.path().join("device-key-result")).unwrap(),
            format!("verified {}\n", std::process::id())
        );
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
