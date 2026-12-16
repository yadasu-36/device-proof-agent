//! Native Messaging and window profiles. The browser cannot select keys or a config path.
use std::collections::BTreeSet;
use std::io::{self, Read, Write};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use device_proof_agent::diagnostics as log;
use device_proof_agent::envelope::{SealedProof, recipient_hash};
use device_proof_agent::{DeviceAgent, DeviceKeyStore, ProofError, SignedChallenge};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{RequestWindow, platform, unix_time};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WindowConfig {
    pub(crate) login_paths: BTreeSet<String>,
    pub(crate) login_public_key: Option<String>,
    #[serde(default)]
    private_http_ports: Vec<u16>,
    #[serde(default)]
    signed_intranet: bool,
}

impl WindowConfig {
    fn validate(&self, origins: &BTreeSet<String>) -> Result<(), ()> {
        use rsa::traits::PublicKeyParts;
        if (self.signed_intranet && !self.private_http_ports.is_empty())
            || self.login_paths.is_empty()
            || self.login_paths.iter().any(|path| {
                !path.starts_with('/')
                    || path.contains("//")
                    || path.contains("..")
                    || !path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            })
        {
            return Err(());
        }
        if let Some(key) = &self.login_public_key {
            let der = URL_SAFE_NO_PAD.decode(key).map_err(|_| ())?;
            let rsa = rsa::RsaPublicKey::from_public_key_der(&der).map_err(|_| ())?;
            if rsa.n().bits() < 2048 {
                return Err(());
            }
        } else if self.signed_intranet
            || !self.private_http_ports.is_empty()
            || origins.iter().any(|origin| origin.starts_with("http://"))
        {
            return Err(());
        }
        Ok(())
    }
}

pub(crate) const MAX_FRAME: usize = 16 * 1024;

// Review this separately from the encrypted file on a deliberate key rotation.
// The fingerprint binds each public key to its role, independent of seal randomness.
pub(crate) const APPROVED_PAIRING_SHA256: &str =
    "3f4e65684ddd6a0737469f6222512045edaf1b9ed331e58082352f043d6cc773";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
    environment: String,
    allowed_origins: Vec<String>,
    #[serde(default)]
    extension_ids: Vec<String>,
    window: Option<WindowConfig>,
    challenge_public_key: Option<String>,
    proof_encryption_public_key: Option<String>,
}

impl Profile {
    fn parse(text: &str) -> Result<Self, ()> {
        if text.len() > MAX_FRAME {
            return Err(());
        }
        serde_json::from_str(text).map_err(|_| ())
    }

    fn bind_window_keys(&mut self) -> Result<(), ()> {
        let window = self.window.as_mut().ok_or(())?;
        let keys = crate::pairing::open(
            include_bytes!("../packaging/window-pairing.bin"),
            APPROVED_PAIRING_SHA256,
        )?;
        // Older installations include public keys. They may confirm a pin, never replace it.
        for (provided, pinned) in [
            (&mut self.challenge_public_key, keys.challenge_public_key),
            (
                &mut self.proof_encryption_public_key,
                keys.proof_encryption_public_key,
            ),
            (&mut window.login_public_key, keys.login_public_key),
        ] {
            if provided.as_ref().is_some_and(|key| key != &pinned) {
                return Err(());
            }
            *provided = Some(pinned);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) id: u32,
    origin: String,
    pub(crate) operation: String,
    device_context: String,
    challenge: Option<SignedChallenge>,
}

pub(crate) struct Host<K> {
    pub(crate) agent: DeviceAgent<K>,
    recipient: VerifyingKey,
    recipient_hash: String,
    pub(crate) origins: BTreeSet<String>,
    pub(crate) extensions: BTreeSet<String>,
    pub(crate) window: Option<WindowConfig>,
}

impl<K: DeviceKeyStore> Host<K> {
    pub(crate) fn new(profile: &str, store: K) -> Result<Self, ()> {
        let mut config = Profile::parse(profile)?;
        if config.window.is_some()
            && config.challenge_public_key.is_none()
            && config.proof_encryption_public_key.is_none()
        {
            config.bind_window_keys()?;
        }
        Self::from_config(config, store)
    }

    pub(crate) fn paired_window(profile: &str, store: K) -> Result<Self, ()> {
        let mut config = Profile::parse(profile)?;
        config.bind_window_keys()?;
        Self::from_config(config, store)
    }

    fn from_config(config: Profile, store: K) -> Result<Self, ()> {
        let mut extensions = BTreeSet::new();
        for id in config.extension_ids {
            if id.len() != 32
                || !id.bytes().all(|ch| (b'a'..=b'p').contains(&ch))
                || !extensions.insert(format!("chrome-extension://{id}/"))
            {
                return Err(());
            }
        }
        let origins: BTreeSet<_> = config.allowed_origins.iter().cloned().collect();
        if let Some(window) = &config.window {
            window.validate(&origins)?;
        }
        if extensions.is_empty() != config.window.is_some()
            || origins.len() != config.allowed_origins.len()
            || config.environment.trim().is_empty()
        {
            return Err(());
        }
        let parse = |value: &str| {
            let der = URL_SAFE_NO_PAD.decode(value).map_err(|_| ())?;
            VerifyingKey::from_public_key_der(&der).map_err(|_| ())
        };
        let challenge_key = parse(config.challenge_public_key.as_deref().ok_or(())?)?;
        let recipient = parse(config.proof_encryption_public_key.as_deref().ok_or(())?)?;
        if recipient == challenge_key {
            return Err(());
        }
        let agent = match &config.window {
            Some(window) if window.signed_intranet => {
                DeviceAgent::new_signed_window(config.allowed_origins, challenge_key, store)
            }
            Some(window) => DeviceAgent::new_window(
                config.allowed_origins,
                &window.private_http_ports,
                challenge_key,
                store,
            ),
            None => DeviceAgent::new_native(config.allowed_origins, challenge_key, store),
        }
        .map_err(|_| ())?;
        Ok(Self {
            agent,
            recipient,
            recipient_hash: recipient_hash(&recipient).map_err(|_| ())?,
            origins,
            extensions,
            window: config.window,
        })
    }

    pub(crate) fn handle(&self, request: Request) -> Result<Value, &'static str> {
        let started = std::time::Instant::now();
        let result = self.handle_request(&request);
        // Never turn an arbitrary operation string from a client into a log field.
        let operation = match request.operation.as_str() {
            "health" => "health",
            "capabilities" => "capabilities",
            "prove" => "prove",
            _ => "unknown_request",
        };
        log::request(operation, started, result.as_ref().err().copied());
        result
    }

    fn handle_request(&self, request: &Request) -> Result<Value, &'static str> {
        if !self.agent.accepts_origin(&request.origin) {
            return Err("origin_denied");
        }
        let context = URL_SAFE_NO_PAD
            .decode(&request.device_context)
            .map_err(|_| "invalid_request")?;
        if context.len() != 32 {
            return Err("invalid_request");
        }
        match (request.operation.as_str(), request.challenge.as_ref()) {
            ("health", None) => Ok(json!({
                "status": "running", "version": env!("CARGO_PKG_VERSION"),
                "transport": "native", "deviceSigningReady": platform::signing_ready()
            })),
            ("capabilities", None) => Ok(json!({
                "protocolVersion": 2, "firstBindRequiresConfirmation": false,
                "deviceKeyStore": platform::key_source(),
                "proofEncryption": "HPKE-P256-HKDF-SHA256-AES256GCM"
            })),
            ("prove", Some(challenge)) => {
                let nonce = URL_SAFE_NO_PAD
                    .decode(&challenge.claims.nonce)
                    .map_err(|_| {
                        log::fail("proof", "malformed_nonce");
                        "proof_rejected"
                    })?;
                if nonce.get(32..) != Some(&context[..]) {
                    log::fail("proof", "context_mismatch");
                    return Err("proof_rejected");
                }
                if challenge.claims.proof_key_hash != self.recipient_hash {
                    log::fail("proof", "recipient_mismatch");
                    return Err("proof_rejected");
                }
                let proof = self
                    .agent
                    .prove(&request.origin, challenge, unix_time)
                    .and_then(|proof| SealedProof::encrypt(&proof, &self.recipient))
                    .inspect_err(log::proof_error);
                match proof {
                    Ok(sealed) => {
                        log::ok("proof", "encrypted");
                        platform::record_proof_result(true);
                        Ok(json!(sealed))
                    }
                    Err(
                        ProofError::HardwareUnavailable
                        | ProofError::KeyStoreUnavailable
                        | ProofError::Envelope,
                    ) => {
                        platform::record_proof_result(false);
                        Err("device_unavailable")
                    }
                    Err(_) => Err("proof_rejected"),
                }
            }
            _ => Err("invalid_request"),
        }
    }

    pub(crate) fn window_request(
        &self,
        origin: &str,
        device_context: &str,
        operation: &str,
        challenge: Option<SignedChallenge>,
    ) -> Request {
        Request {
            id: 1,
            origin: origin.to_owned(),
            device_context: device_context.to_owned(),
            operation: operation.to_owned(),
            challenge,
        }
    }

    fn serve(&self, mut input: impl Read, mut output: impl Write) -> io::Result<()> {
        let mut window = RequestWindow {
            started_at: std::time::Instant::now(),
            request_count: 0,
        };
        loop {
            let mut header = [0; 4];
            if input.read(&mut header[..1])? == 0 {
                return Ok(());
            }
            input.read_exact(&mut header[1..])?;
            let size = u32::from_ne_bytes(header) as usize;
            if !(1..=MAX_FRAME).contains(&size) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut frame = vec![0; size];
            input.read_exact(&mut frame)?;
            let request: Request = serde_json::from_slice(&frame)?;
            let id = request.id;
            let result = if window.accept() {
                self.handle(request)
            } else {
                Err("busy")
            };
            let response = match result {
                Ok(data) => json!({"id": id, "data": data}),
                Err(code) => json!({"id": id, "error": code}),
            };
            let encoded = serde_json::to_vec(&response)?;
            if encoded.len() > 1024 * 1024 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            output.write_all(&(encoded.len() as u32).to_ne_bytes())?;
            output.write_all(&encoded)?;
            output.flush()?;
        }
    }
}

pub fn run(profile: &str) -> Result<(), ()> {
    let mut args = std::env::args().skip(1);
    let caller = args.next().ok_or(())?;
    let host = Host::new(profile, platform::PlatformStore)?;
    if caller == "--check-native" && args.len() == 0 {
        return Ok(());
    }
    if caller == "--development-window" && args.len() == 0 && host.window.is_some() {
        return crate::broker::development_window(profile);
    }
    if !host.extensions.contains(&caller) {
        return Err(());
    }
    host.serve(io::stdin().lock(), io::stdout().lock())
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use device_proof_agent::{
        ChallengeAction, ChallengeClaims, HardwareSnapshot, KeyIdentity, KeyProtection,
        KeyStoreError, LoginMode, MacAddressKind, MacAddressRecord,
    };
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use p256::elliptic_curve::rand_core::OsRng;
    use p256::pkcs8::EncodePublicKey;

    struct TestStore(SigningKey);
    impl DeviceKeyStore for TestStore {
        fn identity(&self, _: &ChallengeAction) -> Result<KeyIdentity, KeyStoreError> {
            Ok(KeyIdentity {
                public_key_spki: self
                    .0
                    .verifying_key()
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                protection: KeyProtection::MacosSecureEnclave,
            })
        }
        fn hardware_snapshot(&self) -> Result<HardwareSnapshot, KeyStoreError> {
            Ok(HardwareSnapshot {
                platform: "macos".into(),
                platform_uuid: Some("fixture-uuid".into()),
                serial_number: None,
                captured_at: unix_time(),
                mac_addresses: vec![MacAddressRecord {
                    address: "00:11:22:33:44:55".into(),
                    interface_name: "fixture".into(),
                    address_kind: MacAddressKind::Permanent,
                    source: "IOKit.IOMACAddress".into(),
                }],
            })
        }
        fn sign_device_proof(&self, message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
            let signature: Signature = self.0.sign(message);
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }

    fn key(key: &VerifyingKey) -> String {
        URL_SAFE_NO_PAD.encode(key.to_public_key_der().unwrap().as_bytes())
    }

    #[test]
    fn native_login_binds_site_port_document_and_mode_without_changing_loopback() {
        // The binary test process never runs main or writes to the system log.
        let logs = tempfile::tempdir().unwrap();
        log::initialize(logs.path());
        let server = SigningKey::random(&mut OsRng);
        let recipient = p256::SecretKey::random(&mut OsRng);
        let public: VerifyingKey = recipient.public_key().into();
        let device = SigningKey::random(&mut OsRng);
        let sites = [
            "http://10.0.0.1:8080",
            "https://10.0.0.1:8443",
            "https://login.example.test",
        ];
        let profile = json!({"environment":"integration", "allowedOrigins":sites,
            "extensionIds":["abcdefghijklmnopabcdefghijklmnop"], "challengePublicKey":key(server.verifying_key()),
            "proofEncryptionPublicKey":key(&public)});
        let host = Host::new(&profile.to_string(), TestStore(device.clone())).unwrap();
        let invalid = host.window_request(
            sites[0],
            &URL_SAFE_NO_PAD.encode([3; 32]),
            "private-operation\nforged-entry",
            None,
        );
        assert_eq!(host.handle(invalid), Err("invalid_request"));
        log::io_error(
            "config.open",
            &io::Error::other("private-path/private-parameter"),
        );
        assert!(
            DeviceAgent::new(
                [sites[0].into()],
                *server.verifying_key(),
                TestStore(device.clone())
            )
            .is_err()
        );
        for bad in [
            "http://localhost",
            "http://127.0.0.1",
            "http://169.254.0.1",
            "http://10.0.0.1:0",
            "http://10.0.0.1/",
            "http://192.168.1.1.example.test",
            "http://172.32.0.1",
            "http://0x0a000001",
            "http://8.8.8.8",
            "http://10.0.0.1:*",
            "https://*.test",
        ] {
            assert!(
                DeviceAgent::new_native(
                    [bad.into()],
                    *server.verifying_key(),
                    TestStore(device.clone())
                )
                .is_err()
            );
        }
        for site in sites {
            for mode in [LoginMode::Password, LoginMode::LinkQr] {
                for action in [ChallengeAction::FirstBind, ChallengeAction::Login] {
                    let now = unix_time();
                    let claims = ChallengeClaims {
                        protocol_version: 2,
                        challenge_id: format!("{site}-{mode:?}-{action:?}"),
                        transaction_id: "txn".into(),
                        account_binding_hash: "a".repeat(64),
                        account_display: "fixture".into(),
                        proof_key_hash: recipient_hash(&public).unwrap(),
                        login_mode: mode.clone(),
                        action,
                        nonce: URL_SAFE_NO_PAD.encode([3; 64]),
                        origin: site.into(),
                        issued_at: now,
                        expires_at: now + 90,
                    };
                    let signature: Signature = server.sign(&claims.canonical_bytes());
                    let signed = SignedChallenge {
                        claims: claims.clone(),
                        server_signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                    };
                    let request = |origin: &str, doc: u8| Request {
                        id: 1,
                        origin: origin.into(),
                        operation: "prove".into(),
                        device_context: URL_SAFE_NO_PAD.encode([doc; 32]),
                        challenge: Some(signed.clone()),
                    };
                    assert_eq!(
                        host.handle(request("http://10.0.0.1:8081", 3)),
                        Err("origin_denied")
                    );
                    assert_eq!(host.handle(request(site, 4)), Err("proof_rejected"));
                    let mut wrong = request(site, 3);
                    wrong.challenge.as_mut().unwrap().claims.protocol_version = 1;
                    assert_eq!(host.handle(wrong), Err("proof_rejected"));
                    let reply = host.handle(request(site, 3)).unwrap();
                    assert_eq!(reply.as_object().unwrap().len(), 2);
                    let sealed: SealedProof = serde_json::from_value(reply).unwrap();
                    sealed
                        .open_and_verify(&recipient, &claims, device.verifying_key(), now)
                        .unwrap();
                    assert_eq!(host.handle(request(site, 3)), Err("proof_rejected"));
                }
            }
        }
        let mut output = Vec::new();
        assert!(
            host.serve(&(MAX_FRAME as u32 + 1).to_ne_bytes()[..], &mut output)
                .is_err()
        );
        assert!(output.is_empty());

        let records: String = std::fs::read_dir(logs.path())
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        for expected in [
            "unknown_request",
            "io_error",
            "context_mismatch",
            "challenge_replayed",
            "device.sign",
            "device.verify",
            "encrypted",
            "duration_ms",
        ] {
            assert!(records.contains(expected), "missing event {expected}");
        }
        for private in [
            "fixture",
            "00:11:22:33:44:55",
            "private-",
            "forged-entry",
            "10.0.0.1",
            "login.example.test",
            &key(&public),
            &key(device.verifying_key()),
            &key(server.verifying_key()),
            &recipient_hash(&public).unwrap(),
            &URL_SAFE_NO_PAD.encode([3; 32]),
            &URL_SAFE_NO_PAD.encode([3; 64]),
            &"a".repeat(64),
        ] {
            assert!(
                !records.contains(private),
                "private input appeared in the log"
            );
        }
    }
}
