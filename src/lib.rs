use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

pub mod envelope;
pub mod updates;

const CHALLENGE_DOMAIN: &[u8] = b"DPA-LOGIN-CHALLENGE-V1\0";
const PROOF_DOMAIN: &[u8] = b"DPA-DEVICE-PROOF-V1\0";
const MAX_CHALLENGE_LIFETIME: u64 = 180;
const CLOCK_SKEW_SECONDS: u64 = 30;
const MAX_CONSUMED_CHALLENGES: usize = 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChallengeClaims {
    pub protocol_version: u8,
    pub challenge_id: String,
    pub transaction_id: String,
    pub account_binding_hash: String,
    pub proof_key_hash: String,
    pub account_display: String,
    pub login_mode: LoginMode,
    pub action: ChallengeAction,
    pub nonce: String,
    pub origin: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl ChallengeClaims {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = CHALLENGE_DOMAIN.to_vec();
        push_field(&mut bytes, &[self.protocol_version]);
        push_field(&mut bytes, self.challenge_id.as_bytes());
        push_field(&mut bytes, self.transaction_id.as_bytes());
        push_field(&mut bytes, self.account_binding_hash.as_bytes());
        push_field(&mut bytes, self.proof_key_hash.as_bytes());
        push_field(&mut bytes, self.account_display.as_bytes());
        push_field(&mut bytes, self.login_mode.as_str().as_bytes());
        push_field(&mut bytes, self.action.as_str().as_bytes());
        push_field(&mut bytes, self.nonce.as_bytes());
        push_field(&mut bytes, self.origin.as_bytes());
        push_field(&mut bytes, &self.issued_at.to_be_bytes());
        push_field(&mut bytes, &self.expires_at.to_be_bytes());
        bytes
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginMode {
    Password,
    LinkQr,
}

impl LoginMode {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::LinkQr => "link_qr",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeAction {
    Login,
    FirstBind,
    KeyRecovery,
}

impl ChallengeAction {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::FirstBind => "first_bind",
            Self::KeyRecovery => "key_recovery",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedChallenge {
    pub claims: ChallengeClaims,
    pub server_signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceProof {
    pub payload: DeviceEvidence,
    pub signature: String,
}

impl DeviceProof {
    pub fn verify_for(
        &self,
        expected: &ChallengeClaims,
        trusted_device: &VerifyingKey,
        now: u64,
    ) -> Result<(), ProofError> {
        validate_claims(expected, now)?;
        let evidence = &self.payload;
        let public = trusted_device
            .to_public_key_der()
            .map_err(|_| ProofError::InvalidProof)?;
        if &evidence.challenge != expected
            || evidence.signature_algorithm != "ES256_DER"
            || evidence.public_key_spki != URL_SAFE_NO_PAD.encode(public.as_bytes())
            || evidence.device_id != hex(&Sha256::digest(public.as_bytes()))
        {
            return Err(ProofError::InvalidProof);
        }
        validate_hardware(&evidence.hardware, now)?;
        validate_protection(&evidence.reported_key_protection, &evidence.hardware)?;
        let signature = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .map_err(|_| ProofError::InvalidProof)?;
        let signature = Signature::from_der(&signature).map_err(|_| ProofError::InvalidProof)?;
        trusted_device
            .verify(&evidence.canonical_bytes(), &signature)
            .map_err(|_| ProofError::InvalidProof)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceEvidence {
    pub challenge: ChallengeClaims,
    pub device_id: String,
    pub public_key_spki: String,
    pub signature_algorithm: String,
    pub reported_key_protection: KeyProtection,
    pub hardware: HardwareSnapshot,
}

impl DeviceEvidence {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = PROOF_DOMAIN.to_vec();
        push_field(&mut bytes, &self.challenge.canonical_bytes());
        push_field(&mut bytes, self.device_id.as_bytes());
        push_field(&mut bytes, self.public_key_spki.as_bytes());
        push_field(&mut bytes, self.signature_algorithm.as_bytes());
        push_field(&mut bytes, self.reported_key_protection.as_str().as_bytes());
        push_field(&mut bytes, self.hardware.platform.as_bytes());
        push_optional(&mut bytes, &self.hardware.platform_uuid);
        push_optional(&mut bytes, &self.hardware.serial_number);
        push_field(&mut bytes, &self.hardware.captured_at.to_be_bytes());
        push_field(
            &mut bytes,
            &(self.hardware.mac_addresses.len() as u32).to_be_bytes(),
        );
        for address in &self.hardware.mac_addresses {
            push_field(&mut bytes, address.address.as_bytes());
            push_field(&mut bytes, address.interface_name.as_bytes());
            push_field(&mut bytes, address.address_kind.as_str().as_bytes());
            push_field(&mut bytes, address.source.as_bytes());
        }
        bytes
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HardwareSnapshot {
    pub platform: String,
    pub platform_uuid: Option<String>,
    pub serial_number: Option<String>,
    pub captured_at: u64,
    pub mac_addresses: Vec<MacAddressRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MacAddressRecord {
    pub address: String,
    pub interface_name: String,
    pub address_kind: MacAddressKind,
    pub source: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MacAddressKind {
    Permanent,
    PrivateCurrent,
    CurrentUnknown,
    Virtual,
}

impl MacAddressKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Permanent => "permanent",
            Self::PrivateCurrent => "private_current",
            Self::CurrentUnknown => "current_unknown",
            Self::Virtual => "virtual",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyProtection {
    MacosSecureEnclave,
    WindowsTpm2,
}

impl KeyProtection {
    fn as_str(&self) -> &'static str {
        match self {
            Self::MacosSecureEnclave => "macos_secure_enclave",
            Self::WindowsTpm2 => "windows_tpm2",
        }
    }
}

pub struct KeyIdentity {
    pub public_key_spki: Vec<u8>,
    pub protection: KeyProtection,
}

pub trait DeviceKeyStore: Send + Sync {
    fn confirm_user_action(&self, claims: &ChallengeClaims) -> Result<(), KeyStoreError> {
        if claims.action == ChallengeAction::Login {
            Ok(())
        } else {
            Err(KeyStoreError::ConsentUiUnavailable)
        }
    }

    fn identity(&self, action: &ChallengeAction) -> Result<KeyIdentity, KeyStoreError>;
    fn hardware_snapshot(&self) -> Result<HardwareSnapshot, KeyStoreError>;
    fn sign_device_proof(&self, message: &[u8]) -> Result<Vec<u8>, KeyStoreError>;
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeyStoreError {
    #[error("platform provider is unavailable")]
    Unavailable,
    #[error("native confirmation UI is unavailable")]
    ConsentUiUnavailable,
    #[error("user denied the device action")]
    UserDenied,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("proof encryption or authentication failed")]
    Envelope,
    #[error("device proof verification failed")]
    InvalidProof,
    #[error("request origin is not allowed")]
    OriginDenied,
    #[error("challenge is malformed or expired")]
    InvalidChallenge,
    #[error("Server challenge signature is invalid")]
    InvalidServerSignature,
    #[error("challenge has already been used")]
    ChallengeReplayed,
    #[error("agent challenge capacity is exhausted")]
    Busy,
    #[error("platform key store is unavailable or returned an invalid signature")]
    KeyStoreUnavailable,
    #[error("native confirmation UI is unavailable")]
    ConsentUnavailable,
    #[error("user denied binding or recovery")]
    UserDenied,
    #[error("hardware snapshot is unavailable or invalid")]
    HardwareUnavailable,
}

pub struct DeviceAgent<K> {
    allowed_origins: BTreeSet<String>,
    server_challenge_key: VerifyingKey,
    key_store: K,
    consumed_challenges: Mutex<HashMap<String, u64>>,
}

impl<K: DeviceKeyStore> DeviceAgent<K> {
    pub fn new(
        allowed_origins: impl IntoIterator<Item = String>,
        server_challenge_key: VerifyingKey,
        key_store: K,
    ) -> Result<Self, ProofError> {
        let allowed_origins: BTreeSet<String> = allowed_origins.into_iter().collect();
        if allowed_origins.is_empty()
            || allowed_origins
                .iter()
                .any(|origin| !is_allowed_origin_format(origin))
        {
            return Err(ProofError::OriginDenied);
        }
        Ok(Self {
            allowed_origins,
            server_challenge_key,
            key_store,
            consumed_challenges: Mutex::new(HashMap::new()),
        })
    }

    pub fn prove(
        &self,
        request_origin: &str,
        challenge: &SignedChallenge,
        now: impl Fn() -> u64,
    ) -> Result<DeviceProof, ProofError> {
        if !self.allowed_origins.contains(request_origin)
            || challenge.claims.origin != request_origin
        {
            return Err(ProofError::OriginDenied);
        }
        let started_at = now();
        validate_claims(&challenge.claims, started_at)?;
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(&challenge.server_signature)
            .map_err(|_| ProofError::InvalidServerSignature)?;
        let signature = Signature::from_der(&signature_bytes)
            .map_err(|_| ProofError::InvalidServerSignature)?;
        self.server_challenge_key
            .verify(&challenge.claims.canonical_bytes(), &signature)
            .map_err(|_| ProofError::InvalidServerSignature)?;
        self.consume_challenge(&challenge.claims, started_at)?;
        self.key_store
            .confirm_user_action(&challenge.claims)
            .map_err(map_consent_error)?;
        let identity = self
            .key_store
            .identity(&challenge.claims.action)
            .map_err(|_| ProofError::KeyStoreUnavailable)?;
        let device_key = VerifyingKey::from_public_key_der(&identity.public_key_spki)
            .map_err(|_| ProofError::KeyStoreUnavailable)?;
        let hardware = self
            .key_store
            .hardware_snapshot()
            .map_err(|_| ProofError::HardwareUnavailable)?;
        let signing_time = now();
        validate_claims(&challenge.claims, signing_time)?;
        validate_hardware(&hardware, signing_time)?;
        validate_protection(&identity.protection, &hardware)?;
        let payload = DeviceEvidence {
            challenge: challenge.claims.clone(),
            device_id: hex(&Sha256::digest(&identity.public_key_spki)),
            public_key_spki: URL_SAFE_NO_PAD.encode(&identity.public_key_spki),
            signature_algorithm: "ES256_DER".to_owned(),
            reported_key_protection: identity.protection,
            hardware,
        };
        let message = payload.canonical_bytes();
        let signature_bytes = self
            .key_store
            .sign_device_proof(&message)
            .map_err(|_| ProofError::KeyStoreUnavailable)?;
        let signature =
            Signature::from_der(&signature_bytes).map_err(|_| ProofError::KeyStoreUnavailable)?;
        device_key
            .verify(&message, &signature)
            .map_err(|_| ProofError::KeyStoreUnavailable)?;
        validate_claims(&challenge.claims, now())?;
        Ok(DeviceProof {
            payload,
            signature: URL_SAFE_NO_PAD.encode(signature_bytes),
        })
    }

    fn consume_challenge(&self, claims: &ChallengeClaims, now: u64) -> Result<(), ProofError> {
        let mut consumed = self
            .consumed_challenges
            .lock()
            .map_err(|_| ProofError::Busy)?;
        consumed.retain(|_, expiry| *expiry > now);
        if consumed.contains_key(&claims.challenge_id) {
            return Err(ProofError::ChallengeReplayed);
        }
        if consumed.len() >= MAX_CONSUMED_CHALLENGES {
            return Err(ProofError::Busy);
        }
        consumed.insert(claims.challenge_id.clone(), claims.expires_at);
        Ok(())
    }
}

fn map_consent_error(error: KeyStoreError) -> ProofError {
    match error {
        KeyStoreError::Unavailable | KeyStoreError::ConsentUiUnavailable => {
            ProofError::ConsentUnavailable
        }
        KeyStoreError::UserDenied => ProofError::UserDenied,
    }
}

fn validate_claims(claims: &ChallengeClaims, now: u64) -> Result<(), ProofError> {
    let nonce = URL_SAFE_NO_PAD
        .decode(&claims.nonce)
        .map_err(|_| ProofError::InvalidChallenge)?;
    let hashes_valid = [&claims.account_binding_hash, &claims.proof_key_hash]
        .iter()
        .all(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    if claims.protocol_version != 1
        || !bounded_text(&claims.challenge_id, 128)
        || !bounded_text(&claims.transaction_id, 128)
        || !bounded_text(&claims.account_display, 256)
        || !hashes_valid
        || !(32..=64).contains(&nonce.len())
        || claims.origin.len() > 512
        || !is_allowed_origin_format(&claims.origin)
        || claims.issued_at > now.saturating_add(CLOCK_SKEW_SECONDS)
        || claims.expires_at <= now
        || claims.expires_at <= claims.issued_at
        || claims.expires_at.saturating_sub(claims.issued_at) > MAX_CHALLENGE_LIFETIME
    {
        return Err(ProofError::InvalidChallenge);
    }
    Ok(())
}

fn validate_protection(
    protection: &KeyProtection,
    hardware: &HardwareSnapshot,
) -> Result<(), ProofError> {
    match (protection, hardware.platform.as_str()) {
        (KeyProtection::MacosSecureEnclave, "macos") | (KeyProtection::WindowsTpm2, "windows") => {
            Ok(())
        }
        _ => Err(ProofError::HardwareUnavailable),
    }
}

fn validate_hardware(hardware: &HardwareSnapshot, now: u64) -> Result<(), ProofError> {
    let identifier_present = hardware.platform_uuid.is_some() || hardware.serial_number.is_some();
    let identifiers_valid = [&hardware.platform_uuid, &hardware.serial_number]
        .into_iter()
        .flatten()
        .all(|identifier| {
            bounded_text(identifier, 256)
                && identifier
                    .chars()
                    .any(|symbol| !matches!(symbol, '0' | 'f' | 'F' | '-' | ' '))
                && !matches!(
                    identifier.trim().to_ascii_lowercase().as_str(),
                    "unknown" | "none" | "default string" | "to be filled by o.e.m."
                )
        });
    if !matches!(hardware.platform.as_str(), "macos" | "windows")
        || !identifier_present
        || !identifiers_valid
        || hardware.captured_at > now.saturating_add(CLOCK_SKEW_SECONDS)
        || now.saturating_sub(hardware.captured_at) > MAX_CHALLENGE_LIFETIME
        || hardware.mac_addresses.is_empty()
        || hardware.mac_addresses.len() > 64
        || !hardware
            .mac_addresses
            .iter()
            .any(|record| record.address_kind == MacAddressKind::Permanent)
    {
        return Err(ProofError::HardwareUnavailable);
    }
    for address in &hardware.mac_addresses {
        let parts: Vec<&str> = address.address.split(':').collect();
        if !bounded_text(&address.interface_name, 128)
            || !bounded_text(&address.source, 256)
            || parts.len() != 6
            || parts
                .iter()
                .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()))
            || address.address == "00:00:00:00:00:00"
            || address.address.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
            || u8::from_str_radix(parts[0], 16).map_or(true, |first| {
                first & 1 != 0
                    || (address.address_kind == MacAddressKind::Permanent && first & 2 != 0)
            })
        {
            return Err(ProofError::HardwareUnavailable);
        }
    }
    Ok(())
}

fn bounded_text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.chars().any(|symbol| {
        symbol.is_control() || matches!(symbol, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

pub fn is_allowed_origin_format(origin: &str) -> bool {
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    url.scheme() == "https"
        && !origin.contains('*')
        && url.host_str().is_some()
        && url.origin().ascii_serialization() == origin
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn push_field(target: &mut Vec<u8>, field: &[u8]) {
    target.extend_from_slice(&(field.len() as u32).to_be_bytes());
    target.extend_from_slice(field);
}

fn push_optional(target: &mut Vec<u8>, value: &Option<String>) {
    match value {
        Some(text) => {
            push_field(target, &[1]);
            push_field(target, text.as_bytes());
        }
        None => push_field(target, &[0]),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePublicKey;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestKeyStore;

    fn test_device_key() -> SigningKey {
        SigningKey::from_slice(&[11; 32]).expect("test fixture key")
    }

    impl DeviceKeyStore for TestKeyStore {
        fn identity(&self, _action: &ChallengeAction) -> Result<KeyIdentity, KeyStoreError> {
            let document = test_device_key()
                .verifying_key()
                .to_public_key_der()
                .unwrap();
            Ok(KeyIdentity {
                public_key_spki: document.as_bytes().to_vec(),
                protection: KeyProtection::MacosSecureEnclave,
            })
        }

        fn hardware_snapshot(&self) -> Result<HardwareSnapshot, KeyStoreError> {
            Ok(HardwareSnapshot {
                platform: "macos".to_owned(),
                platform_uuid: Some("test-platform-uuid".to_owned()),
                serial_number: Some("TEST-SERIAL".to_owned()),
                captured_at: 150,
                mac_addresses: vec![MacAddressRecord {
                    address: "00:11:22:33:44:55".to_owned(),
                    interface_name: "test-interface".to_owned(),
                    address_kind: MacAddressKind::Permanent,
                    source: "test-fixture".to_owned(),
                }],
            })
        }

        fn sign_device_proof(&self, message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
            let signature: Signature = test_device_key().sign(message);
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }

    fn test_server_key() -> SigningKey {
        SigningKey::from_slice(&[7; 32]).expect("test fixture key")
    }

    fn recipient_secret() -> p256::SecretKey {
        p256::SecretKey::from_slice(&[9; 32]).unwrap()
    }

    fn challenge(action: ChallengeAction) -> SignedChallenge {
        let claims = ChallengeClaims {
            protocol_version: 1,
            challenge_id: "challenge-1".to_owned(),
            transaction_id: "txn-1".to_owned(),
            account_binding_hash: "a".repeat(64),
            proof_key_hash: envelope::recipient_hash(&recipient_secret().public_key().into())
                .unwrap(),
            account_display: "00001234".to_owned(),
            login_mode: LoginMode::Password,
            action,
            nonce: URL_SAFE_NO_PAD.encode([17; 32]),
            origin: "https://login.example.test".to_owned(),
            issued_at: 100,
            expires_at: 220,
        };
        let mut challenge = SignedChallenge {
            claims,
            server_signature: String::new(),
        };
        sign_challenge(&mut challenge);
        challenge
    }

    fn sign_challenge(challenge: &mut SignedChallenge) {
        let signature: Signature = test_server_key().sign(&challenge.claims.canonical_bytes());
        challenge.server_signature = URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes());
    }

    fn agent() -> DeviceAgent<TestKeyStore> {
        DeviceAgent::new(
            ["https://login.example.test".to_owned()],
            *test_server_key().verifying_key(),
            TestKeyStore,
        )
        .unwrap()
    }

    #[test]
    fn encrypted_proofs_are_randomized_and_bound_to_the_signed_challenge() {
        use crate::envelope::SealedProof;
        let secret = recipient_secret();
        let public = secret.public_key().into();
        let challenge = challenge(ChallengeAction::Login);
        let proof = agent()
            .prove("https://login.example.test", &challenge, || 150)
            .unwrap();
        let mut sealed = SealedProof::encrypt(&proof, &public).unwrap();
        let other = SealedProof::encrypt(&proof, &public).unwrap();
        assert_ne!(sealed.encapsulated_key, other.encapsulated_key);
        assert_ne!(sealed.ciphertext, other.ciphertext);
        let outer = serde_json::to_value(&sealed).unwrap();
        assert_eq!(outer.as_object().unwrap().len(), 2);
        assert!(outer["ciphertext"].is_string() && outer["encapsulatedKey"].is_string());
        let device = test_device_key();
        let trusted = device.verifying_key();
        let opened = sealed
            .open_and_verify(&secret, &challenge.claims, trusted, 150)
            .unwrap();
        assert_eq!(opened, proof);
        assert!(
            sealed
                .open_for_enrollment(&secret, &challenge.claims, 150)
                .is_err()
        );
        assert!(SealedProof::encrypt(&proof, test_server_key().verifying_key()).is_err());
        assert!(
            sealed
                .open_and_verify(
                    &secret,
                    &challenge.claims,
                    test_server_key().verifying_key(),
                    150
                )
                .is_err()
        );
        let mut swapped = challenge.claims.clone();
        swapped.transaction_id.push('2');
        assert!(
            sealed
                .open_and_verify(&secret, &swapped, trusted, 150)
                .is_err()
        );
        assert!(
            sealed
                .open_and_verify(&secret, &challenge.claims, trusted, 220)
                .is_err()
        );
        let mut bytes = URL_SAFE_NO_PAD.decode(&sealed.ciphertext).unwrap();
        bytes[0] ^= 1;
        sealed.ciphertext = URL_SAFE_NO_PAD.encode(bytes);
        assert!(
            sealed
                .open_and_verify(&secret, &challenge.claims, trusted, 150)
                .is_err()
        );
        sealed.ciphertext = other.ciphertext;
        assert!(
            sealed
                .open_and_verify(&secret, &challenge.claims, trusted, 150)
                .is_err()
        );
    }

    #[test]
    fn enrollment_requires_a_matching_non_login_transaction() {
        for action in [ChallengeAction::FirstBind, ChallengeAction::KeyRecovery] {
            let challenge = challenge(action);
            let mut proof = agent()
                .prove(
                    "https://login.example.test",
                    &self::challenge(ChallengeAction::Login),
                    || 150,
                )
                .unwrap();
            proof.payload.challenge = challenge.claims.clone();
            proof.signature = URL_SAFE_NO_PAD.encode(
                TestKeyStore
                    .sign_device_proof(&proof.payload.canonical_bytes())
                    .unwrap(),
            );
            let secret = recipient_secret();
            let sealed =
                envelope::SealedProof::encrypt(&proof, &secret.public_key().into()).unwrap();
            assert_eq!(
                sealed
                    .open_for_enrollment(&secret, &challenge.claims, 150)
                    .unwrap(),
                proof
            );
        }
    }

    #[test]
    fn rejects_changes_to_hardware_and_login_parameters_even_after_reencryption() {
        let challenge = challenge(ChallengeAction::Login);
        let proof = agent()
            .prove("https://login.example.test", &challenge, || 150)
            .unwrap();
        let secret = recipient_secret();
        let public = secret.public_key().into();
        let device = test_device_key();
        let mutations: &[fn(&mut DeviceEvidence)] = &[
            |data| data.hardware.mac_addresses[0].address = "00:11:22:33:44:56".into(),
            |data| data.hardware.mac_addresses[0].address_kind = MacAddressKind::Virtual,
            |data| data.hardware.mac_addresses[0].source.push('2'),
            |data| data.hardware.platform_uuid = Some("new-id".into()),
            |data| data.hardware.serial_number = None,
            |data| data.hardware.captured_at += 1,
            |data| data.device_id = "c".repeat(64),
            |data| data.reported_key_protection = KeyProtection::WindowsTpm2,
            |data| data.challenge.account_display.push('0'),
            |data| data.challenge.account_binding_hash = "b".repeat(64),
            |data| data.challenge.action = ChallengeAction::FirstBind,
            |data| data.challenge.login_mode = LoginMode::LinkQr,
        ];
        for mutate in mutations {
            let mut altered = proof.clone();
            mutate(&mut altered.payload);
            let sealed = envelope::SealedProof::encrypt(&altered, &public).unwrap();
            assert!(
                sealed
                    .open_and_verify(&secret, &challenge.claims, device.verifying_key(), 150)
                    .is_err()
            );
        }
    }

    #[test]
    fn signs_challenge_and_hardware_in_one_verifiable_payload() {
        let proof = agent()
            .prove(
                "https://login.example.test",
                &challenge(ChallengeAction::Login),
                || 150,
            )
            .unwrap();
        assert_eq!(proof.payload.challenge.account_display, "00001234");
        assert_eq!(proof.payload.device_id.len(), 64);
        let signature =
            Signature::from_der(&URL_SAFE_NO_PAD.decode(&proof.signature).unwrap()).unwrap();
        let key = test_device_key();
        assert!(
            key.verifying_key()
                .verify(&proof.payload.canonical_bytes(), &signature)
                .is_ok()
        );
        let mut tampered = proof.payload;
        tampered.hardware.serial_number = Some("ALTERED".to_owned());
        assert!(
            key.verifying_key()
                .verify(&tampered.canonical_bytes(), &signature)
                .is_err()
        );
    }

    #[test]
    fn rejects_origin_mismatch() {
        assert_eq!(
            agent().prove(
                "https://untrusted.example.test",
                &challenge(ChallengeAction::Login),
                || 150
            ),
            Err(ProofError::OriginDenied)
        );
    }

    #[test]
    fn rejects_tampered_server_challenge() {
        let mut challenge = challenge(ChallengeAction::Login);
        challenge.claims.transaction_id = "another-transaction".to_owned();
        assert_eq!(
            agent().prove("https://login.example.test", &challenge, || 150),
            Err(ProofError::InvalidServerSignature)
        );
    }

    #[test]
    fn rejects_untrusted_server_signature() {
        let mut challenge = challenge(ChallengeAction::Login);
        let signature: Signature = test_device_key().sign(&challenge.claims.canonical_bytes());
        challenge.server_signature = URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes());
        assert_eq!(
            agent().prove("https://login.example.test", &challenge, || 150),
            Err(ProofError::InvalidServerSignature)
        );
    }

    #[test]
    fn rejects_expired_challenge_and_overlong_lifetime() {
        let mut expired = challenge(ChallengeAction::Login);
        expired.claims.expires_at = 150;
        assert_eq!(
            agent().prove("https://login.example.test", &expired, || 150),
            Err(ProofError::InvalidChallenge)
        );
        expired.claims.expires_at = 281;
        assert_eq!(
            agent().prove("https://login.example.test", &expired, || 150),
            Err(ProofError::InvalidChallenge)
        );
    }

    #[test]
    fn rechecks_expiry_after_confirmation_and_hardware_collection() {
        let time = AtomicU64::new(150);
        assert_eq!(
            agent().prove(
                "https://login.example.test",
                &challenge(ChallengeAction::Login),
                || time.fetch_add(100, Ordering::SeqCst)
            ),
            Err(ProofError::InvalidChallenge)
        );
    }

    #[test]
    fn refuses_first_bind_and_recovery_without_native_confirmation() {
        for action in [ChallengeAction::FirstBind, ChallengeAction::KeyRecovery] {
            assert_eq!(
                agent().prove("https://login.example.test", &challenge(action), || 150),
                Err(ProofError::ConsentUnavailable)
            );
        }
    }

    #[test]
    fn consumes_each_challenge_once() {
        let agent = agent();
        let challenge = challenge(ChallengeAction::Login);
        agent
            .prove("https://login.example.test", &challenge, || 150)
            .unwrap();
        assert_eq!(
            agent.prove("https://login.example.test", &challenge, || 150),
            Err(ProofError::ChallengeReplayed)
        );
    }

    #[test]
    fn concurrent_requests_consume_a_challenge_once() {
        let agent = Arc::new(agent());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let agent = Arc::clone(&agent);
                std::thread::spawn(move || {
                    agent.prove(
                        "https://login.example.test",
                        &challenge(ChallengeAction::Login),
                        || 150,
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(ProofError::ChallengeReplayed))
                .count(),
            7
        );
    }

    #[test]
    fn bounds_and_prunes_challenge_cache() {
        let agent = agent();
        {
            let mut cache = agent.consumed_challenges.lock().unwrap();
            for index in 0..MAX_CONSUMED_CHALLENGES {
                cache.insert(index.to_string(), 200);
            }
        }
        assert_eq!(
            agent.prove(
                "https://login.example.test",
                &challenge(ChallengeAction::Login),
                || 150
            ),
            Err(ProofError::Busy)
        );
        agent
            .consume_challenge(&challenge(ChallengeAction::Login).claims, 201)
            .unwrap();
        assert_eq!(agent.consumed_challenges.lock().unwrap().len(), 1);
    }

    #[test]
    fn validates_origins_and_rejects_unknown_fields() {
        for origin in [
            "https://login.example.test/",
            "https://user@login.example.test",
            "http://login.example.test",
            "null",
            "https://login.example.test/path",
        ] {
            assert!(!is_allowed_origin_format(origin));
        }
        assert!(!is_allowed_origin_format("http://localhost:8080"));
        assert!(!is_allowed_origin_format("https://*.example.test"));
        assert!(is_allowed_origin_format("https://login.example.test"));
        let mut value = serde_json::to_value(challenge(ChallengeAction::Login)).unwrap();
        value["claims"]["untrustedAccountId"] = serde_json::json!("123");
        assert!(serde_json::from_value::<SignedChallenge>(value).is_err());
    }

    #[test]
    fn length_prefixes_and_optional_presence_are_unambiguous() {
        let mut first = Vec::new();
        push_field(&mut first, b"ab");
        push_field(&mut first, b"c");
        let mut second = Vec::new();
        push_field(&mut second, b"a");
        push_field(&mut second, b"bc");
        assert_ne!(first, second);
        first.clear();
        second.clear();
        push_optional(&mut first, &None);
        push_optional(&mut second, &Some(String::new()));
        assert_ne!(first, second);
    }

    #[test]
    fn rejects_unverified_mac_and_placeholder_hardware() {
        let mut hardware = TestKeyStore.hardware_snapshot().unwrap();
        for kind in [
            MacAddressKind::CurrentUnknown,
            MacAddressKind::PrivateCurrent,
            MacAddressKind::Virtual,
        ] {
            hardware.mac_addresses[0].address_kind = kind;
            assert_eq!(
                validate_hardware(&hardware, 150),
                Err(ProofError::HardwareUnavailable)
            );
        }
        hardware.mac_addresses[0].address_kind = MacAddressKind::Permanent;
        hardware.mac_addresses[0].address = "02:11:22:33:44:55".to_owned();
        assert_eq!(
            validate_hardware(&hardware, 150),
            Err(ProofError::HardwareUnavailable)
        );
        let mut placeholder = TestKeyStore.hardware_snapshot().unwrap();
        placeholder.platform_uuid = Some("00000000-0000-0000-0000-000000000000".to_owned());
        assert_eq!(
            validate_hardware(&placeholder, 150),
            Err(ProofError::HardwareUnavailable)
        );
    }

    #[test]
    fn rejects_missing_identifiers_mac_and_stale_hardware() {
        let mut hardware = TestKeyStore.hardware_snapshot().unwrap();
        hardware.platform_uuid = None;
        hardware.serial_number = None;
        assert_eq!(
            validate_hardware(&hardware, 150),
            Err(ProofError::HardwareUnavailable)
        );
        let mut hardware = TestKeyStore.hardware_snapshot().unwrap();
        hardware.mac_addresses.clear();
        assert_eq!(
            validate_hardware(&hardware, 150),
            Err(ProofError::HardwareUnavailable)
        );
        assert_eq!(
            validate_hardware(&TestKeyStore.hardware_snapshot().unwrap(), 400),
            Err(ProofError::HardwareUnavailable)
        );
    }
}
