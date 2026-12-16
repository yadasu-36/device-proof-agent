use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

pub mod diagnostics;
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
    pub fn requires_confirmation(&self) -> bool {
        matches!(self, Self::KeyRecovery)
    }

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

enum DevicePublicKey {
    P256(VerifyingKey),
    Rsa2048(RsaPublicKey),
}

impl DevicePublicKey {
    fn decode(spki: &[u8], protection: &KeyProtection) -> Result<Self, ProofError> {
        if spki.len() == 294 && *protection == KeyProtection::WindowsTpm2 {
            let key =
                RsaPublicKey::from_public_key_der(spki).map_err(|_| ProofError::InvalidProof)?;
            if key.n().bits() != 2048 || key.e() != &BigUint::from(65537u32) {
                return Err(ProofError::InvalidProof);
            }
            let canonical = key
                .to_public_key_der()
                .map_err(|_| ProofError::InvalidProof)?;
            if canonical.as_bytes() != spki {
                return Err(ProofError::InvalidProof);
            }
            return Ok(Self::Rsa2048(key));
        }
        if spki.len() != 91 {
            return Err(ProofError::InvalidProof);
        }
        VerifyingKey::from_public_key_der(spki)
            .map(Self::P256)
            .map_err(|_| ProofError::InvalidProof)
    }

    fn algorithm(&self) -> &'static str {
        match self {
            Self::P256(_) => "ES256_DER",
            Self::Rsa2048(_) => "RS256",
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), ProofError> {
        match self {
            Self::P256(key) => {
                let signature =
                    Signature::from_der(signature).map_err(|_| ProofError::InvalidProof)?;
                key.verify(message, &signature)
                    .map_err(|_| ProofError::InvalidProof)
            }
            Self::Rsa2048(key) => key
                .verify(
                    Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(message),
                    signature,
                )
                .map_err(|_| ProofError::InvalidProof),
        }
    }
}

impl DeviceProof {
    pub fn verify_for(
        &self,
        expected: &ChallengeClaims,
        trusted_device: &VerifyingKey,
        now: u64,
    ) -> Result<(), ProofError> {
        let public = trusted_device
            .to_public_key_der()
            .map_err(|_| ProofError::InvalidProof)?;
        self.verify_for_spki(expected, public.as_bytes(), now)
    }

    pub fn verify_for_spki(
        &self,
        expected: &ChallengeClaims,
        trusted_spki: &[u8],
        now: u64,
    ) -> Result<(), ProofError> {
        validate_claims(expected, now)?;
        let evidence = &self.payload;
        let device_key = DevicePublicKey::decode(trusted_spki, &evidence.reported_key_protection)?;
        if &evidence.challenge != expected
            || evidence.signature_algorithm != device_key.algorithm()
            || evidence.public_key_spki != URL_SAFE_NO_PAD.encode(trusted_spki)
            || evidence.device_id != hex(&Sha256::digest(trusted_spki))
        {
            return Err(ProofError::InvalidProof);
        }
        validate_hardware(&evidence.hardware, now)?;
        validate_protection(&evidence.reported_key_protection, &evidence.hardware)?;
        let signature = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .map_err(|_| ProofError::InvalidProof)?;
        device_key.verify(&evidence.canonical_bytes(), &signature)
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
    WindowsLegacyCng,
}

impl KeyProtection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MacosSecureEnclave => "macos_secure_enclave",
            Self::WindowsTpm2 => "windows_tpm2",
            Self::WindowsLegacyCng => "windows_legacy_cng",
        }
    }
}

pub struct KeyIdentity {
    pub public_key_spki: Vec<u8>,
    pub protection: KeyProtection,
}

pub trait DeviceKeyStore: Send + Sync {
    fn confirm_user_action(&self, claims: &ChallengeClaims) -> Result<(), KeyStoreError> {
        if claims.action.requires_confirmation() {
            Err(KeyStoreError::ConsentUiUnavailable)
        } else {
            Ok(())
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
    #[error("user denied key recovery")]
    UserDenied,
    #[error("hardware snapshot is unavailable or invalid")]
    HardwareUnavailable,
}

pub struct DeviceAgent<K> {
    allowed_origins: BTreeSet<String>,
    private_http_ports: BTreeSet<u16>,
    signed_intranet: bool,
    protocol_version: u8,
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
        Self::configured(allowed_origins, server_challenge_key, key_store, 1, false)
    }

    pub fn new_native(
        allowed_origins: impl IntoIterator<Item = String>,
        server_challenge_key: VerifyingKey,
        key_store: K,
    ) -> Result<Self, ProofError> {
        Self::configured(allowed_origins, server_challenge_key, key_store, 2, false)
    }

    /// Only the verification window can opt in to changing intranet addresses.
    /// The signed challenge must still match the browser origin verbatim.
    pub fn new_window(
        allowed_origins: impl IntoIterator<Item = String>,
        private_http_ports: &[u16],
        server_challenge_key: VerifyingKey,
        key_store: K,
    ) -> Result<Self, ProofError> {
        let mut agent = Self::new_native(allowed_origins, server_challenge_key, key_store)?;
        for &port in private_http_ports {
            if port == 0 || !agent.private_http_ports.insert(port) {
                return Err(ProofError::OriginDenied);
            }
        }
        Ok(agent)
    }

    /// A paired window must authenticate the exact intranet origin on every port.
    /// This mode cannot be selected by a message from a web page.
    pub fn new_signed_window(
        allowed_origins: impl IntoIterator<Item = String>,
        server_challenge_key: VerifyingKey,
        key_store: K,
    ) -> Result<Self, ProofError> {
        Self::configured(allowed_origins, server_challenge_key, key_store, 2, true)
    }

    pub fn requires_site_proof(&self, origin: &str) -> bool {
        let Some(url) = http_origin(origin) else {
            return false;
        };
        // http_origin accepts only canonical private IPv4 or local loopback.
        loopback_host(&url)
            || self.signed_intranet
            || (!self.private_http_ports.is_empty()
                && self.private_http_ports.contains(&url.port().unwrap_or(80)))
    }

    pub fn accepts_origin(&self, origin: &str) -> bool {
        self.allowed_origins.contains(origin) || self.requires_site_proof(origin)
    }

    pub fn verify_site(
        &self,
        origin: &str,
        path: &str,
        context: &str,
        signature: &str,
    ) -> Result<(), ProofError> {
        if !self.requires_site_proof(origin) {
            return Err(ProofError::OriginDenied);
        }
        let message = format!("DPA-WINDOW-SITE-V1\0{origin}\0{path}\0{context}");
        self.verify_server_signature(message.as_bytes(), signature)
    }

    fn verify_server_signature(&self, message: &[u8], encoded: &str) -> Result<(), ProofError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| ProofError::InvalidServerSignature)?;
        let signature =
            Signature::from_der(&bytes).map_err(|_| ProofError::InvalidServerSignature)?;
        self.server_challenge_key
            .verify(message, &signature)
            .map_err(|_| ProofError::InvalidServerSignature)
    }

    fn configured(
        allowed_origins: impl IntoIterator<Item = String>,
        server_challenge_key: VerifyingKey,
        key_store: K,
        protocol_version: u8,
        signed_intranet: bool,
    ) -> Result<Self, ProofError> {
        let allowed_origins: BTreeSet<String> = allowed_origins.into_iter().collect();
        if (allowed_origins.is_empty() && !signed_intranet)
            || allowed_origins.iter().any(|origin| {
                // Never let fixed registration skip the loopback site signature.
                !valid_origin_for(protocol_version, origin)
                    || http_origin(origin).is_some_and(|url| signed_intranet || loopback_host(&url))
            })
        {
            return Err(ProofError::OriginDenied);
        }
        Ok(Self {
            allowed_origins,
            private_http_ports: BTreeSet::new(),
            signed_intranet,
            protocol_version,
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
        if !self.accepts_origin(request_origin)
            || challenge.claims.origin != request_origin
            || challenge.claims.protocol_version != self.protocol_version
        {
            return Err(ProofError::OriginDenied);
        }
        let started_at = now();
        validate_claims(&challenge.claims, started_at)?;
        self.verify_server_signature(
            &challenge.claims.canonical_bytes(),
            &challenge.server_signature,
        )?;
        diagnostics::ok("challenge.verify", "signature_valid");
        self.consume_challenge(&challenge.claims, started_at)?;
        if challenge.claims.action.requires_confirmation() {
            self.key_store
                .confirm_user_action(&challenge.claims)
                .map_err(map_consent_error)?;
            validate_claims(&challenge.claims, now())?;
        }
        let identity = self
            .key_store
            .identity(&challenge.claims.action)
            .map_err(|_| {
                diagnostics::fail("key.identity", "open_failed");
                ProofError::KeyStoreUnavailable
            })?;
        diagnostics::ok("key.identity", identity.protection.as_str());
        let device_key = DevicePublicKey::decode(&identity.public_key_spki, &identity.protection)
            .map_err(|_| {
            diagnostics::fail("key.identity", "invalid_public_key");
            ProofError::KeyStoreUnavailable
        })?;
        let hardware = self.key_store.hardware_snapshot().map_err(|_| {
            diagnostics::fail("hardware", "collection_failed");
            ProofError::HardwareUnavailable
        })?;
        let signing_time = now();
        validate_claims(&challenge.claims, signing_time)?;
        validate_hardware(&hardware, signing_time).inspect_err(|_| {
            let code = if hardware.platform_uuid.is_none() && hardware.serial_number.is_none() {
                "missing_identifiers"
            } else if !hardware
                .mac_addresses
                .iter()
                .any(|a| a.address_kind == MacAddressKind::Permanent)
            {
                "missing_permanent_adapter"
            } else {
                "invalid_snapshot"
            };
            diagnostics::fail("hardware", code);
        })?;
        validate_protection(&identity.protection, &hardware)
            .inspect_err(|_| diagnostics::fail("hardware", "provider_mismatch"))?;
        diagnostics::ok("hardware", "validated");
        let payload = DeviceEvidence {
            challenge: challenge.claims.clone(),
            device_id: hex(&Sha256::digest(&identity.public_key_spki)),
            public_key_spki: URL_SAFE_NO_PAD.encode(&identity.public_key_spki),
            signature_algorithm: device_key.algorithm().to_owned(),
            reported_key_protection: identity.protection,
            hardware,
        };
        let message = payload.canonical_bytes();
        let signature_bytes = self.key_store.sign_device_proof(&message).map_err(|_| {
            diagnostics::fail("device.sign", "sign_failed");
            ProofError::KeyStoreUnavailable
        })?;
        diagnostics::ok("device.sign", "signed");
        device_key.verify(&message, &signature_bytes).map_err(|_| {
            diagnostics::fail("device.verify", "invalid_signature");
            ProofError::KeyStoreUnavailable
        })?;
        diagnostics::ok("device.verify", "signature_valid");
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
    let valid_nonce = match claims.protocol_version {
        1 => (32..=64).contains(&nonce.len()),
        // Server randomness followed by the browser's 32-byte document binding.
        2 => {
            nonce.len() == 64
                && !claims.action.requires_confirmation()
                && claims.expires_at.saturating_sub(claims.issued_at) <= 90
        }
        _ => false,
    };
    if !valid_nonce
        || !bounded_text(&claims.challenge_id, 128)
        || !bounded_text(&claims.transaction_id, 128)
        || !bounded_text(&claims.account_display, 256)
        || !hashes_valid
        || claims.origin.len() > 512
        || !valid_origin_for(claims.protocol_version, &claims.origin)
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
        (KeyProtection::MacosSecureEnclave, "macos")
        | (KeyProtection::WindowsTpm2 | KeyProtection::WindowsLegacyCng, "windows") => Ok(()),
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

fn loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    }
}

// Use the browser's serialized origin. Do not resolve arbitrary hostnames to
// decide whether a site is local, or accept aliases with a different spelling.
fn http_origin(origin: &str) -> Option<Url> {
    if origin.len() > 512 || !origin.starts_with("http://") {
        return None;
    }
    let url = Url::parse(origin).ok()?;
    if url.port() == Some(0) || url.origin().ascii_serialization() != origin {
        return None;
    }
    let intranet = matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_private());
    (intranet || loopback_host(&url)).then_some(url)
}

fn valid_origin_for(version: u8, origin: &str) -> bool {
    match version {
        1 => is_allowed_origin_format(origin),
        2 if origin.len() <= 512 => {
            is_allowed_origin_format(origin) || http_origin(origin).is_some()
        }
        _ => false,
    }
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
        fn confirm_user_action(&self, claims: &ChallengeClaims) -> Result<(), KeyStoreError> {
            assert_eq!(claims.action, ChallengeAction::KeyRecovery);
            Err(KeyStoreError::ConsentUiUnavailable)
        }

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
    fn private_http_is_opt_in_and_site_signatures_are_window_specific() {
        let server = test_server_key();
        let fixed = ["https://login.example.test".to_owned()];
        let window = DeviceAgent::new_window(
            fixed.clone(),
            &[80, 8012],
            *server.verifying_key(),
            TestKeyStore,
        )
        .unwrap();
        let native =
            DeviceAgent::new_native(fixed.clone(), *server.verifying_key(), TestKeyStore).unwrap();
        let context = URL_SAFE_NO_PAD.encode([23; 32]);
        let path = "/nccloud/resources/uap/rbac/login/main/index.html";
        for site in [
            "http://10.22.0.8:8012",
            "http://172.16.20.7:8012",
            "http://172.31.2.99:8012",
            "http://192.168.27.8",
        ] {
            assert!(window.requires_site_proof(site));
            assert!(!native.accepts_origin(site));
            let message = format!("DPA-WINDOW-SITE-V1\0{site}\0{path}\0{context}");
            let signature: Signature = server.sign(message.as_bytes());
            let encoded = URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes());
            window.verify_site(site, path, &context, &encoded).unwrap();
            assert!(
                window
                    .verify_site(site, "/other", &context, &encoded)
                    .is_err()
            );
            assert!(window.verify_site(site, path, "other", &encoded).is_err());
            assert!(
                window
                    .verify_site("http://10.3.2.1:8012", path, &context, &encoded)
                    .is_err()
            );
        }
        for invalid in [
            "http://10.0.0.1:8013",
            "http://10.0.0.1:80",
            "http://10.0.0.1:8012/",
            "http://10.0.0.1.example.test:8012",
            "http://172.15.0.1:8012",
            "http://172.32.0.1:8012",
            "http://169.254.1.1:8012",
            "http://8.8.8.8:8012",
            "http://0x0a000001:8012",
            "https://192.168.27.8:8012",
        ] {
            assert!(!window.accepts_origin(invalid), "{invalid}");
        }
        assert!(window.accepts_origin(&fixed[0]));
        assert!(!window.requires_site_proof(&fixed[0]));
    }

    #[test]
    fn signed_intranet_binds_the_browser_port_without_a_deployment_list() {
        let server = test_server_key();
        let window =
            DeviceAgent::new_signed_window(Vec::new(), *server.verifying_key(), TestKeyStore)
                .unwrap();
        let path = "/nccloud/resources/uap/rbac/login/main/index.html";
        let context = URL_SAFE_NO_PAD.encode([17; 32]);
        for origin in [
            "http://192.168.20.9",
            "http://172.22.0.4:60201",
            "http://10.8.1.17:9443",
        ] {
            assert!(window.requires_site_proof(origin));
            let message = format!("DPA-WINDOW-SITE-V1\0{origin}\0{path}\0{context}");
            let signature: Signature = server.sign(message.as_bytes());
            let encoded = URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes());
            window
                .verify_site(origin, path, &context, &encoded)
                .unwrap();
            let mut other = Url::parse(origin).unwrap();
            other.set_port(Some(8111)).unwrap();
            assert!(
                window
                    .verify_site(
                        &other.origin().ascii_serialization(),
                        path,
                        &context,
                        &encoded
                    )
                    .is_err()
            );
        }
        for invalid in [
            "http://10.1.1.1:0",
            "http://10.1.1.1:65536",
            "http://172.32.1.4:5000",
            "http://192.168.1.4.example.test:9000",
            "http://192.168.1.4:9000/login",
            "https://unregistered.example.test",
        ] {
            assert!(!window.accepts_origin(invalid));
        }
        assert!(
            DeviceAgent::new_native(Vec::new(), *server.verifying_key(), TestKeyStore).is_err()
        );
    }

    #[test]
    fn loopback_uses_the_actual_port_and_requires_an_exact_site_signature() {
        let server = test_server_key();
        let window = DeviceAgent::new_window(
            ["https://login.example.test".to_owned()],
            &[19080],
            *server.verifying_key(),
            TestKeyStore,
        )
        .unwrap();
        let ip = "http://127.0.0.1:8012";
        let name = "http://localhost:8012";
        let loopback_only = DeviceAgent::new_window(
            ["https://login.example.test".to_owned()],
            &[],
            *server.verifying_key(),
            TestKeyStore,
        )
        .unwrap();
        for site in [
            ip,
            name,
            "http://localhost",
            "http://127.2.3.4:3100",
            "http://[::1]:9100",
            "http://localhost:5173",
        ] {
            assert!(loopback_only.accepts_origin(site));
            assert!(window.requires_site_proof(site));
            assert!(
                DeviceAgent::new_native([site.to_owned()], *server.verifying_key(), TestKeyStore)
                    .is_err()
            );
            let message = format!("DPA-WINDOW-SITE-V1\0{site}\0/login.html\0context");
            let signature: Signature = server.sign(message.as_bytes());
            let encoded = URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes());
            window
                .verify_site(site, "/login.html", "context", &encoded)
                .unwrap();
            assert!(
                window
                    .verify_site("http://localhost:9377", "/login.html", "context", &encoded)
                    .is_err()
            );
            let other = if site == ip { name } else { ip };
            assert!(
                window
                    .verify_site(other, "/login.html", "context", &encoded)
                    .is_err()
            );
        }
        for invalid in [
            "http://127.0.0.1.example.test:8012",
            "http://127.1:8012",
            "http://localhost.:8012",
            "http://localhost.example.test:8012",
            "http://localhost:0",
            "http://[::2]:8012",
            "http://localhost:65536",
            "http://localhost:8012/",
            "http://10.0.0.1:8012",
        ] {
            assert!(!window.accepts_origin(invalid), "{invalid}");
        }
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
    fn first_bind_automatically_proves_both_login_modes_without_a_confirmation_ui() {
        for mode in [LoginMode::Password, LoginMode::LinkQr] {
            let agent = agent();
            let mut request = challenge(ChallengeAction::FirstBind);
            request.claims.login_mode = mode;
            sign_challenge(&mut request);
            let proof = agent
                .prove(&request.claims.origin, &request, || 150)
                .unwrap();
            let secret = recipient_secret();
            let sealed =
                envelope::SealedProof::encrypt(&proof, &secret.public_key().into()).unwrap();
            assert_eq!(
                sealed
                    .open_for_enrollment(&secret, &request.claims, 150)
                    .unwrap(),
                proof
            );
            assert_eq!(
                agent.prove(&request.claims.origin, &request, || 150),
                Err(ProofError::ChallengeReplayed)
            );
        }
    }

    #[test]
    fn cannot_turn_an_existing_login_into_automatic_enrollment() {
        let mut request = challenge(ChallengeAction::Login);
        request.claims.action = ChallengeAction::FirstBind;
        assert_eq!(
            agent().prove(&request.claims.origin, &request, || 150),
            Err(ProofError::InvalidServerSignature)
        );
    }

    #[test]
    fn recovery_still_requires_native_confirmation() {
        let request = challenge(ChallengeAction::KeyRecovery);
        assert_eq!(
            agent().prove(&request.claims.origin, &request, || 150),
            Err(ProofError::ConsentUnavailable)
        );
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
