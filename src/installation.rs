use std::collections::BTreeSet;
use std::error::Error;
use std::path::Path;
use std::time::Duration;

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::DecodePublicKey;
use reqwest::header::{ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN};
use reqwest::tls::TlsInfo;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName, name::GeneralName,
};

use crate::install_state::{InstallStateResult, ReleaseRecord, validate_digest};
use crate::{AgentConfig, LOCAL_ADDRESS};

type Check = Result<(), Box<dyn Error>>;
#[allow(dead_code)]
type CheckResult<T> = Result<T, Box<dyn Error>>;

pub fn verify_device_key_signature(
    public_key_spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Check {
    let key = VerifyingKey::from_public_key_der(public_key_spki)?;
    let signature = Signature::from_der(signature)?;
    key.verify(message, &signature)?;
    Ok(())
}

#[allow(dead_code)]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[allow(dead_code)]
pub fn sha256_file(path: &Path) -> CheckResult<String> {
    Ok(sha256_bytes(&std::fs::read(path)?))
}

#[allow(dead_code)]
pub fn validate_release_record(record: &ReleaseRecord) -> InstallStateResult<()> {
    record.validate()?;
    validate_digest(&record.package_sha256)?;
    validate_digest(&record.binary_sha256)?;
    validate_digest(&record.config_sha256)?;
    Ok(())
}

pub fn validate_upgrade(next: &AgentConfig, previous: &Path) -> Check {
    let bytes = std::fs::read(previous)?;
    if bytes.len() > 16384 {
        return Err("previous configuration exceeds 16 KiB".into());
    }
    let old: AgentConfig = serde_json::from_slice(&bytes)?;
    if old.allowed_origins.is_empty()
        && old.challenge_public_key.is_empty()
        && old.proof_encryption_public_key.is_empty()
        && old.updates.is_none()
    {
        return Ok(());
    }
    let update_key_changed = old.updates.as_ref().is_some_and(|old_update| {
        next.updates.as_ref().map(|entry| &entry.release_public_key)
            != Some(&old_update.release_public_key)
    });
    if !old.allowed_origins.is_subset(&next.allowed_origins)
        || old.challenge_public_key != next.challenge_public_key
        || old.proof_encryption_public_key != next.proof_encryption_public_key
        || update_key_changed
    {
        return Err("existing configuration belongs to a different deployment; verify origins and public keys".into());
    }
    old.into_state()?;
    Ok(())
}

pub fn validate_certificate(bytes: &[u8]) -> Check {
    let cert = Certificate::from_der(bytes)?;
    let fields = &cert.tbs_certificate;
    let now = crate::unix_time();
    let (_, names) = fields
        .get::<SubjectAltName>()?
        .ok_or("missing loopback names")?;
    let (_, usage) = fields
        .get::<KeyUsage>()?
        .ok_or("missing certificate usage")?;
    let (_, purposes) = fields
        .get::<ExtendedKeyUsage>()?
        .ok_or("missing server purpose")?;
    if fields.issuer != fields.subject
        || fields.subject.to_string() != "CN=Device Proof Agent Loopback"
        || fields.validity.not_before.to_unix_duration().as_secs() > now
        || fields.validity.not_after.to_unix_duration().as_secs() <= now
        || fields
            .get::<BasicConstraints>()?
            .is_some_and(|(_, constraints)| constraints.ca)
        || usage.0 != KeyUsages::DigitalSignature
        || purposes.0.len() != 1
        || purposes.0[0].to_string() != "1.3.6.1.5.5.7.3.1"
        || names.0.len() != 2
        || !names
            .0
            .iter()
            .any(|name| matches!(name, GeneralName::IpAddress(ip) if ip.as_bytes() == [127,0,0,1]))
        || !names
            .0
            .iter()
            .any(|name| matches!(name, GeneralName::DnsName(dns) if dns.as_str() == "localhost"))
    {
        return Err("expected a valid loopback-only HTTPS server certificate".into());
    }
    let key = VerifyingKey::from_public_key_der(&fields.subject_public_key_info.to_der()?)?;
    let signature = Signature::from_der(cert.signature.as_bytes().ok_or("invalid signature")?)?;
    key.verify(&fields.to_der()?, &signature)?;
    Ok(())
}

pub async fn verify_service(origins: &BTreeSet<String>, path: &Path) -> Check {
    let certificate = std::fs::read(path)?;
    validate_certificate(&certificate)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()?;
    for origin in origins {
        for route in ["health", "device/capabilities"] {
            let response = client
                .get(format!("https://{LOCAL_ADDRESS}/v1/{route}"))
                .header(ORIGIN, origin)
                .send()
                .await?;
            if response.status() != 200
                || response
                    .headers()
                    .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                    .and_then(|value| value.to_str().ok())
                    != Some(origin.as_str())
                || response
                    .extensions()
                    .get::<TlsInfo>()
                    .and_then(TlsInfo::peer_certificate)
                    != Some(certificate.as_slice())
            {
                return Err("unexpected local certificate, port owner or origin response".into());
            }
            let data: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
            if route == "health" {
                if data["status"] != "running" || data["version"] != env!("CARGO_PKG_VERSION") {
                    return Err("incorrect local service version or status".into());
                }
            } else if data["protocolVersion"] != 1
                || data["firstBindRequiresConfirmation"] != false
                || data["proofEncryption"] != "HPKE-P256-HKDF-SHA256-AES256GCM"
                || data["deviceKeyStore"] == "unavailable"
                || data["platform"] != std::env::consts::OS
                || data["architecture"] != std::env::consts::ARCH
            {
                return Err("unsupported device key provider or proof protocol".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};
    use p256::pkcs8::EncodePublicKey;

    #[test]
    fn verifies_device_key_signature_and_rejects_modified_message() {
        let signing_key = SigningKey::from_slice(&[7; 32]).unwrap();
        let public_key = signing_key.verifying_key().to_public_key_der().unwrap();
        let message = b"DPA-DEVICE-KEY-CHECK-V1";
        let signature: Signature = signing_key.sign(message);

        verify_device_key_signature(
            public_key.as_bytes(),
            message,
            signature.to_der().as_bytes(),
        )
        .unwrap();
        assert!(
            verify_device_key_signature(
                public_key.as_bytes(),
                b"DPA-DEVICE-KEY-CHECK-V1-modified",
                signature.to_der().as_bytes()
            )
            .is_err()
        );
    }
}
