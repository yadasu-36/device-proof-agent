use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use axum_server::tls_rustls::RustlsConfig;
use keyring::Entry;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use x509_cert::{Certificate, der::Decode};
use zeroize::Zeroizing;

const SERVICE: &str = "org.deviceproof.agent.transport";
const ACCOUNT: &str = "loopback-v1";
type TransportResult<T> = Result<T, Box<dyn Error>>;

fn credential() -> TransportResult<Entry> {
    credential_for(SERVICE, ACCOUNT)
}

pub fn credential_for(service: &str, account: &str) -> TransportResult<Entry> {
    #[cfg(target_os = "macos")]
    if std::env::current_exe()?.starts_with("/Library/Application Support/Device Proof Agent/bin") {
        return Ok(Entry::new_with_target("System", service, account)?);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    return Err("transport identity storage requires macOS or Windows".into());
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    Ok(Entry::new(service, account)?)
}

fn generate_identity() -> TransportResult<Zeroizing<Vec<u8>>> {
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "Device Proof Agent Loopback");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(365);
    let key = KeyPair::generate()?;
    let certificate = params.self_signed(&key)?;
    let der_length = u32::try_from(certificate.der().len())?;
    let mut identity = Zeroizing::new(der_length.to_be_bytes().to_vec());
    identity.extend_from_slice(certificate.der());
    identity.extend_from_slice(&Zeroizing::new(key.serialize_der()));
    Ok(identity)
}

fn parse_identity(identity: &[u8]) -> TransportResult<(&[u8], RustlsConfig)> {
    let (length, encoded) = identity
        .split_at_checked(4)
        .ok_or("missing local identity")?;
    let size = u32::from_be_bytes(length.try_into()?) as usize;
    let (certificate, key) = encoded
        .split_at_checked(size)
        .ok_or("invalid local identity")?;
    #[allow(
        deprecated,
        reason = "ring provides the same supported TLS suites for both MinGW and macOS builds"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.to_vec())],
            PrivatePkcs8KeyDer::from(key.to_vec()).into(),
        )?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((certificate, RustlsConfig::from_config(Arc::new(server))))
}

fn validity(certificate: &[u8], now: u64) -> TransportResult<u64> {
    let validity = Certificate::from_der(certificate)?.tbs_certificate.validity;
    let expiry = validity.not_after.to_unix_duration().as_secs();
    if now < validity.not_before.to_unix_duration().as_secs() || now >= expiry {
        return Err("local certificate outside validity period, check clock or renew TLS".into());
    }
    Ok(expiry)
}

pub fn renewal_due(bytes: &[u8]) -> TransportResult<bool> {
    let validity = Certificate::from_der(bytes)?.tbs_certificate.validity;
    Ok(validity.not_after.to_unix_duration().as_secs() <= crate::unix_time() + 30 * 86400)
}

#[cfg(target_os = "macos")]
pub fn clear_backup() -> TransportResult<()> {
    match credential_for(SERVICE, "loopback-previous")?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "macos")]
pub fn restore(output: &Path) -> TransportResult<()> {
    let backup = Zeroizing::new(credential_for(SERVICE, "loopback-previous")?.get_secret()?);
    let (certificate, _) = parse_identity(&backup)?;
    let mut public =
        tempfile::NamedTempFile::new_in(output.parent().ok_or("missing certificate directory")?)?;
    std::io::Write::write_all(&mut public, certificate)?;
    use std::os::unix::fs::PermissionsExt;
    public
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    credential()?.set_secret(&backup)?;
    public.persist(output)?;
    clear_backup()
}

pub fn initialize(output: &Path, renew: bool) -> TransportResult<()> {
    let entry = credential()?;
    let original = match entry.get_secret() {
        Ok(existing) => Some(Zeroizing::new(existing)),
        Err(keyring::Error::NoEntry) if !renew => None,
        Err(error) => return Err(error.into()),
    };
    if renew {
        let old = original.as_ref().ok_or("missing TLS identity")?;
        let (certificate, _) = parse_identity(old)?;
        if std::fs::read(output)? != certificate {
            return Err("renewal requires the currently exported loopback certificate".into());
        }
    }
    let replacement = if renew || original.is_none() {
        Some(generate_identity()?)
    } else {
        None
    };
    let identity = replacement
        .as_ref()
        .or(original.as_ref())
        .ok_or("missing TLS identity")?;
    let (certificate, _) = parse_identity(identity)?;
    let expiry = validity(certificate, crate::unix_time())?;
    let directory = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    std::io::Write::write_all(&mut temporary, certificate)?;
    temporary.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    if let Some(updated) = &replacement {
        #[cfg(target_os = "macos")]
        if let Some(old) = original.as_ref() {
            let backup = credential_for(SERVICE, "loopback-previous")?;
            if !matches!(backup.get_secret(), Err(keyring::Error::NoEntry)) {
                return Err("resolve pending certificate rotation first".into());
            }
            backup.set_secret(old)?;
        }
        entry.set_secret(updated)?;
    }
    if let Err(error) = temporary.persist(output) {
        if replacement.is_some() {
            if let Some(previous) = original {
                entry.set_secret(&previous)?;
                #[cfg(target_os = "macos")]
                clear_backup()?;
            } else {
                remove()?;
            }
        }
        return Err(error.into());
    }
    tracing::info!(sha256 = %format!("{:x}", Sha256::digest(certificate)), expires_at = expiry, "Exported public loopback certificate");
    Ok(())
}

pub fn remove() -> TransportResult<()> {
    match credential()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub fn load() -> TransportResult<RustlsConfig> {
    let identity = Zeroizing::new(credential()?.get_secret()?);
    let (certificate, config) = parse_identity(&identity)?;
    let now = crate::unix_time();
    if validity(certificate, now)?.saturating_sub(now) < 30 * 86_400 {
        tracing::warn!("Renew and redeploy the loopback certificate within 30 days");
    }
    Ok(config)
}

#[cfg(windows)]
pub fn load_service(directory: &Path) -> TransportResult<RustlsConfig> {
    let sealed = directory.join("loopback.dpapi");
    let exported = directory.join("loopback.cer");
    let identity = if sealed.try_exists()? {
        crate::service::protect(&std::fs::read(&sealed)?, false)?
    } else {
        if exported.try_exists()? {
            return Err("missing service transport identity; repair installation".into());
        }
        let generated = generate_identity()?;
        let encrypted = crate::service::protect(&generated, true)?;
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        std::io::Write::write_all(&mut temporary, &encrypted)?;
        temporary.persist_noclobber(&sealed)?;
        generated
    };
    let (certificate, config) = parse_identity(&identity)?;
    crate::installation::validate_certificate(certificate)?;
    if exported.try_exists()? {
        if std::fs::read(&exported)? != certificate {
            return Err("service certificate does not match the transport identity".into());
        }
    } else {
        std::fs::write(exported, certificate)?;
    }
    if validity(certificate, crate::unix_time())?.saturating_sub(crate::unix_time()) < 30 * 86400 {
        tracing::warn!("Renew the local certificate within 30 days");
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::header::ORIGIN;
    use axum::routing::get;
    use std::time::Duration;

    #[tokio::test]
    async fn loopback_requires_encryption_and_trusted_local_certificate() {
        let identity = generate_identity().unwrap();
        let (certificate, config) = parse_identity(&identity).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let handle = axum_server::Handle::new();
        let app = Router::new().route("/v1/health", get(crate::health));
        let server = axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .handle(handle.clone());
        let task = tokio::spawn(server.serve(app.into_make_service()));
        let endpoint = format!("https://{address}/v1/health");
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert!(client.get(&endpoint).send().await.is_err());
        assert!(
            client
                .get(format!("http://{address}/v1/health"))
                .send()
                .await
                .is_err()
        );
        let trusted = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .add_root_certificate(reqwest::Certificate::from_der(certificate).unwrap())
            .build()
            .unwrap();
        let response = trusted
            .get(endpoint)
            .header(ORIGIN, "https://login.example.test")
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        handle.shutdown();
        task.await.unwrap().unwrap();
    }

    #[test]
    fn refuses_expired_and_not_yet_valid_certificates() {
        let identity = generate_identity().unwrap();
        let (certificate, _) = parse_identity(&identity).unwrap();
        let expiry = validity(certificate, crate::unix_time()).unwrap();
        crate::installation::validate_certificate(certificate).unwrap();
        let mut modified = certificate.to_vec();
        *modified.last_mut().unwrap() ^= 1;
        assert!(crate::installation::validate_certificate(&modified).is_err());
        assert!(validity(certificate, 0).is_err());
        assert!(validity(certificate, expiry - 1).is_ok());
        assert!(validity(certificate, expiry).is_err());
    }

    #[test]
    fn rejects_truncated_or_mismatched_key_material() {
        assert!(parse_identity(&[0, 1, 2]).is_err());
        let mut identity = generate_identity().unwrap();
        let (certificate, _) = parse_identity(&identity).unwrap();
        let length = certificate.len();
        identity.truncate(4 + length);
        identity.extend_from_slice(&Zeroizing::new(
            KeyPair::generate().unwrap().serialize_der(),
        ));
        assert!(parse_identity(&identity).is_err());
    }
}
