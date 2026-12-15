use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;
use url::Url;

const MANIFEST_LIMIT: usize = 128 * 1024;
const PACKAGE_LIMIT: u64 = 512 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateConfig {
    pub manifest_url: String,
    pub release_public_key: String,
    pub cache_directory: PathBuf,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u8,
    pub version: Version,
    pub platform: String,
    pub architecture: String,
    pub package_format: PackageFormat,
    pub package_url: String,
    pub package_sha256: String,
    pub package_size: u64,
    pub minimum_protocol: u8,
    pub maximum_protocol: u8,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackageFormat {
    Pkg,
    Exe,
    Msi,
}

impl PackageFormat {
    fn extension(&self) -> &'static str {
        match self {
            Self::Pkg => ".pkg",
            Self::Exe => ".exe",
            Self::Msi => ".msi",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedReleaseManifest {
    pub payload: String,
    pub signature: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    pub current_version: String,
    pub available_version: Option<String>,
    pub installation_in_progress: bool,
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("update configuration is invalid")]
    InvalidConfiguration,
    #[error("release manifest signature is invalid")]
    InvalidSignature,
    #[error("release manifest is expired, incompatible or malformed")]
    InvalidManifest,
    #[error("the release would downgrade or reinstall the running version")]
    VersionRejected,
    #[error("update download failed")]
    DownloadFailed,
    #[error("downloaded package integrity validation failed")]
    IntegrityFailed,
    #[error("update is already in progress")]
    Busy,
    #[error("check for a signed compatible update first")]
    NoUpdate,
    #[error("installer could not be opened")]
    InstallerFailed,
    #[error("update cache operation failed")]
    CacheFailed,
}

pub struct UpdateManager {
    config: UpdateConfig,
    public_key: VerifyingKey,
    current_version: Version,
    client: reqwest::Client,
    latest: Mutex<Option<ReleaseManifest>>,
    installing: Mutex<()>,
}

impl UpdateManager {
    pub fn new(config: UpdateConfig, current_version: Version) -> Result<Self, UpdateError> {
        https_url(&config.manifest_url).map_err(|_| UpdateError::InvalidConfiguration)?;
        if !config.cache_directory.is_absolute() {
            return Err(UpdateError::InvalidConfiguration);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(&config.release_public_key)
            .map_err(|_| UpdateError::InvalidConfiguration)?;
        let public_key = VerifyingKey::from_public_key_der(&bytes)
            .map_err(|_| UpdateError::InvalidConfiguration)?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|_| UpdateError::InvalidConfiguration)?;
        Ok(Self {
            config,
            public_key,
            current_version,
            client,
            latest: Mutex::new(None),
            installing: Mutex::new(()),
        })
    }

    pub async fn status(&self) -> UpdateStatus {
        UpdateStatus {
            current_version: self.current_version.to_string(),
            available_version: self
                .latest
                .lock()
                .await
                .as_ref()
                .filter(|release| release.expires_at > current_time())
                .map(|release| release.version.to_string()),
            installation_in_progress: self.installing.try_lock().is_err(),
        }
    }

    pub async fn check(&self) -> Result<UpdateStatus, UpdateError> {
        let mut response = self
            .client
            .get(&self.config.manifest_url)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|_| UpdateError::DownloadFailed)?;
        if response.status() != reqwest::StatusCode::OK
            || response
                .content_length()
                .is_some_and(|size| size > MANIFEST_LIMIT as u64)
        {
            return Err(UpdateError::DownloadFailed);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| UpdateError::DownloadFailed)?
        {
            if bytes.len().saturating_add(chunk.len()) > MANIFEST_LIMIT {
                return Err(UpdateError::InvalidManifest);
            }
            bytes.extend_from_slice(&chunk);
        }
        let envelope: SignedReleaseManifest =
            serde_json::from_slice(&bytes).map_err(|_| UpdateError::InvalidManifest)?;
        let verified = verify_manifest(
            &envelope,
            &self.public_key,
            &self.current_version,
            std::env::consts::OS,
            std::env::consts::ARCH,
            current_time(),
        );
        if matches!(verified, Err(UpdateError::VersionRejected)) {
            return Ok(self.status().await);
        }
        let release = verified?;
        let mut latest = self.latest.lock().await;
        if latest.as_ref().is_none_or(|existing| {
            existing.expires_at <= current_time() || existing.version <= release.version
        }) {
            *latest = Some(release);
        }
        drop(latest);
        Ok(self.status().await)
    }

    pub async fn install(&self, expected_version: &str) -> Result<(), UpdateError> {
        let _permit = self.installing.try_lock().map_err(|_| UpdateError::Busy)?;
        let release = self
            .latest
            .lock()
            .await
            .as_ref()
            .filter(|release| release.version.to_string() == expected_version)
            .cloned()
            .ok_or(UpdateError::NoUpdate)?;
        validate_release(
            &release,
            &self.current_version,
            std::env::consts::OS,
            std::env::consts::ARCH,
            current_time(),
        )?;
        ensure_cache(&self.config.cache_directory)?;
        let mut file = tempfile::Builder::new()
            .prefix("dpa-update-")
            .suffix(release.package_format.extension())
            .tempfile_in(&self.config.cache_directory)
            .map_err(|_| UpdateError::CacheFailed)?;
        let mut response = self
            .client
            .get(&release.package_url)
            .send()
            .await
            .map_err(|_| UpdateError::DownloadFailed)?;
        if response.status() != reqwest::StatusCode::OK
            || response
                .content_length()
                .is_some_and(|size| size != release.package_size)
        {
            return Err(UpdateError::IntegrityFailed);
        }
        let mut received = 0_u64;
        let mut hash = Sha256::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| UpdateError::DownloadFailed)?
        {
            received = received.saturating_add(chunk.len() as u64);
            if received > release.package_size {
                return Err(UpdateError::IntegrityFailed);
            }
            file.write_all(&chunk)
                .map_err(|_| UpdateError::CacheFailed)?;
            hash.update(&chunk);
        }
        if received != release.package_size
            || crate::hex(&hash.finalize()) != release.package_sha256
        {
            return Err(UpdateError::IntegrityFailed);
        }
        validate_release(
            &release,
            &self.current_version,
            std::env::consts::OS,
            std::env::consts::ARCH,
            current_time(),
        )?;
        file.as_file()
            .sync_all()
            .map_err(|_| UpdateError::CacheFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o644))
                .map_err(|_| UpdateError::CacheFailed)?;
        }
        let (handle, path) = file.keep().map_err(|_| UpdateError::CacheFailed)?;
        drop(handle);
        let format = release.package_format;
        let installer_path = path.clone();
        let outcome =
            tokio::task::spawn_blocking(move || open_installer(&installer_path, &format)).await;
        if !matches!(outcome, Ok(Ok(()))) {
            let _ = std::fs::remove_file(&path);
            return Err(UpdateError::InstallerFailed);
        }
        let mut latest = self.latest.lock().await;
        if latest
            .as_ref()
            .is_some_and(|entry| entry.version == release.version)
        {
            *latest = None;
        }
        Ok(())
    }
}

pub fn verify_manifest(
    envelope: &SignedReleaseManifest,
    public_key: &VerifyingKey,
    current_version: &Version,
    platform: &str,
    architecture: &str,
    now: u64,
) -> Result<ReleaseManifest, UpdateError> {
    if envelope.payload.len() > MANIFEST_LIMIT || envelope.signature.len() > 256 {
        return Err(UpdateError::InvalidManifest);
    }
    let payload = URL_SAFE_NO_PAD
        .decode(&envelope.payload)
        .map_err(|_| UpdateError::InvalidManifest)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .map_err(|_| UpdateError::InvalidSignature)?;
    let signature =
        Signature::from_der(&signature_bytes).map_err(|_| UpdateError::InvalidSignature)?;
    let mut message = b"DPA-AGENT-UPDATE-V1\0".to_vec();
    message.extend_from_slice(&payload);
    public_key
        .verify(&message, &signature)
        .map_err(|_| UpdateError::InvalidSignature)?;
    let release = serde_json::from_slice::<ReleaseManifest>(&payload)
        .map_err(|_| UpdateError::InvalidManifest)?;
    validate_release(&release, current_version, platform, architecture, now)?;
    Ok(release)
}

fn validate_release(
    release: &ReleaseManifest,
    current: &Version,
    platform: &str,
    architecture: &str,
    now: u64,
) -> Result<(), UpdateError> {
    let universal_mac = platform == "macos"
        && release.architecture == "universal2"
        && matches!(architecture, "x86_64" | "aarch64");
    let format_matches = matches!(
        (platform, &release.package_format),
        ("macos", PackageFormat::Pkg) | ("windows", PackageFormat::Exe | PackageFormat::Msi)
    );
    let hash_valid = release.package_sha256.len() == 64
        && release
            .package_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if release.schema_version != 1
        || release.platform != platform
        || (!universal_mac && release.architecture != architecture)
        || !format_matches
        || !hash_valid
        || release.package_size == 0
        || release.package_size > PACKAGE_LIMIT
        || release.minimum_protocol > 1
        || release.maximum_protocol < 1
        || release.minimum_protocol > release.maximum_protocol
        || release.issued_at > now.saturating_add(30)
        || release.expires_at <= now
        || release.expires_at <= release.issued_at
    {
        return Err(UpdateError::InvalidManifest);
    }
    https_url(&release.package_url)?;
    if !release.version.cmp_precedence(current).is_gt() {
        return Err(UpdateError::VersionRejected);
    }
    Ok(())
}

fn https_url(value: &str) -> Result<Url, UpdateError> {
    let url = Url::parse(value).map_err(|_| UpdateError::InvalidManifest)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(UpdateError::InvalidManifest);
    }
    Ok(url)
}

fn ensure_cache(path: &Path) -> Result<(), UpdateError> {
    if !path.is_absolute() {
        return Err(UpdateError::CacheFailed);
    }
    let mut parent = PathBuf::new();
    for component in path.components() {
        parent.push(component);
        match std::fs::symlink_metadata(&parent) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(UpdateError::CacheFailed);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(UpdateError::CacheFailed),
        }
    }
    std::fs::create_dir_all(path).map_err(|_| UpdateError::CacheFailed)
}

fn open_installer(path: &Path, format: &PackageFormat) -> Result<(), UpdateError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        if *format != PackageFormat::Pkg {
            return Err(UpdateError::InstallerFailed);
        }
        let user = std::fs::metadata("/dev/console")
            .map_err(|_| UpdateError::InstallerFailed)?
            .uid();
        if user == 0 {
            return Err(UpdateError::InstallerFailed);
        }
        let mut command = Command::new("/usr/bin/open");
        if std::fs::metadata(path)
            .map_err(|_| UpdateError::InstallerFailed)?
            .uid()
            == 0
        {
            command = Command::new("/bin/launchctl");
            command.args([
                "asuser",
                &user.to_string(),
                "/usr/bin/sudo",
                "-n",
                "-u",
                &format!("#{user}"),
                "/usr/bin/open",
            ]);
        }
        if command
            .arg(path)
            .status()
            .map_err(|_| UpdateError::InstallerFailed)?
            .success()
        {
            return Ok(());
        }
        Err(UpdateError::InstallerFailed)
    }
    #[cfg(target_os = "windows")]
    {
        let mut command = match format {
            PackageFormat::Exe => Command::new(path),
            PackageFormat::Msi => {
                let mut command = Command::new("msiexec.exe");
                command.arg("/i").arg(path);
                command
            }
            PackageFormat::Pkg => return Err(UpdateError::InstallerFailed),
        };
        command.spawn().map_err(|_| UpdateError::InstallerFailed)?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (path, format);
        Err(UpdateError::InstallerFailed)
    }
}

fn current_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    fn release() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: 1,
            version: Version::new(0, 2, 0),
            platform: "macos".to_owned(),
            architecture: "universal2".to_owned(),
            package_format: PackageFormat::Pkg,
            package_url: "https://updates.example.test/agent.pkg".to_owned(),
            package_sha256: "a".repeat(64),
            package_size: 1024,
            minimum_protocol: 1,
            maximum_protocol: 1,
            issued_at: 100,
            expires_at: 300,
        }
    }

    fn signed(release: &ReleaseManifest, key: &SigningKey) -> SignedReleaseManifest {
        let payload = serde_json::to_vec(release).unwrap();
        let mut message = b"DPA-AGENT-UPDATE-V1\0".to_vec();
        message.extend_from_slice(&payload);
        let signature: Signature = key.sign(&message);
        SignedReleaseManifest {
            payload: URL_SAFE_NO_PAD.encode(payload),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        }
    }

    #[test]
    fn universal_package_is_valid_for_both_mac_architectures() {
        let key = SigningKey::from_slice(&[19; 32]).unwrap();
        let manifest = signed(&release(), &key);
        for arch in ["aarch64", "x86_64"] {
            assert!(
                verify_manifest(
                    &manifest,
                    key.verifying_key(),
                    &Version::new(0, 1, 0),
                    "macos",
                    arch,
                    150
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn rejects_tampered_hash_and_untrusted_signer() {
        let key = SigningKey::from_slice(&[19; 32]).unwrap();
        let another = SigningKey::from_slice(&[21; 32]).unwrap();
        let mut envelope = signed(&release(), &key);
        assert!(matches!(
            verify_manifest(
                &envelope,
                another.verifying_key(),
                &Version::new(0, 1, 0),
                "macos",
                "aarch64",
                150
            ),
            Err(UpdateError::InvalidSignature)
        ));
        let mut changed = release();
        changed.package_sha256 = "b".repeat(64);
        envelope.payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed).unwrap());
        assert!(matches!(
            verify_manifest(
                &envelope,
                key.verifying_key(),
                &Version::new(0, 1, 0),
                "macos",
                "aarch64",
                150
            ),
            Err(UpdateError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_downgrade_expiry_architecture_and_wrong_package_type() {
        let current = Version::new(0, 2, 0);
        assert!(matches!(
            validate_release(&release(), &current, "macos", "aarch64", 150),
            Err(UpdateError::VersionRejected)
        ));
        for (platform, arch, now) in [
            ("windows", "x86_64", 150),
            ("macos", "arm", 150),
            ("macos", "aarch64", 300),
        ] {
            assert!(
                validate_release(&release(), &Version::new(0, 1, 0), platform, arch, now).is_err()
            );
        }
        let mut release = release();
        release.package_format = PackageFormat::Exe;
        assert!(
            validate_release(&release, &Version::new(0, 1, 0), "macos", "aarch64", 150).is_err()
        );
    }

    #[test]
    fn checks_protocol_and_https_and_windows_package() {
        let mut release = release();
        release.minimum_protocol = 2;
        assert!(
            validate_release(&release, &Version::new(0, 1, 0), "macos", "aarch64", 150).is_err()
        );
        release.minimum_protocol = 1;
        release.package_url = "http://updates.example.test/agent.pkg".to_owned();
        assert!(
            validate_release(&release, &Version::new(0, 1, 0), "macos", "aarch64", 150).is_err()
        );
        release.platform = "windows".to_owned();
        release.architecture = "x86_64".to_owned();
        release.package_format = PackageFormat::Exe;
        release.package_url = "https://updates.example.test/agent.exe".to_owned();
        assert!(
            validate_release(&release, &Version::new(0, 1, 0), "windows", "x86_64", 150).is_ok()
        );
    }

    #[test]
    fn rejects_symbolic_link_update_cache() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        assert!(ensure_cache(&root.join("updates")).is_ok());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("updates"), root.join("redirect")).unwrap();
            assert!(ensure_cache(&root.join("redirect")).is_err());
        }
    }
}
