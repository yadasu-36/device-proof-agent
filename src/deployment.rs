use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use device_proof_agent::diagnostics as log;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::native::{Host, MAX_FRAME};
use crate::platform::PlatformStore;

// The build selects the transport. Only the protected installation supplies sites.
pub const SERVICE_MODE: Option<&str> = option_env!("DPA_SYSTEM_SERVICE");

fn config_path() -> Result<PathBuf, ()> {
    #[cfg(target_os = "macos")]
    let home = PathBuf::from("/Library/Application Support/Device Proof Agent");
    #[cfg(windows)]
    let home = std::env::current_exe()
        .map_err(|_| ())?
        .parent()
        .ok_or(())?
        .to_owned();
    let metadata = fs::symlink_metadata(&home).map_err(|_| ())?;
    if !metadata.is_dir() || !protected(&metadata) {
        return Err(());
    }
    Ok(home.join("config.json"))
}

#[cfg(target_os = "macos")]
fn protected(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

#[cfg(windows)]
fn protected(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    // The installer fixes the service location under Program Files. Inherit its ACL.
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

fn read(path: &Path) -> Result<String, ()> {
    let file = File::open(path).map_err(|err| log::io_error("config.open", &err))?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut text = String::new();
    file.take((MAX_FRAME + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|err| log::io_error("config.read", &err))?;
    if text.len() > MAX_FRAME {
        return Err(());
    }
    Ok(text)
}

fn installed_at(path: &Path) -> Result<Option<String>, ()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(metadata) if metadata.is_file() && protected(&metadata) => read(path).map(Some),
        _ => Err(()),
    }
}

pub fn installed() -> Result<Option<String>, ()> {
    installed_at(&config_path()?)
}

pub fn host(profile: &str) -> Result<Host<PlatformStore>, ()> {
    if SERVICE_MODE == Some("window") {
        return Host::paired_window(profile, PlatformStore);
    }
    let host = Host::new(profile, PlatformStore)?;
    match (SERVICE_MODE, host.window.is_some()) {
        (Some("extension"), false) | (None, _) => Ok(host),
        _ => Err(()),
    }
}

fn empty_template(value: &Value) -> bool {
    value == &json!({"allowedOrigins":[], "challengePublicKey":"", "proofEncryptionPublicKey":""})
}

fn check_upgrade(profile: &str, previous: &str) -> Result<(), ()> {
    let current: Value = serde_json::from_str(profile).map_err(|_| ())?;
    let old: Value = serde_json::from_str(previous).map_err(|_| ())?;
    if empty_template(&old) {
        return Ok(());
    }
    let origins = current["allowedOrigins"].as_array().ok_or(())?;
    let signed_window = if current.get("window").is_some() {
        // Both legacy and key-free profiles must resolve to the same built-in pairing.
        Host::paired_window(previous, PlatformStore)?;
        let next = Host::paired_window(profile, PlatformStore)?;
        let signed = current["window"]["signedIntranet"] == true;
        if old["window"]["signedIntranet"] == true && !signed {
            return Err(());
        }
        signed.then_some(next.agent)
    } else {
        if old["challengePublicKey"] != current["challengePublicKey"]
            || old["proofEncryptionPublicKey"] != current["proofEncryptionPublicKey"]
        {
            return Err(());
        }
        None
    };
    if old
        .get("environment")
        .is_some_and(|value| value != &current["environment"])
        || old["allowedOrigins"]
            .as_array()
            .ok_or(())?
            .iter()
            .any(|site| {
                // An explicitly approved, signed HTTP policy covers the previous
                // private HTTP sites. It never replaces a registered HTTPS site.
                let covered = signed_window.as_ref().is_some_and(|agent| {
                    site.as_str()
                        .is_some_and(|origin| agent.requires_site_proof(origin))
                });
                !origins.contains(site) && !covered
            })
    {
        return Err(());
    }
    Ok(())
}

// Keep only deployment settings. Public keys come from the paired binary and
// the device signing identity stays in the platform keystore.
fn window_install_profile(previous: Option<&str>) -> Result<String, ()> {
    let mut profile = json!({
        "environment": "ncc",
        "allowedOrigins": [],
        "window": {
            "loginPaths": [
                "/nccloud/resources/uap/rbac/login/main/index.html",
                "/uap/rbac/login/main/index.html"
            ],
            "signedIntranet": true
        }
    });
    if let Some(text) = previous {
        let old: Value = serde_json::from_str(text).map_err(|_| ())?;
        if !empty_template(&old) {
            let mut origins = old["allowedOrigins"].as_array().ok_or(())?.clone();
            origins.retain(|site| site.as_str().is_some_and(|s| s.starts_with("https://")));
            profile["allowedOrigins"] = Value::Array(origins);
            profile["environment"] = old["environment"].clone();
            profile["window"]["loginPaths"] = old["window"]["loginPaths"].clone();
        }
    }
    let text = profile.to_string();
    Host::paired_window(&text, PlatformStore)?;
    if let Some(old) = previous {
        // Validate the untouched original, including any legacy key pins, before writing.
        check_upgrade(&text, old)?;
    }
    Ok(text)
}

// Both installers stage beside the protected configuration. They replace it
// only after validation, and retain the rollback copy until service self-check.
pub fn prepare_window_config() -> Result<(), ()> {
    if SERVICE_MODE != Some("window") {
        return Err(());
    }
    let path = config_path()?;
    let previous = installed_at(&path)?;
    #[cfg(target_os = "macos")]
    let previous = match previous {
        None => installed_at(&path.with_file_name("config.defaults.json"))?,
        present => present,
    };
    stage_window_config(&path, previous.as_deref())
}

fn stage_window_config(path: &Path, previous: Option<&str>) -> Result<(), ()> {
    let profile = window_install_profile(previous)
        .inspect_err(|_| log::fail("config.prepare", "incompatible_profile"))?;
    let staged = path.with_file_name("config.new.json");
    if !matches!(fs::symlink_metadata(&staged), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(());
    }
    store(&staged, &profile).inspect_err(|_| log::fail("config.prepare", "write_failed"))
}

pub fn check_configuration() -> Result<(), ()> {
    let options = <crate::Options as clap::Parser>::try_parse().map_err(|_| ())?;
    if !options.check_config {
        return Err(());
    }
    let profile = read(&options.config.ok_or(())?)
        .inspect_err(|_| log::fail("config.check", "read_failed"))?;
    host(&profile).inspect_err(|_| log::fail("config.check", "invalid_profile"))?;
    if let Some(previous) = options.check_upgrade {
        check_upgrade(&profile, &read(&previous)?)
            .inspect_err(|_| log::fail("config.upgrade", "incompatible_profile"))?;
    }
    Ok(())
}

fn verified_window(source: &Path, expected_sha256: &str) -> Result<String, ()> {
    let profile = read(source).inspect_err(|_| log::fail("config.import", "read_failed"))?;
    // Verify and persist the same bytes. Never read a digest from beside the download.
    let digest = format!("{:x}", Sha256::digest(profile.as_bytes()));
    if !digest.eq_ignore_ascii_case(expected_sha256) {
        log::fail("config.import", "checksum_mismatch");
        return Err(());
    }
    Host::paired_window(&profile, PlatformStore)
        .inspect_err(|_| log::fail("config.import", "invalid_profile"))?;
    Ok(profile)
}

pub fn install_config(source: &Path, expected_sha256: &str) -> Result<(), ()> {
    if SERVICE_MODE != Some("window") {
        return Err(());
    }
    let profile = verified_window(source, expected_sha256)?;
    let path = config_path()?;
    if let Some(previous) = installed_at(&path)? {
        check_upgrade(&profile, &previous)
            .inspect_err(|_| log::fail("config.upgrade", "incompatible_profile"))?;
    }
    store(&path, &profile).inspect_err(|_| log::fail("config.import", "write_failed"))
}

fn store(path: &Path, profile: &str) -> Result<(), ()> {
    let directory = path.parent().ok_or(())?;
    let mut file = tempfile::NamedTempFile::new_in(directory).map_err(|_| ())?;
    file.write_all(profile.as_bytes()).map_err(|_| ())?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // The install directory was checked to be owned by root in config_path.
        let owner = fs::symlink_metadata(directory).map_err(|_| ())?.uid();
        if file.as_file().metadata().map_err(|_| ())?.uid() != owner {
            return Err(());
        }
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|_| ())?;
    }
    file.as_file().sync_all().map_err(|_| ())?;
    file.persist(path).map_err(|_| ())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn window_profile() -> Value {
        json!({
            "environment": "testing",
            "allowedOrigins": ["https://login.example.test"],
            "window": {"loginPaths": ["/login"]}
        })
    }

    #[test]
    fn sealed_keys_are_required_and_legacy_values_cannot_override_them() {
        let mut sealed = include_bytes!("../packaging/window-pairing.bin").to_vec();
        let approved = crate::native::APPROVED_PAIRING_SHA256;
        let keys = crate::pairing::open(&sealed, approved).unwrap();
        assert!(crate::pairing::open(&sealed, &"0".repeat(64)).is_err());
        let mut legacy = window_profile();
        legacy["challengePublicKey"] = json!(keys.challenge_public_key);
        legacy["proofEncryptionPublicKey"] = json!(keys.proof_encryption_public_key);
        legacy["window"]["loginPublicKey"] = json!(keys.login_public_key);
        let host = Host::paired_window(&window_profile().to_string(), PlatformStore).unwrap();
        assert!(host.window.unwrap().login_public_key == Some(keys.login_public_key));
        assert!(Host::paired_window(&legacy.to_string(), PlatformStore).is_ok());
        assert!(check_upgrade(&window_profile().to_string(), &legacy.to_string()).is_ok());
        for path in [
            "/challengePublicKey",
            "/proofEncryptionPublicKey",
            "/window/loginPublicKey",
        ] {
            let mut changed = legacy.clone();
            *changed.pointer_mut(path).unwrap() = json!("different");
            assert!(Host::paired_window(&changed.to_string(), PlatformStore).is_err());
            assert!(check_upgrade(&window_profile().to_string(), &changed.to_string()).is_err());
        }
        sealed[45] ^= 1;
        assert!(crate::pairing::open(&sealed, approved).is_err());
        assert!(crate::pairing::open(&sealed[..20], approved).is_err());
    }

    #[test]
    fn provision_only_the_checked_bytes_and_reject_bad_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("window.json");
        let target = dir.path().join("config.json");
        assert!(installed_at(&target).unwrap().is_none());
        let profile = window_profile().to_string();
        let digest = format!("{:x}", Sha256::digest(profile.as_bytes()));
        fs::write(&source, &profile).unwrap();
        let verified = verified_window(&source, &digest).unwrap();

        fs::write(&source, format!("{profile}\n")).unwrap();
        assert!(verified_window(&source, &digest).is_err());
        store(&target, &verified).unwrap();
        assert_eq!(read(&target).unwrap(), profile);

        let mut invalid = window_profile();
        invalid["window"]["loginPaths"] = json!([]);
        let invalid = invalid.to_string();
        fs::write(&source, &invalid).unwrap();
        let digest = format!("{:x}", Sha256::digest(invalid.as_bytes()));
        assert!(verified_window(&source, &digest).is_err());
        fs::write(&source, vec![b' '; MAX_FRAME + 1]).unwrap();
        assert!(read(&source).is_err());
        assert_eq!(read(&target).unwrap(), profile);
    }

    #[test]
    fn fresh_window_install_requires_site_proof_without_registering_hosts_or_ports() {
        let profile = window_install_profile(None).unwrap();
        let host = Host::paired_window(&profile, PlatformStore).unwrap();
        assert!(host.origins.is_empty());
        let window = host.window.unwrap();
        assert!(
            window
                .login_paths
                .contains("/nccloud/resources/uap/rbac/login/main/index.html")
        );
        assert!(
            window
                .login_paths
                .contains("/uap/rbac/login/main/index.html")
        );
        for site in [
            "http://10.2.3.4",
            "http://172.22.3.4:48081",
            "http://192.168.1.1:8012",
            "http://localhost",
            "http://127.0.0.1:8200",
        ] {
            assert!(host.agent.requires_site_proof(site));
        }
        assert!(!host.agent.accepts_origin("http://203.0.113.25"));
        assert!(!host.agent.accepts_origin("https://unexpected.example.test"));
        assert_eq!(
            window_install_profile(Some(include_str!("../packaging/config.example.json"))).unwrap(),
            profile
        );
        assert_eq!(window_install_profile(Some(&profile)).unwrap(), profile);
    }

    #[test]
    fn upgrade_keeps_https_and_paths_without_accumulating_legacy_settings() {
        let keys = crate::pairing::open(
            include_bytes!("../packaging/window-pairing.bin"),
            crate::native::APPROVED_PAIRING_SHA256,
        )
        .unwrap();
        let mut old = window_profile();
        old["allowedOrigins"] = json!([
            "https://internal.example.test:9443",
            "http://10.4.5.6:8012",
            "https://192.168.5.7:9443"
        ]);
        old["window"]["privateHttpPorts"] = json!([8012, 19080]);
        old["challengePublicKey"] = json!(keys.challenge_public_key);
        old["proofEncryptionPublicKey"] = json!(keys.proof_encryption_public_key);
        old["window"]["loginPublicKey"] = json!(keys.login_public_key);
        let migrated = window_install_profile(Some(&old.to_string())).unwrap();
        let expected = json!({
            "environment": "testing",
            "allowedOrigins": ["https://internal.example.test:9443", "https://192.168.5.7:9443"],
            "window": {"loginPaths": ["/login"], "signedIntranet": true}
        });
        assert_eq!(serde_json::from_str::<Value>(&migrated).unwrap(), expected);
        assert_eq!(window_install_profile(Some(&migrated)).unwrap(), migrated);
        let host = Host::paired_window(&migrated, PlatformStore).unwrap();
        assert!(host.agent.requires_site_proof("http://10.4.5.6:8012"));
        assert!(host.agent.requires_site_proof("http://10.4.5.6"));
        assert!(
            host.agent
                .accepts_origin("https://internal.example.test:9443")
        );
        assert!(!host.agent.accepts_origin("https://internal.example.test"));
        old["window"]["loginPublicKey"] = json!("different");
        assert!(window_install_profile(Some(&old.to_string())).is_err());
    }

    #[test]
    fn installer_stages_once_without_modifying_original_or_device_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let staged = dir.path().join("config.new.json");
        let original = window_profile().to_string();
        fs::write(&path, &original).unwrap();
        for invalid in ["[1]", "{", "{}", "null", r#"{"allowedOrigins":[]}"#] {
            assert!(stage_window_config(&path, Some(invalid)).is_err());
            assert!(!staged.exists());
        }
        stage_window_config(&path, Some(&original)).unwrap();
        let prepared = read(&staged).unwrap();
        assert_eq!(read(&path).unwrap(), original);
        assert!(stage_window_config(&path, None).is_err());
        assert_eq!(read(&staged).unwrap(), prepared);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn signed_window_migrates_private_http_but_keeps_https_and_key_pins() {
        let mut old = window_profile();
        old["allowedOrigins"] = json!(["http://192.168.40.5:8800", "https://login.example.test"]);
        old["window"]["privateHttpPorts"] = json!([8800]);
        let mut next = window_profile();
        next["window"]["signedIntranet"] = json!(true);
        assert!(check_upgrade(&next.to_string(), &old.to_string()).is_ok());
        assert!(check_upgrade(&old.to_string(), &next.to_string()).is_err());
        let mut other = next.clone();
        other["challengePublicKey"] = json!("unrelated");
        assert!(check_upgrade(&other.to_string(), &old.to_string()).is_err());
        next["allowedOrigins"] = json!([]);
        assert!(check_upgrade(&next.to_string(), &old.to_string()).is_err());
        old["allowedOrigins"] = json!(["http://192.168.40.5:8800"]);
        assert!(check_upgrade(&next.to_string(), &old.to_string()).is_ok());
    }

    #[test]
    fn upgrade_preserves_the_deployment_pairing_and_existing_sites() {
        let old = window_profile();
        let mut next = old.clone();
        next["allowedOrigins"] =
            json!(["https://login.example.test", "https://second.example.test"]);
        assert!(check_upgrade(&next.to_string(), &old.to_string()).is_ok());
        let mut changed = next.clone();
        changed["environment"] = json!("different");
        assert!(check_upgrade(&changed.to_string(), &old.to_string()).is_err());
        next["allowedOrigins"] = json!(["https://second.example.test"]);
        assert!(check_upgrade(&next.to_string(), &old.to_string()).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn service_rejects_redirected_or_writable_config() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("window.json");
        let target = dir.path().join("config.json");
        fs::write(&source, window_profile().to_string()).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(installed_at(&source).is_err());
        symlink(&source, &target).unwrap();
        assert!(installed_at(&target).is_err());
    }
}
