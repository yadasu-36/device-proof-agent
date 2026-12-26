#![allow(
    dead_code,
    reason = "Public transaction API is consumed by later platform installer batches"
)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_STATE_FILE_BYTES: u64 = 256 * 1024;
const SHA256_HEX_LENGTH: usize = 64;

#[derive(Debug, Error)]
pub enum InstallStateError {
    #[error("invalid install state value: {0}")]
    InvalidValue(&'static str),
    #[error("invalid SHA-256 digest")]
    InvalidDigest,
    #[error("install transaction is already in progress")]
    TransactionInProgress,
    #[error("an install transaction is incomplete")]
    IncompleteTransaction,
    #[error("journal transition from {from:?} to {to:?} is not allowed")]
    InvalidTransition {
        from: InstallStage,
        to: InstallStage,
    },
    #[error("install state file is too large")]
    StateFileTooLarge,
    #[error("install state path must not be a symbolic link: {0}")]
    SymlinkPath(PathBuf),
    #[error("release version is not retained: {0}")]
    ReleaseNotRetained(String),
    #[error("release version already exists: {0}")]
    ReleaseAlreadyExists(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type InstallStateResult<T> = Result<T, InstallStateError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallPolicy {
    MacosAclUnbind,
    WindowsCngReuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallStage {
    Preflight,
    BackupCreated,
    ServiceStopped,
    FilesStaged,
    KeystorePrepared,
    ServiceStarted,
    SelfCheckPassed,
    Committed,
    RolledBack,
    ManualRecoveryRequired,
}

impl InstallStage {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::RolledBack | Self::ManualRecoveryRequired
        )
    }

    fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Preflight, Self::BackupCreated)
                | (Self::BackupCreated, Self::ServiceStopped)
                | (Self::ServiceStopped, Self::FilesStaged)
                | (Self::FilesStaged, Self::KeystorePrepared)
                | (Self::KeystorePrepared, Self::ServiceStarted)
                | (Self::ServiceStarted, Self::SelfCheckPassed)
                | (Self::SelfCheckPassed, Self::Committed)
                | (
                    Self::Preflight
                        | Self::BackupCreated
                        | Self::ServiceStopped
                        | Self::FilesStaged
                        | Self::KeystorePrepared
                        | Self::ServiceStarted
                        | Self::SelfCheckPassed,
                    Self::RolledBack
                )
                | (
                    Self::Preflight
                        | Self::BackupCreated
                        | Self::ServiceStopped
                        | Self::FilesStaged
                        | Self::KeystorePrepared
                        | Self::ServiceStarted
                        | Self::SelfCheckPassed,
                    Self::ManualRecoveryRequired
                )
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallJournal {
    pub transaction_id: String,
    pub source_version: Option<String>,
    pub target_version: String,
    pub source_package_sha256: Option<String>,
    pub target_package_sha256: String,
    pub install_policy: InstallPolicy,
    pub stage: InstallStage,
    pub backup_id: Option<String>,
    pub device_public_key_sha256: Option<String>,
    pub transport_identity_sha256: Option<String>,
    pub protection_mode: Option<String>,
    pub service_account: String,
    pub started_at: u64,
    pub updated_at: u64,
}

impl InstallJournal {
    pub fn validate(&self) -> InstallStateResult<()> {
        validate_component(&self.transaction_id, "transaction_id")?;
        if let Some(version) = &self.source_version {
            validate_component(version, "source_version")?;
        }
        validate_component(&self.target_version, "target_version")?;
        if let Some(backup_id) = &self.backup_id {
            validate_component(backup_id, "backup_id")?;
        }
        if let Some(digest) = &self.source_package_sha256 {
            validate_digest(digest)?;
        }
        validate_digest(&self.target_package_sha256)?;
        if let Some(digest) = &self.device_public_key_sha256 {
            validate_digest(digest)?;
        }
        if let Some(digest) = &self.transport_identity_sha256 {
            validate_digest(digest)?;
        }
        if let Some(protection_mode) = &self.protection_mode {
            if protection_mode.trim().is_empty() {
                return Err(InstallStateError::InvalidValue("protection_mode"));
            }
        }
        if self.service_account.trim().is_empty() {
            return Err(InstallStateError::InvalidValue("service_account"));
        }
        if self.started_at == 0 || self.updated_at < self.started_at {
            return Err(InstallStateError::InvalidValue("journal timestamps"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseRecord {
    pub version: String,
    pub package_sha256: String,
    pub binary_sha256: String,
    pub config_sha256: String,
    pub install_policy: InstallPolicy,
    pub rollback_supported: bool,
    pub minimum_rollback_version: Option<String>,
    pub previous_version: Option<String>,
    pub device_public_key_sha256: String,
    pub transport_identity_sha256: String,
    pub service_account: String,
    pub protection_mode: String,
    pub committed_at: u64,
}

impl ReleaseRecord {
    pub fn validate(&self) -> InstallStateResult<()> {
        validate_component(&self.version, "version")?;
        validate_digest(&self.package_sha256)?;
        validate_digest(&self.binary_sha256)?;
        validate_digest(&self.config_sha256)?;
        validate_digest(&self.device_public_key_sha256)?;
        validate_digest(&self.transport_identity_sha256)?;
        if let Some(version) = &self.minimum_rollback_version {
            validate_component(version, "minimum_rollback_version")?;
        }
        if let Some(version) = &self.previous_version {
            validate_component(version, "previous_version")?;
        }
        if self.service_account.trim().is_empty() {
            return Err(InstallStateError::InvalidValue("service_account"));
        }
        if self.protection_mode.trim().is_empty() {
            return Err(InstallStateError::InvalidValue("protection_mode"));
        }
        if self.committed_at == 0 {
            return Err(InstallStateError::InvalidValue("committed_at"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePaths {
    pub root: PathBuf,
    pub releases: PathBuf,
    pub journal: PathBuf,
    pub lock: PathBuf,
    pub current: PathBuf,
}

impl StatePaths {
    pub fn new(root: impl Into<PathBuf>) -> InstallStateResult<Self> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(InstallStateError::InvalidValue("state root"));
        }
        Ok(Self {
            releases: root.join("releases"),
            journal: root.join("install-journal.json"),
            lock: root.join("install.lock"),
            current: root.join("current-version"),
            root,
        })
    }
}

pub struct TransactionLock {
    path: PathBuf,
}

impl Drop for TransactionLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone)]
pub struct InstallStateStore {
    paths: StatePaths,
}

impl InstallStateStore {
    pub fn new(root: impl Into<PathBuf>) -> InstallStateResult<Self> {
        Ok(Self {
            paths: StatePaths::new(root)?,
        })
    }

    pub fn paths(&self) -> &StatePaths {
        &self.paths
    }

    pub fn ensure_layout(&self) -> InstallStateResult<()> {
        ensure_directory(&self.paths.root)?;
        ensure_directory(&self.paths.releases)?;
        Ok(())
    }

    pub fn acquire_lock(&self, transaction_id: &str) -> InstallStateResult<TransactionLock> {
        validate_component(transaction_id, "transaction_id")?;
        self.ensure_layout()?;
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.paths.lock)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(InstallStateError::TransactionInProgress);
            }
            Err(error) => return Err(error.into()),
        };
        file.write_all(transaction_id.as_bytes())?;
        file.sync_all()?;
        Ok(TransactionLock {
            path: self.paths.lock.clone(),
        })
    }

    pub fn begin(&self, journal: InstallJournal) -> InstallStateResult<TransactionLock> {
        journal.validate()?;
        if let Some(existing) = self.read_journal()? {
            if !existing.stage.is_terminal() {
                return Err(InstallStateError::IncompleteTransaction);
            }
        }
        let lock = self.acquire_lock(&journal.transaction_id)?;
        if let Err(error) = atomic_write_json(&self.paths.journal, &journal) {
            drop(lock);
            return Err(error);
        }
        Ok(lock)
    }

    pub fn read_journal(&self) -> InstallStateResult<Option<InstallJournal>> {
        read_optional_json(&self.paths.journal)
    }

    pub fn transition(
        &self,
        expected: InstallStage,
        next: InstallStage,
        updated_at: u64,
    ) -> InstallStateResult<InstallJournal> {
        let mut journal = self
            .read_journal()?
            .ok_or(InstallStateError::InvalidValue("missing journal"))?;
        if journal.stage != expected || !expected.can_transition_to(next) {
            return Err(InstallStateError::InvalidTransition {
                from: journal.stage,
                to: next,
            });
        }
        if updated_at < journal.updated_at {
            return Err(InstallStateError::InvalidValue(
                "journal timestamp moved backwards",
            ));
        }
        journal.stage = next;
        journal.updated_at = updated_at;
        journal.validate()?;
        atomic_write_json(&self.paths.journal, &journal)?;
        Ok(journal)
    }

    pub fn write_release(&self, record: &ReleaseRecord) -> InstallStateResult<()> {
        record.validate()?;
        self.ensure_layout()?;
        let directory = self.release_directory(&record.version)?;
        if directory.exists() {
            return Err(InstallStateError::ReleaseAlreadyExists(
                record.version.clone(),
            ));
        }
        ensure_directory(&directory)?;
        if let Err(error) = atomic_write_json(&directory.join("release.json"), record) {
            let _ = fs::remove_dir(&directory);
            return Err(error);
        }
        Ok(())
    }

    pub fn read_release(&self, version: &str) -> InstallStateResult<ReleaseRecord> {
        let directory = self.release_directory(version)?;
        let record: ReleaseRecord = read_json(&directory.join("release.json"))?;
        record.validate()?;
        Ok(record)
    }

    pub fn list_releases(&self) -> InstallStateResult<Vec<ReleaseRecord>> {
        if !self.paths.releases.exists() {
            return Ok(Vec::new());
        }
        reject_symlink(&self.paths.releases)?;
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.paths.releases)? {
            let entry = entry?;
            let metadata = entry.file_type()?;
            if !metadata.is_dir() {
                continue;
            }
            reject_symlink(&entry.path())?;
            let version = entry
                .file_name()
                .into_string()
                .map_err(|_| InstallStateError::InvalidValue("release directory encoding"))?;
            validate_component(&version, "release directory")?;
            if !entry.path().join("release.json").exists() {
                continue;
            }
            let record = self.read_release(&version)?;
            records.push(record);
        }
        records.sort_by(|left, right| {
            right
                .committed_at
                .cmp(&left.committed_at)
                .then_with(|| right.version.cmp(&left.version))
        });
        Ok(records)
    }

    pub fn set_current_version(&self, version: &str) -> InstallStateResult<()> {
        validate_component(version, "version")?;
        if !self.release_directory(version)?.is_dir() {
            return Err(InstallStateError::ReleaseNotRetained(version.to_owned()));
        }
        atomic_write_text(&self.paths.current, version.as_bytes())
    }

    pub fn current_version(&self) -> InstallStateResult<Option<String>> {
        if !self.paths.current.exists() {
            return Ok(None);
        }
        reject_symlink(&self.paths.current)?;
        let bytes = read_limited(&self.paths.current)?;
        let version = std::str::from_utf8(&bytes)
            .map_err(|_| InstallStateError::InvalidValue("current version encoding"))?
            .trim()
            .to_owned();
        if version.is_empty() {
            return Err(InstallStateError::InvalidValue("current version"));
        }
        validate_component(&version, "current version")?;
        Ok(Some(version))
    }

    pub fn release_directory(&self, version: &str) -> InstallStateResult<PathBuf> {
        validate_component(version, "version")?;
        Ok(self.paths.releases.join(version))
    }
}

pub fn validate_component(value: &str, field: &'static str) -> InstallStateResult<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.chars().any(|character| {
            !(character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
        })
    {
        return Err(InstallStateError::InvalidValue(field));
    }
    Ok(())
}

pub fn validate_digest(value: &str) -> InstallStateResult<()> {
    if value.len() != SHA256_HEX_LENGTH
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f' | b'A'..=b'F'))
    {
        return Err(InstallStateError::InvalidDigest);
    }
    Ok(())
}

fn ensure_directory(path: &Path) -> InstallStateResult<()> {
    if path.exists() {
        reject_symlink(path)?;
        if !path.is_dir() {
            return Err(InstallStateError::InvalidValue("state directory"));
        }
        return Ok(());
    }
    fs::create_dir_all(path)?;
    reject_symlink(path)
}

fn reject_symlink(path: &Path) -> InstallStateResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(InstallStateError::SymlinkPath(path.to_owned()));
    }
    Ok(())
}

fn read_limited(path: &Path) -> InstallStateResult<Vec<u8>> {
    reject_symlink(path)?;
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(InstallStateError::StateFileTooLarge);
    }
    Ok(bytes)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> InstallStateResult<T> {
    Ok(serde_json::from_slice(&read_limited(path)?)?)
}

fn read_optional_json<T: for<'de> Deserialize<'de>>(path: &Path) -> InstallStateResult<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(InstallStateError::SymlinkPath(path.to_owned()))
        }
        Ok(_) => read_json(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn atomic_write_text(path: &Path, bytes: &[u8]) -> InstallStateResult<()> {
    atomic_write(path, bytes)
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> InstallStateResult<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    atomic_write(path, &bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> InstallStateResult<()> {
    let parent = path
        .parent()
        .ok_or(InstallStateError::InvalidValue("state file parent"))?;
    ensure_directory(parent)?;
    if path.exists() {
        reject_symlink(path)?;
    }
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn digest(byte: u8) -> String {
        std::iter::repeat_n(format!("{byte:02x}"), SHA256_HEX_LENGTH / 2).collect()
    }

    fn journal(stage: InstallStage) -> InstallJournal {
        InstallJournal {
            transaction_id: "tx-001".to_owned(),
            source_version: Some("0.1.14".to_owned()),
            target_version: "0.1.15".to_owned(),
            source_package_sha256: Some(digest(1)),
            target_package_sha256: digest(2),
            install_policy: InstallPolicy::MacosAclUnbind,
            stage,
            backup_id: Some("backup-001".to_owned()),
            device_public_key_sha256: Some(digest(3)),
            transport_identity_sha256: Some(digest(4)),
            protection_mode: Some("macos_secure_enclave".to_owned()),
            service_account: "root:wheel".to_owned(),
            started_at: 100,
            updated_at: 100,
        }
    }

    fn release(version: &str, committed_at: u64) -> ReleaseRecord {
        ReleaseRecord {
            version: version.to_owned(),
            package_sha256: digest(5),
            binary_sha256: digest(6),
            config_sha256: digest(7),
            install_policy: InstallPolicy::WindowsCngReuse,
            rollback_supported: true,
            minimum_rollback_version: Some("0.1.0".to_owned()),
            previous_version: None,
            device_public_key_sha256: digest(8),
            transport_identity_sha256: digest(9),
            service_account: "NT SERVICE\\DeviceProofAgent".to_owned(),
            protection_mode: "windows_tpm2".to_owned(),
            committed_at,
        }
    }

    #[test]
    fn journal_transitions_are_forward_only_and_atomic() {
        let directory = tempdir().unwrap();
        let store = InstallStateStore::new(directory.path().join("state")).unwrap();
        let _lock = store.begin(journal(InstallStage::Preflight)).unwrap();
        store
            .transition(InstallStage::Preflight, InstallStage::BackupCreated, 101)
            .unwrap();
        assert_eq!(
            store.read_journal().unwrap().unwrap().stage,
            InstallStage::BackupCreated
        );
        assert!(matches!(
            store.transition(InstallStage::Preflight, InstallStage::FilesStaged, 102),
            Err(InstallStateError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn incomplete_journal_blocks_a_second_transaction() {
        let directory = tempdir().unwrap();
        let store = InstallStateStore::new(directory.path().join("state")).unwrap();
        let lock = store.begin(journal(InstallStage::Preflight)).unwrap();
        drop(lock);
        assert!(matches!(
            store.begin(journal(InstallStage::Preflight)),
            Err(InstallStateError::IncompleteTransaction)
        ));
    }

    #[test]
    fn lock_blocks_concurrent_transactions() {
        let directory = tempdir().unwrap();
        let store = InstallStateStore::new(directory.path().join("state")).unwrap();
        let first = store.acquire_lock("tx-001").unwrap();
        assert!(matches!(
            store.acquire_lock("tx-002"),
            Err(InstallStateError::TransactionInProgress)
        ));
        drop(first);
        assert!(store.acquire_lock("tx-002").is_ok());
    }

    #[test]
    fn release_records_are_sorted_and_current_version_is_retained() {
        let directory = tempdir().unwrap();
        let store = InstallStateStore::new(directory.path().join("state")).unwrap();
        store.write_release(&release("0.1.14", 100)).unwrap();
        store.write_release(&release("0.1.15", 200)).unwrap();
        store.set_current_version("0.1.15").unwrap();
        let records = store.list_releases().unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| record.version.as_str())
                .collect::<Vec<_>>(),
            vec!["0.1.15", "0.1.14"]
        );
        assert_eq!(store.current_version().unwrap().as_deref(), Some("0.1.15"));
    }

    #[test]
    fn invalid_components_and_digests_are_rejected() {
        assert!(validate_component("../escape", "version").is_err());
        assert!(validate_component("0.1/15", "version").is_err());
        assert!(validate_digest("not-a-digest").is_err());
        assert!(validate_digest(&digest(0)).is_ok());
    }

    #[test]
    fn fresh_install_journal_allows_missing_previous_state() {
        let mut value = journal(InstallStage::Preflight);
        value.source_version = None;
        value.source_package_sha256 = None;
        value.backup_id = None;
        value.device_public_key_sha256 = None;
        value.transport_identity_sha256 = None;
        value.protection_mode = None;
        value.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_state_files_are_rejected() {
        use std::os::unix::fs::symlink;

        let directory = tempdir().unwrap();
        let store = InstallStateStore::new(directory.path().join("state")).unwrap();
        store.ensure_layout().unwrap();
        let target = directory.path().join("outside.json");
        fs::write(&target, b"{}").unwrap();
        symlink(&target, store.paths().journal.clone()).unwrap();
        assert!(matches!(
            store.read_journal(),
            Err(InstallStateError::SymlinkPath(_))
        ));
    }
}
