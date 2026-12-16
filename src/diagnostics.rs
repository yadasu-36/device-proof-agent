//! Local diagnostics. The only text accepted by the writer is a static event
//! name or reason selected by our code. Do not pass request data or Display errors.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::format_description::well_known::{Iso8601, Rfc3339};
use time::{Date, OffsetDateTime};

use crate::ProofError;

const RETENTION_DAYS: i64 = 30;
static LOG: OnceLock<Mutex<DailyLog>> = OnceLock::new();

struct DailyLog {
    directory: PathBuf,
    last_cleanup: Option<Date>,
    retry_cleanup: bool,
}

#[derive(Serialize)]
struct Entry {
    timestamp: String,
    version: &'static str,
    platform: &'static str,
    pid: u32,
    operation: &'static str,
    result: &'static str,
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    os_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc())
}

fn log_date(name: &str) -> Option<Date> {
    let text = name.strip_prefix("agent-")?.strip_suffix(".log")?;
    let date = Date::parse(text, &Iso8601::DATE).ok()?;
    (text.len() == 10 && date.to_string() == text).then_some(date)
}

fn protected(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The installer creates a root-owned directory. Never follow a writable
        // replacement or append to another file through a hard link.
        metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o022 == 0
            && (metadata.is_dir() || metadata.nlink() == 1)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    }
}

impl DailyLog {
    fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            last_cleanup: None,
            retry_cleanup: false,
        }
    }

    fn check_directory(&self) -> io::Result<()> {
        let metadata = fs::symlink_metadata(&self.directory)?;
        if !metadata.is_dir() || !protected(&metadata) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn cleanup(&mut self, today: Date) -> io::Result<()> {
        if self.last_cleanup == Some(today) && !self.retry_cleanup {
            return Ok(());
        }
        self.check_directory()?;
        self.last_cleanup = Some(today);
        self.retry_cleanup = true;
        let mut complete = true;
        for item in fs::read_dir(&self.directory)? {
            let Ok(item) = item else {
                complete = false;
                continue;
            };
            let Some(day) = item.file_name().to_str().and_then(log_date) else {
                continue;
            };
            if (today - day).whole_days() < RETENTION_DAYS {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(item.path()) else {
                complete = false;
                continue;
            };
            if meta.is_file() && protected(&meta) && fs::remove_file(item.path()).is_err() {
                complete = false;
            }
        }
        self.retry_cleanup = !complete;
        Ok(())
    }

    fn append(
        &mut self,
        at: OffsetDateTime,
        operation: &'static str,
        result: &'static str,
        code: &'static str,
        os_code: Option<i32>,
        duration_ms: Option<u64>,
    ) -> io::Result<()> {
        self.check_directory()?;
        // A locked expired file is retried by the timer, not on every request.
        if self.last_cleanup != Some(at.date()) {
            let _ = self.cleanup(at.date());
        }
        let path = self.directory.join(format!("agent-{}.log", at.date()));
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o640)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = options.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || !protected(&meta) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let entry = Entry {
            timestamp: at.format(&Rfc3339).map_err(io::Error::other)?,
            version: env!("CARGO_PKG_VERSION"),
            platform: std::env::consts::OS,
            pid: std::process::id(),
            operation,
            result,
            code,
            os_code,
            duration_ms,
        };
        let mut bytes = serde_json::to_vec(&entry)?;
        bytes.push(b'\n');
        file.write_all(&bytes)
    }
}

/// Called before service, installer and command dispatch. Only the application
/// selects the location, never a browser message or deployment profile.
pub fn initialize(directory: &Path) {
    LOG.get_or_init(|| Mutex::new(DailyLog::new(directory)));
}

/// Also expire old files when a listener stays idle over midnight.
pub fn maintain_while_serving() {
    if let Some(log) = LOG.get() {
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(60));
            loop {
                timer.tick().await;
                if let Ok(mut log) = log.lock() {
                    let _ = log.cleanup(now().date());
                }
            }
        });
    }
}

fn emit(
    operation: &'static str,
    result: &'static str,
    code: &'static str,
    os_code: Option<i32>,
    started: Option<Instant>,
) {
    let Some(log) = LOG.get() else { return };
    let duration_ms = started.map(|start| start.elapsed().as_millis() as u64);
    let Ok(mut log) = log.lock() else { return };
    // Logging is best effort, including on read-only media or a full disk.
    let _ = log.append(now(), operation, result, code, os_code, duration_ms);
}

pub fn ok(operation: &'static str, code: &'static str) {
    emit(operation, "ok", code, None, None);
}

pub fn fail(operation: &'static str, code: &'static str) {
    emit(operation, "error", code, None, None);
}

pub fn system_error(operation: &'static str, code: &'static str, number: i32) {
    emit(operation, "error", code, Some(number), None);
}

pub fn io_error(operation: &'static str, error: &io::Error) {
    let code = match error.kind() {
        io::ErrorKind::NotFound => "not_found",
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::AddrInUse => "address_in_use",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::ConnectionRefused => "connection_refused",
        io::ErrorKind::InvalidData => "invalid_data",
        io::ErrorKind::UnexpectedEof => "disconnected",
        _ => "io_error",
    };
    emit(operation, "error", code, error.raw_os_error(), None);
}

pub fn request(operation: &'static str, started: Instant, error: Option<&'static str>) {
    match error {
        Some(code) => emit(operation, "error", code, None, Some(started)),
        None => emit(operation, "ok", "completed", None, Some(started)),
    }
}

pub fn proof_error(error: &ProofError) {
    let code = match error {
        ProofError::Envelope => "encryption_failed",
        ProofError::InvalidProof => "invalid_proof",
        ProofError::OriginDenied => "origin_denied",
        ProofError::InvalidChallenge => "invalid_challenge",
        ProofError::InvalidServerSignature => "invalid_server_signature",
        ProofError::ChallengeReplayed => "challenge_replayed",
        ProofError::Busy => "busy",
        ProofError::KeyStoreUnavailable => "key_store_unavailable",
        ProofError::ConsentUnavailable => "consent_unavailable",
        ProofError::UserDenied => "user_denied",
        ProofError::HardwareUnavailable => "hardware_unavailable",
    };
    fail("proof", code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use tempfile::tempdir;

    fn at(timestamp: &str) -> OffsetDateTime {
        OffsetDateTime::parse(timestamp, &Rfc3339).unwrap()
    }

    #[test]
    fn rolls_on_local_midnight_and_appends_after_restart() {
        let dir = tempdir().unwrap();
        let mut log = DailyLog::new(dir.path());
        let before = at("2024-02-29T23:59:59+08:00");
        let after = before + Duration::from_secs(1);
        log.append(before, "service", "ok", "starting", None, None)
            .unwrap();
        log.append(after, "service", "ok", "window_running", None, None)
            .unwrap();
        DailyLog::new(dir.path())
            .append(
                after,
                "ipc.bind",
                "error",
                "address_in_use",
                Some(48),
                Some(2),
            )
            .unwrap();
        let previous = fs::read_to_string(dir.path().join("agent-2024-02-29.log")).unwrap();
        assert_eq!(previous.lines().count(), 1);
        let today = fs::read_to_string(dir.path().join("agent-2024-03-01.log")).unwrap();
        let events: Vec<Value> = today
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["timestamp"], "2024-03-01T00:00:00+08:00");
        assert_eq!(events[0]["code"], "window_running");
        assert_eq!(events[0]["version"], env!("CARGO_PKG_VERSION"));
        assert!(events[0].get("os_code").is_none());
        assert_eq!(events[1]["os_code"], 48);
        assert_eq!(events[1]["duration_ms"], 2);
    }

    #[test]
    fn retains_today_and_29_previous_dates_even_while_idle() {
        let dir = tempdir().unwrap();
        let mut log = DailyLog::new(dir.path());
        let midnight = at("2026-01-01T00:00:00+08:00");
        for days in 1..=40 {
            let day = midnight.date() - time::Duration::days(days);
            fs::write(dir.path().join(format!("agent-{day}.log")), b"").unwrap();
        }
        log.append(midnight, "service", "ok", "starting", None, None)
            .unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 30);
        assert!(!dir.path().join("agent-2025-12-02.log").exists());
        assert!(dir.path().join("agent-2025-12-03.log").exists());
        for name in [
            "agent.log",
            "agent-2025-02-30.log",
            "agent-2025-01-01.log.bak",
            "other-2025-01-01.log",
            "agent-2028-01-01.log",
        ] {
            fs::write(dir.path().join(name), b"unrelated").unwrap();
        }
        fs::create_dir(dir.path().join("agent-2025-01-01.log")).unwrap();
        log.cleanup(midnight.date().next_day().unwrap()).unwrap();
        assert!(!dir.path().join("agent-2025-12-03.log").exists());
        assert!(dir.path().join("agent-2025-12-04.log").exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 29 + 6);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_linked_files_and_writable_directories() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempdir().unwrap();
        let mut log = DailyLog::new(dir.path());
        let target = dir.path().join("unrelated");
        fs::write(&target, b"unchanged").unwrap();
        let at = at("2026-02-01T12:00:00-05:00");
        let path = dir.path().join("agent-2026-02-01.log");
        let old = dir.path().join("agent-2025-01-01.log");
        symlink(&target, &old).unwrap();
        symlink(&target, &path).unwrap();
        assert!(
            log.append(at, "service", "ok", "starting", None, None)
                .is_err()
        );
        assert!(old.is_symlink());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&target, &path).unwrap();
        assert!(
            log.append(at, "service", "ok", "starting", None, None)
                .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        fs::remove_file(&path).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(
            log.append(at, "service", "ok", "starting", None, None)
                .is_err()
        );
        assert!(!path.exists());
    }
}
