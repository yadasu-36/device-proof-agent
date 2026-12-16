use device_proof_agent::diagnostics as log;
use std::ffi::c_void;
use std::io;
use std::ptr::{NonNull, null_mut};
use std::sync::atomic::{AtomicPtr, Ordering};

use tokio::sync::Notify;
use windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::core::w;
use zeroize::{Zeroize, Zeroizing};

static STATUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static STOP: Notify = Notify::const_new();
const NAME: *const u16 = w!("DeviceProofAgent");

#[derive(Clone, clap::ValueEnum)]
pub enum Trust {
    Authorize,
    Remove,
    Renewed,
}

pub fn manage_trust(operation: Trust) -> Result<(), Box<dyn std::error::Error>> {
    let executable = std::env::current_exe()?;
    let home = executable
        .parent()
        .ok_or("missing installation directory")?;
    let marker = if matches!(operation, Trust::Renewed) {
        home.join("previous-trust.cer")
    } else {
        home.join("installed-trust.cer")
    };
    let adding = matches!(operation, Trust::Authorize);
    let bytes = if adding {
        let certificate = std::fs::read(home.join("transport/loopback.cer"))?;
        crate::installation::validate_certificate(&certificate)?;
        if marker.try_exists()? && std::fs::read(&marker)? != certificate {
            return Err("different local certificate already registered".into());
        }
        certificate
    } else if marker.try_exists()? {
        std::fs::read(&marker)?
    } else {
        return Ok(());
    };
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
            w!("TrustedPeople").cast(),
        )
    };
    if store.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let result = update_store(store, &bytes, adding, &marker);
    unsafe { CertCloseStore(store, 0) };
    result
}

fn update_store(
    store: HCERTSTORE,
    bytes: &[u8],
    add: bool,
    marker: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let length = bytes.len().try_into()?;
    unsafe {
        let certificate = CertCreateCertificateContext(X509_ASN_ENCODING, bytes.as_ptr(), length);
        if certificate.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let existing = CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING,
            0,
            CERT_FIND_EXISTING,
            certificate.cast(),
            null_mut(),
        );
        let lookup = io::Error::last_os_error();
        CertFreeCertificateContext(certificate);
        if !existing.is_null() {
            let encoded = std::slice::from_raw_parts(
                (*existing).pbCertEncoded,
                (*existing).cbCertEncoded as usize,
            );
            if encoded != bytes {
                CertFreeCertificateContext(existing);
                return Err("trusted certificate does not match recorded identity".into());
            }
            if add {
                CertFreeCertificateContext(existing);
                return Ok(());
            }
            if CertDeleteCertificateFromStore(existing) == 0 {
                return Err(io::Error::last_os_error().into());
            }
        } else if lookup.raw_os_error() != Some(windows_sys::Win32::Foundation::CRYPT_E_NOT_FOUND) {
            return Err(lookup.into());
        } else if add {
            let mut added = null_mut();
            if CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING,
                bytes.as_ptr(),
                length,
                CERT_STORE_ADD_NEW,
                &mut added,
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            if let Err(error) = std::fs::write(marker, bytes) {
                CertDeleteCertificateFromStore(added);
                return Err(error.into());
            }
            CertFreeCertificateContext(added);
            return Ok(());
        }
    }
    std::fs::remove_file(marker)?;
    Ok(())
}

pub fn protect(bytes: &[u8], encrypt: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        let result = if encrypt {
            CryptProtectData(
                &input,
                NAME,
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if result == 0 || output.pbData.is_null() {
            return Err(io::Error::last_os_error());
        }
        let buffer = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let protected = Zeroizing::new(buffer.to_vec());
        buffer.zeroize();
        LocalFree(output.pbData.cast());
        Ok(protected)
    }
}

pub fn dispatch() -> io::Result<()> {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn active() -> bool {
    !STATUS.load(Ordering::Acquire).is_null()
}

fn report(state: u32, failed: bool) -> io::Result<()> {
    let handle =
        NonNull::new(STATUS.load(Ordering::Acquire)).ok_or_else(io::Error::last_os_error)?;
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        ..Default::default()
    };
    if state == SERVICE_RUNNING {
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    } else if matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) {
        status.dwWaitHint = 20000;
        status.dwCheckPoint = 1;
    }
    if failed {
        status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        status.dwServiceSpecificExitCode = 1;
    }
    if unsafe { SetServiceStatus(handle.as_ptr(), &status) } == 0 {
        let error = io::Error::last_os_error();
        log::io_error("service.set_status", &error);
        return Err(error);
    }
    Ok(())
}

pub fn running() -> io::Result<()> {
    report(SERVICE_RUNNING, false)
}

pub async fn wait_for_stop() {
    STOP.notified().await;
}

unsafe extern "system" fn control(code: u32) {
    if matches!(code, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        let _ = report(SERVICE_STOP_PENDING, false);
        STOP.notify_one();
    }
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    let handle = unsafe { RegisterServiceCtrlHandlerW(NAME, Some(control)) };
    if handle.is_null() {
        log::io_error("service.register_handler", &io::Error::last_os_error());
        return;
    }
    STATUS.store(handle, Ordering::Release);
    let failed = report(SERVICE_START_PENDING, false).is_err()
        || if crate::deployment::SERVICE_MODE.is_some() {
            crate::broker::serve_installed().is_err()
        } else {
            crate::run().is_err()
        };
    let _ = report(SERVICE_STOPPED, failed);
    STATUS.store(null_mut(), Ordering::Release);
}
