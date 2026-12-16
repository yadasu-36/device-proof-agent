use std::ptr::{null, null_mut};

use device_proof_agent::diagnostics as log;
use device_proof_agent::{
    HardwareSnapshot, KeyIdentity, KeyProtection, KeyStoreError, MacAddressKind, MacAddressRecord,
};
use p256::ecdsa::Signature;
use p256::pkcs8::EncodePublicKey;
use rsa::{BigUint, RsaPublicKey};
use sha2::{Digest, Sha256};
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Foundation::{FreeLibrary, NTE_BAD_KEYSET, TBS_E_TPM_NOT_FOUND};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSendMessageW,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemFirmwareTable, OSVERSIONINFOEXW, RSMB,
};
use windows_sys::Win32::System::TpmBaseServices::{
    TBS_SUCCESS, TPM_DEVICE_INFO, TPM_IFTYPE_EMULATOR, TPM_VERSION_20,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO,
};
use windows_sys::core::w;

pub const HARDWARE_SOURCE: &str = "SMBIOS.Type1";
pub const MAC_SOURCE: &str = "MIB_IF_ROW2.PermanentPhysicalAddress";

struct Handle(NCRYPT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

struct DeviceKey {
    key: Handle,
    _provider: Handle,
    protection: KeyProtection,
    rsa: bool,
}

fn check(operation: &'static str, status: i32) -> Result<(), KeyStoreError> {
    if status == 0 {
        Ok(())
    } else {
        log::system_error(operation, "provider_failed", status);
        Err(KeyStoreError::Unavailable)
    }
}

fn os_version() -> Result<OSVERSIONINFOEXW, KeyStoreError> {
    let mut version = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        ..Default::default()
    };
    check("os.version", unsafe {
        RtlGetVersion((&raw mut version).cast())
    })?;
    Ok(version)
}

pub fn key_protection() -> Result<KeyProtection, KeyStoreError> {
    let version = os_version()?;
    if (version.dwMajorVersion, version.dwMinorVersion) == (6, 1) && version.wServicePackMajor >= 1
    {
        return Ok(KeyProtection::WindowsLegacyCng);
    }
    if (version.dwMajorVersion, version.dwMinorVersion) < (6, 2) {
        log::fail("key.provider", "unsupported_os");
        return Err(KeyStoreError::Unavailable);
    }
    let library =
        unsafe { LoadLibraryExW(w!("tbs.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if library.is_null() {
        log::io_error("tpm.load", &std::io::Error::last_os_error());
        return Err(KeyStoreError::Unavailable);
    }
    let mut info = TPM_DEVICE_INFO::default();
    let status = unsafe {
        let symbol = GetProcAddress(library, c"Tbsi_GetDeviceInfo".as_ptr().cast());
        let result = symbol.map(|function| {
            let query: unsafe extern "system" fn(u32, *mut TPM_DEVICE_INFO) -> u32 =
                std::mem::transmute(function);
            query(size_of::<TPM_DEVICE_INFO>() as u32, &mut info)
        });
        FreeLibrary(library);
        result
    };
    let status = status.ok_or_else(|| {
        log::fail("tpm", "query_unavailable");
        KeyStoreError::Unavailable
    })?;
    protection_from_tpm(status, &info)
}

fn protection_from_tpm(
    status: u32,
    info: &TPM_DEVICE_INFO,
) -> Result<KeyProtection, KeyStoreError> {
    // Only an explicit absence permits software storage. A failed query must not
    // silently switch a TPM-backed device to a different signing identity.
    if status == TBS_E_TPM_NOT_FOUND as u32 {
        log::ok("tpm", "absent_using_cng");
        return Ok(KeyProtection::WindowsLegacyCng);
    }
    if status != TBS_SUCCESS {
        log::system_error("tpm", "query_failed", status as i32);
        return Err(KeyStoreError::Unavailable);
    }
    if info.tpmVersion != TPM_VERSION_20 || info.tpmInterfaceType == TPM_IFTYPE_EMULATOR {
        log::fail("tpm", "unsupported_device");
        return Err(KeyStoreError::Unavailable);
    }
    Ok(KeyProtection::WindowsTpm2)
}

fn open_key(create: bool) -> Result<DeviceKey, KeyStoreError> {
    let protection = key_protection()?;
    let software_key = protection == KeyProtection::WindowsLegacyCng;
    let provider_name = if software_key {
        MS_KEY_STORAGE_PROVIDER
    } else {
        MS_PLATFORM_CRYPTO_PROVIDER
    };
    let mut provider = Handle(0);
    let mut key = Handle(0);
    let name = if software_key {
        w!("org.deviceproof.agent.legacy.v1")
    } else {
        w!("org.deviceproof.agent.signing.v1")
    };
    let rsa;
    unsafe {
        check(
            "cng.provider_open",
            NCryptOpenStorageProvider(&mut provider.0, provider_name, 0),
        )?;
        let status = NCryptOpenKey(provider.0, &mut key.0, name, 0, NCRYPT_SILENT_FLAG);
        if status == NTE_BAD_KEYSET && create {
            let use_rsa = !software_key && os_version()?.dwMajorVersion == 6;
            check(
                "cng.key_create",
                NCryptCreatePersistedKey(
                    provider.0,
                    &mut key.0,
                    if use_rsa {
                        NCRYPT_RSA_ALGORITHM
                    } else {
                        NCRYPT_ECDSA_P256_ALGORITHM
                    },
                    name,
                    0,
                    0,
                ),
            )?;
            if use_rsa {
                check(
                    "cng.key_length",
                    NCryptSetProperty(
                        key.0,
                        NCRYPT_LENGTH_PROPERTY,
                        2048u32.to_le_bytes().as_ptr(),
                        4,
                        0,
                    ),
                )?;
            }
            check(
                "cng.key_finalize",
                NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG),
            )?;
        } else {
            check("cng.key_open", status)?;
        }
        let mut export_policy = [0u8; 4];
        let mut length = 0;
        check(
            "cng.export_policy",
            NCryptGetProperty(
                key.0,
                NCRYPT_EXPORT_POLICY_PROPERTY,
                export_policy.as_mut_ptr(),
                4,
                &mut length,
                0,
            ),
        )?;
        if length != 4 || u32::from_le_bytes(export_policy) != 0 {
            log::fail("cng.export_policy", "invalid_policy");
            return Err(KeyStoreError::Unavailable);
        }
        let mut group = [0u16; 32];
        check(
            "cng.algorithm",
            NCryptGetProperty(
                key.0,
                NCRYPT_ALGORITHM_GROUP_PROPERTY,
                group.as_mut_ptr().cast(),
                size_of_val(&group) as u32,
                &mut length,
                0,
            ),
        )?;
        let kind = String::from_utf16_lossy(
            &group[..group
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(group.len())],
        );
        rsa = match kind.as_str() {
            "RSA" if !software_key => true,
            "ECDSA" => false,
            _ => return Err(KeyStoreError::Unavailable),
        };
    }
    Ok(DeviceKey {
        key,
        _provider: provider,
        protection,
        rsa,
    })
}

pub fn identity(create: bool) -> Result<KeyIdentity, KeyStoreError> {
    let device = open_key(create)?;
    let mut blob = [0u8; 283];
    let mut length = 0;
    check("cng.public_key_export", unsafe {
        NCryptExportKey(
            device.key.0,
            0,
            if device.rsa {
                BCRYPT_RSAPUBLIC_BLOB
            } else {
                BCRYPT_ECCPUBLIC_BLOB
            },
            null(),
            blob.as_mut_ptr(),
            blob.len() as u32,
            &mut length,
            NCRYPT_SILENT_FLAG,
        )
    })?;
    if device.rsa {
        if length != 283
            || blob[..4] != BCRYPT_RSAPUBLIC_MAGIC.to_le_bytes()
            || blob[4..8] != 2048u32.to_le_bytes()
            || blob[8..12] != 3u32.to_le_bytes()
            || blob[12..16] != 256u32.to_le_bytes()
            || blob[16..24] != [0; 8]
            || blob[24..27] != [1, 0, 1]
            || blob[27] & 0x80 == 0
        {
            return Err(KeyStoreError::Unavailable);
        }
        let public =
            RsaPublicKey::new(BigUint::from_bytes_be(&blob[27..]), BigUint::from(65537u32))
                .map_err(|_| KeyStoreError::Unavailable)?;
        return Ok(KeyIdentity {
            public_key_spki: public
                .to_public_key_der()
                .map_err(|_| KeyStoreError::Unavailable)?
                .as_bytes()
                .to_vec(),
            protection: device.protection,
        });
    }
    if length != 72
        || blob[..4] != BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes()
        || blob[4..8] != 32u32.to_le_bytes()
    {
        return Err(KeyStoreError::Unavailable);
    }
    blob[7] = 4;
    super::identity_from_point(&blob[7..72], device.protection)
}

pub fn sign(message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    let device = open_key(false)?;
    let hash = Sha256::digest(message);
    let mut raw = [0u8; 256];
    let padding = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    let flags = if device.rsa { NCRYPT_PAD_PKCS1_FLAG } else { 0 };
    let mut length = 0;
    check("cng.sign", unsafe {
        NCryptSignHash(
            device.key.0,
            if device.rsa {
                (&raw const padding).cast()
            } else {
                null()
            },
            hash.as_ptr(),
            32,
            raw.as_mut_ptr(),
            raw.len() as u32,
            &mut length,
            NCRYPT_SILENT_FLAG | flags,
        )
    })?;
    if device.rsa && length == 256 {
        return Ok(raw.to_vec());
    }
    if device.rsa || length != 64 {
        return Err(KeyStoreError::Unavailable);
    }
    let signature = Signature::from_slice(&raw[..64]).map_err(|_| KeyStoreError::Unavailable)?;
    Ok(signature.to_der().as_bytes().to_vec())
}

fn permanent_adapters() -> Result<Vec<MacAddressRecord>, KeyStoreError> {
    let mut table = null_mut();
    let status = unsafe { GetIfTable2(&mut table) };
    if status != 0 || table.is_null() {
        log::system_error("hardware.adapters", "query_failed", status as i32);
        return Err(KeyStoreError::Unavailable);
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut records = Vec::new();
    for row in rows {
        let bytes = &row.PermanentPhysicalAddress[..6];
        if row.PhysicalAddressLength != 6
            || row.InterfaceAndOperStatusFlags._bitfield & 1 == 0
            || !matches!(row.Type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            || bytes[0] & 3 != 0
            || bytes == [0; 6]
        {
            continue;
        }
        records.push(MacAddressRecord {
            address: bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
            interface_name: format!("if{}", row.InterfaceIndex),
            address_kind: MacAddressKind::Permanent,
            source: MAC_SOURCE.to_owned(),
        });
    }
    unsafe { FreeMibTable(table.cast()) };
    records.sort_by(|left, right| left.address.cmp(&right.address));
    Ok(records)
}

pub fn hardware() -> Result<HardwareSnapshot, KeyStoreError> {
    let size = unsafe { GetSystemFirmwareTable(RSMB, 0, null_mut(), 0) };
    if !(8..=4_194_304).contains(&size) {
        log::fail("smbios", "invalid_size");
        return Err(KeyStoreError::Unavailable);
    }
    let mut firmware = vec![0; size as usize];
    if unsafe { GetSystemFirmwareTable(RSMB, 0, firmware.as_mut_ptr(), size) } != size {
        log::fail("smbios", "read_failed");
        return Err(KeyStoreError::Unavailable);
    }
    let (platform_uuid, serial_number) =
        super::smbios::identifiers(&firmware).ok_or_else(|| {
            log::fail("smbios", "missing_identifiers");
            KeyStoreError::Unavailable
        })?;
    Ok(HardwareSnapshot {
        platform: "windows".to_owned(),
        platform_uuid,
        serial_number,
        captured_at: crate::unix_time(),
        mac_addresses: permanent_adapters()?,
    })
}

pub fn confirm(message: &str, seconds: u32) -> Result<(), KeyStoreError> {
    let title: Vec<u16> = "Device Proof Agent".encode_utf16().collect();
    let text: Vec<u16> = message.encode_utf16().collect();
    let mut response = 0;
    let shown = unsafe {
        WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            title.as_ptr(),
            (title.len() * 2) as u32,
            text.as_ptr(),
            (text.len() * 2) as u32,
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
            seconds,
            &mut response,
            1,
        )
    };
    if shown == 0 {
        return Err(KeyStoreError::ConsentUiUnavailable);
    }
    if response != IDYES {
        return Err(KeyStoreError::UserDenied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::TBS_E_SERVICE_NOT_RUNNING;
    use windows_sys::Win32::System::TpmBaseServices::{TPM_IFTYPE_HW, TPM_VERSION_12};

    #[test]
    fn no_tpm_uses_the_existing_software_protection_level() {
        let protection =
            protection_from_tpm(TBS_E_TPM_NOT_FOUND as u32, &TPM_DEVICE_INFO::default()).unwrap();
        assert_eq!(protection, KeyProtection::WindowsLegacyCng);
        assert_eq!(protection.as_str(), "windows_legacy_cng");
    }

    #[test]
    fn tpm_errors_and_unsupported_devices_do_not_select_software_keys() {
        let mut info = TPM_DEVICE_INFO {
            tpmVersion: TPM_VERSION_20,
            tpmInterfaceType: TPM_IFTYPE_HW,
            ..Default::default()
        };
        assert_eq!(
            protection_from_tpm(TBS_SUCCESS, &info),
            Ok(KeyProtection::WindowsTpm2)
        );
        assert_eq!(
            protection_from_tpm(TBS_E_SERVICE_NOT_RUNNING as u32, &info),
            Err(KeyStoreError::Unavailable)
        );
        info.tpmVersion = TPM_VERSION_12;
        assert_eq!(
            protection_from_tpm(TBS_SUCCESS, &info),
            Err(KeyStoreError::Unavailable)
        );
        info.tpmVersion = TPM_VERSION_20;
        info.tpmInterfaceType = TPM_IFTYPE_EMULATOR;
        assert_eq!(
            protection_from_tpm(TBS_SUCCESS, &info),
            Err(KeyStoreError::Unavailable)
        );
    }
}
