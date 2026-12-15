use std::ptr::{null, null_mut};

use device_proof_agent::{
    HardwareSnapshot, KeyIdentity, KeyProtection, KeyStoreError, MacAddressKind, MacAddressRecord,
};
use p256::ecdsa::Signature;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::NTE_BAD_KEYSET;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSendMessageW,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};
use windows_sys::Win32::System::TpmBaseServices::{
    TBS_SUCCESS, TPM_DEVICE_INFO, TPM_IFTYPE_EMULATOR, TPM_VERSION_20, Tbsi_GetDeviceInfo,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO,
};
use windows_sys::core::w;

pub const KEY_SOURCE: &str = "windows_tpm2";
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
}

fn check(status: i32) -> Result<(), KeyStoreError> {
    if status == 0 {
        Ok(())
    } else {
        Err(KeyStoreError::Unavailable)
    }
}

fn open_key(create: bool) -> Result<DeviceKey, KeyStoreError> {
    let mut info = TPM_DEVICE_INFO::default();
    let status =
        unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, (&raw mut info).cast()) };
    if status != TBS_SUCCESS
        || info.tpmVersion != TPM_VERSION_20
        || info.tpmInterfaceType == TPM_IFTYPE_EMULATOR
    {
        return Err(KeyStoreError::Unavailable);
    }
    let mut provider = Handle(0);
    let mut key = Handle(0);
    let name = w!("org.deviceproof.agent.signing.v1");
    unsafe {
        check(NCryptOpenStorageProvider(
            &mut provider.0,
            MS_PLATFORM_CRYPTO_PROVIDER,
            0,
        ))?;
        let status = NCryptOpenKey(provider.0, &mut key.0, name, 0, NCRYPT_SILENT_FLAG);
        if status == NTE_BAD_KEYSET && create {
            check(NCryptCreatePersistedKey(
                provider.0,
                &mut key.0,
                NCRYPT_ECDSA_P256_ALGORITHM,
                name,
                0,
                0,
            ))?;
            check(NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG))?;
        } else {
            check(status)?;
        }
        let mut export_policy = [0u8; 4];
        let mut length = 0;
        check(NCryptGetProperty(
            key.0,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            export_policy.as_mut_ptr(),
            4,
            &mut length,
            0,
        ))?;
        if length != 4 || u32::from_le_bytes(export_policy) != 0 {
            return Err(KeyStoreError::Unavailable);
        }
    }
    Ok(DeviceKey {
        key,
        _provider: provider,
    })
}

pub fn identity(create: bool) -> Result<KeyIdentity, KeyStoreError> {
    let device = open_key(create)?;
    let mut blob = [0u8; 72];
    let mut length = 0;
    check(unsafe {
        NCryptExportKey(
            device.key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            blob.as_mut_ptr(),
            blob.len() as u32,
            &mut length,
            NCRYPT_SILENT_FLAG,
        )
    })?;
    if length != 72
        || blob[..4] != BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes()
        || blob[4..8] != 32u32.to_le_bytes()
    {
        return Err(KeyStoreError::Unavailable);
    }
    blob[7] = 4;
    super::identity_from_point(&blob[7..], KeyProtection::WindowsTpm2)
}

pub fn sign(message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    let device = open_key(false)?;
    let hash = Sha256::digest(message);
    let mut raw = [0u8; 64];
    let mut length = 0;
    check(unsafe {
        NCryptSignHash(
            device.key.0,
            null(),
            hash.as_ptr(),
            32,
            raw.as_mut_ptr(),
            raw.len() as u32,
            &mut length,
            NCRYPT_SILENT_FLAG,
        )
    })?;
    if length != 64 {
        return Err(KeyStoreError::Unavailable);
    }
    let signature = Signature::from_slice(&raw).map_err(|_| KeyStoreError::Unavailable)?;
    Ok(signature.to_der().as_bytes().to_vec())
}

fn permanent_adapters() -> Result<Vec<MacAddressRecord>, KeyStoreError> {
    let mut table = null_mut();
    if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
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
        return Err(KeyStoreError::Unavailable);
    }
    let mut firmware = vec![0; size as usize];
    if unsafe { GetSystemFirmwareTable(RSMB, 0, firmware.as_mut_ptr(), size) } != size {
        return Err(KeyStoreError::Unavailable);
    }
    let (platform_uuid, serial_number) =
        super::smbios::identifiers(&firmware).ok_or(KeyStoreError::Unavailable)?;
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
