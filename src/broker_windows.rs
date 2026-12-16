use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::ptr::{null, null_mut};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Services::*;
use windows_sys::core::w;

const PIPE: &str = r"\\.\pipe\org.deviceproof.agent.v2";

pub struct Listener(NamedPipeServer);

fn create(first: bool) -> io::Result<NamedPipeServer> {
    let mut descriptor = null_mut();
    let rules = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)");
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rules,
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(PIPE, (&raw mut attributes).cast());
        LocalFree(descriptor);
        result
    }
}

impl Listener {
    pub fn open() -> io::Result<Self> {
        create(true).map(Self)
    }

    pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.0.connect().await?;
        Ok(std::mem::replace(&mut self.0, create(false)?))
    }
}

fn running_service(process_id: u32) -> bool {
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return false;
        }
        let service = OpenServiceW(manager, w!("DeviceProofAgent"), SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        if service.is_null() {
            return false;
        }
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut size = 0;
        let result = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut size,
        );
        CloseServiceHandle(service);
        result != 0 && status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId == process_id
    }
}

pub async fn connect() -> io::Result<NamedPipeClient> {
    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(0x12019b)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(PIPE)?;
    let mut process_id = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut process_id) } == 0
        || !running_service(process_id)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle()) }
}
