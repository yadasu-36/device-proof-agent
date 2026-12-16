use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use tokio::net::{UnixListener, UnixStream};

const SOCKET: &str = "/private/var/run/org.deviceproof.agent.sock";

pub struct Listener(UnixListener);

impl Listener {
    pub fn open() -> io::Result<Self> {
        if let Ok(metadata) = fs::symlink_metadata(SOCKET) {
            if !metadata.file_type().is_socket() || metadata.uid() != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match std::os::unix::net::UnixStream::connect(SOCKET) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(SOCKET)?
                }
                _ => return Err(io::ErrorKind::AddrInUse.into()),
            }
        }
        let socket = UnixListener::bind(SOCKET)?;
        std::os::unix::fs::chown(SOCKET, Some(0), Some(20))?;
        fs::set_permissions(SOCKET, Permissions::from_mode(0o660))?;
        Ok(Self(socket))
    }

    pub async fn accept(&mut self) -> io::Result<UnixStream> {
        self.0.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(SOCKET);
    }
}

pub async fn connect() -> io::Result<UnixStream> {
    let stream = UnixStream::connect(SOCKET).await?;
    if stream.peer_cred()?.uid() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(stream)
}
