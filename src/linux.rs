use std::{
    io,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
};

use socket2::SockRef;
pub use std::os::fd::AsFd as AsSocket;

pub(crate) const INVALID_ARGUMENT: i32 = libc::EINVAL;
pub const MODULE: &str = "libc.so.6";
pub const FUNCTION: &str = "socket";
pub type Handle = RawFd;

pub fn handle(socket: &impl AsSocket) -> Handle {
    socket.as_fd().as_raw_fd()
}

pub fn is_ipv4_socket(domain: usize, kind: usize) -> bool {
    let kind = kind as i32 & !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK);
    domain as i32 == libc::AF_INET && matches!(kind, libc::SOCK_STREAM | libc::SOCK_DGRAM)
}

pub(crate) fn discard(fd: Handle) {
    // The descriptor is still owned by the socket creation call.
    unsafe { libc::close(fd) };
}

pub fn returned_handle(value: usize) -> Option<Handle> {
    let fd = value as RawFd;
    (fd >= 0).then_some(fd)
}

#[derive(Clone, Debug, Default)]
pub struct SocketOptions {
    /// Optional SO_MARK value for policy routing.
    pub mark: Option<u32>,
    /// Optional interface name for SO_BINDTODEVICE.
    pub device: Option<String>,
}

impl SocketOptions {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.device.as_ref().is_some_and(|name| {
            name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0)
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network interface name",
            ));
        }
        Ok(())
    }

    pub(crate) fn apply(&self, fd: Handle) -> io::Result<()> {
        // socket() has succeeded and its caller has not yet received the fd.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = SockRef::from(&fd);
        if let Some(mark) = self.mark {
            socket.set_mark(mark)?;
        }
        if let Some(device) = &self.device {
            socket.bind_device(Some(device.as_bytes()))?;
        }
        Ok(())
    }

    /// Read back the socket options and check them against the requested values.
    pub fn verify(&self, socket: &impl AsSocket) -> io::Result<String> {
        let socket = SockRef::from(socket);
        let mark = socket.mark()?;
        let device = socket.device()?;
        let readback = format!(
            "SO_MARK={mark:#x} SO_BINDTODEVICE={}",
            device
                .as_deref()
                .map(String::from_utf8_lossy)
                .as_deref()
                .unwrap_or("(none)")
        );
        if self.mark.is_some_and(|expected| expected != mark)
            || self
                .device
                .as_ref()
                .is_some_and(|expected| Some(expected.as_bytes()) != device.as_deref())
        {
            return Err(io::Error::other(format!(
                "socket option mismatch: {readback}"
            )));
        }
        Ok(readback)
    }
}
