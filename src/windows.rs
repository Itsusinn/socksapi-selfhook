pub use std::os::windows::io::AsSocket;
use std::{io, os::windows::io::AsRawSocket};

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IP_UNICAST_IF, IPPROTO_IP, SOCK_DGRAM, SOCK_STREAM, WSAGetLastError,
    closesocket, getsockopt, setsockopt,
};
pub(crate) const INVALID_ARGUMENT: i32 = windows_sys::Win32::Networking::WinSock::WSAEINVAL;
pub const MODULE: &str = "ws2_32.dll";
pub const FUNCTION: &str = "WSASocketW";
pub type Handle = usize;

pub fn handle(socket: &impl AsSocket) -> Handle {
    socket.as_socket().as_raw_socket() as usize
}

pub fn is_ipv4_socket(domain: usize, kind: usize) -> bool {
    domain as u16 == AF_INET && matches!(kind as i32, SOCK_STREAM | SOCK_DGRAM)
}

pub fn returned_handle(value: usize) -> Option<Handle> {
    (value != INVALID_SOCKET).then_some(value)
}

pub(crate) fn discard(socket: Handle) {
    // WSASocketW has not yet returned this socket to its caller.
    unsafe { closesocket(socket) };
}

fn wsa_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

#[derive(Clone, Debug, Default)]
pub struct SocketOptions {
    /// Outbound IPv4 interface index. Zero selects the system default.
    pub index: u32,
}

impl SocketOptions {
    pub(crate) fn apply(&self, socket: Handle) -> io::Result<()> {
        let index = self.index.to_be_bytes();
        // Winsock copies the four network-order bytes before returning.
        let rc = unsafe { setsockopt(socket, IPPROTO_IP, IP_UNICAST_IF, index.as_ptr(), 4) };
        if rc == 0 { Ok(()) } else { Err(wsa_error()) }
    }

    /// Read back the socket options and check them against the requested values.
    pub fn verify(&self, socket: &impl AsSocket) -> io::Result<String> {
        let mut bytes = [0; 4];
        let mut len = 4;
        // The caller still owns the socket and the buffer is four writable bytes.
        if unsafe {
            getsockopt(
                handle(socket),
                IPPROTO_IP,
                IP_UNICAST_IF,
                bytes.as_mut_ptr(),
                &mut len,
            )
        } != 0
        {
            return Err(wsa_error());
        }
        // Windows expects network order on set, but returns the index in host order.
        let readback = u32::from_ne_bytes(bytes);
        if len != 4 || readback != self.index {
            return Err(io::Error::other(format!(
                "expected {}, got {bytes:?} (len {len})",
                self.index
            )));
        }

        Ok(format!("IP_UNICAST_IF={readback}"))
    }
}
