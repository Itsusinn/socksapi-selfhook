use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
};

use socket2::SockRef;

pub const MODULE: &str = "libc.so.6";
pub const FUNCTION: &str = "socket";
pub type Handle = RawFd;

pub fn handle(socket: &impl AsRawFd) -> Handle {
    socket.as_raw_fd()
}

pub fn is_ipv4_socket(domain: usize, kind: usize) -> bool {
    let kind = kind as i32 & !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK);
    domain as i32 == libc::AF_INET && matches!(kind, libc::SOCK_STREAM | libc::SOCK_DGRAM)
}

pub fn returned_handle(value: usize) -> Option<Handle> {
    let fd = value as RawFd;
    (fd >= 0).then_some(fd)
}

#[derive(Default)]
pub struct Settings {
    mark: Option<u32>,
    device: Option<String>,
}

impl Settings {
    pub fn parse(args: &[String]) -> io::Result<(Self, Option<Ipv4Addr>)> {
        let usage = "usage: frida-socket-demo [--mark NUMBER] [--device IFNAME] [--dns IPV4]";
        let mut settings = Self::default();
        let mut dns = None;
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            let value = args.next().ok_or_else(|| io::Error::other(usage))?;
            match flag.as_str() {
                "--mark" if settings.mark.is_none() => {
                    let mark = match value.strip_prefix("0x") {
                        Some(hex) => u32::from_str_radix(hex, 16),
                        None => value.parse(),
                    };
                    settings.mark = Some(mark.map_err(io::Error::other)?);
                }
                "--device" if settings.device.is_none() => {
                    if value.is_empty() || value.len() >= libc::IFNAMSIZ {
                        return Err(io::Error::other("invalid network interface name length"));
                    }
                    settings.device = Some(value.clone());
                }
                "--dns" if dns.is_none() => dns = Some(value.parse().map_err(io::Error::other)?),
                _ => return Err(io::Error::other(usage)),
            }
        }
        Ok((settings, dns))
    }

    pub fn apply(&self, fd: Handle) -> io::Result<()> {
        // socket() has succeeded and its caller has not yet received the fd.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = SockRef::from(&fd);
        if let Some(mark) = self.mark {
            socket
                .set_mark(mark)
                .map_err(|e| io::Error::other(format!("SO_MARK: {e}")))?;
        }
        if let Some(device) = &self.device {
            socket
                .bind_device(Some(device.as_bytes()))
                .map_err(|e| io::Error::other(format!("SO_BINDTODEVICE {device}: {e}")))?;
        }
        Ok(())
    }

    pub fn verify(&self, fd: Handle) -> io::Result<String> {
        // The TCP or UDP owner in main is still alive during readback.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = SockRef::from(&fd);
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
