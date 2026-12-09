//! Apply outbound routing options to new IPv4 stream and datagram sockets in this process.
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

mod hook;
pub use hook::SocketHook;
pub use platform::{Handle as SocketHandle, SocketOptions, handle as socket_handle};
