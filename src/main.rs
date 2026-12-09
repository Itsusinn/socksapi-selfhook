mod hook;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
mod probe;

use probe::Probe;
use std::{
    env, io,
    net::{Ipv4Addr, SocketAddrV4},
};
use tokio::net::{TcpListener, UdpSocket};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let (settings, dns_peer) = platform::Settings::parse(env::args().skip(1).collect())?;
    let (tcp_peer, udp_peer, peers) = if let Some(peer) = dns_peer {
        let addr = SocketAddrV4::new(peer, 53);
        (addr.into(), addr.into(), None)
    } else {
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let listener = TcpListener::bind(local).await?;
        let udp = UdpSocket::bind(local).await?;
        (
            listener.local_addr()?,
            udp.local_addr()?,
            Some((listener, udp)),
        )
    };
    let (tcp, udp) = hook::create_clients(settings).await?;

    let probe = match peers {
        Some((listener, peer)) => Probe::start_echo(listener, peer),
        None => Probe::dns(),
    };
    probe.run(tcp, tcp_peer, udp, udp_peer).await
}
