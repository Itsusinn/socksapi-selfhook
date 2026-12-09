mod probe;

use probe::PreparedProbe;
use socksapi_selfhook::{SocketHook, SocketOptions, socket_handle};
use std::{env, io, net::Ipv4Addr, sync::mpsc};
use tokio::net::{TcpSocket, UdpSocket};

#[cfg(target_os = "linux")]
fn parse(args: Vec<String>) -> io::Result<(SocketOptions, Option<Ipv4Addr>)> {
    let usage = "usage: frida-socket-demo [--mark NUMBER] [--device IFNAME] [--dns IPV4]";
    let mut settings = SocketOptions::default();
    let mut dns = None;
    let mut args = args.into_iter();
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
                settings.device = Some(value);
            }
            "--dns" if dns.is_none() => dns = Some(value.parse().map_err(io::Error::other)?),
            _ => return Err(io::Error::other(usage)),
        }
    }
    Ok((settings, dns))
}

#[cfg(windows)]
fn parse(args: Vec<String>) -> io::Result<(SocketOptions, Option<Ipv4Addr>)> {
    match args.as_slice() {
        [] => Ok((SocketOptions { index: 0 }, None)),
        [index, peer] => Ok((
            SocketOptions {
                index: index.parse().map_err(io::Error::other)?,
            },
            Some(peer.parse().map_err(io::Error::other)?),
        )),
        _ => Err(io::Error::other(
            "usage: frida-socket-demo [IF_INDEX DNS_SERVER_IPV4]",
        )),
    }
}

struct VerifiedClients {
    tcp: TcpSocket,
    udp: UdpSocket,
}

impl VerifiedClients {
    async fn create(options: SocketOptions) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let guard = SocketHook::install_observed(options.clone(), tx)?;
        let tcp = TcpSocket::new_v4()?;
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        drop(guard);
        let seen: Vec<_> = rx.try_iter().collect();
        for (protocol, handle, readback) in [
            ("TCP", socket_handle(&tcp), options.verify(&tcp)?),
            ("UDP", socket_handle(&udp), options.verify(&udp)?),
        ] {
            if !seen.contains(&handle) {
                return Err(io::Error::other(format!(
                    "{protocol}: hook missed {handle:#x}"
                )));
            }
            println!("{protocol}: socket={handle:#x} {readback}");
        }
        Ok(Self { tcp, udp })
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let (settings, dns_peer) = parse(env::args().skip(1).collect())?;
    let probe = PreparedProbe::prepare(dns_peer).await?;
    let clients = VerifiedClients::create(settings).await?;
    probe.run(clients).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn cancellation_detaches_hook() -> io::Result<()> {
        let (tx, rx) = mpsc::channel();
        let pending = async {
            let _guard = SocketHook::install_observed(SocketOptions::default(), tx)?;
            let socket = TcpSocket::new_v4()?;
            let seen: Vec<_> = rx.try_iter().collect();
            assert!(seen.contains(&socket_handle(&socket)));
            std::future::pending::<io::Result<()>>().await
        };
        tokio::select! {
            biased;
            result = pending => return result,
            () = std::future::ready(()) => {}
        }
        let _outside = TcpSocket::new_v4()?;
        assert!(rx.try_iter().next().is_none());
        let _reinstalled = SocketHook::install(SocketOptions::default())?;
        Ok(())
    }
}
