#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

use std::{
    env, io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use frida_gum::{
    Gum, Process,
    interceptor::{Interceptor, InvocationContext, InvocationListener},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, UdpSocket},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(4);
const TCP_DATA: &[u8; 9] = b"frida-tcp";
const UDP_DATA: &[u8; 9] = b"frida-udp";
// Standard A query for example.com, with the transaction ID filled in per run.
const DNS_QUERY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";

fn check_dns(query: &[u8], reply: &[u8]) -> io::Result<()> {
    if reply.len() < query.len()
        || reply[..2] != query[..2]
        || reply[2] & 0x80 == 0
        || reply[3] & 15 != 0
        || reply[4..6] != [0, 1]
        || reply[6..8] == [0, 0]
        || reply[12..query.len()] != query[12..]
    {
        return Err(io::Error::other("unexpected DNS response"));
    }
    Ok(())
}

struct SocketHook {
    settings: platform::Settings,
    // Only this current-thread demo creates sockets during the hook window.
    ipv4: bool,
    events: Vec<(platform::Handle, io::Result<()>)>,
}

impl InvocationListener for SocketHook {
    fn on_enter(&mut self, call: InvocationContext<'_>) {
        self.ipv4 = platform::is_ipv4_socket(call.arg(0), call.arg(1));
    }

    fn on_leave(&mut self, call: InvocationContext<'_>) {
        if self.ipv4
            && let Some(socket) = platform::returned_handle(call.return_value())
        {
            self.events.push((socket, self.settings.apply(socket)));
        }
    }
}
impl SocketHook {
    fn verify(&self, protocol: &str, socket: platform::Handle) -> io::Result<()> {
        let (_, result) = self
            .events
            .iter()
            .find(|(seen, _)| *seen == socket)
            .ok_or_else(|| io::Error::other(format!("{protocol}: hook missed {socket:#x}")))?;
        if let Err(error) = result {
            return Err(io::Error::other(format!("{protocol}: setsockopt: {error}")));
        }
        println!(
            "{protocol}: socket={socket:#x} {}",
            self.settings.verify(socket)?
        );
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let (settings, dns_peer) = platform::Settings::parse(&args)?;
    let (tcp_peer, udp_peer, peers) = if let Some(peer) = dns_peer {
        let addr = SocketAddrV4::new(peer, 53);
        (addr.into(), addr.into(), None)
    } else {
        let listener = TcpListener::bind(local).await?;
        let udp = UdpSocket::bind(local).await?;
        (
            listener.local_addr()?,
            udp.local_addr()?,
            Some((listener, udp)),
        )
    };
    let gum = Gum::obtain();
    let create = Process::obtain(&gum)
        .find_module_by_name(platform::MODULE)
        .and_then(|module| module.find_export_by_name(platform::FUNCTION))
        .ok_or_else(|| {
            io::Error::other(format!(
                "{}!{} export not found",
                platform::MODULE,
                platform::FUNCTION
            ))
        })?;
    let mut interceptor = Interceptor::obtain(&gum);
    let mut observed = SocketHook {
        settings,
        ipv4: false,
        events: Vec::new(),
    };
    let hook = interceptor
        .attach(create, &mut observed)
        .map_err(|err| io::Error::other(err.to_string()))?;
    let tcp = TcpSocket::new_v4();
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await;
    interceptor.detach(hook);
    let (tcp, udp) = (tcp?, udp?);
    observed.verify("TCP", platform::handle(&tcp))?;
    observed.verify("UDP", platform::handle(&udp))?;

    let dns = peers.is_none();
    let mut query = DNS_QUERY.to_vec();
    query[..2].copy_from_slice(&(std::process::id() as u16).to_be_bytes());
    if let Some((listener, peer)) = peers {
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await?;
            let mut buf = [0; 9];
            conn.read_exact(&mut buf).await?;
            conn.write_all(&buf).await
        });
        tokio::spawn(async move {
            let mut buf = [0; 9];
            let (len, src) = peer.recv_from(&mut buf).await?;
            peer.send_to(&buf[..len], src).await
        });
    }

    let tcp_probe = async {
        let mut conn = tcp.connect(tcp_peer).await?;
        let data = if dns { &query[..] } else { TCP_DATA };
        if dns {
            let mut frame = (data.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(data);
            conn.write_all(&frame).await?;
        } else {
            conn.write_all(data).await?;
        }
        let len = if dns {
            conn.read_u16().await? as usize
        } else {
            data.len()
        };
        let mut reply = vec![0; len];
        conn.read_exact(&mut reply).await?;
        if dns {
            check_dns(&query, &reply)?;
        } else if reply != data {
            return Err(io::Error::other("TCP echo mismatch"));
        }
        conn.local_addr()
    };
    let udp_probe = async {
        udp.connect(udp_peer).await?;
        udp.send(if dns { &query } else { UDP_DATA }).await?;
        let mut reply = [0; 512];
        let len = udp.recv(&mut reply).await?;
        if dns {
            check_dns(&query, &reply[..len])?;
        } else if &reply[..len] != UDP_DATA {
            return Err(io::Error::other("UDP echo mismatch"));
        }
        udp.local_addr()
    };
    let (tcp, udp) = tokio::join!(timeout(LIMIT, tcp_probe), timeout(LIMIT, udp_probe));
    let mut success = true;
    for (protocol, peer, result) in [("TCP", tcp_peer, tcp), ("UDP", udp_peer, udp)] {
        match result.map_err(io::Error::from).and_then(|r| r) {
            Ok(src) => println!(
                "{protocol}: {src} -> {peer} {} OK",
                if dns { "DNS response" } else { "echo" }
            ),
            Err(err) => {
                eprintln!("{protocol}: {peer}: {err}");
                success = false;
            }
        }
    }
    if success {
        Ok(())
    } else {
        Err(io::Error::other("traffic check failed"))
    }
}
