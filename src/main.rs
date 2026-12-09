use std::{
    env, io,
    net::{Ipv4Addr, SocketAddrV4},
    os::windows::io::AsRawSocket,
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
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IP_UNICAST_IF, IPPROTO_IP, SOCK_DGRAM, SOCK_STREAM, WSAGetLastError,
    getsockopt, setsockopt,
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
    index: u32,
    // Only this current-thread demo creates sockets during the hook window.
    ipv4: bool,
    events: Vec<(usize, io::Result<()>)>,
}

impl InvocationListener for SocketHook {
    fn on_enter(&mut self, call: InvocationContext<'_>) {
        self.ipv4 =
            call.arg(0) as u16 == AF_INET && matches!(call.arg(1) as i32, SOCK_STREAM | SOCK_DGRAM);
    }

    fn on_leave(&mut self, call: InvocationContext<'_>) {
        let socket = call.return_value();
        if !self.ipv4 || socket == INVALID_SOCKET {
            return;
        }
        let index = self.index.to_be_bytes();
        // Winsock copies the four network-order bytes before returning.
        let rc = unsafe { setsockopt(socket, IPPROTO_IP, IP_UNICAST_IF, index.as_ptr(), 4) };
        let result = if rc == 0 { Ok(()) } else { Err(wsa_error()) };
        self.events.push((socket, result));
    }
}

fn wsa_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

impl SocketHook {
    fn verify(&self, protocol: &str, socket: usize) -> io::Result<()> {
        let (_, result) = self
            .events
            .iter()
            .find(|(seen, _)| *seen == socket)
            .ok_or_else(|| io::Error::other(format!("{protocol}: hook missed {socket:#x}")))?;
        if let Err(error) = result {
            return Err(io::Error::other(format!("{protocol}: setsockopt: {error}")));
        }
        let mut bytes = [0; 4];
        let mut len = 4;
        // The handle is still owned by Tokio and the buffer is four writable bytes.
        if unsafe {
            getsockopt(
                socket,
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
                "{protocol}: expected {}, got {bytes:?} (len {len})",
                self.index
            )));
        }
        println!("{protocol}: socket={socket:#x} IP_UNICAST_IF={readback}");
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let (index, tcp_peer, udp_peer, peers) = match args.as_slice() {
        [] => {
            let listener = TcpListener::bind(local).await?;
            let udp = UdpSocket::bind(local).await?;
            (
                0,
                listener.local_addr()?,
                udp.local_addr()?,
                Some((listener, udp)),
            )
        }
        [index, peer] => {
            let index: u32 = index.parse().map_err(io::Error::other)?;
            let addr = SocketAddrV4::new(peer.parse().map_err(io::Error::other)?, 53);
            (index, addr.into(), addr.into(), None)
        }
        _ => {
            return Err(io::Error::other(
                "usage: frida-socket-demo [IF_INDEX DNS_SERVER_IPV4]",
            ));
        }
    };

    let gum = Gum::obtain();
    let create = Process::obtain(&gum)
        .find_module_by_name("ws2_32.dll")
        .and_then(|dll| dll.find_export_by_name("WSASocketW"))
        .ok_or_else(|| io::Error::other("WSASocketW export not found"))?;
    let mut interceptor = Interceptor::obtain(&gum);
    let mut observed = SocketHook {
        index,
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
    observed.verify("TCP", tcp.as_raw_socket() as usize)?;
    observed.verify("UDP", udp.as_raw_socket() as usize)?;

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
