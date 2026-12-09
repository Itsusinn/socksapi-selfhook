use std::{io, net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, UdpSocket},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(4);
const TCP_DATA: &[u8; 9] = b"frida-tcp";
const UDP_DATA: &[u8; 9] = b"frida-udp";
// Standard A query for example.com, with the transaction ID filled in per run.
const DNS_QUERY: &[u8; 29] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";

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

pub(super) enum Probe {
    Echo,
    Dns([u8; DNS_QUERY.len()]),
}

impl Probe {
    pub(super) fn dns() -> Self {
        let mut query = *DNS_QUERY;
        query[..2].copy_from_slice(&(std::process::id() as u16).to_be_bytes());
        Self::Dns(query)
    }

    pub(super) fn start_echo(listener: TcpListener, peer: UdpSocket) -> Self {
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await?;
            let mut buf = [0; TCP_DATA.len()];
            conn.read_exact(&mut buf).await?;
            conn.write_all(&buf).await
        });
        tokio::spawn(async move {
            let mut buf = [0; UDP_DATA.len()];
            let (len, src) = peer.recv_from(&mut buf).await?;
            peer.send_to(&buf[..len], src).await
        });
        Self::Echo
    }

    fn check_reply(&self, protocol: &str, echo: &[u8], reply: &[u8]) -> io::Result<()> {
        match self {
            Self::Dns(query) => check_dns(query, reply),
            Self::Echo if reply == echo => Ok(()),
            Self::Echo => Err(io::Error::other(format!("{protocol} echo mismatch"))),
        }
    }

    async fn tcp(&self, socket: TcpSocket, peer: SocketAddr) -> io::Result<SocketAddr> {
        let mut conn = socket.connect(peer).await?;
        let len = match self {
            Self::Echo => {
                conn.write_all(TCP_DATA).await?;
                TCP_DATA.len()
            }
            Self::Dns(query) => {
                let mut frame = (query.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(query);
                conn.write_all(&frame).await?;
                conn.read_u16().await? as usize
            }
        };
        let mut reply = vec![0; len];
        conn.read_exact(&mut reply).await?;
        self.check_reply("TCP", TCP_DATA, &reply)?;
        conn.local_addr()
    }

    async fn udp(&self, socket: UdpSocket, peer: SocketAddr) -> io::Result<SocketAddr> {
        socket.connect(peer).await?;
        let data: &[u8] = match self {
            Self::Echo => UDP_DATA,
            Self::Dns(query) => query,
        };
        socket.send(data).await?;
        let mut reply = [0; 512];
        let len = socket.recv(&mut reply).await?;
        self.check_reply("UDP", UDP_DATA, &reply[..len])?;
        socket.local_addr()
    }

    pub(super) async fn run(
        &self,
        tcp: TcpSocket,
        tcp_peer: SocketAddr,
        udp: UdpSocket,
        udp_peer: SocketAddr,
    ) -> io::Result<()> {
        let (tcp, udp) = tokio::join!(
            timeout(LIMIT, self.tcp(tcp, tcp_peer)),
            timeout(LIMIT, self.udp(udp, udp_peer)),
        );
        let label = match self {
            Self::Echo => "echo",
            Self::Dns(_) => "DNS response",
        };
        let mut success = true;
        for (protocol, peer, result) in [("TCP", tcp_peer, tcp), ("UDP", udp_peer, udp)] {
            match result.map_err(io::Error::from).and_then(|r| r) {
                Ok(src) => println!("{protocol}: {src} -> {peer} {label} OK"),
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
}
