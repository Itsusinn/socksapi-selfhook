use socksapi_selfhook::{SocketHook, SocketOptions, socket_handle};
use std::{
    collections::HashSet,
    env, io,
    net::{Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket},
    sync::{Barrier, mpsc},
    thread,
};

const WORKERS: usize = 8;
const PAIRS: usize = 16;

fn exercise(options: SocketOptions) -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    let guard = SocketHook::install_observed(options.clone(), tx)?;
    assert!(
        matches!(SocketHook::install(options.clone()), Err(e) if e.kind() == io::ErrorKind::AlreadyExists)
    );
    let start = Barrier::new(WORKERS);
    let sockets = thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| -> io::Result<Vec<_>> {
                    start.wait();
                    let mut sockets = Vec::new();
                    for _ in 0..PAIRS {
                        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                        let _v6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
                        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
                        options.verify(&tcp)?;
                        options.verify(&udp)?;
                        sockets.push((tcp, udp));
                    }
                    Ok(sockets)
                })
            })
            .collect();
        let mut all = Vec::new();
        for worker in workers {
            all.extend(worker.join().expect("socket worker panicked")?);
        }
        Ok::<_, io::Error>(all)
    })?;
    let expected: HashSet<_> = sockets
        .iter()
        .flat_map(|(tcp, udp)| [socket_handle(tcp), socket_handle(udp)])
        .collect();
    let events: Vec<_> = rx.try_iter().collect();
    assert_eq!(events.len(), 2 * WORKERS * PAIRS);
    assert_eq!(events.into_iter().collect::<HashSet<_>>(), expected);
    drop(guard);
    let _outside = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    assert!(rx.try_iter().next().is_none());
    Ok(())
}

fn check_error_and_reinstall() -> io::Result<io::Error> {
    // The same third-party socket creation entry now reports the setsockopt error.
    #[cfg(target_os = "linux")]
    let invalid = SocketOptions {
        device: Some("selfhook-noif".into()),
        ..Default::default()
    };
    #[cfg(windows)]
    let invalid = SocketOptions { index: 0x00ff_fffe };
    let guard = SocketHook::install(invalid)?;
    let error = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect_err("invalid interface accepted");
    #[cfg(windows)]
    assert_eq!(error.raw_os_error(), Some(10022)); // WSAEINVAL
    #[cfg(target_os = "linux")]
    assert_eq!(error.raw_os_error(), Some(19)); // ENODEV

    drop(guard);
    let _restored = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(error)
}

fn main() -> io::Result<()> {
    let mut options = SocketOptions::default();
    if let Some(arg) = env::args().nth(1) {
        #[cfg(windows)]
        {
            options.index = arg.parse().map_err(io::Error::other)?;
        }
        #[cfg(target_os = "linux")]
        {
            options.device = Some(arg);
        }
    }
    exercise(options)?;
    let error = check_error_and_reinstall()?;
    println!(
        "Verified {} IPv4 sockets across {WORKERS} threads, error propagation ({error}) and detach",
        2 * WORKERS * PAIRS
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn downstream_socket_creation() -> std::io::Result<()> {
        // The test harness adds its own argv; use the default route here.
        super::exercise(Default::default())?;
        super::check_error_and_reinstall()?;
        Ok(())
    }
}
