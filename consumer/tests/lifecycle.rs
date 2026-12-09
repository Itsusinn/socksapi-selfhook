use socksapi_selfhook::{SocketHook, SocketOptions};
use std::{io, net::UdpSocket, sync::Barrier, thread};

#[test]
fn install_and_drop_while_other_threads_create_sockets() -> io::Result<()> {
    const WORKERS: usize = 4;
    let start = Barrier::new(WORKERS + 1);
    // Initialize Gum before releasing the socket workers.
    drop(SocketHook::install(SocketOptions::default())?);
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..WORKERS {
            workers.push(scope.spawn(|| -> io::Result<()> {
                start.wait();
                for _ in 0..256 {
                    UdpSocket::bind(("127.0.0.1", 0))?;
                }
                Ok(())
            }));
        }
        start.wait();
        for _ in 0..16 {
            let guard = SocketHook::install(SocketOptions::default())?;
            UdpSocket::bind(("127.0.0.1", 0))?;
            scope.spawn(move || drop(guard)).join().unwrap();
        }
        for worker in workers {
            worker.join().unwrap()?;
        }
        Ok(())
    })
}
