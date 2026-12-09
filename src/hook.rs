use std::{io, net::Ipv4Addr};

use frida_gum::{
    Gum, Process,
    interceptor::{Interceptor, InvocationContext, InvocationListener},
};
use tokio::net::{TcpSocket, UdpSocket};

use crate::platform;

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
    fn verify(&self, protocol: &str, socket: &impl platform::AsSocket) -> io::Result<()> {
        let handle = platform::handle(socket);
        let (_, result) = self
            .events
            .iter()
            .find(|(seen, _)| *seen == handle)
            .ok_or_else(|| io::Error::other(format!("{protocol}: hook missed {handle:#x}")))?;
        if let Err(error) = result {
            return Err(io::Error::other(format!("{protocol}: setsockopt: {error}")));
        }
        println!(
            "{protocol}: socket={handle:#x} {}",
            self.settings.verify(socket)?
        );
        Ok(())
    }
}

pub(super) async fn create_clients(
    settings: platform::Settings,
) -> io::Result<(TcpSocket, UdpSocket)> {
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
    observed.verify("TCP", &tcp)?;
    observed.verify("UDP", &udp)?;
    Ok((tcp, udp))
}
