use std::{io, marker::PhantomData, net::Ipv4Addr};

use frida_gum::{
    Gum, Process,
    interceptor::{Interceptor, InvocationContext, InvocationListener, Listener},
};
use tokio::net::{TcpSocket, UdpSocket};

use crate::platform;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SocketCall {
    Ignore,
    Configure,
}

impl SocketCall {
    fn classify(domain: usize, kind: usize) -> Self {
        if platform::is_ipv4_socket(domain, kind) {
            Self::Configure
        } else {
            Self::Ignore
        }
    }
}

struct SocketHook {
    settings: platform::Settings,
    // The current-thread demo pairs returns with entries in call-stack order.
    calls: Vec<SocketCall>,
    events: Vec<(platform::Handle, io::Result<()>)>,
}

impl InvocationListener for SocketHook {
    fn on_enter(&mut self, call: InvocationContext<'_>) {
        self.calls
            .push(SocketCall::classify(call.arg(0), call.arg(1)));
    }

    fn on_leave(&mut self, call: InvocationContext<'_>) {
        self.returned(call.return_value());
    }
}

// Gum keeps a pointer to the observer. Its borrow must outlive native attachment,
// including when the future creating the UDP client is dropped at an await point.
struct AttachedHook<'observer> {
    interceptor: Interceptor,
    listener: Option<Listener>,
    observer: PhantomData<&'observer mut SocketHook>,
}

impl Drop for AttachedHook<'_> {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            self.interceptor.detach(listener);
        }
    }
}

impl SocketHook {
    fn new(settings: platform::Settings) -> Self {
        Self {
            settings,
            calls: Vec::new(),
            events: Vec::new(),
        }
    }

    fn returned(&mut self, value: usize) {
        if self.calls.pop() == Some(SocketCall::Configure)
            && let Some(socket) = platform::returned_handle(value)
        {
            self.events.push((socket, self.settings.apply(socket)));
        }
    }

    fn attach(&mut self) -> io::Result<AttachedHook<'_>> {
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
        let listener = interceptor
            .attach(create, self)
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(AttachedHook {
            interceptor,
            listener: Some(listener),
            observer: PhantomData,
        })
    }

    fn verify(&self, protocol: &str, socket: &impl platform::AsSocket) -> io::Result<()> {
        let handle = platform::handle(socket);
        let (_, result) = self
            .events
            .iter()
            .rev() // A released native handle can be reused by a later creation.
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

pub(super) struct VerifiedClients {
    tcp: TcpSocket,
    udp: UdpSocket,
}

impl VerifiedClients {
    pub(super) async fn create(settings: platform::Settings) -> io::Result<Self> {
        let mut observed = SocketHook::new(settings);
        let (tcp, udp) = {
            let _attached = observed.attach()?;
            let tcp = TcpSocket::new_v4();
            let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await;
            (tcp?, udp?)
        };
        observed.verify("TCP", &tcp)?;
        observed.verify("UDP", &udp)?;
        Ok(Self { tcp, udp })
    }

    pub(super) fn into_sockets(self) -> (TcpSocket, UdpSocket) {
        (self.tcp, self.udp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Keep the native attachment and all test socket creation on this one thread.
    #[tokio::test(flavor = "current_thread")]
    async fn pairs_returns_and_detaches_on_cancellation() -> io::Result<()> {
        let (settings, _) = platform::Settings::parse(Vec::new())?;
        let mut hook = SocketHook::new(settings);
        let live = TcpSocket::new_v4()?;
        let handle = platform::handle(&live);
        hook.calls
            .extend([SocketCall::Configure, SocketCall::Ignore]);
        hook.returned(handle as usize);
        assert!(hook.events.is_empty());
        hook.returned(handle as usize);
        hook.verify("TCP", &live)?;
        hook.calls.push(SocketCall::Configure);
        hook.returned(usize::MAX);
        assert_eq!(hook.events.len(), 1);
        assert!(hook.calls.is_empty());

        // A later observation for the same handle supersedes the old success.
        hook.events
            .push((handle, Err(io::Error::other("set failed"))));
        assert_eq!(
            hook.verify("TCP", &live).unwrap_err().to_string(),
            "TCP: setsockopt: set failed"
        );
        let before_attach = hook.events.len();
        let interrupted = async {
            let _active = hook.attach()?;
            let _client = TcpSocket::new_v4()?;
            std::future::pending::<io::Result<()>>().await
        };
        tokio::select! {
            biased;
            result = interrupted => return result,
            () = std::future::ready(()) => {}
        }
        let count = hook.events.len();
        assert!(
            count > before_attach,
            "expected a native callback before cancellation"
        );
        let _outside = TcpSocket::new_v4()?;
        assert_eq!(hook.events.len(), count, "listener remained attached");
        Ok(())
    }
}
