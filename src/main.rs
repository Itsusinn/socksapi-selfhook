mod hook;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
mod probe;

use hook::VerifiedClients;
use probe::PreparedProbe;
use std::{env, io};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let (settings, dns_peer) = platform::Settings::parse(env::args().skip(1).collect())?;
    let probe = PreparedProbe::prepare(dns_peer).await?;
    let clients = VerifiedClients::create(settings).await?;
    probe.run(clients).await
}
