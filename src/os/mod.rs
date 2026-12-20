// Everything that differs between operating systems lives here, one folder each.
// The build picks Host, tests build all of them so every parser runs everywhere.
use std::time::Duration;

use crate::state::Link;

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(windows, test))]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::Linux as Host;
#[cfg(target_os = "macos")]
pub use macos::Macos as Host;
#[cfg(windows)]
pub use windows::Windows as Host;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!("netcheck runs on Linux, macOS and Windows");

pub trait Os {
    // Default route, its addresses, the DNS servers and Wi-Fi, without Tailscale
    async fn link() -> Link;
    // Program and arguments that trace the path to target, one hop per output line
    fn trace(target: &str, max_hops: u8) -> (&'static str, Vec<String>);
    // ping arguments for one echo to target that waits at most timeout
    fn ping(target: &str, timeout: Duration) -> Vec<String>;
    // Program and arguments for one echo with size bytes of payload and fragmenting
    // forbidden, target is an IPv4 or IPv6 address
    fn ping_unfragmented(target: &str, size: u16) -> (&'static str, Vec<String>);
}

fn args<const N: usize>(args: [&str; N]) -> Vec<String> {
    args.map(String::from).into()
}
