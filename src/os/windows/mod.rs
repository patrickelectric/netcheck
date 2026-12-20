// Built on other systems only for the tests
#![cfg_attr(not(windows), allow(dead_code))]

mod link;

use std::time::Duration;

use super::{args, Os};
use crate::state::Link;

pub struct Windows;

impl Os for Windows {
    async fn link() -> Link {
        link::read().await
    }

    fn trace(target: &str, max_hops: u8) -> (&'static str, Vec<String>) {
        let max_hops = max_hops.to_string();
        (
            "tracert",
            args(["-d", "-h", &max_hops, "-w", "1000", target]),
        )
    }

    fn ping(target: &str, timeout: Duration) -> Vec<String> {
        let wait = timeout.as_millis().to_string();
        args(["-n", "1", "-w", &wait, target])
    }

    // -f is IPv4 only, IPv6 routers never fragment anyway
    fn ping_unfragmented(target: &str, size: u16) -> (&'static str, Vec<String>) {
        let size = size.to_string();
        if target.contains(':') {
            return (
                "ping",
                args(["-6", "-n", "1", "-w", "1000", "-l", &size, target]),
            );
        }
        let args = args(["-n", "1", "-w", "1000", "-f", "-l", &size, target]);
        ("ping", args)
    }
}
