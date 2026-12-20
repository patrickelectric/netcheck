// Built on other systems only for the tests
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod link;

use std::time::Duration;

use super::{args, Os};
use crate::state::Link;

pub struct Linux;

impl Os for Linux {
    async fn link() -> Link {
        link::read().await
    }

    fn trace(target: &str, max_hops: u8) -> (&'static str, Vec<String>) {
        (
            "tracepath",
            args(["-n", "-m", &max_hops.to_string(), target]),
        )
    }

    fn ping(target: &str, timeout: Duration) -> Vec<String> {
        let wait = timeout.as_secs().max(1).to_string();
        args(["-c", "1", "-W", &wait, target])
    }

    fn ping_unfragmented(target: &str, size: u16) -> (&'static str, Vec<String>) {
        let family = if target.contains(':') { "-6" } else { "-4" };
        let args = args([
            family,
            "-c",
            "1",
            "-W",
            "1",
            "-M",
            "do",
            "-s",
            &size.to_string(),
            target,
        ]);
        ("ping", args)
    }
}
