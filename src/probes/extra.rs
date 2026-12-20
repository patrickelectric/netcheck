use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::{command, dns, elapsed_ms, link};
use crate::os::{Host, Os};
use crate::state::{self, Extra, Link};

const DUAL_STACK_HOST: &str = "www.google.com";
const PORTAL_URL: &str = "http://connectivitycheck.gstatic.com/generate_204";
const PMTU_TARGET: &str = "1.1.1.1";
const PMTU_MAX: u16 = 1500;
const PMTU_MIN: u16 = 1280;
// IPv4 header plus ICMP header
const PMTU_OVERHEAD: u16 = 28;
const PMTU_TRIES: usize = 3;
// RFC 8305 connection attempt delay
const HAPPY_EYEBALLS_DELAY_MS: f64 = 250.0;
const TIMEOUT: Duration = Duration::from_secs(3);
const INTERVAL: Duration = Duration::from_secs(60);

// What a dual stack client loses before it ends up on a working connection
pub fn happy_eyeballs_delay(
    has_global_v6: bool,
    v4_ms: Option<f64>,
    v6_ms: Option<f64>,
) -> Option<f64> {
    match (has_global_v6, v4_ms, v6_ms) {
        (false, _, _) => Some(0.0),
        (true, Some(v4), Some(v6)) => Some((v6 - v4).clamp(0.0, HAPPY_EYEBALLS_DELAY_MS)),
        (true, Some(_), None) => Some(HAPPY_EYEBALLS_DELAY_MS),
        (true, None, _) => None,
    }
}

async fn resolve_time(server: IpAddr, qtype: u16) -> Option<f64> {
    let id = dns::random() as u16;
    let start = Instant::now();
    let reply = tokio::time::timeout(
        TIMEOUT,
        dns::udp(server, dns::encode(id, DUAL_STACK_HOST, qtype)),
    )
    .await
    .ok()?
    .ok()?;
    dns::check(&reply, id).ok()?;
    Some(elapsed_ms(start))
}

async fn connect_time(address: Option<SocketAddr>) -> Option<f64> {
    let start = Instant::now();
    tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(address?))
        .await
        .ok()?
        .ok()?;
    Some(elapsed_ms(start))
}

async fn fits(mtu: u16) -> bool {
    let args = Host::ping_unfragmented(PMTU_TARGET, mtu - PMTU_OVERHEAD);
    // Lost replies are not a size problem, retry before calling it too big.
    // Only a reply carries a TTL, Windows ping can exit 0 on "needs to be fragmented"
    for _ in 0..PMTU_TRIES {
        let output = command("ping", &args).await.unwrap_or_default();
        if output.to_ascii_lowercase().contains("ttl=") {
            return true;
        }
    }
    false
}

pub async fn path_mtu() -> Option<u16> {
    if fits(PMTU_MAX).await {
        return Some(PMTU_MAX);
    }
    if !fits(PMTU_MIN).await {
        return None;
    }
    let (mut low, mut high) = (PMTU_MIN, PMTU_MAX);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if fits(middle).await {
            low = middle;
        } else {
            high = middle;
        }
    }
    Some(low)
}

// Anything but a 204 is a captive portal answering in place of the real server
async fn portal() -> Option<(u16, Option<String>)> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()
        .ok()?;
    let response = client.get(PORTAL_URL).send().await.ok()?;
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|location| location.to_str().ok())
        .map(String::from);
    Some((response.status().as_u16(), location))
}

pub async fn round(link: &Link) {
    let generation = state::with(|state| state.generation);
    let has_global_v6 = link.ipv6.iter().any(|address| link::is_global_v6(address));
    let server = link
        .dns_servers
        .iter()
        .find_map(|server| server.parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::from([1, 1, 1, 1]));
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((DUAL_STACK_HOST, 443))
        .await
        .map(|addresses| addresses.collect())
        .unwrap_or_default();
    let v4 = addresses.iter().find(|address| address.is_ipv4()).copied();
    let v6 = addresses.iter().find(|address| address.is_ipv6()).copied();

    let (a_ms, aaaa_ms, v4_connect_ms, v6_connect_ms, pmtu, portal, dns_hijack) = tokio::join!(
        resolve_time(server, dns::TYPE_A),
        resolve_time(server, dns::TYPE_AAAA),
        connect_time(v4),
        connect_time(v6),
        path_mtu(),
        portal(),
        dns::hijacked(link),
    );
    let (portal_status, portal_location) = portal.unzip();
    let extra = Extra {
        has_global_v6,
        a_ms,
        aaaa_ms,
        v4_connect_ms,
        v6_connect_ms,
        happy_eyeballs_delay_ms: happy_eyeballs_delay(has_global_v6, v4_connect_ms, v6_connect_ms),
        pmtu,
        portal_status,
        portal_location: portal_location.flatten(),
        dns_hijack,
    };
    if let Some(pmtu) = pmtu.filter(|pmtu| *pmtu < PMTU_MAX) {
        state::anomaly(format!("path MTU to {PMTU_TARGET} is {pmtu}"));
    }
    // A round takes seconds, the network may have changed meanwhile
    state::with(|state| {
        if state.generation == generation {
            state.extra = extra;
        }
    });
}

pub async fn run() {
    loop {
        if state::probing() {
            let link = state::with(|state| state.link.clone());
            round(&link).await;
        }
        tokio::time::sleep(INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_eyeballs() {
        assert_eq!(happy_eyeballs_delay(false, Some(20.0), None), Some(0.0));
        assert_eq!(
            happy_eyeballs_delay(true, Some(20.0), Some(15.0)),
            Some(0.0)
        );
        assert_eq!(
            happy_eyeballs_delay(true, Some(20.0), Some(50.0)),
            Some(30.0)
        );
        assert_eq!(
            happy_eyeballs_delay(true, Some(20.0), Some(900.0)),
            Some(250.0)
        );
        assert_eq!(happy_eyeballs_delay(true, Some(20.0), None), Some(250.0));
        assert_eq!(happy_eyeballs_delay(true, None, None), None);
    }
}
