use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::rustls::pki_types::ServerName;

use super::{connect, elapsed_ms};
use crate::state::{self, Group, Link};

pub const DOMAIN: &str = "cloudflare.com";
pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
// RFC 6761 reserves .invalid, an address for it was made up on the way
const NXDOMAIN: &str = "netcheck-nxdomain-probe.invalid";
const TIMEOUT: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(5);
// Spreads a round over about two seconds, a burst of new flows gets dropped by some NAT routers
const STAGGER: Duration = Duration::from_millis(100);
const MAGIC_DNS: [&str; 2] = ["100.100.100.100", "fd7a:115c:a1e0::53"];
const PUBLIC: [(&str, &str); 4] = [
    ("cloudflare", "1.1.1.1"),
    ("google", "8.8.8.8"),
    ("quad9", "9.9.9.9"),
    ("opendns", "208.67.222.222"),
];
const PUBLIC_V6: [(&str, &str); 3] = [
    ("cloudflare", "2606:4700:4700::1111"),
    ("google", "2001:4860:4860::8888"),
    ("quad9", "2620:fe::fe"),
];
const DOH: [(&str, &str); 3] = [
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/dns-query"),
    ("quad9", "https://dns.quad9.net/dns-query"),
];
const DOT: [(&str, &str, &str); 3] = [
    ("cloudflare", "1.1.1.1", "one.one.one.one"),
    ("google", "8.8.8.8", "dns.google"),
    ("quad9", "9.9.9.9", "dns.quad9.net"),
];

// xorshift64, only needs to be unpredictable enough to dodge resolver caches
pub fn random() -> u64 {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut value = STATE.load(Ordering::Relaxed);
    if value == 0 {
        value = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
            | 1;
    }
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    STATE.store(value, Ordering::Relaxed);
    value
}

pub fn encode(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend(id.to_be_bytes());
    // Recursion desired, one question
    packet.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend(qtype.to_be_bytes());
    packet.extend(1u16.to_be_bytes());
    packet
}

pub fn decode(reply: &[u8], id: u16) -> Result<u8> {
    if reply.len() < 12 {
        return Err(anyhow!("malformed reply, {} bytes", reply.len()));
    }
    if u16::from_be_bytes([reply[0], reply[1]]) != id {
        return Err(anyhow!("reply id does not match the query"));
    }
    if reply[2] & 0x80 == 0 {
        return Err(anyhow!("reply is not a response"));
    }
    Ok(reply[3] & 0x0f)
}

// NXDOMAIN is the expected answer for a random name, only server side errors count
pub fn check(reply: &[u8], id: u16) -> Result<()> {
    match decode(reply, id)? {
        0 | 3 => Ok(()),
        2 => Err(anyhow!("SERVFAIL")),
        5 => Err(anyhow!("REFUSED")),
        rcode => Err(anyhow!("rcode {rcode}")),
    }
}

fn skip_name(reply: &[u8], mut position: usize) -> Option<usize> {
    loop {
        match *reply.get(position)? {
            0 => return Some(position + 1),
            // A compression pointer ends the name
            length if length & 0xc0 == 0xc0 => return Some(position + 2),
            length => position += 1 + usize::from(length),
        }
    }
}

pub fn answers_v4(reply: &[u8]) -> Vec<Ipv4Addr> {
    let number = |at: usize| {
        reply
            .get(at..at + 2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    };
    let mut addresses = Vec::new();
    let mut position = Some(12);
    for _ in 0..number(4).unwrap_or_default() {
        position = position
            .and_then(|position| skip_name(reply, position))
            .map(|end| end + 4);
    }
    for _ in 0..number(6).unwrap_or_default() {
        let Some(start) = position.and_then(|position| skip_name(reply, position)) else {
            break;
        };
        let (Some(kind), Some(length)) = (number(start), number(start + 8)) else {
            break;
        };
        let data = start + 10;
        if let (TYPE_A, Some(&[a, b, c, d])) = (kind, reply.get(data..data + 4)) {
            if length == 4 {
                addresses.push(Ipv4Addr::new(a, b, c, d));
            }
        }
        position = Some(data + usize::from(length));
    }
    addresses
}

fn is_local(ip: &Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

// GeoDNS gives every resolver its own public answer, only an answer for a name
// that does not exist or a public name pointing inside the network is a lie
pub fn hijack(nxdomain: &[Ipv4Addr], local: &[Ipv4Addr], trusted: &[Ipv4Addr]) -> Option<String> {
    if let Some(ip) = nxdomain.first() {
        return Some(format!("{NXDOMAIN} resolves to {ip}"));
    }
    let inside = local.iter().find(|ip| is_local(ip))?;
    trusted
        .iter()
        .any(|ip| !is_local(ip))
        .then(|| format!("{DOMAIN} resolves to {inside}"))
}

async fn lookup<F: Future<Output = Result<Vec<u8>>>>(
    name: &str,
    exchange: impl FnOnce(Vec<u8>) -> F,
) -> Vec<Ipv4Addr> {
    let id = random() as u16;
    match tokio::time::timeout(TIMEOUT, exchange(encode(id, name, TYPE_A))).await {
        Ok(Ok(reply)) if decode(&reply, id).is_ok() => answers_v4(&reply),
        _ => Vec::new(),
    }
}

// The resolvers of the network against DoH, which nothing on the way can rewrite
pub async fn hijacked(link: &Link) -> Option<String> {
    let trusted = lookup(DOMAIN, |packet| doh(DOH[0].1, packet)).await;
    for (name, address, _) in resolvers(link) {
        if !matches!(name.as_str(), "router" | "system") {
            continue;
        }
        let nxdomain = lookup(NXDOMAIN, |packet| udp(address, packet)).await;
        let local = lookup(DOMAIN, |packet| udp(address, packet)).await;
        if let Some(reason) = hijack(&nxdomain, &local, &trusted) {
            return Some(format!("{name} {address}: {reason}"));
        }
    }
    None
}

// MagicDNS has no upstream for outside names on every setup, it gets a name in its own tailnet
pub fn resolvers(link: &Link) -> Vec<(String, IpAddr, String)> {
    let mut known: Vec<(&str, &str, &str)> = Vec::new();
    if let Some(gateway) = &link.gateway {
        known.push(("router", gateway, DOMAIN));
    }
    if let Some(tailscale) = link
        .tailscale
        .as_ref()
        .filter(|tailscale| tailscale.state == "Running")
    {
        let domain = tailscale.magic_dns_suffix.as_deref().unwrap_or(DOMAIN);
        known.extend(MAGIC_DNS.map(|address| ("magicdns", address, domain)));
    }
    known.extend(PUBLIC.map(|(name, address)| (name, address, DOMAIN)));
    // Without a global address the IPv6 resolvers could only fail
    if link
        .ipv6
        .iter()
        .any(|address| super::link::is_global_v6(address))
    {
        known.extend(PUBLIC_V6.map(|(name, address)| (name, address, DOMAIN)));
    }

    let system = link.dns_servers.iter().map(|server| {
        known
            .iter()
            .find(|(_, address, _)| address == server)
            .copied()
            .unwrap_or(("system", server, DOMAIN))
    });
    let mut resolvers: Vec<(String, IpAddr, String)> = Vec::new();
    for (name, address, domain) in system.chain(known.iter().copied()) {
        if let Ok(address) = address.parse::<IpAddr>() {
            if !resolvers.iter().any(|(_, seen, _)| *seen == address) {
                resolvers.push((name.to_string(), address, domain.to_string()));
            }
        }
    }
    resolvers
}

async fn exchange_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    query: &[u8],
) -> Result<Vec<u8>> {
    let mut message = (query.len() as u16).to_be_bytes().to_vec();
    message.extend(query);
    stream.write_all(&message).await?;
    let size = stream.read_u16().await?;
    let mut reply = vec![0; usize::from(size)];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

pub async fn udp(server: IpAddr, query: Vec<u8>) -> Result<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect((server, 53)).await?;
    socket.send(&query).await?;
    let mut buffer = vec![0; 4096];
    let size = socket.recv(&mut buffer).await?;
    buffer.truncate(size);
    Ok(buffer)
}

async fn tcp(server: IpAddr, query: Vec<u8>) -> Result<Vec<u8>> {
    exchange_stream(TcpStream::connect((server, 53)).await?, &query).await
}

async fn dot(server: &str, sni: &'static str, query: Vec<u8>) -> Result<Vec<u8>> {
    let stream = TcpStream::connect((server, 853)).await?;
    let stream = connect::tls()
        .connect(ServerName::try_from(sni)?, stream)
        .await?;
    exchange_stream(stream, &query).await
}

async fn doh(url: &str, query: Vec<u8>) -> Result<Vec<u8>> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let client = CLIENT.get_or_init(reqwest::Client::new);
    let response = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query)
        .send()
        .await?
        .error_for_status()?;
    Ok(response.bytes().await?.to_vec())
}

struct Query {
    name: String,
    address: String,
    domain: String,
    kind: &'static str,
    delay: Duration,
}

async fn measure<F: Future<Output = Result<Vec<u8>>>>(
    query: Query,
    exchange: impl FnOnce(Vec<u8>) -> F,
) {
    tokio::time::sleep(query.delay).await;
    let id = random() as u16;
    let packet = encode(id, &format!("{:x}.{}", random(), query.domain), TYPE_A);
    let start = Instant::now();
    let result = match tokio::time::timeout(TIMEOUT, exchange(packet)).await {
        Ok(Ok(reply)) => check(&reply, id),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(anyhow!("timeout")),
    };
    let Query {
        name,
        address,
        kind,
        ..
    } = query;
    let rtt = match result {
        Ok(()) => Some(elapsed_ms(start)),
        Err(error) => {
            state::anomaly(format!("DNS {name} {kind} ({address}) failed: {error}"));
            None
        }
    };
    state::record(Group::Dns, &name, &address, kind, rtt);
}

pub async fn round(link: &Link) {
    let mut tasks = tokio::task::JoinSet::new();
    let mut delay = Duration::ZERO;
    let mut next = |name: &str, address: &str, domain: &str, kind: &'static str| {
        // Registered now so tables keep the order resolvers are listed in
        state::register(Group::Dns, name, address, kind);
        delay += STAGGER;
        Query {
            name: name.to_string(),
            address: address.to_string(),
            domain: domain.to_string(),
            kind,
            delay,
        }
    };
    for (name, address, domain) in resolvers(link) {
        let label = address.to_string();
        tasks.spawn(measure(
            next(&name, &label, &domain, "udp"),
            move |packet| udp(address, packet),
        ));
        tasks.spawn(measure(
            next(&name, &label, &domain, "tcp"),
            move |packet| tcp(address, packet),
        ));
    }
    for (name, url) in DOH {
        tasks.spawn(measure(next(name, url, DOMAIN, "doh"), move |packet| {
            doh(url, packet)
        }));
    }
    for (name, address, sni) in DOT {
        let label = format!("{address}:853");
        tasks.spawn(measure(next(name, &label, DOMAIN, "dot"), move |packet| {
            dot(address, sni, packet)
        }));
    }
    tasks.join_all().await;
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

// The first system resolver is the one applications ask, sampled at the hop
// interval so the overview can graph it next to the gateway
pub async fn system_run() {
    let mut interval = tokio::time::interval(Duration::from_millis(
        crate::cli::args().interval_ms.max(100),
    ));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if !state::probing() {
            continue;
        }
        let link = state::with(|state| state.link.clone());
        if link.dns_servers.is_empty() {
            continue;
        }
        let Some((name, address, domain)) = resolvers(&link).into_iter().next() else {
            continue;
        };
        let label = address.to_string();
        state::register(Group::Dns, &name, &label, "udp");
        let query = Query {
            name,
            address: label,
            domain,
            kind: "udp",
            delay: Duration::ZERO,
        };
        // Spawned so a lookup that times out never delays the next tick
        tokio::spawn(measure(query, move |packet| udp(address, packet)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reply as a resolver sends it: header, the question echoed back, no answers
    fn reply(query: &[u8], rcode: u8) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] |= 0x80;
        reply[3] = 0x80 | rcode;
        reply
    }

    #[test]
    fn encode_query() {
        let packet = encode(0x1234, "ab.example.com", TYPE_A);
        let expected = [
            &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
            b"\x02ab\x07example\x03com\x00",
            &[0, 1, 0, 1],
        ]
        .concat();
        assert_eq!(packet, expected);
        let aaaa = encode(1, "example.com.", TYPE_AAAA);
        assert_eq!(aaaa.len(), encode(1, "example.com", TYPE_A).len());
        assert!(aaaa.ends_with(&[0, 28, 0, 1]));
    }

    #[test]
    fn round_trip() {
        let query = encode(42, "x.example.com", TYPE_A);
        assert_eq!(decode(&reply(&query, 0), 42).unwrap(), 0);
        assert_eq!(decode(&reply(&query, 3), 42).unwrap(), 3);
    }

    #[test]
    fn rcodes() {
        let query = encode(7, "x.example.com", TYPE_A);
        assert!(check(&reply(&query, 0), 7).is_ok());
        // NXDOMAIN is the normal answer for a random label
        assert!(check(&reply(&query, 3), 7).is_ok());
        assert_eq!(
            check(&reply(&query, 2), 7).unwrap_err().to_string(),
            "SERVFAIL"
        );
        assert_eq!(
            check(&reply(&query, 5), 7).unwrap_err().to_string(),
            "REFUSED"
        );
        assert!(check(&reply(&query, 4), 7).is_err());
    }

    #[test]
    fn malformed_replies() {
        let query = encode(7, "x.example.com", TYPE_A);
        assert!(check(&query[..5], 7).is_err());
        assert!(check(&reply(&query, 0), 8).is_err());
        // A query echoed back is not a response
        assert!(check(&query, 7).is_err());
    }

    #[test]
    fn answer_addresses() {
        let mut packet = reply(&encode(7, "www.example.com", TYPE_A), 0);
        packet[7] = 2;
        // A CNAME, then the A record, both named by a pointer to the question
        packet.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16]);
        packet.extend([0xc0, 16, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
        assert_eq!(answers_v4(&packet), [Ipv4Addr::new(93, 184, 215, 14)]);
        assert!(answers_v4(&reply(&encode(7, "x.example.com", TYPE_A), 3)).is_empty());
        // Truncated in the middle of the record
        assert!(answers_v4(&packet[..packet.len() - 2]).is_empty());
    }

    #[test]
    fn hijacked_answers() {
        let public = [Ipv4Addr::new(104, 16, 132, 229)];
        let inside = [Ipv4Addr::new(192, 168, 1, 1)];
        assert_eq!(hijack(&[], &public, &public), None);
        // GeoDNS, another public address is not a lie
        assert_eq!(
            hijack(&[], &[Ipv4Addr::new(104, 16, 133, 229)], &public),
            None
        );
        assert_eq!(
            hijack(&public, &public, &public).unwrap(),
            "netcheck-nxdomain-probe.invalid resolves to 104.16.132.229"
        );
        assert_eq!(
            hijack(&[], &inside, &public).unwrap(),
            "cloudflare.com resolves to 192.168.1.1"
        );
        // Without a trusted answer there is nothing to compare with
        assert_eq!(hijack(&[], &inside, &[]), None);
    }

    #[test]
    fn random_labels_differ() {
        assert_ne!(random(), random());
    }

    #[test]
    fn resolver_list() {
        let link = Link {
            gateway: Some("192.168.10.1".into()),
            dns_servers: vec![
                "127.0.0.53".into(),
                "1.1.1.1".into(),
                "192.168.10.1".into(),
                "100.100.100.100".into(),
            ],
            tailscale: Some(crate::state::Tailscale {
                state: "Running".into(),
                ips: vec![],
                magic_dns_suffix: Some("tailnet-example.ts.net".into()),
            }),
            ..Default::default()
        };
        let resolvers: Vec<(String, String, String)> = resolvers(&link)
            .into_iter()
            .map(|(name, address, domain)| (name, address.to_string(), domain))
            .collect();
        let expected = [
            ("system", "127.0.0.53", DOMAIN),
            ("cloudflare", "1.1.1.1", DOMAIN),
            ("router", "192.168.10.1", DOMAIN),
            ("magicdns", "100.100.100.100", "tailnet-example.ts.net"),
            ("magicdns", "fd7a:115c:a1e0::53", "tailnet-example.ts.net"),
            ("google", "8.8.8.8", DOMAIN),
            ("quad9", "9.9.9.9", DOMAIN),
            ("opendns", "208.67.222.222", DOMAIN),
        ]
        .map(|(name, address, domain)| (name.into(), address.into(), domain.into()));
        assert_eq!(resolvers, expected);
    }

    #[test]
    fn ipv6_resolvers() {
        let mut link = Link {
            ipv6: vec!["fe80::1/64".into(), "fd00::2/64".into()],
            dns_servers: vec!["2606:4700:4700::1111".into()],
            ..Default::default()
        };
        let list = |link: &Link| -> Vec<(String, String)> {
            resolvers(link)
                .into_iter()
                .map(|(name, address, _)| (name, address.to_string()))
                .collect()
        };
        assert!(list(&link)
            .iter()
            .all(|(_, address)| !address.contains(':') || address == "2606:4700:4700::1111"));

        link.ipv6.push("2001:db8::2/64".into());
        let expected = [
            ("cloudflare", "2606:4700:4700::1111"),
            ("cloudflare", "1.1.1.1"),
            ("google", "8.8.8.8"),
            ("quad9", "9.9.9.9"),
            ("opendns", "208.67.222.222"),
            ("google", "2001:4860:4860::8888"),
            ("quad9", "2620:fe::fe"),
        ]
        .map(|(name, address)| (name.into(), address.into()));
        assert_eq!(list(&link), expected);
    }
}
