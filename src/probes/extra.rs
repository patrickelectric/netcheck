use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{command, dns, elapsed_ms, link};
use crate::os::{Host, Os};
use crate::state::{self, Extra, Link};

const DUAL_STACK_HOST: &str = "www.google.com";
const PORTAL_URL: &str = "http://connectivitycheck.gstatic.com/generate_204";
const STUN_SERVERS: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];
const STUN_MAGIC: u32 = 0x2112_a442;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const MAPPED_ADDRESS: u16 = 0x0001;
const QUIC_SERVERS: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];
// RFC 9000 reserves versions like 0x?a?a?a?a to force a version negotiation
const QUIC_VERSION: u32 = 0x0a0a_0a0a;
// Smallest datagram a client may open with, servers ignore anything shorter
const QUIC_SIZE: usize = 1200;
const PMTU_TARGET: &str = "1.1.1.1";
const PMTU_TARGET_V6: &str = "2606:4700:4700::1111";
const PMTU_MAX: u16 = 1500;
const PMTU_MIN: u16 = 1280;
// IPv4 header plus ICMP header
const PMTU_OVERHEAD: u16 = 28;
// IPv6 header plus ICMPv6 header
const PMTU_OVERHEAD_V6: u16 = 48;
const PMTU_TRIES: usize = 3;
// RFC 8305 connection attempt delay
const HAPPY_EYEBALLS_DELAY_MS: f64 = 250.0;
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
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

async fn fits(target: &str, mtu: u16) -> bool {
    let overhead = if target.contains(':') {
        PMTU_OVERHEAD_V6
    } else {
        PMTU_OVERHEAD
    };
    let (program, args) = Host::ping_unfragmented(target, mtu - overhead);
    // Lost replies are not a size problem, retry before calling it too big.
    // Only a reply carries a TTL, hop limit or time, Windows ping can exit 0 on
    // "needs to be fragmented" and macOS ping6 has no timeout of its own
    for _ in 0..PMTU_TRIES {
        let output = tokio::time::timeout(TIMEOUT, command(program, &args))
            .await
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ["ttl=", "hlim=", "time=", "time<"]
            .iter()
            .any(|reply| output.contains(reply))
        {
            return true;
        }
    }
    false
}

pub async fn path_mtu(target: &str) -> Option<u16> {
    if fits(target, PMTU_MAX).await {
        return Some(PMTU_MAX);
    }
    if !fits(target, PMTU_MIN).await {
        return None;
    }
    let (mut low, mut high) = (PMTU_MIN, PMTU_MAX);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if fits(target, middle).await {
            low = middle;
        } else {
            high = middle;
        }
    }
    Some(low)
}

// RFC 7231 IMF-fixdate, "Sun, 06 Nov 1994 08:49:37 GMT", as unix seconds
pub fn http_date(date: &str) -> Option<i64> {
    let [_, day, month, year, time, "GMT"] = date.split_whitespace().collect::<Vec<_>>()[..] else {
        return None;
    };
    let month = MONTHS.iter().position(|name| *name == month)? as i64 + 1;
    let day: i64 = day.parse().ok()?;
    let year: i64 = year.parse().ok()?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        28 + i64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut time = time.split(':').map(|part| part.parse::<i64>().ok());
    let (Some(Some(hour)), Some(Some(minute)), Some(Some(second)), None) =
        (time.next(), time.next(), time.next(), time.next())
    else {
        return None;
    };
    if !(1..=days_in_month[month as usize - 1]).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..61).contains(&second)
    {
        return None;
    }
    // Days since 1970, days_from_civil from Howard Hinnant
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

// Anything but a 204 is a captive portal answering in place of the real server
async fn portal() -> Option<(u16, Option<String>, Option<i64>)> {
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
    let local = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let skew = response
        .headers()
        .get(reqwest::header::DATE)
        .and_then(|date| http_date(date.to_str().ok()?))
        .map(|remote| local - remote);
    Some((response.status().as_u16(), location, skew))
}

// RFC 5389 binding request, no attributes
pub fn stun_request(id: [u8; 12]) -> Vec<u8> {
    let mut packet = vec![0x00, 0x01, 0, 0];
    packet.extend(STUN_MAGIC.to_be_bytes());
    packet.extend(id);
    packet
}

pub fn stun_mapped(reply: &[u8], id: [u8; 12]) -> Option<SocketAddr> {
    if reply.get(..2)? != [0x01, 0x01]
        || reply.get(4..8)? != STUN_MAGIC.to_be_bytes()
        || reply.get(8..20)? != id
    {
        return None;
    }
    let mut mapped = None;
    let mut position = 20;
    while let Some(header) = reply.get(position..position + 4) {
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        // Reserved byte, family 1 is IPv4, port and address
        if let Some(&[_, 1, p0, p1, a, b, c, d]) = reply.get(position + 4..position + 12) {
            let port = u16::from_be_bytes([p0, p1]);
            let ip = u32::from_be_bytes([a, b, c, d]);
            match kind {
                XOR_MAPPED_ADDRESS => {
                    let port = port ^ (STUN_MAGIC >> 16) as u16;
                    return Some(SocketAddr::from((Ipv4Addr::from(ip ^ STUN_MAGIC), port)));
                }
                MAPPED_ADDRESS => mapped = Some(SocketAddr::from((Ipv4Addr::from(ip), port))),
                _ => {}
            }
        }
        // Attributes are padded to 4 bytes
        position += 4 + length.div_ceil(4) * 4;
    }
    mapped
}

async fn stun(socket: &tokio::net::UdpSocket, server: &str) -> Option<SocketAddr> {
    let server = tokio::net::lookup_host(server)
        .await
        .ok()?
        .find(SocketAddr::is_ipv4)?;
    let mut id = [0; 12];
    id[..8].copy_from_slice(&dns::random().to_be_bytes());
    id[8..].copy_from_slice(&dns::random().to_be_bytes()[..4]);
    socket.send_to(&stun_request(id), server).await.ok()?;
    let mut buffer = [0; 512];
    let reply = async {
        loop {
            let (size, from) = socket.recv_from(&mut buffer).await.ok()?;
            if from == server {
                if let Some(mapped) = stun_mapped(&buffer[..size], id) {
                    return Some(mapped);
                }
            }
        }
    };
    tokio::time::timeout(TIMEOUT, reply).await.ok()?
}

// Both servers from the same socket, a NAT that maps each destination to its
// own port is symmetric and breaks peer to peer calls
pub fn nat(mapped: &[Option<SocketAddr>], local: &[String], tcp_works: bool) -> Option<String> {
    let mapped: Vec<SocketAddr> = mapped.iter().flatten().copied().collect();
    let Some(first) = mapped.first() else {
        return tcp_works.then(|| "udp blocked".into());
    };
    let ip = first.ip().to_string();
    if local
        .iter()
        .any(|address| address.split('/').next() == Some(ip.as_str()))
    {
        return Some("no nat".into());
    }
    match mapped.as_slice() {
        [first, second] if first.port() != second.port() => Some("symmetric nat".into()),
        [_, _] => Some("cone nat".into()),
        _ => Some("nat".into()),
    }
}

// Long header Initial with a version nobody speaks, no handshake needed to get an answer
pub fn quic_request(dcid: [u8; 8], scid: [u8; 8]) -> Vec<u8> {
    let mut packet = vec![0xc0];
    packet.extend(QUIC_VERSION.to_be_bytes());
    packet.push(8);
    packet.extend(dcid);
    packet.push(8);
    packet.extend(scid);
    packet.resize(QUIC_SIZE, 0);
    packet
}

// Version negotiation is a long header with version 0 and the connection IDs swapped
pub fn quic_negotiation(reply: &[u8], dcid: [u8; 8], scid: [u8; 8]) -> bool {
    reply.first().is_some_and(|byte| byte & 0x80 != 0)
        && reply.get(1..5) == Some(&[0; 4][..])
        && reply.get(5) == Some(&8)
        && reply.get(6..14) == Some(&scid[..])
        && reply.get(14) == Some(&8)
        && reply.get(15..23) == Some(&dcid[..])
}

async fn quic(server: &str) -> Option<f64> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(server).await.ok()?;
    let (dcid, scid) = (dns::random().to_be_bytes(), dns::random().to_be_bytes());
    let start = Instant::now();
    socket.send(&quic_request(dcid, scid)).await.ok()?;
    let mut buffer = [0; 1500];
    let reply = async {
        loop {
            let size = socket.recv(&mut buffer).await.ok()?;
            if quic_negotiation(&buffer[..size], dcid, scid) {
                return Some(elapsed_ms(start));
            }
        }
    };
    tokio::time::timeout(TIMEOUT, reply).await.ok()?
}

async fn quic_round() -> Option<f64> {
    for server in QUIC_SERVERS {
        if let Some(ms) = quic(server).await {
            return Some(ms);
        }
    }
    None
}

async fn stun_round() -> Vec<Option<SocketAddr>> {
    let Ok(socket) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };
    let mut mapped = Vec::new();
    for server in STUN_SERVERS {
        mapped.push(stun(&socket, server).await);
    }
    mapped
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

    let (
        a_ms,
        aaaa_ms,
        v4_connect_ms,
        v6_connect_ms,
        pmtu,
        pmtu_v6,
        portal,
        dns_hijack,
        mapped,
        quic_ms,
    ) = tokio::join!(
        resolve_time(server, dns::TYPE_A),
        resolve_time(server, dns::TYPE_AAAA),
        connect_time(v4),
        connect_time(v6),
        path_mtu(PMTU_TARGET),
        async {
            if has_global_v6 {
                path_mtu(PMTU_TARGET_V6).await
            } else {
                None
            }
        },
        portal(),
        dns::hijacked(link),
        stun_round(),
        quic_round(),
    );
    let (portal_status, portal_location, clock_skew_secs) = match portal {
        Some((status, location, skew)) => (Some(status), location, skew),
        None => (None, None, None),
    };
    let extra = Extra {
        has_global_v6,
        a_ms,
        aaaa_ms,
        v4_connect_ms,
        v6_connect_ms,
        happy_eyeballs_delay_ms: happy_eyeballs_delay(has_global_v6, v4_connect_ms, v6_connect_ms),
        pmtu,
        pmtu_v6,
        portal_status,
        portal_location,
        clock_skew_secs,
        dns_hijack,
        nat: nat(&mapped, &link.ipv4, v4_connect_ms.is_some()),
        public_ip: mapped
            .iter()
            .flatten()
            .next()
            .map(|mapped| mapped.ip().to_string()),
        quic_ms,
    };
    for (target, pmtu) in [(PMTU_TARGET, pmtu), (PMTU_TARGET_V6, pmtu_v6)] {
        if let Some(pmtu) = pmtu.filter(|pmtu| *pmtu < PMTU_MAX) {
            state::anomaly(format!("path MTU to {target} is {pmtu}"));
        }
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

    fn stun_reply(id: [u8; 12], attributes: &[u8]) -> Vec<u8> {
        let mut reply = vec![0x01, 0x01, 0, attributes.len() as u8];
        reply.extend(STUN_MAGIC.to_be_bytes());
        reply.extend(id);
        reply.extend(attributes);
        reply
    }

    #[test]
    fn stun_binding() {
        let id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let request = stun_request(id);
        assert_eq!(request.len(), 20);
        assert_eq!(request[..8], [0x00, 0x01, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(request[8..], id);

        // SOFTWARE "ab" padded to 4 bytes, then 203.0.113.5:54321 XORed with the cookie
        let xor = stun_reply(
            id,
            &[
                0x80, 0x22, 0, 2, b'a', b'b', 0, 0, 0x00, 0x20, 0, 8, 0, 1, 0xf5, 0x23, 0xea, 0x12,
                0xd5, 0x47,
            ],
        );
        assert_eq!(stun_mapped(&xor, id), "203.0.113.5:54321".parse().ok());
        let plain = stun_reply(id, &[0x00, 0x01, 0, 8, 0, 1, 0xd4, 0x31, 203, 0, 113, 5]);
        assert_eq!(stun_mapped(&plain, id), "203.0.113.5:54321".parse().ok());
        // A reply to another transaction
        assert_eq!(stun_mapped(&plain, [0; 12]), None);
        assert_eq!(stun_mapped(&plain[..10], id), None);
    }

    #[test]
    fn quic_version_negotiation() {
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let scid = [9, 10, 11, 12, 13, 14, 15, 16];
        let request = quic_request(dcid, scid);
        assert_eq!(request.len(), 1200);
        assert_eq!(request[..6], [0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8]);
        assert_eq!(request[6..14], dcid);
        assert_eq!(request[14], 8);
        assert_eq!(request[15..23], scid);
        assert!(request[23..].iter().all(|byte| *byte == 0));

        // Header, then the versions the server supports
        let mut reply = vec![0x80, 0, 0, 0, 0, 8];
        reply.extend(scid);
        reply.push(8);
        reply.extend(dcid);
        reply.extend([0, 0, 0, 1]);
        assert!(quic_negotiation(&reply, dcid, scid));
        // Not swapped, another connection or cut short
        assert!(!quic_negotiation(&reply, scid, dcid));
        assert!(!quic_negotiation(&reply, [0; 8], scid));
        assert!(!quic_negotiation(&reply[..20], dcid, scid));
        // A short header or a real version is not a negotiation
        reply[0] = 0x40;
        assert!(!quic_negotiation(&reply, dcid, scid));
        reply[0] = 0x80;
        reply[4] = 1;
        assert!(!quic_negotiation(&reply, dcid, scid));
    }

    #[test]
    fn nat_type() {
        let local = ["192.168.1.23/24".to_string()];
        let mapped = |port| "203.0.113.5:".to_string() + port;
        let a: Option<SocketAddr> = mapped("40000").parse().ok();
        let b: Option<SocketAddr> = mapped("40001").parse().ok();
        assert_eq!(
            nat(&[None, None], &local, true).as_deref(),
            Some("udp blocked")
        );
        assert_eq!(nat(&[None, None], &local, false), None);
        assert_eq!(nat(&[a, a], &local, true).as_deref(), Some("cone nat"));
        assert_eq!(nat(&[a, b], &local, true).as_deref(), Some("symmetric nat"));
        assert_eq!(nat(&[a, None], &local, true).as_deref(), Some("nat"));
        let public = ["203.0.113.5/24".to_string()];
        assert_eq!(nat(&[a, b], &public, true).as_deref(), Some("no nat"));
    }

    #[test]
    fn imf_fixdate() {
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            http_date("Sun, 20 Dec 2026 21:56:00 GMT"),
            Some(1_797_803_760)
        );
        // Leap years, 2000 is one and 2100 is not
        assert_eq!(
            http_date("Tue, 29 Feb 2000 12:00:00 GMT"),
            Some(951_825_600)
        );
        assert_eq!(
            http_date("Tue, 29 Feb 2028 00:00:00 GMT"),
            Some(1_835_395_200)
        );
        assert_eq!(http_date("Sat, 29 Feb 2026 00:00:00 GMT"), None);
        assert_eq!(http_date("Mon, 29 Feb 2100 00:00:00 GMT"), None);
        assert_eq!(http_date("Sun, 20 Dec 2026 21:56:00 UTC"), None);
        assert_eq!(http_date("Sun, 32 Dec 2026 21:56:00 GMT"), None);
        assert_eq!(http_date("Sun, 20 Foo 2026 21:56:00 GMT"), None);
        assert_eq!(http_date("Sun, 20 Dec 2026 24:00:00 GMT"), None);
        assert_eq!(http_date("Sun, 20 Dec 2026 21:56 GMT"), None);
        assert_eq!(http_date("Sunday, 20-Dec-26 21:56:00 GMT"), None);
        assert_eq!(http_date(""), None);
    }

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
