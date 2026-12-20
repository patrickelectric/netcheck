use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};

use super::ping::{self, ping};
use crate::os::{Host, Os};
use crate::state::{self, Group};

pub const PUBLIC: [(&str, Ipv4Addr); 3] = [
    ("cloudflare", Ipv4Addr::new(1, 1, 1, 1)),
    ("google", Ipv4Addr::new(8, 8, 8, 8)),
    ("quad9", Ipv4Addr::new(9, 9, 9, 9)),
];
const MAX_HOPS: u8 = 8;
const TRACE_TARGET: &str = "1.1.1.1";
const TRACE_TIMEOUT: Duration = Duration::from_secs(15);
const PING_TIMEOUT: Duration = Duration::from_secs(1);

pub fn kind() -> &'static str {
    match ping::method() {
        ping::Method::Icmp | ping::Method::Binary => "icmp",
        ping::Method::Tcp => "tcp",
    }
}

// Works for tracepath " 2:  192.168.100.1  4.589ms", traceroute " 2  192.168.100.1  4.589 ms"
// and tracert "  2     4 ms     3 ms     4 ms  192.168.100.1", where the times come first
pub fn parse_trace(output: &str) -> Vec<IpAddr> {
    let mut hops: Vec<(u8, IpAddr)> = Vec::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let Some(Ok(ttl)) = fields
            .next()
            .map(|ttl| ttl.trim_end_matches(':').parse::<u8>())
        else {
            continue;
        };
        let Some(address) = fields.find_map(|field| field.parse::<IpAddr>().ok()) else {
            continue;
        };
        if !hops.iter().any(|(seen, _)| *seen == ttl) {
            hops.push((ttl, address));
        }
    }
    hops.into_iter().map(|(_, address)| address).collect()
}

fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    first == 100 && (64..128).contains(&second)
}

// Keeps the path up to the first public hop, the rest belongs to the ISP backbone
pub fn tag(gateway: Option<IpAddr>, trace: &[IpAddr]) -> Vec<(String, IpAddr)> {
    let mut tagged: Vec<(String, IpAddr)> = gateway
        .map(|gateway| vec![("gateway".to_string(), gateway)])
        .unwrap_or_default();
    let mut has_modem = false;
    for hop in trace {
        let IpAddr::V4(ip) = hop else {
            continue;
        };
        if Some(*hop) == gateway {
            continue;
        }
        let name = if is_cgnat(*ip) {
            "cgnat"
        } else if is_private(*ip) && !has_modem {
            has_modem = true;
            "modem"
        } else if is_private(*ip) {
            "isp private"
        } else {
            "isp"
        };
        tagged.push((name.to_string(), *hop));
        if name == "isp" {
            break;
        }
    }
    for (name, ip) in PUBLIC {
        tagged.push((name.to_string(), IpAddr::V4(ip)));
    }
    tagged
}

// --target hosts, the anycast public targets answer close by and hide the ISP peering
async fn custom() -> Vec<(String, IpAddr)> {
    let mut targets = Vec::new();
    for host in &crate::cli::args().target {
        let address = tokio::net::lookup_host((host.as_str(), 0))
            .await
            .ok()
            .and_then(|mut addresses| addresses.find(SocketAddr::is_ipv4));
        match address {
            Some(address) => targets.push((host.clone(), address.ip())),
            None => state::anomaly(format!("failed to resolve target {host}")),
        }
    }
    targets
}

async fn trace(target: &str) -> Vec<IpAddr> {
    let (program, args) = Host::trace(target, MAX_HOPS);

    let Ok(mut child) = tokio::process::Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return Vec::new();
    };
    let Some(stdout) = child.stdout.take() else {
        return Vec::new();
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut output = String::new();
    let read = async {
        while let Ok(Some(line)) = lines.next_line().await {
            output.push_str(&line);
            output.push('\n');
        }
    };
    // A slow trace still returns the hops it found, the child is killed on drop
    if tokio::time::timeout(TRACE_TIMEOUT, read).await.is_err() {
        state::anomaly(format!(
            "{program} took over {TRACE_TIMEOUT:?}, using partial path"
        ));
    }
    parse_trace(&output)
}

pub async fn discover() {
    let (generation, gateway) = state::with(|state| (state.generation, state.link.gateway.clone()));
    let gateway = gateway.and_then(|gateway| gateway.parse().ok());
    let custom = custom().await;
    let target = custom
        .first()
        .map_or(TRACE_TARGET.to_string(), |(_, ip)| ip.to_string());
    let mut targets = tag(gateway, &trace(&target).await);
    targets.extend(custom);
    state::with(|state| {
        state.ping_method = format!("{:?}", ping::method()).to_lowercase();
        // The network changed while tracing, a newer trace owns the targets
        if state.generation == generation {
            state.set_targets(targets);
        }
    });
}

pub async fn sample(targets: &[(String, IpAddr)]) {
    let mut tasks = tokio::task::JoinSet::new();
    for (name, ip) in targets.iter().cloned() {
        tasks.spawn(async move {
            let rtt = ping(ip, PING_TIMEOUT).await;
            state::record(Group::Hops, &name, &ip.to_string(), kind(), rtt);
        });
    }
    tasks.join_all().await;
}

pub async fn run() {
    let mut interval = tokio::time::interval(Duration::from_millis(
        crate::cli::args().interval_ms.max(100),
    ));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if state::probing() {
            // Spawned so a slow round never delays the next tick
            let targets = state::with(|state| state.targets.clone());
            tokio::spawn(async move { sample(&targets).await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACEPATH: &str = " 1?: [LOCALHOST]                      pmtu 1500
 1:  192.168.10.1                                          2.569ms
 1:  192.168.10.1                                          2.585ms
 2:  192.168.100.1                                           4.589ms
 3:  10.0.0.254                                          17.943ms
 4:  198.51.100.1                                          17.602ms
 5:  198.51.100.168                                        14.895ms
 6:  no reply
 7:  no reply
 8:  no reply
     Too many hops: pmtu 1500
     Resume: pmtu 1500
";

    const TRACEROUTE: &str = "traceroute to 1.1.1.1 (1.1.1.1), 8 hops max, 52 byte packets
 1  192.168.1.1  3.170 ms
 2  100.64.0.1  9.581 ms
 3  *
 4  203.0.113.7  12.204 ms
 5  1.1.1.1  13.877 ms
";

    fn ips(values: &[&str]) -> Vec<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn tracepath() {
        assert_eq!(
            parse_trace(TRACEPATH),
            ips(&[
                "192.168.10.1",
                "192.168.100.1",
                "10.0.0.254",
                "198.51.100.1",
                "198.51.100.168"
            ])
        );
    }

    #[test]
    fn traceroute() {
        assert_eq!(
            parse_trace(TRACEROUTE),
            ips(&["192.168.1.1", "100.64.0.1", "203.0.113.7", "1.1.1.1"])
        );
    }

    #[test]
    fn tracert() {
        let output = "
Tracing route to 1.1.1.1 over a maximum of 8 hops

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        9 ms     8 ms  100.64.0.1
  3     *        *        *     Request timed out.
  4    12 ms    12 ms    13 ms  203.0.113.5
  5    14 ms    13 ms    14 ms  1.1.1.1

Trace complete.
";
        assert_eq!(
            parse_trace(output),
            ips(&["192.168.1.1", "100.64.0.1", "203.0.113.5", "1.1.1.1"])
        );
    }

    fn tags(gateway: &str, trace: &str) -> Vec<(String, String)> {
        tag(gateway.parse().ok(), &parse_trace(trace))
            .into_iter()
            .map(|(name, ip)| (name, ip.to_string()))
            .collect()
    }

    fn expected(values: &[(&str, &str)]) -> Vec<(String, String)> {
        values
            .iter()
            .map(|(name, ip)| (name.to_string(), ip.to_string()))
            .collect()
    }

    #[test]
    fn tag_modem_and_isp() {
        assert_eq!(
            tags("192.168.10.1", TRACEPATH),
            expected(&[
                ("gateway", "192.168.10.1"),
                ("modem", "192.168.100.1"),
                ("isp private", "10.0.0.254"),
                ("isp", "198.51.100.1"),
                ("cloudflare", "1.1.1.1"),
                ("google", "8.8.8.8"),
                ("quad9", "9.9.9.9"),
            ])
        );
    }

    #[test]
    fn tag_cgnat() {
        assert_eq!(
            tags("192.168.1.1", TRACEROUTE),
            expected(&[
                ("gateway", "192.168.1.1"),
                ("cgnat", "100.64.0.1"),
                ("isp", "203.0.113.7"),
                ("cloudflare", "1.1.1.1"),
                ("google", "8.8.8.8"),
                ("quad9", "9.9.9.9"),
            ])
        );
    }

    #[test]
    fn tag_without_trace() {
        assert_eq!(
            tags("192.168.1.1", ""),
            expected(&[
                ("gateway", "192.168.1.1"),
                ("cloudflare", "1.1.1.1"),
                ("google", "8.8.8.8"),
                ("quad9", "9.9.9.9"),
            ])
        );
        assert_eq!(tag(None, &[]).len(), PUBLIC.len());
    }
}
