use std::net::Ipv6Addr;

use serde::Serialize;

use crate::probes::speed::worst_grade;
use crate::state::{EntrySnapshot, Snapshot};

pub const LOSS_WARN_PCT: f64 = 1.0;
pub const LOSS_FAIL_PCT: f64 = 5.0;
pub const GATEWAY_P95_WARN_MS: f64 = 30.0;
pub const GATEWAY_P95_FAIL_MS: f64 = 100.0;
pub const JITTER_WARN_MS: f64 = 10.0;
pub const JITTER_FAIL_MS: f64 = 30.0;
pub const RSSI_WARN_DBM: f64 = -67.0;
pub const RSSI_FAIL_DBM: f64 = -75.0;
pub const SIGNAL_WARN_PCT: f64 = 50.0;
pub const SIGNAL_FAIL_PCT: f64 = 30.0;
pub const DNS_ERROR_WARN_PCT: f64 = 2.0;
pub const DNS_ERROR_FAIL_PCT: f64 = 10.0;
pub const DNS_P95_WARN_MS: f64 = 300.0;
pub const DNS_P95_FAIL_MS: f64 = 1000.0;
pub const CONNECT_STALL_MS: f64 = 1000.0;
pub const HAPPY_EYEBALLS_WARN_MS: f64 = 100.0;
pub const FULL_MTU: u16 = 1500;
pub const CLOCK_SKEW_WARN_SECS: f64 = 300.0;
pub const RETRY_WARN_PCT: f64 = 20.0;
const RETRY_MIN_PACKETS: u64 = 100;
pub const BLOAT_WARN_GRADES: [&str; 1] = ["C"];
pub const BLOAT_FAIL_GRADES: [&str; 2] = ["D", "F"];
const UPSTREAM_TAGS: [&str; 4] = ["modem", "isp private", "cgnat", "isp"];
const PUBLIC_TAGS: [&str; 3] = ["cloudflare", "google", "quad9"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Verdict {
    pub status: Status,
    pub root_cause: String,
    pub checks: Vec<Check>,
}

fn level(value: f64, warn: f64, fail: f64) -> Status {
    if value >= fail {
        Status::Fail
    } else if value >= warn {
        Status::Warn
    } else {
        Status::Pass
    }
}

fn check(name: &str, status: Status, detail: String) -> Check {
    Check {
        name: name.to_string(),
        status,
        detail,
    }
}

fn ms(value: Option<f64>) -> String {
    value.map_or("-".into(), |value| format!("{value:.1} ms"))
}

fn loss(entry: &EntrySnapshot) -> Status {
    level(entry.last_5m.loss_pct, LOSS_WARN_PCT, LOSS_FAIL_PCT)
}

fn gateway(snapshot: &Snapshot) -> Check {
    let Some(gateway) = snapshot.hops.iter().find(|hop| hop.name == "gateway") else {
        return check("gateway", Status::Fail, "no default gateway".into());
    };
    let stats = &gateway.last_5m;
    if stats.samples == 0 {
        return check("gateway", Status::Warn, "no samples yet".into());
    }
    let status = loss(gateway)
        .max(level(
            stats.p95_ms.unwrap_or(f64::MAX),
            GATEWAY_P95_WARN_MS,
            GATEWAY_P95_FAIL_MS,
        ))
        .max(level(
            stats.jitter_ms.unwrap_or_default(),
            JITTER_WARN_MS,
            JITTER_FAIL_MS,
        ));
    check(
        "gateway",
        status,
        format!(
            "{} loss {:.1}%, p95 {}, jitter {}",
            gateway.address,
            stats.loss_pct,
            ms(stats.p95_ms),
            ms(stats.jitter_ms)
        ),
    )
}

fn wifi(snapshot: &Snapshot) -> Option<Check> {
    let wifi = snapshot.link.wifi.as_ref()?;
    let (status, detail) = match (wifi.rssi_dbm, wifi.signal_pct) {
        (Some(rssi), _) => (
            level(-f64::from(rssi), -RSSI_WARN_DBM, -RSSI_FAIL_DBM),
            format!("{rssi} dBm"),
        ),
        (None, Some(signal)) => (
            level(-f64::from(signal), -SIGNAL_WARN_PCT, -SIGNAL_FAIL_PCT),
            format!("{signal}%"),
        ),
        (None, None) => (Status::Pass, "signal unknown".into()),
    };
    Some(check("wifi signal", status, detail))
}

// Only what grew since the network was joined. rx_dropped also counts frames
// of protocols nobody listens to, it says nothing about the cable
fn interface(snapshot: &Snapshot) -> Check {
    let link = &snapshot.link;
    let growth = &link.counters_growth;
    let errors = growth.rx_errors + growth.tx_errors + growth.tx_dropped;
    let mut status = if errors > 0 {
        Status::Warn
    } else {
        Status::Pass
    };
    let mut detail = format!(
        "{} Mbit/s, {errors} errors and drops",
        link.speed_mbps
            .map_or("-".into(), |speed| speed.to_string())
    );
    if growth.tx_retries > 0 && growth.tx_packets >= RETRY_MIN_PACKETS {
        let retries = growth.tx_retries as f64 * 100.0 / growth.tx_packets as f64;
        status = status.max(level(retries, RETRY_WARN_PCT, f64::MAX));
        detail += &format!(", wifi retries {retries:.0}%");
    }
    check("interface", status, detail)
}

fn public_loss(snapshot: &Snapshot) -> Option<f64> {
    snapshot
        .hops
        .iter()
        .filter(|hop| PUBLIC_TAGS.contains(&hop.name.as_str()) && hop.last_5m.samples > 0)
        .map(|hop| hop.last_5m.loss_pct)
        .reduce(f64::min)
}

fn lossy(hop: &EntrySnapshot) -> bool {
    hop.last_5m.loss_pct >= LOSS_WARN_PCT
}

// Routers rate limit or ignore ICMP to themselves, so loss at a hop only counts
// when every hop after it and the public targets lose packets too
fn upstream(snapshot: &Snapshot) -> Check {
    let hops: Vec<&EntrySnapshot> = snapshot
        .hops
        .iter()
        .filter(|hop| UPSTREAM_TAGS.contains(&hop.name.as_str()))
        .collect();
    let public_lossy = public_loss(snapshot).is_some_and(|loss| loss >= LOSS_WARN_PCT);
    let start = hops
        .iter()
        .enumerate()
        .find(|(index, _)| public_lossy && hops[*index..].iter().all(|hop| lossy(hop)));
    if let Some((_, hop)) = start {
        return check(
            "upstream",
            loss(hop),
            format!(
                "loss starts at {} {} ({:.1}%)",
                hop.name, hop.address, hop.last_5m.loss_pct
            ),
        );
    }
    let ignored: Vec<String> = hops
        .iter()
        .filter(|hop| lossy(hop))
        .map(|hop| format!("{} {:.0}%", hop.name, hop.last_5m.loss_pct))
        .collect();
    if ignored.is_empty() {
        check("upstream", Status::Pass, "no loss on ISP hops".into())
    } else {
        check(
            "upstream",
            Status::Pass,
            format!("later hops answer, ICMP limit at {}", ignored.join(", ")),
        )
    }
}

fn internet(snapshot: &Snapshot) -> Check {
    let targets: Vec<&EntrySnapshot> = snapshot
        .hops
        .iter()
        .filter(|hop| PUBLIC_TAGS.contains(&hop.name.as_str()))
        .collect();
    let detail = targets
        .iter()
        .map(|hop| {
            format!(
                "{} {:.0}% {}",
                hop.name,
                hop.last_5m.loss_pct,
                ms(hop.last_5m.p50_ms)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let status = match public_loss(snapshot) {
        Some(loss) => level(loss, LOSS_WARN_PCT, LOSS_FAIL_PCT),
        None => Status::Warn,
    };
    check("internet", status, detail)
}

// --target hosts, loss to them alone points at the route or peering to them
fn targets(snapshot: &Snapshot) -> Option<Check> {
    let targets: Vec<&EntrySnapshot> = snapshot
        .hops
        .iter()
        .filter(|hop| {
            let name = hop.name.as_str();
            name != "gateway" && !UPSTREAM_TAGS.contains(&name) && !PUBLIC_TAGS.contains(&name)
        })
        .collect();
    let status = targets.iter().map(|hop| loss(hop)).max()?;
    let detail = targets
        .iter()
        .map(|hop| {
            format!(
                "{} {:.0}% {}",
                hop.name,
                hop.last_5m.loss_pct,
                ms(hop.last_5m.p50_ms)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some(check("targets", status, detail))
}

fn failing_dns(snapshot: &Snapshot) -> Vec<&EntrySnapshot> {
    snapshot
        .dns
        .iter()
        .filter(|entry| entry.last_5m.samples > 0 && entry.last_5m.loss_pct >= DNS_ERROR_WARN_PCT)
        .collect()
}

fn dns(snapshot: &Snapshot) -> Check {
    let failing = failing_dns(snapshot);
    let errors = failing
        .iter()
        .map(|entry| {
            level(
                entry.last_5m.loss_pct,
                DNS_ERROR_WARN_PCT,
                DNS_ERROR_FAIL_PCT,
            )
        })
        .max()
        .unwrap_or(Status::Pass);
    let slow = snapshot
        .dns
        .iter()
        .filter_map(|entry| entry.last_5m.p95_ms)
        .map(|p95| level(p95, DNS_P95_WARN_MS, DNS_P95_FAIL_MS))
        .max()
        .unwrap_or(Status::Pass);
    let detail = if failing.is_empty() {
        format!("{} resolver/transport pairs answer", snapshot.dns.len())
    } else {
        let list: Vec<String> = failing
            .iter()
            .map(|entry| {
                format!(
                    "{}/{} {:.0}%",
                    entry.name, entry.kind, entry.last_5m.loss_pct
                )
            })
            .collect();
        format!("errors: {}", list.join(", "))
    };
    check("dns", errors.max(slow), detail)
}

// IPv4 resolvers answering while the IPv6 ones do not is the IPv6 path, not DNS
fn dns_ipv6(snapshot: &Snapshot) -> Option<Check> {
    let (v6, v4): (Vec<&EntrySnapshot>, Vec<&EntrySnapshot>) = snapshot
        .dns
        .iter()
        .filter(|entry| entry.last_5m.samples > 0)
        .partition(|entry| entry.address.parse::<Ipv6Addr>().is_ok());
    let v4_works = v4
        .iter()
        .any(|entry| entry.last_5m.loss_pct < DNS_ERROR_WARN_PCT);
    if !snapshot.extra.has_global_v6 || v6.is_empty() || !v4_works {
        return None;
    }
    let failing: Vec<String> = v6
        .iter()
        .filter(|entry| entry.last_5m.loss_pct >= DNS_ERROR_WARN_PCT)
        .map(|entry| {
            format!(
                "{}/{} {:.0}%",
                entry.name, entry.kind, entry.last_5m.loss_pct
            )
        })
        .collect();
    let status = match failing.len() {
        0 => Status::Pass,
        count if count == v6.len() => Status::Fail,
        _ => Status::Warn,
    };
    let detail = if failing.is_empty() {
        format!("{} IPv6 resolver/transport pairs answer", v6.len())
    } else {
        format!("errors: {}", failing.join(", "))
    };
    Some(check("dns ipv6", status, detail))
}

fn connect(snapshot: &Snapshot) -> Check {
    let tcp: Vec<&EntrySnapshot> = snapshot
        .connect
        .iter()
        .filter(|entry| entry.kind.starts_with("tcp"))
        .collect();
    let stalls: Vec<&str> = tcp
        .iter()
        .filter(|entry| entry.last_5m.max_ms.unwrap_or_default() > CONNECT_STALL_MS)
        .map(|entry| entry.name.as_str())
        .collect();
    let failures = snapshot
        .connect
        .iter()
        .map(loss)
        .max()
        .unwrap_or(Status::Pass);
    let worst_p95 = tcp
        .iter()
        .filter_map(|entry| entry.last_5m.p95_ms)
        .reduce(f64::max);
    let detail = if stalls.is_empty() {
        format!("tcp p95 {}", ms(worst_p95))
    } else {
        format!("connect stalls over 1 s to {}", stalls.join(", "))
    };
    let stall_status = if stalls.is_empty() {
        Status::Pass
    } else {
        Status::Warn
    };
    check("connect", failures.max(stall_status), detail)
}

fn bufferbloat(snapshot: &Snapshot) -> Option<Check> {
    let results = &snapshot.speed.results;
    let download = worst_grade(
        results
            .iter()
            .filter_map(|result| result.grade_download.as_deref()),
    );
    let upload = worst_grade(
        results
            .iter()
            .filter_map(|result| result.grade_upload.as_deref()),
    );
    if download.is_none() && upload.is_none() {
        return None;
    }
    let status = [download, upload]
        .into_iter()
        .flatten()
        .map(|grade| {
            if BLOAT_FAIL_GRADES.contains(&grade) {
                Status::Fail
            } else if BLOAT_WARN_GRADES.contains(&grade) {
                Status::Warn
            } else {
                Status::Pass
            }
        })
        .max()
        .unwrap_or(Status::Pass);
    Some(check(
        "bufferbloat",
        status,
        format!(
            "download {}, upload {}",
            download.unwrap_or("-"),
            upload.unwrap_or("-")
        ),
    ))
}

fn ipv6(snapshot: &Snapshot) -> Check {
    let extra = &snapshot.extra;
    if !extra.has_global_v6 {
        return check("ipv6", Status::Pass, "no global IPv6, IPv4 only".into());
    }
    if extra.v6_connect_ms.is_none() {
        return check(
            "ipv6",
            Status::Fail,
            "global IPv6 address but IPv6 connects fail".into(),
        );
    }
    let connects = |entry: &EntrySnapshot| {
        snapshot
            .connect
            .iter()
            .any(|tcp| tcp.name == entry.name && tcp.kind == "tcp6" && loss(tcp) == Status::Pass)
    };
    let blackholed: Vec<&str> = snapshot
        .connect
        .iter()
        .filter(|entry| entry.kind == "tls6" && loss(entry) != Status::Pass && connects(entry))
        .map(|entry| entry.name.as_str())
        .collect();
    if !blackholed.is_empty() {
        return check(
            "ipv6",
            Status::Fail,
            format!(
                "IPv6 TCP connects but TLS fails to {}, MTU blackhole",
                blackholed.join(", ")
            ),
        );
    }
    let delay = extra.happy_eyeballs_delay_ms.unwrap_or_default();
    check(
        "ipv6",
        level(delay, HAPPY_EYEBALLS_WARN_MS, f64::MAX),
        format!(
            "v4 {}, v6 {}, fallback delay {}",
            ms(extra.v4_connect_ms),
            ms(extra.v6_connect_ms),
            ms(Some(delay))
        ),
    )
}

fn mtu(snapshot: &Snapshot) -> Check {
    let link = &snapshot.link;
    let tunnel = link
        .interface
        .as_ref()
        .is_some_and(|interface| link.vpn_interfaces.contains(interface));
    let extra = &snapshot.extra;
    let measured: Vec<(&str, u16)> = [("path MTU", extra.pmtu), ("v6 path MTU", extra.pmtu_v6)]
        .into_iter()
        .filter_map(|(name, pmtu)| Some((name, pmtu?)))
        .collect();
    if measured.is_empty() {
        return check("mtu", Status::Pass, "path MTU unknown".into());
    }
    let detail = measured
        .iter()
        .map(|(name, pmtu)| format!("{name} {pmtu}"))
        .collect::<Vec<_>>()
        .join(", ");
    if !tunnel && measured.iter().any(|(_, pmtu)| *pmtu < FULL_MTU) {
        return check("mtu", Status::Warn, format!("{detail} without a tunnel"));
    }
    check("mtu", Status::Pass, detail)
}

fn portal(snapshot: &Snapshot) -> Option<Check> {
    let extra = &snapshot.extra;
    Some(match extra.portal_status? {
        204 => check("portal", Status::Pass, "no captive portal".into()),
        status => check(
            "portal",
            Status::Fail,
            format!(
                "HTTP {status} {}",
                extra
                    .portal_location
                    .as_deref()
                    .unwrap_or("in place of 204")
            ),
        ),
    })
}

fn dns_hijack(snapshot: &Snapshot) -> Option<Check> {
    let hijack = snapshot.extra.dns_hijack.clone()?;
    Some(check("dns hijack", Status::Warn, hijack))
}

// CGNAT is in the traced path, STUN only sees the address after it
fn nat(snapshot: &Snapshot) -> Option<Check> {
    let extra = &snapshot.extra;
    let nat = extra.nat.as_deref()?;
    let status = match nat {
        "udp blocked" | "symmetric nat" => Status::Warn,
        _ => Status::Pass,
    };
    let cgnat = if snapshot.hops.iter().any(|hop| hop.name == "cgnat") {
        ", behind CGNAT"
    } else {
        ""
    };
    Some(check(
        "nat",
        status,
        format!(
            "{nat}, public {}{cgnat}",
            extra.public_ip.as_deref().unwrap_or("-")
        ),
    ))
}

// Browsers fall back to TCP when UDP/443 is dropped, slower to start on every site
fn quic(snapshot: &Snapshot) -> Option<Check> {
    let extra = &snapshot.extra;
    match (extra.quic_ms, extra.v4_connect_ms) {
        (Some(quic), _) => Some(check(
            "quic",
            Status::Pass,
            format!("UDP/443 answers in {}", ms(Some(quic))),
        )),
        (None, Some(_)) => Some(check(
            "quic",
            Status::Warn,
            "UDP/443 blocked, TCP/443 works".into(),
        )),
        (None, None) => None,
    }
}

fn vpn(snapshot: &Snapshot) -> Option<Check> {
    let link = &snapshot.link;
    let active: Vec<String> = link
        .vpn_interfaces
        .iter()
        .map(|interface| format!("vpn {interface}"))
        .chain(link.proxies.iter().map(|proxy| format!("proxy {proxy}")))
        .collect();
    (!active.is_empty()).then(|| check("vpn/proxy", Status::Pass, active.join(", ")))
}

// TCP connected and something on the way answered with its own certificate
fn tls(snapshot: &Snapshot) -> Option<Check> {
    if snapshot.tls_errors.is_empty() {
        return snapshot
            .connect
            .iter()
            .any(|entry| entry.kind.starts_with("tls") && entry.last_5m.samples > 0)
            .then(|| check("tls", Status::Pass, "certificates trusted".into()));
    }
    let errors: Vec<String> = snapshot
        .tls_errors
        .iter()
        .map(|(host, error)| format!("{error} from {host}"))
        .collect();
    Some(check("tls", Status::Fail, errors.join(", ")))
}

// Minutes off break TOTP and Kerberos, days off make every certificate look expired
fn clock(snapshot: &Snapshot) -> Option<Check> {
    let skew = snapshot.extra.clock_skew_secs?;
    let side = if skew < 0 { "behind" } else { "ahead of" };
    Some(check(
        "clock",
        level(skew.abs() as f64, CLOCK_SKEW_WARN_SECS, f64::MAX),
        format!("{} s {side} the HTTP Date", skew.abs()),
    ))
}

fn routes(snapshot: &Snapshot) -> Check {
    let warnings = &snapshot.link.route_warnings;
    if warnings.is_empty() {
        check("routes", Status::Pass, "one default route".into())
    } else {
        check("routes", Status::Warn, warnings.join(", "))
    }
}

fn status_of(checks: &[Check], name: &str) -> Status {
    checks
        .iter()
        .find(|check| check.name == name)
        .map_or(Status::Pass, |check| check.status)
}

fn detail_of(checks: &[Check], name: &str) -> String {
    checks
        .iter()
        .find(|check| check.name == name)
        .map(|check| check.detail.clone())
        .unwrap_or_default()
}

fn root_cause(snapshot: &Snapshot, checks: &[Check]) -> String {
    let public_ok = public_loss(snapshot).is_some_and(|loss| loss < LOSS_WARN_PCT);
    // The portal answers for everything, every other check would blame the internet
    if status_of(checks, "portal") == Status::Fail {
        return format!(
            "Captive portal, sign in to the network: {}",
            detail_of(checks, "portal")
        );
    }
    if status_of(checks, "tls") != Status::Pass {
        let expired = snapshot
            .tls_errors
            .values()
            .any(|error| *error != "untrusted certificate");
        if expired && status_of(checks, "clock") != Status::Pass {
            return format!(
                "System clock is wrong, certificates look expired: {}",
                detail_of(checks, "clock")
            );
        }
        return format!(
            "TLS certificates rejected, a proxy or antivirus may intercept TLS: {}",
            detail_of(checks, "tls")
        );
    }
    if status_of(checks, "gateway") != Status::Pass
        || status_of(checks, "wifi signal") == Status::Fail
    {
        return format!(
            "Local Wi-Fi or client: gateway {}, signal {}",
            detail_of(checks, "gateway"),
            detail_of(checks, "wifi signal")
        );
    }
    if status_of(checks, "interface") != Status::Pass {
        return format!(
            "Local cable, network card or busy Wi-Fi channel: {}",
            detail_of(checks, "interface")
        );
    }
    if status_of(checks, "upstream") != Status::Pass {
        return format!(
            "ISP modem, CGNAT or upstream: {}",
            detail_of(checks, "upstream")
        );
    }
    if status_of(checks, "internet") != Status::Pass {
        return format!(
            "Upstream past the ISP edge: {}",
            detail_of(checks, "internet")
        );
    }
    if status_of(checks, "targets") != Status::Pass && public_ok {
        return format!(
            "Route to the targets, public IPs are fine: {}",
            detail_of(checks, "targets")
        );
    }
    if status_of(checks, "bufferbloat") != Status::Pass {
        return format!(
            "Router QoS or bufferbloat: grade {}",
            detail_of(checks, "bufferbloat")
        );
    }
    if status_of(checks, "dns hijack") != Status::Pass {
        return format!(
            "DNS hijacked by the network: {}",
            detail_of(checks, "dns hijack")
        );
    }
    if status_of(checks, "dns ipv6") != Status::Pass {
        return format!(
            "IPv6 DNS fails, IPv4 DNS works: {}",
            detail_of(checks, "dns ipv6")
        );
    }
    if status_of(checks, "dns") != Status::Pass && public_ok {
        return format!(
            "DNS layer, ICMP to public IPs is fine: {}",
            detail_of(checks, "dns")
        );
    }
    for name in ["ipv6", "mtu"] {
        if status_of(checks, name) != Status::Pass {
            return format!("IPv6 or MTU: {}", detail_of(checks, name));
        }
    }
    if status_of(checks, "connect") != Status::Pass {
        return format!("Upstream: {}", detail_of(checks, "connect"));
    }
    if status_of(checks, "quic") != Status::Pass {
        return format!(
            "QUIC blocked, browsers fall back to TCP: {}",
            detail_of(checks, "quic")
        );
    }
    if status_of(checks, "nat") != Status::Pass {
        return format!(
            "UDP or NAT, QUIC and calls suffer: {}",
            detail_of(checks, "nat")
        );
    }
    if status_of(checks, "clock") != Status::Pass {
        return format!("System clock is wrong: {}", detail_of(checks, "clock"));
    }
    if status_of(checks, "routes") != Status::Pass {
        return format!("Local routing: {}", detail_of(checks, "routes"));
    }
    "No problem found".into()
}

pub fn evaluate(snapshot: &Snapshot) -> Verdict {
    // Every other rule would blame whatever probe failed first
    if !snapshot.link.online() {
        return Verdict {
            status: Status::Fail,
            root_cause: "offline: no default route".into(),
            checks: vec![check(
                "gateway",
                Status::Fail,
                "no default route, offline".into(),
            )],
        };
    }
    let mut checks = vec![gateway(snapshot)];
    checks.extend(wifi(snapshot));
    checks.push(interface(snapshot));
    checks.extend([
        upstream(snapshot),
        internet(snapshot),
        dns(snapshot),
        connect(snapshot),
    ]);
    checks.extend(dns_ipv6(snapshot));
    checks.extend(targets(snapshot));
    checks.extend(bufferbloat(snapshot));
    checks.extend([ipv6(snapshot), mtu(snapshot), routes(snapshot)]);
    checks.extend(portal(snapshot));
    checks.extend(dns_hijack(snapshot));
    checks.extend(nat(snapshot));
    checks.extend(quic(snapshot));
    checks.extend(clock(snapshot));
    checks.extend(tls(snapshot));
    checks.extend(vpn(snapshot));
    let mut root_cause = root_cause(snapshot, &checks);
    // Latency and DNS go through the tunnel or proxy, not straight to the ISP
    let vpn = checks.iter().find(|check| check.name == "vpn/proxy");
    if let Some(vpn) = vpn.filter(|_| root_cause != "No problem found") {
        root_cause += &format!(" (with {} active)", vpn.detail);
    }
    Verdict {
        status: checks
            .iter()
            .map(|check| check.status)
            .max()
            .unwrap_or(Status::Pass),
        root_cause,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{stats, Link, SpeedResult, Wifi};

    fn hop(name: &str, address: &str, loss_pct: f64, rtt: f64) -> EntrySnapshot {
        let lost = loss_pct as usize;
        let samples: Vec<Option<f64>> = (0..100)
            .map(|index| (index >= lost).then_some(rtt))
            .collect();
        EntrySnapshot {
            name: name.into(),
            address: address.into(),
            kind: "icmp".into(),
            last_60s: stats(&samples),
            last_5m: stats(&samples),
            history: Vec::new(),
        }
    }

    fn dns(name: &str, kind: &str, error_pct: f64) -> EntrySnapshot {
        EntrySnapshot {
            kind: kind.into(),
            ..hop(name, "", error_pct, 20.0)
        }
    }

    fn healthy() -> Snapshot {
        Snapshot {
            hops: vec![
                hop("gateway", "192.168.10.1", 0.0, 2.0),
                hop("modem", "192.168.100.1", 0.0, 4.0),
                hop("isp private", "10.0.0.254", 100.0, 0.0),
                hop("isp", "198.51.100.1", 0.0, 15.0),
                hop("cloudflare", "1.1.1.1", 0.0, 18.0),
                hop("google", "8.8.8.8", 0.0, 35.0),
                hop("quad9", "9.9.9.9", 0.0, 22.0),
            ],
            dns: vec![
                dns("system", "udp", 0.0),
                dns("system", "tcp", 0.0),
                dns("cloudflare", "udp", 0.0),
            ],
            link: Link {
                gateway: Some("192.168.10.1".into()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn set_loss(snapshot: &mut Snapshot, name: &str, loss_pct: f64) {
        let entry = snapshot
            .hops
            .iter_mut()
            .find(|hop| hop.name == name)
            .unwrap();
        *entry = hop(name, &entry.address.clone(), loss_pct, 20.0);
    }

    fn status(verdict: &Verdict, name: &str) -> Status {
        status_of(&verdict.checks, name)
    }

    #[test]
    fn healthy_network() {
        let verdict = evaluate(&healthy());
        assert_eq!(verdict.status, Status::Pass);
        assert_eq!(verdict.root_cause, "No problem found");
        // The silent ISP hop is ignored because the hops after it answer
        assert_eq!(status(&verdict, "upstream"), Status::Pass);
    }

    #[test]
    fn local_wifi() {
        let mut snapshot = healthy();
        for name in ["gateway", "modem", "isp", "cloudflare", "google", "quad9"] {
            set_loss(&mut snapshot, name, 10.0);
        }
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "gateway"), Status::Fail);
        assert!(verdict.root_cause.starts_with("Local Wi-Fi"));

        let mut snapshot = healthy();
        snapshot.link.wifi = Some(Wifi {
            rssi_dbm: Some(-80),
            ..Default::default()
        });
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "wifi signal"), Status::Fail);
        assert!(verdict.root_cause.starts_with("Local Wi-Fi"));

        snapshot.link.wifi = Some(Wifi {
            signal_pct: Some(45),
            ..Default::default()
        });
        assert_eq!(status(&evaluate(&snapshot), "wifi signal"), Status::Warn);
    }

    #[test]
    fn loss_from_the_modem() {
        let mut snapshot = healthy();
        for name in ["modem", "isp", "cloudflare", "google", "quad9"] {
            set_loss(&mut snapshot, name, 8.0);
        }
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "gateway"), Status::Pass);
        assert_eq!(status(&verdict, "upstream"), Status::Fail);
        assert_eq!(
            verdict.root_cause,
            "ISP modem, CGNAT or upstream: loss starts at modem 192.168.100.1 (8.0%)"
        );
    }

    #[test]
    fn loss_past_the_isp() {
        let mut snapshot = healthy();
        for name in ["cloudflare", "google", "quad9"] {
            set_loss(&mut snapshot, name, 3.0);
        }
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "upstream"), Status::Pass);
        assert_eq!(status(&verdict, "internet"), Status::Warn);
        assert!(verdict.root_cause.starts_with("Upstream past the ISP edge"));
    }

    #[test]
    fn one_public_target_down_is_not_the_internet() {
        let mut snapshot = healthy();
        set_loss(&mut snapshot, "quad9", 100.0);
        assert_eq!(status(&evaluate(&snapshot), "internet"), Status::Pass);
    }

    #[test]
    fn custom_target() {
        let mut snapshot = healthy();
        snapshot
            .hops
            .push(hop("example.com", "93.184.215.14", 0.0, 120.0));
        let verdict = evaluate(&snapshot);
        assert_eq!(
            detail_of(&verdict.checks, "targets"),
            "example.com 0% 120.0 ms"
        );
        assert!(!evaluate(&healthy())
            .checks
            .iter()
            .any(|check| check.name == "targets"));

        set_loss(&mut snapshot, "example.com", 20.0);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "targets"), Status::Fail);
        assert_eq!(
            verdict.root_cause,
            "Route to the targets, public IPs are fine: example.com 20% 20.0 ms"
        );
    }

    #[test]
    fn dns_layer() {
        let mut snapshot = healthy();
        snapshot.dns.push(dns("router", "udp", 40.0));
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "dns"), Status::Fail);
        assert_eq!(
            verdict.root_cause,
            "DNS layer, ICMP to public IPs is fine: errors: router/udp 40%"
        );
    }

    #[test]
    fn bufferbloat_under_load() {
        let mut snapshot = healthy();
        snapshot.speed.results = vec![
            SpeedResult {
                grade_download: Some("A".into()),
                grade_upload: Some("D".into()),
                ..Default::default()
            },
            SpeedResult {
                grade_download: Some("A+".into()),
                ..Default::default()
            },
        ];
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "bufferbloat"), Status::Fail);
        assert!(verdict.root_cause.starts_with("Router QoS or bufferbloat"));

        snapshot.speed.results[0].grade_upload = Some("C".into());
        assert_eq!(status(&evaluate(&snapshot), "bufferbloat"), Status::Warn);
        assert!(!evaluate(&healthy())
            .checks
            .iter()
            .any(|check| check.name == "bufferbloat"));
    }

    #[test]
    fn broken_ipv6() {
        let mut snapshot = healthy();
        snapshot.extra.has_global_v6 = true;
        snapshot.extra.v4_connect_ms = Some(20.0);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "ipv6"), Status::Fail);
        assert!(verdict.root_cause.starts_with("IPv6 or MTU"));
    }

    #[test]
    fn ipv6_blackhole() {
        let mut snapshot = healthy();
        snapshot.extra.has_global_v6 = true;
        snapshot.extra.v4_connect_ms = Some(20.0);
        snapshot.extra.v6_connect_ms = Some(22.0);
        for (kind, loss_pct) in [("tcp6", 0.0), ("tls6", 100.0), ("tls", 0.0)] {
            snapshot.connect.push(EntrySnapshot {
                kind: kind.into(),
                ..hop("github.com", "github.com:443", loss_pct, 30.0)
            });
        }
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "ipv6"), Status::Fail);
        assert_eq!(
            verdict.root_cause,
            "IPv6 or MTU: IPv6 TCP connects but TLS fails to github.com, MTU blackhole"
        );
    }

    #[test]
    fn mtu_without_tunnel() {
        let mut snapshot = healthy();
        snapshot.extra.pmtu = Some(1492);
        snapshot.link.interface = Some("eth0".into());
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "mtu"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "IPv6 or MTU: path MTU 1492 without a tunnel"
        );

        snapshot.link.interface = Some("wg0".into());
        snapshot.link.vpn_interfaces = vec!["wg0".into()];
        assert_eq!(status(&evaluate(&snapshot), "mtu"), Status::Pass);

        // PPPoE drops IPv6 to 1492 as well, while IPv4 is clamped elsewhere
        snapshot.link.interface = Some("eth0".into());
        snapshot.extra.pmtu = Some(1500);
        snapshot.extra.pmtu_v6 = Some(1492);
        assert_eq!(
            detail_of(&evaluate(&snapshot).checks, "mtu"),
            "path MTU 1500, v6 path MTU 1492 without a tunnel"
        );
    }

    #[test]
    fn connect_stall() {
        let mut snapshot = healthy();
        snapshot.connect.push(EntrySnapshot {
            kind: "tcp".into(),
            ..hop("github.com", "github.com:443", 0.0, 1500.0)
        });
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "connect"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "Upstream: connect stalls over 1 s to github.com"
        );
    }

    #[test]
    fn captive_portal() {
        let mut snapshot = healthy();
        snapshot.extra.portal_status = Some(204);
        assert_eq!(status(&evaluate(&snapshot), "portal"), Status::Pass);

        snapshot.extra.portal_status = Some(302);
        snapshot.extra.portal_location = Some("http://login.hotel.example/".into());
        set_loss(&mut snapshot, "cloudflare", 100.0);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "portal"), Status::Fail);
        assert_eq!(
            verdict.root_cause,
            "Captive portal, sign in to the network: HTTP 302 http://login.hotel.example/"
        );
    }

    #[test]
    fn hijacked_dns() {
        let mut snapshot = healthy();
        snapshot.extra.dns_hijack =
            Some("router 192.168.10.1: cloudflare.com resolves to 192.168.10.1".into());
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "dns hijack"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "DNS hijacked by the network: router 192.168.10.1: cloudflare.com resolves to 192.168.10.1"
        );
    }

    #[test]
    fn nat_types() {
        let mut snapshot = healthy();
        snapshot.extra.nat = Some("cone nat".into());
        snapshot.extra.public_ip = Some("203.0.113.5".into());
        snapshot.hops.push(hop("cgnat", "100.64.0.1", 0.0, 8.0));
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "nat"), Status::Pass);
        assert_eq!(
            detail_of(&verdict.checks, "nat"),
            "cone nat, public 203.0.113.5, behind CGNAT"
        );

        snapshot.extra.nat = Some("udp blocked".into());
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "nat"), Status::Warn);
        assert!(verdict.root_cause.starts_with("UDP or NAT"));
    }

    #[test]
    fn clock_skew() {
        let mut snapshot = healthy();
        assert_eq!(status(&evaluate(&snapshot), "clock"), Status::Pass);
        snapshot.extra.clock_skew_secs = Some(-299);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "clock"), Status::Pass);
        assert_eq!(
            detail_of(&verdict.checks, "clock"),
            "299 s behind the HTTP Date"
        );

        snapshot.extra.clock_skew_secs = Some(3600);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "clock"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "System clock is wrong: 3600 s ahead of the HTTP Date"
        );
    }

    #[test]
    fn tls_interception() {
        let mut snapshot = healthy();
        assert!(evaluate(&snapshot)
            .checks
            .iter()
            .all(|check| check.name != "tls"));
        snapshot.connect.push(dns("github.com", "tls", 0.0));
        assert_eq!(status(&evaluate(&snapshot), "tls"), Status::Pass);

        snapshot
            .tls_errors
            .insert("github.com".into(), "untrusted certificate");
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "tls"), Status::Fail);
        assert_eq!(
            verdict.root_cause,
            "TLS certificates rejected, a proxy or antivirus may intercept TLS: untrusted certificate from github.com"
        );

        // The portal answers for everything, its certificate is not an interception
        snapshot.extra.portal_status = Some(302);
        assert!(evaluate(&snapshot).root_cause.starts_with("Captive portal"));
        snapshot.extra.portal_status = Some(204);

        // An untrusted certificate is not the clock even when it is off
        snapshot.extra.clock_skew_secs = Some(-90_000);
        assert!(evaluate(&snapshot)
            .root_cause
            .starts_with("TLS certificates"));
        snapshot.tls_errors.insert(
            "www.google.com".into(),
            "certificate expired or not yet valid",
        );
        assert_eq!(
            evaluate(&snapshot).root_cause,
            "System clock is wrong, certificates look expired: 90000 s behind the HTTP Date"
        );
    }

    #[test]
    fn quic_blocked() {
        let mut snapshot = healthy();
        assert!(evaluate(&snapshot)
            .checks
            .iter()
            .all(|check| check.name != "quic"));
        snapshot.extra.v4_connect_ms = Some(20.0);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "quic"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "QUIC blocked, browsers fall back to TCP: UDP/443 blocked, TCP/443 works"
        );

        snapshot.extra.quic_ms = Some(18.0);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "quic"), Status::Pass);
        assert_eq!(
            detail_of(&verdict.checks, "quic"),
            "UDP/443 answers in 18.0 ms"
        );
    }

    #[test]
    fn ipv6_dns() {
        let resolver = |name: &str, address: &str, error_pct: f64| EntrySnapshot {
            address: address.into(),
            ..dns(name, "udp", error_pct)
        };
        let mut snapshot = healthy();
        snapshot.dns = vec![
            resolver("cloudflare", "1.1.1.1", 0.0),
            resolver("cloudflare", "2606:4700:4700::1111", 100.0),
            resolver("google", "2001:4860:4860::8888", 0.0),
        ];
        // IPv6 resolvers are only asked with a global address
        assert!(evaluate(&snapshot)
            .checks
            .iter()
            .all(|check| check.name != "dns ipv6"));

        snapshot.extra.has_global_v6 = true;
        snapshot.extra.v6_connect_ms = Some(20.0);
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "dns ipv6"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "IPv6 DNS fails, IPv4 DNS works: errors: cloudflare/udp 100%"
        );

        snapshot.dns[2] = resolver("google", "2001:4860:4860::8888", 100.0);
        assert_eq!(status(&evaluate(&snapshot), "dns ipv6"), Status::Fail);

        // Nothing answers, that is DNS itself and not IPv6
        snapshot.dns[0] = resolver("cloudflare", "1.1.1.1", 100.0);
        assert!(evaluate(&snapshot)
            .checks
            .iter()
            .all(|check| check.name != "dns ipv6"));

        snapshot.dns = vec![
            resolver("cloudflare", "1.1.1.1", 0.0),
            resolver("google", "2001:4860:4860::8888", 0.0),
        ];
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "dns ipv6"), Status::Pass);
        assert_eq!(verdict.root_cause, "No problem found");
    }

    #[test]
    fn interface_errors() {
        let mut snapshot = healthy();
        snapshot.link.speed_mbps = Some(100);
        assert_eq!(status(&evaluate(&snapshot), "interface"), Status::Pass);
        // Busy channel, good signal but a third of the frames sent again
        snapshot.link.counters_growth.tx_packets = 1000;
        snapshot.link.counters_growth.tx_retries = 300;
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "interface"), Status::Warn);
        assert_eq!(
            verdict.root_cause,
            "Local cable, network card or busy Wi-Fi channel: 100 Mbit/s, 0 errors and drops, wifi retries 30%"
        );
        snapshot.link.counters_growth.tx_retries = 0;
        snapshot.link.counters_growth.rx_dropped = 50;
        assert_eq!(status(&evaluate(&snapshot), "interface"), Status::Pass);
        snapshot.link.counters_growth.rx_errors = 3;
        assert_eq!(status(&evaluate(&snapshot), "interface"), Status::Warn);
    }

    #[test]
    fn vpn_or_proxy() {
        let mut snapshot = healthy();
        snapshot.link.vpn_interfaces = vec!["wg0".into()];
        snapshot.link.proxies = vec!["HTTPS_PROXY proxy.example:3128".into()];
        let verdict = evaluate(&snapshot);
        assert_eq!(
            detail_of(&verdict.checks, "vpn/proxy"),
            "vpn wg0, proxy HTTPS_PROXY proxy.example:3128"
        );
        assert_eq!(verdict.root_cause, "No problem found");
        snapshot.dns.push(dns("router", "udp", 40.0));
        assert_eq!(
            evaluate(&snapshot).root_cause,
            "DNS layer, ICMP to public IPs is fine: errors: router/udp 40% (with vpn wg0, proxy HTTPS_PROXY proxy.example:3128 active)"
        );
    }

    #[test]
    fn duplicate_routes() {
        let mut snapshot = healthy();
        snapshot.link.route_warnings = vec!["2 default routes".into()];
        let verdict = evaluate(&snapshot);
        assert_eq!(status(&verdict, "routes"), Status::Warn);
        assert_eq!(verdict.status, Status::Warn);
    }

    #[test]
    fn no_gateway() {
        let mut snapshot = healthy();
        snapshot.hops.retain(|hop| hop.name != "gateway");
        assert_eq!(status(&evaluate(&snapshot), "gateway"), Status::Fail);
    }

    #[test]
    fn offline() {
        let mut snapshot = healthy();
        snapshot.link = Link::default();
        let verdict = evaluate(&snapshot);
        assert_eq!(verdict.status, Status::Fail);
        assert_eq!(verdict.root_cause, "offline: no default route");
        assert_eq!(verdict.checks.len(), 1);
        assert_eq!(verdict.checks[0].detail, "no default route, offline");

        snapshot.link.gateway6 = Some("fe80::1".into());
        assert_eq!(evaluate(&snapshot).root_cause, "No problem found");
    }
}
