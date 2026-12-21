use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::probes::hops;
use crate::probes::link::{describe, fingerprint};

pub const SHORT_WINDOW: Duration = Duration::from_secs(60);
pub const LONG_WINDOW: Duration = Duration::from_secs(5 * 60);
const ANOMALY_WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Group {
    Hops,
    Dns,
    Connect,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Stats {
    pub samples: usize,
    pub lost: usize,
    pub loss_pct: f64,
    pub bursts: usize,
    pub last_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Wifi {
    pub ssid: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub rate_mbps: Option<f64>,
    pub rssi_dbm: Option<i32>,
    pub signal_pct: Option<u8>,
}

// Interface and Wi-Fi counters, totals since boot as read or what they grew by
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Counters {
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub tx_packets: u64,
    pub tx_retries: u64,
    pub tx_failed: u64,
}

impl Counters {
    // A counter that went back was reset or wrapped, it adds nothing this time
    pub fn grow(&mut self, old: &Counters, new: &Counters) {
        self.rx_errors += new.rx_errors.saturating_sub(old.rx_errors);
        self.tx_errors += new.tx_errors.saturating_sub(old.tx_errors);
        self.rx_dropped += new.rx_dropped.saturating_sub(old.rx_dropped);
        self.tx_dropped += new.tx_dropped.saturating_sub(old.tx_dropped);
        self.tx_packets += new.tx_packets.saturating_sub(old.tx_packets);
        self.tx_retries += new.tx_retries.saturating_sub(old.tx_retries);
        self.tx_failed += new.tx_failed.saturating_sub(old.tx_failed);
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Tailscale {
    pub state: String,
    pub ips: Vec<String>,
    pub magic_dns_suffix: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Link {
    pub interface: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateway: Option<String>,
    pub gateway6: Option<String>,
    pub route_warnings: Vec<String>,
    pub dns_servers: Vec<String>,
    pub vpn_interfaces: Vec<String>,
    pub proxies: Vec<String>,
    pub wifi: Option<Wifi>,
    pub tailscale: Option<Tailscale>,
    pub speed_mbps: Option<u32>,
    pub counters: Counters,
    // Growth since the network was joined, the boot totals would always look bad
    pub counters_growth: Counters,
}

impl Link {
    pub fn online(&self) -> bool {
        self.gateway.is_some() || self.gateway6.is_some()
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SpeedLatency {
    pub target: String,
    pub idle: Stats,
    pub download: Stats,
    pub upload: Stats,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SpeedResult {
    pub provider: String,
    pub status: String,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub idle_ms: Option<f64>,
    pub download_ms: Option<f64>,
    pub upload_ms: Option<f64>,
    pub grade_download: Option<String>,
    pub grade_upload: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Speed {
    pub running: bool,
    pub stage: String,
    #[serde(skip)]
    pub stage_started: Option<Instant>,
    #[serde(skip)]
    pub stage_length: Duration,
    pub live_mbps: f64,
    pub current: usize,
    pub results: Vec<SpeedResult>,
    // Live samples of the current provider, (seconds since it started, value)
    #[serde(skip)]
    pub download_live: Vec<(f64, f64)>,
    #[serde(skip)]
    pub upload_live: Vec<(f64, f64)>,
    #[serde(skip)]
    pub rtt_live: Vec<(String, Vec<(f64, f64)>)>,
    pub latency: Vec<SpeedLatency>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Extra {
    pub has_global_v6: bool,
    pub a_ms: Option<f64>,
    pub aaaa_ms: Option<f64>,
    pub v4_connect_ms: Option<f64>,
    pub v6_connect_ms: Option<f64>,
    pub happy_eyeballs_delay_ms: Option<f64>,
    pub pmtu: Option<u16>,
    pub pmtu_v6: Option<u16>,
    pub portal_status: Option<u16>,
    pub portal_location: Option<String>,
    // Local clock minus the HTTP Date of the portal check, plain HTTP still works with a wrong clock
    pub clock_skew_secs: Option<i64>,
    pub dns_hijack: Option<String>,
    pub nat: Option<String>,
    pub public_ip: Option<String>,
    pub quic_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Anomaly {
    pub unix_time: u64,
    pub what: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EntrySnapshot {
    pub name: String,
    pub address: String,
    pub kind: String,
    pub last_60s: Stats,
    pub last_5m: Stats,
    #[serde(skip)]
    pub history: Vec<Option<f64>>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Snapshot {
    pub ping_method: String,
    pub paused: bool,
    pub link: Link,
    pub hops: Vec<EntrySnapshot>,
    pub dns: Vec<EntrySnapshot>,
    pub connect: Vec<EntrySnapshot>,
    pub speed: Speed,
    pub extra: Extra,
    pub tls_errors: BTreeMap<String, &'static str>,
    pub anomalies: Vec<Anomaly>,
}

struct Entry {
    name: String,
    address: String,
    kind: String,
    samples: VecDeque<(Instant, Option<f64>)>,
}

#[derive(Default)]
pub struct State {
    pub ping_method: String,
    pub paused: bool,
    pub link: Link,
    pub speed: Speed,
    pub extra: Extra,
    // Why the last TLS handshake to a host failed, only certificate errors
    pub tls_errors: BTreeMap<String, &'static str>,
    pub targets: Vec<(String, IpAddr)>,
    // Bumped on every network change, a hop trace started before it is stale
    pub generation: u64,
    hops: Vec<Entry>,
    dns: Vec<Entry>,
    connect: Vec<Entry>,
    anomalies: VecDeque<(Instant, Anomaly)>,
}

impl Entry {
    fn is(&self, name: &str, address: &str, kind: &str) -> bool {
        self.name == name && self.address == address && self.kind == kind
    }
}

impl State {
    fn entries(&mut self, group: Group) -> &mut Vec<Entry> {
        match group {
            Group::Hops => &mut self.hops,
            Group::Dns => &mut self.dns,
            Group::Connect => &mut self.connect,
        }
    }

    fn entry(&mut self, group: Group, name: &str, address: &str, kind: &str) -> &mut Entry {
        let entries = self.entries(group);
        let position = entries
            .iter()
            .position(|entry| entry.is(name, address, kind));
        let index = position.unwrap_or_else(|| {
            entries.push(Entry {
                name: name.to_string(),
                address: address.to_string(),
                kind: kind.to_string(),
                samples: VecDeque::new(),
            });
            entries.len() - 1
        });
        &mut entries[index]
    }

    // Hop entries follow the order of the targets, a target that stays keeps its samples
    pub fn set_targets(&mut self, targets: Vec<(String, IpAddr)>) {
        let kind = hops::kind();
        let mut old = std::mem::take(&mut self.hops);
        for (name, ip) in &targets {
            let address = ip.to_string();
            match old.iter().position(|entry| entry.is(name, &address, kind)) {
                Some(index) => self.hops.push(old.remove(index)),
                None => {
                    self.entry(Group::Hops, name, &address, kind);
                }
            }
        }
        self.targets = targets;
    }

    // Everything measured on the old network goes at once, under the same lock
    // that swaps the link, so no table or verdict mixes the two networks
    pub fn set_link(&mut self, mut link: Link) -> bool {
        let changed = self.generation == 0 || fingerprint(&self.link) != fingerprint(&link);
        if changed {
            // The first read is the startup, not a change
            if self.generation > 0 {
                self.log(format!(
                    "network changed: {} -> {}",
                    describe(&self.link),
                    describe(&link)
                ));
            }
            self.generation += 1;
            self.hops.clear();
            self.dns.clear();
            self.connect.clear();
            self.extra = Extra::default();
            self.tls_errors.clear();
            // Gateway and public targets right away, the trace fills in the rest
            let gateway = link
                .gateway
                .as_deref()
                .and_then(|gateway| gateway.parse().ok());
            self.set_targets(hops::tag(gateway, &[]));
        } else {
            link.counters_growth = self.link.counters_growth.clone();
            link.counters_growth
                .grow(&self.link.counters, &link.counters);
            if let (Some(old), Some(new)) = (self.link.speed_mbps, link.speed_mbps) {
                if old != new {
                    self.log(format!("link speed changed: {old} -> {new} Mbit/s"));
                }
            }
        }
        self.link = link;
        changed
    }

    fn log(&mut self, what: String) {
        let now = Instant::now();
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.anomalies.push_back((now, Anomaly { unix_time, what }));
        while self
            .anomalies
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > ANOMALY_WINDOW)
        {
            self.anomalies.pop_front();
        }
    }
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(Default::default)
}

pub fn with<R>(function: impl FnOnce(&mut State) -> R) -> R {
    function(&mut state().lock().expect("state lock poisoned"))
}

pub fn paused() -> bool {
    with(|state| state.paused)
}

// Offline every probe would only report loss, link::run keeps polling for the way back
pub fn probing() -> bool {
    with(|state| !state.paused && state.link.online())
}

pub fn register(group: Group, name: &str, address: &str, kind: &str) {
    with(|state| {
        state.entry(group, name, address, kind);
    });
}

// Only registered entries take samples, a probe still in flight after a network
// change must not bring back an entry of the old network
pub fn record(group: Group, name: &str, address: &str, kind: &str, rtt_ms: Option<f64>) {
    let now = Instant::now();
    let burst_started = with(|state| {
        let Some(entry) = state
            .entries(group)
            .iter_mut()
            .find(|entry| entry.is(name, address, kind))
        else {
            return false;
        };
        let samples = &mut entry.samples;
        samples.push_back((now, rtt_ms));
        while samples
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > LONG_WINDOW)
        {
            samples.pop_front();
        }
        let last: Vec<_> = samples.iter().rev().take(3).map(|(_, rtt)| *rtt).collect();
        matches!(last.as_slice(), [None, None, Some(_)] | [None, None])
    });
    if group == Group::Hops && burst_started {
        anomaly(format!("loss burst to {name} ({address})"));
    }
}

pub fn anomaly(what: String) {
    with(|state| state.log(what));
}

pub fn reset() {
    with(|state| {
        for group in [Group::Hops, Group::Dns, Group::Connect] {
            for entry in state.entries(group) {
                entry.samples.clear();
            }
        }
        state.anomalies.clear();
    });
}

fn window(
    samples: &VecDeque<(Instant, Option<f64>)>,
    now: Instant,
    span: Duration,
) -> Vec<Option<f64>> {
    samples
        .iter()
        .filter(|(at, _)| now.duration_since(*at) <= span)
        .map(|(_, rtt)| *rtt)
        .collect()
}

fn entry_snapshot(entry: &Entry, now: Instant) -> EntrySnapshot {
    let history = window(&entry.samples, now, SHORT_WINDOW);
    EntrySnapshot {
        name: entry.name.clone(),
        address: entry.address.clone(),
        kind: entry.kind.clone(),
        last_60s: stats(&history),
        last_5m: stats(&window(&entry.samples, now, LONG_WINDOW)),
        history,
    }
}

pub fn snapshot() -> Snapshot {
    let now = Instant::now();
    with(|state| Snapshot {
        ping_method: state.ping_method.clone(),
        paused: state.paused,
        link: state.link.clone(),
        hops: state
            .hops
            .iter()
            .map(|entry| entry_snapshot(entry, now))
            .collect(),
        dns: state
            .dns
            .iter()
            .map(|entry| entry_snapshot(entry, now))
            .collect(),
        connect: state
            .connect
            .iter()
            .map(|entry| entry_snapshot(entry, now))
            .collect(),
        speed: state.speed.clone(),
        extra: state.extra.clone(),
        tls_errors: state.tls_errors.clone(),
        anomalies: state
            .anomalies
            .iter()
            .map(|(_, anomaly)| anomaly.clone())
            .collect(),
    })
}

// Nearest rank percentile over an already sorted slice
fn percentile(sorted: &[f64], percent: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (percent / 100.0 * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

pub fn stats(samples: &[Option<f64>]) -> Stats {
    let mut received: Vec<f64> = samples.iter().flatten().copied().collect();
    let lost = samples.len() - received.len();

    let mut bursts = 0;
    let mut run = 0;
    for sample in samples.iter().chain([Some(0.0)].iter()) {
        match sample {
            None => run += 1,
            Some(_) => {
                if run >= 2 {
                    bursts += 1;
                }
                run = 0;
            }
        }
    }

    let jitter_ms = (received.len() > 1).then(|| {
        let total: f64 = received
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .sum();
        total / (received.len() - 1) as f64
    });

    let last_ms = samples.last().copied().flatten();
    received.sort_by(f64::total_cmp);
    Stats {
        samples: samples.len(),
        lost,
        loss_pct: if samples.is_empty() {
            0.0
        } else {
            lost as f64 * 100.0 / samples.len() as f64
        },
        bursts,
        last_ms,
        p50_ms: percentile(&received, 50.0),
        p95_ms: percentile(&received, 95.0),
        max_ms: received.last().copied(),
        jitter_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_window() {
        assert_eq!(stats(&[]), Stats::default());
    }

    #[test]
    fn loss_and_bursts() {
        let samples = [
            Some(10.0),
            None,
            Some(12.0),
            None,
            None,
            Some(11.0),
            None,
            None,
            None,
            Some(10.0),
        ];
        let result = stats(&samples);
        assert_eq!(result.samples, 10);
        assert_eq!(result.lost, 6);
        assert_eq!(result.loss_pct, 60.0);
        // A single drop is not a burst
        assert_eq!(result.bursts, 2);
        assert_eq!(result.last_ms, Some(10.0));
    }

    #[test]
    fn burst_at_the_end() {
        let result = stats(&[Some(1.0), None, None]);
        assert_eq!(result.bursts, 1);
        assert_eq!(result.last_ms, None);
    }

    #[test]
    fn percentiles() {
        let samples: Vec<Option<f64>> = (1..=100).map(|value| Some(value as f64)).collect();
        let result = stats(&samples);
        assert_eq!(result.p50_ms, Some(50.0));
        assert_eq!(result.p95_ms, Some(95.0));
        assert_eq!(result.max_ms, Some(100.0));
        assert_eq!(stats(&[Some(7.0)]).p95_ms, Some(7.0));
    }

    #[test]
    fn jitter_skips_losses() {
        let result = stats(&[Some(10.0), Some(14.0), None, Some(12.0)]);
        // |14 - 10| and |12 - 14|
        assert_eq!(result.jitter_ms, Some(3.0));
        assert_eq!(stats(&[Some(10.0)]).jitter_ms, None);
    }

    #[test]
    fn record_needs_register() {
        let entries = |name: &str| {
            snapshot()
                .dns
                .iter()
                .filter(|entry| entry.name == name)
                .map(|entry| entry.last_5m.samples)
                .collect::<Vec<_>>()
        };
        record(Group::Dns, "unknown", "192.0.2.1", "udp", Some(1.0));
        assert!(entries("unknown").is_empty());
        register(Group::Dns, "known", "192.0.2.2", "udp");
        record(Group::Dns, "known", "192.0.2.2", "udp", Some(1.0));
        assert_eq!(entries("known"), vec![1]);
    }

    fn wifi_link() -> Link {
        Link {
            interface: Some("wlan0".into()),
            ipv4: vec!["192.168.10.250".into()],
            gateway: Some("192.168.10.1".into()),
            dns_servers: vec!["192.168.10.1".into()],
            wifi: Some(Wifi {
                ssid: Some("HomeWiFi".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn wired_link() -> Link {
        Link {
            interface: Some("enp8s0".into()),
            ipv4: vec!["192.168.100.20".into()],
            gateway: Some("192.168.100.1".into()),
            dns_servers: vec!["1.1.1.1".into()],
            ..Default::default()
        }
    }

    fn sample(entry: &mut Entry) {
        entry.samples.push_back((Instant::now(), Some(1.0)));
    }

    fn hops(state: &State) -> Vec<(&str, &str, usize)> {
        state
            .hops
            .iter()
            .map(|entry| {
                (
                    entry.name.as_str(),
                    entry.address.as_str(),
                    entry.samples.len(),
                )
            })
            .collect()
    }

    fn last_anomaly(state: &State) -> &str {
        &state.anomalies.back().unwrap().1.what
    }

    #[test]
    fn counters_growth() {
        let read = |rx_errors, speed_mbps| Link {
            counters: Counters {
                rx_errors,
                ..Default::default()
            },
            speed_mbps: Some(speed_mbps),
            ..wired_link()
        };
        let mut state = State::default();
        // Errors from before the start do not count
        state.set_link(read(500, 1000));
        assert_eq!(state.link.counters_growth.rx_errors, 0);
        state.set_link(read(503, 1000));
        state.set_link(read(510, 1000));
        assert_eq!(state.link.counters_growth.rx_errors, 10);
        // The driver reset its counters
        state.set_link(read(2, 100));
        assert_eq!(state.link.counters_growth.rx_errors, 10);
        assert_eq!(
            last_anomaly(&state),
            "link speed changed: 1000 -> 100 Mbit/s"
        );
        state.set_link(Link {
            interface: Some("wlan0".into()),
            ..read(4, 100)
        });
        assert_eq!(state.link.counters_growth.rx_errors, 0);
    }

    #[test]
    fn network_change() {
        let mut state = State::default();
        assert!(state.set_link(wifi_link()));
        // Startup is not a change
        assert!(state.anomalies.is_empty());
        assert_eq!(state.generation, 1);
        for group in [Group::Hops, Group::Dns, Group::Connect] {
            sample(state.entry(group, "router", "192.168.10.1", "udp"));
        }
        state.extra.pmtu = Some(1492);

        assert!(state.set_link(wired_link()));
        assert_eq!(state.generation, 2);
        assert!(state.dns.is_empty());
        assert!(state.connect.is_empty());
        assert_eq!(state.extra.pmtu, None);
        assert_eq!(
            last_anomaly(&state),
            "network changed: wlan0 HomeWiFi 192.168.10.1 -> enp8s0 wired 192.168.100.1"
        );
        let targets: Vec<(&str, String)> = state
            .targets
            .iter()
            .map(|(name, ip)| (name.as_str(), ip.to_string()))
            .collect();
        assert_eq!(
            targets,
            [
                ("gateway", "192.168.100.1".to_string()),
                ("cloudflare", "1.1.1.1".to_string()),
                ("google", "8.8.8.8".to_string()),
                ("quad9", "9.9.9.9".to_string()),
            ]
        );
        assert_eq!(
            hops(&state),
            [
                ("gateway", "192.168.100.1", 0),
                ("cloudflare", "1.1.1.1", 0),
                ("google", "8.8.8.8", 0),
                ("quad9", "9.9.9.9", 0),
            ]
        );

        // The trace keeps the samples of targets that stay, in path order
        sample(&mut state.hops[0]);
        let gateway = "192.168.100.1".parse().ok();
        state.set_targets(crate::probes::hops::tag(
            gateway,
            &["10.0.0.1".parse().unwrap()],
        ));
        assert_eq!(
            hops(&state)[..2],
            [("gateway", "192.168.100.1", 1), ("modem", "10.0.0.1", 0)]
        );

        sample(state.entry(Group::Dns, "system", "1.1.1.1", "udp"));
        assert!(!state.set_link(wired_link()));
        assert_eq!(state.generation, 2);
        assert_eq!(state.anomalies.len(), 1);
        assert_eq!(state.dns.len(), 1);
        assert_eq!(state.hops.len(), 5);

        assert!(state.set_link(Link::default()));
        assert!(!state.link.online());
        assert_eq!(
            last_anomaly(&state),
            "network changed: enp8s0 wired 192.168.100.1 -> offline"
        );

        assert!(state.set_link(wifi_link()));
        assert!(state.link.online());
        assert_eq!(state.generation, 4);
        assert_eq!(
            last_anomaly(&state),
            "network changed: offline -> wlan0 HomeWiFi 192.168.10.1"
        );
    }
}
