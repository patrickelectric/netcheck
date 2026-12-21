use crate::state::{EntrySnapshot, Extra, Link, Snapshot, SpeedResult, Stats};
use crate::verdict::Verdict;

pub fn json(snapshot: &Snapshot, verdict: &Verdict) -> serde_json::Result<String> {
    serde_json::to_string_pretty(&serde_json::json!({ "state": snapshot, "verdict": verdict }))
}

pub fn ms(value: Option<f64>) -> String {
    value.map_or("-".into(), |value| format!("{value:.1}"))
}

pub fn upload(result: &SpeedResult) -> String {
    if result.status == "download only" {
        "n/a".into()
    } else {
        ms(result.upload_mbps)
    }
}

pub fn portal(extra: &Extra) -> String {
    match extra.portal_status {
        None => "-".into(),
        Some(204) => "none".into(),
        Some(status) => format!(
            "HTTP {status} {}",
            extra.portal_location.as_deref().unwrap_or("-")
        ),
    }
}

pub fn tls_errors(snapshot: &Snapshot) -> String {
    let errors: Vec<String> = snapshot
        .tls_errors
        .iter()
        .map(|(host, error)| format!("{host} {error}"))
        .collect();
    list(&errors)
}

pub fn counters(link: &Link) -> String {
    let growth = &link.counters_growth;
    format!(
        "speed {} Mbit/s, since joined: errors rx {} tx {}, drops rx {} tx {}, wifi retries {} failed {}",
        link.speed_mbps.map_or("-".into(), |speed| speed.to_string()),
        growth.rx_errors,
        growth.tx_errors,
        growth.rx_dropped,
        growth.tx_dropped,
        growth.tx_retries,
        growth.tx_failed
    )
}

pub fn list(values: &[String]) -> String {
    if values.is_empty() {
        "-".into()
    } else {
        values.join(", ")
    }
}

fn stats_line(stats: &Stats) -> String {
    format!(
        "{:>7} {:>7} {:>7} {:>7} {:>7} {:>6.1}% {:>3}",
        ms(stats.last_ms),
        ms(stats.p50_ms),
        ms(stats.p95_ms),
        ms(stats.max_ms),
        ms(stats.jitter_ms),
        stats.loss_pct,
        stats.bursts
    )
}

fn table(output: &mut String, title: &str, entries: &[EntrySnapshot]) {
    *output += &format!(
        "\n{title} (5 min, ms)\n  {:<12} {:<6} {:<24} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>3}\n",
        "name", "kind", "address", "last", "p50", "p95", "max", "jitter", "loss", "brs"
    );
    for entry in entries {
        *output += &format!(
            "  {:<12} {:<6} {:<24} {}\n",
            entry.name,
            entry.kind,
            entry.address,
            stats_line(&entry.last_5m)
        );
    }
}

pub fn text(snapshot: &Snapshot, verdict: &Verdict, verbose: bool) -> String {
    let mut output = String::new();
    output += &format!("Verdict: {:?}, {}\n", verdict.status, verdict.root_cause);
    for check in &verdict.checks {
        output += &format!(
            "  {:<5} {:<12} {}\n",
            format!("{:?}", check.status).to_lowercase(),
            check.name,
            check.detail
        );
    }

    let link = &snapshot.link;
    output += "\nLink\n";
    output += &format!(
        "  interface {}, gateway {}, gateway6 {}\n",
        link.interface.as_deref().unwrap_or("-"),
        link.gateway.as_deref().unwrap_or("-"),
        link.gateway6.as_deref().unwrap_or("-")
    );
    output += &format!("  ipv4 {}, ipv6 {}\n", list(&link.ipv4), list(&link.ipv6));
    output += &format!("  dns {}\n", list(&link.dns_servers));
    if let Some(wifi) = &link.wifi {
        output += &format!(
            "  wifi {} {} channel {}, {} Mbit/s, rssi {} dBm, signal {}%\n",
            wifi.ssid.as_deref().unwrap_or("-"),
            wifi.band.as_deref().unwrap_or("-"),
            wifi.channel
                .map_or("-".into(), |channel| channel.to_string()),
            ms(wifi.rate_mbps),
            wifi.rssi_dbm.map_or("-".into(), |rssi| rssi.to_string()),
            wifi.signal_pct
                .map_or("-".into(), |signal| signal.to_string())
        );
    }
    output += &format!("  {}\n", counters(link));
    if let Some(tailscale) = &link.tailscale {
        output += &format!(
            "  tailscale {} {}, MagicDNS {}\n",
            tailscale.state,
            list(&tailscale.ips),
            tailscale.magic_dns_suffix.as_deref().unwrap_or("off")
        );
    }
    output += &format!(
        "  vpn {}, proxy {}, route warnings {}\n",
        list(&link.vpn_interfaces),
        list(&link.proxies),
        list(&link.route_warnings)
    );

    table(
        &mut output,
        &format!("Hops via {}", snapshot.ping_method),
        &snapshot.hops,
    );
    table(&mut output, "DNS", &snapshot.dns);
    table(&mut output, "Connect", &snapshot.connect);
    output += &format!("  tls errors {}\n", tls_errors(snapshot));

    let extra = &snapshot.extra;
    output += &format!("\nExtra\n  global ipv6 {}, A {} ms, AAAA {} ms\n  connect v4 {} ms, v6 {} ms, happy eyeballs delay {} ms\n  path MTU {}, v6 {}\n  captive portal {}, dns hijack {}, clock skew {} s\n  nat {}, public ip {}, quic {} ms\n",
        extra.has_global_v6,
        ms(extra.a_ms),
        ms(extra.aaaa_ms),
        ms(extra.v4_connect_ms),
        ms(extra.v6_connect_ms),
        ms(extra.happy_eyeballs_delay_ms),
        extra.pmtu.map_or("-".into(), |pmtu| pmtu.to_string()),
        extra.pmtu_v6.map_or("-".into(), |pmtu| pmtu.to_string()),
        portal(extra),
        extra.dns_hijack.as_deref().unwrap_or("none"),
        extra.clock_skew_secs.map_or("-".into(), |skew| skew.to_string()),
        extra.nat.as_deref().unwrap_or("-"),
        extra.public_ip.as_deref().unwrap_or("-"),
        ms(extra.quic_ms)
    );

    let speed = &snapshot.speed;
    if !speed.results.is_empty() {
        output += &format!(
            "\nSpeed ({}, Mbit/s, p50 ms under load)\n  {:<18} {:>8} {:>8} {:>7} {:>7} {:>7} {:>3} {:>3}  {}\n",
            speed.stage, "provider", "down", "up", "idle", "dl ms", "ul ms", "dl", "ul", "status"
        );
        for result in &speed.results {
            output += &format!(
                "  {:<18} {:>8} {:>8} {:>7} {:>7} {:>7} {:>3} {:>3}  {}\n",
                result.provider,
                ms(result.download_mbps),
                upload(result),
                ms(result.idle_ms),
                ms(result.download_ms),
                ms(result.upload_ms),
                result.grade_download.as_deref().unwrap_or("-"),
                result.grade_upload.as_deref().unwrap_or("-"),
                result.status
            );
        }
        for latency in &speed.latency {
            for (stage, stats) in [
                ("idle", &latency.idle),
                ("download", &latency.download),
                ("upload", &latency.upload),
            ] {
                output += &format!(
                    "  {:<12} {:<9} {}\n",
                    latency.target,
                    stage,
                    stats_line(stats)
                );
            }
        }
    }

    output += &format!("\nAnomalies (15 min): {}\n", snapshot.anomalies.len());
    if verbose {
        for anomaly in &snapshot.anomalies {
            output += &format!("  {} {}\n", anomaly.unix_time, anomaly.what);
        }
    }
    output
}
