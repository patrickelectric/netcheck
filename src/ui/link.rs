use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, List, Paragraph, Wrap};
use ratatui::Frame;

use super::unix_now;
use crate::report::{counters, list, ms, portal, tls_errors};
use crate::state::Snapshot;

pub fn draw(frame: &mut Frame, area: Rect, snapshot: &Snapshot) {
    let [info, anomalies] =
        Layout::vertical([Constraint::Length(18), Constraint::Min(4)]).areas(area);
    let link = &snapshot.link;
    let extra = &snapshot.extra;

    let mut lines = vec![
        Line::raw(format!(
            "interface {}  gateway {}  gateway6 {}",
            link.interface.as_deref().unwrap_or("-"),
            link.gateway.as_deref().unwrap_or("-"),
            link.gateway6.as_deref().unwrap_or("-")
        )),
        Line::raw(format!("ipv4 {}", list(&link.ipv4))),
        Line::raw(format!("ipv6 {}", list(&link.ipv6))),
        Line::raw(format!("dns  {}", list(&link.dns_servers))),
    ];
    lines.push(match &link.wifi {
        Some(wifi) => Line::raw(format!(
            "wifi {} {} channel {}  rate {} Mbit/s  rssi {} dBm  signal {}%",
            wifi.ssid.as_deref().unwrap_or("-"),
            wifi.band.as_deref().unwrap_or("-"),
            wifi.channel
                .map_or("-".into(), |channel| channel.to_string()),
            ms(wifi.rate_mbps),
            wifi.rssi_dbm.map_or("-".into(), |rssi| rssi.to_string()),
            wifi.signal_pct
                .map_or("-".into(), |signal| signal.to_string())
        )),
        None => Line::raw("wifi -"),
    });
    lines.push(Line::raw(counters(link)));
    lines.push(match &link.tailscale {
        Some(tailscale) => Line::raw(format!(
            "tailscale {} {}  MagicDNS {}",
            tailscale.state,
            list(&tailscale.ips),
            tailscale.magic_dns_suffix.as_deref().unwrap_or("off")
        )),
        None => Line::raw("tailscale -"),
    });
    lines.push(Line::raw(format!(
        "vpn  {}  proxy {}",
        list(&link.vpn_interfaces),
        list(&link.proxies)
    )));
    lines.push(if link.route_warnings.is_empty() {
        Line::styled("routes ok", Style::default().fg(Color::Green))
    } else {
        Line::styled(
            format!("routes {}", list(&link.route_warnings)),
            Style::default().fg(Color::Yellow),
        )
    });
    lines.push(Line::raw(format!(
        "global ipv6 {}  resolve A {} ms  AAAA {} ms",
        extra.has_global_v6,
        ms(extra.a_ms),
        ms(extra.aaaa_ms)
    )));
    lines.push(Line::raw(format!(
        "connect v4 {} ms  v6 {} ms  happy eyeballs delay {} ms",
        ms(extra.v4_connect_ms),
        ms(extra.v6_connect_ms),
        ms(extra.happy_eyeballs_delay_ms)
    )));
    lines.push(Line::raw(format!(
        "path MTU to 1.1.1.1 {}  to 2606:4700:4700::1111 {}",
        extra.pmtu.map_or("-".into(), |pmtu| pmtu.to_string()),
        extra.pmtu_v6.map_or("-".into(), |pmtu| pmtu.to_string())
    )));
    lines.push(Line::raw(format!(
        "captive portal {}  dns hijack {}  clock skew {} s",
        portal(extra),
        extra.dns_hijack.as_deref().unwrap_or("none"),
        extra
            .clock_skew_secs
            .map_or("-".into(), |skew| skew.to_string())
    )));
    lines.push(Line::raw(format!(
        "nat {}  public ip {}  quic {} ms",
        extra.nat.as_deref().unwrap_or("-"),
        extra.public_ip.as_deref().unwrap_or("-"),
        ms(extra.quic_ms)
    )));
    lines.push(Line::raw(format!("tls errors {}", tls_errors(snapshot))));
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(Block::bordered().title(" Link & Extras ")),
        info,
    );

    let now = unix_now();
    let items = snapshot.anomalies.iter().rev().map(|anomaly| {
        format!(
            "{:>5} s ago  {}",
            now.saturating_sub(anomaly.unix_time),
            anomaly.what
        )
    });
    frame.render_widget(
        List::new(items)
            .style(Style::default().fg(Color::Yellow))
            .block(Block::bordered().title(" Anomalies, last 15 min ")),
        anomalies,
    );
}
