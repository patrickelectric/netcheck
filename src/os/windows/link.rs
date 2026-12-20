use serde_json::Value;

use crate::probes::command;
use crate::probes::link::is_vpn;
use crate::state::{Counters, Link, Wifi};

// Default routes best first, then the addresses and resolvers of the best one, as JSON
const POWERSHELL_LINK: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$routes = @(Get-NetRoute -PolicyStore ActiveStore -DestinationPrefix '0.0.0.0/0','::/0' |
    Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
    ForEach-Object { @{ interface = $_.InterfaceAlias; family = [string]$_.AddressFamily; gateway = $_.NextHop } })
$best = @($routes | Where-Object { $_.family -eq 'IPv4' }) + $routes | Select-Object -First 1
$addresses = @(); $dns = @(); $stats = $null; $speed = $null
if ($best) {
    $addresses = @(Get-NetIPAddress -InterfaceAlias $best.interface | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    $dns = @(Get-DnsClientServerAddress -InterfaceAlias $best.interface | ForEach-Object { $_.ServerAddresses })
    $stats = Get-NetAdapterStatistics -Name $best.interface |
        Select-Object ReceivedPacketErrors, OutboundPacketErrors, ReceivedDiscardedPackets, OutboundDiscardedPackets, SentUnicastPackets
    $speed = (Get-NetAdapter -Name $best.interface).ReceiveLinkSpeed
}
ConvertTo-Json -Compress -Depth 3 @{ interface = $best.interface; routes = $routes; addresses = $addresses; dns = $dns; stats = $stats; speed = $speed }
"#;

pub async fn read() -> Link {
    let mut link = command(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", POWERSHELL_LINK],
    )
    .await
    .map(|output| parse_powershell_link(&output))
    .unwrap_or_default();
    if let Some(interface) = link.interface.clone() {
        if let Some(output) = command("netsh", &["wlan", "show", "interfaces"]).await {
            link.wifi = parse_netsh_wlan(&output, &interface);
        }
    }
    link
}

pub fn parse_powershell_link(output: &str) -> Link {
    let Ok(json) = serde_json::from_str::<Value>(output) else {
        return Link::default();
    };
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|value| value.as_str().map(String::from))
            .collect()
    };
    // An on-link default route, as some VPNs add, has no gateway to probe
    let routes: Vec<(&str, &str, Option<String>)> = json["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|route| {
            let gateway = route["gateway"].as_str()?;
            Some((
                route["interface"].as_str()?,
                route["family"].as_str()?,
                (!matches!(gateway, "0.0.0.0" | "::")).then(|| gateway.to_string()),
            ))
        })
        .collect();
    let gateway = |family: &str| {
        routes
            .iter()
            .find(|(_, route_family, _)| *route_family == family)
            .and_then(|(.., gateway)| gateway.clone())
    };
    let ipv4_routes: Vec<String> = routes
        .iter()
        .filter(|(_, family, _)| *family == "IPv4")
        .map(|(interface, _, gateway)| {
            format!("{interface} via {}", gateway.as_deref().unwrap_or("link"))
        })
        .collect();
    let interface = json["interface"].as_str().map(String::from);
    let stat = |name: &str| json["stats"][name].as_u64().unwrap_or_default();
    let (ipv4, ipv6) = strings(&json["addresses"])
        .into_iter()
        .partition(|address| !address.contains(':'));
    Link {
        gateway: gateway("IPv4"),
        gateway6: gateway("IPv6"),
        route_warnings: if ipv4_routes.len() > 1 {
            vec![format!(
                "{} default routes: {}",
                ipv4_routes.len(),
                ipv4_routes.join(", ")
            )]
        } else {
            Vec::new()
        },
        vpn_interfaces: interface
            .iter()
            .filter(|name| is_vpn(name))
            .cloned()
            .collect(),
        interface,
        ipv4,
        ipv6,
        dns_servers: strings(&json["dns"]),
        // Bits per second
        speed_mbps: json["speed"]
            .as_u64()
            .map(|speed| (speed / 1_000_000) as u32)
            .filter(|speed| *speed > 0),
        counters: Counters {
            rx_errors: stat("ReceivedPacketErrors"),
            tx_errors: stat("OutboundPacketErrors"),
            rx_dropped: stat("ReceivedDiscardedPackets"),
            tx_dropped: stat("OutboundDiscardedPackets"),
            tx_packets: stat("SentUnicastPackets"),
            ..Default::default()
        },
        ..Default::default()
    }
}

// Field names are in English only, a translated Windows reports no Wi-Fi details
pub fn parse_netsh_wlan(output: &str, interface: &str) -> Option<Wifi> {
    let mut wifi = Wifi::default();
    let mut current = false;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(" : ") else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Name" => current = value == interface,
            _ if !current => {}
            "SSID" => wifi.ssid = Some(value.to_string()),
            "Band" => wifi.band = Some(value.to_string()),
            "Channel" => wifi.channel = value.parse().ok(),
            "Receive rate (Mbps)" => wifi.rate_mbps = value.parse().ok(),
            "Rssi" => wifi.rssi_dbm = value.parse().ok(),
            "Signal" => wifi.signal_pct = value.trim_end_matches('%').parse().ok(),
            _ => {}
        }
    }
    wifi.channel.is_some().then_some(wifi)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POWERSHELL_LINK: &str = r#"{"interface":"Wi-Fi","routes":[{"interface":"Wi-Fi","family":"IPv4","gateway":"192.168.1.1"},{"interface":"Ethernet","family":"IPv4","gateway":"10.0.0.1"},{"interface":"Wi-Fi","family":"IPv6","gateway":"fe80::1"}],"addresses":["fe80::1a2b%12/64","2001:db8::1a2b/64","192.168.1.23/24"],"dns":["192.168.1.1","2001:db8::53"],"stats":{"ReceivedPacketErrors":4,"OutboundPacketErrors":1,"ReceivedDiscardedPackets":120,"OutboundDiscardedPackets":0,"SentUnicastPackets":81234},"speed":866700000}"#;

    const NETSH_WLAN: &str = "
There are 2 interfaces on the system:

    Name                   : Wi-Fi 2
    State                  : disconnected

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : HomeNet
    BSSID                  : 02:00:00:11:22:33
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Band                   : 5 GHz
    Channel                : 44
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 1201
    Signal                 : 92%
    Rssi                   : -48
    Profile                : HomeNet
";

    #[test]
    fn powershell_link() {
        let link = parse_powershell_link(POWERSHELL_LINK);
        assert_eq!(link.interface.as_deref(), Some("Wi-Fi"));
        assert_eq!(link.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(link.gateway6.as_deref(), Some("fe80::1"));
        assert_eq!(link.ipv4, vec!["192.168.1.23/24"]);
        assert_eq!(link.ipv6, vec!["fe80::1a2b%12/64", "2001:db8::1a2b/64"]);
        assert_eq!(link.dns_servers, vec!["192.168.1.1", "2001:db8::53"]);
        assert_eq!(
            link.route_warnings,
            vec!["2 default routes: Wi-Fi via 192.168.1.1, Ethernet via 10.0.0.1"]
        );
        assert_eq!(link.speed_mbps, Some(866));
        assert_eq!(link.counters.rx_errors, 4);
        assert_eq!(link.counters.tx_errors, 1);
        assert_eq!(link.counters.rx_dropped, 120);
        assert_eq!(link.counters.tx_packets, 81234);
        assert!(parse_powershell_link("").gateway.is_none());
        let offline = parse_powershell_link(r#"{"routes":[],"addresses":[],"dns":[]}"#);
        assert!(!offline.online());
    }

    #[test]
    fn netsh_wlan() {
        let wifi = parse_netsh_wlan(NETSH_WLAN, "Wi-Fi").unwrap();
        assert_eq!(wifi.ssid.as_deref(), Some("HomeNet"));
        assert_eq!(wifi.band.as_deref(), Some("5 GHz"));
        assert_eq!(wifi.channel, Some(44));
        assert_eq!(wifi.rate_mbps, Some(1201.0));
        assert_eq!(wifi.rssi_dbm, Some(-48));
        assert_eq!(wifi.signal_pct, Some(92));
        assert!(parse_netsh_wlan(NETSH_WLAN, "Wi-Fi 2").is_none());
        assert!(parse_netsh_wlan(NETSH_WLAN, "Ethernet").is_none());
    }
}
