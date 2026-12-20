use std::net::IpAddr;

use serde_json::Value;

use crate::probes::command;
use crate::probes::link::is_vpn;
use crate::state::{Counters, Link, Wifi};

#[derive(Debug, PartialEq)]
pub struct Route {
    pub gateway: Option<String>,
    pub device: String,
    pub linkdown: bool,
}

pub async fn read() -> Link {
    let routes = command("ip", &["-j", "route"])
        .await
        .map(|output| parse_ip_routes(&output))
        .unwrap_or_default();
    let routes6 = command("ip", &["-j", "-6", "route"])
        .await
        .map(|output| parse_ip_routes(&output))
        .unwrap_or_default();
    let addresses = command("ip", &["-j", "addr"])
        .await
        .map(|output| parse_ip_addr(&output))
        .unwrap_or_default();

    let interface = routes.first().map(|route| route.device.clone());
    let mut link = Link {
        gateway: routes.first().and_then(|route| route.gateway.clone()),
        gateway6: routes6.first().and_then(|route| route.gateway.clone()),
        route_warnings: route_warnings(&routes, &addresses),
        vpn_interfaces: addresses
            .iter()
            .filter(|address| address.up && is_vpn(&address.name))
            .map(|address| address.name.clone())
            .collect(),
        ..Default::default()
    };
    if let Some(interface) = &interface {
        for address in addresses
            .iter()
            .filter(|address| &address.name == interface)
        {
            link.ipv4.extend(address.ipv4.iter().cloned());
            link.ipv6.extend(address.ipv6.iter().cloned());
        }
        link.counters = counters(interface);
        link.speed_mbps = std::fs::read_to_string(format!("/sys/class/net/{interface}/speed"))
            .ok()
            .and_then(|speed| parse_speed(&speed));
        if std::path::Path::new(&format!("/sys/class/net/{interface}/wireless")).exists() {
            link.wifi = Some(wifi(interface).await);
            if let Some(output) = command("iw", &["dev", interface, "station", "dump"]).await {
                (link.counters.tx_retries, link.counters.tx_failed) = parse_station_dump(&output);
            }
        }
    }
    link.interface = interface;

    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    link.dns_servers = parse_resolv_conf(&resolv);
    if link.dns_servers.iter().any(|server| server == "127.0.0.53") {
        if let Some(output) = command("resolvectl", &["status"]).await {
            for server in parse_resolvectl(&output) {
                if !link.dns_servers.contains(&server) {
                    link.dns_servers.push(server);
                }
            }
        }
    }
    link
}

fn counters(interface: &str) -> Counters {
    let read = |name: &str| {
        std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/{name}"))
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or_default()
    };
    Counters {
        rx_errors: read("rx_errors"),
        tx_errors: read("tx_errors"),
        rx_dropped: read("rx_dropped"),
        tx_dropped: read("tx_dropped"),
        tx_packets: read("tx_packets"),
        ..Default::default()
    }
}

// Wi-Fi and a cable without carrier report -1 or fail the read
pub fn parse_speed(content: &str) -> Option<u32> {
    content.trim().parse().ok().filter(|speed| *speed > 0)
}

// Retries and failures to the access point
pub fn parse_station_dump(output: &str) -> (u64, u64) {
    let field = |name: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(name))
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or_default()
    };
    (field("tx retries:"), field("tx failed:"))
}

async fn wifi(interface: &str) -> Wifi {
    let mut wifi = match command("iw", &["dev", interface, "link"]).await {
        Some(output) => parse_iw_link(&output),
        None => command(
            "nmcli",
            &[
                "-t",
                "-f",
                "active,ssid,chan,rate,signal,freq",
                "dev",
                "wifi",
                "list",
                "--rescan",
                "no",
            ],
        )
        .await
        .and_then(|output| parse_nmcli_wifi(&output))
        .unwrap_or_default(),
    };
    if wifi.rssi_dbm.is_none() {
        let wireless = std::fs::read_to_string("/proc/net/wireless").unwrap_or_default();
        wifi.rssi_dbm = parse_proc_wireless(&wireless, interface);
    }
    wifi
}

pub fn parse_ip_routes(output: &str) -> Vec<Route> {
    let Ok(Value::Array(routes)) = serde_json::from_str::<Value>(output) else {
        return Vec::new();
    };
    routes
        .iter()
        .filter(|route| route["dst"] == "default")
        .map(|route| Route {
            gateway: route["gateway"].as_str().map(String::from),
            device: route["dev"].as_str().unwrap_or_default().to_string(),
            linkdown: route["flags"].as_array().is_some_and(|flags| {
                flags
                    .iter()
                    .any(|flag| flag == "linkdown" || flag == "dead")
            }),
        })
        .collect()
}

#[derive(Debug, Default, PartialEq)]
pub struct Interface {
    pub name: String,
    pub up: bool,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

pub fn parse_ip_addr(output: &str) -> Vec<Interface> {
    let Ok(Value::Array(interfaces)) = serde_json::from_str::<Value>(output) else {
        return Vec::new();
    };
    interfaces
        .iter()
        .map(|interface| {
            let mut result = Interface {
                name: interface["ifname"].as_str().unwrap_or_default().to_string(),
                up: interface["operstate"] == "UP"
                    || (interface["operstate"] == "UNKNOWN"
                        && interface["flags"]
                            .as_array()
                            .is_some_and(|flags| flags.iter().any(|flag| flag == "UP"))),
                ..Default::default()
            };
            for address in interface["addr_info"].as_array().into_iter().flatten() {
                let (Some(local), Some(prefix)) =
                    (address["local"].as_str(), address["prefixlen"].as_u64())
                else {
                    continue;
                };
                let text = format!("{local}/{prefix}");
                match address["family"].as_str() {
                    Some("inet") => result.ipv4.push(text),
                    Some("inet6") if address["scope"] == "global" => result.ipv6.push(text),
                    _ => {}
                }
            }
            result
        })
        .collect()
}

pub fn route_warnings(routes: &[Route], interfaces: &[Interface]) -> Vec<String> {
    let mut warnings = Vec::new();
    if routes.len() > 1 {
        let list: Vec<String> = routes
            .iter()
            .map(|route| {
                format!(
                    "{} via {}",
                    route.device,
                    route.gateway.as_deref().unwrap_or("direct")
                )
            })
            .collect();
        warnings.push(format!(
            "{} default routes: {}",
            routes.len(),
            list.join(", ")
        ));
    }
    for route in routes {
        let down = interfaces
            .iter()
            .any(|interface| interface.name == route.device && !interface.up);
        if route.linkdown || down {
            warnings.push(format!("default route via {} which is down", route.device));
        }
    }
    warnings
}

pub fn parse_resolv_conf(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .map(|server| server.trim().to_string())
        .filter(|server| server.parse::<IpAddr>().is_ok())
        .collect()
}

pub fn parse_resolvectl(output: &str) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    let mut in_servers = false;
    for line in output.lines() {
        let line = line.trim();
        let rest = match line.strip_prefix("DNS Servers:") {
            Some(rest) => {
                in_servers = true;
                rest
            }
            None => line,
        };
        let tokens: Vec<&str> = rest
            .split_whitespace()
            .map(|token| token.split('#').next().unwrap_or_default())
            .collect();
        if !in_servers || tokens.is_empty() || tokens[0].parse::<IpAddr>().is_err() {
            in_servers = false;
            continue;
        }
        for token in tokens {
            if token.parse::<IpAddr>().is_ok() && !servers.iter().any(|server| server == token) {
                servers.push(token.to_string());
            }
        }
    }
    servers
}

pub fn parse_iw_link(output: &str) -> Wifi {
    let mut wifi = Wifi::default();
    for line in output.lines().map(str::trim) {
        if let Some(ssid) = line.strip_prefix("SSID:") {
            wifi.ssid = Some(ssid.trim().to_string());
        } else if let Some(frequency) = line.strip_prefix("freq:") {
            let frequency = frequency.trim().parse::<f64>().unwrap_or_default() as u32;
            wifi.band = band(frequency);
            wifi.channel = channel(frequency);
        } else if let Some(signal) = line.strip_prefix("signal:") {
            wifi.rssi_dbm = signal
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        } else if let Some(rate) = line.strip_prefix("tx bitrate:") {
            wifi.rate_mbps = rate
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        }
    }
    wifi
}

pub fn parse_nmcli_wifi(output: &str) -> Option<Wifi> {
    let line = output.lines().find_map(|line| line.strip_prefix("yes:"))?;
    // SSID may hold escaped colons, the other four fields never do
    let mut fields = line.rsplitn(5, ':');
    let frequency = fields.next()?.trim_end_matches(" MHz").parse::<u32>().ok();
    let signal = fields.next()?.parse::<u8>().ok();
    let rate = fields
        .next()?
        .split_whitespace()
        .next()?
        .parse::<f64>()
        .ok();
    let channel = fields.next()?.parse::<u32>().ok();
    let ssid = fields.next()?.replace("\\:", ":");
    Some(Wifi {
        ssid: Some(ssid),
        band: frequency.and_then(band),
        channel,
        rate_mbps: rate,
        rssi_dbm: None,
        signal_pct: signal,
    })
}

pub fn parse_proc_wireless(content: &str, interface: &str) -> Option<i32> {
    let line = content
        .lines()
        .find(|line| line.trim_start().starts_with(&format!("{interface}:")))?;
    let level = line.split_whitespace().nth(3)?.trim_end_matches('.');
    level.parse::<f64>().ok().map(|level| level as i32)
}

fn band(frequency: u32) -> Option<String> {
    match frequency {
        2400..=2500 => Some("2.4 GHz".into()),
        5000..=5900 => Some("5 GHz".into()),
        5925..=7125 => Some("6 GHz".into()),
        _ => None,
    }
}

fn channel(frequency: u32) -> Option<u32> {
    match frequency {
        2484 => Some(14),
        2412..=2472 => Some((frequency - 2407) / 5),
        5000..=5900 => Some((frequency - 5000) / 5),
        5955..=7115 => Some((frequency - 5950) / 5),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP_ROUTE: &str = r#"[{"dst":"default","gateway":"192.168.10.1","dev":"wlan0","protocol":"dhcp","prefsrc":"192.168.10.250","metric":600,"flags":[]},{"dst":"172.17.0.0/16","dev":"docker0","protocol":"kernel","scope":"link","prefsrc":"172.17.0.1","flags":["linkdown"]},{"dst":"192.168.10.0/24","dev":"wlan0","protocol":"kernel","scope":"link","prefsrc":"192.168.10.250","metric":600,"flags":[]}]"#;

    const IP_ROUTE_TWO_DEFAULTS: &str = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"enp3s0","protocol":"dhcp","metric":100,"flags":["linkdown"]},{"dst":"default","gateway":"192.168.10.1","dev":"wlan0","protocol":"dhcp","metric":600,"flags":[]}]"#;

    const IP_ADDR: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo"},{"family":"inet6","local":"::1","prefixlen":128,"scope":"host"}]},{"ifindex":2,"ifname":"enp3s0","flags":["NO-CARRIER","BROADCAST","MULTICAST","UP"],"mtu":1500,"operstate":"DOWN","addr_info":[]},{"ifindex":3,"ifname":"wlan0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","addr_info":[{"family":"inet","local":"192.168.10.250","prefixlen":24,"broadcast":"192.168.10.255","scope":"global","dynamic":true,"label":"wlan0"},{"family":"inet6","local":"2001:db8:1::1a2b","prefixlen":64,"scope":"global","dynamic":true},{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]},{"ifindex":4,"ifname":"tailscale0","flags":["POINTOPOINT","MULTICAST","NOARP","UP","LOWER_UP"],"mtu":1280,"operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"100.101.102.103","prefixlen":32,"scope":"global","label":"tailscale0"},{"family":"inet6","local":"fd7a:115c:a1e0::1","prefixlen":128,"scope":"global"}]}]"#;

    const RESOLV_CONF: &str =
        "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).
# Do not edit.
nameserver 127.0.0.53
options edns0 trust-ad
search tailnet-example.ts.net lan
";

    const RESOLVECTL: &str = "Global
           Protocols: +LLMNR +mDNS +DNSOverTLS DNSSEC=no/unsupported
    resolv.conf mode: stub
  Current DNS Server: 1.1.1.1#cloudflare-dns.com
         DNS Servers: 1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com
                      9.9.9.9#dns.quad9.net
Fallback DNS Servers: 9.9.9.9#dns.quad9.net 2620:fe::9#dns.quad9.net
                      8.8.8.8#dns.google
          DNS Domain: ~.

Link 4 (tailscale0)
    Current Scopes: DNS
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 100.100.100.100
       DNS Servers: 100.100.100.100 fd7a:115c:a1e0::53
        DNS Domain: tailnet-example.ts.net ~0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa

Link 3 (wlan0)
    Current Scopes: DNS LLMNR/IPv4 LLMNR/IPv6 mDNS/IPv4 mDNS/IPv6
         Protocols: +DefaultRoute +LLMNR +mDNS +DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 192.168.10.1
       DNS Servers: 192.168.10.1
        DNS Domain: lan
";

    const IW_LINK: &str = "Connected to 02:00:00:11:22:33 (on wlan0)
	SSID: HomeWiFi
	freq: 5745.0
	RX: 123456 bytes (789 packets)
	TX: 23456 bytes (123 packets)
	signal: -61 dBm
	rx bitrate: 1200.9 MBit/s 80MHz HE-MCS 11 HE-NSS 2 HE-GI 0 HE-DCM 0
	tx bitrate: 1080.6 MBit/s 80MHz HE-MCS 10 HE-NSS 2 HE-GI 0 HE-DCM 0
";

    const NMCLI: &str = "no:HomeWiFi5G:11:1170 Mbit/s:90:2462 MHz
yes:Home\\:WiFi:149:1170 Mbit/s:61:5745 MHz
no:Neighbor-AP:1:195 Mbit/s:84:2412 MHz
";

    const PROC_WIRELESS: &str =
        "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
 wlan0: 0000   49.  -61.  -256        0      0      0      0     12        0
";

    #[test]
    fn ip_route() {
        assert_eq!(
            parse_ip_routes(IP_ROUTE),
            vec![Route {
                gateway: Some("192.168.10.1".into()),
                device: "wlan0".into(),
                linkdown: false,
            }]
        );
        assert!(parse_ip_routes("not json").is_empty());
    }

    #[test]
    fn ip_addr() {
        let interfaces = parse_ip_addr(IP_ADDR);
        assert_eq!(interfaces.len(), 4);
        let wlan = &interfaces[2];
        assert_eq!(wlan.name, "wlan0");
        assert!(wlan.up);
        assert_eq!(wlan.ipv4, vec!["192.168.10.250/24"]);
        assert_eq!(wlan.ipv6, vec!["2001:db8:1::1a2b/64"]);
        assert!(!interfaces[1].up);
        assert!(interfaces[3].up);
    }

    #[test]
    fn route_problems() {
        let interfaces = parse_ip_addr(IP_ADDR);
        assert!(route_warnings(&parse_ip_routes(IP_ROUTE), &interfaces).is_empty());
        assert_eq!(
            route_warnings(&parse_ip_routes(IP_ROUTE_TWO_DEFAULTS), &interfaces),
            vec![
                "2 default routes: enp3s0 via 192.168.1.1, wlan0 via 192.168.10.1",
                "default route via enp3s0 which is down",
            ]
        );
    }

    #[test]
    fn resolv_conf() {
        assert_eq!(parse_resolv_conf(RESOLV_CONF), vec!["127.0.0.53"]);
    }

    #[test]
    fn resolvectl() {
        assert_eq!(
            parse_resolvectl(RESOLVECTL),
            vec![
                "1.1.1.1",
                "1.0.0.1",
                "9.9.9.9",
                "100.100.100.100",
                "fd7a:115c:a1e0::53",
                "192.168.10.1"
            ]
        );
    }

    #[test]
    fn iw() {
        let wifi = parse_iw_link(IW_LINK);
        assert_eq!(wifi.ssid.as_deref(), Some("HomeWiFi"));
        assert_eq!(wifi.band.as_deref(), Some("5 GHz"));
        assert_eq!(wifi.channel, Some(149));
        assert_eq!(wifi.rssi_dbm, Some(-61));
        assert_eq!(wifi.rate_mbps, Some(1080.6));
    }

    #[test]
    fn station_dump() {
        let output = "Station 02:00:00:11:22:33 (on wlan0)
	inactive time:	12 ms
	rx packets:	182733
	tx packets:	91234
	tx retries:	4521
	tx failed:	17
	signal:  	-61 dBm
";
        assert_eq!(parse_station_dump(output), (4521, 17));
        assert_eq!(parse_station_dump(""), (0, 0));
        assert_eq!(parse_speed("1000\n"), Some(1000));
        assert_eq!(parse_speed("-1\n"), None);
    }

    #[test]
    fn nmcli() {
        let wifi = parse_nmcli_wifi(NMCLI).unwrap();
        assert_eq!(wifi.ssid.as_deref(), Some("Home:WiFi"));
        assert_eq!(wifi.channel, Some(149));
        assert_eq!(wifi.band.as_deref(), Some("5 GHz"));
        assert_eq!(wifi.rate_mbps, Some(1170.0));
        assert_eq!(wifi.signal_pct, Some(61));
        assert!(parse_nmcli_wifi("no:Other:1:54 Mbit/s:20:2412 MHz").is_none());
    }

    #[test]
    fn proc_wireless() {
        assert_eq!(parse_proc_wireless(PROC_WIRELESS, "wlan0"), Some(-61));
        assert_eq!(parse_proc_wireless(PROC_WIRELESS, "wlan1"), None);
    }

    #[test]
    fn channels() {
        assert_eq!(channel(2412), Some(1));
        assert_eq!(channel(2484), Some(14));
        assert_eq!(channel(5180), Some(36));
        assert_eq!(channel(5955), Some(1));
        assert_eq!(band(5955).as_deref(), Some("6 GHz"));
    }
}
