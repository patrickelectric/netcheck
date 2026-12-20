use crate::probes::command;
use crate::probes::link::{is_global_v6, is_vpn};
use crate::state::{Counters, Link, Wifi};

pub async fn read() -> Link {
    let mut link = Link::default();
    if let Some(output) = command("route", &["-n", "get", "default"]).await {
        let (gateway, interface) = parse_route_get(&output);
        link.gateway = gateway;
        link.interface = interface;
    }
    if let Some(output) = command("route", &["-n", "get", "-inet6", "default"]).await {
        link.gateway6 = parse_route_get(&output).0;
    }
    if let Some(output) = command("netstat", &["-rn", "-f", "inet"]).await {
        let defaults = parse_netstat_defaults(&output);
        if defaults.len() > 1 {
            link.route_warnings.push(format!(
                "{} default routes: {}",
                defaults.len(),
                defaults.join(", ")
            ));
        }
    }
    if let Some(interface) = link.interface.clone() {
        if let Some(output) = command("ifconfig", &[&interface]).await {
            let (ipv4, ipv6) = parse_ifconfig(&output);
            link.ipv4 = ipv4;
            link.ipv6 = ipv6;
        }
        if let Some(output) = command("system_profiler", &["SPAirPortDataType"]).await {
            let mut wifi = parse_system_profiler(&output);
            if let Some(summary) = command("ipconfig", &["getsummary", &interface]).await {
                wifi.ssid = parse_ipconfig_ssid(&summary).or(wifi.ssid);
            }
            if wifi.channel.is_some() {
                link.wifi = Some(wifi);
            }
        }
        if let Some(output) = command("netstat", &["-I", &interface]).await {
            link.counters = parse_netstat_interface(&output);
        }
        if is_vpn(&interface) {
            link.vpn_interfaces.push(interface);
        }
    }
    link.dns_servers = command("scutil", &["--dns"])
        .await
        .map(|output| parse_scutil_dns(&output))
        .unwrap_or_default();
    link
}

pub fn parse_route_get(output: &str) -> (Option<String>, Option<String>) {
    let field = |name: &str| {
        output.lines().find_map(|line| {
            line.trim()
                .strip_prefix(name)
                .map(|value| value.trim().to_string())
        })
    };
    (field("gateway:"), field("interface:"))
}

pub fn parse_netstat_defaults(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|line| line.starts_with("default"))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            Some(format!("{} via {}", fields.get(3)?, fields.get(1)?))
        })
        .collect()
}

// Only the <Link#> row counts errors, the address rows show "-"
pub fn parse_netstat_interface(output: &str) -> Counters {
    let mut lines = output.lines();
    let header: Vec<&str> = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    let Some(row) = lines.find(|line| line.contains("<Link#")) else {
        return Counters::default();
    };
    let row: Vec<&str> = row.split_whitespace().collect();
    // Numbers are aligned from the right, a missing address shifts the left
    let column = |name: &str| {
        let from_end = header.len() - header.iter().position(|field| *field == name)?;
        row.get(row.len().checked_sub(from_end)?)?.parse().ok()
    };
    Counters {
        rx_errors: column("Ierrs").unwrap_or_default(),
        tx_errors: column("Oerrs").unwrap_or_default(),
        tx_packets: column("Opkts").unwrap_or_default(),
        ..Default::default()
    }
}

pub fn parse_ifconfig(output: &str) -> (Vec<String>, Vec<String>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for line in output.lines().map(str::trim) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["inet", address, ..] => ipv4.push(address.to_string()),
            ["inet6", address, ..] if is_global_v6(address) => ipv6.push(address.to_string()),
            _ => {}
        }
    }
    (ipv4, ipv6)
}

pub fn parse_scutil_dns(output: &str) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    // Only the main configuration, scoped resolvers repeat the same servers per interface
    let main = output
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or_default();
    for line in main.lines().map(str::trim) {
        if !line.starts_with("nameserver[") {
            continue;
        }
        if let Some((_, server)) = line.split_once(':') {
            let server = server.trim().to_string();
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    servers
}

pub fn parse_system_profiler(output: &str) -> Wifi {
    let mut wifi = Wifi::default();
    let Some((_, current)) = output.split_once("Current Network Information:") else {
        return wifi;
    };
    let mut lines = current
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    wifi.ssid = lines
        .next()
        .map(|line| line.trim_end_matches(':').to_string());
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Channel" => {
                wifi.channel = value
                    .split_whitespace()
                    .next()
                    .and_then(|channel| channel.parse().ok());
                wifi.band = ["2GHz", "5GHz", "6GHz"]
                    .iter()
                    .find(|band| value.contains(*band))
                    .map(|band| band.replace("2GHz", "2.4GHz").replace("GHz", " GHz"));
            }
            "Signal / Noise" => {
                wifi.rssi_dbm = value
                    .split_whitespace()
                    .next()
                    .and_then(|rssi| rssi.parse().ok());
            }
            "Transmit Rate" => wifi.rate_mbps = value.parse().ok(),
            // Next block is the list of other networks
            "Other Local Wi-Fi Networks" => break,
            _ => {}
        }
    }
    wifi
}

pub fn parse_ipconfig_ssid(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once(" : ")?;
        (key.trim() == "SSID").then(|| value.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE_GET: &str = "   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
";

    const NETSTAT: &str = "Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            10.0.0.1           UGScIg                en7
127                127.0.0.1          UCS                   lo0
192.168.1          link#11            UCS                   en0      !
";

    const IFCONFIG: &str = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
	ether 3c:22:fb:00:11:22
	inet6 fe80::1c8a:2b1f:9d0e:a1b2%en0 prefixlen 64 secured scopeid 0xb
	inet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 2001:db8:1:0:10c4:5f2a:1b3c:4d5e prefixlen 64 autoconf secured
	inet6 fd00::1234 prefixlen 64 autoconf secured
	nd6 options=201<PERFORMNUD,DAD>
	media: autoselect
	status: active
";

    const SCUTIL_DNS: &str = "DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : 2001:db8::1
  if_index : 11 (en0)
  flags    : Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : 10.0.0.53
  if_index : 11 (en0)
";

    const SYSTEM_PROFILER: &str = "Wi-Fi:

      Software Versions:
          CoreWLAN: 16.0 (1657)
      Interfaces:
        en0:
          Card Type: Wi-Fi  (0x14E4, 0x4387)
          Status: Connected
          Current Network Information:
            HomeNet:
              PHY Mode: 802.11ax
              Channel: 149 (5GHz, 80MHz)
              Country Code: BR
              Network Type: Infrastructure
              Security: WPA2 Personal
              Signal / Noise: -58 dBm / -94 dBm
              Transmit Rate: 864
              MCS Index: 10
          Other Local Wi-Fi Networks:
            Neighbor:
              Channel: 6 (2GHz, 20MHz)
              Signal / Noise: -80 dBm / -94 dBm
";

    const IPCONFIG_SUMMARY: &str = "<dictionary> {
  BSSID : 02:00:00:11:22:33
  IPv4 : <array> {
    0 : <dictionary> {
      Addresses : <array> {
        0 : 192.168.1.23
      }
    }
  }
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  SSID : HomeNet
  Security : WPA2_PSK
}
";

    #[test]
    fn macos_route_get() {
        assert_eq!(
            parse_route_get(ROUTE_GET),
            (Some("192.168.1.1".into()), Some("en0".into()))
        );
        assert_eq!(
            parse_route_get("route: writing to routing socket: not in table"),
            (None, None)
        );
    }

    #[test]
    fn macos_netstat() {
        assert_eq!(
            parse_netstat_defaults(NETSTAT),
            vec!["en0 via 192.168.1.1", "en7 via 10.0.0.1"]
        );
    }

    #[test]
    fn macos_netstat_interface() {
        let output =
            "Name       Mtu   Network       Address            Ipkts Ierrs    Opkts Oerrs  Coll
en0        1500  <Link#11>   a4:83:e7:12:34:56  4818123    12  2961234     3     0
en0        1500  192.168.1     192.168.1.23     4818123     -  2961234     -     -
";
        let counters = parse_netstat_interface(output);
        assert_eq!(counters.rx_errors, 12);
        assert_eq!(counters.tx_errors, 3);
        assert_eq!(counters.tx_packets, 2961234);
        let utun =
            "Name       Mtu   Network       Address            Ipkts Ierrs    Opkts Oerrs  Coll
utun4      1380  <Link#24>                        1200     1     900     0     0
";
        assert_eq!(parse_netstat_interface(utun).rx_errors, 1);
        assert_eq!(parse_netstat_interface(""), Counters::default());
    }

    #[test]
    fn macos_ifconfig() {
        let (ipv4, ipv6) = parse_ifconfig(IFCONFIG);
        assert_eq!(ipv4, vec!["192.168.1.23"]);
        assert_eq!(ipv6, vec!["2001:db8:1:0:10c4:5f2a:1b3c:4d5e"]);
    }

    #[test]
    fn macos_scutil() {
        assert_eq!(
            parse_scutil_dns(SCUTIL_DNS),
            vec!["192.168.1.1", "2001:db8::1"]
        );
    }

    #[test]
    fn macos_wifi() {
        let wifi = parse_system_profiler(SYSTEM_PROFILER);
        assert_eq!(wifi.ssid.as_deref(), Some("HomeNet"));
        assert_eq!(wifi.channel, Some(149));
        assert_eq!(wifi.band.as_deref(), Some("5 GHz"));
        assert_eq!(wifi.rssi_dbm, Some(-58));
        assert_eq!(wifi.rate_mbps, Some(864.0));
        assert_eq!(
            parse_ipconfig_ssid(IPCONFIG_SUMMARY).as_deref(),
            Some("HomeNet")
        );
        assert!(parse_system_profiler("Wi-Fi:\n  Status: Off\n")
            .channel
            .is_none());
    }
}
