use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

use super::command;
use crate::os::{Host, Os};
use crate::state::{self, Link, Tailscale};

const REFRESH: Duration = Duration::from_secs(3);
const VPN_PREFIXES: [&str; 8] = [
    "tun",
    "tap",
    "wg",
    "ppp",
    "utun",
    "tailscale",
    "nordlynx",
    "mullvad",
];
const PROXY_VARIABLES: [&str; 3] = ["http_proxy", "https_proxy", "all_proxy"];

async fn tailscale() -> Option<Tailscale> {
    parse_tailscale(&command("tailscale", &["status", "--json"]).await?)
}

// Only what identifies the network, signal strength or a rotating privacy
// address would report a change on every refresh
#[derive(Clone, Debug, PartialEq)]
pub struct Fingerprint {
    interface: Option<String>,
    gateway: Option<String>,
    gateway6: Option<String>,
    ipv4: Vec<String>,
    has_global_v6: bool,
    ssid: Option<String>,
    dns_servers: Vec<String>,
}

pub fn fingerprint(link: &Link) -> Fingerprint {
    let mut ipv4 = link.ipv4.clone();
    ipv4.sort();
    Fingerprint {
        interface: link.interface.clone(),
        gateway: link.gateway.clone(),
        gateway6: link.gateway6.clone(),
        ipv4,
        has_global_v6: link.ipv6.iter().any(|address| is_global_v6(address)),
        ssid: link.wifi.as_ref().and_then(|wifi| wifi.ssid.clone()),
        dns_servers: link.dns_servers.clone(),
    }
}

pub fn describe(link: &Link) -> String {
    if !link.online() {
        return "offline".into();
    }
    format!(
        "{} {} {}",
        link.interface.as_deref().unwrap_or("-"),
        link.wifi
            .as_ref()
            .and_then(|wifi| wifi.ssid.as_deref())
            .unwrap_or("wired"),
        link.gateway
            .as_deref()
            .or(link.gateway6.as_deref())
            .unwrap_or("-")
    )
}

// True when the network changed, the caller traces the new path
pub async fn refresh() -> bool {
    let mut link = Host::link().await;
    link.tailscale = tailscale().await;
    link.proxies = proxies(std::env::vars());
    state::with(|state| state.set_link(link))
}

pub async fn run() {
    loop {
        tokio::time::sleep(REFRESH).await;
        if !state::paused() && refresh().await {
            tokio::spawn(super::hops::discover());
        }
    }
}

pub fn is_vpn(interface: &str) -> bool {
    // Windows names them "Tailscale" or "WireGuard Tunnel"
    let interface = interface.to_ascii_lowercase();
    VPN_PREFIXES
        .iter()
        .any(|prefix| interface.starts_with(prefix))
}

// Only the address, a proxy URL can carry a password
pub fn proxies(variables: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut proxies: Vec<String> = variables
        .filter(|(name, value)| {
            !value.is_empty() && PROXY_VARIABLES.contains(&name.to_ascii_lowercase().as_str())
        })
        .map(|(name, value)| {
            let address = value.split("://").last().unwrap_or_default();
            let address = address.rsplit('@').next().unwrap_or_default();
            format!("{name} {}", address.trim_end_matches('/'))
        })
        .collect();
    proxies.sort();
    proxies
}

pub fn is_global_v6(address: &str) -> bool {
    let address = address.split('/').next().unwrap_or_default();
    match address.parse::<IpAddr>() {
        // fc00::/7 is unique local, it never reaches the internet
        Ok(IpAddr::V6(ip)) => {
            let first = ip.segments()[0];
            (first & 0xe000) == 0x2000
        }
        _ => false,
    }
}

pub fn parse_tailscale(output: &str) -> Option<Tailscale> {
    let status: Value = serde_json::from_str(output).ok()?;
    Some(Tailscale {
        state: status["BackendState"].as_str()?.to_string(),
        ips: status["Self"]["TailscaleIPs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|ip| ip.as_str().map(String::from))
            .collect(),
        magic_dns_suffix: status["CurrentTailnet"]["MagicDNSSuffix"]
            .as_str()
            .filter(|_| status["CurrentTailnet"]["MagicDNSEnabled"] == true)
            .map(String::from),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Wifi;

    const TAILSCALE: &str = r#"{
  "Version": "1.102.3",
  "TUN": true,
  "BackendState": "Running",
  "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"],
  "Self": {
    "HostName": "laptop",
    "DNSName": "laptop.tailnet-example.ts.net.",
    "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"]
  },
  "MagicDNSSuffix": "tailnet-example.ts.net",
  "CurrentTailnet": {
    "Name": "example@example.com",
    "MagicDNSSuffix": "tailnet-example.ts.net",
    "MagicDNSEnabled": true
  }
}"#;

    #[test]
    fn proxy_variables() {
        let variables = [
            ("PATH", "/usr/bin"),
            ("HTTPS_PROXY", "http://user:secret@proxy.example:3128/"),
            ("all_proxy", "socks5://10.0.0.1:1080"),
            ("http_proxy", ""),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()));
        assert_eq!(
            proxies(variables.into_iter()),
            ["HTTPS_PROXY proxy.example:3128", "all_proxy 10.0.0.1:1080"]
        );
    }

    #[test]
    fn vpn_names() {
        assert!(is_vpn("nordlynx"));
        assert!(is_vpn("Mullvad"));
        assert!(!is_vpn("enp8s0"));
    }

    #[test]
    fn global_v6() {
        assert!(is_global_v6("2001:db8:1::1a2b/64"));
        assert!(!is_global_v6("fd7a:115c:a1e0::1"));
        assert!(!is_global_v6("fe80::1"));
        assert!(!is_global_v6("192.168.1.1"));
    }

    #[test]
    fn tailscale_status() {
        let tailscale = parse_tailscale(TAILSCALE).unwrap();
        assert_eq!(tailscale.state, "Running");
        assert_eq!(tailscale.ips, vec!["100.101.102.103", "fd7a:115c:a1e0::1"]);
        assert_eq!(
            tailscale.magic_dns_suffix.as_deref(),
            Some("tailnet-example.ts.net")
        );
        let stopped = r#"{"BackendState": "Stopped", "Self": null, "CurrentTailnet": null}"#;
        let tailscale = parse_tailscale(stopped).unwrap();
        assert_eq!(tailscale.state, "Stopped");
        assert!(tailscale.ips.is_empty());
        assert!(tailscale.magic_dns_suffix.is_none());
        assert!(parse_tailscale("").is_none());
    }

    fn home() -> Link {
        Link {
            interface: Some("wlan0".into()),
            ipv4: vec!["192.168.10.250".into(), "10.0.0.2".into()],
            ipv6: vec!["2001:db8:1::1a2b".into(), "fe80::1".into()],
            gateway: Some("192.168.10.1".into()),
            gateway6: Some("fe80::1".into()),
            dns_servers: vec!["127.0.0.53".into(), "192.168.10.1".into()],
            wifi: Some(Wifi {
                ssid: Some("HomeWiFi".into()),
                rssi_dbm: Some(-50),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn fingerprint_changes() {
        assert_eq!(fingerprint(&home()), fingerprint(&home()));
        let changes: [fn(&mut Link); 6] = [
            |link| link.interface = Some("enp8s0".into()),
            |link| link.gateway = Some("192.168.100.1".into()),
            |link| link.gateway6 = None,
            |link| link.ipv4[0] = "192.168.10.251".into(),
            |link| link.wifi.as_mut().unwrap().ssid = Some("HomeWiFi5G".into()),
            |link| link.dns_servers = vec!["127.0.0.53".into()],
        ];
        for change in changes {
            let mut link = home();
            change(&mut link);
            assert_ne!(fingerprint(&home()), fingerprint(&link));
        }
    }

    #[test]
    fn fingerprint_ignores_noise() {
        let mut link = home();
        let wifi = link.wifi.as_mut().unwrap();
        wifi.rssi_dbm = Some(-72);
        wifi.signal_pct = Some(40);
        link.ipv4.reverse();
        // A new privacy address, still a global one
        link.ipv6[0] = "2001:db8:1::beef".into();
        assert_eq!(fingerprint(&home()), fingerprint(&link));
    }

    #[test]
    fn fingerprint_global_v6() {
        let mut link = home();
        link.ipv6.retain(|address| !is_global_v6(address));
        assert_ne!(fingerprint(&home()), fingerprint(&link));
        link.ipv6.push("2001:db8:1::2".into());
        assert_eq!(fingerprint(&home()), fingerprint(&link));
    }

    #[test]
    fn describe_link() {
        assert_eq!(describe(&home()), "wlan0 HomeWiFi 192.168.10.1");
        let wired = Link {
            interface: Some("enp8s0".into()),
            gateway: Some("192.168.100.1".into()),
            ..Default::default()
        };
        assert_eq!(describe(&wired), "enp8s0 wired 192.168.100.1");
        assert_eq!(describe(&Link::default()), "offline");
    }
}
