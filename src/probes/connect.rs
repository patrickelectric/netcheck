use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio_rustls::rustls::{
    self, pki_types::ServerName, CertificateError, ClientConfig, RootCertStore,
};
use tokio_rustls::TlsConnector;

use super::{elapsed_ms, link};
use crate::state::{self, Group};

const ENDPOINTS: [&str; 3] = ["speed.cloudflare.com", "www.google.com", "github.com"];
pub const STALL_MS: f64 = 1000.0;
const TIMEOUT: Duration = Duration::from_secs(5);
const INTERVAL: Duration = Duration::from_secs(10);

pub fn tls() -> TlsConnector {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // Same provider reqwest 0.12 builds with, avoids pulling aws-lc in as well
        #[allow(deprecated)]
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    });
    TlsConnector::from(config.clone())
}

// webpki-roots only has the public CAs, a proxy or antivirus re-signing TLS
// with its own CA shows up as an untrusted certificate
pub fn tls_error(error: &std::io::Error) -> Option<&'static str> {
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => Some("certificate expired or not yet valid"),
        rustls::Error::InvalidCertificate(_) => Some("untrusted certificate"),
        _ => None,
    }
}

// IPv6 rows end in 6, a TLS stall there with TCP fine is a PMTU blackhole
fn kinds(v6: bool) -> [&'static str; 3] {
    if v6 {
        ["tcp6", "tls6", "ttfb6"]
    } else {
        ["tcp", "tls", "ttfb"]
    }
}

async fn probe(host: &'static str, v6: bool) {
    let label = format!("{host}:443");
    let [tcp_kind, tls_kind, ttfb_kind] = kinds(v6);
    let family = if v6 { " over IPv6" } else { "" };
    let address = tokio::net::lookup_host((host, 443))
        .await
        .ok()
        .and_then(|mut addresses| addresses.find(|address| address.is_ipv6() == v6));
    let Some(address) = address else {
        state::anomaly(format!("failed to resolve {host}{family}"));
        for kind in [tcp_kind, tls_kind, ttfb_kind] {
            state::record(Group::Connect, host, &label, kind, None);
        }
        return;
    };
    let start = Instant::now();
    let stream = tokio::time::timeout(TIMEOUT, TcpStream::connect(address))
        .await
        .ok()
        .and_then(Result::ok);
    let tcp_ms = stream.as_ref().map(|_| elapsed_ms(start));
    state::record(Group::Connect, host, &label, tcp_kind, tcp_ms);
    match tcp_ms {
        Some(ms) if ms > STALL_MS => {
            state::anomaly(format!("TCP connect stall to {host}{family}: {ms:.0} ms"))
        }
        None => state::anomaly(format!("TCP connect to {host}{family} failed")),
        _ => {}
    }

    let tls_ms = match (stream, ServerName::try_from(host)) {
        (Some(stream), Ok(name)) => {
            let start = Instant::now();
            let result = tokio::time::timeout(TIMEOUT, tls().connect(name, stream)).await;
            let error = result
                .as_ref()
                .ok()
                .and_then(|result| result.as_ref().err())
                .and_then(tls_error);
            let key = format!("{host}{family}");
            state::with(|state| match error {
                Some(error) => state.tls_errors.insert(key, error),
                None => state.tls_errors.remove(&key),
            });
            result.ok().and_then(Result::ok).map(|_| elapsed_ms(start))
        }
        _ => None,
    };
    state::record(Group::Connect, host, &label, tls_kind, tls_ms);

    // Fresh client every time so nothing is reused from a previous round,
    // bound to the family under test
    let local: IpAddr = if v6 {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .local_address(local)
        .pool_max_idle_per_host(0)
        .build();
    let start = Instant::now();
    let ttfb_ms = match client {
        Ok(client) => client
            .get(format!("https://{host}/"))
            .send()
            .await
            .ok()
            .map(|_| elapsed_ms(start)),
        Err(_) => None,
    };
    state::record(Group::Connect, host, &label, ttfb_kind, ttfb_ms);
}

pub async fn round() {
    let has_global_v6 = state::with(|state| {
        state
            .link
            .ipv6
            .iter()
            .any(|address| link::is_global_v6(address))
    });
    let mut tasks = tokio::task::JoinSet::new();
    let custom = crate::cli::args().target.iter().map(String::as_str);
    for host in ENDPOINTS.into_iter().chain(custom) {
        for v6 in [false, true] {
            if v6 && !has_global_v6 {
                continue;
            }
            for kind in kinds(v6) {
                state::register(Group::Connect, host, &format!("{host}:443"), kind);
            }
            tasks.spawn(probe(host, v6));
        }
    }
    tasks.join_all().await;
}

pub async fn run() {
    loop {
        if state::probing() {
            round().await;
        }
        tokio::time::sleep(INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn tls_errors() {
        let tls = |error: CertificateError| {
            tls_error(&Error::new(
                ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(error),
            ))
        };
        for error in [
            CertificateError::UnknownIssuer,
            CertificateError::BadSignature,
            CertificateError::NotValidForName,
        ] {
            assert_eq!(tls(error), Some("untrusted certificate"));
        }
        for error in [CertificateError::Expired, CertificateError::NotValidYet] {
            assert_eq!(tls(error), Some("certificate expired or not yet valid"));
        }
        assert_eq!(
            tls_error(&Error::new(
                ErrorKind::InvalidData,
                rustls::Error::HandshakeNotComplete
            )),
            None
        );
        assert_eq!(tls_error(&Error::from(ErrorKind::ConnectionReset)), None);
    }
}
