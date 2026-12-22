//! Where `kh` may send its token, and the HTTP client that sends it.
//!
//! Spec 5: `kh` refuses plain HTTP except to loopback or private ranges. Over
//! HTTPS any address is allowed, because the certificate is checked. Over
//! HTTP the host name is resolved once, every address must be private, and
//! the connection is pinned to those addresses, so a DNS answer cannot change
//! between the check and the connection.
//!
//! In both cases the client reads no proxy settings, follows no redirects and
//! never retries: a proxy or a redirect would see the bearer token, and a
//! retried read would spend a second use.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{redirect, retry};
use url::Url;

use crate::Error;

/// Whether an address is loopback or in a private range.
///
/// Private means RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), the shared
/// address space `100.64/10` that Tailscale and NetBird hand out, and IPv6
/// unique local addresses `fc00::/7`. Link-local addresses are not included:
/// they are not routed, so a server there is not on the private network the
/// spec means.
#[must_use]
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            v6 == Ipv6Addr::LOCALHOST || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_loopback() || ip.is_private() || (a == 100 && (64..128).contains(&b))
}

/// The checked server address, and for plain HTTP the addresses to pin.
#[derive(Debug, Clone)]
pub struct Target {
    /// The base URL, ending in `/`.
    pub base: Url,
    /// For `http`, the resolved addresses the connection must use.
    pub pinned: Option<(String, Vec<SocketAddr>)>,
}

/// Checks a server URL against the transport rules.
///
/// # Errors
/// [`Error::Config`] when the URL is not allowed.
pub fn check_server(url: &str) -> Result<Target, Error> {
    let shown = crate::output::clean(url, 200);
    let mut base = Url::parse(url)
        .map_err(|_| Error::Config(format!("the server address '{shown}' is not a URL")))?;
    if !base.username().is_empty() || base.password().is_some() {
        return Err(Error::Config(
            "the server address must not hold a user name or password; the token goes in its own file"
                .into(),
        ));
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err(Error::Config(
            "the server address must not have a query or fragment".into(),
        ));
    }
    if !base.path().ends_with('/') {
        let p = format!("{}/", base.path());
        base.set_path(&p);
    }
    let host = base
        .host_str()
        .ok_or_else(|| Error::Config(format!("the server address '{shown}' has no host")))?
        .to_owned();
    match base.scheme() {
        "https" => Ok(Target { base, pinned: None }),
        "http" => {
            let port = base.port_or_known_default().unwrap_or(80);
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            let addrs: Vec<SocketAddr> = (bare, port)
                .to_socket_addrs()
                .map_err(|_| Error::Config(format!("cannot resolve the server host '{host}'")))?
                .collect();
            if addrs.is_empty() || !addrs.iter().all(|a| is_private(a.ip())) {
                return Err(Error::Config(format!(
                    "refusing plain HTTP to '{host}': it is not a loopback or private address. \
                     Use https, or a loopback or private address"
                )));
            }
            Ok(Target {
                base,
                pinned: Some((bare.to_owned(), addrs)),
            })
        }
        other => Err(Error::Config(format!(
            "the server address must start with https:// or http://, not {}://",
            crate::output::clean(other, 20)
        ))),
    }
}

/// Builds the HTTP client for a checked target. A call may take `timeout` in all.
///
/// With `ca_file`, only that CA is trusted, which is the usual case on a
/// private network. Without it, the Mozilla roots in `webpki-roots` are used.
///
/// # Errors
/// [`Error::Config`] when the CA file is unusable.
pub fn client(
    target: &Target,
    ca_file: Option<&Path>,
    timeout: Duration,
) -> Result<reqwest::blocking::Client, Error> {
    let mut b = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .http1_only()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("kh/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(tls_config(ca_file)?);
    if let Some((host, addrs)) = &target.pinned {
        b = b.resolve_to_addrs(host, addrs);
    }
    b.build()
        .map_err(|_| Error::Config("cannot build the HTTP client".into()))
}

fn tls_config(ca_file: Option<&Path>) -> Result<rustls::ClientConfig, Error> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let bad = |m: &str| Error::Config(format!("the CA file {m}"));
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_file) = ca_file {
        let certs = CertificateDer::pem_file_iter(ca_file).map_err(|_| bad("cannot be read"))?;
        for cert in certs {
            roots
                .add(cert.map_err(|_| bad("is not valid PEM"))?)
                .map_err(|_| bad("holds an invalid certificate"))?;
        }
        if roots.is_empty() {
            return Err(bad("holds no certificate"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::Config("TLS setup failed".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_ranges() {
        for s in [
            "127.0.0.1",
            "127.8.9.10",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "fd7a:115c:a1e0::1",
            "fc00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(ip(s)), "{s} should be private");
        }
        for s in [
            "8.8.8.8",
            "172.32.0.1",
            "172.15.255.255",
            "192.169.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "2001:db8::1",
            "fe80::1",
            "::",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_private(ip(s)), "{s} should not be private");
        }
    }

    #[test]
    fn plain_http_only_to_private_addresses() {
        assert!(check_server("http://127.0.0.1:8080").is_ok());
        assert!(check_server("http://10.0.0.5/").is_ok());
        assert!(check_server("http://[::1]:9000").is_ok());
        assert!(check_server("http://localhost:9000").is_ok());
        assert!(check_server("http://203.0.113.7").is_err());
        assert!(check_server("http://[2001:db8::1]/").is_err());
        assert!(check_server("https://203.0.113.7").is_ok());
    }

    #[test]
    fn refuses_other_schemes_and_credentials_in_the_url() {
        assert!(check_server("ftp://10.0.0.1").is_err());
        assert!(check_server("https://user:pw@example.test").is_err());
        assert!(check_server("https://example.test/?x=1").is_err());
        assert!(check_server("not a url").is_err());
    }

    #[test]
    fn base_ends_with_a_slash() {
        let t = check_server("https://kh.example.test/sub").unwrap();
        assert_eq!(t.base.as_str(), "https://kh.example.test/sub/");
    }
}
