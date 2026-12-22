//! The connection to the service: TLS to the exact host, no redirects, no proxy, nothing reused.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use kh_core::broker::{Host, is_forbidden_ip};
use kh_core::desk::MARKER_HEADER;
use reqwest::dns::{Name, Resolve, Resolving};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;

/// How long one name may take to look up.
const LOOKUP_WITHIN: Duration = Duration::from_secs(5);

/// Request headers passed on. Everything else is dropped: the agent's own credentials, cookies,
/// method overrides, forwarding headers, and `Range`, which could fetch an echoed credential in
/// pieces too small to recognise.
const REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-encoding",
    "content-language",
    "content-length",
    "content-type",
    "git-protocol",
    "idempotency-key",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-unmodified-since",
    "prefer",
    "user-agent",
    "x-requested-with",
];

/// Response headers passed back, besides rate limits.
const RESPONSE_HEADERS: &[&str] = &[
    "accept-ranges",
    "allow",
    "content-language",
    "content-length",
    "content-type",
    "date",
    "deprecation",
    "etag",
    "last-modified",
    "link",
    "location",
    "retry-after",
    "sunset",
    "x-next-page",
    "x-page",
    "x-per-page",
    "x-prev-page",
    "x-request-id",
    "x-total",
    "x-total-count",
    "x-total-pages",
];

fn passes(name: &HeaderName, list: &[&str]) -> bool {
    list.binary_search(&name.as_str()).is_ok()
}

/// The headers of the agent's request that go on to the service.
#[must_use]
pub fn request_headers(from: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in from {
        // An API's own version header, such as x-github-api-version, chooses a format only. Some
        // services read `_` as `-`, so a name with one could pass for the credential's.
        let version = k.as_str().ends_with("-version") && !k.as_str().contains('_');
        if passes(k, REQUEST_HEADERS) || version {
            out.append(k.clone(), v.clone());
        }
    }
    // A compressed answer could not be scrubbed.
    out.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    out.insert(
        HeaderName::from_static(MARKER_HEADER),
        HeaderValue::from_static("1"),
    );
    out
}

/// The headers of the service's answer that go back to the agent.
#[must_use]
pub fn response_headers(from: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in from {
        let n = k.as_str();
        if passes(k, RESPONSE_HEADERS)
            || n.starts_with("x-ratelimit-")
            || n.starts_with("ratelimit")
        {
            out.append(k.clone(), v.clone());
        }
    }
    out
}

/// Whether the answer is compressed, which it was asked not to be.
#[must_use]
pub fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
}

/// A list of addresses, once they are found.
pub type Looked = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;

/// Looks up the addresses of a name. Tests put a table in its place.
pub trait Lookup: Send + Sync {
    /// Every address of `name`, which may itself be an address.
    fn lookup(&self, name: &str) -> Looked;
}

/// The system's resolver.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup(&self, name: &str) -> Looked {
        let name = name.to_owned();
        Box::pin(async move {
            Ok(tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }
}

/// Finds nothing. A client connects only to addresses it was given.
struct NoLookup;

impl Resolve for NoLookup {
    fn resolve(&self, _: Name) -> Resolving {
        Box::pin(async { Err("this name was not checked".into()) })
    }
}

/// Makes a fresh client for each request, so no connection that carried one key's credential is
/// used for another.
#[derive(Clone)]
pub struct Forwarder {
    system_roots: Arc<rustls::RootCertStore>,
    lookup: Arc<dyn Lookup>,
    forbidden: fn(IpAddr) -> bool,
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Forwarder({} system roots)", self.system_roots.len())
    }
}

impl Forwarder {
    /// A forwarder that trusts the system's certificate authorities, for keys without one of
    /// their own.
    #[must_use]
    pub fn new() -> Self {
        let mut roots = rustls::RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        for e in &found.errors {
            tracing::warn!(error = %e, "a system certificate could not be read");
        }
        roots.add_parsable_certificates(found.certs);
        Self::with_lookup(roots, Arc::new(SystemLookup), is_forbidden_ip)
    }

    /// A forwarder with its own roots, name lookup and rule for addresses it may not reach.
    #[must_use]
    pub fn with_lookup(
        roots: rustls::RootCertStore,
        lookup: Arc<dyn Lookup>,
        forbidden: fn(IpAddr) -> bool,
    ) -> Self {
        Self {
            system_roots: Arc::new(roots),
            lookup,
            forbidden,
        }
    }

    /// The addresses of `host` that may be connected to. All are refused if any is one the broker
    /// must not reach.
    ///
    /// # Errors
    ///
    /// Why nothing may be sent.
    pub async fn addresses(&self, host: &Host) -> Result<Vec<SocketAddr>, &'static str> {
        let found = self.find(host.name()).await;
        let found = found.ok_or("the service's name could not be looked up")?;
        if found.iter().any(|a| (self.forbidden)(*a)) {
            return Err("the service's name points at an address the broker may not reach");
        }
        Ok(found
            .into_iter()
            .map(|a| SocketAddr::new(a, host.port()))
            .collect())
    }

    async fn find(&self, name: &str) -> Option<Vec<IpAddr>> {
        let found = tokio::time::timeout(LOOKUP_WITHIN, self.lookup.lookup(name)).await;
        let found = found.ok()?.ok()?;
        // An IPv4 address can come back in its IPv6 form.
        let found: Vec<_> = found.iter().map(IpAddr::to_canonical).collect();
        (!found.is_empty()).then_some(found)
    }

    /// A client for one request to `host` at `addresses` and nowhere else, trusting `ca_pem` alone
    /// when the key has it.
    ///
    /// # Errors
    ///
    /// A certificate authority that cannot be read.
    pub fn client(
        &self,
        host: &Host,
        addresses: &[SocketAddr],
        ca_pem: Option<&str>,
    ) -> Result<reqwest::Client, &'static str> {
        let roots = match ca_pem {
            None => Arc::clone(&self.system_roots),
            Some(pem) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    cert.ok()
                        .and_then(|c| roots.add(c).ok())
                        .ok_or("the key's certificate authority is not valid")?;
                }
                Arc::new(roots)
            }
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| "TLS setup failed")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .http1_only()
            .https_only(true)
            .referer(false)
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(120))
            .dns_resolver(Arc::new(NoLookup))
            .resolve_to_addrs(host.name(), addresses)
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|_| "cannot build the HTTP client")
    }
}

impl Default for Forwarder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn lists_are_sorted_for_the_search() {
        assert!(REQUEST_HEADERS.is_sorted());
        assert!(RESPONSE_HEADERS.is_sorted());
    }

    #[test]
    fn only_known_request_headers_pass() {
        let mut h = HeaderMap::new();
        for k in [
            "authorization",
            "proxy-authorization",
            "cookie",
            "private-token",
            "x-api-key",
            "x-http-method-override",
            "x-original-url",
            "x_key-version",
            "x-forwarded-for",
            "range",
            "host",
            "connection",
            "transfer-encoding",
            "content-type",
            "x-github-api-version",
        ] {
            h.insert(k, HeaderValue::from_static("x"));
        }
        h.insert("accept-encoding", HeaderValue::from_static("gzip"));
        let out = request_headers(&h);
        let mut names: Vec<_> = out.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "accept-encoding",
                "content-type",
                MARKER_HEADER,
                "x-github-api-version"
            ]
        );
        assert_eq!(out["accept-encoding"], "identity");
    }

    /// Names under `example`, each with fixed addresses.
    struct Table;
    impl Lookup for Table {
        fn lookup(&self, name: &str) -> Looked {
            let found: &[&str] = match name {
                "forge.example" => &["203.0.113.5", "2001:db8::5"],
                "local.example" => &["203.0.113.5", "127.0.0.1"],
                "mapped.example" => &["::ffff:127.0.0.1"],
                "empty.example" => &[],
                _ => return Box::pin(async { Err(std::io::ErrorKind::NotFound.into()) }),
            };
            let found = found.iter().map(|a| a.parse().unwrap()).collect();
            Box::pin(async { Ok(found) })
        }
    }

    #[tokio::test]
    async fn addresses_are_checked() {
        let f = Forwarder::with_lookup(
            rustls::RootCertStore::empty(),
            Arc::new(Table),
            is_forbidden_ip,
        );
        let go = async |host: &str| f.addresses(&Host::parse(host).unwrap()).await;
        assert_eq!(
            go("forge.example:3000").await.unwrap(),
            [
                "203.0.113.5:3000".parse().unwrap(),
                "[2001:db8::5]:3000".parse().unwrap()
            ]
        );
        for refused in [
            "local.example",
            "mapped.example",
            "empty.example",
            "gone.example",
        ] {
            assert!(go(refused).await.is_err(), "{refused}");
        }
        // The name itself is refused earlier; this is what it resolves to.
        let real = Forwarder::new();
        let local = SystemLookup.lookup("localhost").await.unwrap();
        assert!(!local.is_empty() && local.into_iter().any(real.forbidden));
    }
}
