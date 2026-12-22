//! Which CA vouches for Keyholder.
//!
//! While a machine is added, any CA in the machine's own list or Mozilla's will do. The one that signed Keyholder's
//! certificate is then pinned, and afterwards only that one counts.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

/// Trusts only `roots`, for the calls after a machine was added.
pub fn pinned(ca: &[String]) -> io::Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for c in ca {
        let der = STANDARD.decode(c).map_err(bad)?;
        roots.add(CertificateDer::from(der)).map_err(bad)?;
    }
    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The CA that vouched for the last connection.
pub type Found = Arc<Mutex<Option<CertificateDer<'static>>>>;

/// Trusts the machine's list and Mozilla's, and notes which CA it was.
pub fn finding() -> io::Result<(ClientConfig, Found)> {
    let found = Found::default();
    let mut all = rustls_native_certs::load_native_certs().certs;
    all.extend(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    let v = Finding::new(all, found.clone())?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(v))
        .with_no_client_auth();
    Ok((config, found))
}

/// The ordinary check, once with all CAs, and then with one at a time to learn which it was.
#[derive(Debug)]
struct Finding {
    all: Arc<WebPkiServerVerifier>,
    each: Vec<CertificateDer<'static>>,
    found: Found,
}

fn verifier(roots: RootCertStore) -> Result<Arc<WebPkiServerVerifier>, Error> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| Error::General(e.to_string()))
}

impl Finding {
    fn new(each: Vec<CertificateDer<'static>>, found: Found) -> io::Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(each.iter().cloned());
        Ok(Self {
            all: verifier(roots).map_err(bad)?,
            each,
            found,
        })
    }
}

impl ServerCertVerifier for Finding {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // This decides. What follows only looks up the name of the CA.
        let ok = self.all.verify_server_cert(cert, chain, name, ocsp, now)?;
        let ca = self.each.iter().find(|c| {
            let mut one = RootCertStore::empty();
            one.add((*c).clone()).is_ok()
                && verifier(one)
                    .and_then(|v| v.verify_server_cert(cert, chain, name, ocsp, now))
                    .is_ok()
        });
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = ca.cloned();
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.all.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.all.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.all.supported_verify_schemes()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    fn ca() -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = p.self_signed(&key).unwrap();
        (cert.der().clone(), Issuer::new(p, key))
    }

    #[test]
    fn the_ca_that_signed_is_the_one_that_is_found() {
        let (wrong, _) = ca();
        let (right, issuer) = ca();
        let (_, stranger) = ca();
        let leaf = |by: &Issuer<'_, KeyPair>| {
            CertificateParams::new(vec!["kh.example".to_owned()])
                .unwrap()
                .signed_by(&KeyPair::generate().unwrap(), by)
                .unwrap()
                .der()
                .clone()
        };
        let found = Found::default();
        let v = Finding::new(vec![wrong, right.clone()], found.clone()).unwrap();
        let check = |cert: &CertificateDer<'_>, name: &str| {
            let name = ServerName::try_from(name.to_owned()).unwrap();
            v.verify_server_cert(cert, &[], &name, &[], UnixTime::now())
        };
        assert!(check(&leaf(&stranger), "kh.example").is_err());
        assert!(check(&leaf(&issuer), "other.example").is_err());
        assert!(found.lock().unwrap().is_none());
        check(&leaf(&issuer), "kh.example").unwrap();
        assert_eq!(found.lock().unwrap().as_ref(), Some(&right));
    }
}
