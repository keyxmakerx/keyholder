//! A real Keyholder behind TLS.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::id::IdentityId;
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{Agent, FakeVault, Owner};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use url::Url;

/// Passes connections on to `to`, with TLS taken off, or as they are if they came without it. Gives the origin and
/// the CA, in base64.
pub async fn tls_front(to: SocketAddr) -> (String, String) {
    let (mut origins, ca) = tls_fronts(&[to]).await;
    (origins.remove(0), ca)
}

/// The same for several, all with the same CA.
pub async fn tls_fronts(to: &[SocketAddr]) -> (Vec<String>, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = STANDARD.encode(p.self_signed(&ca_key).unwrap().der());
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, &Issuer::new(p, ca_key))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let mut origins = Vec::new();
    for to in to.iter().copied() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        origins.push(format!(
            "https://localhost:{}",
            l.local_addr().unwrap().port()
        ));
        tokio::spawn(pass_on(l, acceptor.clone(), to));
    }
    (origins, ca)
}

async fn pass_on(l: TcpListener, acceptor: tokio_rustls::TlsAcceptor, to: SocketAddr) {
    loop {
        let (s, _) = l.accept().await.unwrap();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let mut s = s;
            let mut first = [0];
            let _ = s.peek(&mut first).await;
            let mut plain = TcpStream::connect(to).await.unwrap();
            // How every TLS connection begins.
            if first == [0x16] {
                if let Ok(mut tls) = acceptor.accept(s).await {
                    let _ = copy_bidirectional(&mut tls, &mut plain).await;
                }
            } else {
                let _ = copy_bidirectional(&mut s, &mut plain).await;
            }
        });
    }
}

pub struct World {
    pub owner: Owner,
    pub bot: IdentityId,
    pub origin: String,
    pub ca: String,
    pub store: kh_store::Store,
    pub agent: Agent,
    /// Where Keyholder keeps everything.
    pub data: std::path::PathBuf,
}

pub async fn world() -> World {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let (origin, ca) = tls_front(at).await;
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.join("data")).unwrap();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    let token_file = dir.join("vault-token");
    std::fs::write(&token_file, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file,
        data_dir: cfg.data_dir.clone(),
        timeout: Duration::from_secs(1),
    });
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let lender = kh_lend::Lender::new(
        store.clone(),
        FakeVault::default(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending), None).unwrap();
    let app = router(app).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let base = Url::parse(&origin).unwrap();
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base, &ids[0].token).unwrap();
    let bot = IdentityId::parse(&agent.id().await.unwrap()).unwrap();
    World {
        owner,
        bot,
        origin,
        ca,
        store,
        agent,
        data: dir.join("data"),
    }
}
