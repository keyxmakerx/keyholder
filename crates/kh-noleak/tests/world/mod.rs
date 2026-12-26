//! The real server and the real broker on their socket, a fake vault, and a service over TLS on
//! loopback that the test brings. `crates/kh-cli/tests/broker.rs` includes this file too, so it
//! must not refer to anything only kh-noleak's tests have.
//!
//! With `KH_TEST_VAULT_ADDR` and `KH_TEST_VAULT_TOKEN_FILE` set, as `tests/vault-probe/run.sh` does
//! for kh-cli's tests, the vault is that real one.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use kh_broker::desk::Desk;
use kh_broker::forward::{Forwarder, Looked, Lookup};
use kh_broker::http::Broker;
use kh_core::id::KeyId;
use kh_server::config::{BrokerConfig, Config};
use kh_server::web::App;
use kh_testkit::{Agent, FakeVault, Owner, open_ceiling};
use kh_vault::LoanReader;
use serde_json::json;
use tokio::net::TcpListener;
use url::Url;

const REASON: &str = "export the uptime dashboards for the backup";

/// The service is on loopback, which the real rule refuses.
struct Here;
impl Lookup for Here {
    fn lookup(&self, _: &str) -> Looked {
        Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
    }
}

struct Tls {
    tcp: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for Tls {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        loop {
            let (s, a) = self.tcp.accept().await.unwrap();
            if let Ok(t) = self.acceptor.accept(s).await {
                return (t, a);
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// The vault's HTTP side, for the one read a loan token can make, over the fake vault.
async fn vault_http(vault: FakeVault, broken: Arc<AtomicBool>, req: Request) -> Response {
    if broken.load(Ordering::SeqCst) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let token = req.headers()["x-vault-token"].to_str().unwrap().to_owned();
    let key = req.uri().path().rsplit('/').next().unwrap();
    match vault.read(&token, KeyId::parse(key).unwrap()) {
        Ok(v) => json!({ "data": { "data": { "value": v }, "metadata": {} } })
            .to_string()
            .into_response(),
        Err(_) => (StatusCode::FORBIDDEN, r#"{"errors":["permission denied"]}"#).into_response(),
    }
}

pub struct World {
    pub owner: Owner,
    pub agent: Agent,
    pub identity: String,
    pub token: String,
    pub store: kh_store::Store,
    pub vault: FakeVault,
    /// Makes the vault fail reads while it still looks well.
    pub vault_broken: Arc<AtomicBool>,
    /// The server's lending core.
    pub lending: Arc<dyn kh_server::lending::Lending>,
    /// What the broker has: its way to ask the server, and its way to read with a loan's token.
    pub desk: Desk,
    pub reader: LoanReader,
    /// Where `kh-watcher` asks for work, as this user.
    pub watcher: (PathBuf, u32),
    /// Keyholder's origin.
    pub server: String,
    /// The broker's host and port.
    pub broker: String,
    pub service: String,
    /// The service's certificate.
    pub ca: String,
    /// The data folder.
    pub data: tempfile::TempDir,
    _secrets: tempfile::TempDir,
}

/// Where the server and the broker listen, and what they are called from outside.
pub struct Doors {
    pub server: TcpListener,
    pub broker: TcpListener,
    /// The server's origin, and then the broker's.
    pub origins: [String; 2],
}

/// Starts everything. `service` answers for `forge.example`.
pub async fn world(service: Router) -> World {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origins =
        [&server, &broker].map(|l| format!("http://localhost:{}", l.local_addr().unwrap().port()));
    let doors = Doors {
        server,
        broker,
        origins,
    };
    world_behind(doors, service).await
}

/// The same, for a test that brings its own way in.
pub async fn world_behind(doors: Doors, service: Router) -> World {
    let data = tempfile::tempdir().unwrap();
    let secrets = tempfile::tempdir().unwrap();

    let cert = rcgen::generate_simple_self_signed(vec!["forge.example".into()]).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
    )
    .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service_host = format!("forge.example:{}", tcp.local_addr().unwrap().port());
    let tls = Tls {
        tcp,
        acceptor: Arc::new(tls).into(),
    };
    tokio::spawn(async move { axum::serve(tls, service).await });

    let vault = FakeVault::default();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let real = std::env::var("KH_TEST_VAULT_ADDR").ok();
    assert!(
        real.is_some() || std::env::var("KH_REQUIRE_VAULT").is_err(),
        "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_ADDR is not"
    );
    let vault_url: Url = real
        .clone()
        .unwrap_or_else(|| format!("http://{}", l.local_addr().unwrap()))
        .parse()
        .unwrap();
    let vault_ca = std::env::var("KH_TEST_VAULT_CA")
        .ok()
        .filter(|p| real.is_some() && !p.is_empty())
        .map(PathBuf::from);
    let broken = Arc::new(AtomicBool::new(false));
    let (v, b) = (vault.clone(), broken.clone());
    let app = Router::new().fallback(any(move |req| vault_http(v.clone(), b.clone(), req)));
    tokio::spawn(async move { axum::serve(l, app).await });

    let (l, b) = (doors.server, doors.broker);
    let [origin, broker_origin] = doors.origins;
    let broker_host = broker_origin.split_once("//").unwrap().1.to_owned();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", data.path().to_path_buf()).unwrap();
    let token_file = match &real {
        Some(_) => std::env::var("KH_TEST_VAULT_TOKEN_FILE").unwrap().into(),
        None => {
            let f = secrets.path().join("vault-token");
            std::fs::write(&f, "s.noleak-vault-token\n").unwrap();
            f
        }
    };
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
    let desk = BrokerConfig {
        origin: broker_origin.parse().unwrap(),
        socket: secrets.path().join("desk.sock"),
        uid,
    };
    cfg.broker = Some(desk.clone());
    let watcher = kh_server::config::WatcherConfig {
        socket: secrets.path().join("watcher.sock"),
        uid,
    };
    cfg.watcher = Some(watcher.clone());
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: vault_url.clone(),
        ca_file: vault_ca.clone(),
        token_file,
        data_dir: data.path().to_path_buf(),
        timeout: Duration::from_secs(if real.is_some() { 10 } else { 1 }),
    });
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let (lending, seal): (Arc<dyn kh_server::lending::Lending>, _) = if real.is_some() {
        let built = kh_server::lending::build(&cfg, &store).unwrap().unwrap();
        // Give the seal watcher its first look at the vault.
        tokio::time::sleep(Duration::from_millis(500)).await;
        (built.lending, Some(built.seal))
    } else {
        let lender = kh_lend::Lender::new(
            store.clone(),
            vault.clone(),
            kh_lend::SystemClock::default(),
            kh_lend::Config::default(),
        );
        (Arc::new(lender), None)
    };
    let lending = kh_server::lending::start(lending).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending.clone()), seal).unwrap();
    kh_server::desk::start(app.clone(), &desk).unwrap();
    kh_server::watch::desk::start(app.clone(), &watcher).unwrap();
    tokio::spawn(async move {
        let app = kh_server::web::router(app);
        axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await
    });
    let desk = Desk::new(desk.socket, uid);
    let reader = LoanReader::new(&vault_url, vault_ca.as_deref(), Duration::from_secs(5)).unwrap();
    let broker = Broker::new(
        desk.clone(),
        reader.clone(),
        Forwarder::with_lookup(rustls::RootCertStore::empty(), Arc::new(Here), |_| false),
        broker_host.clone(),
        vec!["localhost".into()],
    );
    tokio::spawn(async move {
        let app = kh_broker::http::router(Arc::new(broker));
        axum::serve(b, app.into_make_service_with_connect_info::<SocketAddr>()).await
    });

    let base = Url::parse(&origin).unwrap();
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base, &ids[0].token).unwrap();
    let identity = agent.id().await.unwrap();
    owner
        .set_ceiling(&identity, open_ceiling(&[], &[]))
        .await
        .unwrap();
    World {
        owner,
        agent,
        identity,
        token: ids[0].token.clone(),
        store,
        vault,
        vault_broken: broken,
        lending,
        desk,
        reader,
        watcher: (watcher.socket, uid),
        server: origin,
        broker: broker_host,
        service: service_host,
        ca: cert.cert.pem(),
        data,
        _secrets: secrets,
    }
}

impl World {
    /// Adds a key on the Keys screen, sent as `sent_as`, and lends it. Returns the loan.
    pub async fn lend(
        &mut self,
        name: &str,
        kind: &str,
        sent_as: &str,
        allow: &str,
        value: &str,
    ) -> String {
        let mut form = vec![
            ("name", name),
            ("kind", kind),
            ("value_source", "entered"),
            ("hosts", &self.service),
            ("sent_as", sent_as),
            ("basic_user", "bot"),
            ("header_name", "x-api-key"),
            ("allow", allow),
            ("deny", "GET /admin/**"),
            ("ca_pem", &self.ca),
        ];
        match kind {
            "login" => form.extend([("username", "bot"), ("password", value)]),
            _ => form.push(("value", value)),
        }
        let r = self.owner.browser.post_form("/keys", &form).await.unwrap();
        assert_eq!(r.status, reqwest::StatusCode::SEE_OTHER, "{}", r.body);
        let key: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = ?")
            .bind(name)
            .fetch_one(self.store.pool())
            .await
            .unwrap();
        self.owner
            .set_ceiling(&self.identity, open_ceiling(&[&key], &[]))
            .await
            .unwrap();
        let ask = json!({ "key": name, "duration_secs": 600, "uses": 20, "reason": REASON });
        let r = self.agent.post("/api/v1/requests/key", &ask).await.unwrap();
        let r = r.ok_json().unwrap();
        let ok = self
            .owner
            .approve(r["id"].as_str().unwrap(), 600, 20)
            .await
            .unwrap();
        ok["loan"].as_str().unwrap().to_owned()
    }

    /// The agent gives a loan back, so the next one fits under its ceiling.
    pub async fn give_back(&self, loan: &str) {
        let path = format!("/api/v1/loans/{loan}/return");
        let r = self.agent.post(&path, &json!({})).await.unwrap();
        assert_eq!(r.status, reqwest::StatusCode::OK, "{}", r.body);
    }
}
