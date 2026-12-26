//! One AI on one machine that records, for the tests of the watcher.

// Each test uses some of it.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use kh_core::activity::{Batch, Ran, Touched};
use kh_core::id::IdentityId;
use kh_server::config::{Config, WatcherConfig};
use kh_server::watch::{self, Found};
use kh_server::web::{App, router};
use kh_testkit::machine::{Machine, rules};
use kh_testkit::{Agent, FakeVault, Owner};
use reqwest::StatusCode;
use serde_json::json;
use url::Url;

/// One AI and its machine.
pub struct World {
    pub store: kh_store::Store,
    pub owner: Owner,
    pub bot: IdentityId,
    pub m: Machine,
    /// The number of the last summary.
    pub batch: u64,
    /// Where `kh-watcher` asks for work.
    pub socket: PathBuf,
}

/// One AI with the account `agent` on the machine `web-1`, which records.
pub async fn world() -> World {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.join("data")).unwrap();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    // The vault is fake, but Keyholder's token file is still the key for sealed alert addresses.
    let token_file = dir.join("vault-token");
    std::fs::write(&token_file, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file,
        data_dir: cfg.data_dir.clone(),
        timeout: std::time::Duration::from_secs(1),
    });
    let socket = dir.join("desk.sock");
    cfg.watcher = Some(WatcherConfig {
        socket: socket.clone(),
        uid: std::fs::metadata(&dir).unwrap().uid(),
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
    watch::desk::start(app.clone(), app.cfg.watcher.as_ref().unwrap()).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = Url::parse(&origin).unwrap();
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base.clone(), &ids[0].token).unwrap();
    let bot = IdentityId::parse(&agent.id().await.unwrap()).unwrap();
    let (_, r) = owner
        .step_up("host.enrol", None, json!({ "name": "web-1" }), None)
        .await
        .unwrap();
    let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
    let m = Machine::enrol(&base, &code).await.unwrap();
    let input = json!({ "machines": { m.answer.host.to_string(): rules(bot, false) } });
    let (_, r) = owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("on").await.unwrap().ok_json().unwrap();
    World {
        store,
        owner,
        bot,
        m,
        batch: 0,
        socket,
    }
}

pub fn now() -> u64 {
    u64::try_from(kh_store::now_ms()).unwrap()
}

pub fn ran(program: &str, args: &[&str]) -> Ran {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    Ran::new(now(), "agent", program, &args, false, false)
}

impl World {
    /// Sends one summary, and runs the rules over it.
    pub async fn send(&mut self, ran: Vec<Ran>, files: Vec<Touched>) -> Vec<Found> {
        self.batch += 1;
        let b = Batch {
            number: self.batch,
            from: now() - 60_000,
            to: now() + 60_000,
            ran,
            more: 0,
            files,
            more_files: 0,
            floods: Vec::new(),
            record_sha256: "0a".repeat(32),
        };
        self.m
            .api
            .post("/api/v1/root/activity", &serde_json::to_value(&b).unwrap())
            .await
            .unwrap()
            .ok_json()
            .unwrap();
        watch::step(&self.store).await.unwrap()
    }

    pub async fn page(&mut self, path: &str) -> String {
        let r = self.owner.browser.get(path).await.unwrap();
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.body
    }

    pub async fn findings(&self) -> Vec<(String, String, i64)> {
        sqlx::query_as("SELECT id, kind, times FROM watch_findings ORDER BY id")
            .fetch_all(self.store.pool())
            .await
            .unwrap()
    }

    /// Asks for a folder, and returns the request.
    pub async fn folder(&self, why: &str) -> kh_core::root::folder::FolderDoc {
        let section = self.m.section().await.unwrap();
        let doc = self
            .m
            .folder(&section, "agent", "/srv/projects/site")
            .unwrap();
        let body = json!({ "folder": doc.text(), "reason": why });
        self.m
            .api
            .post("/api/v1/root/folders", &body)
            .await
            .unwrap()
            .ok_json()
            .unwrap();
        doc
    }

    pub async fn seen(&mut self, id: &str, times: i64) -> String {
        let r = self
            .owner
            .browser
            .post_form(
                &format!("/findings/{id}/seen"),
                &[("times", &times.to_string())],
            )
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        r.location().to_owned()
    }
}

#[track_caller]
pub fn at(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} is not in {body}"))
}
