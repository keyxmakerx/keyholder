//! An older copy of the database put back: what was taken away after the copy was made must stay away. The vault for the
//! notes is a small stand-in for its KV store; kh-vault's own tests write the same notes to a real one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::response::{IntoResponse as _, Response};
use kh_server::config::Config;
use kh_server::events::{Actor, Store, ev};
use kh_server::restored::{self, Noting};
use kh_server::web::{App, router};
use kh_testkit::{Agent, Browser, FakeVault, Owner, open_ceiling};
use kh_vault::VaultClient;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use url::Url;

/// The names under `kv/…/kh/mark/`, and whether the vault is sealed.
#[derive(Debug, Default)]
struct Kv {
    names: BTreeSet<String>,
    sealed: bool,
    calls: usize,
}

type Shared = Arc<Mutex<Kv>>;

async fn kv(State(kv): State<Shared>, req: Request) -> Response {
    let mut kv = kv.lock().unwrap();
    kv.calls += 1;
    if kv.sealed {
        let body = axum::Json(json!({ "errors": ["Vault is sealed"] }));
        return (StatusCode::SERVICE_UNAVAILABLE, body).into_response();
    }
    let path = req.uri().path().to_owned();
    let written = path.strip_prefix("/v1/kv/data/kh/mark/");
    let name = path.strip_prefix("/v1/kv/metadata/kh/mark/");
    match (req.method().as_str(), written, name) {
        ("POST", Some(n), _) => {
            kv.names.insert(n.to_owned());
            axum::Json(json!({ "data": {} })).into_response()
        }
        ("LIST", _, Some("")) if kv.names.is_empty() => {
            (StatusCode::NOT_FOUND, axum::Json(json!({ "errors": [] }))).into_response()
        }
        ("LIST", _, Some("")) => {
            axum::Json(json!({ "data": { "keys": kv.names } })).into_response()
        }
        ("DELETE", _, Some(n)) => {
            kv.names.remove(n);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::FORBIDDEN.into_response(),
    }
}

struct World {
    dir: PathBuf,
    kv: Shared,
    vault: Arc<VaultClient>,
    cfg: Config,
    base: Url,
    store: Store,
    server: Option<JoinHandle<()>>,
}

impl World {
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("kh-restored-{}", ulid::Ulid::generate()));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let shared = Shared::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(kv).with_state(shared.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // The process-wide rustls provider.
        let _ = kh_server::alerts::http_client().unwrap();
        let token_file = dir.join("token");
        std::fs::write(&token_file, "s.test-vault-token\n").unwrap();
        let vc = kh_vault::VaultConfig {
            addr: format!("http://{addr}").parse().unwrap(),
            ca_file: None,
            token_file,
            data_dir: data.clone(),
            timeout: std::time::Duration::from_secs(5),
        };
        let vault = Arc::new(VaultClient::new(&vc).unwrap());
        // Passkeys belong to an origin, so Keyholder keeps its port over a restart.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let origin = format!("http://localhost:{port}");
        let mut cfg = Config::new(&origin, &format!("127.0.0.1:{port}"), data).unwrap();
        cfg.vault = Some(vc);
        let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
        Self {
            dir,
            kv: shared,
            vault,
            cfg,
            base: Url::parse(&origin).unwrap(),
            store,
            server: None,
        }
    }

    fn noting(&self) -> Noting {
        let http = kh_server::alerts::http_client().unwrap();
        Noting::new(self.vault.clone(), self.store.clone(), http, None)
    }

    /// Starts Keyholder as `serve` does, without its background tasks.
    async fn up(&mut self) -> Noting {
        let mut n = self.noting();
        n.begin().await.unwrap();
        let lender = kh_lend::Lender::new(
            self.store.clone(),
            FakeVault::default(),
            kh_lend::SystemClock::default(),
            kh_lend::Config::default(),
        );
        let app = App::with_lending(
            self.cfg.clone(),
            self.store.clone(),
            Some(Arc::new(lender)),
            None,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind(self.cfg.bind).await.unwrap();
        self.server = Some(tokio::spawn(async move {
            axum::serve(
                listener,
                router(app).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        }));
        n
    }

    async fn down(&mut self) {
        let s = self.server.take().unwrap();
        s.abort();
        let _ = s.await;
        self.store.pool().close().await;
    }

    async fn copy(&self) -> PathBuf {
        let to = self.dir.join(format!("copy-{}", ulid::Ulid::generate()));
        sqlx::query("VACUUM INTO ?")
            .bind(to.to_str().unwrap())
            .execute(self.store.pool())
            .await
            .unwrap();
        to
    }

    /// Puts `copy` back as the owner would, with Keyholder stopped.
    async fn put_back(&mut self, copy: &Path) {
        self.store.pool().close().await;
        let db = self.cfg.database_path();
        for side in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{side}", db.display()));
        }
        std::fs::copy(copy, &db).unwrap();
        self.store = kh_server::db::open(&db).await.unwrap();
    }

    async fn events(&self, n: usize) {
        for _ in 0..n {
            let e = ev("setup.completed", Actor::System, None, json!({}));
            self.store.append_event(e).await.unwrap();
        }
    }

    async fn state(&self) -> restored::State {
        restored::state(&self.store).await.unwrap()
    }

    fn names(&self) -> Vec<String> {
        self.kv.lock().unwrap().names.iter().cloned().collect()
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }

    /// As `keyholder restored` does it.
    async fn restored(&self, remove: &str) -> anyhow::Result<restored::Summary> {
        self.restored_without(remove, "").await
    }

    async fn restored_without(
        &self,
        remove: &str,
        machines: &str,
    ) -> anyhow::Result<restored::Summary> {
        let known = restored::known(&self.store, &self.vault).await?;
        let keys = restored::trusted(&self.store).await?;
        let remove = restored::picked(remove, &keys).unwrap();
        let gone = restored::picked(machines, &restored::machines(&self.store).await?).unwrap();
        restored::restore(&self.store, known.as_ref(), &remove, &gone).await
    }
}

async fn log_in(w: &World, owner: &mut Owner) {
    owner.browser = Browser::new(w.base.clone()).unwrap();
    owner.browser.get("/login").await.unwrap();
    let start = owner
        .browser
        .post_json("/auth/login/start", &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let a = owner.passkey.assert(&start["options"]).unwrap();
    owner
        .browser
        .post_json(
            "/auth/login/finish",
            &json!({ "ceremony": start["ceremony"], "credential": a }),
        )
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    // The new session has its own CSRF token.
    owner.browser.get("/").await.unwrap();
}

#[tokio::test]
async fn what_was_taken_away_after_the_copy_stays_away() {
    let mut w = World::new().await;
    let mut noting = w.up().await;
    let code = kh_server::setup::issue_code(w.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(w.base.clone(), &code, "Sam", &["CI bot", "Build bot"])
        .await
        .unwrap();
    let ci = Agent::new(w.base.clone(), &ids[0].token).unwrap();
    let build = Agent::new(w.base.clone(), &ids[1].token).unwrap();
    let (ci_id, build_id) = (ci.id().await.unwrap(), build.id().await.unwrap());
    let lost = owner.add_passkey(&w.base, "Lost phone").await.unwrap();
    let (_, r) = owner
        .step_up("recovery.rotate", None, json!({}), None)
        .await
        .unwrap();
    let old_code = r.ok_json().unwrap()["recovery_code"]
        .as_str()
        .unwrap()
        .to_owned();
    // It asked for a key, and nobody answered yet.
    owner
        .set_ceiling(&build_id, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let ask = json!({ "service": "Grafana", "kind": "api_key", "access": "read-only", "duration_secs": 600,
        "uses": 1, "reason": "export the uptime dashboards for the backup" });
    let r = build.post("/api/v1/requests/new", &ask).await.unwrap();
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    noting.step().await.unwrap();
    assert_eq!(w.names().len(), 1);

    let copy = w.copy().await;

    // Since the copy: a token revoked, a passkey removed, an AI paused, the recovery code replaced.
    owner
        .browser
        .post_form(&format!("/identities/{ci_id}/token/revoke"), &[])
        .await
        .unwrap();
    let r = ci.get("/api/v1/whoami").await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let lost_id: String =
        sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname = 'Lost phone'")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    for (action, subject) in [
        ("passkey.remove", Some(lost_id.as_str())),
        ("recovery.rotate", None),
    ] {
        let (_, r) = owner
            .step_up(action, subject, json!({}), None)
            .await
            .unwrap();
        r.ok_json().unwrap();
    }
    sqlx::query("UPDATE identities SET paused_at = 1, paused_reason = 'odd' WHERE id = ?")
        .bind(&build_id)
        .execute(w.store.pool())
        .await
        .unwrap();
    noting.step().await.unwrap();
    assert_eq!(w.names().len(), 1);

    // The copy is put back. Everything that was taken away is there again, and refused.
    w.down().await;
    w.put_back(&copy).await;
    let mut noting = w.up().await;
    let what = w.state().await.finding.unwrap();
    assert!(what.contains("the vault knows of event"), "{what}");
    let old = owner.browser.get("/settings").await.unwrap();
    assert_eq!(old.location(), "/login", "the copy's sessions ended");
    for a in [&ci, &build] {
        for path in ["/api/v1/whoami", "/api/v1/status"] {
            let r = a.get(path).await.unwrap();
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);
            assert!(r.body.contains("database_behind"), "{}", r.body);
        }
    }
    let mut thief = Owner {
        browser: Browser::new(w.base.clone()).unwrap(),
        passkey: lost,
    };
    for o in [&mut thief, &mut owner] {
        log_in(&w, o).await;
        let now = o.browser.get("/").await.unwrap().body;
        assert!(
            now.contains("keyholder restored") && now.contains(&what),
            "{now}"
        );
        for (action, subject, input) in [
            ("passkey.add", None, json!({ "nickname": "Mine" })),
            ("recovery.rotate", None, json!({})),
            (
                "token.issue",
                Some(ci_id.as_str()),
                json!({ "days": 30, "machine": Value::Null }),
            ),
        ] {
            let e = o.step_up(action, subject, input, None).await.unwrap_err();
            assert!(format!("{e:#}").contains("older copy"), "{action}: {e:#}");
        }
    }
    // It is said once, and the vault keeps what it knows.
    let kept = w.names();
    noting.step().await.unwrap();
    assert_eq!(w.names(), kept);
    assert_eq!(
        w.count("SELECT count(*) FROM events WHERE kind = 'store.behind'")
            .await,
        1
    );

    // Not without a passkey left.
    let e = w.restored("1, 2").await.unwrap_err();
    assert!(e.to_string().contains("without a passkey"), "{e}");
    assert!(w.state().await.behind_at.is_some());
    let s = w.restored("2").await.unwrap();
    assert_eq!((s.tokens, s.identities, s.requests), (2, 2, 1));
    assert_eq!((s.passkeys, s.codes), (1, 1));

    // Nobody who was put out is back in.
    for a in [&ci, &build] {
        let r = a.get("/api/v1/whoami").await.unwrap();
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    }
    assert_eq!(
        w.count("SELECT count(*) FROM identities WHERE paused_at IS NULL AND id <> 'i_00000000000000000000000000'")
            .await,
        0
    );
    assert!(
        !kh_server::recovery::use_code(w.store.pool(), &old_code)
            .await
            .unwrap()
    );
    let page = thief.browser.get("/settings").await.unwrap();
    assert_eq!(page.location(), "/login");
    let r = thief.browser.get("/login").await.unwrap();
    assert_eq!(r.status, StatusCode::OK);
    let start = thief
        .browser
        .post_json("/auth/login/start", &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let a = thief.passkey.assert(&start["options"]).unwrap();
    let r = thief
        .browser
        .post_json(
            "/auth/login/finish",
            &json!({ "ceremony": start["ceremony"], "credential": a }),
        )
        .await
        .unwrap();
    assert!(r.ok_json().is_err(), "{}", r.body);

    // The owner goes on: a new token, resumed, and it works.
    log_in(&w, &mut owner).await;
    let (_, r) = owner
        .step_up(
            "token.issue",
            Some(&ci_id),
            json!({ "days": 30, "machine": Value::Null }),
            None,
        )
        .await
        .unwrap();
    let token = r.ok_json().unwrap()["token"].as_str().unwrap().to_owned();
    let (_, r) = owner
        .step_up("identity.resume", Some(&ci_id), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let ci = Agent::new(w.base.clone(), &token).unwrap();
    assert_eq!(ci.id().await.unwrap(), ci_id);
    noting.step().await.unwrap();
    let names = w.names();
    assert!(names.len() == 1 && names[0].starts_with("1-"), "{names:?}");
    w.store.verify(&[]).await.unwrap();

    // The same copy once more is found again, and so is one that has grown past what the vault knows.
    w.down().await;
    w.put_back(&copy).await;
    w.events(300).await;
    w.up().await;
    let what = w.state().await.finding.unwrap();
    assert!(what.contains("before keyholder restored"), "{what}");
}

#[tokio::test]
async fn a_restart_goes_on_and_a_grown_copy_is_found() {
    let mut w = World::new().await;
    w.events(3).await;
    let mut n = w.noting();
    n.begin().await.unwrap();
    let copy = w.copy().await;
    // Nothing new, no call.
    let calls = w.kv.lock().unwrap().calls;
    n.step().await.unwrap();
    assert_eq!(w.kv.lock().unwrap().calls, calls);
    w.events(2).await;
    n.step().await.unwrap();
    // Events after the last note, as when Keyholder stops between two notes.
    w.events(1).await;
    w.noting().begin().await.unwrap();
    let s = w.state().await;
    assert_eq!((s.behind_at, s.waiting_since), (None, None));
    assert!(w.names()[0].starts_with("0-6-"), "{:?}", w.names());

    w.put_back(&copy).await;
    w.events(20).await;
    w.noting().begin().await.unwrap();
    let what = w.state().await.finding.unwrap();
    assert!(what.contains("Event 6 in this database is not"), "{what}");
}

#[tokio::test]
async fn a_copy_put_back_while_keyholder_runs_is_found_at_the_next_note() {
    let mut w = World::new().await;
    w.events(3).await;
    let copy = w.copy().await;
    w.events(3).await;
    w.noting().begin().await.unwrap();
    w.put_back(&copy).await;
    // Another Keyholder on the same vault: no start in between.
    w.events(1).await;
    w.noting().step().await.unwrap();
    assert!(w.state().await.behind_at.is_some());
}

#[tokio::test]
async fn while_the_vault_is_sealed_after_a_start_nothing_can_be_approved_or_changed() {
    let mut w = World::new().await;
    let mut n = w.up().await;
    let code = kh_server::setup::issue_code(w.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(w.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(w.base.clone(), &ids[0].token).unwrap();
    agent.id().await.unwrap();
    n.step().await.unwrap();

    w.down().await;
    w.kv.lock().unwrap().sealed = true;
    w.store = kh_server::db::open(&w.cfg.database_path()).await.unwrap();
    let mut n = w.up().await;
    let s = w.state().await;
    assert!(s.waiting_since.is_some() && s.behind_at.is_none());
    log_in(&w, &mut owner).await;
    let e = owner
        .step_up("recovery.rotate", None, json!({}), None)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("not yet checked"), "{e:#}");
    // Unsealing is let through. Here it fails later: this test has no vault to unseal.
    let e = owner
        .step_up("vault.unseal", None, json!({}), None)
        .await
        .unwrap_err();
    assert!(!format!("{e:#}").contains("not yet checked"), "{e:#}");
    // An agent may look, and learns why.
    let status = agent
        .get("/api/v1/status")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(status["lending"]["halted"]["reason"], "database_unchecked");
    let r = agent
        .post("/api/v1/requests/new", &json!({}))
        .await
        .unwrap();
    assert!(r.body.contains("database_unchecked"), "{}", r.body);
    // The command needs to know what the vault knew.
    let e = w.restored("").await.unwrap_err();
    assert!(e.to_string().contains("Unseal the vault"), "{e}");

    w.kv.lock().unwrap().sealed = false;
    n.step().await.unwrap();
    assert_eq!(w.state().await.waiting_since, None);
    let (_, r) = owner
        .step_up("recovery.rotate", None, json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
}

#[tokio::test]
async fn a_lost_note_is_told_and_a_foreign_one_stops() {
    let w = World::new().await;
    w.events(2).await;
    w.noting().begin().await.unwrap();
    w.kv.lock().unwrap().names.clear();
    w.noting().begin().await.unwrap();
    w.noting().begin().await.unwrap();
    assert_eq!(
        w.count("SELECT count(*) FROM events WHERE kind = 'store.note_lost'")
            .await,
        1
    );
    assert_eq!(w.names().len(), 1);
    assert_eq!(w.state().await.waiting_since, None);

    w.kv.lock().unwrap().names.insert("something-else".into());
    w.noting().begin().await.unwrap();
    assert!(w.state().await.waiting_since.is_some());
}

#[tokio::test]
async fn the_command_works_unasked_when_vault_and_database_were_put_back_together() {
    let w = World::new().await;
    w.events(2).await;
    w.noting().begin().await.unwrap();
    let s = w.restored("").await.unwrap();
    assert_eq!((s.tokens, s.codes), (0, 0));
    w.noting().begin().await.unwrap();
    assert_eq!(w.state().await.behind_at, None);
    assert!(w.names()[0].starts_with("1-3-"), "{:?}", w.names());
}

/// A machine that enrolled: its row and the hash of its token, as an enrolment leaves them.
async fn machine(w: &World, n: u8, name: &str) -> (String, Agent) {
    let id = kh_core::id::HostId::from_parts(u64::from(n), [n; 10])
        .unwrap()
        .to_string();
    let token = format!("khh_{name}");
    sqlx::query(
        "INSERT INTO hosts (id, name, created_at, token_hash, enrolled_at) VALUES (?, ?, 1, ?, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(&kh_server::util::sha256(token.as_bytes())[..])
    .bind(i64::from(n))
    .execute(w.store.pool())
    .await
    .unwrap();
    (id, Agent::new(w.base.clone(), &token).unwrap())
}

#[tokio::test]
async fn a_machine_removed_after_the_copy_stays_away() {
    let mut w = World::new().await;
    let mut noting = w.up().await;
    let code = kh_server::setup::issue_code(w.store.pool()).await.unwrap();
    let (mut owner, _) = Owner::set_up(w.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let (old_id, old) = machine(&w, 1, "old").await;
    let (_, kept) = machine(&w, 2, "kept").await;
    // One that waits for its code to be typed.
    let input = json!({ "name": "waiting" });
    let (_, r) = owner
        .step_up("host.enrol", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let waiting = "SELECT count(*) FROM hosts WHERE name = 'waiting' AND removed_at IS NULL";
    assert_eq!(w.count(waiting).await, 1);
    let policy = "/api/v1/root/policy";
    assert_eq!(old.get(policy).await.unwrap().status, StatusCode::OK);
    noting.step().await.unwrap();
    let copy = w.copy().await;
    owner
        .browser
        .post_form(&format!("/machines/{old_id}/remove"), &[])
        .await
        .unwrap();
    let r = old.get(policy).await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    noting.step().await.unwrap();

    w.down().await;
    w.put_back(&copy).await;
    w.up().await;
    // None is served, since nobody knows yet which of them should be. None can be added with an old code either.
    let report = json!({ "accepted_serial": 0, "low_disk": false });
    let hello = json!({ "random": "00".repeat(32), "proof": "00".repeat(32) });
    for m in [&old, &kept] {
        for r in [
            m.get(policy).await.unwrap(),
            m.get("/api/v1/root/ssh/work?wait=0").await.unwrap(),
            m.post("/api/v1/root/report", &report).await.unwrap(),
            m.post("/api/v1/root/enrol", &hello).await.unwrap(),
        ] {
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);
            assert!(r.body.contains("database_behind"), "{}", r.body);
        }
    }
    assert_eq!(
        restored::machines_text(&w.store).await.unwrap(),
        "Machines in this copy: old, kept. Remove any that should no longer be there."
    );

    let s = w.restored_without("", "1").await.unwrap();
    assert_eq!(s.machines, 1);
    let r = old.get(policy).await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    let r = kept.get(policy).await.unwrap();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(w.count(waiting).await, 0);
    assert_eq!(
        w.count("SELECT count(*) FROM host_codes WHERE sealed IS NOT NULL")
            .await,
        0
    );
    assert_eq!(
        w.count("SELECT count(*) FROM events WHERE kind = 'host.removed'")
            .await,
        2
    );
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_machine_is_heard_while_the_copy_is_only_unchecked() {
    let mut w = World::new().await;
    w.up().await;
    let (_, m) = machine(&w, 1, "box").await;
    w.down().await;
    w.kv.lock().unwrap().sealed = true;
    w.store = kh_server::db::open(&w.cfg.database_path()).await.unwrap();
    w.up().await;
    assert!(w.state().await.waiting_since.is_some());
    let report = json!({ "accepted_serial": 0, "low_disk": false });
    let r = m.post("/api/v1/root/report", &report).await.unwrap();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}
