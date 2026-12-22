//! Root requests over HTTP: a machine enrols with a one-time code, an owner signs a policy and approves a run with a
//! passkey, and the machine checks each signature itself, as `kh-hostd` will.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use kh_core::id::IdentityId;
use kh_proof::passkey::Passkeys;
use kh_proof::terms::Terms;
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::machine::{Machine, rules};
use kh_testkit::{Agent, FakeVault, Owner};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;

const WHY: &str = "restart it after the config change";

struct World {
    base: Url,
    store: kh_store::Store,
    owner: Owner,
    agent: Agent,
    bot: IdentityId,
}

async fn world() -> World {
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
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let lender = kh_lend::Lender::new(
        store.clone(),
        FakeVault::default(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending), None).unwrap();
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
    let (owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base.clone(), &ids[0].token).unwrap();
    let bot = IdentityId::parse(&agent.id().await.unwrap()).unwrap();
    World {
        base,
        store,
        owner,
        agent,
        bot,
    }
}

impl World {
    async fn code(&mut self, name: &str) -> String {
        let (_, r) = self
            .owner
            .step_up("host.enrol", None, json!({ "name": name }), None)
            .await
            .unwrap();
        r.ok_json().unwrap()["code"].as_str().unwrap().to_owned()
    }

    async fn machine(&mut self, name: &str) -> Machine {
        let code = self.code(name).await;
        Machine::enrol(&self.base, &code).await.unwrap()
    }

    async fn sign_policy(&mut self, m: &Machine, one_off: bool) -> Value {
        let input = json!({ "machines": { m.answer.host.to_string(): rules(self.bot, one_off) } });
        let (terms, r) = self
            .owner
            .step_up("root.policy", None, input, None)
            .await
            .unwrap();
        r.ok_json().unwrap();
        terms
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

/// Checks a proof the way a helper does: with the keys from enrolment, over terms it knows.
fn verify(m: &Machine, terms: &str, proof: &Value) -> Result<(), kh_proof::ProofError> {
    let keys = Passkeys::new(&m.answer.rp_id, Url::parse(&m.answer.origin).unwrap());
    let key = m
        .answer
        .passkeys
        .iter()
        .find(|k| k.id == proof["passkey"].as_str().unwrap())
        .unwrap();
    let mut nonce = [0; 32];
    hex::decode_to_slice(proof["nonce"].as_str().unwrap(), &mut nonce).unwrap();
    kh_proof::verify_proof(
        &keys,
        terms,
        &kh_proof::terms::terms_hash(terms),
        &nonce,
        proof["assertion"].as_str().unwrap(),
        &key.credential,
        true,
    )
}

#[tokio::test]
async fn a_run_is_signed_by_the_owner_and_checked_by_the_machine() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let other = w.machine("db").await;
    assert_eq!(m.answer.name, "web");
    assert_eq!(m.answer.passkeys.len(), 1);
    let empty = m
        .api
        .get("/api/v1/root/policy")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(empty["policy"], Value::Null);
    w.sign_policy(&m, false).await;

    // The policy: its signature is good, it names this machine's section by hash, and not the other one's rules.
    let v = m
        .api
        .get("/api/v1/root/policy")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let proof = &v["policy"]["proof"];
    verify(&m, proof["terms"].as_str().unwrap(), proof).unwrap();
    let section = m.section().await.unwrap();
    let want = json!([
        "section",
        format!("{} {}", section.host, hex::encode(section.hash()))
    ]);
    let terms: Value = serde_json::from_str(proof["terms"].as_str().unwrap()).unwrap();
    assert!(terms.as_array().unwrap().contains(&want), "{terms}");
    assert!(!v.to_string().contains("Sam"));
    let theirs = other.section().await.unwrap();
    assert!(theirs.accounts.is_empty() && theirs.tasks.is_empty());

    let files = BTreeMap::new();
    let doc = m
        .document(
            &section,
            "agent",
            "restart",
            &[],
            &[("unit", "nginx.service")],
            &files,
        )
        .unwrap();
    let asked = m.ask(&doc, WHY, &files).await.unwrap().ok_json().unwrap();
    let id = doc.id.to_string();
    assert_eq!(asked, json!({ "id": id, "state": "pending" }));
    let path = format!("/api/v1/root/requests/{id}");
    let early = m
        .api
        .post(&format!("{path}/start"), &json!({}))
        .await
        .unwrap();
    assert_eq!(early.status, StatusCode::CONFLICT);

    let (_, r) = w
        .owner
        .step_up("root.approve", Some(&id), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let v = m
        .api
        .get(&format!("{path}?wait=5"))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(v["state"], "approved");
    // The helper builds the terms from its own document, never from what Keyholder sends.
    let own = |doc: &kh_core::root::run::RunDoc| {
        Terms::new("root.approve")
            .with("person", m.answer.passkeys[0].person.to_string())
            .with("run", doc.text())
            .text()
    };
    verify(&m, &own(&doc), &v["proof"]).unwrap();
    let mut changed = doc.clone();
    changed.args[1] = "site.service".into();
    assert!(verify(&m, &own(&changed), &v["proof"]).is_err());

    // Another machine can't see it or start it.
    let r = other.api.get(&path).await.unwrap();
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    m.api
        .post(&format!("{path}/start"), &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    m.exited(&id, 0, b"done").await.unwrap().ok_json().unwrap();
    for k in [
        "host.enrolled",
        "root.policy_set",
        "root.approved",
        "root.ran",
    ] {
        assert!(w.events(k).await >= 1, "{k}");
    }
}

#[tokio::test]
async fn a_code_works_once_and_only_for_who_knows_it() {
    let mut w = world().await;
    let code = w.code("web").await;
    let (_, _, r) = Machine::hello(&w.base, "0000-0000-0000-0000")
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let m = Machine::enrol(&w.base, &code).await.unwrap();
    let (_, _, r) = Machine::hello(&w.base, &code).await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Neither the code nor the token is anywhere in the database.
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM host_codes WHERE code IS NOT NULL")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);
    let hash: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM hosts")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(hash.len(), 32);

    // A second machine can't take a name in use.
    assert!(
        w.owner
            .step_up("host.enrol", None, json!({ "name": "web" }), None)
            .await
            .is_err()
    );
    let person: String = sqlx::query_scalar("SELECT id FROM persons")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert!(m.accepted().await.unwrap());
    kh_server::root::remove_host(
        &w.store,
        m.answer.host,
        kh_core::id::PersonId::parse(&person).unwrap(),
    )
    .await
    .unwrap();
    assert!(!m.accepted().await.unwrap());
}

#[tokio::test]
async fn an_unused_code_runs_out() {
    let mut w = world().await;
    let code = w.code("web").await;
    // Codes can't be made older, so this one is replaced by a copy from an hour ago.
    let old = kh_store::now_ms() - 3_600_000;
    sqlx::query("DELETE FROM host_codes")
        .execute(w.store.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO host_codes (host_id, code, created_at, expires_at) SELECT id, ?, ?, ? FROM hosts")
        .bind(&code)
        .bind(old)
        .bind(old + 900_000)
        .execute(w.store.pool())
        .await
        .unwrap();
    let (_, _, r) = Machine::hello(&w.base, &code).await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    kh_server::root::sweep_codes(&w.store).await.unwrap();
    assert_eq!(w.events("host.removed").await, 1);
    // The name is free again.
    w.machine("web").await;
}

#[tokio::test]
async fn tokens_work_only_on_their_own_side() {
    let mut w = world().await;
    let m = w.machine("web").await;
    for (method, path) in [
        (Method::GET, "/api/v1/root/policy"),
        (Method::POST, "/api/v1/root/requests"),
        (Method::POST, "/api/v1/root/report"),
    ] {
        let r = w.agent.call(method, path, Some(&json!({}))).await.unwrap();
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let r = m.api.get("/api/v1/whoami").await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn root_step_ups_need_an_owner_and_user_verification() {
    let mut w = world().await;
    let m = w.machine("web").await;
    sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES ('require_user_verification', 'false')")
        .execute(w.store.pool())
        .await
        .unwrap();
    w.sign_policy(&m, true).await;
    let required: i64 =
        sqlx::query_scalar("SELECT uv_required FROM step_up_proofs WHERE action = 'root.policy'")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    assert_eq!(required, 1);

    // The only passkey can't vouch for itself.
    let key = m.answer.passkeys[0].id.clone();
    let (terms, r) = w
        .owner
        .step_up("host.trust", Some(&key), json!({}), None)
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(
        terms
            .to_string()
            .contains(&m.answer.passkeys[0].fingerprint())
    );

    sqlx::query("UPDATE persons SET role = 'approver'")
        .execute(w.store.pool())
        .await
        .unwrap();
    for (action, input) in [
        ("host.enrol", json!({ "name": "db" })),
        ("root.policy", json!({ "machines": {} })),
    ] {
        let e = w
            .owner
            .step_up(action, None, input, None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("403"), "{action}: {e}");
    }
}

#[tokio::test]
async fn a_bad_policy_is_refused_and_an_old_request_dies_with_its_policy() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let host = m.answer.host.to_string();
    let mut shell = rules(w.bot, false);
    shell["tasks"]["restart"]["program"] = json!("/bin/sh");
    let mut nobody = rules(w.bot, false);
    nobody["accounts"]["agent"]["identity"] = json!("i_01jfz3q8w2k7m4n6p8r0s2t4va");
    for (id, r) in [
        (host.as_str(), shell),
        (host.as_str(), nobody),
        ("h_01jfz3q8w2k7m4n6p8r0s2t4va", rules(w.bot, false)),
    ] {
        let input = json!({ "machines": { id: r } });
        assert!(
            w.owner
                .step_up("root.policy", None, input, None)
                .await
                .is_err()
        );
    }
    w.sign_policy(&m, false).await;
    let section = m.section().await.unwrap();
    let files = BTreeMap::new();
    let doc = m
        .document(
            &section,
            "agent",
            "restart",
            &[],
            &[("unit", "nginx.service")],
            &files,
        )
        .unwrap();
    m.ask(&doc, WHY, &files).await.unwrap().ok_json().unwrap();
    w.sign_policy(&m, false).await;
    let e = w
        .owner
        .step_up("root.approve", Some(&doc.id.to_string()), json!({}), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("policy changed"), "{e}");
}

#[tokio::test]
async fn a_nearly_full_disk_is_noted_once() {
    let mut w = world().await;
    let m = w.machine("web").await;
    for low in [true, true, false, true] {
        m.api
            .post(
                "/api/v1/root/report",
                &json!({ "accepted_serial": 1, "low_disk": low }),
            )
            .await
            .unwrap()
            .ok_json()
            .unwrap();
    }
    assert_eq!(w.events("host.low_disk").await, 2);
}
