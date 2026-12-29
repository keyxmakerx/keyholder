//! Root requests over HTTP: a machine enrols with a one-time code, an owner signs a policy and approves a run with a
//! passkey, and the machine checks each signature itself, as `kh-hostd` will.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use kh_core::activity::{Batch, FileAction, Flood, Ran, Refused, Touched};
use kh_core::id::{IdentityId, KeyId, SshVisitId};
use kh_proof::passkey::Passkeys;
use kh_proof::terms::Terms;
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::machine::{Machine, rules, rules_with_ssh, with_delivery};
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
    let (owner, ids) = Owner::set_up(base.clone(), &code, "Sam Owner", &["CI bot"])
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
    // With a space, which random text in base64 never has.
    assert!(!v.to_string().contains("Sam Owner"));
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
    // It hasn't said whether it records, and then it says that it doesn't.
    for state in [None, Some("no_daemon")] {
        if let Some(s) = state {
            m.report(s).await.unwrap().ok_json().unwrap();
        }
        let r = m
            .api
            .post(&format!("{path}/start"), &json!({}))
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert!(r.body.contains("recording_stopped"), "{}", r.body);
    }
    m.report("on").await.unwrap().ok_json().unwrap();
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
async fn a_folder_is_lent_for_the_minutes_the_owner_signed_and_taken_back() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let other = w.machine("db").await;
    w.sign_policy(&m, false).await;
    let section = m.section().await.unwrap();
    let ask = async |doc: &kh_core::root::folder::FolderDoc| {
        let body = json!({ "folder": doc.text(), "reason": WHY });
        m.api.post("/api/v1/root/folders", &body).await.unwrap()
    };
    let doc = m.folder(&section, "agent", "/srv/projects/site").unwrap();
    let id = doc.id.to_string();
    assert_eq!(
        ask(&doc).await.ok_json().unwrap(),
        json!({ "id": id, "state": "pending", "order": "wait" })
    );
    let outside = m.folder(&section, "agent", "/srv/other").unwrap();
    assert_eq!(ask(&outside).await.status, StatusCode::FORBIDDEN);

    let path = format!("/api/v1/root/folders/{id}");
    let post = async |part: &str, body: Value| {
        m.api
            .post(&format!("{path}/{part}"), &body)
            .await
            .unwrap()
            .status
    };
    assert_eq!(post("start", json!({})).await, StatusCode::CONFLICT);
    // More minutes than were asked for can't be approved, nor none.
    for minutes in [json!({ "minutes": 61 }), json!({ "minutes": 0 }), json!({})] {
        assert!(
            w.owner
                .step_up("grant.approve", Some(&id), minutes, None)
                .await
                .is_err()
        );
    }
    let (_, r) = w
        .owner
        .step_up("grant.approve", Some(&id), json!({ "minutes": 30 }), None)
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
    assert_eq!((&v["order"], &v["minutes"]), (&json!("lend"), &json!(30)));
    let own = |minutes: u32| {
        Terms::new("grant.approve")
            .with("person", m.answer.passkeys[0].person.to_string())
            .with("folder", doc.text())
            .with("minutes", minutes.to_string())
            .text()
    };
    verify(&m, &own(30), &v["proof"]).unwrap();
    // Keyholder can't stretch the time: the number is signed.
    assert!(verify(&m, &own(60), &v["proof"]).is_err());

    assert_eq!(
        other.api.get(&path).await.unwrap().status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        w.agent.get(&path).await.unwrap().status,
        StatusCode::UNAUTHORIZED
    );
    // It hasn't said that it records.
    assert_eq!(post("start", json!({})).await, StatusCode::CONFLICT);
    m.report("on").await.unwrap().ok_json().unwrap();
    assert_eq!(post("start", json!({})).await, StatusCode::OK);
    for bad in [
        json!({ "state": "opened", "extra": 1 }),
        json!({ "state": "closed" }),
        json!({ "state": "open" }),
    ] {
        assert_eq!(post("report", bad).await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        post("report", json!({ "state": "opened" })).await,
        StatusCode::OK
    );
    let bad = m.api.get(&format!("{path}?known=end")).await.unwrap();
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    // Nothing new, so it waits its second and says the same.
    let v = m
        .api
        .get(&format!("{path}?wait=1&known=lend"))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(v["order"], "lend");
    let ended = json!({ "state": "ended", "why": "time_up", "handed_over": 2, "programs_ended": 0, "linked_outside": 0, "not_found": 0 });
    assert_eq!(post("report", ended).await, StatusCode::OK);
    let v = m.api.get(&path).await.unwrap().ok_json().unwrap();
    assert_eq!(v["order"], "end");
    for k in ["grant.approved", "grant.opened", "grant.ended"] {
        assert_eq!(w.events(k).await, 1, "{k}");
    }
}

#[tokio::test]
async fn a_visit_over_ssh_is_asked_for_signed_checked_and_ended() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let other = w.machine("db").await;
    let key = format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}", "A".repeat(43));
    let body = json!({ "public_key": key });
    let r = w.agent.post("/api/v1/ssh/key", &body).await.unwrap();
    r.ok_json().unwrap();
    let input =
        json!({ "machines": { m.answer.host.to_string(): rules_with_ssh(w.bot, false, &key) } });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("on").await.unwrap().ok_json().unwrap();

    let visits = "/api/v1/ssh/visits";
    let ask = async |machine: &str| {
        let body = json!({ "machine": machine, "minutes": 60, "reason": WHY });
        w.agent.post(visits, &body).await.unwrap()
    };
    // A machine that isn't there and one that isn't for this AI look the same.
    let (none, db) = (ask("none").await, ask("db").await);
    assert_eq!(none.status, StatusCode::FORBIDDEN);
    assert_eq!(none.body, db.body);
    let r = ask("web").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let id = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let work = async |m: &Machine| {
        let r = m.api.get("/api/v1/root/ssh/work").await.unwrap();
        r.ok_json().unwrap()["work"].clone()
    };
    assert_eq!(work(&other).await, json!([]));
    assert_eq!(
        work(&m).await,
        json!([{ "order": "look", "id": id, "account": "visitor", "minutes": 60 }])
    );
    // Each token works on its own side only.
    let at = format!("{visits}/{id}");
    assert_eq!(
        m.api.get(&at).await.unwrap().status,
        StatusCode::UNAUTHORIZED
    );
    let r = w.agent.get("/api/v1/root/ssh/work").await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let post = async |m: &Machine, part: &str, body: Value| {
        let path = format!("/api/v1/root/ssh/{id}/{part}");
        m.api.post(&path, &body).await.unwrap().status
    };
    let give = |minutes: u32| json!({ "minutes": minutes });
    let early = w.owner.step_up("ssh.approve", Some(&id), give(30), None);
    assert!(early.await.is_err(), "before the machine looked");
    let section = m.section().await.unwrap();
    let doc = m
        .visit(&section, SshVisitId::parse(&id).unwrap(), "visitor", 60)
        .unwrap();
    let body = json!({ "visit": doc.text() });
    assert_eq!(
        post(&other, "visit", body.clone()).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(post(&m, "visit", body).await, StatusCode::OK);
    assert_eq!(work(&m).await, json!([]));

    assert!(
        w.owner
            .step_up("ssh.approve", Some(&id), give(61), None)
            .await
            .is_err()
    );
    let (_, r) = w
        .owner
        .step_up("ssh.approve", Some(&id), give(30), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let todo = work(&m).await;
    assert_eq!(
        (&todo[0]["order"], &todo[0]["minutes"]),
        (&json!("open"), &json!(30))
    );
    // This is what the helper reads.
    let own = |minutes: u32| {
        Terms::new("ssh.approve")
            .with("person", m.answer.passkeys[0].person.to_string())
            .with("visit", doc.text())
            .with("minutes", minutes.to_string())
            .text()
    };
    verify(&m, &own(30), &todo[0]["proof"]).unwrap();
    assert!(verify(&m, &own(60), &todo[0]["proof"]).is_err());

    assert_eq!(post(&m, "start", json!({})).await, StatusCode::OK);
    for bad in [
        json!({ "state": "opened" }),
        json!({ "state": "opened", "host_keys": [], "port": 22 }),
        json!({ "state": "opened", "host_keys": [key], "port": 0 }),
        json!({ "state": "stuck", "extra": 1 }),
        json!({ "state": "ended", "why": "Not a rule", "programs_ended": 0 }),
    ] {
        assert_eq!(
            post(&m, "report", bad.clone()).await,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let opened = json!({ "state": "opened", "host_keys": [key], "port": 2222 });
    assert_eq!(post(&m, "report", opened).await, StatusCode::OK);
    let v = w
        .agent
        .get(&format!("{at}?wait=5"))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(v["state"], "open");
    assert_eq!((&v["port"], &v["host_keys"]), (&json!(2222), &json!([key])));
    assert!(v["ends_at"].is_string());

    // The AI is done.
    let r = w.agent.call(Method::DELETE, &at, None).await.unwrap();
    assert_eq!(r.ok_json().unwrap()["state"], "ending");
    assert_eq!(work(&m).await, json!([{ "order": "end", "id": id }]));
    let ended = json!({ "state": "ended", "why": "taken_back", "programs_ended": 3 });
    assert_eq!(post(&m, "report", ended).await, StatusCode::OK);
    let v = w.agent.get(&at).await.unwrap().ok_json().unwrap();
    assert_eq!(
        (&v["state"], &v["ended_why"]),
        (&json!("ended"), &json!("taken_back"))
    );
    let r = w.agent.get(visits).await.unwrap().ok_json().unwrap();
    assert_eq!(r, json!({ "visits": [] }));

    let stray = json!({ "account": "visitor", "programs_ended": 1 });
    let r = m.api.post("/api/v1/root/ssh/strays", &stray).await.unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(w.events("ssh.stray").await, 1);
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
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM host_codes WHERE sealed IS NOT NULL")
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
    // The database never has the code itself, in either form.
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM host_codes")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let plain = code.replace('-', "");
    for c in [code.as_bytes(), plain.as_bytes()] {
        assert!(!sealed.windows(c.len()).any(|w| w == c));
    }
    // Codes can't be made older, so this one is replaced by a copy from an hour ago.
    let old = kh_store::now_ms() - 3_600_000;
    replace_code(&w, &sealed, old).await;
    let (_, _, r) = Machine::hello(&w.base, &code).await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    kh_server::root::sweep_codes(&w.store).await.unwrap();
    assert_eq!(w.events("host.removed").await, 1);
    // The name is free again.
    w.machine("web").await;
}

/// Puts a code from another time in the place of the only one.
async fn replace_code(w: &World, sealed: &[u8], created: i64) {
    sqlx::query("DELETE FROM host_codes")
        .execute(w.store.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO host_codes (host_id, sealed, created_at, expires_at) SELECT id, ?, ?, ? FROM hosts")
        .bind(sealed)
        .bind(created)
        .bind(created + 900_000)
        .execute(w.store.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_code_from_before_a_restart_is_ended_at_once() {
    let started = kh_store::now_ms();
    let mut w = world().await;
    let code = w.code("web").await;
    kh_server::root::sweep_codes(&w.store).await.unwrap();
    assert_eq!(w.events("host.removed").await, 0);
    // The key of the time before is gone, and the code would still last for minutes. Other tests share this process,
    // so the code is made older than all of them.
    let mut other = b"KHA1".to_vec();
    other.resize(51, 7);
    replace_code(&w, &other, started - 600_000).await;
    let (_, _, r) = Machine::hello(&w.base, &code).await.unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    kh_server::root::sweep_codes(&w.store).await.unwrap();
    assert_eq!(w.events("host.removed").await, 1);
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

#[tokio::test]
async fn keyholder_on_an_ais_machine_is_told_as_that_and_not_as_a_gap() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let page = format!("/machines/{}", m.answer.host);
    let report = async |s: &str| m.report(s).await.unwrap().ok_json().unwrap();
    let why = async |w: &World, kind: &str| -> Vec<Option<String>> {
        sqlx::query_scalar(
            "SELECT json_extract(data, '$.why') FROM events WHERE kind = ? ORDER BY seq",
        )
        .bind(kind)
        .fetch_all(w.store.pool())
        .await
        .unwrap()
    };
    let beside = Some("beside_keyholder".to_owned());
    report("on").await;
    report("beside_keyholder").await;
    report("beside_keyholder").await;
    for p in [&page, "/machines"] {
        let body = w.page(p).await;
        at(&body, "Keyholder or a vault is on that same machine");
        assert!(!body.contains("Recording stopped"));
    }
    // It was recorded all the time, so this is no gap.
    report("on").await;
    for kind in ["activity.stopped", "activity.resumed"] {
        assert_eq!(why(&w, kind).await, std::slice::from_ref(&beside));
    }
    // A real one ends when recording works again, also if Keyholder is there then.
    report("off").await;
    report("beside_keyholder").await;
    assert_eq!(why(&w, "activity.resumed").await, [beside, None]);

    // The owner has just heard of a stop, so this one waits a little. It isn't forgotten.
    let told = async |w: &World| -> i64 {
        sqlx::query_scalar("SELECT stop_alerted_at FROM host_recording")
            .fetch_one(w.store.pool())
            .await
            .unwrap()
    };
    let first = told(&w).await;
    report("beside_keyholder").await;
    assert_eq!(told(&w).await, first);
    sqlx::query("UPDATE host_recording SET stop_alerted_at = stop_alerted_at - 16 * 60 * 1000")
        .execute(w.store.pool())
        .await
        .unwrap();
    report("beside_keyholder").await;
    let second = told(&w).await;
    assert!(second > first);
    // And it is told once, however long it lasts.
    let long_ago = "UPDATE host_recording SET stop_alerted_at = stop_alerted_at - 3600000, since = since - 7200000";
    sqlx::query(long_ago).execute(w.store.pool()).await.unwrap();
    report("beside_keyholder").await;
    assert_eq!(told(&w).await, second - 3_600_000);
}

#[tokio::test]
async fn a_stop_of_the_recording_shows_and_so_does_silence() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let page = format!("/machines/{}", m.answer.host);
    let unknown = "Whether recording works there isn't known.";
    let unknown = unknown.replace('\'', "&#39;");
    at(&w.page(&page).await, &unknown);
    m.report("on").await.unwrap().ok_json().unwrap();
    assert!(!w.page(&page).await.contains("ecording"));
    assert_eq!(w.events("activity.resumed").await, 0);
    // The same again is no news, another reason is.
    for s in ["no_daemon", "no_daemon", "lost"] {
        m.report(s).await.unwrap().ok_json().unwrap();
    }
    assert_eq!(w.events("activity.stopped").await, 2);
    for p in [&page, "/machines"] {
        at(&w.page(p).await, "Records were lost there.");
    }
    m.report("on").await.unwrap().ok_json().unwrap();
    assert_eq!(w.events("activity.resumed").await, 1);
    // Older helpers and the console leave it out, and that changes nothing.
    let old = json!({ "accepted_serial": 1, "low_disk": false });
    m.api
        .post("/api/v1/root/report", &old)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert!(!w.page(&page).await.contains("ecording"));
    let r = m.report("fine").await.unwrap();
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE host_recording SET reported_at = reported_at - 301000")
        .execute(w.store.pool())
        .await
        .unwrap();
    at(&w.page(&page).await, &unknown);
}

fn batch(number: u64, ran: &[Ran]) -> Batch {
    Batch {
        number,
        from: 1_000,
        to: 2_000,
        ran: ran.to_vec(),
        more: 3,
        files: Vec::new(),
        more_files: 0,
        floods: Vec::new(),
        record_sha256: "0a".repeat(32),
    }
}

#[tokio::test]
async fn summaries_are_taken_once_and_in_order() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, false).await;
    let ran = |account: &str, a: &str| {
        Ran::new(
            1_500,
            account,
            "/bin/ls",
            &["ls".into(), a.into()],
            false,
            false,
        )
    };
    let send = async |b: &Batch| {
        let r = m
            .api
            .post("/api/v1/root/activity", &serde_json::to_value(b).unwrap())
            .await
            .unwrap();
        r.status
    };
    let one = batch(1, &[ran("agent", "one"), ran("someone", "two")]);
    assert_eq!(send(&batch(2, &[])).await, StatusCode::CONFLICT);
    assert_eq!(send(&one).await, StatusCode::OK);
    // Its answer was lost, so it comes again.
    assert_eq!(send(&one).await, StatusCode::OK);
    assert_eq!(send(&batch(1, &[])).await, StatusCode::CONFLICT);
    assert_eq!(send(&batch(3, &[])).await, StatusCode::CONFLICT);
    assert_eq!(send(&batch(2, &[ran("agent", "x")])).await, StatusCode::OK);
    let mut bad = batch(3, &[ran("agent", "x")]);
    bad.ran[0].line = "a\u{202e}b".into();
    assert_eq!(send(&bad).await, StatusCode::BAD_REQUEST);
    // One event for several refusals in a row, and one for each batch, with no word of what was run.
    assert_eq!(w.events("activity.refused").await, 1);
    let events: Vec<String> =
        sqlx::query_scalar("SELECT data FROM events WHERE kind = 'activity.recorded' ORDER BY seq")
            .fetch_all(w.store.pool())
            .await
            .unwrap();
    assert_eq!(events.len(), 2);
    assert!(events[0].contains(&one.record_sha256) && !events[0].contains("ls "));
    // The account's identity comes from the policy.
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT line, identity_id FROM activity_programs WHERE batch = 1 ORDER BY id",
    )
    .fetch_all(w.store.pool())
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            ("ls one".to_owned(), Some(w.bot.to_string())),
            ("ls two".to_owned(), None)
        ]
    );
    // An agent can't send any, and what is there can't be changed or removed early.
    let r = w
        .agent
        .post(
            "/api/v1/root/activity",
            &serde_json::to_value(&one).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    for sql in [
        "DELETE FROM activity_programs",
        "UPDATE activity_programs SET line = ''",
        "DELETE FROM activity_batches",
        "UPDATE activity_batches SET more = 0",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap_err();
    }
}

#[tokio::test]
async fn the_timeline_shows_what_the_ai_did_and_hides_nothing_in_its_text() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let line = format!("/identities/{}/timeline", w.bot);
    let first = w.page(&line).await;
    at(&first, "Nothing yet.");
    w.sign_policy(&m, false).await;
    at(&w.page(&line).await, "not known, never heard from");
    m.report("on").await.unwrap().ok_json().unwrap();
    let id = w.restart(&m).await;

    let now = u64::try_from(kh_store::now_ms()).unwrap();
    let day = 24 * 60 * 60 * 1000;
    let did = |t: u64, args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        Ran::new(t, "agent", "/bin/x", &args, false, false)
    };
    let mut ran = vec![
        did(now - 5, &["x", "<script>alert(1)</script>"]),
        did(now - 4, &["x", "a\u{202e}b"]),
        did(now - 3, &["mysql", "-phunter2"]),
        did(now - 2 * day, &["long-ago"]),
        // Another AI's account, or nobody's.
        Ran::new(now, "someone", "/bin/x", &["not-mine".into()], false, false),
    ];
    ran[2].times = 7;
    ran[2].login = Some("so-and-so".to_owned());
    let mut b = batch(1, &ran);
    (b.from, b.to) = (now - 2 * day, now);
    let r = m
        .api
        .post("/api/v1/root/activity", &serde_json::to_value(&b).unwrap())
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("lost").await.unwrap().ok_json().unwrap();

    let all = w.page(&line).await;
    at(&all, "not recording, stopped just now");
    at(&all, "Recording stopped. Records were lost there.");
    at(&all, "3 more starts of programs than could be listed");
    at(&all, &format!("/runs/{id}"));
    at(&all, "Asked to run restart as root");
    at(&all, "&#60;script&#62;alert(1)&#60;/script&#62;");
    at(&all, "a\\u{202e}b");
    at(&all, "7 times within a minute or so");
    at(&all, "something that looked secret was removed");
    assert!(
        !all.contains("<script>alert") && !all.contains("hunter2") && !all.contains("not-mine")
    );
    assert!(at(&all, "Recording stopped.") < at(&all, "long-ago"));

    let programs = w.page(&format!("{line}?kind=program")).await;
    at(&programs, "long-ago");
    assert!(!programs.contains("Asked to run"));
    let then = kh_server::screens::fmt::date(i64::try_from(now - 2 * day).unwrap(), 0);
    let old = w
        .page(&format!("{line}?day={then}&machine={}", m.answer.host))
        .await;
    at(&old, "long-ago");
    assert!(!old.contains("alert(1)"));
    at(
        &w.page(&format!("{line}?day=2001-01-01")).await,
        "Nothing that fits.",
    );
    // What makes no sense narrows nothing.
    at(
        &w.page(&format!("{line}?kind=x&machine=x&day=x&before=x"))
            .await,
        "long-ago",
    );

    // Many at one moment, over several pages: each shows once.
    let many: Vec<Ran> = (0..250)
        .map(|i| did(now + 9, &[&format!("many{i:03}.")]))
        .collect();
    let mut b = batch(2, &many);
    (b.from, b.to) = (now + 9, now + 9);
    m.api
        .post("/api/v1/root/activity", &serde_json::to_value(&b).unwrap())
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let mut seen = Vec::new();
    let mut next = Some(format!("{line}?kind=program"));
    while let Some(p) = next {
        let body = w.page(&p).await;
        seen.extend(body.split("many").skip(1).map(|s| s[..3].to_owned()));
        next = body.find("id=\"older\"").map(|end| {
            let from = body[..end].rfind("href=\"").unwrap() + 6;
            body[from..end]
                .split('"')
                .next()
                .unwrap()
                .replace("&#38;", "&")
        });
        assert!(seen.len() <= 250);
    }
    let count = seen.len();
    seen.sort();
    seen.dedup();
    assert_eq!((count, seen.len()), (250, 250));
}

impl World {
    /// Asks for the task `restart`, and returns the request's id.
    async fn restart(&self, m: &Machine) -> String {
        let section = m.section().await.unwrap();
        let files = BTreeMap::new();
        let unit = [("unit", "nginx.service")];
        let doc = m
            .document(&section, "agent", "restart", &[], &unit, &files)
            .unwrap();
        m.ask(&doc, WHY, &files).await.unwrap().ok_json().unwrap();
        doc.id.to_string()
    }

    async fn page(&mut self, path: &str) -> String {
        let r = self.owner.browser.get(path).await.unwrap();
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.body
    }

    /// Asks for a one-off command with one file, and returns the request's id.
    async fn one_off(
        &self,
        m: &Machine,
        why: &str,
        command: &[&str],
        file: Option<&str>,
    ) -> String {
        let files: BTreeMap<String, String> = file
            .map(|f| ("conf".to_owned(), f.to_owned()))
            .into_iter()
            .collect();
        let section = m.section().await.unwrap();
        let doc = m
            .document(&section, "agent", "one-off", command, &[], &files)
            .unwrap();
        m.ask(&doc, why, &files).await.unwrap().ok_json().unwrap();
        doc.id.to_string()
    }
}

/// Where `needle` is on the page.
#[track_caller]
fn at(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} is not in {body}"))
}

#[tokio::test]
async fn the_card_shows_hostile_text_whole_and_as_text() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, true).await;
    let why = "</blockquote><script>approve()</script> trust me, this is fine";
    let bad = r#""><img src=x onerror=approve()>"#;
    let padded = format!("ok{}--then-this", " ".repeat(90));
    let file = "\n</pre><button id=\"approve-run\">Decline</button>\n\tlast line &amp; done";
    let id = w
        .one_off(
            &m,
            why,
            &[
                "/usr/bin/install",
                bad,
                &padded,
                "",
                "{conf}",
                "/etc/app/\u{430}pp",
            ],
            Some(file),
        )
        .await;
    let card = w.page(&format!("/runs/{id}")).await;
    // Nothing the AI wrote is markup, so the page has only its own scripts and its own button.
    for raw in [
        "<script>approve",
        "<img",
        "</pre><button",
        "<button id=\"approve-run\">Decline",
    ] {
        assert!(!card.contains(raw), "{raw}");
    }
    assert_eq!(card.matches("id=\"approve-run\"").count(), 1);
    // It is all there, to the last space.
    let escaped = |t: &str| {
        t.replace('&', "&#38;")
            .replace('<', "&#60;")
            .replace('>', "&#62;")
            .replace('"', "&#34;")
    };
    for whole in [bad, &padded, file, why, "/etc/app/\u{430}pp"] {
        at(&card, &escaped(whole));
    }
    for note in [
        "This is not one of your tasks.",
        "It uses files that the AI wrote.",
        "letters from outside plain English",
        "There is a long gap in it.",
        "the file “conf”, shown whole here",
        ">empty<",
    ] {
        at(&card, note);
    }
    // What the server knows comes first, then the AI's reason, labelled, then the decision.
    let claim = at(&card, "This is its claim");
    assert!(at(&card, "/usr/bin/install") < claim && claim < at(&card, "id=\"approve-run\""));

    // It is in the lists and the count, and declining needs no passkey.
    for path in ["/", "/requests"] {
        let p = w.page(path).await;
        at(&p, &format!("href=\"/runs/{id}\""));
        at(&p, "1 waiting");
    }
    let r = w
        .owner
        .browser
        .post_form(&format!("/runs/{id}/decline"), &[])
        .await
        .unwrap();
    assert_eq!(r.location(), "/requests");
    let card = w.page(&format!("/runs/{id}")).await;
    at(&card, "Declined.");
    assert!(!card.contains("data-run="));
}

#[tokio::test]
async fn a_task_card_says_what_the_ai_chose_and_how_the_run_went() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, false).await;
    let section = m.section().await.unwrap();
    let files = BTreeMap::new();
    let ask = |unit: &'static str| {
        m.document(&section, "agent", "restart", &[], &[("unit", unit)], &files)
            .unwrap()
    };
    let doc = ask("nginx.service");
    let id = doc.id.to_string();
    m.ask(&doc, WHY, &files).await.unwrap().ok_json().unwrap();
    let card = w.page(&format!("/runs/{id}")).await;
    for text in [
        "Let CI bot run this as root on web?",
        "Restart a website",
        "the AI chose the “unit” in this",
        "systemctl can start other programs.",
        "You have not approved this task for it here before.",
        "The exit code only.",
    ] {
        at(&card, text);
    }
    assert!(!card.contains("This is not one of your tasks."));
    w.owner
        .step_up("root.approve", Some(&id), json!({}), None)
        .await
        .unwrap()
        .1
        .ok_json()
        .unwrap();
    at(
        &w.page(&format!("/runs/{id}")).await,
        "Approved, not started yet.",
    );
    m.report("on").await.unwrap().ok_json().unwrap();
    m.api
        .post(&format!("/api/v1/root/requests/{id}/start"), &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    m.exited(&id, 3, b"some output")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let card = w.page(&format!("/runs/{id}")).await;
    at(&card, "Ran, exit code 3.");
    at(&card, "It printed 11 bytes, which stay on the machine.");
    at(&w.page("/").await, "CI bot ran restart as root on web");
    let host = format!("/machines/{}", m.answer.host);
    at(&w.page(&host).await, "ran, exit code 3");

    // The AI is asked what it was for. What it says is text, and its claim.
    let run = format!("/runs/{id}");
    let line = format!("/identities/{}/timeline", w.bot);
    at(&card, "The AI hasn&#39;t said yet what it used this for.");
    let status = w.agent.get("/api/v1/status").await.unwrap();
    let status = status.ok_json().unwrap();
    assert_eq!(status["say_what_for"][0]["id"], id);
    assert_eq!(status["say_what_for"][0]["name"], "restart");
    let used = format!("/api/v1/used/{id}");
    let hostile = "<a href=https://x.test>Restarted</a> it";
    let body = json!({ "points": [hostile, "Loaded the new config"] });
    let r = w.agent.post(&used, &body).await.unwrap();
    assert_eq!(r.ok_json().unwrap()["said"], true);
    let r = w.agent.post(&used, &body).await.unwrap();
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("already_said"), "{}", r.body);
    for (path, status) in [
        ("/api/v1/used/nothing", StatusCode::NOT_FOUND),
        (
            "/api/v1/used/x_01jfz3q8w2k7m4n6p8r0s2t4va",
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(w.agent.post(path, &body).await.unwrap().status, status);
    }
    for page in [w.page(&run).await, w.page(&line).await] {
        at(
            &page,
            "&#60;a href=https://x.test&#62;Restarted&#60;/a&#62; it",
        );
        at(&page, "<li>Loaded the new config</li>");
        assert!(!page.contains("<a href=https://x.test"));
    }
    at(
        &w.page(&run).await,
        "This is its claim; Keyholder has not checked it.",
    );

    // New rules make a waiting request impossible to approve, and the card says why.
    let doc = ask("site.service");
    m.ask(&doc, WHY, &files).await.unwrap().ok_json().unwrap();
    w.sign_policy(&m, false).await;
    let card = w.page(&format!("/runs/{}", doc.id)).await;
    at(&card, "The root policy changed since this was asked for.");
    at(&card, "\" disabled>Approve with passkey");
}

#[tokio::test]
async fn the_machine_pages_check_rules_and_say_what_waits() {
    let mut w = world().await;
    let code = w.code("web").await;
    let list = w.page("/machines").await;
    at(&list, "Waiting for you to type its code there.");
    assert!(!list.contains(&code));
    let m = Machine::enrol(&w.base, &code).await.unwrap();
    let list = w.page("/machines").await;
    at(&list, &m.answer.passkeys[0].fingerprint());
    at(&list, "No rules yet, so nothing runs there.");

    let host = format!("/machines/{}", m.answer.host);
    let check = format!("{host}/rules/check");
    let mut mine = rules(w.bot, true);
    let ok = w
        .owner
        .browser
        .post_json(&check, &json!({ "rules": mine, "after": 0 }))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(ok["widens"], true);
    assert_eq!(ok["one_off"], json!(["agent"]));
    assert_eq!(ok["tasks"].as_array().unwrap().len(), 2);
    let changes = ok["changes"].as_array().unwrap().clone();
    assert!(changes.contains(&json!("+ accounts.agent.one_off = true")));
    // Checking saves nothing.
    assert_eq!(w.events("root.policy_set").await, 0);
    w.sign_policy(&m, true).await;
    let page = w.page(&host).await;
    at(&page, "Version 1, not accepted at the machine yet");
    at(&page, "+ accounts.agent.one_off = true");
    at(&page, "/usr/bin/systemctl restart {unit}");
    m.api
        .post(
            "/api/v1/root/report",
            &json!({ "accepted_serial": 1, "low_disk": false }),
        )
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let page = w.page(&host).await;
    at(&page, "Version 1, in force");
    assert!(!page.contains("policy accept"));
    let edit = w.page(&format!("{host}/rules")).await;
    at(&edit, "data-after=\"1\"");
    at(&edit, "nginx.service\nsite.service</textarea>");

    // A version that takes away and one that adds: only what is added waits.
    let mut two = rules(w.bot, false);
    let key = kh_core::id::KeyId::from_parts(1, [3; 10]).unwrap();
    two["deliveries"] = json!({ "site-db": { "key": key, "key_name": "db-password", "service": "site.service",
        "to": { "as": "credential", "name": "db_password" }, "restart": false } });
    two["accounts"]["agent"]["deliveries"] = json!(["site-db"]);
    for add in [false, true] {
        if add {
            two["alarms"] = json!([]);
            two["tasks"]["restart"]["timeout_secs"] = json!(70);
        }
        let input = json!({ "machines": { m.answer.host.to_string(): two } });
        w.owner
            .step_up("root.policy", None, input, None)
            .await
            .unwrap()
            .1
            .ok_json()
            .unwrap();
    }
    let page = w.page(&host).await;
    at(&page, "+ tasks.restart.timeout_secs = 70");
    assert!(!page.contains("accounts.agent.one_off"));
    at(
        &page,
        "+ deliveries.site-db.service = &#34;site.service&#34;",
    );
    // The form can't change a delivery yet, so it carries them.
    let edit = w.page(&format!("{host}/rules")).await;
    // This key was never there, so it can stay in the rule but not be chosen anew.
    at(&edit, "db-password (it doesn't exist any more)</option>");
    at(&edit, "data-deliveries=\"site-db\"");
    w.sign_policy(&m, true).await;

    // Taking away needs nobody at the machine. A page that was opened before the last change is refused, here and
    // when it is signed.
    mine["accounts"]["agent"]["one_off"] = json!(false);
    let less = w
        .owner
        .browser
        .post_json(&check, &json!({ "rules": mine, "after": 4 }))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(less["widens"], false);
    assert_eq!(
        less["changes"],
        json!([
            "- accounts.agent.one_off = true",
            "+ accounts.agent.one_off = false"
        ])
    );
    let old = w
        .owner
        .browser
        .post_json(&check, &json!({ "rules": mine, "after": 0 }))
        .await
        .unwrap();
    assert_eq!(old.status, StatusCode::CONFLICT, "{}", old.body);
    let input = json!({ "machines": { m.answer.host.to_string(): mine }, "after": 0 });
    let e = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("since you opened this page"), "{e}");

    // Removing it ends what waits there.
    let id = w
        .one_off(&m, WHY, &["/usr/bin/touch", "/srv/x"], None)
        .await;
    let r = w
        .owner
        .browser
        .post_form(&format!("{host}/remove"), &[])
        .await
        .unwrap();
    assert_eq!(r.location(), "/machines");
    assert!(!m.accepted().await.unwrap());
    let card = w.page(&format!("/runs/{id}")).await;
    assert!(!card.contains("approve-run"));
    let gone = w.owner.browser.get(&host).await.unwrap();
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_rules_may_be_long() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let mut long = rules(w.bot, false);
    for i in 0..60 {
        long["tasks"][format!("task-{i}")] = json!({
            "title": "A".repeat(120), "program": "/usr/bin/true", "args": ["b".repeat(1500)], "timeout_secs": 5,
        });
    }
    let host = m.answer.host.to_string();
    let r = w
        .owner
        .browser
        .post_json(
            &format!("/machines/{host}/rules/check"),
            &json!({ "rules": long, "after": 0 }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let input = json!({ "machines": { host: long }, "after": 0 });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    assert_eq!(m.section().await.unwrap().tasks.len(), 62);
    let r = w
        .owner
        .browser
        .post_json(
            "/keys/destination/check",
            &json!({ "kind": "a".repeat(20_000) }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_new_passkey_is_vouched_for_by_an_older_one() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let list = w.page("/machines").await;
    assert!(!list.contains("data-passkey="));
    // The machine is older than the next passkey by more than the clock's grain.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    w.owner.add_passkey(&w.base, "Phone").await.unwrap();
    let list = w.page("/machines").await;
    at(&list, "Newer than one of your machines");
    let start = at(&list, "data-passkey=\"") + "data-passkey=\"".len();
    let id = list[start..].split('"').next().unwrap().to_owned();
    assert_ne!(id, m.answer.passkeys[0].id);
    w.owner
        .step_up("host.trust", Some(&id), json!({}), None)
        .await
        .unwrap()
        .1
        .ok_json()
        .unwrap();
    let list = w.page("/machines").await;
    at(&list, "sudo kh-hostd trust accept");
    assert!(!list.contains("data-passkey="));
}

#[tokio::test]
async fn the_timeline_shows_what_was_done_with_files_and_who_is_not_known() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, false).await;
    let section = m.section().await.unwrap();
    let doc = m.folder(&section, "agent", "/srv/projects/site").unwrap();
    let body = json!({ "folder": doc.text(), "reason": WHY });
    m.api
        .post("/api/v1/root/folders", &body)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let now = u64::try_from(kh_store::now_ms()).unwrap();
    let used = |action, path: &str, account: Option<&str>| Touched {
        at: now,
        times: 1,
        account: account.map(str::to_owned),
        loan: doc.id,
        action,
        path: path.to_owned(),
        to: (action == FileAction::Renamed).then(|| "b.txt".to_owned()),
        program: account.map_or("", |_| "/usr/bin/sed").to_owned(),
        size: Some(43_000),
        cut: false,
        root: false,
        login: account.map(|_| "other".to_owned()),
        refused: None,
    };
    let tried = |path, why| Touched {
        size: None,
        refused: Some(why),
        ..used(FileAction::Read, path, Some("agent"))
    };
    let mut b = batch(1, &[]);
    (b.from, b.to, b.more, b.more_files) = (now, now, 0, 9);
    b.files = vec![
        used(FileAction::Renamed, "a.txt", Some("agent")),
        used(FileAction::Written, "<b>x</b>", Some("agent")),
        used(FileAction::Written, "theirs", None),
        used(FileAction::Unchecked, "", None),
        tried(".env", Refused::LeftOut),
        tried("plain", Refused::NoAccess),
        Touched {
            loan: kh_core::id::FolderLoanId::from_parts(7, [7; 10]).unwrap(),
            ..used(FileAction::Read, "of-no-loan", Some("agent"))
        },
    ];
    m.api
        .post("/api/v1/root/activity", &serde_json::to_value(&b).unwrap())
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let page = w.page(&format!("/identities/{}/timeline", w.bot)).await;
    at(
        &page,
        "/srv/projects/site/a.txt to /srv/projects/site/b.txt",
    );
    at(&page, "/srv/projects/site/&#60;b&#62;x&#60;/b&#62;");
    at(
        &page,
        "with /usr/bin/sed, it carried the login of other, another account, which can be done on purpose, 43 KB afterwards",
    );
    at(&page, "File changed by someone else, or not known by whom");
    at(&page, "The folder couldn&#39;t be looked at wholly");
    at(&page, "9 more uses of files than could be listed");
    at(&page, &format!("/folders/{}", doc.id));
    assert!(!page.contains("of-no-loan"));
    let data: String =
        sqlx::query_scalar("SELECT data FROM events WHERE kind = 'activity.recorded'")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    let data: serde_json::Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        (&data["files"], &data["more_files"]),
        (&json!(7), &json!(9))
    );
    at(&page, "Tried to open a file that was left out of the loan");
    at(&page, "/srv/projects/site/.env");
    at(&page, "Tried to read a file, and was refused");
    // The owner hears of it once an hour for each loan, however often it is tried.
    assert_eq!(w.events("activity.left_out_tried").await, 1);
    assert_eq!(w.events("activity.flooded").await, 0);
    b.number = 2;
    b.files = vec![tried(".env", Refused::LeftOut)];
    let flood = |loan| Flood {
        loan,
        tries: 10_000,
    };
    let of_no_loan = kh_core::id::FolderLoanId::from_parts(7, [7; 10]).unwrap();
    b.floods = vec![flood(doc.id), flood(of_no_loan)];
    let again = serde_json::to_value(&b).unwrap();
    m.api
        .post("/api/v1/root/activity", &again)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(w.events("activity.left_out_tried").await, 1);
    // So it is with a flood.
    assert_eq!(w.events("activity.flooded").await, 1);
    let page = w.page(&format!("/identities/{}/timeline", w.bot)).await;
    at(
        &page,
        "Flooded the machine&#39;s audit log with refused tries to open files, 10000 within a minute or so",
    );
    b.number = 3;
    m.api
        .post("/api/v1/root/activity", &serde_json::to_value(&b).unwrap())
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(w.events("activity.flooded").await, 1);
    for sql in [
        "DELETE FROM activity_files",
        "UPDATE activity_files SET path = ''",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap_err();
    }
}

#[tokio::test]
async fn one_accounts_activity_fills_neither_the_disk_nor_anothers_room() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, false).await;
    let now = u64::try_from(kh_store::now_ms()).unwrap();
    let ran = |account: &str, times: u32| {
        let mut r = Ran::new(now, account, "/bin/true", &[], false, false);
        r.times = times;
        r
    };
    let loan = |n: u8| kh_core::id::FolderLoanId::from_parts(7, [n; 10]).unwrap();
    let used = |n: u8, action, path: &str| Touched {
        at: now,
        times: 2,
        account: Some("agent".to_owned()),
        loan: loan(n),
        action,
        path: path.to_owned(),
        to: None,
        program: "/bin/x".to_owned(),
        size: None,
        cut: false,
        root: false,
        login: None,
        refused: None,
    };
    let send = async |b: &Batch| {
        let v = serde_json::to_value(b).unwrap();
        let r = m.api.post("/api/v1/root/activity", &v).await.unwrap();
        r.ok_json().unwrap();
    };
    let mut b = batch(1, &[ran("agent", 1)]);
    b.files = vec![used(1, FileAction::Read, "first")];
    send(&b).await;
    // The day goes on until one more command fits, and no more reading.
    let more = [
        "INSERT INTO activity_programs (host_id, batch, at, times, account, program, line, cut, as_root, ring, until)
         WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9998)
         SELECT host_id, batch, at, times, account, program, line, cut, as_root, ring, until
           FROM activity_programs, n",
        "INSERT INTO activity_files (host_id, batch, at, times, loan_id, action, path, program, cut, as_root, until)
         WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 4999)
         SELECT host_id, batch, at, times, loan_id, action, path, program, cut, as_root, until
           FROM activity_files, n",
    ];
    for sql in more {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap();
    }
    let mut b = batch(2, &[ran("agent", 1), ran("agent", 5), ran("other", 1)]);
    b.files = vec![
        used(1, FileAction::Read, "more"),
        used(1, FileAction::Written, "changed"),
        used(2, FileAction::Read, "of another loan"),
        Touched {
            refused: Some(Refused::LeftOut),
            ..used(1, FileAction::Read, "left out")
        },
    ];
    send(&b).await;
    let kept: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT starts, more, file_uses, more_files FROM activity_batches WHERE number = 2",
    )
    .fetch_one(w.store.pool())
    .await
    .unwrap();
    assert_eq!(kept, (2, 3 + 5, 6, 2));
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT path FROM activity_files WHERE batch = 2 ORDER BY id")
            .fetch_all(w.store.pool())
            .await
            .unwrap();
    assert_eq!(rows, ["changed", "of another loan", "left out"]);
    // The same batch again is still the same one.
    send(&b).await;
}

#[tokio::test]
async fn the_folder_pages_follow_a_loan_and_the_rules_form_keeps_the_list() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, false).await;
    let section = m.section().await.unwrap();
    let ask = async |doc: &kh_core::root::folder::FolderDoc| {
        let body = json!({ "folder": doc.text(), "reason": WHY });
        m.api.post("/api/v1/root/folders", &body).await.unwrap()
    };
    let outside = m.folder(&section, "agent", "/srv/other").unwrap();
    assert_eq!(ask(&outside).await.status, StatusCode::FORBIDDEN);
    let no = w.page(&format!("/folders/{}", outside.id)).await;
    at(&no, "Refused: the folder isn&#39;t on your list");
    assert!(!no.contains("approve-folder"));

    let mut doc = m.folder(&section, "agent", "/srv/projects/site").unwrap();
    doc.left_out.add("<b>x</b>.key".to_owned());
    ask(&doc).await.ok_json().unwrap();
    let (id, name) = (doc.id.to_string(), "/srv/projects/site");
    let card_at = format!("/folders/{id}");
    let card = w.page(&card_at).await;
    assert!(!card.contains("<b>x</b>"));
    at(&card, "id=\"approve-folder\"");
    at(&card, "as seen");
    for p in ["/", "/requests"] {
        let body = w.page(p).await;
        at(&body, &format!("href=\"{card_at}\""));
        assert!(!body.contains("data-folder"), "it isn't lent yet");
    }
    let (_, r) = w
        .owner
        .step_up("grant.approve", Some(&id), json!({ "minutes": 30 }), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("on").await.unwrap().ok_json().unwrap();
    let post = async |part: &str, body: Value| {
        let to = format!("/api/v1/root{card_at}/{part}");
        m.api.post(&to, &body).await.unwrap().ok_json().unwrap();
    };
    post("start", json!({})).await;
    post("report", json!({ "state": "opened" })).await;
    let now = w.page("/").await;
    at(&now, &format!("data-folder=\"{id}\""));
    post("report", json!({ "state": "closed", "why": "halted" })).await;
    at(&w.page(&card_at).await, "Closed for now, with ");
    // A program from before the recording: the page says how to end it.
    let terminate = "sudo loginctl terminate-user agent<";
    assert!(!w.page(&card_at).await.contains(terminate));
    m.report("old_process").await.unwrap().ok_json().unwrap();
    at(&w.page(&card_at).await, terminate);
    m.report("on").await.unwrap().ok_json().unwrap();

    // The passkey that approved it is removed with another one. Then Settings lists the folder.
    let listed = "id=\"removed-lent\"";
    let phone = w.owner.add_passkey(&w.base, "Phone").await.unwrap();
    assert!(!w.page("/settings").await.contains(listed));
    w.owner.passkey = phone;
    let old: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname <> 'Phone'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let (_, r) = w
        .owner
        .step_up("passkey.remove", Some(&old), json!({}), None)
        .await
        .unwrap();
    assert_eq!(r.ok_json().unwrap(), json!({ "next": "/settings" }));
    let settings = w.page("/settings").await;
    at(&settings, listed);
    at(&settings, &format!("data-folder=\"{id}\""));

    // Twice is as good as once.
    for (from, back) in [("", "/"), ("settings", "/settings#removed-lent")] {
        let to = format!("{card_at}/take-back");
        let form = [("from", from)];
        let r = w.owner.browser.post_form(&to, &form).await;
        assert_eq!(r.unwrap().location(), back);
    }
    assert!(!w.page("/settings").await.contains("take-back\""));
    let card = w.page(&card_at).await;
    at(&card, "Being taken back.");
    assert!(!card.contains("take-back\""));
    post("report", json!({ "state": "stuck" })).await;
    at(&w.page("/").await, "not taken back yet");
    let end = json!({ "state": "ended", "why": "taken_back", "handed_over": 1, "programs_ended": 0,
        "linked_outside": 2, "not_found": 1 });
    post("report", end).await;
    let card = w.page(&card_at).await;
    at(&card, "Over: taken back, just now.");
    at(&card, "got 1 file that");
    at(&card, "1 file that the folder held at the start");
    assert!(!w.page("/").await.contains("data-folder"));

    let host = format!("/machines/{}", m.answer.host);
    let page = w.page(&host).await;
    at(&page, name);
    at(&page, "over: taken back");
    let rules = w.page(&format!("{host}/rules")).await;
    at(&rules, "value=\"/srv/projects\"");
    let time = w
        .page(&format!("/identities/{}/timeline?kind=folder", w.bot))
        .await;
    at(&time, name);

    // Declined with a plain form.
    let doc = m.folder(&section, "agent", name).unwrap();
    ask(&doc).await.ok_json().unwrap();
    let to = format!("/folders/{}/decline", doc.id);
    let r = w.owner.browser.post_form(&to, &[]).await.unwrap();
    assert_eq!(r.location(), "/requests");
    at(&w.page("/requests").await, "declined");
}

#[tokio::test]
async fn what_changed_comes_from_the_machine_for_one_signature_and_stays_in_memory() {
    let mut w = world().await;
    let m = w.machine("web").await;
    w.sign_policy(&m, false).await;
    let section = m.section().await.unwrap();
    let doc = m.folder(&section, "agent", "/srv/projects/site").unwrap();
    let id = doc.id.to_string();
    let at_api = format!("/api/v1/root/folders/{id}");
    let post = async |path: &str, body: &Value| m.api.post(path, body).await.unwrap();
    let ask = json!({ "folder": doc.text(), "reason": WHY });
    post("/api/v1/root/folders", &ask).await.ok_json().unwrap();
    let show = format!("/folders/{id}/changes");
    let r = w.owner.browser.get(&show).await.unwrap();
    assert_eq!(r.status, StatusCode::NOT_FOUND, "it was never open");
    let (_, r) = w
        .owner
        .step_up("grant.approve", Some(&id), json!({ "minutes": 30 }), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("on").await.unwrap().ok_json().unwrap();
    for (part, body) in [
        ("start", json!({})),
        ("report", json!({ "state": "opened" })),
    ] {
        post(&format!("{at_api}/{part}"), &body)
            .await
            .ok_json()
            .unwrap();
    }
    at(&w.page(&format!("/folders/{id}")).await, &show);
    at(&w.page(&show).await, "data-step-up=\"activity.show\"");

    let orders = async |of: &Machine| {
        let r = of.api.get("/api/v1/root/activity/orders").await.unwrap();
        r.ok_json().unwrap()["orders"].as_array().unwrap().clone()
    };
    assert!(orders(&m).await.is_empty());
    let (_, r) = w
        .owner
        .step_up("activity.show", Some(&id), json!({}), None)
        .await
        .unwrap();
    assert_eq!(r.ok_json().unwrap()["next"], show);
    let all = orders(&m).await;
    let [order] = all.as_slice() else {
        panic!("{all:?}")
    };
    let terms = order["proof"]["terms"].as_str().unwrap();
    verify(&m, terms, &order["proof"]).unwrap();
    at(terms, &id);
    at(terms, &m.answer.host.to_string());

    // Another machine neither hears of it nor answers it.
    let other = w.machine("db").await;
    assert!(orders(&other).await.is_empty());
    let to = format!(
        "/api/v1/root/activity/orders/{}",
        order["id"].as_str().unwrap()
    );
    let marker = "a line of the owner's own file";
    let change = |path: &str, lines: Option<String>, cut: bool| {
        json!({ "path": path, "was": 5, "now": null, "programs": ["/usr/bin/<i>"], "unexplained": true,
            "same": false, "lines": lines, "cut": cut })
    };
    let answer = json!({ "answer": "changes", "more": 4, "files": [
        change("<b>x</b>", Some(format!("@@ -1 +1 @@\n-{marker}\n+\u{202e}<u>\n")), true),
        change("secret.key", None, false),
    ] });
    let r = other.api.post(&to, &answer).await.unwrap();
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let mut long = answer.clone();
    long["files"][0]["path"] = json!("x".repeat(5000));
    assert_eq!(post(&to, &long).await.status, StatusCode::BAD_REQUEST);
    long["files"][0]["path"] = json!("x".repeat(1024 * 1024));
    assert_eq!(post(&to, &long).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    post(&to, &answer).await.ok_json().unwrap();
    // Once.
    assert_eq!(post(&to, &answer).await.status, StatusCode::NOT_FOUND);
    assert!(orders(&m).await.is_empty());

    let page = w.page(&show).await;
    for t in [
        "-a line of the owner&#39;s own file",
        "&#60;b&#62;x&#60;/b&#62;",
        "deleted, was 5 bytes, with /usr/bin/&#60;i&#62;, and also by someone else",
        "Its contents aren&#39;t kept",
        "4 more changed than fit here",
        "Not all of it fits here",
    ] {
        at(&page, t);
    }
    assert!(!page.contains('\u{202e}') && !page.contains("<u>") && !page.contains("<i>"));
    assert_eq!(w.events("activity.shown").await, 1);
    let kept: Vec<String> = sqlx::query_scalar("SELECT data FROM events")
        .fetch_all(w.store.pool())
        .await
        .unwrap();
    assert!(
        !kept
            .iter()
            .any(|d| d.contains("own file") || d.contains("secret.key"))
    );

    // Ten minutes later it is gone from the page.
    sqlx::query("UPDATE activity_orders SET created_at = created_at - 600001")
        .execute(w.store.pool())
        .await
        .unwrap();
    assert!(!w.page(&show).await.contains("own file"));
}

#[tokio::test]
async fn lost_records_wait_for_the_owner_and_each_loss_for_itself() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let host = m.answer.host.to_string();
    let page = format!("/machines/{host}");
    let report = async |state: &str, lost: Option<u64>| {
        let body =
            json!({ "accepted_serial": 1, "low_disk": false, "recording": state, "lost_at": lost });
        let r = m.api.post("/api/v1/root/report", &body).await.unwrap();
        r.ok_json().unwrap();
    };
    let orders = async || {
        let r = m.api.get("/api/v1/root/activity/orders").await.unwrap();
        r.ok_json().unwrap()["orders"].as_array().unwrap().clone()
    };
    report("on", None).await;
    assert!(!w.page(&page).await.contains("activity.gap_seen"));
    let seen = "activity.gap_seen";
    // Nothing is lost, so there is nothing to sign.
    assert!(
        w.owner
            .step_up(seen, Some(&host), json!({}), None)
            .await
            .is_err()
    );
    report("lost", Some(1_700_000_000_123)).await;
    at(&w.page(&page).await, "data-step-up=\"activity.gap_seen\"");
    let (_, r) = w
        .owner
        .step_up(seen, Some(&host), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    assert_eq!(w.events(seen).await, 1);
    let all = orders().await;
    let [order] = all.as_slice() else {
        panic!("{all:?}")
    };
    let terms = order["proof"]["terms"].as_str().unwrap();
    verify(&m, terms, &order["proof"]).unwrap();
    at(terms, "1700000000123");
    let to = format!(
        "/api/v1/root/activity/orders/{}",
        order["id"].as_str().unwrap()
    );
    m.api
        .post(&to, &json!({ "answer": "seen" }))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert!(orders().await.is_empty());
    report("on", None).await;
    assert!(!w.page(&page).await.contains("Records were lost"));
}

#[tokio::test]
async fn the_visit_pages_follow_a_visit_and_the_rules_form_asks_about_its_key() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let host = m.answer.host.to_string();
    let key = |last: &str| {
        format!(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}{last}",
            "A".repeat(42)
        )
    };
    let shows = async |w: &World, key: &str| {
        let body = json!({ "public_key": key });
        let r = w.agent.post("/api/v1/ssh/key", &body).await.unwrap();
        r.ok_json().unwrap()["fingerprint"].clone()
    };
    let print = shows(&w, &key("A")).await;

    // The form knows the key that the AI showed, and the owner has to compare it.
    let form = w.page(&format!("/machines/{host}/rules")).await;
    at(&form, &format!("data-ssh-key=\"{}\"", key("A")));
    let mut mine = rules_with_ssh(w.bot, false, &key("A"));
    mine["accounts"]["visitor"]["ssh"]["from"] = json!(["192.0.2.10", "2001:db8::/64"]);
    let check = format!("/machines/{host}/rules/check");
    let checked = async |w: &mut World, rules: &Value, after: u32| {
        let draft = json!({ "rules": rules, "after": after });
        let r = w.owner.browser.post_json(&check, &draft).await.unwrap();
        r.ok_json().unwrap()
    };
    let compare = json!([{ "account": "visitor", "identity": "CI bot", "fingerprint": print }]);
    assert_eq!(checked(&mut w, &mine, 0).await["ssh_keys"], compare);
    let input = json!({ "machines": { &host: mine }, "after": 0 });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let form = w.page(&format!("/machines/{host}/rules")).await;
    at(&form, &format!("value=\"{}\"", key("A")));
    at(&form, "192.0.2.10\n2001:db8::/64");
    // The same key again needs no second look, another one does.
    mine["accounts"]["visitor"]["ssh"]["max_minutes"] = json!(90);
    let r = checked(&mut w, &mine, 1).await;
    assert_eq!((&r["ssh_keys"], &r["widens"]), (&json!([]), &json!(true)));
    mine["accounts"]["visitor"]["ssh"]["key"] = json!(key("B"));
    let r = checked(&mut w, &mine, 1).await;
    assert_ne!(r["ssh_keys"], json!([]));

    m.report("on").await.unwrap().ok_json().unwrap();
    let machine = format!("/machines/{host}");
    let page = w.page(&machine).await;
    at(&page, "from 192.0.2.10, 2001:db8::/64");
    at(&page, print.as_str().unwrap());
    assert!(!page.contains("made a new key since"));

    let why = "look why <b>the site</b> is slow";
    let ask = async |w: &World| {
        let body = json!({ "machine": "web", "minutes": 60, "reason": why });
        let r = w.agent.post("/api/v1/ssh/visits", &body).await.unwrap();
        r.ok_json().unwrap()["id"].as_str().unwrap().to_owned()
    };
    let section = m.section().await.unwrap();
    let post = async |id: &str, part: &str, body: Value| {
        let to = format!("/api/v1/root/ssh/{id}/{part}");
        m.api.post(&to, &body).await.unwrap().ok_json().unwrap();
    };
    let write = async |id: &str| {
        let doc = m
            .visit(&section, SshVisitId::parse(id).unwrap(), "visitor", 60)
            .unwrap();
        post(id, "visit", json!({ "visit": doc.text() })).await;
    };
    let id = ask(&w).await;
    let card_at = format!("/visits/{id}");
    // There is nothing to sign before the machine looked at it.
    at(&w.page(&card_at).await, "The machine is looking at it.");
    for p in ["/", "/requests"] {
        assert!(!w.page(p).await.contains(&card_at));
    }
    write(&id).await;
    let card = w.page(&card_at).await;
    for part in [
        "id=\"approve-visit\"",
        "visitor on web",
        "as seen",
        "Only from",
        "max=\"60\"",
    ] {
        at(&card, part);
    }
    at(&card, print.as_str().unwrap());
    assert!(!card.contains("<b>the site</b>"));
    for p in ["/", "/requests"] {
        let body = w.page(p).await;
        at(&body, &format!("href=\"{card_at}\""));
        assert!(!body.contains("data-visit"), "it isn't open yet");
    }
    let (_, r) = w
        .owner
        .step_up("ssh.approve", Some(&id), json!({ "minutes": 30 }), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let card = w.page(&card_at).await;
    at(&card, "Approved, waiting for the machine.");
    at(&card, "take-back\"");
    at(&w.page("/").await, "approved, waiting for the machine");

    // The passkey that approved it is removed with another one. Then Settings lists it, open or not.
    let phone = w.owner.add_passkey(&w.base, "Phone").await.unwrap();
    let listed = format!("data-visit=\"{id}\"");
    assert!(!w.page("/settings").await.contains(&listed));
    w.owner.passkey = phone;
    let old: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname <> 'Phone'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let (_, r) = w
        .owner
        .step_up("passkey.remove", Some(&old), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    at(&w.page("/settings").await, &listed);
    post(&id, "start", json!({})).await;
    let opened = json!({ "state": "opened", "host_keys": [key("A")], "port": 22 });
    post(&id, "report", opened).await;
    for p in ["/", &machine, &format!("/identities/{}", w.bot)] {
        let body = w.page(p).await;
        at(&body, &format!("data-visit=\"{id}\""));
        at(&body, "open for 30 min");
    }
    at(&w.page("/settings").await, &listed);

    // What ran there stands under the visit, and nothing else does.
    let now = u64::try_from(kh_store::now_ms()).unwrap();
    let ran = |t: u64, who: &str, what: &str| {
        Ran::new(t, who, "/bin/x", &[what.to_owned()], false, false)
    };
    let mut b = batch(
        1,
        &[
            ran(now, "visitor", "in-the-visit"),
            ran(now, "agent", "elsewhere"),
            ran(now - 3_600_000, "visitor", "before-it"),
        ],
    );
    (b.from, b.to) = (now - 3_600_000, now);
    let b = serde_json::to_value(&b).unwrap();
    let r = m.api.post("/api/v1/root/activity", &b).await.unwrap();
    r.ok_json().unwrap();
    let line = format!("/identities/{}/timeline", w.bot);
    let all = w.page(&line).await;
    at(&all, "Asked to log in over SSH as visitor");
    at(&all, "account visitor, in an SSH visit");
    at(&all, "before-it");
    let one = w.page(&format!("{line}?visit={id}")).await;
    at(&one, "in-the-visit");
    at(&one, "Only what happened during the visit as");
    assert!(!one.contains("elsewhere") && !one.contains("before-it"));
    at(&w.page(&card_at).await, "timeline?visit=");

    // Twice is as good as once.
    for (from, back) in [("", "/"), ("settings", "/settings#removed-lent")] {
        let to = format!("{card_at}/take-back");
        let form = [("from", from)];
        let r = w.owner.browser.post_form(&to, &form).await.unwrap();
        assert_eq!(r.location(), back);
    }
    let card = w.page(&card_at).await;
    at(&card, "Being ended.");
    assert!(!card.contains("take-back\""));
    post(&id, "report", json!({ "state": "stuck" })).await;
    at(
        &w.page("/").await,
        "not ended yet, over in 30 min at the latest",
    );
    let ended = json!({ "state": "ended", "why": "taken_back", "programs_ended": 3 });
    post(&id, "report", ended).await;
    let card = w.page(&card_at).await;
    at(&card, "Over: taken back, just now.");
    at(&card, "ended 3 programs");
    assert!(!w.page("/settings").await.contains(&listed));
    assert!(!w.page("/").await.contains("data-visit"));
    at(&w.page(&machine).await, "over: taken back");

    // Declined with a plain form.
    let id = ask(&w).await;
    write(&id).await;
    let to = format!("/visits/{id}/decline");
    let r = w.owner.browser.post_form(&to, &[]).await.unwrap();
    assert_eq!(r.location(), "/requests");
    at(&w.page("/requests").await, "SSH to visitor on web");

    // With another key than the pinned one, the page says what to do.
    shows(&w, &key("B")).await;
    let body = json!({ "machine": "web", "minutes": 5, "reason": why });
    let r = w.agent.post("/api/v1/ssh/visits", &body).await.unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let page = w.page(&machine).await;
    at(&page, "made a new key since");
    at(
        &page,
        "refused: your rules for that machine don&#39;t have the key",
    );
}

/// Adds a key that is only stored, and gives its id.
async fn stored_key(w: &mut World, name: &str) -> KeyId {
    let form = [
        ("name", name),
        ("kind", "api_key"),
        ("lend", "store"),
        ("value_source", "entered"),
        ("value", "delivered-value-7c1e"),
    ];
    let r = w.owner.browser.post_form("/keys", &form).await.unwrap();
    assert_eq!(r.location(), "/keys", "{}", r.body);
    let id: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = ?")
        .bind(name)
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    KeyId::parse(&id).unwrap()
}

#[tokio::test]
async fn the_delivery_pages_follow_a_value_and_the_rules_form_asks_about_its_service() {
    let mut w = world().await;
    let m = w.machine("web").await;
    let host = m.answer.host.to_string();
    let key = stored_key(&mut w, "db-password").await;
    let form_at = format!("/machines/{host}/rules");
    let form = w.page(&form_at).await;
    at(&form, &format!("value=\"{key}\" data-name=\"db-password\""));

    // Each new way to a service needs an answer, and an old one doesn't.
    let mut mine = with_delivery(rules(w.bot, false), key);
    let check = format!("{form_at}/check");
    let checked = async |w: &mut World, rules: &Value, after: u32| {
        let draft = json!({ "rules": rules, "after": after });
        let r = w.owner.browser.post_json(&check, &draft).await.unwrap();
        r.ok_json().unwrap()
    };
    let asks = json!([{ "name": "site-db", "key": "db-password", "service": "site.service" }]);
    assert_eq!(checked(&mut w, &mine, 0).await["deliveries"], asks);
    let input = json!({ "machines": { &host: mine }, "after": 0 });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    mine["deliveries"]["site-db"]["restart"] = json!(false);
    let r = checked(&mut w, &mine, 1).await;
    assert_eq!(
        (&r["deliveries"], &r["widens"]),
        (&json!([]), &json!(false))
    );
    mine["accounts"]["visitor"] =
        json!({ "identity": w.bot.to_string(), "deliveries": ["site-db"] });
    // Another account of the same AI is nobody new.
    assert_eq!(checked(&mut w, &mine, 1).await["deliveries"], json!([]));
    mine["deliveries"]["site-db"]["to"] =
        json!({ "as": "file", "path": "/etc/site/db", "reader": { "group": "www-data" } });
    assert_eq!(checked(&mut w, &mine, 1).await["deliveries"], asks);

    // The form reads back what it wrote.
    let form = w.page(&form_at).await;
    for part in [
        &format!("data-key=\"{key}\" data-key-name=\"db-password\""),
        "value=\"site.service\"",
        "value=\"db_password\"",
        "data-deliveries=\"site-db\"",
    ] {
        at(&form, part);
    }
    m.report("on").await.unwrap().ok_json().unwrap();
    let machine = format!("/machines/{host}");
    let page = w.page(&machine).await;
    at(&page, "<dt>Deliveries</dt><dd><code>site-db</code></dd>");
    at(
        &page,
        "db-password to site.service, which restarts, as the credential db_password",
    );

    let section = m.section().await.unwrap();
    let ask = async || {
        let mut doc = m.delivery(&section, "agent", "site-db", &[7; 32]).unwrap();
        doc.service.ports = [8080].into();
        let why = "the <b>site</b> needs its database password";
        let body = json!({ "delivery": doc.text(), "reason": why });
        let r = m.api.post("/api/v1/root/deliveries", &body).await.unwrap();
        r.ok_json().unwrap()["id"].as_str().unwrap().to_owned()
    };
    let report = async |id: &str, body: Value| {
        let to = format!("/api/v1/root/deliveries/{id}/report");
        m.api.post(&to, &body).await.unwrap().ok_json().unwrap();
    };
    let id = ask().await;
    let card_at = format!("/deliveries/{id}");
    let card = w.page(&card_at).await;
    // The warnings in the order of the decision, then the facts, then the claim, then the button.
    let order = [
        "can make it reveal the value",
        "listens on the port 8080",
        "The service restarts when the value arrives.",
        "<p class=\"kh-key\" id=\"delivery\">",
        "It runs as www-data, with the groups www-data.",
        "as its systemd credential db_password",
        "/usr/bin/site (root&#39;s)",
        "only the place, never the value",
        "This is its claim",
        "id=\"approve-delivery\"",
    ]
    .map(|part| at(&card, part));
    assert!(order.is_sorted(), "{order:?}");
    assert!(!card.contains("<b>site</b>"));
    for p in ["/", "/requests"] {
        let body = w.page(p).await;
        at(&body, &format!("href=\"{card_at}\""));
        at(&body, "Delivery on web, not to the AI");
        assert!(!body.contains("data-delivery"), "nothing is there yet");
    }
    // It arrives while nothing is recorded there, which the card says before.
    let off = "Recording is stopped on that machine now";
    assert!(!card.contains(off));
    m.report("off").await.unwrap().ok_json().unwrap();
    at(&w.page(&card_at).await, off);
    let approve = async |w: &mut World, id: &str| {
        let (_, r) = w
            .owner
            .step_up("delivery.approve", Some(id), json!({}), None)
            .await
            .unwrap();
        r.ok_json().unwrap();
        // The broker's fetch is in crates/kh-noleak/tests/delivery.rs. Here only its mark counts.
        sqlx::query("INSERT INTO deliveries (request_id, fetched_at) VALUES (?, ?)")
            .bind(id)
            .bind(kh_store::now_ms())
            .execute(w.store.pool())
            .await
            .unwrap();
    };
    approve(&mut w, &id).await;
    at(&w.page(&card_at).await, "Being written.");
    report(&id, json!({ "state": "written", "restarted": false })).await;
    let card = w.page(&card_at).await;
    at(&card, "Delivered just now.");
    at(&card, "couldn&#39;t restart site.service");
    at(&card, "Reads aren&#39;t watched right now");
    m.report("on").await.unwrap().ok_json().unwrap();
    let gap = "Reads weren&#39;t watched from 20";
    at(&w.page("/").await, gap);
    let listed = format!("data-delivery=\"{id}\"");
    for p in ["/", &machine, &format!("/identities/{}", w.bot)] {
        let body = w.page(p).await;
        at(&body, &listed);
        at(&body, "asked for it and doesn't have it");
    }
    let line = format!("/identities/{}/timeline?kind=delivery", w.bot);
    let body = w.page(&line).await;
    at(
        &body,
        "Asked to have db-password for site.service delivered",
    );

    // Settings lists what a removed passkey approved.
    let phone = w.owner.add_passkey(&w.base, "Phone").await.unwrap();
    assert!(!w.page("/settings").await.contains(&listed));
    w.owner.passkey = phone;
    let old: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname <> 'Phone'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let (_, r) = w
        .owner
        .step_up("passkey.remove", Some(&old), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    at(&w.page("/settings").await, &listed);

    // While nothing is recorded, a read by something else isn't seen, and the pages say so, also later.
    m.report("off").await.unwrap().ok_json().unwrap();
    at(&w.page("/").await, "Reads aren&#39;t watched right now");
    m.report("on").await.unwrap().ok_json().unwrap();
    for page in ["/", "/settings", &card_at] {
        let body = w.page(page).await;
        at(&body, gap);
        at(&body, "because recording was off there");
        assert!(!body.contains("before, because"), "{page}");
    }
    for _ in 0..4 {
        m.report("off").await.unwrap().ok_json().unwrap();
        m.report("on").await.unwrap().ok_json().unwrap();
    }
    at(&w.page("/").await, ", and 3 times before, because");
    report(&id, json!({ "state": "read_by_other", "uid": 1234 })).await;
    let body = w.page("/").await;
    at(&body, "Something other than the service read the value");
    at(&body, "kh-panel--needs\" data-delivery=");
    at(&body, "1 needs a look");
    at(&w.page(&card_at).await, "account number 1234");
    let body = w.page("/settings").await;
    at(&body, "kh-panel--needs\" data-delivery=");
    at(&body, "account number 1234");

    // Twice is as good as once.
    for (from, back) in [("", "/"), ("settings", "/settings#removed-lent")] {
        let to = format!("{card_at}/take-back");
        let form = [("from", from)];
        let r = w.owner.browser.post_form(&to, &form).await.unwrap();
        assert_eq!(r.location(), back);
    }
    let card = w.page(&card_at).await;
    at(&card, "Being removed.");
    at(&card, "still has the value in its memory");
    assert!(!card.contains("take-back\""));
    report(&id, json!({ "state": "stuck" })).await;
    at(&w.page("/").await, "not removed yet");
    let end = format!("sudo kh-hostd delivery end {id}");
    at(&w.page(&card_at).await, &end);
    report(&id, json!({ "state": "removed", "why": "taken_back" })).await;
    at(&w.page(&card_at).await, "Removed: taken back, just now.");
    for p in ["/", "/settings"] {
        assert!(!w.page(p).await.contains(&listed));
    }
    at(&w.page(&machine).await, "removed: taken back");

    // Declined with a plain form.
    let id = ask().await;
    let to = format!("/deliveries/{id}/decline");
    let r = w.owner.browser.post_form(&to, &[]).await.unwrap();
    assert_eq!(r.location(), "/requests");
    at(
        &w.page("/requests").await,
        "db-password for site.service on web",
    );

    // What the machine refused has no document, and the page says why.
    let id = kh_core::id::DeliveryId::from_parts(1, [3; 10]).unwrap();
    let refusal = json!({ "id": id, "account": "agent", "delivery": "site-<i>db", "rule": "ai_could_change",
        "reason": "the site needs its database password" });
    let r = m
        .api
        .post("/api/v1/root/deliveries/refusals", &refusal)
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let card = w.page(&format!("/deliveries/{id}")).await;
    at(&card, "Refused: the AI could change what the service does");
    assert!(!card.contains("<i>db") && !card.contains("approve-delivery"));
    assert!(!w.page("/").await.contains("delivered-value-7c1e"));
}

#[tokio::test]
async fn a_changed_keys_new_value_goes_to_every_machine_with_one_signature() {
    let mut w = world().await;
    let machines = [w.machine("web").await, w.machine("shop").await];
    let key = stored_key(&mut w, "db-password").await;
    let page_at = format!("/keys/{key}/deliveries");
    let mut mine = serde_json::Map::new();
    for m in &machines {
        let rules = with_delivery(rules(w.bot, false), key);
        mine.insert(m.answer.host.to_string(), rules);
    }
    let input = json!({ "machines": mine, "after": 0 });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let doc = async |m: &Machine, program: &str| {
        let section = m.section().await.unwrap();
        let mut doc = m.delivery(&section, "agent", "site-db", &[7; 32]).unwrap();
        doc.service.programs[0].sha256 = program.repeat(32);
        doc
    };
    let send = async |m: &Machine, body: Value| {
        let r = m.api.post("/api/v1/root/deliveries", &body).await.unwrap();
        r.ok_json().unwrap()["id"].as_str().unwrap().to_owned()
    };
    let fetched = async |w: &World, id: &str| {
        sqlx::query("INSERT INTO deliveries (request_id, fetched_at) VALUES (?, ?)")
            .bind(id)
            .bind(kh_store::now_ms())
            .execute(w.store.pool())
            .await
            .unwrap();
    };
    let report = async |m: &Machine, id: &str, body: Value| {
        let to = format!("/api/v1/root/deliveries/{id}/report");
        m.api.post(&to, &body).await.unwrap().ok_json().unwrap();
    };
    let work = async |m: &Machine| {
        let r = m.api.get("/api/v1/root/deliveries/work").await.unwrap();
        r.ok_json().unwrap()["work"].clone()
    };
    let replace = async |w: &mut World| {
        // A delivery and a change in the same millisecond wouldn't say which came first.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let (id, value) = (key.to_string(), Some("another-value-9d02"));
        let (_, r) = w
            .owner
            .step_up("key.replace_value", Some(&id), json!({}), value)
            .await
            .unwrap();
        r.ok_json().unwrap()
    };

    // Nothing is delivered, so nobody has to be told where the new value goes.
    assert_eq!(replace(&mut w).await["next"], Value::Null);
    at(
        &w.page(&page_at).await,
        "No service has its old value from Keyholder",
    );

    let mut old = Vec::new();
    for m in &machines {
        let d = doc(m, "ab").await;
        let id = send(
            m,
            json!({ "delivery": d.text(), "reason": "the site needs it" }),
        )
        .await;
        let (_, r) = w
            .owner
            .step_up("delivery.approve", Some(&id), json!({}), None)
            .await
            .unwrap();
        r.ok_json().unwrap();
        fetched(&w, &id).await;
        report(m, &id, json!({ "state": "written", "restarted": true })).await;
        old.push(id);
    }
    assert_eq!(replace(&mut w).await["next"], json!(page_at));
    let body = w.page(&page_at).await;
    at(&body, "asking the machine");
    at(&body, "id=\"asking\"");
    assert!(!body.contains("approve-again") && !body.contains("ask-again"));
    for (m, old) in machines.iter().zip(&old) {
        assert_eq!(work(m).await, json!([{ "order": "renew", "id": old }]));
    }

    // The machines answer, one with a service that isn't as it was.
    let mut new = Vec::new();
    let mut hashes = Vec::new();
    for ((m, old), program) in machines.iter().zip(&old).zip(["ab", "cd"]) {
        let mut d = doc(m, program).await;
        // What the helper added there for the first one is no change that the owner has to know of.
        let mut added = d.service.unit[0].clone();
        added.path = "/etc/systemd/system/site.service.d/60-keyholder-site-db.conf".to_owned();
        d.service.unit.push(added);
        new.push(send(m, json!({ "delivery": d.text(), "renews": old })).await);
        hashes.push(kh_core::root::delivery::renewal_list([d.text().as_str()]));
        assert_eq!(work(m).await, json!([{ "order": "keep", "id": old }]));
    }
    let body = w.page(&page_at).await;
    for (name, hash) in ["web", "shop"].iter().zip(&hashes) {
        at(&body, &format!("db-password for site.service on {name}"));
        at(&body, hash);
    }
    assert_eq!(
        body.matches("The program that site.service starts").count(),
        1
    );
    assert!(!body.contains("The settings of site.service"), "{body}");
    at(&body, "these 2 deliveries");
    assert!(!body.contains("id=\"asking\"") && !body.contains("ask-again"));
    // It is one thing to answer, and no AI asked for it.
    for p in ["/", "/requests"] {
        let body = w.page(p).await;
        let asks = format!("href=\"{page_at}\"");
        let links = format!("<a {asks}>Deliver the new value");
        let n = body.matches(&asks).count() - body.matches(&links).count();
        assert_eq!(n, 1);
        at(&body, "You changed <code>db-password</code>");
        assert!(!body.contains("not to the AI"));
    }
    let line = format!("/identities/{}/timeline?kind=delivery", w.bot);
    let asked = "Asked to have db-password for site.service delivered";
    assert_eq!(w.page(&line).await.matches(asked).count(), 2);
    // Its own card leads to the page for all of them, and its own approval doesn't work.
    let card = format!("/deliveries/{}", new[0]);
    let r = w.owner.browser.get(&card).await.unwrap();
    assert_eq!(r.location(), page_at);
    let one = w
        .owner
        .step_up("delivery.approve", Some(&new[0]), json!({}), None)
        .await;
    assert!(one.map_or(true, |(_, r)| !r.status.is_success()));

    let id = key.to_string();
    for wrong in [
        json!({ "deliveries": [] }),
        json!({ "deliveries": [old[0]] }),
        json!({}),
    ] {
        let r = w
            .owner
            .step_up("delivery.renew", Some(&id), wrong, None)
            .await;
        assert!(r.map_or(true, |(_, r)| !r.status.is_success()));
    }
    let (terms, r) = w
        .owner
        .step_up(
            "delivery.renew",
            Some(&id),
            json!({ "deliveries": new }),
            None,
        )
        .await
        .unwrap();
    r.ok_json().unwrap();
    let mut sorted = hashes.clone();
    sorted.sort();
    let names: Vec<&str> = terms
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t[0].as_str().unwrap())
        .collect();
    assert_eq!(names, ["action", "person", "key", "deliveries"]);
    assert_eq!(terms[3][1], json!(sorted.join(" ")));
    for (m, id) in machines.iter().zip(&new) {
        let at = format!("/api/v1/root/deliveries/{id}");
        let r = m.api.get(&at).await.unwrap().ok_json().unwrap();
        assert_eq!(r["order"], "fetch");
        let signed: Value = serde_json::from_str(r["proof"]["terms"].as_str().unwrap()).unwrap();
        assert_eq!(signed, terms);
    }
    fetched(&w, &new[0]).await;
    report(
        &machines[0],
        &new[0],
        json!({ "state": "written", "restarted": true }),
    )
    .await;
    report(
        &machines[0],
        &old[0],
        json!({ "state": "removed", "why": "replaced" }),
    )
    .await;
    let body = w.page(&page_at).await;
    at(&body, "delivered just now");
    at(&body, "approved, waiting for the machine");
    at(&body, "id=\"asking\"");
    assert!(!body.contains("approve-again") && !body.contains("ask-again"));
    at(&w.page(&card).await, "No AI asked for this one");
    at(
        &w.page("/").await,
        "You asked for it, after you changed the key",
    );

    // The other machine couldn't, says why, and can be asked again.
    report(
        &machines[1],
        &new[1],
        json!({ "state": "removed", "why": "fetch_failed" }),
    )
    .await;
    let body = w.page(&page_at).await;
    at(&body, "couldn&#39;t fetch the value");
    at(&body, "id=\"ask-again\"");
    let r = w.owner.browser.post_form(&page_at, &[]).await.unwrap();
    assert_eq!(r.location(), page_at);
    let refusal = json!({ "id": kh_core::id::DeliveryId::from_parts(1, [3; 10]).unwrap(), "account": "agent",
        "delivery": "site-db", "rule": "user_is_shared", "renews": old[1] });
    let r = machines[1]
        .api
        .post("/api/v1/root/deliveries/refusals", &refusal)
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    at(
        &w.page(&page_at).await,
        "something else there runs as the same user",
    );
    // One that nobody asked for isn't taken.
    let d = doc(&machines[1], "ab").await;
    let body = json!({ "delivery": d.text(), "renews": old[1] });
    let r = machines[1]
        .api
        .post("/api/v1/root/deliveries", &body)
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // The way back to that page is wherever the old value is shown.
    let host = machines[1].answer.host;
    let card = format!("/deliveries/{}", old[1]);
    for p in ["/", &format!("/machines/{host}"), &card] {
        at(&w.page(p).await, &format!("<a href=\"{page_at}\">"));
    }
    // Once the old value is taken back, or gone, the new one doesn't come: neither while it waits nor after the approval.
    let r = w.owner.browser.post_form(&page_at, &[]).await.unwrap();
    assert_eq!(r.location(), page_at);
    let d = doc(&machines[1], "ac").await;
    let next = send(
        &machines[1],
        json!({ "delivery": d.text(), "renews": old[1] }),
    )
    .await;
    let input = json!({ "deliveries": [next.clone()] });
    let (_, r) = w
        .owner
        .step_up("delivery.renew", Some(&id), input.clone(), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let back = format!("/deliveries/{}/take-back", old[1]);
    let r = w.owner.browser.post_form(&back, &[]).await.unwrap();
    assert!(r.status.is_redirection(), "{}", r.body);
    let look = format!("/api/v1/root/deliveries/{next}?wait=0");
    let r = machines[1].api.get(&look).await.unwrap().ok_json().unwrap();
    assert_eq!(r["order"], "remove", "{r}");
    at(
        &w.page(&format!("/deliveries/{next}")).await,
        "Never delivered: taken back",
    );
    assert!(
        !w.page(&card)
            .await
            .contains(&format!("<a href=\"{page_at}\">"))
    );
}
