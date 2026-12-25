//! The agent API end to end, through a real server on a local port: an owner set up with a
//! software passkey, an identity asking, the owner approving with a step-up, and the agent
//! reading, returning and being refused. The vault is kh-testkit's fake.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{Agent, FakeVault, Owner, open_ceiling};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;

struct Server {
    base: Url,
    vault: FakeVault,
    store: kh_store::Store,
    dir: std::path::PathBuf,
    lending: Arc<dyn kh_server::lending::Lending>,
}

async fn server() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let dir = std::env::temp_dir().join(format!("kh-api-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.clone()).unwrap();
    // The vault is fake, but Keyholder's token file is still the key for sealed alert URLs.
    let token = std::env::temp_dir().join(format!("kh-api-token-{}", ulid::Ulid::generate()));
    std::fs::write(&token, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file: token,
        data_dir: dir.clone(),
        timeout: std::time::Duration::from_secs(1),
    });
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let vault = FakeVault::default();
    let lender = kh_lend::Lender::new(
        store.clone(),
        vault.clone(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending.clone()), None).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Server {
        base: Url::parse(&origin).unwrap(),
        vault,
        store,
        dir,
        lending,
    }
}

async fn owner_and_agent(s: &Server) -> (Owner, Agent, String) {
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let id = agent.id().await.unwrap();
    (owner, agent, id)
}

const REASON: &str = "export the uptime dashboards for the backup";
const VALUE: &str = "grafana-value-5b7e-0c31-9d2a";

fn new_key_body() -> Value {
    json!({
        "service": "Grafana on the lab network",
        "kind": "api_key",
        "access": "read-only",
        "duration_secs": 600,
        "uses": 2,
        "reason": REASON,
    })
}

#[tokio::test]
async fn ask_approve_read_return() {
    let s = server().await;
    let (mut owner, agent, id) = owner_and_agent(&s).await;

    // A new identity's ceiling is closed.
    let r = agent
        .post("/api/v1/requests/new", &new_key_body())
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let e = r.json().unwrap();
    assert_eq!(e["error"]["code"], "refused");
    assert_eq!(e["error"]["refusal"]["rule"], "new_kind_not_allowed");
    assert!(e["error"]["request_id"].as_str().unwrap().starts_with("r_"));

    owner
        .set_ceiling(&id, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let who = agent
        .get("/api/v1/whoami")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(who["ceiling"]["new_key_kinds"], json!(["api_key"]));
    assert_eq!(who["lending"], json!({ "open": true, "halted": null }));
    assert_eq!(who["requests_per_hour"], 300);

    // Ask for a new key, approve it with a value, read it.
    let r = agent
        .post("/api/v1/requests/new", &new_key_body())
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let req = r.json().unwrap();
    let rid = req["id"].as_str().unwrap().to_owned();
    assert_eq!(r.location(), format!("/api/v1/requests/{rid}"));
    assert_eq!(req["state"], "pending");
    assert_eq!(req["asks"], "new");
    assert_eq!(req["new_key"]["access"], "read-only");

    let approved = owner
        .approve_new_key(&rid, 600, 2, "grafana-reader", "grafana.example", VALUE)
        .await
        .unwrap();
    assert_eq!(approved["state"], "active");
    let key_id = approved["key"].as_str().unwrap().to_owned();
    assert_eq!(s.vault.value(&key_id).as_deref(), Some(VALUE));

    let got = agent
        .get(&format!("/api/v1/requests/{rid}?wait=5"))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(got["state"], "approved");
    assert_eq!(got["approved"], json!({ "duration_secs": 600, "uses": 2 }));
    assert_eq!(got["loan"]["state"], "active");
    assert_eq!(got["key"]["name"], "grafana-reader");

    // The value is never handed to the agent: the old read route answers 410 and reads nothing.
    let read = agent
        .post(
            "/api/v1/read",
            &json!({
                "key": "grafana-reader",
                "reason": REASON,
                "argv": ["curl", "https://grafana.lab/api"],
            }),
        )
        .await
        .unwrap();
    assert_eq!(read.status, StatusCode::GONE, "{}", read.body);
    assert_eq!(read.headers["cache-control"], "no-store");
    assert!(!read.body.contains(VALUE));
    assert_eq!(read.json().unwrap()["error"]["code"], "values_not_given");
    assert_eq!(s.vault.reads(), 0);
    let loan = got["loan"]["id"].as_str().unwrap().to_owned();

    // Give it back: the token is revoked.
    let ret = agent
        .post(&format!("/api/v1/loans/{loan}/return"), &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(ret["revocation"], "revoked");
    assert_eq!(ret["loan"]["end_reason"], "returned");
    assert_eq!(s.vault.revoked().len(), 1);
    let again = agent
        .post(&format!("/api/v1/loans/{loan}/return"), &json!({}))
        .await
        .unwrap();
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.json().unwrap()["error"]["code"], "loan_ended");
    assert_eq!(again.json().unwrap()["error"]["loan"]["id"], loan.as_str());

    // An existing key, once it is in scope, with lowered terms.
    owner
        .set_ceiling(&id, open_ceiling(&[&key_id], &["api_key"]))
        .await
        .unwrap();
    let r = agent
        .post(
            "/api/v1/requests/key",
            &json!({ "key": "grafana-reader", "duration_secs": 900, "uses": 3, "reason": REASON }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let rid2 = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    // A value for an existing key is refused before anything changes.
    let (_, fin) = owner
        .step_up(
            "request.approve",
            Some(&rid2),
            json!({ "duration_secs": 600, "uses": 1 }),
            Some("smuggled"),
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::BAD_REQUEST, "{}", fin.body);
    let (terms, fin) = owner
        .step_up(
            "request.approve",
            Some(&rid2),
            json!({ "duration_secs": 600, "uses": 1 }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    // The passkey signed the server's own facts first, then the approver's choice.
    assert_eq!(terms[0], json!(["action", "request.approve"]));
    let t: Vec<(String, String)> = serde_json::from_value(terms).unwrap();
    let field = |k: &str| t.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(field("identity_name").as_deref(), Some("CI bot"));
    assert_eq!(field("key_name").as_deref(), Some("grafana-reader"));
    assert_eq!(field("uses").as_deref(), Some("1"));

    // Cancelling a decided request changes nothing and says what it is.
    let c = agent
        .call(Method::DELETE, &format!("/api/v1/requests/{rid2}"), None)
        .await
        .unwrap();
    assert_eq!(c.status, StatusCode::CONFLICT);
    let c = c.json().unwrap();
    assert_eq!(c["error"]["code"], "request_decided");
    assert_eq!(c["error"]["request"]["state"], "approved");

    let status = agent
        .get("/api/v1/status")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert!(status["loans"].as_array().unwrap().len() >= 2);
    assert_eq!(status["paused"], Value::Null);
    s.store.verify(&[]).await.unwrap();
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test]
async fn errors_have_the_contract_shape() {
    let s = server().await;
    let (_owner, agent, _) = owner_and_agent(&s).await;
    let http = reqwest::Client::new();
    let url = |p: &str| s.base.join(p).unwrap();

    // No token, a wrong token, a cookie instead of a token: all the same 401.
    for rb in [
        http.get(url("/api/v1/whoami")),
        http.get(url("/api/v1/whoami"))
            .bearer_auth("kh_not-a-real-token"),
        http.get(url("/api/v1/whoami"))
            .header("cookie", "kh_session=x"),
    ] {
        let r = rb.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["error"]["code"], "unauthorized");
    }

    // An unknown field, a number out of range, a body that isn't JSON.
    for body in [
        json!({ "key": "x", "duration_secs": 60, "uses": 1, "reason": REASON, "extra": 1 }),
        json!({ "key": "x", "duration_secs": -1, "uses": 1, "reason": REASON }),
    ] {
        let r = agent.post("/api/v1/requests/key", &body).await.unwrap();
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(r.json().unwrap()["error"]["code"], "bad_request");
    }
    // A refused character is named by code point, never echoed.
    let r = agent
        .post(
            "/api/v1/requests/key",
            &json!({ "key": "x", "duration_secs": 60, "uses": 1, "reason": "ship it \u{202e} please, now" }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let e = r.json().unwrap();
    assert_eq!(e["error"]["code"], "invalid_text");
    assert_eq!(e["error"]["text"]["field"], "reason");
    assert_eq!(e["error"]["text"]["code_point"], 0x202e);
    assert!(!r.body.contains('\u{202e}'));

    // Over 16 KiB.
    let big =
        json!({ "key": "x", "duration_secs": 60, "uses": 1, "reason": "a".repeat(17 * 1024) });
    let r = agent.post("/api/v1/requests/key", &big).await.unwrap();
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r.json().unwrap()["error"]["code"], "body_too_large");

    // Another identity's request, a malformed id, and one that doesn't exist look the same.
    for id in ["r_01jfz3q8w2k7m4n6p8r0s2t4v6", "nonsense"] {
        let r = agent.get(&format!("/api/v1/requests/{id}")).await.unwrap();
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.json().unwrap()["error"]["code"], "not_found");
    }
    let r = agent.get("/api/v1/requests/x?wait=31").await.unwrap();
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // The contract itself, without a token.
    let doc: Value = http
        .get(url("/api/v1/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    let c = agent
        .get("/api/v1/client")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(c["enforce"], false);
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test]
async fn shut_it_all_down_halts_and_reset_owner_uses_it() {
    let s = server().await;
    let (mut owner, agent, id) = owner_and_agent(&s).await;
    owner
        .set_ceiling(&id, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let r = agent
        .post("/api/v1/requests/new", &new_key_body())
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let rid = r["id"].as_str().unwrap();
    owner
        .approve_new_key(rid, 600, 2, "grafana-reader", "grafana.example", VALUE)
        .await
        .unwrap();

    let lending = kh_server::lending::build(
        &Config::new(
            s.base.as_str().trim_end_matches('/'),
            "127.0.0.1:0",
            s.dir.clone(),
        )
        .unwrap(),
        &s.store,
    )
    .unwrap();
    assert!(lending.is_none(), "no vault settings, no lending");
    let lender: Arc<dyn kh_server::lending::Lending> = Arc::new(kh_lend::Lender::new(
        s.store.clone(),
        s.vault.clone(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    ));
    let sum = kh_server::reset::reset_owner(&s.store, Some(lender.as_ref()))
        .await
        .unwrap();
    let d = sum.shutdown.unwrap();
    assert_eq!((d.loans, d.revoked, d.sealed), (1, 1, true));
    assert_eq!(sum.loans_ended, 1);
    assert!(s.vault.is_sealed());

    // The identity is paused, and lending is halted; giving back still works.
    let r = agent
        .post("/api/v1/requests/new", &new_key_body())
        .await
        .unwrap();
    assert!(
        r.status == StatusCode::FORBIDDEN || r.status == StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        r.body
    );
    let who = agent
        .get("/api/v1/whoami")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(who["lending"]["open"], false);
    assert_eq!(who["lending"]["halted"]["reason"], "shut_down");
    assert!(who["paused"]["reason"].is_string());
    s.store.verify(&[]).await.unwrap();
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test]
async fn didnt_work_report_and_one_invited_retry() {
    let s = server().await;
    let (mut owner, agent, id) = owner_and_agent(&s).await;
    owner
        .set_ceiling(&id, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let r = agent
        .post("/api/v1/requests/new", &new_key_body())
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let rid = r["id"].as_str().unwrap().to_owned();
    let approved = owner
        .approve_new_key(&rid, 600, 2, "grafana-reader", "grafana.example", VALUE)
        .await
        .unwrap();
    let loan = approved["loan"].as_str().unwrap().to_owned();
    let key_id = approved["key"].as_str().unwrap().to_owned();
    owner
        .set_ceiling(&id, open_ceiling(&[&key_id], &["api_key"]))
        .await
        .unwrap();
    let report = |note: &str| json!({ "outcome": "failed", "note": note });

    // The note follows the reason rules, and only "failed" is an outcome.
    let r = agent
        .post(&format!("/api/v1/loans/{loan}/report"), &report("401"))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
    assert_eq!(r.json().unwrap()["error"]["text"]["field"], "note");
    let r = agent
        .post(
            &format!("/api/v1/loans/{loan}/report"),
            &json!({ "outcome": "worked", "note": REASON }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    let note = "Grafana answered 401 to the export call";
    let out = agent
        .post(&format!("/api/v1/loans/{loan}/report"), &report(note))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(out["loan"]["end_reason"], "returned");
    assert_eq!(out["revocation"], "revoked");
    assert!(out["loan"]["reported_at"].is_string());
    assert_eq!(out["loan"]["retry"], Value::Null);
    assert_eq!(s.vault.revoked().len(), 1);
    let again = agent
        .post(&format!("/api/v1/loans/{loan}/report"), &report(note))
        .await
        .unwrap();
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.json().unwrap()["error"]["code"], "already_reported");

    // No retry until a person invites one.
    let retry = json!({
        "key": "grafana-reader", "duration_secs": 600, "uses": 2, "reason": REASON, "retry_of": rid,
    });
    let r = agent.post("/api/v1/requests/key", &retry).await.unwrap();
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(r.json().unwrap()["error"]["code"], "retry_not_invited");

    let person: String = sqlx::query_scalar("SELECT id FROM persons")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    let person = kh_core::PersonId::parse(&person).unwrap();
    s.lending
        .invite_retry(kh_core::id::LoanId::parse(&loan).unwrap(), person)
        .await
        .unwrap();
    let status = agent
        .get("/api/v1/status")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let l = status["loans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == loan.as_str())
        .unwrap();
    assert!(l["retry"]["expires_at"].is_string());
    assert_eq!(l["retry"]["request_id"], Value::Null);

    let r = agent.post("/api/v1/requests/key", &retry).await.unwrap();
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let req = r.json().unwrap();
    assert_eq!(req["retry_of"], rid.as_str());
    let rid2 = req["id"].as_str().unwrap().to_owned();

    // The passkey signs what failed and what changed since.
    let (terms, fin) = owner
        .step_up(
            "request.approve",
            Some(&rid2),
            json!({ "duration_secs": 600, "uses": 1 }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let t: Vec<(String, String)> = serde_json::from_value(terms).unwrap();
    let field = |k: &str| t.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(field("retry_of").as_deref(), Some(rid.as_str()));
    assert_eq!(field("failed_note").as_deref(), Some(note));
    assert_eq!(field("changed_since").as_deref(), Some("terms, ceiling"));
    let r = agent.post("/api/v1/requests/key", &retry).await.unwrap();
    assert_eq!(r.status, StatusCode::CONFLICT);
    s.store.verify(&[]).await.unwrap();
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test]
async fn an_ai_sends_its_public_ssh_key_and_the_owner_puts_it_in_a_machines_rules() {
    let s = server().await;
    let (mut owner, agent, id) = owner_and_agent(&s).await;
    let key = format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}", "A".repeat(43));
    let body = json!({ "public_key": format!("{key} me@here\n") });
    let set = agent
        .post("/api/v1/ssh/key", &body)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(set["public_key"], key);
    assert!(set["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    for bad in [
        json!({ "public_key": "ssh-rsa AAAAB3NzaC1yc2E" }),
        json!({ "public_key": format!("restrict {key}") }),
        json!({ "public_key": key, "comment": "x" }),
        json!({}),
    ] {
        let r = agent.post("/api/v1/ssh/key", &bad).await.unwrap();
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
    // More than ten in a day.
    let mut last = StatusCode::OK;
    for c in 'B'..='K' {
        let k = format!(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA{}",
            c.to_string().repeat(42)
        );
        let r = agent
            .post("/api/v1/ssh/key", &json!({ "public_key": k }))
            .await
            .unwrap();
        last = r.status;
        if last != StatusCode::OK {
            assert_eq!(r.json().unwrap()["error"]["code"], "rate_limited");
            assert!(r.headers.contains_key("retry-after"));
        }
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

    // The key goes into a machine's rules, as the owner signs them.
    let (_, r) = owner
        .step_up("host.enrol", None, json!({ "name": "web" }), None)
        .await
        .unwrap();
    let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
    let m = kh_testkit::machine::Machine::enrol(&s.base, &code)
        .await
        .unwrap();
    let rules = |key: &str| {
        json!({ "machines": { m.answer.host.to_string(): { "accounts": { "visitor": {
            "identity": id, "ssh": { "key": key, "max_minutes": 30, "from": ["192.0.2.10"] } } } } } })
    };
    owner
        .step_up("root.policy", None, rules(&key), None)
        .await
        .unwrap()
        .1
        .ok_json()
        .unwrap();
    let section = m.section().await.unwrap();
    let ssh = section.accounts["visitor"].ssh.as_ref().unwrap();
    assert_eq!((ssh.key.as_str(), ssh.max_minutes), (key.as_str(), 30));
    // Anything that isn't the one plain form of a key is refused.
    let refused = owner
        .step_up("root.policy", None, rules(&format!("{key} me")), None)
        .await;
    assert!(!refused.is_ok_and(|(_, r)| r.status.is_success()));
}
