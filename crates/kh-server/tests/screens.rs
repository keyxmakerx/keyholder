//! The person's screens through a real server: Now, the request card, approve, take back,
//! decline, the ceiling editor (lowering without a passkey, raising with one), Keys,
//! Identities and "Shut it all down". The vault is kh-testkit's fake.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{Agent, Browser, FakeVault, Owner, open_ceiling};
use reqwest::StatusCode;
use serde_json::{Value, json};
use url::Url;

struct Server {
    base: Url,
    vault: FakeVault,
    store: kh_store::Store,
}

async fn server() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let dir = std::env::temp_dir().join(format!("kh-screens-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.clone()).unwrap();
    // The vault is fake, but Keyholder's token file is still the key for sealed alert URLs.
    let token = std::env::temp_dir().join(format!("kh-screens-token-{}", ulid::Ulid::generate()));
    std::fs::write(&token, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file: token,
        data_dir: dir,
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
    let app = App::with_lending(cfg, store.clone(), Some(lending), None).unwrap();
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
    }
}

const REASON: &str = "export the uptime dashboards for the backup";

fn new_key_body(uses: u32) -> Value {
    json!({
        "service": "Grafana",
        "kind": "api_key",
        "access": "read-only",
        "duration_secs": 600,
        "uses": uses,
        "reason": REASON,
    })
}

async fn ask(agent: &Agent, uses: u32) -> String {
    let r = agent
        .post("/api/v1/requests/new", &new_key_body(uses))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    r.json().unwrap()["id"].as_str().unwrap().to_owned()
}

async fn page(owner: &mut Owner, path: &str) -> String {
    let r = owner.browser.get(path).await.unwrap();
    assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
    r.body
}

fn at(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} is not on the page"))
}

async fn event_count(s: &Server, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
        .bind(kind)
        .fetch_one(s.store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn the_screens_from_request_to_shut_down() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let identity = agent.id().await.unwrap();

    let now = page(&mut owner, "/").await;
    assert!(now.contains("Nothing is lent right now"), "{now}");
    for nav in [
        r#"href="/requests""#,
        r#"href="/keys""#,
        r#"href="/identities""#,
        r#"id="halt""#,
    ] {
        at(&now, nav);
    }

    owner
        .set_ceiling(&identity, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let rid = ask(&agent, 3).await;

    // Now and Requests show it waiting, with the nav badge.
    let now = page(&mut owner, "/").await;
    at(&now, &format!(r#"href="/requests/{rid}""#));
    at(&now, r#"aria-label="1 waiting""#);
    let list = page(&mut owner, "/requests").await;
    at(&list, "CI bot asks for");

    // The card: what Keyholder knows and its flags first, then the terms beside the ceiling,
    // then the agent's reason labelled as its claim, then Approve.
    let card = page(&mut owner, &format!("/requests/{rid}")).await;
    let facts = at(&card, "What Keyholder knows");
    let flag = at(&card, "Asks for a key that does not exist yet.");
    let terms = at(&card, r#"id="terms-h""#);
    let ceiling = at(&card, "ceiling 1 h");
    let claim = at(&card, "This is its claim");
    let reason = at(&card, REASON);
    let approve = at(&card, "Approve with passkey");
    assert!(facts < flag && flag < terms && terms < ceiling && ceiling < claim);
    assert!(claim < reason && reason < approve);
    at(&card, r#"max="3" value="3""#);
    at(&card, r#"id="card-terms""#);

    // Approve with the passkey step-up, as the page does.
    let a = owner
        .approve_new_key(
            &rid,
            600,
            2,
            "grafana/api_key",
            "exposed",
            "a-value-0c31-9d2a",
        )
        .await
        .unwrap();
    let loan = a["loan"].as_str().unwrap().to_owned();
    let now = page(&mut owner, "/").await;
    at(&now, "grafana/api_key");
    at(&now, &format!(r#"action="/loans/{loan}/take-back""#));
    at(&now, "2 of 2 reads left");
    assert!(!now.contains(r#"aria-label="1 waiting""#));

    // Take it back from Now: a plain form, no passkey.
    let r = owner
        .browser
        .post_form(&format!("/loans/{loan}/take-back"), &[])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/");
    assert_eq!(s.vault.revoked().len(), 1);
    let now = page(&mut owner, "/").await;
    at(&now, "Came back in the last day");
    at(&now, "taken back");
    at(&now, "Nothing is lent right now");

    // Decline with a note.
    let rid2 = ask(&agent, 1).await;
    let r = owner
        .browser
        .post_form(
            &format!("/requests/{rid2}/decline"),
            &[("note", "Not tonight.")],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let card = page(&mut owner, &format!("/requests/{rid2}")).await;
    at(&card, "This request was declined");
    at(&card, "Not tonight.");
    assert!(!card.contains("Approve with passkey"));
    let v = agent
        .get(&format!("/api/v1/requests/{rid2}"))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(v["state"], "declined");

    // Keys and Identities.
    let keys = page(&mut owner, "/keys").await;
    at(&keys, "grafana/api_key");
    at(&keys, "kh-tier--exposed");
    let idents = page(&mut owner, "/identities").await;
    at(&idents, &format!(r#"href="/identities/{identity}""#));
    let ident = page(&mut owner, &format!("/identities/{identity}")).await;
    at(&ident, r#"id="ceiling""#);
    at(&ident, r#"value="api_key" checked"#);

    // Lowering applies at once and is logged; raising changes nothing without a passkey.
    let mut lower = open_ceiling(&[], &["api_key"]);
    lower["max_terms"]["uses"] = json!(10);
    let r = owner
        .browser
        .post_json(&format!("/identities/{identity}/ceiling"), &lower)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(r, json!({ "saved": true }));
    assert_eq!(event_count(&s, "identity.ceiling_lowered").await, 1);
    let mut raise = lower.clone();
    raise["new_key_kinds"] = json!(["api_key", "password"]);
    let r = owner
        .browser
        .post_json(&format!("/identities/{identity}/ceiling"), &raise)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(r, json!({ "needs_passkey": true }));
    let who = agent
        .get("/api/v1/whoami")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(who["ceiling"]["new_key_kinds"], json!(["api_key"]));
    assert_eq!(who["ceiling"]["max_terms"]["uses"], 10);
    // The step-up raises it.
    owner.set_ceiling(&identity, raise).await.unwrap();
    // Out of range is refused either way.
    let mut bad = lower.clone();
    bad["max_terms"]["duration_secs"] = json!(5);
    let r = owner
        .browser
        .post_json(&format!("/identities/{identity}/ceiling"), &bad)
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // Shut it all down: needs no passkey, seals the vault, and Now says so.
    let rid3 = ask(&agent, 1).await;
    let r = owner
        .browser
        .post_json("/shutdown", &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(r["requests"], 1);
    assert_eq!(r["sealed"], true);
    assert!(s.vault.is_sealed());
    let now = page(&mut owner, "/").await;
    at(&now, "Lending is shut down.");
    let card = page(&mut owner, &format!("/requests/{rid3}")).await;
    at(&card, "expired unanswered");
}

#[tokio::test]
async fn the_screens_need_a_signed_in_person() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let mut b = Browser::new(s.base.clone()).unwrap();
    for path in ["/", "/requests", "/keys", "/identities"] {
        let r = b.get(path).await.unwrap();
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(r.location(), "/login", "{path}");
    }
    b.get("/login").await.unwrap();
    let r = b.post_json("/shutdown", &json!({})).await.unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(!s.vault.is_sealed());
    let r = b
        .post_form("/loans/l_00000000000000000000000000/take-back", &[])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

#[tokio::test]
async fn rotate_retry_reopen_and_resume() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let identity = agent.id().await.unwrap();
    owner
        .set_ceiling(&identity, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let rid = ask(&agent, 3).await;
    let a = owner
        .approve_new_key(
            &rid,
            600,
            2,
            "grafana/api_key",
            "exposed",
            "a-value-0c31-9d2a",
        )
        .await
        .unwrap();
    let loan = a["loan"].as_str().unwrap().to_owned();
    let key = a["key"].as_str().unwrap().to_owned();
    let read = agent
        .post(
            "/api/v1/read",
            &json!({ "key": "grafana/api_key", "reason": REASON }),
        )
        .await
        .unwrap();
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);

    // While the key is out, it can't be marked rotated.
    let r = owner
        .browser
        .post_form(&format!("/keys/{key}/rotated"), &[("back", "/keys")])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // The agent says it didn't work: the loan ends, and Now offers one retry and a rotation.
    let note = "Grafana answered 401 to the export call";
    agent
        .post(
            &format!("/api/v1/loans/{loan}/report"),
            &json!({ "outcome": "failed", "note": note }),
        )
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let now = page(&mut owner, "/").await;
    at(&now, note);
    at(&now, &format!(r#"action="/loans/{loan}/retry""#));
    at(&now, &format!(r#"action="/keys/{key}/rotated""#));
    at(&now, "used, consider rotating");

    let r = owner
        .browser
        .post_form(&format!("/loans/{loan}/retry"), &[])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(&format!(r#"action="/loans/{loan}/retry""#)));
    at(&now, "Retry allowed until");
    let r = owner
        .browser
        .post_form(&format!("/loans/{loan}/retry"), &[])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    // The retry's card says what failed.
    owner
        .set_ceiling(&identity, open_ceiling(&[&key], &["api_key"]))
        .await
        .unwrap();
    let retry = agent
        .post(
            "/api/v1/requests/key",
            &json!({ "key": "grafana/api_key", "duration_secs": 600, "uses": 2, "reason": REASON, "retry_of": rid }),
        )
        .await
        .unwrap();
    assert_eq!(retry.status, StatusCode::CREATED, "{}", retry.body);
    let rid2 = retry.json().unwrap()["id"].as_str().unwrap().to_owned();
    let card = page(&mut owner, &format!("/requests/{rid2}")).await;
    at(&card, "You invited this retry.");
    assert!(at(&card, "This is its claim") < at(&card, note));

    // Mark rotated, from Now: no passkey, and the key no longer counts as seen.
    let r = owner
        .browser
        .post_form(&format!("/keys/{key}/rotated"), &[("back", "/")])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/");
    assert_eq!(event_count(&s, "key.rotated").await, 1);
    let keys = page(&mut owner, "/keys").await;
    assert!(!keys.contains("used, consider rotating"));
    at(&keys, "just now");

    // Shut down, then reopen with a passkey, then resume the identity with a passkey.
    owner
        .browser
        .post_json("/shutdown", &json!({}))
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let now = page(&mut owner, "/").await;
    at(&now, r#"id="reopen""#);
    let lending = |a: Agent| async move {
        a.get("/api/v1/whoami").await.unwrap().ok_json().unwrap()["lending"].clone()
    };
    assert_eq!(lending(agent.clone()).await["open"], false);
    let (terms, fin) = owner
        .step_up("lending.reopen", None, json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("shut_down_by"));
    // Unsealing is the vault's business; the fake comes back on its own.
    s.vault.unseal();
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(r#"id="reopen""#));
    assert_eq!(
        lending(agent.clone()).await,
        json!({ "open": true, "halted": null })
    );
    let again = owner
        .step_up("lending.reopen", None, json!({}), None)
        .await
        .unwrap_err();
    assert!(
        again.to_string().contains("Lending is not shut down."),
        "{again}"
    );

    let ident = page(&mut owner, &format!("/identities/{identity}")).await;
    at(&ident, r#"id="resume""#);
    let r = agent
        .post("/api/v1/requests/new", &new_key_body(1))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let (terms, fin) = owner
        .step_up("identity.resume", Some(&identity), json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("CI bot"));
    let ident = page(&mut owner, &format!("/identities/{identity}")).await;
    assert!(!ident.contains(r#"id="resume""#));
    ask(&agent, 1).await;
    s.store.verify(&[]).await.unwrap();
}
