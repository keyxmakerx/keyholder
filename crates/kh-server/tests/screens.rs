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
    alert_key: Arc<kh_server::sealed::AlertKey>,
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
    let alert_key = Arc::new(cfg.alert_key().unwrap().unwrap());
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
        alert_key,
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

    // The card: the flags first, then what the passkey signs, with the terms beside the ceiling,
    // then the agent's reason labelled as its claim, then Approve.
    let card = page(&mut owner, &format!("/requests/{rid}")).await;
    let facts = at(&card, r#"class="kh-signed""#);
    let flag = at(&card, "Asks for a key that does not exist yet.");
    let terms = at(&card, r#"id="terms-h""#);
    let ceiling = at(&card, "ceiling 1 h");
    let claim = at(&card, "This is its claim");
    let reason = at(&card, REASON);
    let approve = at(&card, "Approve with passkey");
    assert!(flag < facts && facts < terms && terms < ceiling && ceiling < claim);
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
            "grafana.example",
            "a-value-0c31-9d2a",
        )
        .await
        .unwrap();
    let loan = a["loan"].as_str().unwrap().to_owned();
    let now = page(&mut owner, "/").await;
    at(&now, "grafana/api_key");
    at(&now, &format!(r#"action="/loans/{loan}/take-back""#));
    at(&now, "2 of 2 uses left");
    assert!(!now.contains(r#"aria-label="1 waiting""#));

    // Settings lists it once the passkey that approved it is removed, also if that passkey removed itself.
    let phone = owner.add_passkey(&s.base, "Phone").await.unwrap();
    let old: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname <> 'Phone'")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    owner.passkey = phone;
    owner
        .step_up("passkey.remove", Some(&old), json!({}), None)
        .await
        .unwrap()
        .1
        .ok_json()
        .unwrap();
    let settings = page(&mut owner, "/settings").await;
    at(&settings, r#"id="removed-lent""#);
    at(&settings, &format!(r#"data-loan="{loan}""#));
    let counted: (i64, i64) = sqlx::query_as(
        "SELECT data ->> 'loans_out', data ->> 'folders_out' FROM events WHERE kind = 'auth.passkey_removed'",
    )
    .fetch_one(s.store.pool())
    .await
    .unwrap();
    assert_eq!(counted, (1, 0));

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
    at(&keys, "kh-tier--brokered");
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
            "grafana.example",
            "a-value-0c31-9d2a",
        )
        .await
        .unwrap();
    let loan = a["loan"].as_str().unwrap().to_owned();
    let key = a["key"].as_str().unwrap().to_owned();

    // While the key is out, its value can't be replaced: the step-up is refused at its start.
    let e = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some("too-early-value"),
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("out on a loan"), "{e}");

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
    // The loan was never read, since no route hands out a value, so Now asks for no rotation.
    assert!(!now.contains("used, consider rotating"));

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

    // Replace the value: a passkey signs the key's facts, the value comes only with
    // the finish, and the key no longer counts as seen.
    let replace = page(&mut owner, &format!("/keys/{key}/replace")).await;
    at(&replace, "Replace with passkey");
    let (_, fin) = owner
        .step_up("key.replace_value", Some(&key), json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::BAD_REQUEST, "{}", fin.body);
    let (terms, fin) = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some("a-new-value-77e1-4b02"),
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let t: Vec<(String, String)> = serde_json::from_value(terms).unwrap();
    let field = |k: &str| t.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(field("key").as_deref(), Some(key.as_str()));
    assert_eq!(field("key_name").as_deref(), Some("grafana/api_key"));
    assert_eq!(field("tier").as_deref(), Some("brokered"));
    assert_eq!(field("rotated_at").as_deref(), Some("never"));
    assert_eq!(
        s.vault.value(&key).as_deref(),
        Some("a-new-value-77e1-4b02")
    );
    assert_eq!(event_count(&s, "key.value_replaced").await, 1);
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
    at(&now, r#"data-action="lending.reopen""#);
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
    assert!(!now.contains(r#"data-action="lending.reopen""#));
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

#[tokio::test]
async fn add_a_key_and_replace_its_value() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let identity = agent.id().await.unwrap();
    let keys = page(&mut owner, "/keys").await;
    at(&keys, r#"href="/keys/new""#);
    at(&page(&mut owner, "/keys/new").await, "Add the key");
    let count = |s: &Server| {
        let pool = s.store.pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM keys")
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };

    // A form that is not complete keeps what was typed, except the value.
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
                ("value_source", "entered"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    at(&r.body, "Give the value, or choose Generate one.");
    at(&r.body, r#"value="forge/deploy""#);

    // The vault does not take it: no key is left.
    s.vault.set_unreachable(true);
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
                ("value_source", "entered"),
                ("value", "a-value-that-never-lands"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    at(&r.body, "the key was not saved");
    assert!(!r.body.contains("a-value-that-never-lands"));
    assert_eq!(count(&s).await, 0);
    s.vault.set_unreachable(false);

    // Added, with no passkey.
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
                ("description", "Pushes tags to the forge"),
                ("value_source", "entered"),
                ("value", "forge-value-1-2f9c"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/keys");
    let key: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = 'forge/deploy'")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    assert_eq!(s.vault.value(&key).as_deref(), Some("forge-value-1-2f9c"));
    assert_eq!(event_count(&s, "key.created").await, 1);
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
                ("value_source", "generated"),
            ],
        )
        .await
        .unwrap();
    at(&r.body, "A key with that name already exists.");

    // A generated login keeps its username.
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "db/reader"),
                ("kind", "login"),
                ("lend", "store"),
                ("username", "reader"),
                ("value_source", "generated"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let login: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = 'db/reader'")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&s.vault.value(&login).unwrap()).unwrap();
    assert_eq!(v["username"], "reader");
    assert!(v["password"].as_str().unwrap().len() >= 32);

    // Lend it, and while it is out its value cannot be replaced.
    owner
        .set_ceiling(&identity, open_ceiling(&[&key], &["api_key"]))
        .await
        .unwrap();
    let r = agent
        .post(
            "/api/v1/requests/key",
            &json!({ "key": "forge/deploy", "duration_secs": 600, "uses": 2, "reason": REASON }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let a = owner.approve(&rid, 600, 2).await.unwrap();
    let loan = a["loan"].as_str().unwrap().to_owned();
    at(
        &page(&mut owner, &format!("/keys/{key}/replace")).await,
        "out on a loan",
    );
    let keys = page(&mut owner, "/keys").await;
    assert!(!keys.contains(&format!("/keys/{key}/replace")));
    let e = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some("forge-value-2-8d1e"),
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("out on a loan"), "{e}");
    assert_eq!(s.vault.value(&key).as_deref(), Some("forge-value-1-2f9c"));

    // Taken back, replaced, and the next loan is of the new value.
    let r = owner
        .browser
        .post_form(&format!("/loans/{loan}/take-back"), &[])
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    s.vault.set_unreachable(true);
    let (_, fin) = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some("forge-value-2-8d1e"),
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::CONFLICT, "{}", fin.body);
    assert_eq!(event_count(&s, "key.value_replaced").await, 0);
    s.vault.set_unreachable(false);
    let (_, fin) = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some("forge-value-2-8d1e"),
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let r = agent
        .post(
            "/api/v1/requests/key",
            &json!({ "key": "forge/deploy", "duration_secs": 600, "uses": 1, "reason": REASON }),
        )
        .await
        .unwrap();
    let rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    owner.approve(&rid, 600, 1).await.unwrap();
    assert_eq!(s.vault.value(&key).as_deref(), Some("forge-value-2-8d1e"));

    // No value is in any event.
    let events: Vec<String> = sqlx::query_scalar("SELECT data FROM events")
        .fetch_all(s.store.pool())
        .await
        .unwrap();
    for e in &events {
        assert!(!e.contains("forge-value"), "{e}");
    }
    s.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn vault_drift_halts_until_acknowledged_with_a_passkey() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let lending = |a: Agent| async move {
        a.get("/api/v1/whoami").await.unwrap().ok_json().unwrap()["lending"].clone()
    };
    assert_eq!(lending(agent.clone()).await["open"], true);

    // What the drift check records when root widens the loan policy.
    let report = kh_vault::drift::DriftReport {
        drift: vec![kh_vault::drift::Drift {
            what: "policy kh-loan-read".into(),
            detail: "text differs from the expected policy".into(),
        }],
    };
    assert_eq!(
        kh_server::ops::record_drift(&s.store, &report)
            .await
            .unwrap(),
        kh_server::ops::Recorded::Halted
    );
    assert_eq!(event_count(&s, "vault.drift").await, 1);
    let halted = lending(agent.clone()).await;
    assert_eq!(halted["open"], false);
    assert_eq!(halted["halted"]["reason"], "vault_drift");
    let r = agent
        .post("/api/v1/requests/new", &new_key_body(1))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);

    let now = page(&mut owner, "/").await;
    at(
        &now,
        "policy kh-loan-read: text differs from the expected policy",
    );
    at(&now, r#"data-action="vault.drift_ack""#);

    // The passkey signs what the check found.
    let (terms, fin) = owner
        .step_up("vault.drift_ack", None, json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("policy kh-loan-read"), "{terms}");
    assert_eq!(event_count(&s, "vault.drift_acknowledged").await, 1);
    assert_eq!(
        lending(agent.clone()).await,
        json!({ "open": true, "halted": null })
    );
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(r#"data-action="vault.drift_ack""#));
    let again = owner
        .step_up("vault.drift_ack", None, json!({}), None)
        .await
        .unwrap_err();
    assert!(
        again.to_string().contains("No vault drift is waiting."),
        "{again}"
    );
}

/// Adds `forge/deploy`, sent to `forge.example` for reading, and returns its id.
async fn add_forge_key(owner: &mut Owner, s: &Server, extra: &[(&str, &str)]) -> String {
    let mut form = vec![
        ("name", "forge/deploy"),
        ("kind", "api_key"),
        ("value_source", "entered"),
        ("value", "forge-value-1-2f9c"),
    ];
    form.extend(extra);
    let r = owner.browser.post_form("/keys", &form).await.unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    sqlx::query_scalar("SELECT id FROM keys WHERE name = 'forge/deploy'")
        .fetch_one(s.store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_key_goes_into_a_new_folder_and_moves_with_a_passkey() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let identity = agent.id().await.unwrap();

    // Without a name nothing is saved, and the choice stays.
    let mut form = vec![
        ("name", "forge/deploy"),
        ("kind", "api_key"),
        ("value_source", "generated"),
        ("lend", "store"),
        ("folder", "new"),
    ];
    let r = owner.browser.post_form("/keys", &form).await.unwrap();
    at(&r.body, "Give the new folder a name.");
    at(&r.body, r#"<option value="new" selected>"#);
    form.push(("new_folder", " Build "));
    let r = owner.browser.post_form("/keys", &form).await.unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let (key, build): (String, String) = sqlx::query_as(
        "SELECT k.id, f.id FROM keys k JOIN folders f ON f.id = k.folder_id WHERE f.name = 'Build'",
    )
    .fetch_one(s.store.pool())
    .await
    .unwrap();
    // A key that isn't saved leaves no folder.
    s.vault.set_unreachable(true);
    form[0] = ("name", "forge/other");
    form[5] = ("new_folder", "Other");
    let r = owner.browser.post_form("/keys", &form).await.unwrap();
    at(&r.body, "so the key was not saved");
    s.vault.set_unreachable(false);
    assert_eq!(event_count(&s, "folder.created").await, 1);

    let mut ceiling = open_ceiling(&[], &[]);
    ceiling["scope"]["folders"] = json!([&build]);
    owner.set_ceiling(&identity, ceiling).await.unwrap();

    let move_page = page(&mut owner, &format!("/keys/{key}/folder")).await;
    at(&move_page, "<strong>Build</strong>");
    assert!(!move_page.contains(&format!(r#"value="{build}""#)));
    for (to, says) in [
        (
            json!({ "folder": "new", "new_folder": "build" }),
            "already exists",
        ),
        (json!({ "folder": build }), "there already"),
        (json!({ "folder": "f_nope" }), "Choose a folder."),
        (json!({}), "Choose a folder."),
    ] {
        let e = owner.step_up("key.move", Some(&key), to, None).await;
        let e = e.unwrap_err().to_string();
        assert!(e.contains(says), "{e}");
    }
    let to = json!({ "folder": "new", "new_folder": "Spare" });
    let (terms, fin) = owner
        .step_up("key.move", Some(&key), to, None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(
        terms.to_string().contains(r#"["who_loses_it","CI bot"]"#),
        "{terms}"
    );
    assert_eq!(event_count(&s, "key.moved").await, 1);

    // The emptied folder is still there to move it back to.
    let keys = page(&mut owner, "/keys").await;
    assert!(at(&keys, "Build <span>0 keys") < at(&keys, "Spare <span>1 key"));
    at(
        &page(&mut owner, &format!("/keys/{key}/folder")).await,
        &build,
    );
}

#[tokio::test]
async fn a_key_is_lent_only_once_its_owner_says_where_it_may_be_sent() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let identity = agent.id().await.unwrap();
    let new = page(&mut owner, "/keys/new").await;
    at(&new, r#"id="d-hosts""#);
    at(&new, "GET HEAD /**</textarea>");

    // Kept without a destination: the card says why it cannot be approved, and links the fix.
    let key = add_forge_key(&mut owner, &s, &[("lend", "store")]).await;
    owner
        .set_ceiling(&identity, open_ceiling(&[&key], &[]))
        .await
        .unwrap();
    let r = agent
        .post(
            "/api/v1/requests/key",
            &json!({ "key": "forge/deploy", "duration_secs": 600, "uses": 2, "reason": REASON }),
        )
        .await
        .unwrap()
        .json()
        .unwrap();
    let rid = r["id"].as_str().unwrap().to_owned();
    let card = page(&mut owner, &format!("/requests/{rid}")).await;
    at(&card, "until you say where it may be sent");
    at(&card, &format!(r#"href="/keys/{key}/destination""#));
    at(&card, r#"id="approve-btn" disabled"#);
    let e = owner.approve(&rid, 600, 2).await.unwrap_err();
    assert!(e.to_string().contains("no destination"), "{e}");

    // Wrong destinations are refused before the tap, by the check and by the step-up alike.
    let set = |hosts: &str, allow: &str| {
        json!({ "destination": {
            "hosts": hosts, "sent_as": "header", "header_name": "X-Api-Key",
            "header_prefix": "token ", "allow": allow, "deny": "GET /admin/**",
        }})
    };
    for (hosts, allow, says) in [
        ("https://forge.example/api", "GET /**", "forge.example/api"),
        ("localhost", "GET /**", "localhost"),
        ("forge.example", "", "allowed to do"),
        ("forge.example", "FETCH /**", "FETCH"),
    ] {
        let mut body = set(hosts, allow);
        let e = owner
            .step_up("key.destination", Some(&key), body.clone(), None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains(says), "{e}");
        body["kind"] = json!("api_key");
        let r = owner
            .browser
            .post_json("/keys/destination/check", &body)
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains(says), "{}", r.body);
    }
    let mut body = set("192.0.2.10", "GET HEAD /**\ngit-push /me/app");
    body["kind"] = json!("api_key");
    let ok = owner
        .browser
        .post_json("/keys/destination/check", &body)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    assert_eq!(ok, json!({ "warnings": [] }));

    // Set with a passkey that signs every part of it.
    let edit = page(&mut owner, &format!("/keys/{key}/destination")).await;
    at(&edit, "No agent can use this key until");
    let (terms, fin) = owner
        .step_up(
            "key.destination",
            Some(&key),
            set("192.0.2.10:8443", "GET HEAD /**\ngit-push /me/app"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let terms = terms.to_string();
    for signed in [
        "192.0.2.10:8443",
        "x-api-key",
        "GET HEAD /**; git-push /me/app",
        "GET /admin/**",
    ] {
        assert!(terms.contains(signed), "{signed}: {terms}");
    }
    assert_eq!(event_count(&s, "key.destination_set").await, 1);
    let edit = page(&mut owner, &format!("/keys/{key}/destination")).await;
    at(&edit, "192.0.2.10:8443</textarea>");
    at(&edit, r#"value="token ""#);

    // The card now shows what the approval signs, and says that it can change things.
    let card = page(&mut owner, &format!("/requests/{rid}")).await;
    let facts = at(&card, "Sent to");
    at(&card, "192.0.2.10:8443");
    at(&card, "One request, which is one vault read.");
    at(&card, "after 300 requests in an hour, or 20");
    let flag = at(&card, "It can change things there");
    assert!(flag < facts && facts < at(&card, "Approve with passkey"));
    assert!(!card.contains(r#"id="blocked""#));
    let a = owner.approve(&rid, 600, 2).await.unwrap();
    let loan = a["loan"].as_str().unwrap().to_owned();

    // A paused loan goes on with a passkey, and only while it is paused.
    let e = owner
        .step_up("loan.resume", Some(&loan), json!({}), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("not paused"), "{e}");
    assert!(!page(&mut owner, "/").await.contains("Let it go on"));
    sqlx::query("UPDATE loans SET state = 'paused', paused_reason = 'too fast' WHERE id = ?")
        .bind(&loan)
        .execute(s.store.pool())
        .await
        .unwrap();
    at(&page(&mut owner, "/").await, "Let it go on");
    let (terms, fin) = owner
        .step_up("loan.resume", Some(&loan), json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("too fast"));
    assert_eq!(event_count(&s, "loan.resumed").await, 1);
    assert!(!page(&mut owner, "/").await.contains("Let it go on"));
    s.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn identities_and_tokens_after_setup() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, _) = Owner::set_up(s.base.clone(), &code, "Sam", &[])
        .await
        .unwrap();
    assert!(!page(&mut owner, "/").await.contains(r#"id="tokenless""#));

    // Added after setup, with no passkey: closed ceiling, no token.
    page(&mut owner, "/identities").await;
    let made = owner
        .browser
        .post_form("/identities", &[("name", "Build bot")])
        .await
        .unwrap();
    assert_eq!(made.status, StatusCode::SEE_OTHER, "{}", made.body);
    let path = made.location().to_owned();
    let id = path.strip_prefix("/identities/").unwrap().to_owned();
    let again = owner
        .browser
        .post_form("/identities", &[("name", "Build bot")])
        .await
        .unwrap();
    at(&again.body, "already exists");
    at(
        &page(&mut owner, "/").await,
        "One AI identity needs a new token",
    );

    // A token needs the passkey, which signs how long it lasts and where it works from.
    let issue = |days: u32, machine: Value| json!({ "days": days, "machine": machine });
    for bad in [
        issue(91, Value::Null),
        issue(30, json!("10.0.0.0/24")),
        issue(30, json!("host")),
    ] {
        assert!(
            owner
                .step_up("token.issue", Some(&id), bad, None)
                .await
                .is_err()
        );
    }
    let (terms, fin) = owner
        .step_up("token.issue", Some(&id), issue(30, Value::Null), None)
        .await
        .unwrap();
    let terms = terms.to_string();
    for part in ["Build bot", "the first address that uses it", "none"] {
        at(&terms, part);
    }
    let token = fin.ok_json().unwrap()["token"].as_str().unwrap().to_owned();
    let agent = Agent::new(s.base.clone(), &token).unwrap();
    assert_eq!(agent.id().await.unwrap(), id);
    let who = agent
        .get("/api/v1/whoami")
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let bound = who["token"]["bound_to"].as_str().unwrap().to_owned();
    assert!(bound == "127.0.0.1" || bound == "::1", "{bound}");
    let shown = page(&mut owner, &path).await;
    at(&shown, &bound);
    at(&shown, "in 29 days");
    assert!(!shown.contains(&token) && !page(&mut owner, "/").await.contains("tokenless"));

    // Replaced by one for another machine: the old one is dead, and the new one is refused here.
    let (_, fin) = owner
        .step_up("token.issue", Some(&id), issue(7, json!("192.0.2.7")), None)
        .await
        .unwrap();
    let moved = fin.ok_json().unwrap()["token"].as_str().unwrap().to_owned();
    let moved = Agent::new(s.base.clone(), &moved).unwrap();
    let old = agent.get("/api/v1/whoami").await.unwrap();
    let copied = moved.get("/api/v1/whoami").await.unwrap();
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    assert_eq!((old.status, &old.body), (copied.status, &copied.body));
    let shown = page(&mut owner, &path).await;
    at(&shown, r#"id="token-refused""#);
    at(&shown, "192.0.2.7");
    assert_eq!(event_count(&s, "token.refused").await, 1);

    // Revoking needs no passkey, and the owner is not nagged about a token they revoked.
    let r = owner
        .browser
        .post_form(&format!("{path}/token/revoke"), &[])
        .await
        .unwrap();
    assert_eq!(r.location(), path);
    at(&page(&mut owner, &path).await, "Issue token with passkey");
    assert!(!page(&mut owner, "/").await.contains(r#"id="tokenless""#));
    assert_eq!(event_count(&s, "token.issued").await, 2);
    assert_eq!(event_count(&s, "token.revoked").await, 1);
    s.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_vault_read_nobody_approved_halts_until_acknowledged_with_a_passkey() {
    use std::io::Write as _;

    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    // This server follows no audit file, and says so.
    let now = page(&mut owner, "/").await;
    at(&now, r#"data-audit="unmatched""#);
    at(&now, "KEYHOLDER_VAULT_AUDIT_FILE");

    let dir = std::env::temp_dir().join(format!("kh-audit-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.log");
    std::fs::write(&path, "").unwrap();
    let lender = kh_lend::Lender::new(
        s.store.clone(),
        s.vault.clone(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let mut m = kh_server::audit::AuditMatch::new(
        path.clone(),
        Arc::new(lender),
        s.store.clone(),
        kh_server::alerts::http_client().unwrap(),
        None,
    );
    assert_eq!(
        m.step().await.unwrap(),
        Some(kh_lend::AuditReport::default())
    );

    let at_time = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    // Keyholder's first use of a quiet vault, moments later: nothing to match, but it shows that the log can be checked.
    let sign = json!({
        "time": at_time,
        "type": "response",
        "auth": { "accessor": "own" },
        "request": { "id": "r0", "operation": "read", "path": "auth/token/lookup-self" },
        "response": {},
    });
    std::fs::write(&path, format!("{sign}\n")).unwrap();
    assert!(m.step().await.unwrap().is_some());
    let running: Option<i64> = sqlx::query_scalar("SELECT running_since FROM audit_watch")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    assert!(running.is_some(), "the match doesn't know that it works");
    let line = json!({
        "time": at_time,
        "type": "response",
        "auth": { "accessor": "stranger" },
        "request": {
            "id": "r1", "operation": "read",
            "path": "kv/data/kh/k_01mad6a85snmkt91cxqhay5fnq", "remote_address": "10.0.0.9",
        },
        "response": {},
    });
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(f, "{line}").unwrap();
    let report = m.step().await.unwrap().unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(event_count(&s, "audit.mismatch").await, 1);

    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    let r = agent
        .post("/api/v1/requests/new", &new_key_body(1))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);
    assert!(r.body.contains("audit_mismatch"), "{}", r.body);

    let now = page(&mut owner, "/").await;
    at(&now, "What did not match:");
    at(&now, "from 10.0.0.9 with a token Keyholder did not lend");
    at(&now, r#"data-action="audit.ack""#);
    let (terms, fin) = owner
        .step_up("audit.ack", None, json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("10.0.0.9"), "{terms}");
    assert_eq!(event_count(&s, "audit.acknowledged").await, 1);
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(r#"data-action="audit.ack""#));

    // A part of the log that is lost does not halt. It stays on Now until the owner has seen it.
    assert!(!now.contains(r#"data-audit="gap""#));
    std::fs::write(&path, "").unwrap();
    let report = m.step().await.unwrap().unwrap();
    assert!(report.gap.is_some() && report.findings.is_empty());
    let now = page(&mut owner, "/").await;
    at(&now, "emptied in place, and anything after byte");
    at(&now, r#"data-action="audit.gap_seen""#);
    let (terms, fin) = owner
        .step_up("audit.gap_seen", None, json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("emptied in place"), "{terms}");
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(r#"data-audit="gap""#));
    s.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_cut_log_halts_until_a_passkey_starts_a_new_run_of_anchors() {
    use kh_server::anchor::{AnchorConfig, Anchoring};
    use kh_server::anchor_log::{AnchorLog, router as anchor_router};
    use kh_server::anchor_wire::Key;

    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, _) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();

    let dir = std::env::temp_dir().join(format!("kh-anchor-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("key");
    std::fs::write(&key_file, "07".repeat(32)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = AnchorConfig {
        url: format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap(),
        key_file,
    };
    let receiver = anchor_router(Key::from_bytes([7; 32]), AnchorLog::open(&dir).unwrap());
    tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
    let http = kh_server::alerts::http_client().unwrap();
    let start = || Anchoring::new(Some(&cfg), s.store.clone(), http.clone(), None).unwrap();

    start().step().await.unwrap();
    let anchored = s.store.head().await.unwrap();
    // The last two events are cut off, as someone with the database file can.
    for sql in [
        "DROP TRIGGER events_no_delete",
        "DROP TRIGGER event_anchors_no_delete",
        "DELETE FROM event_anchors",
        "DELETE FROM events WHERE seq > (SELECT max(seq) - 2 FROM events)",
    ] {
        sqlx::query(sql).execute(s.store.pool()).await.unwrap();
    }
    s.store.verify(&[]).await.unwrap();
    start().step().await.unwrap();
    let now = page(&mut owner, "/").await;
    at(&now, r#"data-action="anchor.ack""#);
    at(
        &now,
        &format!("the outside copy has seen event {}", anchored.seq),
    );
    assert_eq!(event_count(&s, "anchor.mismatch").await, 1);
    // Still so after a restart, and said once.
    start().step().await.unwrap();
    assert_eq!(event_count(&s, "anchor.mismatch").await, 1);

    let (terms, fin) = owner
        .step_up("anchor.ack", None, json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(
        terms.to_string().contains("Newer events were removed"),
        "{terms}"
    );
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(r#"data-action="anchor.ack""#));

    // The new run is kept beside the old one, and the log matches again.
    start().step().await.unwrap();
    start().step().await.unwrap();
    let now = page(&mut owner, "/").await;
    assert!(!now.contains(r#"data-action="anchor.ack""#));
    let kept = std::fs::read_to_string(dir.join("anchors.jsonl")).unwrap();
    assert!(kept.contains(&anchored.hash.to_string()), "{kept}");
    assert!(kept.contains(r#""epoch":1"#), "{kept}");
    let mut conn = s.store.pool().acquire().await.unwrap();
    let state = kh_server::anchor::state(&mut conn).await.unwrap();
    let head = s.store.head().await.unwrap();
    assert_eq!((state.epoch, state.confirmed_seq), (1, Some(head.seq)));
    let settings = page(&mut owner, "/settings").await;
    at(&settings, "Outside copy of the event log");
}

#[tokio::test]
async fn an_ai_that_waits_for_an_approval_tells_the_owner() {
    use kh_server::asks::{Asks, WAITS};
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot", "Other"])
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook = format!("http://{}/hook", listener.local_addr().unwrap());
    let (tx, mut alerts) = tokio::sync::mpsc::unbounded_channel();
    let receiver = axum::Router::new().fallback(move |body: String| {
        let _ = tx.send(body);
        async { "ok" }
    });
    tokio::spawn(async move { axum::serve(listener, receiver).await });
    let id = kh_server::alerts::add(
        s.store.pool(),
        &s.alert_key,
        kh_server::alerts::ChannelKind::Webhook,
        "Hook",
        &hook.parse().unwrap(),
    )
    .await
    .unwrap();
    kh_server::alerts::set_important_only(s.store.pool(), &id, true)
        .await
        .unwrap();
    let [ci, other] = [0, 1].map(|i| Agent::new(s.base.clone(), &ids[i].token).unwrap());
    for a in [&ci, &other] {
        owner
            .set_ceiling(&a.id().await.unwrap(), open_ceiling(&[], &["api_key"]))
            .await
            .unwrap();
    }
    let mut asks = Asks::new(
        s.store.clone(),
        Some(s.alert_key.clone()),
        kh_server::alerts::http_client().unwrap(),
        "https://kh.example".into(),
    )
    .await
    .unwrap();
    let t = kh_store::now_ms();
    assert_eq!(asks.step(t).await.unwrap(), 0);

    // It names the AI and links to the page. What the AI wrote stays out.
    let first = ask(&ci, 1).await;
    assert_eq!(asks.step(t).await.unwrap(), 1);
    let got = alerts.recv().await.unwrap();
    assert!(got.contains(WAITS), "{got}");
    assert!(got.contains("CI bot asks for a key"), "{got}");
    assert!(got.contains("https://kh.example/requests"), "{got}");
    let written: String = sqlx::query_scalar("SELECT reason FROM requests")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    assert!(!got.contains(&written), "{got}");
    assert_eq!(asks.step(t).await.unwrap(), 0);

    // While that one waits, the next few minutes are quiet for this AI, and only for this one.
    let second = ask(&ci, 1).await;
    ask(&other, 1).await;
    assert_eq!(asks.step(t + 60_000).await.unwrap(), 1);
    assert!(alerts.recv().await.unwrap().contains("Other"));
    ask(&ci, 1).await;
    assert_eq!(asks.step(t + 6 * 60_000).await.unwrap(), 1);
    assert!(alerts.recv().await.unwrap().contains("CI bot"));

    // Once everything is answered, the next one is news at once.
    let waiting: Vec<String> =
        sqlx::query_scalar("SELECT id FROM requests WHERE state = 'pending'")
            .fetch_all(s.store.pool())
            .await
            .unwrap();
    assert!(waiting.contains(&first) && waiting.contains(&second));
    for id in waiting {
        let to = format!("/requests/{id}/decline");
        let r = owner.browser.post_form(&to, &[]).await.unwrap();
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    }
    assert_eq!(asks.step(t + 6 * 60_000).await.unwrap(), 0);
    ask(&other, 1).await;
    ask(&other, 1).await;
    assert_eq!(asks.step(t + 6 * 60_000).await.unwrap(), 1);
    let got = alerts.recv().await.unwrap();
    assert!(got.contains("Other asks for 2 things"), "{got}");
}

#[tokio::test]
async fn asking_for_a_decoy_pauses_the_ai_and_tells_the_owner() {
    let s = server().await;
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.base.clone(), &code, "Sam", &["CI bot", "Other"])
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook = format!("http://{}/hook", listener.local_addr().unwrap());
    let (tx, mut alerts) = tokio::sync::mpsc::unbounded_channel();
    let receiver = axum::Router::new().fallback(move |body: String| {
        let _ = tx.send(body);
        async { "ok" }
    });
    tokio::spawn(async move { axum::serve(listener, receiver).await });
    kh_server::alerts::add(
        s.store.pool(),
        &s.alert_key,
        kh_server::alerts::ChannelKind::Webhook,
        "Hook",
        &hook.parse().unwrap(),
    )
    .await
    .unwrap();

    // Whatever else the form says, a decoy has a random value, no destination and no admin mark.
    at(&page(&mut owner, "/keys/new").await, "It is a decoy");
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "prod/admin"),
                ("kind", "login"),
                ("lend", "decoy"),
                ("hosts", "forge.example"),
                ("sent_as", "basic"),
                ("allow", "GET /**"),
                ("admin", "on"),
                ("value_source", "entered"),
                ("username", "a-real-name"),
                ("password", "a-real-password"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let (key, canary, admin, tier): (String, bool, bool, String) =
        sqlx::query_as("SELECT id, canary, admin, tier FROM keys WHERE name = 'prod/admin'")
            .fetch_one(s.store.pool())
            .await
            .unwrap();
    assert!(canary && !admin && tier == "exposed");
    let stored = s.vault.value(&key).unwrap();
    assert!(!stored.contains("a-real"), "{stored}");
    let sent: i64 = sqlx::query_scalar("SELECT count(*) FROM key_destinations")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    assert_eq!(sent, 0);
    let keys = page(&mut owner, "/keys").await;
    at(&keys, "decoy");
    let ci: String = sqlx::query_scalar("SELECT id FROM identities WHERE name = 'CI bot'")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    let of = format!("/identities/{ci}");
    at(&page(&mut owner, &of).await, "Decoys are left out.");
    assert!(!keys.contains(&format!("/keys/{key}/replace")));

    let mut pauses = kh_server::pauses::Pauses::new(
        s.store.clone(),
        Some(s.alert_key.clone()),
        kh_server::alerts::http_client().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(pauses.step().await.unwrap(), 0);

    // The list of names leaves it out, and the answer is, byte for byte, the one for a key that does not exist; the next
    // call is refused as paused.
    let agent = Agent::new(s.base.clone(), &ids[0].token).unwrap();
    assert!(
        !agent
            .get("/api/v1/whoami")
            .await
            .unwrap()
            .body
            .contains("prod/admin")
    );
    let wants = async |key: &str| {
        let body = json!({ "key": key, "duration_secs": 600, "uses": 1, "reason": REASON });
        let r = agent.post("/api/v1/requests/key", &body).await.unwrap();
        let id = r.json().unwrap()["error"]["request_id"].clone();
        let mut headers = r.headers.clone();
        headers.remove("date");
        let same = r.body.replace(id.as_str().unwrap(), "r_");
        (r, (same, headers))
    };
    let (_, missing) = wants("prod/other").await;
    let (r, decoy) = wants("prod/admin").await;
    assert_eq!(missing, decoy);
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(
        r.json().unwrap()["error"]["refusal"]["rule"],
        "key_not_allowed",
        "{}",
        r.body
    );
    let r = agent
        .post("/api/v1/requests/new", &new_key_body(1))
        .await
        .unwrap();
    assert!(r.body.contains("identity_paused"), "{}", r.body);

    // One alert, and only one.
    assert_eq!(pauses.step().await.unwrap(), 1);
    let got = alerts.recv().await.unwrap();
    assert!(got.contains(kh_server::pauses::DECOY), "{got}");
    assert!(
        got.contains("CI bot") && got.contains("prod/admin"),
        "{got}"
    );
    assert_eq!(pauses.step().await.unwrap(), 0);

    // Asking too often pauses and tells the owner as well.
    let other = Agent::new(s.base.clone(), &ids[1].token).unwrap();
    for _ in 0..100 {
        let r = other
            .post("/api/v1/requests/new", &new_key_body(1))
            .await
            .unwrap();
        if r.body.contains("identity_paused") {
            break;
        }
    }
    assert_eq!(pauses.step().await.unwrap(), 1);
    let got = alerts.recv().await.unwrap();
    assert!(got.contains(kh_server::pauses::PAUSED), "{got}");
    assert!(got.contains("Other") && got.contains("too many"), "{got}");

    // A person pauses one AI from its page: no passkey, an event, an alert, and only that AI.
    let id: String = sqlx::query_scalar("SELECT id FROM identities WHERE name = 'Other'")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    let at_page = format!("/identities/{id}");
    let (_, fin) = owner
        .step_up("identity.resume", Some(&id), json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let shown = page(&mut owner, &at_page).await;
    at(&shown, "Pause Other");
    let to = format!("{}/pause", at_page);
    let r = owner.browser.post_form(&to, &[]).await.unwrap();
    assert_eq!(r.location(), at_page);
    let shown = page(&mut owner, &at_page).await;
    at(&shown, "Paused: by the owner");
    at(&shown, r#"id="resume""#);
    assert!(!shown.contains(r#"id="pause""#));
    assert_eq!(pauses.step().await.unwrap(), 1);
    let got = alerts.recv().await.unwrap();
    assert!(got.contains("Sam paused Other"), "{got}");
    let r = other
        .post("/api/v1/requests/new", &new_key_body(1))
        .await
        .unwrap();
    assert!(r.body.contains("identity_paused"), "{}", r.body);

    let (_, fin) = owner
        .step_up("identity.resume", Some(&id), json!({}), None)
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert_eq!(event_count(&s, "identity.resumed").await, 2);
    // "Shut it all down" pauses every AI and sends no alert for each.
    let r = owner.browser.post_json("/shutdown", &json!({})).await;
    r.unwrap().ok_json().unwrap();
    assert_eq!(pauses.step().await.unwrap(), 0);
}
