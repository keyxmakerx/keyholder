//! The hard rule: Keyholder never hands a stored secret to an agent.
//!
//! Marker values are stored the ways an owner stores them (with a new key's approval, and on the
//! Keys screen), and loans of them are approved. Then every operation in the agent API contract
//! (`docs/api/openapi.json`) is called, with good and bad inputs, before and after the loans end, and
//! the whole of every answer (status line, headers and body) is shown to the harness. No marker may
//! appear in any of them.
//!
//! The test also fails if the contract has an operation it did not call, so a route added to the
//! contract without a scenario here breaks the build.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use kh_noleak::{Harness, Shape};
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{Agent, FakeVault, Owner, Resp, open_ceiling};
use reqwest::Method;
use serde_json::{Value, json};
use url::Url;

const REASON: &str = "export the uptime dashboards for the backup";

/// Every operation the contract lists, as `METHOD /path` with its `{id}` placeholders.
fn contract_operations() -> BTreeSet<String> {
    let doc: Value = serde_json::from_str(kh_server::api::OPENAPI_JSON).unwrap();
    let mut out = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, _) in item.as_object().unwrap() {
            if ["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                out.insert(format!("{} {path}", method.to_uppercase()));
            }
        }
    }
    out
}

/// Calls the API and shows the harness all of the answer.
struct Driver {
    h: Harness,
    called: BTreeSet<String>,
}

impl Driver {
    fn see(&mut self, sink: &str, r: &Resp) {
        let mut all = format!("{}\n", r.status);
        for (k, v) in &r.headers {
            all.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
        }
        all.push_str(&r.body);
        self.h.observe_str(sink, &all);
    }

    /// One call. `op` is the contract operation it exercises; `path` is the real path.
    async fn call(
        &mut self,
        agent: &Agent,
        op: &str,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Resp {
        let r = agent.call(method, path, body).await.unwrap();
        self.see(&format!("{op} as {path}"), &r);
        self.called.insert(op.to_owned());
        r
    }
}

#[tokio::test]
async fn no_answer_to_an_agent_holds_a_stored_value() {
    let mut h = Harness::new();
    let api_value = h.plant("API key value", Shape::Secret);
    let password = h.plant("login password", Shape::Secret);
    let added = h.plant("value added on the Keys screen", Shape::Secret);

    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.path().to_path_buf()).unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let token_file = secrets.path().join("vault-token");
    std::fs::write(&token_file, "s.noleak-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file,
        data_dir: dir.path().to_path_buf(),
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
    let base = Url::parse(&origin).unwrap();
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base.clone(), &ids[0].token).unwrap();
    let stranger = Agent::new(base, "kh_not-a-real-token-0000000000000000").unwrap();
    let id = agent.id().await.unwrap();
    owner
        .set_ceiling(&id, open_ceiling(&[], &["api_key", "login"]))
        .await
        .unwrap();

    let mut d = Driver {
        h,
        called: BTreeSet::new(),
    };

    // Two new keys, stored with their approvals: an API key and a login.
    let ask = |service: &str, kind: &str| {
        json!({
            "service": service, "kind": kind, "duration_secs": 600, "uses": 3, "reason": REASON,
        })
    };
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/new",
            Method::POST,
            "/api/v1/requests/new",
            Some(&ask("Grafana on the lab network", "api_key")),
        )
        .await;
    let api_rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let ok = owner
        .approve_new_key(
            &api_rid,
            600,
            3,
            "grafana-reader",
            "grafana.example",
            api_value.value(),
        )
        .await
        .unwrap();
    let api_loan = ok["loan"].as_str().unwrap().to_owned();
    let api_key = ok["key"].as_str().unwrap().to_owned();
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/new",
            Method::POST,
            "/api/v1/requests/new",
            Some(&ask("Postgres on the backup host", "login")),
        )
        .await;
    let login_rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let login = json!({ "username": "backup", "password": password.value() }).to_string();
    let ok = owner
        .approve_new_key(&login_rid, 600, 3, "backup-db", "grafana.example", &login)
        .await
        .unwrap();
    let login_loan = ok["loan"].as_str().unwrap().to_owned();
    let login_key = ok["key"].as_str().unwrap().to_owned();

    // A third key, added on the Keys screen, then lent.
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
                ("value", added.value()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, reqwest::StatusCode::SEE_OTHER, "{}", r.body);
    let added_key: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = 'forge/deploy'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    owner
        .set_ceiling(
            &id,
            open_ceiling(&[&api_key, &login_key, &added_key], &["api_key", "login"]),
        )
        .await
        .unwrap();
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/key",
            Method::POST,
            "/api/v1/requests/key",
            Some(&json!({ "key": "forge/deploy", "duration_secs": 600, "uses": 2, "reason": REASON })),
        )
        .await;
    let added_rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let ok = owner.approve(&added_rid, 600, 2).await.unwrap();
    let added_loan = ok["loan"].as_str().unwrap().to_owned();

    // A request that stays pending, to read and cancel.
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/key",
            Method::POST,
            "/api/v1/requests/key",
            Some(&json!({ "key": api_key, "duration_secs": 300, "uses": 1, "reason": REASON })),
        )
        .await;
    let pending = r.json().unwrap()["id"].as_str().unwrap().to_owned();

    // Every read-only route, while the loans are active.
    for (op, path) in [
        ("GET /api/v1/whoami", "/api/v1/whoami".to_owned()),
        ("GET /api/v1/status", "/api/v1/status".to_owned()),
        ("GET /api/v1/client", "/api/v1/client".to_owned()),
        (
            "GET /api/v1/openapi.json",
            "/api/v1/openapi.json".to_owned(),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{api_rid}"),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{login_rid}?wait=0"),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{added_rid}"),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{pending}"),
        ),
    ] {
        d.call(&agent, op, Method::GET, &path, None).await;
    }

    // The old read route, every way an agent might call it: by name, by id, with a loan, with a
    // command line, with a bad body, and as a stranger. None may carry a value.
    for body in [
        json!({ "key": "grafana-reader", "reason": REASON }),
        json!({ "key": api_key, "loan": api_loan, "reason": REASON }),
        json!({ "key": "backup-db", "reason": REASON, "argv": ["psql", "-c", "select 1"] }),
        json!({ "key": login_key, "loan": login_loan, "reason": REASON }),
        json!({ "key": "forge/deploy", "loan": added_loan, "reason": REASON }),
        json!({ "key": "no-such-key", "reason": REASON }),
        json!({ "nonsense": true }),
    ] {
        let r = d
            .call(
                &agent,
                "POST /api/v1/read",
                Method::POST,
                "/api/v1/read",
                Some(&body),
            )
            .await;
        assert_eq!(r.status, reqwest::StatusCode::GONE, "{}", r.body);
    }
    let r = stranger
        .call(
            Method::POST,
            "/api/v1/read",
            Some(&json!({ "key": "grafana-reader", "reason": REASON })),
        )
        .await
        .unwrap();
    d.see("POST /api/v1/read as a stranger", &r);
    assert_eq!(vault.reads(), 0, "the vault was read for an agent");

    // Cancel the pending request, then try to cancel a decided one.
    for rid in [&pending, &api_rid] {
        d.call(
            &agent,
            "DELETE /api/v1/requests/{id}",
            Method::DELETE,
            &format!("/api/v1/requests/{rid}"),
            None,
        )
        .await;
    }

    // Report one loan, return the others, then return and report each again.
    d.call(
        &agent,
        "POST /api/v1/loans/{id}/report",
        Method::POST,
        &format!("/api/v1/loans/{login_loan}/report"),
        Some(
            &json!({ "outcome": "failed", "note": "psql said the password was wrong for backup" }),
        ),
    )
    .await;
    for loan in [&api_loan, &added_loan, &login_loan] {
        d.call(
            &agent,
            "POST /api/v1/loans/{id}/return",
            Method::POST,
            &format!("/api/v1/loans/{loan}/return"),
            Some(&json!({})),
        )
        .await;
        d.call(
            &agent,
            "POST /api/v1/loans/{id}/report",
            Method::POST,
            &format!("/api/v1/loans/{loan}/report"),
            Some(
                &json!({ "outcome": "failed", "note": "the dashboard export answered 401 again" }),
            ),
        )
        .await;
    }

    // Everything again after the loans ended, and the errors: unknown ids, routes and methods.
    for (op, method, path) in [
        (
            "GET /api/v1/status",
            Method::GET,
            "/api/v1/status".to_owned(),
        ),
        (
            "GET /api/v1/whoami",
            Method::GET,
            "/api/v1/whoami".to_owned(),
        ),
        (
            "GET /api/v1/requests/{id}",
            Method::GET,
            "/api/v1/requests/r_01jfz3q8w2k7m4n6p8r0s2t4va".to_owned(),
        ),
        (
            "POST /api/v1/loans/{id}/return",
            Method::POST,
            "/api/v1/loans/l_01jfz3q8w2k7m4n6p8r0s2t4va/return".to_owned(),
        ),
        (
            "unknown route",
            Method::GET,
            format!("/api/v1/keys/{api_key}"),
        ),
        ("unknown route", Method::GET, "/api/v1/values".to_owned()),
        ("wrong method", Method::GET, "/api/v1/read".to_owned()),
    ] {
        d.call(&agent, op, method, &path, Some(&json!({}))).await;
    }
    for path in ["/api/v1/whoami", "/api/v1/status"] {
        let r = stranger.call(Method::GET, path, None).await.unwrap();
        d.see(&format!("{path} as a stranger"), &r);
    }
    assert_eq!(vault.reads(), 0, "the vault was read for an agent");

    // Every operation in the contract was called.
    let ops = contract_operations();
    let missing: Vec<_> = ops.difference(&d.called).collect();
    assert!(
        missing.is_empty(),
        "contract operations with no scenario here: {missing:?}; add them to tests/agent_api.rs"
    );
    assert!(d.h.observed() > 30);
    d.h.assert_clean();

    // The harness itself: the vault's own copy of a value is found.
    d.h.observe_str(
        "the vault's own copy",
        &vault.value(&api_key).unwrap_or_default(),
    );
    assert!(d.h.check().is_err());
}
