//! No-leak scenarios for `kh-server`: a new key's value given at the step-up finish, a key added on
//! the Keys screen, a value replaced with a passkey (each also when the vault refuses it), and
//! secrets on a read's command line, must reach no log line, no row (ceremonies, proofs, events, uses), no
//! file in the data directory and no error, whether the finish fails or succeeds. Only the read's
//! own answer carries the value.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use kh_noleak::{Capture, Harness, Shape};
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{Agent, FakeVault, Owner, open_ceiling};
use reqwest::{Method, StatusCode};
use serde_json::json;
use url::Url;

const REASON: &str = "export the uptime dashboards for the backup";

async fn dump(store: &kh_store::Store) -> String {
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
            .fetch_all(store.pool())
            .await
            .unwrap();
    let mut out = String::new();
    for t in tables {
        let cols: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{t}')"
        )))
        .fetch_all(store.pool())
        .await
        .unwrap();
        let pairs: Vec<String> = cols
            .iter()
            .map(|c| {
                format!(
                    "'{c}', CASE WHEN typeof(\"{c}\") = 'blob' THEN hex(\"{c}\") ELSE \"{c}\" END"
                )
            })
            .collect();
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT json_object({}) FROM \"{t}\"",
            pairs.join(", ")
        )))
        .fetch_all(store.pool())
        .await
        .unwrap();
        assert!(!cols.is_empty(), "{t}");
        out.push_str(&rows.join("\n"));
        out.push('\n');
    }
    out
}

#[tokio::test]
async fn a_new_keys_value_and_command_line_secrets_stay_out() {
    let mut h = Harness::new();
    let value = h.plant("new key's value", Shape::Secret);
    let failed_value = h.plant("value of a finish that failed", Shape::Secret);
    let flag = h.plant("password on the command line", Shape::Secret);
    let added = h.plant("value of a key added on the Keys screen", Shape::Secret);
    let added_failed = h.plant("value of an add the vault refused", Shape::Secret);
    let replaced = h.plant("replaced value", Shape::Secret);
    let replaced_failed = h.plant("replaced value the vault refused", Shape::Secret);

    let logs = Capture::new();
    let writer = logs.clone();
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter("debug")
        .with_writer(move || writer.clone())
        .try_init();

    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let cfg = Config::new(&origin, "127.0.0.1:0", dir.path().to_path_buf()).unwrap();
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
    let agent = Agent::new(base, &ids[0].token).unwrap();
    let id = agent.id().await.unwrap();
    owner
        .set_ceiling(&id, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();
    let ask = json!({
        "service": "Grafana on the lab network",
        "kind": "api_key",
        "duration_secs": 600,
        "uses": 2,
        "reason": REASON,
    });

    // A finish that fails: the agent cancels between the tap and the finish.
    let r = agent
        .post("/api/v1/requests/new", &ask)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let rid = r["id"].as_str().unwrap().to_owned();
    let input = json!({
        "duration_secs": 600, "uses": 2,
        "new_key": { "name": "grafana-reader", "tier": "exposed", "value_source": "entered" },
    });
    let start = owner
        .browser
        .post_json(
            "/auth/step-up/start",
            &json!({ "action": "request.approve", "subject": rid, "input": input }),
        )
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    agent
        .call(Method::DELETE, &format!("/api/v1/requests/{rid}"), None)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let a = owner.passkey.assert(&start["options"]).unwrap();
    let fin = owner
        .browser
        .post_json(
            "/auth/step-up/finish",
            &json!({
                "action": "request.approve", "ceremony": start["ceremony"],
                "credential": a, "value": failed_value.value(),
            }),
        )
        .await
        .unwrap();
    assert_ne!(fin.status, StatusCode::OK);
    h.observe_str("failed finish answer", &fin.body);

    // A finish that works, then a read with secrets on its command line.
    let r = agent
        .post("/api/v1/requests/new", &ask)
        .await
        .unwrap()
        .ok_json()
        .unwrap();
    let rid = r["id"].as_str().unwrap().to_owned();
    let ok = owner
        .approve_new_key(&rid, 600, 2, "grafana-reader", "exposed", value.value())
        .await
        .unwrap();
    h.observe_str("finish answer", &ok.to_string());
    let read = agent
        .post(
            "/api/v1/read",
            &json!({
                "key": "grafana-reader",
                "reason": REASON,
                "argv": ["psql", format!("--password={}", flag.value()), "-c", "select 1"],
            }),
        )
        .await
        .unwrap();
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert!(
        read.body.contains(value.value()),
        "the read answers with the value"
    );
    // A read that fails, after the loan is gone, with the secret again.
    let back = agent
        .post(
            &format!(
                "/api/v1/loans/{}/return",
                read.json().unwrap()["loan"]["id"].as_str().unwrap()
            ),
            &json!({}),
        )
        .await
        .unwrap();
    h.observe_str("return answer", &back.body);
    // A "didn't work" report on the ended loan, quoting the secret in a header.
    let report = agent
        .post(
            &format!(
                "/api/v1/loans/{}/report",
                read.json().unwrap()["loan"]["id"].as_str().unwrap()
            ),
            &json!({
                "outcome": "failed",
                "note": format!("psql refused Authorization: Bearer {} with an error", flag.value()),
            }),
        )
        .await
        .unwrap();
    assert_eq!(report.status, StatusCode::OK, "{}", report.body);
    h.observe_str("report answer", &report.body);
    let refused = agent
        .post(
            "/api/v1/read",
            &json!({
                "key": "grafana-reader",
                "reason": REASON,
                "argv": ["psql", format!("--password={}", flag.value())],
            }),
        )
        .await
        .unwrap();
    assert_eq!(refused.status, StatusCode::CONFLICT);
    h.observe_str("refused read answer", &refused.body);
    // Keys added on the Keys screen, once refused by the vault and once taken.
    vault.set_unreachable(true);
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("value_source", "entered"),
                ("value", added_failed.value()),
            ],
        )
        .await
        .unwrap();
    h.observe_str("refused add answer", &r.body);
    vault.set_unreachable(false);
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("value_source", "entered"),
                ("value", added.value()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    h.observe_str("add answer", &r.body);
    // A value replaced with a passkey, once refused by the vault and once taken.
    let key = ok["key"].as_str().unwrap().to_owned();
    vault.set_unreachable(true);
    let (_, fin) = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some(replaced_failed.value()),
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::CONFLICT, "{}", fin.body);
    h.observe_str("refused replace answer", &fin.body);
    vault.set_unreachable(false);
    let (_, fin) = owner
        .step_up(
            "key.replace_value",
            Some(&key),
            json!({}),
            Some(replaced.value()),
        )
        .await
        .unwrap();
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    h.observe_str("replace answer", &fin.body);
    assert_eq!(vault.value(&key).as_deref(), Some(replaced.value()));
    for p in ["/keys", "/keys/new"] {
        let page = owner.browser.get(p).await.unwrap();
        h.observe_str(&format!("page {p}"), &page.body);
    }

    let status = agent.get("/api/v1/status").await.unwrap();
    h.observe_str("status", &status.body);
    for p in ["/", "/settings"] {
        let page = owner.browser.get(p).await.unwrap();
        h.observe_str(&format!("page {p}"), &page.body);
    }

    let rows = dump(&store).await;
    assert!(rows.contains("grafana-reader") && rows.contains("[redacted]"));
    h.observe_str("database rows", &rows);
    store.verify(&[]).await.unwrap();
    // Push the WAL into the main file so freed pages are looked at too.
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(store.pool())
        .await
        .unwrap();
    h.observe_dir("data directory", dir.path()).unwrap();
    h.observe_capture("server log", &logs);
    assert!(h.observed() > 5);
    assert!(
        !logs.bytes().is_empty(),
        "the server logged nothing to look at"
    );
    h.assert_clean();

    // The harness itself: the read's answer, which must carry the value, is found.
    h.observe_str("the read's own answer", &read.body);
    assert!(h.check().is_err());
}
