//! No-leak scenarios for `kh-server`: a new key's value given at the step-up finish, a key added on
//! the Keys screen, a value replaced with a passkey (each also when the vault refuses it), and
//! secrets on the command line of a call to the old read route, must reach no log line, no row
//! (ceremonies, proofs, events, uses), no file in the data directory, no error and no answer to the
//! agent, whether the finish fails or succeeds. Alert channel URLs are credentials too: they are sealed in `/data`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use kh_noleak::{Capture, Harness, Shape};
use kh_server::alerts::{self, ChannelKind};
use kh_server::config::Config;
use kh_server::sealed::AlertKey;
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
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.path().to_path_buf()).unwrap();
    // Keyholder's vault token file, outside the data directory: the key for sealed alert URLs.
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
        "new_key": {
            "name": "grafana-reader", "tier": "brokered", "value_source": "entered",
            "destination": { "hosts": "grafana.example", "sent_as": "bearer", "allow": "GET /**" },
        },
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
        .approve_new_key(
            &rid,
            600,
            2,
            "grafana-reader",
            "grafana.example",
            value.value(),
        )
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
    // The old read route hands out nothing: it answers 410 and never asks the vault.
    assert_eq!(read.status, StatusCode::GONE, "{}", read.body);
    assert_eq!(vault.reads(), 0);
    h.observe_str("read answer", &read.body);
    let loan = ok["loan"].as_str().unwrap().to_owned();
    // A read that fails, after the loan is gone, with the secret again.
    let back = agent
        .post(&format!("/api/v1/loans/{loan}/return"), &json!({}))
        .await
        .unwrap();
    h.observe_str("return answer", &back.body);
    // A "didn't work" report on the ended loan, quoting the secret in a header.
    let report = agent
        .post(
            &format!("/api/v1/loans/{loan}/report"),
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
    assert_eq!(refused.status, StatusCode::GONE);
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
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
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
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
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
    assert!(rows.contains("grafana-reader"));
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

    // The harness itself: the value, where the vault holds it, is found.
    h.observe_str(
        "the vault's own copy",
        &vault.value(&key).unwrap_or_default(),
    );
    assert!(h.check().is_err());
}

#[tokio::test]
async fn alert_channel_urls_are_sealed_in_data() {
    let mut h = Harness::new();
    let hook = h.plant("webhook URL token", Shape::Secret);
    let topic = h.plant("ntfy topic", Shape::Secret);
    let vault_token = h.plant("keyholder vault token", Shape::VaultToken);

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    // The vault token lives outside /data, as in the container.
    let token_file = dir.path().join("vault-token");
    std::fs::write(&token_file, format!("{}\n", vault_token.value())).unwrap();
    let key = AlertKey::from_token_file(&token_file, &data).unwrap();

    let store = kh_server::db::open(&data.join("keyholder.sqlite3"))
        .await
        .unwrap();
    for (kind, url) in [
        (
            ChannelKind::Webhook,
            format!("https://hooks.example.test/api/webhooks/1/{}", hook.value()),
        ),
        (
            ChannelKind::Ntfy,
            format!("https://ntfy.example.test/{}", topic.value()),
        ),
    ] {
        let url = alerts::validate_url(&url).unwrap();
        alerts::add(store.pool(), &key, kind, "Phone", &url)
            .await
            .unwrap();
    }

    // What the pages and logs can see of a channel: its hint and its Debug form.
    let channels = alerts::list(store.pool(), Some(&key)).await.unwrap();
    assert_eq!(channels.len(), 2);
    for ch in &channels {
        assert!(ch.readable());
        h.observe_str("channel hint", &ch.safe_url());
        h.observe_debug("channel", ch);
    }
    // With another key (the vault token was replaced), nothing opens, and the error says so plainly.
    let other = AlertKey::derive(b"s.another-token");
    let http = alerts::http_client().unwrap();
    for ch in alerts::list(store.pool(), Some(&other)).await.unwrap() {
        assert!(!ch.readable());
        let err = alerts::send(&http, &ch, "t", "m").await.unwrap_err();
        h.observe_str("send error", &err);
    }
    for e in store.events_after(0, 1000).await.unwrap() {
        h.observe_debug("event", &e);
    }
    drop(store);
    h.observe_dir("/data", &data).unwrap();
    h.assert_clean();
}
