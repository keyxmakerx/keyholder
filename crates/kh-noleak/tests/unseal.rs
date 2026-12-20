//! No-leak scenario for unseal keys typed on the Now page: a share goes to the vault in one request and
//! nowhere else, not the step-up terms, the answer, the page, an event, the database, `/data` or the log. Its own
//! file, so its log capture is the only subscriber in the process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use kh_noleak::{Capture, Harness, Shape};
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{FakeVault, Owner};
use reqwest::StatusCode;
use serde_json::json;
use url::Url;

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

/// A vault that is sealed with three of five shares, and remembers what it was sent.
#[derive(Clone, Default)]
struct SealedVault {
    progress: Arc<std::sync::Mutex<u32>>,
    received: Arc<std::sync::Mutex<Vec<String>>>,
    refuse: Arc<std::sync::Mutex<Option<String>>>,
}

async fn sealed_vault() -> (String, SealedVault) {
    use axum::routing::{get, put};
    let v = SealedVault::default();
    let status = |p: u32| {
        format!(
            r#"{{"type":"shamir","initialized":true,"sealed":true,"t":3,"n":5,"progress":{p}}}"#
        )
    };
    let (a, b) = (v.clone(), v.clone());
    let app = axum::Router::new()
        .route(
            "/v1/sys/seal-status",
            get(move || {
                let p = *a.progress.lock().unwrap();
                async move { status(p) }
            }),
        )
        .route(
            "/v1/sys/unseal",
            put(move |body: axum::body::Bytes| {
                let v = b.clone();
                async move {
                    let key = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["key"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    v.received.lock().unwrap().push(key.clone());
                    if v.refuse.lock().unwrap().as_deref() == Some(key.as_str()) {
                        *v.progress.lock().unwrap() = 0;
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            r#"{"errors":["unseal failed, invalid key"]}"#.to_owned(),
                        );
                    }
                    let mut p = v.progress.lock().unwrap();
                    *p += 1;
                    (axum::http::StatusCode::OK, status(*p))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, v)
}

#[tokio::test]
async fn unseal_keys_stay_out() {
    let mut h = Harness::new();
    let good = h.plant("unseal key the vault took", Shape::Secret);
    let refused = h.plant("unseal key the vault refused", Shape::Secret);
    let malformed = h.plant("text that is not an unseal key", Shape::Secret);

    let logs = Capture::new();
    let writer = logs.clone();
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter("debug")
        .with_writer(move || writer.clone())
        .try_init();

    let (vault_addr, sealed) = sealed_vault().await;
    *sealed.refuse.lock().unwrap() = Some(refused.value().to_owned());
    let dir = tempfile::tempdir().unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let token_file = secrets.path().join("vault-token");
    std::fs::write(&token_file, "s.noleak-vault-token\n").unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.path().to_path_buf()).unwrap();
    let vc = kh_vault::VaultConfig {
        addr: vault_addr.parse().unwrap(),
        ca_file: None,
        token_file,
        data_dir: dir.path().to_path_buf(),
        timeout: std::time::Duration::from_secs(2),
    };
    cfg.vault = Some(vc.clone());
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let lender = kh_lend::Lender::new(
        store.clone(),
        FakeVault::default(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let (_seal_tx, seal) = tokio::sync::watch::channel(kh_vault::health::SealState::Sealed);
    let client = Arc::new(kh_vault::VaultClient::new(&vc).unwrap());
    let app = App::with_vault(cfg, store.clone(), Some(lending), Some(seal), Some(client)).unwrap();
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
    let (mut owner, _) = Owner::set_up(base, &code, "Sam", &["CI bot"])
        .await
        .unwrap();

    let now = owner.browser.get("/").await.unwrap();
    assert!(now.body.contains(r#"id="unseal""#), "no unseal form");
    for (share, want) in [
        (format!("{} !", malformed.value()), StatusCode::BAD_REQUEST),
        (refused.value().to_owned(), StatusCode::CONFLICT),
        (good.value().to_owned(), StatusCode::OK),
    ] {
        let (terms, fin) = owner
            .step_up("vault.unseal", None, json!({}), Some(&share))
            .await
            .unwrap();
        assert_eq!(fin.status, want, "{}", fin.body);
        h.observe_str("unseal terms", &terms.to_string());
        h.observe_str("unseal answer", &fin.body);
    }
    let now = owner.browser.get("/").await.unwrap();
    assert!(now.body.contains("1 of 3"), "progress not shown");
    h.observe_str("page /", &now.body);

    let rows = dump(&store).await;
    assert!(rows.contains("vault.unseal_share") && rows.contains("vault.unseal_refused"));
    h.observe_str("database rows", &rows);
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(store.pool())
        .await
        .unwrap();
    h.observe_dir("data directory", dir.path()).unwrap();
    h.observe_capture("server log", &logs);
    h.assert_clean();

    // The control: the vault itself was sent the two well-formed keys, and nothing else.
    let received = sealed.received.lock().unwrap().clone();
    assert_eq!(
        received,
        [refused.value().to_owned(), good.value().to_owned()]
    );
    h.observe_str("what the vault received", &received.join("\n"));
    assert!(h.check().is_err());
}
