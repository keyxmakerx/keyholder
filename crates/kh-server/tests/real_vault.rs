//! The drift check against a real vault: a policy edited by root halts lending, records `vault.drift` and alerts;
//! an acknowledgement while the edit is still there halts again; putting the policy back lets lending go on.
//!
//! Needs the vault `tests/vault-probe/run.sh` starts: `KH_TEST_VAULT_ADDR`, `KH_TEST_VAULT_TOKEN_FILE`,
//! `KH_TEST_VAULT_OBSERVER_TOKEN_FILE`, `KH_TEST_VAULT_ROOT_TOKEN`, and `KH_TEST_VAULT_CA` for https. Without them it
//! skips, unless `KH_REQUIRE_VAULT` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kh_lend::Halt;
use kh_server::ops::{DriftCheck, Recorded, drift_halt};
use kh_vault::health::SealState;
use kh_vault::layout::LOAN_POLICY;
use kh_vault::{VaultClient, VaultConfig};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{mpsc, watch};

struct Env {
    addr: String,
    root: String,
    ca: Option<PathBuf>,
    vault: VaultConfig,
    observer: VaultConfig,
    dir: PathBuf,
}

fn env() -> Option<Env> {
    let Ok(addr) = std::env::var("KH_TEST_VAULT_ADDR") else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_ADDR is not"
        );
        eprintln!("skipped: KH_TEST_VAULT_ADDR is not set");
        return None;
    };
    let dir = std::env::temp_dir().join(format!("kh-drift-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from);
    let vault = VaultConfig {
        addr: addr.parse().unwrap(),
        ca_file: ca.clone(),
        token_file: std::env::var("KH_TEST_VAULT_TOKEN_FILE")
            .expect("KH_TEST_VAULT_TOKEN_FILE")
            .into(),
        data_dir: dir.clone(),
        timeout: Duration::from_secs(10),
    };
    let observer = VaultConfig {
        token_file: std::env::var("KH_TEST_VAULT_OBSERVER_TOKEN_FILE")
            .expect("KH_TEST_VAULT_OBSERVER_TOKEN_FILE")
            .into(),
        ..vault.clone()
    };
    Some(Env {
        addr,
        root: std::env::var("KH_TEST_VAULT_ROOT_TOKEN").expect("KH_TEST_VAULT_ROOT_TOKEN"),
        ca,
        vault,
        observer,
        dir,
    })
}

/// Writes a policy as root: the change an attacker or a careless admin makes.
async fn put_policy(e: &Env, name: &str, text: &str) {
    // Installs the process-wide rustls provider reqwest needs.
    let _ = kh_server::alerts::http_client().unwrap();
    let mut b = reqwest::Client::builder().no_proxy();
    if let Some(ca) = &e.ca {
        let pem = std::fs::read(ca).unwrap();
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem).unwrap());
    }
    let resp = b
        .build()
        .unwrap()
        .put(format!("{}/v1/sys/policies/acl/{name}", e.addr))
        .header("X-Vault-Token", &e.root)
        .json(&json!({ "policy": text }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
}

/// A webhook that hands each request body to the test.
async fn webhook() -> (url::Url, mpsc::UnboundedReceiver<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read the head, then as much body as Content-Length says.
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(head_end) = text.find("\r\n\r\n") {
                        let len = text[..head_end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= head_end + 4 + len {
                            let body = String::from_utf8_lossy(&buf[head_end + 4..]).into_owned();
                            let _ = tx.send(body);
                            break;
                        }
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}/hook").parse().unwrap(), rx)
}

async fn drift_events(store: &kh_server::events::Store) -> usize {
    store
        .events_after(0, 1000)
        .await
        .unwrap()
        .iter()
        .filter(|e| e.record.kind == "vault.drift")
        .count()
}

/// What a person acknowledging does to the switch (the passkey step-up is tested in tests/web.rs).
async fn acknowledge(store: &kh_server::events::Store) {
    sqlx::query("UPDATE lending_state SET drift_at = NULL, drift_summary = NULL WHERE id = 1")
        .execute(store.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn an_edited_policy_halts_lending_and_alerts() {
    let Some(e) = env() else { return };
    let store = kh_server::db::open(&e.dir.join("keyholder.sqlite3"))
        .await
        .unwrap();
    let (hook, mut alerts) = webhook().await;
    let key = Arc::new(kh_server::sealed::AlertKey::derive(b"drift-test-token"));
    kh_server::alerts::add(
        store.pool(),
        &key,
        kh_server::alerts::ChannelKind::Webhook,
        "test",
        &hook,
    )
    .await
    .unwrap();

    // The lending core over the same vault, to ask it whether it is halted.
    let mut cfg =
        kh_server::config::Config::new("http://localhost:8080", "127.0.0.1:0", e.dir.clone())
            .unwrap();
    cfg.vault = Some(e.vault.clone());
    let lending = kh_server::lending::build(&cfg, &store)
        .unwrap()
        .unwrap()
        .lending;

    let (_seal_tx, seal) = watch::channel(SealState::Unsealed);
    let check = DriftCheck {
        observer: Arc::new(VaultClient::new(&e.observer).unwrap()),
        store: store.clone(),
        http: kh_server::alerts::http_client().unwrap(),
        alert_key: Some(key.clone()),
        seal,
        allow_weak_vault: std::env::var("KH_TEST_WEAK_VAULT").is_ok_and(|v| v == "1"),
    };

    // As setup.sh left it, the vault matches.
    assert_eq!(check.run_once().await, Some(Recorded::Clean));
    assert!(drift_halt(&store).await.unwrap().is_none());
    assert_ne!(lending.halted().await.unwrap(), Some(Halt::VaultDrift));

    // Root widens the loan policy: every loan token could now read another path.
    let original =
        kh_vault::layout::loan_policy(&check.observer.token_auth_accessor().await.unwrap());
    let widened = format!("{original}\npath \"kv/data/*\" {{\n  capabilities = [\"read\"]\n}}\n");
    put_policy(&e, LOAN_POLICY, &widened).await;

    assert_eq!(check.run_once().await, Some(Recorded::Halted));
    let halt = drift_halt(&store).await.unwrap().expect("halted");
    assert!(halt.summary.contains(LOAN_POLICY), "{}", halt.summary);
    assert_eq!(lending.halted().await.unwrap(), Some(Halt::VaultDrift));
    assert_eq!(drift_events(&store).await, 1);
    let alert = tokio::time::timeout(Duration::from_secs(10), alerts.recv())
        .await
        .expect("an alert within 10 s")
        .unwrap();
    assert!(alert.contains("vault drift"), "{alert}");
    assert!(alert.contains(LOAN_POLICY), "{alert}");

    // The same drift an hour later is not news.
    assert_eq!(check.run_once().await, Some(Recorded::Unchanged));
    assert_eq!(drift_events(&store).await, 1);

    // Acknowledged while the edit is still there: the next check halts again, and alerts again.
    acknowledge(&store).await;
    assert_eq!(
        lending
            .halted()
            .await
            .unwrap()
            .filter(|h| *h == Halt::VaultDrift),
        None
    );
    assert_eq!(check.run_once().await, Some(Recorded::Halted));
    assert_eq!(lending.halted().await.unwrap(), Some(Halt::VaultDrift));
    assert_eq!(drift_events(&store).await, 2);
    tokio::time::timeout(Duration::from_secs(10), alerts.recv())
        .await
        .expect("a second alert")
        .unwrap();

    // Put back and acknowledged: the check is clean and lending is not halted for drift.
    put_policy(&e, LOAN_POLICY, &original).await;
    acknowledge(&store).await;
    assert_eq!(check.run_once().await, Some(Recorded::Clean));
    assert!(drift_halt(&store).await.unwrap().is_none());
    assert_ne!(lending.halted().await.unwrap(), Some(Halt::VaultDrift));
    store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_sealed_or_unknown_vault_is_not_checked() {
    let Some(e) = env() else { return };
    let store = kh_server::db::open(&e.dir.join("keyholder.sqlite3"))
        .await
        .unwrap();
    let (_seal_tx, seal) = watch::channel(SealState::Sealed);
    let check = DriftCheck {
        observer: Arc::new(VaultClient::new(&e.observer).unwrap()),
        store: store.clone(),
        http: kh_server::alerts::http_client().unwrap(),
        alert_key: None,
        seal,
        allow_weak_vault: true,
    };
    // The seal watcher speaks for a sealed vault; a check that could not look must not halt for drift.
    assert_eq!(check.run_once().await, None);
    assert!(drift_halt(&store).await.unwrap().is_none());
}
