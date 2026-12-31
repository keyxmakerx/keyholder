//! The seal watcher turns each change of seal state into an event and, on unseal, runs the sweep.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use kh_server::seal::{OnUnseal, follow};
use kh_vault::health::SealState;
use tokio::sync::watch;

async fn store() -> kh_server::events::Store {
    let dir = std::env::temp_dir().join(format!("kh-seal-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    kh_server::db::open(&dir.join("keyholder.sqlite3"))
        .await
        .unwrap()
}

async fn vault_events(store: &kh_server::events::Store) -> Vec<(String, String)> {
    store
        .events_after(0, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.record.kind.starts_with("vault."))
        .map(|e| (e.record.kind, e.record.data))
        .collect()
}

async fn settle(store: &kh_server::events::Store, n: usize) {
    for _ in 0..200 {
        if vault_events(store).await.len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn transitions_become_events_and_unseal_runs_the_sweep() {
    let store = store().await;
    let sweeps = Arc::new(AtomicU32::new(0));
    let counter = sweeps.clone();
    let on_unseal: OnUnseal = Box::new(move || {
        let counter = counter.clone();
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
        })
    });
    let (tx, rx) = watch::channel(SealState::Unreachable);
    let task = tokio::spawn(follow(
        rx,
        store.clone(),
        kh_server::alerts::http_client().unwrap(),
        None,
        on_unseal,
    ));

    tx.send(SealState::Unsealed).unwrap();
    settle(&store, 1).await;
    tx.send(SealState::Sealed).unwrap();
    settle(&store, 2).await;
    // Repeating a state is not a change.
    tx.send(SealState::Sealed).unwrap();
    tx.send(SealState::Unsealed).unwrap();
    settle(&store, 3).await;
    drop(tx);
    task.await.unwrap();

    let got = vault_events(&store).await;
    let kinds: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(kinds, ["vault.unsealed", "vault.sealed", "vault.unsealed"]);
    assert!(got[0].1.contains(r#""from":"start""#), "{}", got[0].1);
    assert!(got[2].1.contains(r#""from":"sealed""#), "{}", got[2].1);
    assert_eq!(
        sweeps.load(Ordering::SeqCst),
        2,
        "once at start, once on return"
    );
    store.verify(&[]).await.unwrap();
}

/// "Vault sealed" is the alert that matters most, so prove it reaches a channel whose URL is sealed at rest.
#[tokio::test]
async fn a_sealed_vault_alert_reaches_a_sealed_channel() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let store = store().await;
    let key = Arc::new(kh_server::sealed::AlertKey::derive(b"s.seal-test-token"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let receiver = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 16384];
        let mut n = 0;
        // Read until the JSON body has arrived.
        while !String::from_utf8_lossy(&buf[..n]).contains("vault sealed") {
            let m = s.read(&mut buf[n..]).await.unwrap();
            assert!(m > 0, "connection closed before the alert arrived");
            n += m;
        }
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });
    let url = kh_server::alerts::validate_url(&format!("http://127.0.0.1:{port}/hook/sealed-url"))
        .unwrap();
    kh_server::alerts::add(
        store.pool(),
        &key,
        kh_server::alerts::ChannelKind::Webhook,
        "Phone",
        &url,
    )
    .await
    .unwrap();

    let (tx, rx) = watch::channel(SealState::Unsealed);
    let on_unseal: OnUnseal = Box::new(|| Box::pin(async {}));
    let task = tokio::spawn(follow(
        rx,
        store.clone(),
        kh_server::alerts::http_client().unwrap(),
        Some(key),
        on_unseal,
    ));
    settle(&store, 1).await;
    tx.send(SealState::Sealed).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), receiver)
        .await
        .expect("the sealed alert did not arrive")
        .unwrap();
    assert!(got.starts_with("POST /hook/sealed-url "), "{got}");
    assert!(got.contains("Keyholder: vault sealed"), "{got}");
    drop(tx);
    task.await.unwrap();
}

/// One start of the server beside a vault in state `s`, up to the alert it sends, if any.
async fn start_beside(
    store: &kh_server::events::Store,
    key: &Arc<kh_server::sealed::AlertKey>,
    s: SealState,
) {
    let before = vault_events(store).await.len();
    let (tx, rx) = watch::channel(s);
    let on_unseal: OnUnseal = Box::new(|| Box::pin(async {}));
    let task = tokio::spawn(follow(
        rx,
        store.clone(),
        kh_server::alerts::http_client().unwrap(),
        Some(key.clone()),
        on_unseal,
    ));
    settle(store, before + 1).await;
    drop(tx);
    // Ends once the alert, if any, was sent.
    task.await.unwrap();
}

#[tokio::test]
async fn restarts_beside_a_sealed_vault_alert_once() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let store = store().await;
    let key = Arc::new(kh_server::sealed::AlertKey::derive(b"s.seal-test-token"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            // The first alert is refused, so it told nobody.
            let answer = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                "500 Internal Server Error"
            } else {
                "200 OK"
            };
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !String::from_utf8_lossy(&got).contains("Keyholder: vault") {
                let m = s.read(&mut buf).await.unwrap();
                assert!(m > 0);
                got.extend_from_slice(&buf[..m]);
            }
            let answer =
                format!("HTTP/1.1 {answer}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            s.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let url = kh_server::alerts::validate_url(&format!("http://127.0.0.1:{port}/hook")).unwrap();
    kh_server::alerts::add(
        store.pool(),
        &key,
        kh_server::alerts::ChannelKind::Webhook,
        "Phone",
        &url,
    )
    .await
    .unwrap();
    let hits = || hits.load(Ordering::SeqCst);

    start_beside(&store, &key, SealState::Sealed).await;
    assert_eq!(hits(), 1);
    // An alert about something else gets through five minutes later. It says nothing about the vault.
    let http = kh_server::alerts::http_client().unwrap();
    let sent = kh_server::alerts::notify_all(
        store.pool(),
        Some(&key),
        &http,
        kh_server::alerts::Weight::Important,
        "Keyholder: vault drift, lending halted",
        "Something else.",
    )
    .await;
    assert_eq!(sent, (1, 0));
    assert_eq!(hits(), 2);
    sqlx::query("UPDATE alert_deliveries SET at_ms = at_ms + 300000")
        .execute(store.pool())
        .await
        .unwrap();
    start_beside(&store, &key, SealState::Sealed).await;
    assert_eq!(hits(), 3, "the first one did not get through");
    for _ in 0..3 {
        start_beside(&store, &key, SealState::Sealed).await;
    }
    assert_eq!(hits(), 3, "already told");
    let last = vault_events(&store).await.pop().unwrap();
    assert!(last.1.contains(r#""repeat":true"#), "{}", last.1);

    // Unsealed in between, so the next seal is news.
    start_beside(&store, &key, SealState::Unsealed).await;
    start_beside(&store, &key, SealState::Sealed).await;
    assert_eq!(hits(), 4);
    store.verify(&[]).await.unwrap();
}
