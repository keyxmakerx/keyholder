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
