//! Opening a database.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_store::Store;

/// Two connections that both make a new file a WAL database can fail with "database is locked",
/// so the pool must never open its first one from two tasks. sqlx does that, about once in a
/// thousand times, when `min_connections` is set. That is too rare to catch by trying, so this
/// checks the setting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_database_is_opened_by_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.db");
    let store = Store::open(&path).await.unwrap();
    assert_eq!(store.pool().options().get_min_connections(), 0);
    assert_eq!(store.pool().size(), 1);
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(mode, "wal");
}

/// What is in memory stays there while the store is idle.
#[tokio::test]
async fn an_in_memory_database_keeps_its_connection() {
    let store = Store::open_in_memory().await.unwrap();
    let o = store.pool().options();
    assert_eq!((o.get_idle_timeout(), o.get_max_lifetime()), (None, None));
    sqlx::query("INSERT INTO settings (key, value) VALUES ('here', 'still')")
        .execute(store.pool())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let v: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'here'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(v, "still");
}
