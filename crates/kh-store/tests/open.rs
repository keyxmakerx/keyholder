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

async fn write(s: &Store) -> Result<(), kh_store::StoreError> {
    let tx = s.begin_write().await?;
    tx.commit().await
}

/// A file that was deleted or swapped takes no more writes, and no new connection goes to the one in its place.
#[tokio::test]
async fn a_replaced_file_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k.db");
    let aside = dir.path().join("aside.db");
    let store = Store::open(&path).await.unwrap();
    write(&store).await.unwrap();

    std::fs::rename(&path, &aside).unwrap();
    assert!(matches!(
        store.check_file(),
        Err(kh_store::StoreError::Replaced)
    ));
    std::fs::copy(&aside, &path).unwrap();
    assert!(matches!(
        write(&store).await,
        Err(kh_store::StoreError::Replaced)
    ));
    // The very same file back in its place is fine.
    std::fs::rename(&aside, &path).unwrap();
    write(&store).await.unwrap();

    // With every connection taken, the pool opens one more, which goes to the new file. SQLite then takes the log beside
    // it for that one's and deletes it, so there is no way back after this.
    let mut held = Vec::new();
    while held.len() < store.pool().size() as usize {
        held.push(store.pool().acquire().await.unwrap());
    }
    std::fs::rename(&path, &aside).unwrap();
    std::fs::copy(&aside, &path).unwrap();
    let another = store.pool().acquire();
    let another = tokio::time::timeout(std::time::Duration::from_secs(1), another).await;
    assert!(!matches!(another, Ok(Ok(_))));
}

/// So are the two files beside it, which hold the newest writes. SQLite puts them beside the real file, not beside a link.
#[tokio::test]
async fn a_replaced_log_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("k.db");
    let link = dir.path().join("link.db");
    drop(std::fs::File::create(&real).unwrap());
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let store = Store::open(&link).await.unwrap();
    for name in ["k.db-wal", "k.db-shm"] {
        let (path, aside) = (dir.path().join(name), dir.path().join("aside"));
        write(&store).await.unwrap();
        std::fs::rename(&path, &aside).unwrap();
        assert!(store.check_file().is_err(), "{name} is gone");
        std::fs::copy(&aside, &path).unwrap();
        assert!(write(&store).await.is_err(), "{name} was replaced");
        std::fs::rename(&aside, &path).unwrap();
    }
    write(&store).await.unwrap();
}

/// Another program that opens and closes the database, such as `keyholder verify`, leaves the files where they are.
#[tokio::test]
async fn opening_it_elsewhere_is_no_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k.db");
    let store = Store::open(&path).await.unwrap();
    for _ in 0..3 {
        let other = Store::open(&path).await.unwrap();
        write(&other).await.unwrap();
        other.pool().close().await;
        write(&store).await.unwrap();
    }
}

/// Closing an ordinary handle to a file drops every lock that the process has on it, SQLite's too. The handle that is
/// kept for the check must not do that.
#[tokio::test]
async fn closing_the_kept_handle_keeps_sqlites_locks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k.db");
    let a = Store::open(&path).await.unwrap();
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&path).unwrap());
    let locked = || {
        let all = std::fs::read_to_string("/proc/locks").unwrap();
        all.lines().any(|l| l.contains(&format!(":{ino} ")))
    };
    // A second store on it in the same process, gone again.
    let b = Store::open(&path).await.unwrap();
    assert!(locked());
    b.pool().close().await;
    drop(b);
    assert!(locked());
    // This is what must not happen.
    drop(std::fs::File::open(&path).unwrap());
    assert!(!locked());
    drop(a);
}
