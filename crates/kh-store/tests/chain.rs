//! The event log: appends, triggers, verify and anchors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_core::event::{Actor, Anchor, ChainError, EventHash, EventKind};
use kh_store::{NewEvent, Store, StoreError};

fn ev(kind: &str, n: i64) -> NewEvent {
    NewEvent::new(EventKind::new(kind).unwrap(), Actor::System)
        .subject(format!("s{n}"))
        .with("n", n)
}

async fn filled(n: i64) -> Store {
    let store = Store::open_in_memory().await.unwrap();
    for i in 1..=n {
        store.append_event(ev("test.appended", i)).await.unwrap();
    }
    store
}

async fn raw(store: &Store, sql: &'static str) -> Result<u64, StoreError> {
    Ok(sqlx::query(sql)
        .execute(store.pool())
        .await?
        .rows_affected())
}

fn chain_err(r: Result<impl std::fmt::Debug, StoreError>) -> ChainError {
    match r {
        Err(StoreError::Chain(e)) => e,
        other => panic!("expected a chain error, got {other:?}"),
    }
}

#[tokio::test]
async fn empty_and_filled_logs_verify() {
    let store = filled(0).await;
    let head = store.verify(&[]).await.unwrap();
    assert_eq!((head.seq, head.hash), (0, EventHash::GENESIS));

    let store = filled(2500).await; // more than one page of 1000
    let head = store.verify(&[]).await.unwrap();
    assert_eq!(head, store.head().await.unwrap());
    assert_eq!(head.seq, 2500);
    let events = store.events_after(2498, 10).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].hash, head.hash);
    assert_eq!(events[1].record.prev_hash, events[0].hash);
    assert_eq!(events[1].record.data, "{\"n\":2500}");
}

#[tokio::test]
async fn events_cannot_be_changed_or_deleted() {
    let store = filled(3).await;
    for sql in [
        "UPDATE events SET data = '{\"n\":99}' WHERE seq = 2",
        "UPDATE events SET kind = kind",
    ] {
        let e = raw(&store, sql).await.unwrap_err();
        assert!(e.to_string().contains("events cannot change"), "{e}");
    }
    let e = raw(&store, "DELETE FROM events WHERE seq = 3")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("events are never deleted"), "{e}");
}

#[tokio::test]
async fn inserts_must_follow_the_head() {
    let store = filled(3).await;
    for sql in [
        // a gap
        "INSERT INTO events (seq, at_ms, kind, actor, data, prev_hash, hash)
         SELECT 5, 0, 'test.bad', 'system', '{}', hash, randomblob(32) FROM events WHERE seq = 3",
        // the right seq, the wrong previous hash
        "INSERT INTO events (seq, at_ms, kind, actor, data, prev_hash, hash)
         VALUES (4, 0, 'test.bad', 'system', '{}', zeroblob(32), randomblob(32))",
        // a fork of an earlier event
        "INSERT OR REPLACE INTO events (seq, at_ms, kind, actor, data, prev_hash, hash)
         SELECT 2, 0, 'test.bad', 'system', '{}', hash, randomblob(32) FROM events WHERE seq = 1",
    ] {
        let e = raw(&store, sql).await.unwrap_err();
        assert!(e.to_string().contains("must follow the last event"), "{e}");
    }
    let e = raw(
        &store,
        "INSERT INTO events (seq, at_ms, kind, actor, data, prev_hash, hash)
         SELECT 4, 0, 'test.bad', 'system', '[1]', hash, randomblob(32) FROM events WHERE seq = 3",
    )
    .await
    .unwrap_err();
    assert!(
        e.to_string().contains("CHECK constraint failed"),
        "data must be an object: {e}"
    );
    store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn an_event_and_its_change_roll_back_together() {
    let store = filled(1).await;
    let mut tx = store.begin_write().await.unwrap();
    tx.append_event(ev("test.appended", 2)).await.unwrap();
    drop(tx);
    assert_eq!(store.head().await.unwrap().seq, 1);
    store.append_event(ev("test.appended", 2)).await.unwrap();
    assert_eq!(store.verify(&[]).await.unwrap().seq, 2);
}

#[tokio::test]
async fn oversized_data_is_refused() {
    let store = filled(0).await;
    let big = "x".repeat(kh_store::MAX_EVENT_DATA);
    let r = store
        .append_event(ev("test.big", 1).with("blob", big))
        .await;
    assert!(matches!(r, Err(StoreError::EventTooLarge { .. })), "{r:?}");
}

#[tokio::test]
async fn verify_finds_edits_made_behind_the_triggers() {
    let store = filled(5).await;
    // Someone with write access to the file drops the guard and edits event 3.
    raw(&store, "DROP TRIGGER events_no_update").await.unwrap();
    raw(
        &store,
        "UPDATE events SET data = '{\"n\":99}' WHERE seq = 3",
    )
    .await
    .unwrap();
    assert_eq!(
        chain_err(store.verify(&[]).await),
        ChainError::Tampered { seq: 3 }
    );
}

#[tokio::test]
async fn anchors_find_truncation_and_rewrites() {
    let store = filled(5).await;
    let head = store.head().await.unwrap();
    store.record_anchor(head, "log_stack").await.unwrap();
    let outside = [Anchor {
        seq: head.seq,
        hash: head.hash,
    }];
    store.verify(&outside).await.unwrap();

    // An anchor must name a real event and hash.
    let wrong = kh_core::event::Head {
        seq: 2,
        hash: head.hash,
    };
    assert!(store.record_anchor(wrong, "email").await.is_err());

    // Cut off the newest two events behind the triggers. The chain that is
    // left is internally sound, so only the outside copy catches it.
    raw(&store, "DROP TRIGGER events_no_delete").await.unwrap();
    raw(&store, "DROP TRIGGER event_anchors_no_delete")
        .await
        .unwrap();
    raw(&store, "DELETE FROM event_anchors").await.unwrap();
    raw(&store, "DELETE FROM events WHERE seq > 3")
        .await
        .unwrap();
    assert_eq!(store.verify(&[]).await.unwrap().seq, 3);
    assert_eq!(
        chain_err(store.verify(&outside).await),
        ChainError::Truncated { head: 3, anchor: 5 }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_never_fork_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("keyholder.db")).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..64 {
        let s = store.clone();
        tasks.push(tokio::spawn(async move {
            s.append_event(ev("test.concurrent", i)).await
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    assert_eq!(store.verify(&[]).await.unwrap().seq, 64);

    // And the file reopens with the same head.
    let head = store.head().await.unwrap();
    drop(store);
    let again = Store::open(&dir.path().join("keyholder.db")).await.unwrap();
    assert_eq!(again.verify(&[]).await.unwrap(), head);
}
