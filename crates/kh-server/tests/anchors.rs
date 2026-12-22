//! The event log against its outside copy: what halts lending, and what only alerts. The receiver is the real one, on a
//! local port. Accepting a mismatch with a passkey is tested in tests/screens.rs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use kh_server::anchor::{AnchorConfig, Anchoring, Client, Sent, state};
use kh_server::anchor_log::{AnchorLog, FILE, router};
use kh_server::anchor_wire::{Key, Send};
use kh_server::events::{Actor, Store, ev};
use serde_json::json;
use tokio::task::JoinHandle;

struct World {
    store: Store,
    dir: PathBuf,
    cfg: AnchorConfig,
    receiver: Option<JoinHandle<()>>,
}

impl World {
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("kh-anchor-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("key");
        std::fs::write(&key_file, "07".repeat(32)).unwrap();
        let store = kh_server::db::open_memory().await.unwrap();
        let mut w = Self {
            store,
            dir,
            cfg: AnchorConfig {
                url: "http://127.0.0.1:9".parse().unwrap(),
                key_file,
            },
            receiver: None,
        };
        w.up().await;
        w.events(3).await;
        w
    }

    /// Starts the receiver, on a new port.
    async fn up(&mut self) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        self.cfg.url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let app = router(
            Key::from_bytes([7; 32]),
            AnchorLog::open(&self.dir).unwrap(),
        );
        self.receiver = Some(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
    }

    async fn down(&mut self) {
        let r = self.receiver.take().unwrap();
        r.abort();
        let _ = r.await;
    }

    async fn events(&self, n: usize) {
        for i in 0..n {
            self.store
                .append_event(ev(
                    "setup.completed",
                    Actor::System,
                    None,
                    json!({ "i": i }),
                ))
                .await
                .unwrap();
        }
    }

    /// Keyholder as it is after a restart.
    fn keyholder(&self) -> Anchoring {
        let http = kh_server::alerts::http_client().unwrap();
        Anchoring::new(Some(&self.cfg), self.store.clone(), http, None).unwrap()
    }

    fn client(&self) -> Client {
        Client::new(&self.cfg, kh_server::alerts::http_client().unwrap()).unwrap()
    }

    async fn finding(&self) -> Option<String> {
        let mut conn = self.store.pool().acquire().await.unwrap();
        state(&mut conn).await.unwrap().finding
    }

    async fn problem(&self) -> Option<String> {
        let mut conn = self.store.pool().acquire().await.unwrap();
        state(&mut conn).await.unwrap().problem
    }

    async fn count(&self, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn the_head_is_sent_when_it_moves_and_a_matching_log_does_not_halt() {
    let w = World::new().await;
    let mut k = w.keyholder();
    k.step().await.unwrap();
    k.step().await.unwrap();
    assert_eq!(w.client().fetch().await.unwrap().len(), 1);
    w.events(2).await;
    k.step().await.unwrap();
    let rows = w.client().fetch().await.unwrap();
    assert_eq!(rows.iter().map(|r| r.seq).collect::<Vec<_>>(), [3, 5]);
    w.keyholder().step().await.unwrap();
    assert_eq!(w.finding().await, None);
    assert_eq!(w.store.recorded_anchors().await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_rewritten_log_is_found_even_if_its_new_head_was_accepted() {
    let w = World::new().await;
    w.keyholder().step().await.unwrap();
    // Another history, longer than the first. Whoever writes it has the shared key too.
    let forged = World {
        store: kh_server::db::open_memory().await.unwrap(),
        dir: w.dir.clone(),
        cfg: w.cfg.clone(),
        receiver: None,
    };
    forged.events(1).await;
    forged.events(6).await;
    let head = forged.store.head().await.unwrap();
    let sent = w
        .client()
        .send(&Send {
            epoch: 0,
            from: 0,
            seq: head.seq,
            hash: head.hash,
        })
        .await
        .unwrap();
    assert_eq!(sent, Sent::Kept);
    forged.keyholder().step().await.unwrap();
    let what = forged.finding().await.unwrap();
    assert!(what.starts_with("Event 3 is not the event"), "{what}");
}

#[tokio::test]
async fn a_new_run_needs_a_passkey_and_not_only_the_shared_key() {
    let w = World::new().await;
    w.keyholder().step().await.unwrap();
    w.events(1).await;
    let head = w.store.head().await.unwrap();
    let run = Send {
        epoch: 1,
        from: 0,
        seq: head.seq,
        hash: head.hash,
    };
    assert_eq!(w.client().send(&run).await.unwrap(), Sent::Kept);
    w.keyholder().step().await.unwrap();
    let what = w.finding().await.unwrap();
    assert!(what.contains("no passkey approval"), "{what}");
    // An event that claims an approval nobody gave does not help.
    w.store
        .append_event(ev(
            "anchor.restarted",
            Actor::System,
            None,
            json!({ "epoch": 1, "from": 0, "proof": "made-up" }),
        ))
        .await
        .unwrap();
    w.keyholder().step().await.unwrap();
    assert!(w.finding().await.is_some());
}

#[tokio::test]
async fn a_cut_log_that_claims_a_new_run_is_still_found() {
    let w = World::new().await;
    w.keyholder().step().await.unwrap();
    for sql in [
        "DROP TRIGGER events_no_delete",
        "DROP TRIGGER event_anchors_no_delete",
        "DELETE FROM event_anchors",
        "DELETE FROM events WHERE seq = 3",
        "UPDATE anchor_state SET epoch = 1, from_seq = 2, confirmed_seq = NULL, confirmed_at = NULL",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap();
    }
    w.keyholder().step().await.unwrap();
    let what = w.finding().await.unwrap();
    assert!(what.contains("no passkey approval"), "{what}");
    assert_eq!(w.client().fetch().await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_edited_event_halts_without_any_outside_copy() {
    let w = World::new().await;
    for sql in [
        "DROP TRIGGER events_no_update",
        "UPDATE events SET data = '{\"i\":9}' WHERE seq = 2",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap();
    }
    let http = kh_server::alerts::http_client().unwrap();
    let mut k = Anchoring::new(None, w.store.clone(), http, None).unwrap();
    k.check().await.unwrap();
    let what = w.finding().await.unwrap();
    assert!(what.contains("event 2 was changed"), "{what}");
}

#[tokio::test]
async fn an_outside_copy_that_is_away_does_not_halt_and_is_checked_once_back() {
    let mut w = World::new().await;
    w.keyholder().step().await.unwrap();
    w.down().await;
    let mut k = w.keyholder();
    k.step().await.unwrap();
    k.step().await.unwrap();
    assert_eq!(w.finding().await, None);
    assert!(w.problem().await.is_some());
    assert_eq!(w.count("anchor.unreachable").await, 1);
    w.up().await;
    w.keyholder().step().await.unwrap();
    assert_eq!(w.problem().await, None);
    assert_eq!(w.count("anchor.reachable").await, 1);
}

#[tokio::test]
async fn a_wrong_key_reads_and_writes_nothing() {
    let w = World::new().await;
    std::fs::write(&w.cfg.key_file, "08".repeat(32)).unwrap();
    w.keyholder().step().await.unwrap();
    assert_eq!(
        w.problem().await.as_deref(),
        Some("it refused the shared key")
    );
    let kept = std::fs::read_to_string(w.dir.join(FILE)).unwrap();
    assert_eq!(kept, "");
}

#[tokio::test]
async fn an_answer_from_someone_else_is_not_believed() {
    let mut w = World::new().await;
    w.down().await;
    // Something on the way that answers as if nothing was ever kept.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    w.cfg.url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let app = axum::Router::new().fallback(|| async { r#"{"rows":[],"more":false}"# });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    w.keyholder().step().await.unwrap();
    let p = w.problem().await.unwrap();
    assert!(p.contains("not signed"), "{p}");
}

#[tokio::test]
async fn an_emptied_outside_copy_is_reported_and_filled_again() {
    let mut w = World::new().await;
    w.keyholder().step().await.unwrap();
    w.down().await;
    std::fs::remove_file(w.dir.join(FILE)).unwrap();
    w.up().await;
    w.keyholder().step().await.unwrap();
    assert_eq!(w.finding().await, None);
    assert_eq!(w.count("anchor.copy_lost").await, 1);
    assert_eq!(w.client().fetch().await.unwrap().len(), 1);
    w.keyholder().step().await.unwrap();
    assert_eq!(w.count("anchor.copy_lost").await, 1);
}
