//! No-leak scenarios for `kh-core` and `kh-store`.
//!
//! The store never receives a secret value: those stay in the vault. What it
//! can leak is what an agent or caller hands it that looks like one, so each
//! scenario hands it markers in the wrong places, and checks the errors, the
//! rows, the events and the files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_core::ceiling::Ceiling;
use kh_core::event::{Actor, EventKind};
use kh_core::id::{IdentityId, KeyId};
use kh_core::text::{AiText, TextField};
use kh_noleak::{Harness, Shape};
use kh_store::rows;
use kh_store::{NewEvent, Store};
use sha2::{Digest, Sha256};

const T0: i64 = 1_766_160_000_000;

#[test]
fn errors_for_bad_input_do_not_echo_it() {
    let mut h = Harness::new();
    for (label, shape) in [
        ("agent token", Shape::AgentToken),
        ("vault token", Shape::VaultToken),
        ("secret value", Shape::Secret),
    ] {
        let m = h.plant(label, shape);
        let v = m.value();
        // A token pasted where an id belongs.
        h.observe_value("KeyId::parse error", &KeyId::parse(v).unwrap_err());
        h.observe_value(
            "IdentityId::parse error",
            &IdentityId::parse(v).unwrap_err(),
        );
        // A token in a text field, with and without a forbidden character.
        for text in [
            format!("{v}\u{200b}"),
            format!("{v}\n"),
            format!(" {v}"),
            format!("{v}{}", "x".repeat(2000)),
        ] {
            for field in [
                TextField::Reason,
                TextField::CommandLine,
                TextField::ServiceName,
                TextField::AccessWanted,
                TextField::KeyRef,
            ] {
                if let Err(e) = AiText::new(field, &text) {
                    h.observe_value("AiText::new error", &e);
                }
            }
        }
    }
    h.assert_clean();
}

#[tokio::test]
async fn event_log_refusals_do_not_echo_event_data() {
    let mut h = Harness::new();
    let m = h.plant("agent token", Shape::AgentToken);
    let store = Store::open_in_memory().await.unwrap();
    let kind = EventKind::new("test.refused").unwrap();
    let too_big = NewEvent::new(kind, Actor::System).with(
        "note",
        format!("{}{}", m.value(), "x".repeat(kh_store::MAX_EVENT_DATA)),
    );
    h.observe_value(
        "append of oversized event",
        &store.append_event(too_big).await.unwrap_err(),
    );
    h.assert_clean();
}

/// A whole lifecycle on disk, then every place the data can be read from.
#[tokio::test]
async fn lifecycle_on_disk_leaves_no_marker_in_data_or_events() {
    let mut h = Harness::new();
    let agent_token = h.plant("agent token", Shape::AgentToken);
    let vault_token = h.plant("keyholder vault token", Shape::VaultToken);
    let secret = h.plant("key value", Shape::Secret);
    let loan_token = h.plant("loan token", Shape::VaultToken);

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let store = Store::open(&data.join("keyholder.db")).await.unwrap();

    let identity = IdentityId::from_parts(1, [1; 10]).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_identity(tx.conn(), identity, "CI bot", &Ceiling::closed(), T0)
        .await
        .unwrap();
    tx.append_event(
        NewEvent::new(EventKind::new("identity.created").unwrap(), Actor::System)
            .subject(identity)
            .with("name", "CI bot"),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Only the hash of the bearer token is stored (spec: "hashed at rest").
    let hash = Sha256::digest(agent_token.value().as_bytes()).to_vec();
    sqlx::query(
        "INSERT INTO identity_tokens
           (id, identity_id, token_hash, issued_at, issued_by, expires_at, bound_to, bound_at)
         VALUES ('t_01jfz8x4tq0000000000000000', ?, ?, 0, 'p_01jfz8x4tq0000000000000000', 1, '10.0.0.5', 0)",
    )
        .bind(identity.to_string())
        .bind(hash)
        .execute(store.pool())
        .await
        .unwrap();

    for e in store.events_after(0, 1000).await.unwrap() {
        h.observe_debug("event", &e);
        h.observe_str("event data", &e.record.data);
    }
    // The tokens and the value were held by the test (the vault and the
    // agent), and never given to the store, so they must not be on disk.
    let _ = (&vault_token, &secret, &loan_token);
    drop(store);
    h.observe_dir("/data", &data).unwrap();
    h.assert_clean();
}

/// A negative control: if a marker does get written, the file scan sees it
/// through SQLite's own page layout.
#[tokio::test]
async fn the_file_scan_sees_a_marker_the_database_holds() {
    let mut h = Harness::new();
    let m = h.plant("control", Shape::Secret);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("keyholder.db")).await.unwrap();
    store
        .append_event(
            NewEvent::new(EventKind::new("test.leak").unwrap(), Actor::System)
                .with("oops", m.value()),
        )
        .await
        .unwrap();
    for e in store.events_after(0, 10).await.unwrap() {
        h.observe_str("event data", &e.record.data);
    }
    drop(store);
    h.observe_dir("/data", dir.path()).unwrap();
    let report = h.check().unwrap_err();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.sink.contains("keyholder.db")),
        "{report}"
    );
    assert!(
        report.findings.iter().any(|f| f.sink == "event data"),
        "{report}"
    );
}
