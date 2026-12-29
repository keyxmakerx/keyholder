//! The root helper's tables: their triggers and constraints, tried directly.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_core::ceiling::Ceiling;
use kh_core::id::{HostId, IdentityId, PersonId, RootRunId};
use kh_store::{Store, rows};
use serde_json::json;
use sqlx::{Connection as _, SqliteConnection};

const T0: i64 = 1_766_160_000_000;
const MIN: i64 = 60_000;

struct World {
    conn: sqlx::pool::PoolConnection<sqlx::Sqlite>,
    host: String,
    identity: String,
    person: String,
}

async fn world() -> World {
    let store = Store::open_in_memory().await.unwrap();
    let identity = IdentityId::from_parts(1, [1; 10]).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_identity(tx.conn(), identity, "bot", &Ceiling::closed(), T0)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut w = World {
        conn: store.pool().acquire().await.unwrap(),
        host: HostId::from_parts(1, [2; 10]).unwrap().to_string(),
        identity: identity.to_string(),
        person: PersonId::from_parts(1, [3; 10]).unwrap().to_string(),
    };
    sqlx::query("INSERT INTO hosts (id, name, created_at) VALUES (?, 'web', ?)")
        .bind(&w.host)
        .bind(T0)
        .execute(&mut *w.conn)
        .await
        .unwrap();
    w
}

async fn exec(conn: &mut SqliteConnection, sql: &'static str) -> Result<u64, String> {
    sqlx::query(sql)
        .execute(conn)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| e.to_string())
}

fn refused(r: Result<u64, String>, needle: &str) {
    let e = r.expect_err(needle);
    assert!(e.contains(needle), "expected {needle:?}, got {e:?}");
}

impl World {
    async fn enrol(&mut self) {
        exec(
            &mut self.conn,
            "UPDATE hosts SET token_hash = zeroblob(32), enrolled_at = 1",
        )
        .await
        .unwrap();
    }

    async fn ask(
        &mut self,
        n: u8,
        change: impl FnOnce(&mut serde_json::Value),
    ) -> Result<String, String> {
        let id = RootRunId::from_parts(2, [n; 10]).unwrap().to_string();
        let mut doc = json!({
            "id": id, "host": self.host, "identity": self.identity, "account": "agent", "task": "restart",
            "files": { "conf": { "size": 3, "sha256": "b".repeat(64) } },
        });
        change(&mut doc);
        sqlx::query(
            "INSERT INTO root_requests (id, host_id, identity_id, account, task, run_doc, reason, created_at)
             VALUES (?, ?, ?, 'agent', 'restart', ?, 'restart it after the config change', ?)",
        )
        .bind(&id)
        .bind(&self.host)
        .bind(&self.identity)
        .bind(doc.to_string())
        .bind(T0)
        .execute(&mut *self.conn)
        .await
        .map(|_| id)
        .map_err(|e| e.to_string())
    }

    async fn approve(&mut self, id: &str) {
        sqlx::query(
            "UPDATE root_requests SET state = 'approved', decided_at = ?, decided_by = ?, proof_id = ? WHERE id = ?",
        )
        .bind(T0 + MIN)
        .bind(&self.person)
        .bind(format!("proof-{id}"))
        .bind(id)
        .execute(&mut *self.conn)
        .await
        .unwrap();
    }

    async fn start(&mut self, id: &str, at: i64) -> Result<u64, String> {
        sqlx::query("INSERT INTO root_runs (request_id, started_at) VALUES (?, ?)")
            .bind(id)
            .bind(at)
            .execute(&mut *self.conn)
            .await
            .map(|r| r.rows_affected())
            .map_err(|e| e.to_string())
    }
}

#[tokio::test]
async fn machines_enrol_once_and_stay_removed() {
    let mut w = world().await;
    assert!(
        w.ask(1, |_| {})
            .await
            .unwrap_err()
            .contains("enrolled machine")
    );
    w.enrol().await;
    refused(
        exec(&mut w.conn, "UPDATE hosts SET token_hash = randomblob(32)").await,
        "enrols once",
    );
    refused(exec(&mut w.conn, "DELETE FROM hosts").await, "removed_at");
    exec(&mut w.conn, "UPDATE hosts SET removed_at = 5")
        .await
        .unwrap();
    refused(
        exec(&mut w.conn, "UPDATE hosts SET removed_at = NULL").await,
        "cannot change",
    );
    assert!(w.ask(2, |_| {}).await.is_err());
}

#[tokio::test]
async fn enrolment_codes_are_wiped_and_used_once() {
    let mut w = world().await;
    sqlx::query("INSERT INTO host_codes (host_id, sealed, created_at, expires_at) VALUES (?, CAST(X'4B484131' || randomblob(47) AS BLOB), 0, 900000)")
        .bind(&w.host)
        .execute(&mut *w.conn)
        .await
        .unwrap();
    refused(
        exec(
            &mut w.conn,
            "UPDATE host_codes SET sealed = CAST(X'4B484131' || randomblob(47) AS BLOB)",
        )
        .await,
        "used once",
    );
    refused(
        exec(&mut w.conn, "UPDATE host_codes SET ended_at = 1").await,
        "CHECK",
    );
    exec(
        &mut w.conn,
        "UPDATE host_codes SET ended_at = 1, sealed = NULL",
    )
    .await
    .unwrap();
    refused(
        exec(&mut w.conn, "UPDATE host_codes SET ended_at = 1").await,
        "used once",
    );
}

#[tokio::test]
async fn codes_from_before_they_were_sealed_are_gone_after_the_upgrade() {
    let mut c = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    for sql in [
        "CREATE TABLE hosts (id TEXT PRIMARY KEY NOT NULL) STRICT",
        "INSERT INTO hosts VALUES ('waiting'), ('done')",
        "CREATE TABLE host_codes (host_id TEXT PRIMARY KEY NOT NULL REFERENCES hosts (id), code TEXT,
            created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ended_at INTEGER) STRICT",
        "INSERT INTO host_codes VALUES ('waiting', 'AAAA-BBBB-CCCC-DDDD', 5, 900005, NULL),
            ('done', NULL, 1, 900001, 7)",
        include_str!("../migrations/0103_sealed_host_codes.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&mut c).await.unwrap();
    }
    type Row = (String, Option<Vec<u8>>, i64, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT host_id, sealed, created_at, ended_at FROM host_codes ORDER BY host_id",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    // Still waiting, so that Keyholder ends it and frees the machine's name, but with nothing to open.
    let mut nothing = b"KHA1".to_vec();
    nothing.resize(51, 0);
    assert_eq!(
        rows,
        [
            ("done".into(), None, 1, Some(7)),
            ("waiting".into(), Some(nothing), 5, None)
        ]
    );
}

#[tokio::test]
async fn policies_only_move_forward() {
    let mut w = world().await;
    let (host, person) = (w.host.clone(), w.person.clone());
    let policy =
        "INSERT INTO root_policies (serial, set_by, proof_id, created_at) VALUES (?, ?, ?, 0)";
    for (serial, ok) in [(2, false), (1, true), (1, false), (2, true)] {
        let r = sqlx::query(policy)
            .bind(serial)
            .bind(&person)
            .bind(format!("p{serial}"))
            .execute(&mut *w.conn)
            .await;
        assert_eq!(r.is_ok(), ok, "{serial}");
    }
    for (serial, inner, inner_host, ok) in [
        (1, 1, host.as_str(), false),
        (2, 1, host.as_str(), false),
        (2, 2, "h_other", false),
        (2, 2, host.as_str(), true),
    ] {
        let r = sqlx::query("INSERT INTO root_policy_sections VALUES (?, ?, ?, zeroblob(32))")
            .bind(serial)
            .bind(&host)
            .bind(json!({ "host": inner_host, "serial": inner }).to_string())
            .execute(&mut *w.conn)
            .await;
        assert_eq!(r.is_ok(), ok, "{serial} {inner} {inner_host}");
    }
    refused(
        exec(
            &mut w.conn,
            "UPDATE root_policy_sections SET section = '{}'",
        )
        .await,
        "cannot change",
    );
    refused(
        exec(&mut w.conn, "DELETE FROM root_policies").await,
        "never deleted",
    );
}

#[tokio::test]
async fn requests_match_their_document() {
    let mut w = world().await;
    w.enrol().await;
    for key in ["id", "host", "identity", "account", "task"] {
        assert!(
            w.ask(1, |d| d[key] = json!("other")).await.is_err(),
            "{key}"
        );
    }
    let id = w.ask(1, |_| {}).await.unwrap();
    refused(
        exec(&mut w.conn, "UPDATE root_requests SET run_doc = '{}'").await,
        "cannot change",
    );
    refused(
        exec(&mut w.conn, "UPDATE root_requests SET state = 'refused', decided_at = created_at, refusal_rule = 'x'").await,
        "when it arrives",
    );
    // An approval needs its proof.
    refused(
        exec(
            &mut w.conn,
            "UPDATE root_requests SET state = 'approved', decided_at = created_at,
             decided_by = 'p_00000000000000000000000000'",
        )
        .await,
        "CHECK",
    );
    for (name, text, hash, ok) in [
        ("other", "abc", "b", false),
        ("conf", "abcd", "b", false),
        ("conf", "abc", "c", false),
        ("conf", "abc", "b", true),
    ] {
        let r = sqlx::query("INSERT INTO root_request_files VALUES (?, ?, ?, ?)")
            .bind(&id)
            .bind(name)
            .bind(text)
            .bind(hash.repeat(64))
            .execute(&mut *w.conn)
            .await;
        assert_eq!(r.is_ok(), ok, "{name} {text} {hash}");
    }
    w.approve(&id).await;
    refused(
        exec(&mut w.conn, "UPDATE root_requests SET state = 'pending'").await,
        "cannot change",
    );
    refused(
        exec(&mut w.conn, "DELETE FROM root_requests").await,
        "never deleted",
    );
}

#[tokio::test]
async fn a_run_needs_a_fresh_approval_and_happens_once() {
    let mut w = world().await;
    w.enrol().await;
    let id = w.ask(1, |_| {}).await.unwrap();
    refused(w.start(&id, T0 + MIN).await, "fresh approval");
    w.approve(&id).await;
    refused(w.start(&id, T0).await, "fresh approval");
    refused(w.start(&id, T0 + 15 * MIN + 1).await, "fresh approval");

    exec(
        &mut w.conn,
        "UPDATE identities SET paused_at = 1, paused_reason = 'x' WHERE id <> 'i_00000000000000000000000000'",
    )
    .await
    .unwrap();
    refused(w.start(&id, T0 + 2 * MIN).await, "fresh approval");
    exec(
        &mut w.conn,
        "UPDATE identities SET paused_at = NULL, paused_reason = NULL WHERE id <> 'i_00000000000000000000000000'",
    )
    .await
    .unwrap();
    exec(
        &mut w.conn,
        "UPDATE lending_state SET shut_down_at = 1, shut_down_by = 'system'",
    )
    .await
    .unwrap();
    refused(w.start(&id, T0 + 2 * MIN).await, "fresh approval");
    exec(
        &mut w.conn,
        "UPDATE lending_state SET shut_down_at = NULL, shut_down_by = NULL",
    )
    .await
    .unwrap();

    w.start(&id, T0 + 2 * MIN).await.unwrap();
    refused(w.start(&id, T0 + 3 * MIN).await, "UNIQUE");

    // Unknown can become a real result, and a real result is final.
    let end = "UPDATE root_runs SET finished_at = started_at + 5, outcome = 'unknown'";
    exec(&mut w.conn, end).await.unwrap();
    refused(
        exec(&mut w.conn, "UPDATE root_runs SET outcome = 'exited'").await,
        "CHECK",
    );
    exec(
        &mut w.conn,
        "UPDATE root_runs SET outcome = 'exited', exit_code = 0",
    )
    .await
    .unwrap();
    refused(
        exec(&mut w.conn, "UPDATE root_runs SET exit_code = 1").await,
        "written once",
    );
}
