//! Read-only queries for the root helper's screens. As in [`super::query`], nothing here changes a row.

use kh_core::root::Section;
use sqlx::{Row, SqlitePool};
use std::collections::BTreeMap;

use crate::web::error::AppResult;

/// How a run went, once its machine started it.
#[derive(Debug, Clone)]
pub struct RunResult {
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub outcome: Option<String>,
    pub exit_code: Option<i64>,
    pub duration_ms: Option<i64>,
    pub output_bytes: Option<i64>,
}

/// One request to run something as root.
#[derive(Debug, Clone)]
pub struct RunRow {
    pub id: String,
    pub identity: String,
    pub machine: String,
    pub host_id: String,
    pub task: String,
    pub state: String,
    pub rule: Option<String>,
    pub reason: String,
    pub created_ms: i64,
    pub decided_ms: Option<i64>,
    pub run: Option<RunResult>,
}

const COLS: &str = "r.id, i.name AS identity, h.name AS machine, r.host_id, r.task, r.state, r.refusal_rule, r.reason,
     r.created_at, r.decided_at, u.started_at, u.finished_at, u.outcome, u.exit_code, u.duration_ms, u.output_bytes
     FROM root_requests r
     JOIN identities i ON i.id = r.identity_id
     JOIN hosts h ON h.id = r.host_id
     LEFT JOIN root_runs u ON u.request_id = r.id";

fn row(r: &sqlx::sqlite::SqliteRow) -> Result<RunRow, sqlx::Error> {
    let run = match r.try_get::<Option<i64>, _>("started_at")? {
        None => None,
        Some(started_ms) => Some(RunResult {
            started_ms,
            finished_ms: r.try_get("finished_at")?,
            outcome: r.try_get("outcome")?,
            exit_code: r.try_get("exit_code")?,
            duration_ms: r.try_get("duration_ms")?,
            output_bytes: r.try_get("output_bytes")?,
        }),
    };
    Ok(RunRow {
        id: r.try_get("id")?,
        identity: r.try_get("identity")?,
        machine: r.try_get("machine")?,
        host_id: r.try_get("host_id")?,
        task: r.try_get("task")?,
        state: r.try_get("state")?,
        rule: r.try_get("refusal_rule")?,
        reason: r.try_get("reason")?,
        created_ms: r.try_get("created_at")?,
        decided_ms: r.try_get("decided_at")?,
        run,
    })
}

async fn rows(pool: &SqlitePool, rest: &'static str, bind: &str) -> AppResult<Vec<RunRow>> {
    let found = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {COLS} {rest}")))
        .bind(bind)
        .fetch_all(pool)
        .await?;
    Ok(found.iter().map(row).collect::<Result<_, _>>()?)
}

/// Requests waiting for a person, oldest first.
pub async fn pending(pool: &SqlitePool) -> AppResult<Vec<RunRow>> {
    rows(
        pool,
        "WHERE r.state = ? ORDER BY r.created_at LIMIT 100",
        "pending",
    )
    .await
}

/// What was asked of a machine, newest first, with what the policy refused.
pub async fn on_machine(pool: &SqlitePool, host: &str) -> AppResult<Vec<RunRow>> {
    rows(
        pool,
        "WHERE r.host_id = ? ORDER BY r.created_at DESC LIMIT 50",
        host,
    )
    .await
}

/// One request.
pub async fn one(pool: &SqlitePool, id: &str) -> AppResult<Option<RunRow>> {
    Ok(rows(pool, "WHERE r.id = ?", id).await?.pop())
}

/// Requests a person answered or let expire since `since_ms`, newest first.
pub async fn decided(pool: &SqlitePool, since_ms: i64) -> AppResult<Vec<RunRow>> {
    let found = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} WHERE r.state IN ('approved', 'declined', 'cancelled', 'expired') AND r.created_at >= ?
          ORDER BY coalesce(r.decided_at, r.created_at) DESC LIMIT 100"
    )))
    .bind(since_ms)
    .fetch_all(pool)
    .await?;
    Ok(found.iter().map(row).collect::<Result<_, _>>()?)
}

/// The latest runs that started, newest first.
pub async fn started(pool: &SqlitePool, limit: i64) -> AppResult<Vec<RunRow>> {
    let found = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} WHERE u.started_at IS NOT NULL ORDER BY u.started_at DESC LIMIT ?"
    )))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(found.iter().map(row).collect::<Result<_, _>>()?)
}

/// How many runs this request's identity had approved before it, for the same task on the same machine.
pub async fn approved_before(pool: &SqlitePool, id: &str) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM root_requests r JOIN root_requests o
             ON o.identity_id = r.identity_id AND o.host_id = r.host_id AND o.task = r.task
          WHERE r.id = ? AND o.state = 'approved' AND o.created_at < r.created_at",
    )
    .bind(id)
    .fetch_one(pool)
    .await?)
}

/// The input files, by name, with their whole contents.
pub async fn files(pool: &SqlitePool, id: &str) -> AppResult<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT name, contents FROM root_request_files WHERE request_id = ? ORDER BY name",
    )
    .bind(id)
    .fetch_all(pool)
    .await?)
}

/// A machine's section of the policy with this serial.
pub async fn section(pool: &SqlitePool, host: &str, serial: i64) -> AppResult<Option<Section>> {
    let text: Option<String> = sqlx::query_scalar(
        "SELECT section FROM root_policy_sections WHERE host_id = ? AND serial = ?",
    )
    .bind(host)
    .bind(serial)
    .fetch_optional(pool)
    .await?;
    Ok(text.and_then(|t| Section::parse(&t).ok()))
}

/// A machine's sections of the policies after `serial`, oldest first.
pub async fn sections_after(pool: &SqlitePool, host: &str, serial: i64) -> AppResult<Vec<Section>> {
    let texts: Vec<String> = sqlx::query_scalar(
        "SELECT section FROM root_policy_sections WHERE host_id = ? AND serial > ? ORDER BY serial",
    )
    .bind(host)
    .bind(serial)
    .fetch_all(pool)
    .await?;
    Ok(texts
        .iter()
        .filter_map(|t| Section::parse(t).ok())
        .collect())
}

/// A machine that was not removed.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MachineRow {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub enrolled_at: Option<i64>,
    pub last_seen_at: Option<i64>,
    pub accepted_serial: Option<i64>,
    pub low_disk_at: Option<i64>,
    /// How recording stood, since when, and when the machine said so.
    pub recording: Option<String>,
    pub recording_since: Option<i64>,
    pub lost_at: Option<i64>,
    pub recording_said: Option<i64>,
    /// When its enrolment code runs out, while it waits for one.
    pub code_until: Option<i64>,
    /// The newest policy that holds a section for it.
    pub serial: Option<i64>,
}

const MACHINE: &str =
    "SELECT h.id, h.name, h.created_at, h.enrolled_at, h.last_seen_at, h.accepted_serial, h.low_disk_at,
            r.state AS recording, r.since AS recording_since, r.lost_at, r.reported_at AS recording_said,
            (SELECT c.expires_at FROM host_codes c WHERE c.host_id = h.id AND c.sealed IS NOT NULL) AS code_until,
            (SELECT max(s.serial) FROM root_policy_sections s WHERE s.host_id = h.id) AS serial
       FROM hosts h LEFT JOIN host_recording r ON r.host_id = h.id WHERE h.removed_at IS NULL";

/// Every machine in use, by name.
pub async fn machines(pool: &SqlitePool) -> AppResult<Vec<MachineRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{MACHINE} ORDER BY h.name COLLATE NOCASE"
    )))
    .fetch_all(pool)
    .await?)
}

/// One machine in use.
pub async fn machine(pool: &SqlitePool, id: &str) -> AppResult<Option<MachineRow>> {
    Ok(
        sqlx::query_as(sqlx::AssertSqlSafe(format!("{MACHINE} AND h.id = ?")))
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

/// The AI identities, by name: id and name.
pub async fn identity_names(pool: &SqlitePool) -> AppResult<Vec<(String, String)>> {
    Ok(
        sqlx::query_as(
            "SELECT id, name FROM identities WHERE id <> ? ORDER BY name COLLATE NOCASE",
        )
        .bind(kh_store::DELIVERIES_IDENTITY)
        .fetch_all(pool)
        .await?,
    )
}

/// The SSH key that each AI showed last, by identity.
pub async fn ssh_keys(pool: &SqlitePool) -> AppResult<BTreeMap<String, String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT identity_id, public_key FROM identity_ssh_keys WHERE ended_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The passkeys that another passkey vouched for.
pub async fn vouched(pool: &SqlitePool) -> AppResult<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT DISTINCT passkey_id FROM host_trusts")
            .fetch_all(pool)
            .await?,
    )
}
