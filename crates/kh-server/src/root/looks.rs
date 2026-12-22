//! What the owner signs about the recording on a machine, and what the machine answers. Decision 0005.
//!
//! The machine checks the signature itself. What changed in a lent folder is held in memory only, for a short time,
//! and shown to the person who signed.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::rejection::QueryRejection;
use axum::extract::{FromRequest, Path, Query, Request, State};
use kh_core::activity::{Answer, Change, MAX_CHANGES_BYTES};
use kh_core::id::{FolderLoanId, HostId};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{SqliteConnection, SqlitePool};

use super::api::{Machine, db, internal, not_found, proof_json};
use crate::api::{ApiError, ApiResult, ok, read_json};
use crate::auth::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{Actor, PersonId, WriteTx, ev, parse_person};
use crate::web::AppState;
use crate::web::error::{AppError, AppResult};

/// The step-up for "Show what changed".
pub const SHOW: &str = "activity.show";
/// The step-up after lost records.
pub const GAP_SEEN: &str = "activity.gap_seen";
/// How long a machine may take up what was signed, and how long its answer is held.
pub const HELD: Duration = Duration::from_secs(10 * 60);
/// How many answers are held at once. The oldest goes first.
const MOST: usize = 16;
/// How often a waiting call looks again.
const AGAIN: Duration = Duration::from_millis(500);

/// What the machine said about one order.
#[derive(Debug, Clone)]
pub enum Said {
    /// What changed, and how many more files did.
    Changes(std::sync::Arc<[Change]>, u32),
    /// Nothing is kept there about that folder.
    Nothing,
    /// It didn't believe the signature.
    Refused,
    /// It failed, or its answer made no sense.
    Failed,
}

/// The answers of the last minutes, by the signature's id.
#[derive(Debug, Default)]
pub struct Answers(Mutex<BTreeMap<String, (Instant, Said)>>);

impl Answers {
    fn held(&self) -> MutexGuard<'_, BTreeMap<String, (Instant, Said)>> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        m.retain(|_, (at, _)| at.elapsed() < HELD);
        m
    }

    /// The answer, if it is there.
    pub fn get(&self, id: &str) -> Option<Said> {
        self.held().get(id).map(|(_, s)| s.clone())
    }

    fn put(&self, id: String, said: Said) {
        let mut m = self.held();
        let oldest = m.iter().min_by_key(|(_, (at, _))| *at);
        if m.len() >= MOST
            && let Some(k) = oldest.map(|(k, _)| k.clone())
        {
            m.remove(&k);
        }
        m.insert(id, (Instant::now(), said));
    }
}

/// Since when an order still counts.
fn since() -> i64 {
    kh_store::now_ms() - i64::try_from(HELD.as_millis()).unwrap_or(i64::MAX)
}

/// Passes a signature on to a machine.
async fn order(
    tx: &mut WriteTx,
    proof_id: &str,
    host: &str,
    loan: Option<&str>,
    person: PersonId,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO activity_orders (proof_id, host_id, loan_id, person_id, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(proof_id)
    .bind(host)
    .bind(loan)
    .bind(person.to_string())
    .bind(kh_store::now_ms())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The machine of a folder that was lent, unless it was removed.
async fn machine_of(conn: &mut SqliteConnection, loan: &str) -> AppResult<String> {
    sqlx::query_scalar(
        "SELECT r.host_id FROM folder_requests r JOIN folder_loans l ON l.request_id = r.id
           JOIN hosts h ON h.id = r.host_id WHERE r.id = ? AND h.removed_at IS NULL",
    )
    .bind(loan)
    .fetch_optional(conn)
    .await?
    .ok_or(AppError::NotFound)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WaitQuery {
    #[serde(default)]
    wait: u64,
}

/// `GET /v1/root/activity/orders`: what the owner signed for this machine's recording.
pub(super) async fn orders(
    State(app): State<AppState>,
    m: Machine,
    q: Result<Query<WaitQuery>, QueryRejection>,
) -> ApiResult {
    let secs = q
        .ok()
        .map(|Query(q)| q.wait)
        .filter(|w| *w <= 30)
        .ok_or_else(|| ApiError::bad("wait is a number of seconds from 0 to 30"))?;
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        // Not held while it waits.
        let mut conn = app.store.pool().acquire().await.map_err(db)?;
        let all: Vec<(String, bool)> = sqlx::query_as(
            "SELECT proof_id, loan_id IS NOT NULL FROM activity_orders
              WHERE host_id = ? AND answered_at IS NULL AND created_at > ? ORDER BY created_at, proof_id",
        )
        .bind(m.host.to_string())
        .bind(since())
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        if !all.is_empty() || Instant::now() >= until {
            let mut out = Vec::new();
            for (id, show) in all {
                let action = if show { SHOW } else { GAP_SEEN };
                let proof = proof_json(&mut conn, &id).await?;
                out.push(json!({ "id": id, "action": action, "proof": proof }));
            }
            return Ok(ok(json!({ "orders": out })));
        }
        drop(conn);
        tokio::time::sleep(AGAIN).await;
    }
}

/// The machine's answer, which may hold up to [`MAX_CHANGES_BYTES`].
#[derive(Debug)]
pub(super) struct Told(Answer);

impl FromRequest<AppState> for Told {
    type Rejection = ApiError;

    async fn from_request(req: Request, _: &AppState) -> Result<Self, ApiError> {
        let a: Answer = read_json(req, MAX_CHANGES_BYTES, "the body is over 1 MiB").await?;
        a.check().map_err(|e| ApiError::bad(e.to_string()))?;
        Ok(Self(a))
    }
}

/// `POST /v1/root/activity/orders/{id}`: what the machine did about one of them.
pub(super) async fn answered(
    State(app): State<AppState>,
    m: Machine,
    Path(id): Path<String>,
    Told(a): Told,
) -> ApiResult {
    let mut tx = app
        .store
        .begin_write()
        .await
        .map_err(|e| internal(e.into()))?;
    // Only what this machine was asked, and only once.
    let (loan, person): (Option<String>, String) = sqlx::query_as(
        "UPDATE activity_orders SET answered_at = ?1
          WHERE proof_id = ?2 AND host_id = ?3 AND answered_at IS NULL AND created_at > ?4
        RETURNING loan_id, person_id",
    )
    .bind(kh_store::now_ms())
    .bind(&id)
    .bind(m.host.to_string())
    .bind(since())
    .fetch_optional(tx.conn())
    .await
    .map_err(db)?
    .ok_or_else(not_found)?;
    let person = parse_person(&person).ok_or_else(not_found)?;
    let said = match (a, loan) {
        (Answer::Changes { files, more }, Some(loan)) => {
            // Which files, and what they hold, is written down nowhere.
            tx.append_event(ev(
                "activity.shown",
                Actor::Person(person),
                Some(loan),
                json!({ "host": m.host.to_string(), "proof": id, "files": files.len(), "more_files": more }),
            ))
            .await
            .map_err(|e| internal(e.into()))?;
            Said::Changes(files.into(), more)
        }
        // It reports the rest itself, with how recording stands.
        (Answer::Seen {} | Answer::Nothing {}, _) => Said::Nothing,
        (Answer::Refused {}, _) => Said::Refused,
        (Answer::Failed {} | Answer::Changes { .. }, _) => Said::Failed,
    };
    tx.commit().await.map_err(|e| internal(e.into()))?;
    app.answers.put(id, said);
    let late = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(HELD).await;
        // Looking drops what is too old.
        drop(late.answers.held());
    });
    Ok(ok(json!({})))
}

/// Which signature of this person to see a folder's changes still counts, if any: the last one.
pub async fn asked(
    pool: &SqlitePool,
    person: PersonId,
    loan: FolderLoanId,
) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT proof_id FROM activity_orders WHERE loan_id = ? AND person_id = ? AND created_at > ?
          ORDER BY created_at DESC, proof_id DESC LIMIT 1",
    )
    .bind(loan.to_string())
    .bind(person.to_string())
    .bind(since())
    .fetch_optional(pool)
    .await?)
}

/// See what changed in a lent folder. The machine sends it only for this signature.
#[derive(Debug)]
pub struct ActivityShow;

impl StepUpAction for ActivityShow {
    fn name(&self) -> &'static str {
        SHOW
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, _: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .and_then(|s| FolderLoanId::parse(&s).ok())
            .ok_or(AppError::NotFound)?;
        // The machine takes it only near this time, so that nobody can use it again later.
        Ok((
            Some(id.to_string()),
            json!({ "asked_at": kh_store::now_ms() / 1000 }),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let loan = ctx.subject.clone().unwrap_or_default();
            let host = machine_of(conn, &loan).await?;
            Ok(vec![
                ("machine", host),
                ("loan", loan),
                ("asked_at", ctx.input["asked_at"].to_string()),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            // The event comes with the machine's answer. Until then nothing was shown.
            let loan = ctx.subject.clone().unwrap_or_default();
            let host = machine_of(tx.conn(), &loan).await?;
            order(tx, proof_id, &host, Some(&loan), ctx.person).await?;
            Ok(json!({ "next": format!("/folders/{loan}/changes") }))
        })
    }
}

/// Say that the owner has looked at what happened when records were lost, so that recording may go on.
#[derive(Debug)]
pub struct ActivityGapSeen;

const NO_LOSS: &str = "No loss of records is waiting to be seen on this machine.";

impl StepUpAction for ActivityGapSeen {
    fn name(&self) -> &'static str {
        GAP_SEEN
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, _: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .and_then(|s| HostId::parse(&s).ok())
            .ok_or(AppError::NotFound)?;
        Ok((Some(id.to_string()), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let host = ctx.subject.clone().unwrap_or_default();
            // The time names the loss. A later one needs a signature of its own.
            let at: i64 = sqlx::query_scalar(
                "SELECT r.lost_at FROM host_recording r JOIN hosts h ON h.id = r.host_id
                  WHERE r.host_id = ? AND h.removed_at IS NULL AND r.lost_at IS NOT NULL",
            )
            .bind(&host)
            .fetch_optional(conn)
            .await?
            .ok_or_else(|| AppError::Conflict(NO_LOSS.into()))?;
            Ok(vec![("machine", host), ("lost_at", at.to_string())])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let host = ctx.subject.clone().unwrap_or_default();
            let at: Option<i64> =
                sqlx::query_scalar("SELECT lost_at FROM host_recording WHERE host_id = ?")
                    .bind(&host)
                    .fetch_one(tx.conn())
                    .await?;
            order(tx, proof_id, &host, None, ctx.person).await?;
            tx.append_event(ev(
                GAP_SEEN,
                Actor::Person(ctx.person),
                Some(host),
                json!({ "proof": proof_id, "lost_at": at }),
            ))
            .await?;
            Ok(json!({}))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_so_many_answers_are_held() {
        let a = Answers::default();
        for i in 0..=MOST {
            a.put(format!("su_{i:02}"), Said::Nothing);
        }
        assert_eq!(a.held().len(), MOST);
        assert!(a.get("su_00").is_none() && a.get("su_01").is_some());
    }
}
