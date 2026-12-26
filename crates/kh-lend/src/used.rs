//! What an AI says that it used an access for, once the access is over.
//!
//! `kh` asks for it politely, and nothing depends on an answer. It is the AI's claim: the owner sees it beside what was
//! recorded, and it changes nothing there. One answer for each access, from the identity that had it, within an hour.

use kh_core::event::Actor;
use kh_core::id::{FolderLoanId, IdentityId, LoanId, RootRunId, SshVisitId};
use kh_core::text::{AiText, TextField};
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqliteConnection;

use crate::error::LendError;
use crate::{Backend, Lender, event};

/// How long after an access ends the AI may still say what it was for.
pub const SAY_WINDOW_MS: i64 = 60 * 60 * 1000;
/// The most points in one answer.
pub const MAX_POINTS: usize = 3;

/// The access that an answer is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessId {
    /// A loan of a key.
    Loan(LoanId),
    /// A folder.
    Folder(FolderLoanId),
    /// A visit over SSH.
    Visit(SshVisitId),
    /// A command run as root.
    Run(RootRunId),
}

impl AccessId {
    /// Reads the id of any of them. `None` if it is none.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        LoanId::parse(s)
            .map(Self::Loan)
            .or_else(|_| FolderLoanId::parse(s).map(Self::Folder))
            .or_else(|_| SshVisitId::parse(s).map(Self::Visit))
            .or_else(|_| RootRunId::parse(s).map(Self::Run))
            .ok()
    }
}

impl std::fmt::Display for AccessId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Loan(id) => id.fmt(f),
            Self::Folder(id) => id.fmt(f),
            Self::Visit(id) => id.fmt(f),
            Self::Run(id) => id.fmt(f),
        }
    }
}

/// An access that is over, and that the AI has said nothing about yet.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Unsaid {
    /// Its id.
    pub id: String,
    /// `key`, `folder`, `visit` or `root`.
    pub kind: String,
    /// The key's name, the folder's path, the machine's name or the task's.
    pub name: String,
    /// When it ended, in Unix milliseconds.
    #[sqlx(rename = "ended_at")]
    pub ended_ms: i64,
}

/// What the owner sees about an access that is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// The AI answered.
    Points {
        /// Its words, with what looked like a password removed.
        points: Vec<String>,
        /// Whether this is still what the event log says was stored.
        unchanged: bool,
    },
    /// It still can.
    NotYet,
    /// It didn't.
    Nothing,
}

/// Every access that is over, or that is being ended. `used` is 0 where there is nothing to ask about: a key that was
/// never used, or that the AI already reported as not working.
const OVER: &str = "
    SELECT l.id, l.identity_id, 'key' AS kind, k.name AS name, l.ended_at,
           l.uses_made > 0 AND NOT EXISTS (SELECT 1 FROM loan_reports p WHERE p.loan_id = l.id) AS used
      FROM loans l JOIN keys k ON k.id = l.key_id WHERE l.ended_at IS NOT NULL
    UNION ALL
    SELECT r.id, r.identity_id, 'folder', r.path, coalesce(f.ended_at, f.recalled_at), 1
      FROM folder_requests r JOIN folder_loans f ON f.request_id = r.id
     WHERE f.opened_at IS NOT NULL AND coalesce(f.ended_at, f.recalled_at) IS NOT NULL
    UNION ALL
    SELECT r.id, r.identity_id, 'visit', h.name, coalesce(v.ended_at, v.recalled_at), 1
      FROM ssh_requests r JOIN ssh_visits v ON v.request_id = r.id JOIN hosts h ON h.id = r.host_id
     WHERE v.opened_at IS NOT NULL AND coalesce(v.ended_at, v.recalled_at) IS NOT NULL
    UNION ALL
    SELECT r.id, r.identity_id, 'root', r.task, u.finished_at, 1
      FROM root_requests r JOIN root_runs u ON u.request_id = r.id
     WHERE u.finished_at IS NOT NULL AND u.outcome <> 'not_started'";

fn digest(points: &str) -> String {
    crate::hex(&Sha256::digest(points.as_bytes()))
}

/// What the AI said about this access. `None` while the access isn't over, if there is nothing to ask about, and if it
/// ended before AIs were asked.
///
/// # Errors
///
/// The database failed.
pub async fn said(
    conn: &mut SqliteConnection,
    id: AccessId,
    now: i64,
) -> Result<Option<Said>, LendError> {
    let id = id.to_string();
    let answer: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT points, (SELECT json_extract(e.data, '$.points_sha256') FROM events e
                          WHERE e.subject = u.access_id AND e.kind = 'activity.said')
           FROM used_for u WHERE u.access_id = ?",
    )
    .bind(&id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((points, sha256)) = answer {
        return Ok(Some(Said::Points {
            unchanged: sha256.is_some_and(|s| s == digest(&points)),
            points: serde_json::from_str(&points)
                .map_err(|_| LendError::Store(kh_store::StoreError::Corrupt("points")))?,
        }));
    }
    let sql = format!(
        "SELECT ended_at FROM ({OVER}) WHERE id = ? AND used AND ended_at >= (SELECT at FROM used_for_since)"
    );
    let ended: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(&id)
        .fetch_optional(conn)
        .await?;
    Ok(ended.map(|at| {
        if at >= now - SAY_WINDOW_MS {
            Said::NotYet
        } else {
            Said::Nothing
        }
    }))
}

impl<B: Backend> Lender<B> {
    /// The identity says what it used an access for. Works while it is paused and while lending is halted, because the
    /// access is over either way.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another identity's access or none; [`LendError::NotOver`]; [`LendError::TooLate`]
    /// an hour after the end; [`LendError::AlreadySaid`]; text errors.
    pub async fn say_used(
        &self,
        identity: IdentityId,
        id: AccessId,
        points: &[String],
    ) -> Result<(), LendError> {
        if points.is_empty() || points.len() > MAX_POINTS {
            return Err(LendError::BadInput("give one to three points"));
        }
        let mut kept = Vec::with_capacity(points.len());
        for p in points {
            AiText::new(TextField::Point, p)?;
            kept.push(crate::redact::redact_note(p));
        }
        let kept = serde_json::to_string(&kept)
            .map_err(|_| LendError::BadInput("the points can't be written down"))?;
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let mine: bool = sqlx::query_scalar(match id {
            AccessId::Loan(_) => {
                "SELECT EXISTS (SELECT 1 FROM loans WHERE id = ? AND identity_id = ?)"
            }
            AccessId::Folder(_) => {
                "SELECT EXISTS (SELECT 1 FROM folder_requests WHERE id = ? AND identity_id = ?)"
            }
            AccessId::Visit(_) => {
                "SELECT EXISTS (SELECT 1 FROM ssh_requests WHERE id = ? AND identity_id = ?)"
            }
            AccessId::Run(_) => {
                "SELECT EXISTS (SELECT 1 FROM root_requests WHERE id = ? AND identity_id = ?)"
            }
        })
        .bind(id.to_string())
        .bind(identity.to_string())
        .fetch_one(tx.conn())
        .await?;
        if !mine {
            return Err(LendError::NotFound);
        }
        let already: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM used_for WHERE access_id = ?)")
                .bind(id.to_string())
                .fetch_one(tx.conn())
                .await?;
        if already {
            return Err(LendError::AlreadySaid);
        }
        let sql = format!("SELECT kind, ended_at FROM ({OVER}) WHERE id = ?");
        let (kind, ended): (String, i64) = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(id.to_string())
            .fetch_optional(tx.conn())
            .await?
            .ok_or(LendError::NotOver)?;
        if ended < now - SAY_WINDOW_MS {
            return Err(LendError::TooLate);
        }
        sqlx::query(
            "INSERT INTO used_for (access_id, identity_id, points, said_at) VALUES (?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(identity.to_string())
        .bind(&kept)
        .bind(now)
        .execute(tx.conn())
        .await?;
        tx.append_event(
            event("activity.said", Actor::Identity(identity))
                .subject(id)
                .with("access", kind)
                .with("points", points.len())
                .with("points_sha256", digest(&kept)),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The accesses that ended in the last hour and that the identity has said nothing about, newest first.
    ///
    /// # Errors
    ///
    /// The database failed.
    pub async fn unsaid(&self, identity: IdentityId) -> Result<Vec<Unsaid>, LendError> {
        let sql = format!(
            "SELECT id, kind, name, ended_at FROM ({OVER}) o
              WHERE identity_id = ? AND used AND ended_at >= max(?, (SELECT at FROM used_for_since))
                AND NOT EXISTS (SELECT 1 FROM used_for u WHERE u.access_id = o.id)
              ORDER BY ended_at DESC, id DESC LIMIT 20"
        );
        let mut conn = self.store().pool().acquire().await?;
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(identity.to_string())
            .bind(self.now() - SAY_WINDOW_MS)
            .fetch_all(&mut *conn)
            .await?)
    }
}
