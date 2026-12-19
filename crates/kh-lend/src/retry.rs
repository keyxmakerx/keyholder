//! "Didn't work" reports and one invited retry (issue 17).
//!
//! The agent reports that a loan's key did not work. The report ends the loan as `returned`
//! if it is still open, and is recorded with its note. A person may then invite one retry of
//! that loan, for an hour. The retry is a normal request for the same key and still needs a
//! passkey approval; the invitation only leaves it out of the flood brake and the
//! declines-in-a-row count. Nothing about the key changes: an Exposed key stays marked as used
//! since rotation, because a failed use may still have shown its value.

use kh_core::event::Actor;
use kh_core::id::{IdentityId, KeyId, LoanId, PersonId, RequestId};
use kh_core::model::{LoanEnd, LoanState};
use kh_core::text::{AiText, TextField};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;

use crate::error::LendError;
use crate::takeback::end_in;
use crate::views::{self, LoanView, Revocation};
use crate::{Backend, Lender, event};

/// How long after a loan ends it may still be reported.
pub const REPORT_WINDOW_MS: i64 = 60 * 60 * 1000;
/// How long a retry invitation stays open.
pub const RETRY_INVITE_MS: i64 = 60 * 60 * 1000;

/// A retry invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryInvitation {
    /// The loan that did not work.
    pub loan: LoanId,
    /// Its request, which the retry names as `retry_of`.
    pub retry_of: RequestId,
    /// Who invited it.
    pub invited_by: PersonId,
    /// When, in Unix milliseconds.
    pub invited_ms: i64,
    /// When it closes.
    pub expires_ms: i64,
    /// The request that used it, if one has.
    pub used_by: Option<RequestId>,
}

/// What a retry request is checked against, read inside its transaction.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpenInvitation {
    pub loan: LoanId,
    pub retry_of: RequestId,
    pub key: KeyId,
}

fn corrupt(what: &'static str) -> LendError {
    LendError::Store(kh_store::StoreError::Corrupt(what))
}

impl<B: Backend> Lender<B> {
    /// The identity reports that its loan's key did not work. Ends the loan as `returned` if it
    /// is still open, and records the report and its note. The note stays in the report row, out
    /// of the event chain, as a request's reason does. Works while the identity is paused
    /// or lending is halted. A loan that ended in the last hour may still be reported, since a
    /// key that fails on its last use leaves the loan spent.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another identity's loan or none; [`LendError::LoanEnded`] for
    /// a loan that ended over an hour ago; [`LendError::AlreadyReported`]; text errors.
    pub async fn report_failure(
        &self,
        identity: IdentityId,
        loan: LoanId,
        note: &str,
    ) -> Result<(LoanView, Revocation), LendError> {
        AiText::new(TextField::Note, note)?;
        // The same shapes a command line loses (issue 4): an agent may paste an error that
        // quotes a header or a flag. What is left is checked again, as stored.
        let note = AiText::new(TextField::Note, &crate::redact::redact_note(note))?;
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let row = sqlx::query(
            "SELECT identity_id, state, ended_at, token_accessor,
                    EXISTS (SELECT 1 FROM loan_reports WHERE loan_id = loans.id) AS reported
             FROM loans WHERE id = ?",
        )
        .bind(loan.to_string())
        .fetch_optional(tx.conn())
        .await?
        .ok_or(LendError::NotFound)?;
        let owner: String = row.try_get("identity_id")?;
        if owner != identity.to_string() {
            return Err(LendError::NotFound);
        }
        if row.try_get::<bool, _>("reported")? {
            return Err(LendError::AlreadyReported);
        }
        let state: String = row.try_get("state")?;
        let open =
            LoanState::parse(&state).ok_or_else(|| corrupt("loan state"))? != LoanState::Ended;
        if !open {
            let ended: i64 = row
                .try_get::<Option<i64>, _>("ended_at")?
                .ok_or_else(|| corrupt("ended loan without ended_at"))?;
            if ended < now - REPORT_WINDOW_MS {
                return Err(LendError::LoanEnded);
            }
        }
        let had_token = row
            .try_get::<Option<String>, _>("token_accessor")?
            .is_some();
        let actor = Actor::Identity(identity);
        if open {
            end_in(&mut tx, loan, LoanEnd::Returned, actor, now).await?;
        }
        sqlx::query(
            "INSERT INTO loan_reports (loan_id, outcome, note, reported_at) VALUES (?, 'failed', ?, ?)",
        )
        .bind(loan.to_string())
        .bind(note.as_str())
        .bind(now)
        .execute(tx.conn())
        .await?;
        tx.append_event(
            event("loan.reported", actor)
                .subject(loan)
                .with("outcome", "failed")
                .with("ended_loan", open),
        )
        .await?;
        tx.commit().await?;
        let revocation = if open {
            self.after_end(loan, had_token).await?
        } else {
            self.revocation_of(loan).await?
        };
        let mut conn = self.store().pool().acquire().await?;
        let view = views::loan(&mut conn, loan)
            .await?
            .ok_or(LendError::NotFound)?;
        Ok((view, revocation))
    }

    /// A person invites one retry of a reported loan, open for an hour. Needs no step-up: the
    /// retry itself still needs a passkey approval.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::BadInput`] for a loan with no report, or one that
    /// already had its invitation.
    pub async fn invite_retry(
        &self,
        loan: LoanId,
        by: PersonId,
    ) -> Result<RetryInvitation, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let row = sqlx::query(
            "SELECT l.identity_id, l.request_id,
                    EXISTS (SELECT 1 FROM loan_reports WHERE loan_id = l.id) AS reported,
                    EXISTS (SELECT 1 FROM retry_invitations WHERE loan_id = l.id) AS invited
             FROM loans l WHERE l.id = ?",
        )
        .bind(loan.to_string())
        .fetch_optional(tx.conn())
        .await?
        .ok_or(LendError::NotFound)?;
        if !row.try_get::<bool, _>("reported")? {
            return Err(LendError::BadInput(
                "only a loan reported as not working can be retried",
            ));
        }
        if row.try_get::<bool, _>("invited")? {
            return Err(LendError::BadInput("this loan already had its one retry"));
        }
        let identity: String = row.try_get("identity_id")?;
        let request: String = row.try_get("request_id")?;
        let expires = now + RETRY_INVITE_MS;
        sqlx::query(
            "INSERT INTO retry_invitations (loan_id, invited_by, invited_at, expires_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(loan.to_string())
        .bind(by.to_string())
        .bind(now)
        .bind(expires)
        .execute(tx.conn())
        .await?;
        tx.append_event(
            event("loan.retry_invited", Actor::Person(by))
                .subject(loan)
                .with("identity", identity)
                .with("retry_of", request.clone())
                .with("expires_at_ms", expires),
        )
        .await?;
        tx.commit().await?;
        Ok(RetryInvitation {
            loan,
            retry_of: RequestId::parse(&request).map_err(|_| corrupt("request id"))?,
            invited_by: by,
            invited_ms: now,
            expires_ms: expires,
            used_by: None,
        })
    }

    /// The retry invitation of `loan`, if it has one.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn retry_invitation(
        &self,
        loan: LoanId,
    ) -> Result<Option<RetryInvitation>, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        let row = sqlx::query(
            "SELECT l.request_id, ri.invited_by, ri.invited_at, ri.expires_at, ri.retry_request
             FROM retry_invitations ri JOIN loans l ON l.id = ri.loan_id WHERE ri.loan_id = ?",
        )
        .bind(loan.to_string())
        .fetch_optional(&mut *conn)
        .await?;
        let Some(r) = row else { return Ok(None) };
        let request: String = r.try_get("request_id")?;
        let by: String = r.try_get("invited_by")?;
        let used: Option<String> = r.try_get("retry_request")?;
        Ok(Some(RetryInvitation {
            loan,
            retry_of: RequestId::parse(&request).map_err(|_| corrupt("request id"))?,
            invited_by: PersonId::parse(&by).map_err(|_| corrupt("person id"))?,
            invited_ms: r.try_get("invited_at")?,
            expires_ms: r.try_get("expires_at")?,
            used_by: used
                .map(|u| RequestId::parse(&u).map_err(|_| corrupt("request id")))
                .transpose()?,
        }))
    }
}

/// The open invitation for a retry of `retry_of` by `identity`, read on `conn`.
pub(crate) async fn open_invitation(
    conn: &mut SqliteConnection,
    identity: IdentityId,
    retry_of: RequestId,
    now: i64,
) -> Result<OpenInvitation, LendError> {
    let row = sqlx::query(
        "SELECT l.id, l.key_id FROM retry_invitations ri JOIN loans l ON l.id = ri.loan_id
         WHERE l.request_id = ? AND l.identity_id = ?
           AND ri.retry_request IS NULL AND ri.expires_at > ?",
    )
    .bind(retry_of.to_string())
    .bind(identity.to_string())
    .bind(now)
    .fetch_optional(conn)
    .await?
    .ok_or(LendError::RetryNotInvited)?;
    let loan: String = row.try_get("id")?;
    let key: String = row.try_get("key_id")?;
    Ok(OpenInvitation {
        loan: LoanId::parse(&loan).map_err(|_| corrupt("loan id"))?,
        retry_of,
        key: KeyId::parse(&key).map_err(|_| corrupt("key id"))?,
    })
}

/// Whether `request` used a retry invitation, read on `conn`.
pub(crate) async fn is_retry(
    conn: &mut SqliteConnection,
    request: RequestId,
) -> Result<bool, LendError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM retry_invitations WHERE retry_request = ?)",
    )
    .bind(request.to_string())
    .fetch_one(conn)
    .await?)
}

/// What the approver of a retry sees about the loan that did not work.
pub(crate) async fn retry_fields(
    conn: &mut SqliteConnection,
    request: RequestId,
    terms: kh_core::model::Terms,
) -> Result<Vec<(&'static str, String)>, LendError> {
    let row = sqlx::query(
        "SELECT l.id, l.request_id, l.identity_id, l.key_id, l.duration_secs, l.max_uses,
                l.uses_made, l.created_at, lr.note,
                (SELECT k.rotated_at FROM keys k WHERE k.id = l.key_id) AS rotated_at
         FROM retry_invitations ri
         JOIN loans l ON l.id = ri.loan_id
         JOIN loan_reports lr ON lr.loan_id = ri.loan_id
         WHERE ri.retry_request = ?",
    )
    .bind(request.to_string())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(r) = row else { return Ok(Vec::new()) };
    let loan: String = r.try_get("id")?;
    let identity: String = r.try_get("identity_id")?;
    let since: i64 = r.try_get("created_at")?;
    let secs: i64 = r.try_get("duration_secs")?;
    let uses: i64 = r.try_get("max_uses")?;
    let rotated = r
        .try_get::<Option<i64>, _>("rotated_at")?
        .is_some_and(|at| at > since);
    let ceiling_changed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM events
         WHERE kind = 'identity.ceiling_set' AND subject = ? AND at_ms > ?)",
    )
    .bind(&identity)
    .bind(since)
    .fetch_one(&mut *conn)
    .await?;
    let terms_changed = i64::from(terms.duration_secs) != secs || i64::from(terms.uses) != uses;
    let mut changed = Vec::new();
    if terms_changed {
        changed.push("terms");
    }
    if ceiling_changed {
        changed.push("ceiling");
    }
    if rotated {
        changed.push("key rotated");
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" }.to_owned();
    Ok(vec![
        ("retry_of", r.try_get::<String, _>("request_id")?),
        ("failed_loan", loan),
        ("failed_duration_secs", secs.to_string()),
        ("failed_uses", uses.to_string()),
        (
            "failed_uses_made",
            r.try_get::<i64, _>("uses_made")?.to_string(),
        ),
        ("failed_note", r.try_get::<String, _>("note")?),
        ("ceiling_changed_since", yes_no(ceiling_changed)),
        ("key_rotated_since", yes_no(rotated)),
        (
            "changed_since",
            if changed.is_empty() {
                "nothing".to_owned()
            } else {
                changed.join(", ")
            },
        ),
    ])
}
