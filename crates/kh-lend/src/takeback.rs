//! Taking back: take-back by a person, return by the identity, expiry, the revocation queue,
//! taking everything from one identity, and "Shut it all down". Spec 4.5.
//!
//! The database is updated first, then the token file is deleted, then the vault revokes by
//! accessor. The revocation is queued in the same transaction that ends the loan; draining the
//! queue marks each row done once the vault has revoked the token or no longer knows it. While
//! anything is queued, nothing is lent or read.

use kh_core::event::Actor;
use kh_core::id::{IdentityId, LoanId, PersonId, RequestId};
use kh_core::model::{LoanEnd, LoanState};
use kh_store::rows::{self, RequestEnd};
use kh_store::{DELIVERIES_IDENTITY, WriteTx};
use sqlx::Row;
use std::time::Duration;
use tokio::task::JoinSet;

use crate::error::LendError;
use crate::views::{self, LoanView, Revocation};
use crate::{Backend, Lender, event, identity_row, pause_identity_in};

/// What a drain of the revocation queue did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Revoked, or already gone at the vault.
    pub done: u32,
    /// Still queued.
    pub left: u32,
}

/// What "Shut it all down" did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Loans taken back.
    pub loans: u32,
    /// Requests swept.
    pub requests: u32,
    /// Identities paused.
    pub identities: u32,
    /// Tokens revoked at the vault before it was sealed; the rest stay queued.
    pub revoked: u32,
    /// Whether the vault confirmed it is sealed.
    pub sealed: bool,
}

/// How long one drain of the queue waits for the vault.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long "Shut it all down" waits for revocations before it seals.
const SHUTDOWN_REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The reason written on an identity that a person paused on its own.
pub const OWNER_PAUSE: &str = "by the owner";

/// The reason written on every identity paused by "Shut it all down".
pub const SHUTDOWN_PAUSE: &str = "Shut it all down";

/// Queues the revocation of an ended loan's token, in `tx`. Lending halts until the queue drains.
///
/// # Errors
///
/// Fails unless the loan has ended and `accessor` is its accessor.
pub async fn queue_revocation(
    tx: &mut WriteTx,
    loan: LoanId,
    accessor: &str,
    now: i64,
) -> Result<(), LendError> {
    sqlx::query(
        "INSERT INTO revocations (loan_id, accessor, queued_at) VALUES (?, ?, ?)
         ON CONFLICT (loan_id) DO NOTHING",
    )
    .bind(loan.to_string())
    .bind(accessor)
    .bind(now)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Ends one open loan in `tx` and queues its revocation. Returns false if it had ended.
pub(crate) async fn end_in(
    tx: &mut WriteTx,
    loan: LoanId,
    reason: LoanEnd,
    by: Actor,
    now: i64,
) -> Result<bool, LendError> {
    let accessor: Option<String> =
        sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ? AND state <> 'ended'")
            .bind(loan.to_string())
            .fetch_optional(tx.conn())
            .await?
            .flatten();
    match rows::end_loan(tx.conn(), loan, reason, by, now).await {
        Ok(()) => {}
        Err(kh_store::StoreError::NotPending) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    tx.append_event(
        event("loan.ended", by)
            .subject(loan)
            .with("reason", reason.as_str()),
    )
    .await?;
    if let Some(a) = accessor {
        queue_revocation(tx, loan, &a, now).await?;
    }
    Ok(true)
}

impl<B: Backend> Lender<B> {
    /// Ends a loan, deletes its token file and revokes it, queuing the revocation if the vault
    /// cannot be reached.
    pub(crate) async fn end_loan(
        &self,
        loan: LoanId,
        reason: LoanEnd,
        by: Actor,
    ) -> Result<Revocation, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let had_token: Option<String> =
            sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
                .bind(loan.to_string())
                .fetch_optional(tx.conn())
                .await?
                .flatten();
        if !end_in(&mut tx, loan, reason, by, now).await? {
            return Err(LendError::LoanEnded);
        }
        tx.commit().await?;
        self.after_end(loan, had_token.is_some()).await
    }

    /// After the transaction that ended `loan`: deletes its token file and revokes it.
    pub(crate) async fn after_end(
        &self,
        loan: LoanId,
        had_token: bool,
    ) -> Result<Revocation, LendError> {
        self.inner.decided.notify_waiters();
        let _ = self.backend().delete_token(loan);
        if !had_token {
            return Ok(Revocation::NoToken);
        }
        self.drain_revocations().await?;
        self.revocation_of(loan).await
    }

    /// Whether an ended loan's token was revoked, or is still queued.
    pub(crate) async fn revocation_of(&self, loan: LoanId) -> Result<Revocation, LendError> {
        let done: Option<Option<i64>> =
            sqlx::query_scalar("SELECT done_at FROM revocations WHERE loan_id = ?")
                .bind(loan.to_string())
                .fetch_optional(self.store().pool())
                .await?;
        Ok(match done {
            None => Revocation::NoToken,
            Some(Some(_)) => Revocation::Revoked,
            Some(None) => Revocation::Queued,
        })
    }

    /// A person takes a loan back. Needs no step-up.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::LoanEnded`].
    pub async fn take_back(
        &self,
        loan: LoanId,
        by: PersonId,
    ) -> Result<(LoanView, Revocation), LendError> {
        self.loan_exists(loan, None).await?;
        let r = self
            .end_loan(loan, LoanEnd::TakenBack, Actor::Person(by))
            .await?;
        Ok((self.loan_view(loan).await?, r))
    }

    /// The identity gives its own loan back early. Works while paused or halted.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another identity's loan or none; [`LendError::LoanEnded`].
    pub async fn return_loan(
        &self,
        identity: IdentityId,
        loan: LoanId,
    ) -> Result<(LoanView, Revocation), LendError> {
        self.loan_exists(loan, Some(identity)).await?;
        let r = self
            .end_loan(loan, LoanEnd::Returned, Actor::Identity(identity))
            .await?;
        Ok((self.loan_view(loan).await?, r))
    }

    async fn loan_exists(
        &self,
        loan: LoanId,
        identity: Option<IdentityId>,
    ) -> Result<LoanView, LendError> {
        let l = self.loan_view(loan).await?;
        if identity.is_some_and(|i| i != l.identity) {
            return Err(LendError::NotFound);
        }
        if l.state == LoanState::Ended {
            return Err(LendError::LoanEnded);
        }
        Ok(l)
    }

    async fn loan_view(&self, loan: LoanId) -> Result<LoanView, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        views::loan(&mut conn, loan)
            .await?
            .ok_or(LendError::NotFound)
    }

    /// Tries every queued revocation once. Lending stays halted while any is left.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn drain_revocations(&self) -> Result<DrainReport, LendError> {
        self.drain_within(DRAIN_TIMEOUT).await
    }

    /// Tries every queued revocation at once, and records whatever answered within `limit`.
    /// Anything that did not answer in time stays queued.
    async fn drain_within(&self, limit: Duration) -> Result<DrainReport, LendError> {
        let _one = self.inner.draining.lock().await;
        let expired = self.expire_out_revocations().await?;
        let pending = |left: u32| DrainReport {
            done: expired,
            left,
        };
        let rows = sqlx::query(
            "SELECT loan_id, accessor FROM revocations WHERE done_at IS NULL ORDER BY queued_at",
        )
        .fetch_all(self.store().pool())
        .await?;
        let total = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        // While the vault is sealed or away, nothing is tried; the next sweep tries again.
        if rows.is_empty() || self.backend().state() != crate::VaultState::Ready {
            return Ok(pending(total));
        }
        let mut set = JoinSet::new();
        for r in rows {
            let loan: String = r.try_get("loan_id")?;
            let accessor: String = r.try_get("accessor")?;
            let me = self.clone();
            set.spawn(async move {
                let answer = me.backend().revoke(&accessor).await;
                (loan, answer)
            });
        }
        let deadline = tokio::time::Instant::now() + limit;
        let mut answers = Vec::new();
        while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, set.join_next()).await {
            if let Ok(a) = joined {
                answers.push(a);
            }
        }
        set.abort_all();
        let mut report = DrainReport { done: 0, left: 0 };
        for (loan, answer) in answers {
            match answer {
                Ok(()) => {
                    let mut tx = self.store().begin_write().await?;
                    sqlx::query(
                        "UPDATE revocations SET done_at = ?, attempts = attempts + 1, last_error = NULL
                         WHERE loan_id = ? AND done_at IS NULL",
                    )
                    .bind(self.now())
                    .bind(&loan)
                    .execute(tx.conn())
                    .await?;
                    tx.append_event(event("loan.revoked", Actor::System).subject(&loan))
                        .await?;
                    tx.commit().await?;
                    report.done += 1;
                }
                Err(e) => {
                    let msg: String = e.message.chars().take(200).collect();
                    sqlx::query(
                        "UPDATE revocations SET attempts = attempts + 1, last_error = ?
                         WHERE loan_id = ? AND done_at IS NULL",
                    )
                    .bind(msg)
                    .bind(&loan)
                    .execute(self.store().pool())
                    .await?;
                }
            }
        }
        report.left = total.saturating_sub(report.done);
        report.done += expired;
        Ok(report)
    }

    /// Marks done every queued revocation whose token is past any TTL it can have had, so one
    /// accessor the vault keeps refusing cannot halt lending forever. A loan token's TTL is what
    /// was left of the loan when it was minted, and at least a minute; it was minted before the
    /// loan ended. So it is dead by the later of the loan's expiry and a minute after it ended,
    /// plus a minute for clock skew.
    async fn expire_out_revocations(&self) -> Result<u32, LendError> {
        let now = self.now();
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT r.loan_id FROM revocations r JOIN loans l ON l.id = r.loan_id
             WHERE r.done_at IS NULL AND max(l.expires_at, l.ended_at + 60000) + 60000 <= ?",
        )
        .bind(now)
        .fetch_all(self.store().pool())
        .await?;
        let mut n = 0;
        for loan in rows {
            let mut tx = self.store().begin_write().await?;
            let done = sqlx::query(
                "UPDATE revocations SET done_at = ?, last_error = 'expired out'
                 WHERE loan_id = ? AND done_at IS NULL",
            )
            .bind(now)
            .bind(&loan)
            .execute(tx.conn())
            .await?;
            if done.rows_affected() == 1 {
                tx.append_event(
                    event("revocation.expired_out", Actor::System)
                        .subject(&loan)
                        .with("why", "the token is past any TTL it can have had"),
                )
                .await?;
                n += 1;
            }
            tx.commit().await?;
        }
        Ok(n)
    }

    /// Runs [`Lender::take_everything`] after a canary trip, and records an event if it fails,
    /// so a take-back that did not happen is visible.
    pub(crate) fn spawn_take_everything(&self, identity: IdentityId) {
        let me = self.clone();
        tokio::spawn(async move {
            let why = match me.take_everything(identity, Actor::System).await {
                Ok(r) if r.left == 0 => return,
                Ok(r) => format!("{} revocations still queued", r.left),
                Err(e) => e.to_string().chars().take(200).collect(),
            };
            let _ = me
                .store()
                .append_event(
                    event("canary.take_back_incomplete", Actor::System)
                        .subject(identity)
                        .with("why", why),
                )
                .await;
        });
    }

    /// Ends loans that ran out and requests nobody answered, then drains the revocation queue.
    /// The server runs this every few seconds.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn sweep(&self) -> Result<DrainReport, LendError> {
        let now = self.now();
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM loans WHERE state <> 'ended' AND expires_at <= ?")
                .bind(now)
                .fetch_all(self.store().pool())
                .await?;
        if !ids.is_empty() {
            let mut tx = self.store().begin_write().await?;
            for id in &ids {
                if let Ok(l) = LoanId::parse(id) {
                    end_in(&mut tx, l, LoanEnd::Expired, Actor::System, now).await?;
                }
            }
            tx.commit().await?;
            for id in &ids {
                if let Ok(l) = LoanId::parse(id) {
                    let _ = self.backend().delete_token(l);
                }
            }
            self.inner.decided.notify_waiters();
        }
        self.sweep_broker().await?;
        self.expire_requests(now).await?;
        self.sweep_root(now).await?;
        self.sweep_folders(now).await?;
        self.sweep_visits(now).await?;
        self.sweep_deliveries(now).await?;
        self.drain_revocations().await
    }

    /// Takes back every loan an identity holds and expires its pending requests, after a canary
    /// trip or a person's choice. The identity must already be paused. Safe to run twice.
    ///
    /// # Errors
    ///
    /// A database error. Revocations that fail stay queued.
    pub async fn take_everything(
        &self,
        identity: IdentityId,
        by: Actor,
    ) -> Result<DrainReport, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let (loans, requests) = sweep_identity(&mut tx, Some(identity), by, now).await?;
        tx.commit().await?;
        for l in &loans {
            let _ = self.backend().delete_token(*l);
        }
        if !loans.is_empty() || requests > 0 {
            self.inner.decided.notify_waiters();
        }
        self.drain_revocations().await
    }

    /// "Shut it all down" for one identity: pauses it, takes back every loan, folder, visit and delivery, and ends
    /// every request, all in one transaction. Needs no step-up. It stays paused until
    /// [`Lender::resume_identity`]. On one that is paused already it takes back what is left. Says whether it was
    /// paused now.
    ///
    /// Revocations get a few seconds. What the vault didn't confirm by then stays queued.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`], or a database error.
    pub async fn shut_down_one(
        &self,
        identity: IdentityId,
        by: PersonId,
    ) -> Result<bool, LendError> {
        let (now, by) = (self.now(), Actor::Person(by));
        let mut tx = self.store().begin_write().await?;
        identity_row(tx.conn(), identity).await?;
        let paused = pause_identity_in(&mut tx, identity, by, OWNER_PAUSE, now).await?;
        let (loans, _) = sweep_identity(&mut tx, Some(identity), by, now).await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        for l in &loans {
            let _ = self.backend().delete_token(*l);
        }
        self.drain_within(SHUTDOWN_REVOKE_TIMEOUT).await?;
        Ok(paused)
    }

    /// "Shut it all down": stops lending, takes back every loan, expires every request, pauses
    /// every identity, then seals the vault. Needs no step-up. Unsealing gives nothing back:
    /// lending stays shut until [`Lender::reopen`], and every identity stays paused.
    ///
    /// Every swept token is revoked at once, in parallel, for up to five seconds; then the vault is
    /// sealed. Whatever did not revoke stays queued and drains after the vault is unsealed, before
    /// anything can be lent again.
    ///
    /// # Errors
    ///
    /// A database error. A failure to seal is reported, not raised.
    pub async fn shut_down(&self, by: Actor) -> Result<ShutdownReport, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        sqlx::query(
            "UPDATE lending_state SET shut_down_at = ?, shut_down_by = ?
             WHERE id = 1 AND shut_down_at IS NULL",
        )
        .bind(now)
        .bind(by.to_string())
        .execute(tx.conn())
        .await?;
        let (loans, requests) = sweep_identity(&mut tx, None, by, now).await?;
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM identities WHERE paused_at IS NULL AND id <> ?")
                .bind(DELIVERIES_IDENTITY)
                .fetch_all(tx.conn())
                .await?;
        let mut identities = 0;
        for id in ids {
            if let Ok(i) = IdentityId::parse(&id)
                && pause_identity_in(&mut tx, i, by, SHUTDOWN_PAUSE, now).await?
            {
                identities += 1;
            }
        }
        let report = ShutdownReport {
            loans: u32::try_from(loans.len()).unwrap_or(u32::MAX),
            requests,
            identities,
            revoked: 0,
            sealed: false,
        };
        tx.append_event(
            event("lending.shut_down", by)
                .with("loans", report.loans)
                .with("requests", report.requests)
                .with("identities", report.identities),
        )
        .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        for l in &loans {
            let _ = self.backend().delete_token(*l);
        }
        // Revoke what can be revoked quickly, so a long sealed period leaves no valid token at
        // the vault, then seal whatever happened. The rest stays queued.
        let revoked = self.drain_within(SHUTDOWN_REVOKE_TIMEOUT).await?;
        let sealed = self.backend().seal().await;
        let mut ev = event("vault.seal_requested", by)
            .with("sealed", sealed.is_ok())
            .with("revoked_first", revoked.done)
            .with("left_queued", revoked.left);
        if let Err(e) = &sealed {
            ev = ev.with("why", e.message.as_str());
        }
        self.store().append_event(ev).await?;
        Ok(ShutdownReport {
            sealed: sealed.is_ok(),
            revoked: revoked.done,
            ..report
        })
    }

    /// Lets lending start again after "Shut it all down". Identities stay paused. The server must
    /// have a fresh step-up for this.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn reopen(&self, by: PersonId) -> Result<bool, LendError> {
        let mut tx = self.store().begin_write().await?;
        let changed = self.reopen_in(&mut tx, by).await?;
        tx.commit().await?;
        Ok(changed)
    }

    /// [`Lender::reopen`] inside the caller's transaction, for a step-up's finish. Returns
    /// whether lending was shut down.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn reopen_in(&self, tx: &mut WriteTx, by: PersonId) -> Result<bool, LendError> {
        let done = sqlx::query(
            "UPDATE lending_state SET shut_down_at = NULL, shut_down_by = NULL
             WHERE id = 1 AND shut_down_at IS NOT NULL",
        )
        .execute(tx.conn())
        .await?;
        let changed = done.rows_affected() == 1;
        if changed {
            tx.append_event(event("lending.reopened", Actor::Person(by)))
                .await?;
        }
        Ok(changed)
    }
}

/// Ends every open loan and expires every pending request, of one identity or of all. A value on its way to a service
/// has a loan of its own, held by nobody's identity, which ends with the AI that asked for the delivery.
pub(crate) async fn sweep_identity(
    tx: &mut WriteTx,
    identity: Option<IdentityId>,
    by: Actor,
    now: i64,
) -> Result<(Vec<LoanId>, u32), LendError> {
    let who = identity.map(|i| i.to_string());
    let loans: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM loans WHERE state <> 'ended' AND (?1 IS NULL OR identity_id = ?1 OR request_id IN (
            SELECT q.id FROM requests q JOIN delivery_requests d ON d.id = q.delivery_id WHERE d.identity_id = ?1))",
    )
    .bind(&who)
    .fetch_all(tx.conn())
    .await?;
    let mut ended = Vec::with_capacity(loans.len());
    for id in loans {
        if let Ok(l) = LoanId::parse(&id)
            && end_in(tx, l, LoanEnd::Shutdown, by, now).await?
        {
            ended.push(l);
        }
    }
    let requests: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM requests WHERE state = 'pending' AND (? IS NULL OR identity_id = ?)",
    )
    .bind(&who)
    .bind(&who)
    .fetch_all(tx.conn())
    .await?;
    let mut n = 0;
    for id in requests {
        if let Ok(r) = RequestId::parse(&id) {
            rows::end_request(tx.conn(), r, RequestEnd::Expired, now).await?;
            tx.append_event(event("request.expired", by).subject(r).with("why", "swept"))
                .await?;
            n += 1;
        }
    }
    Ok((ended, n))
}
