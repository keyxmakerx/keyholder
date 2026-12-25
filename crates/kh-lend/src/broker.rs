//! Using a brokered loan: what the broker asks before it sends a request, and what it reports
//! after (decision 0002).
//!
//! The use is recorded before the loan's token is handed over, and a use that cannot be recorded
//! is not made. One use is one vault read, made by the broker with that token. Keyholder itself
//! never reads a value.

use kh_core::broker::{Denied, Host, Target};
use kh_core::desk::{Finish, Grant, Outcome, READ_WITHIN_SECS, Secret};
use kh_core::event::Actor;
use kh_core::id::{IdentityId, LoanId, PersonId, UseId};
use kh_core::model::{LoanEnd, LoanState};
use kh_core::text::{AiText, TextField};
use kh_store::{WriteTx, rows};

use crate::approve::is_own;
use crate::backend::Expose as _;
use crate::error::LendError;
use crate::takeback::end_in;
use crate::views::{self, LoanView};
use crate::{Backend, Lender, event, halted_in, identity_row, ulid};

/// The reason stored on a use the broker makes. The request itself is stored beside it.
const USE_REASON: &str = "a request sent through the broker";
/// How long after a use the broker's vault read is certainly over: the time it is allowed, and
/// the read itself.
const READ_OVER_MS: i64 = (READ_WITHIN_SECS as i64 + 30) * 1000;
/// How long the broker may take to report a request: the longest one it carries, and a margin.
const REPORT_WITHIN_MS: i64 = 65 * 60 * 1000;
const HOUR_MS: i64 = 3_600_000;

/// A request an agent makes of the broker, as it came.
#[derive(Debug, Clone, Copy)]
pub struct BrokerAsk<'a> {
    /// The loan, as written in the URL.
    pub loan: &'a str,
    /// The host, as written in the URL.
    pub host: &'a str,
    /// The method.
    pub method: &'a str,
    /// The path, undecoded.
    pub path: &'a str,
    /// The query, undecoded.
    pub query: Option<&'a str>,
}

impl<B: Backend> Lender<B> {
    /// Checks and records one request, and hands over what the broker needs to make it.
    ///
    /// # Errors
    ///
    /// [`LendError::NoUsableLoan`] for a loan that is not this identity's or does not exist;
    /// [`LendError::NoDestination`] for one the broker cannot use;
    /// [`LendError::RequestNotAllowed`] when the key's destination refuses the request, which is
    /// recorded; [`LendError::LoanPaused`], including when this request passes an hourly limit;
    /// [`LendError::LoanNotUsable`]; [`LendError::IdentityPaused`]; [`LendError::Halted`];
    /// [`LendError::Vault`] if the token could not be read, after the use was recorded.
    pub async fn broker_begin(
        &self,
        identity: IdentityId,
        ask: BrokerAsk<'_>,
    ) -> Result<Grant, LendError> {
        let now = self.now();
        let actor = Actor::Identity(identity);
        let mut tx = self.store().begin_write().await?;
        let who = identity_row(tx.conn(), identity).await?;
        if let Some(p) = who.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        if let Some(h) = halted_in(tx.conn(), self.backend().state(), now).await? {
            return Err(LendError::Halted(h));
        }
        let id = LoanId::parse(ask.loan).map_err(|_| LendError::NoUsableLoan)?;
        let loan = match views::loan(tx.conn(), id).await? {
            Some(l) if l.identity == identity => l,
            _ => return Err(LendError::NoUsableLoan),
        };
        match loan.state {
            LoanState::Active => {}
            LoanState::Paused => {
                return Err(LendError::LoanPaused {
                    reason: loan.paused_reason.unwrap_or_default(),
                });
            }
            LoanState::Issuing | LoanState::Ended => return Err(LendError::LoanNotUsable),
        }
        if loan.uses_left() == 0 || now >= loan.expires_ms {
            return Err(LendError::LoanNotUsable);
        }
        let Some(dest) = rows::loan_destination(tx.conn(), id).await? else {
            return Err(LendError::NoDestination);
        };
        let config = self.config();
        let least = |own: Option<u32>, all: u32| own.map_or(all, |n| n.min(all));
        let max_requests = least(
            who.ceiling.max_requests_per_hour,
            config.broker_requests_per_hour,
        );
        let max_refusals = least(
            who.ceiling.max_refusals_per_hour,
            config.broker_refusals_per_hour,
        );
        let window_from: Option<i64> =
            sqlx::query_scalar("SELECT read_window_from FROM loans WHERE id = ?")
                .bind(id.to_string())
                .fetch_one(tx.conn())
                .await?;
        let since = (now - HOUR_MS).max(window_from.unwrap_or(0));

        let checked = Host::parse(ask.host)
            .map_err(|_| Denied::Host)
            .and_then(|h| {
                // The settings may have changed since the key's destination was set.
                if is_own(&config.own_hosts, &h) {
                    return Err(Denied::Host);
                }
                let t = Target::new(ask.method, ask.path, ask.query)?;
                dest.destination.check(&h, &t)?;
                Ok((h, t))
            });
        let (host, target) = match checked {
            Ok(ok) => ok,
            Err(denied) => {
                // What could not be parsed is not stored: the agent could put anything there.
                let mut ev = event("broker.refused", actor)
                    .subject(id)
                    .with("rule", denied.rule());
                if let Ok(h) = Host::parse(ask.host) {
                    ev = ev.with("host", h.to_string());
                }
                if let Ok(t) = Target::new(ask.method, ask.path, None) {
                    ev = ev
                        .with("action", t.action().as_str())
                        .with("path", t.path());
                }
                tx.append_event(ev).await?;
                sqlx::query("INSERT INTO broker_refusals (loan_id, rule, at) VALUES (?, ?, ?)")
                    .bind(id.to_string())
                    .bind(denied.rule())
                    .bind(now)
                    .execute(tx.conn())
                    .await?;
                let refused: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM broker_refusals WHERE loan_id = ? AND at > ?",
                )
                .bind(id.to_string())
                .bind(since)
                .fetch_one(tx.conn())
                .await?;
                if refused >= i64::from(max_refusals) {
                    let why = format!(
                        "{refused} refused requests in an hour; a person must let it go on"
                    );
                    pause_loan_in(&mut tx, id, &why, "refusal_limit", max_refusals).await?;
                }
                tx.commit().await?;
                return Err(LendError::RequestNotAllowed(denied));
            }
        };

        let recent: i64 =
            sqlx::query_scalar("SELECT count(*) FROM uses WHERE loan_id = ? AND at > ?")
                .bind(id.to_string())
                .bind(since)
                .fetch_one(tx.conn())
                .await?;
        if recent >= i64::from(max_requests) {
            let why = format!("{max_requests} requests in an hour; a person must let it go on");
            pause_loan_in(&mut tx, id, &why, "request_limit", max_requests).await?;
            tx.commit().await?;
            return Err(LendError::LoanPaused { reason: why });
        }

        // The uses trigger refuses it unless the loan is active, unexpired and has a use left, and
        // counts it on the loan.
        let use_id = UseId::from_ulid(ulid(now));
        let n = loan.uses_made + 1;
        let reason = AiText::new(TextField::Reason, USE_REASON)?;
        rows::record_use(tx.conn(), use_id, id, n, &reason, None, now).await?;
        sqlx::query(
            "INSERT INTO broker_requests (use_id, action, method, host, path, has_query, at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(use_id.to_string())
        .bind(target.action().as_str())
        .bind(ask.method)
        .bind(host.to_string())
        .bind(target.path())
        .bind(target.query().is_some())
        .bind(now)
        .execute(tx.conn())
        .await?;
        tx.append_event(
            event("broker.request", actor)
                .subject(use_id)
                .with("loan", id.to_string())
                .with("key", loan.key.id.to_string())
                .with("n", n)
                .with("action", target.action().as_str())
                .with("host", host.to_string())
                .with("path", target.path())
                .with("destination", dest.version),
        )
        .await?;
        let accessor: Option<String> =
            sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
                .bind(id.to_string())
                .fetch_one(tx.conn())
                .await?;
        tx.commit().await?;

        let token = accessor
            .ok_or(LendError::LoanNotUsable)
            .and_then(|a| self.backend().load_token(id, &a).map_err(LendError::Vault));
        let token = match token {
            Ok(t) => t,
            Err(e) => {
                self.broker_finish(Finish {
                    use_id,
                    outcome: Outcome::VaultFailed,
                    status: None,
                    sent: 0,
                    received: 0,
                })
                .await?;
                return Err(e);
            }
        };
        Ok(Grant {
            use_id,
            key: loan.key.id,
            kind: loan.kind,
            loan_token: Secret::new(token.expose().to_owned()),
            destination: dest.destination,
        })
    }

    /// Records how a request ended. A second report of the same request changes nothing.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for a use the broker was never given.
    pub async fn broker_finish(&self, f: Finish) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM broker_requests WHERE use_id = ?)")
                .bind(f.use_id.to_string())
                .fetch_one(tx.conn())
                .await?;
        if !known {
            return Err(LendError::NotFound);
        }
        let size = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        record_result(
            &mut tx,
            f.use_id,
            f.outcome.as_str(),
            f.status.filter(|s| (100..1000).contains(s)),
            size(f.sent),
            size(f.received),
            self.now(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Whether a running request may go on: its loan stands, or ended only because this was among
    /// its last uses, and its identity is not paused.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn broker_alive(&self, use_id: UseId) -> Result<bool, LendError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM broker_requests b
                JOIN uses u ON u.id = b.use_id
                JOIN loans l ON l.id = u.loan_id
                JOIN broker_open o ON o.use_id = b.use_id
                JOIN identities i ON i.id = l.identity_id
                WHERE b.use_id = ? AND i.paused_at IS NULL AND l.expires_at > ?
                  AND (l.state = 'active' OR l.end_reason = 'spent')
                  AND NOT EXISTS (SELECT 1 FROM lending_state s WHERE s.shut_down_at IS NOT NULL))",
        )
        .bind(use_id.to_string())
        .bind(self.now())
        .fetch_one(self.store().pool())
        .await?)
    }

    /// Ends loans whose last use is made, once the broker's vault read is certainly over, and
    /// marks requests nobody reported on. Part of [`Lender::sweep`].
    ///
    /// A loan is not ended at its last use, because that revokes the token the broker is about to
    /// read with.
    pub(crate) async fn sweep_broker(&self) -> Result<(), LendError> {
        let now = self.now();
        let spent: Vec<String> = sqlx::query_scalar(
            "SELECT l.id FROM loans l
             WHERE l.state = 'active' AND l.uses_made = l.max_uses
               AND NOT EXISTS (
                    SELECT 1 FROM broker_open o JOIN uses u ON u.id = o.use_id
                    WHERE u.loan_id = l.id AND o.at > ?1)
               -- The broker doesn't report on a delivery, so only the time says that its read is over.
               AND NOT EXISTS (
                    SELECT 1 FROM requests r JOIN uses u ON u.loan_id = l.id
                    WHERE r.id = l.request_id AND r.delivery_id IS NOT NULL AND u.at > ?1)",
        )
        .bind(now - READ_OVER_MS)
        .fetch_all(self.store().pool())
        .await?;
        let silent: Vec<String> =
            sqlx::query_scalar("SELECT use_id FROM broker_open WHERE at <= ?")
                .bind(now - REPORT_WITHIN_MS)
                .fetch_all(self.store().pool())
                .await?;
        if spent.is_empty() && silent.is_empty() {
            return Ok(());
        }
        let spent: Vec<LoanId> = spent.iter().filter_map(|l| LoanId::parse(l).ok()).collect();
        let mut tx = self.store().begin_write().await?;
        for l in &spent {
            // The vault revokes a token at its last use. The revocation is queued anyway, since a
            // read that failed may not have reached it.
            end_in(&mut tx, *l, LoanEnd::Spent, Actor::System, now).await?;
        }
        for u in silent.iter().filter_map(|u| UseId::parse(u).ok()) {
            record_result(&mut tx, u, "unknown", None, 0, 0, now).await?;
        }
        tx.commit().await?;
        for l in &spent {
            let _ = self.backend().delete_token(*l);
        }
        if !spent.is_empty() {
            self.inner.decided.notify_waiters();
        }
        Ok(())
    }

    /// A person lets a paused loan go on, with a fresh hour for its limits.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::LoanNotUsable`] if it is not paused.
    pub async fn resume_loan(&self, loan: LoanId, by: PersonId) -> Result<LoanView, LendError> {
        let mut tx = self.store().begin_write().await?;
        self.resume_loan_in(&mut tx, loan, by).await?;
        tx.commit().await?;
        let mut conn = self.store().pool().acquire().await?;
        views::loan(&mut conn, loan)
            .await?
            .ok_or(LendError::NotFound)
    }

    /// [`Lender::resume_loan`] inside the caller's transaction, for a step-up's finish.
    ///
    /// # Errors
    ///
    /// As [`Lender::resume_loan`].
    pub async fn resume_loan_in(
        &self,
        tx: &mut WriteTx,
        loan: LoanId,
        by: PersonId,
    ) -> Result<(), LendError> {
        let now = self.now();
        let done = sqlx::query(
            "UPDATE loans SET state = 'active', paused_reason = NULL, read_window_from = ?
             WHERE id = ? AND state = 'paused'",
        )
        .bind(now)
        .bind(loan.to_string())
        .execute(tx.conn())
        .await?;
        if done.rows_affected() != 1 {
            return match views::loan(tx.conn(), loan).await? {
                None => Err(LendError::NotFound),
                Some(_) => Err(LendError::LoanNotUsable),
            };
        }
        tx.append_event(event("loan.resumed", Actor::Person(by)).subject(loan))
            .await?;
        Ok(())
    }
}

/// Writes a request's result and its event, unless it has one.
async fn record_result(
    tx: &mut WriteTx,
    use_id: UseId,
    outcome: &str,
    status: Option<u16>,
    sent: i64,
    received: i64,
    now: i64,
) -> Result<(), LendError> {
    let done = sqlx::query(
        "INSERT INTO broker_results (use_id, outcome, status, sent, received, at)
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (use_id) DO NOTHING",
    )
    .bind(use_id.to_string())
    .bind(outcome)
    .bind(status)
    .bind(sent)
    .bind(received)
    .bind(now)
    .execute(tx.conn())
    .await?;
    if done.rows_affected() == 1 {
        let mut ev = event("broker.result", Actor::System)
            .subject(use_id)
            .with("outcome", outcome)
            .with("sent", sent)
            .with("received", received);
        if let Some(s) = status {
            ev = ev.with("status", s);
        }
        tx.append_event(ev).await?;
    }
    Ok(())
}

async fn pause_loan_in(
    tx: &mut WriteTx,
    loan: LoanId,
    reason: &str,
    why: &'static str,
    limit: u32,
) -> Result<(), LendError> {
    sqlx::query(
        "UPDATE loans SET state = 'paused', paused_reason = ? WHERE id = ? AND state = 'active'",
    )
    .bind(reason)
    .bind(loan.to_string())
    .execute(tx.conn())
    .await?;
    tx.append_event(
        event("loan.paused", Actor::System)
            .subject(loan)
            .with("why", why)
            .with("limit", limit),
    )
    .await?;
    Ok(())
}
