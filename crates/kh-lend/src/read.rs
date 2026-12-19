//! Using: one read of a loaned key. Spec 4.4 and 6.1.
//!
//! The use is recorded before the vault is asked, and a use that cannot be recorded is not made.
//! One call is exactly one vault request with the loan token, which spends exactly one of its
//! uses whatever the answer. The command line is stored beside the use once, after the read, with
//! this read's value and its encodings removed as well as the known secret patterns. Nothing is
//! written before the read, because the line may hold the value itself.

use kh_core::event::Actor;
use kh_core::id::{IdentityId, KeyId, LoanId, UseId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, LoanState};
use kh_core::text::{AiText, TextField};
use kh_store::rows;
use zeroize::Zeroizing;

use crate::backend::Expose;
use crate::error::LendError;
use crate::redact::{self, Command};
use crate::requests::CANARY_PAUSE;
use crate::views::{self, LoanView, ReadOutput};
use crate::{Backend, Lender, event, find_key, halted_in, identity_row, pause_identity_in, ulid};

/// `POST /api/v1/read`.
#[derive(Debug, Clone)]
pub struct ReadInput {
    /// The key, by id or name.
    pub key: String,
    /// The loan, if the client names one.
    pub loan: Option<LoanId>,
    /// Why this use is needed.
    pub reason: String,
    /// The command the value is for.
    pub argv: Option<Vec<String>>,
    /// The client binary's SHA-256, lower-case hex.
    pub client_sha256: Option<String>,
}

impl<B: Backend> Lender<B> {
    /// One use: records it, reads the key with the loan's token, and returns the value.
    ///
    /// # Errors
    ///
    /// [`LendError::NoUsableLoan`] for a key with no usable loan, a missing key or a canary (which
    /// also trips); [`LendError::LoanPaused`], including when this read passes the hourly limit;
    /// [`LendError::LoanNotUsable`]; [`LendError::IdentityPaused`]; [`LendError::Halted`];
    /// [`LendError::Vault`] after the use was recorded.
    pub async fn read(
        &self,
        identity: IdentityId,
        input: ReadInput,
    ) -> Result<ReadOutput, LendError> {
        let key_ref = AiText::new(TextField::KeyRef, &input.key)?;
        let reason = AiText::new(TextField::Reason, &input.reason)?;
        let command = input.argv.as_deref().map(Command::new).transpose()?;
        let client = match input.client_sha256.as_deref() {
            None => None,
            Some(h)
                if h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                Some(h.to_owned())
            }
            Some(_) => {
                return Err(LendError::BadInput(
                    "client_sha256 is 64 lower-case hex digits",
                ));
            }
        };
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
        if let Some(h) = halted_in(tx.conn(), self.backend().state()).await? {
            return Err(LendError::Halted(h));
        }
        let Some(key) = find_key(tx.conn(), key_ref.as_str()).await? else {
            return Err(LendError::NoUsableLoan);
        };
        if key.facts.canary {
            tx.append_event(
                event("canary.tripped", actor)
                    .subject(identity)
                    .with("key", key.facts.id.to_string())
                    .with("on", "read"),
            )
            .await?;
            pause_identity_in(&mut tx, identity, Actor::System, CANARY_PAUSE, now).await?;
            tx.commit().await?;
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me.take_everything(identity, Actor::System).await;
            });
            return Err(LendError::NoUsableLoan);
        }
        let loan = pick_loan(tx.conn(), identity, key.facts.id, input.loan, now).await?;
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

        // The hourly read limit, counted from the last time a person let the loan go on.
        let limit = self.config().read_limit_per_hour;
        let window_from: Option<i64> =
            sqlx::query_scalar("SELECT read_window_from FROM loans WHERE id = ?")
                .bind(loan.id.to_string())
                .fetch_one(tx.conn())
                .await?;
        let since = (now - 3_600_000).max(window_from.unwrap_or(0));
        let recent: i64 =
            sqlx::query_scalar("SELECT count(*) FROM uses WHERE loan_id = ? AND at > ?")
                .bind(loan.id.to_string())
                .bind(since)
                .fetch_one(tx.conn())
                .await?;
        if recent >= i64::from(limit) {
            let why = format!("{limit} reads in an hour; a person must let it go on");
            sqlx::query(
                "UPDATE loans SET state = 'paused', paused_reason = ? WHERE id = ? AND state = 'active'",
            )
            .bind(&why)
            .bind(loan.id.to_string())
            .execute(tx.conn())
            .await?;
            tx.append_event(
                event("loan.paused", Actor::System)
                    .subject(loan.id)
                    .with("why", "read_limit")
                    .with("limit", limit),
            )
            .await?;
            tx.commit().await?;
            return Err(LendError::LoanPaused { reason: why });
        }

        // Record the use first. The uses trigger refuses it unless the loan is active, unexpired
        // and has a use left, and counts it on the loan.
        let use_id = UseId::from_ulid(ulid(now));
        let n = loan.uses_made + 1;
        rows::record_use(tx.conn(), use_id, loan.id, n, &reason, None, now).await?;
        if loan.tier == ExposureTier::Exposed {
            sqlx::query(
                "UPDATE keys SET used_since_rotation = 1 WHERE id = ? AND used_since_rotation = 0",
            )
            .bind(key.facts.id.to_string())
            .execute(tx.conn())
            .await?;
        }
        let mut ev = event("use.recorded", actor)
            .subject(use_id)
            .with("loan", loan.id.to_string())
            .with("key", key.facts.id.to_string())
            .with("n", n)
            .with("reason", reason.as_str());
        if let Some(c) = &command {
            ev = ev.with("command_sha256", hex(&c.sha256()));
        }
        if let Some(h) = &client {
            ev = ev.with("client_sha256", h.as_str());
        }
        tx.append_event(ev).await?;
        tx.commit().await?;

        // Now the one vault request.
        let result = match self
            .backend()
            .load_token(loan.id, &token_accessor(self, loan.id).await?)
        {
            Ok(token) => self.backend().read(&token, key.facts.id, use_id).await,
            Err(e) => Err(e),
        };
        let last = n >= loan.terms.uses;
        if last {
            // The vault revokes a token at its last use; the revocation is queued anyway, since a
            // failed request may not have reached it.
            self.end_loan(loan.id, LoanEnd::Spent, Actor::System)
                .await?;
        }
        let value = match result {
            Ok(v) => v,
            Err(e) => {
                if let Some(c) = &command {
                    self.store_command(use_id, c, &redact::redact_patterns(c), "patterns")
                        .await;
                }
                let mut tx = self.store().begin_write().await?;
                tx.append_event(
                    event("use.failed", Actor::System)
                        .subject(use_id)
                        .with("loan", loan.id.to_string())
                        .with("why", e.message.as_str()),
                )
                .await?;
                tx.commit().await?;
                return Err(LendError::Vault(e));
            }
        };

        let fields = fields(key.facts.kind, value.expose());
        if let Some(c) = &command {
            let values: Vec<&str> = std::iter::once(value.expose())
                .chain(fields.iter().map(|(_, v)| v.as_str()))
                .collect();
            let full = redact::redact_full(c, &values);
            self.store_command(use_id, c, &full, "full").await;
        }
        drop(value);
        let mut conn = self.store().pool().acquire().await?;
        let loan = views::loan(&mut conn, loan.id)
            .await?
            .ok_or(LendError::NotFound)?;
        Ok(ReadOutput {
            fields,
            kind: key.facts.kind,
            loan,
            use_id,
            n,
        })
    }

    /// Stores a use's redacted command line, once. A failure leaves the use standing without one,
    /// and says so in an event.
    async fn store_command(&self, use_id: UseId, c: &Command, line: &str, redaction: &str) {
        let stored = sqlx::query(
            "INSERT INTO use_commands (use_id, command_line, command_sha256, redaction)
             VALUES (?, ?, ?, ?)",
        )
        .bind(use_id.to_string())
        .bind(line)
        .bind(&c.sha256()[..])
        .bind(redaction)
        .execute(self.store().pool())
        .await;
        if stored.is_err() {
            let _ = self
                .store()
                .append_event(event("use.command_unstored", Actor::System).subject(use_id))
                .await;
        }
    }

    /// A person lets a paused loan go on, with a fresh hour for its read limit.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::LoanNotUsable`] if it is not paused.
    pub async fn resume_loan(
        &self,
        loan: LoanId,
        by: kh_core::id::PersonId,
    ) -> Result<LoanView, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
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
        tx.commit().await?;
        let mut conn = self.store().pool().acquire().await?;
        views::loan(&mut conn, loan)
            .await?
            .ok_or(LendError::NotFound)
    }
}

async fn token_accessor<B: Backend>(lender: &Lender<B>, loan: LoanId) -> Result<String, LendError> {
    let a: Option<String> = sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
        .bind(loan.to_string())
        .fetch_optional(lender.store().pool())
        .await?
        .flatten();
    a.ok_or(LendError::LoanNotUsable)
}

/// The loan a read uses: the named one, or the identity's active loan for the key that expires
/// first. A paused loan is reported as paused only if no active one exists.
async fn pick_loan(
    conn: &mut sqlx::sqlite::SqliteConnection,
    identity: IdentityId,
    key: KeyId,
    named: Option<LoanId>,
    now: i64,
) -> Result<LoanView, LendError> {
    if let Some(id) = named {
        return match views::loan(conn, id).await? {
            Some(l) if l.identity == identity && l.key.id == key => Ok(l),
            _ => Err(LendError::NoUsableLoan),
        };
    }
    let sql = format!(
        "SELECT {} FROM loans l JOIN keys k ON k.id = l.key_id
         WHERE l.identity_id = ? AND l.key_id = ? AND l.state IN ('active', 'paused')
           AND l.expires_at > ? AND l.uses_made < l.max_uses
         ORDER BY (l.state = 'active') DESC, l.expires_at ASC LIMIT 1",
        views::LOAN_COLUMNS
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(identity.to_string())
        .bind(key.to_string())
        .bind(now)
        .fetch_optional(conn)
        .await?;
    match row {
        Some(r) => views::loan_from_row(&r),
        None => Err(LendError::NoUsableLoan),
    }
}

/// A value split into the fields the client gets. A login is stored as a JSON object with
/// `username` and `password`; anything else is one `value`.
fn fields(kind: KeyKind, raw: &str) -> Vec<(&'static str, Zeroizing<String>)> {
    if kind == KeyKind::Login
        && let Ok(serde_json::Value::Object(mut m)) = serde_json::from_str::<serde_json::Value>(raw)
    {
        let take = |m: &mut serde_json::Map<String, serde_json::Value>, k: &str| match m.remove(k) {
            Some(serde_json::Value::String(s)) => Some(Zeroizing::new(s)),
            _ => None,
        };
        if let (Some(u), Some(p)) = (take(&mut m, "username"), take(&mut m, "password")) {
            return vec![("username", u), ("password", p)];
        }
    }
    vec![("value", Zeroizing::new(raw.to_owned()))]
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_fields() {
        let f = fields(
            KeyKind::Login,
            r#"{"username":"bot","password":"pw-123456"}"#,
        );
        assert_eq!(f[0].0, "username");
        assert_eq!(f[1].1.as_str(), "pw-123456");
        let f = fields(KeyKind::Login, "not json");
        assert_eq!(f[0].0, "value");
        let f = fields(KeyKind::ApiKey, r#"{"username":"a","password":"b"}"#);
        assert_eq!(f.len(), 1);
    }
}
