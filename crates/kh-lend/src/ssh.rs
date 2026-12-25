//! The public SSH key that each AI makes for itself. Decision 0006.
//!
//! Setting one gives no access, so it needs no passkey: a key counts on a machine only once the owner has put it in that
//! machine's rules and accepted them there.

use kh_core::event::Actor;
use kh_core::id::IdentityId;
use kh_core::root::ssh::SshKey;
use kh_store::StoreError;
use sqlx::sqlite::SqliteConnection;

use crate::backend::Backend;
use crate::{LendError, Lender, event, identity_row};

/// How many new keys an identity may send in a day.
pub const KEYS_PER_DAY: i64 = 10;
const DAY_MS: i64 = 86_400_000;

/// An identity's current key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityKey {
    /// The key.
    pub key: SshKey,
    /// Since when, in Unix milliseconds.
    pub set_ms: i64,
}

/// The identity's current key, if it has sent one.
///
/// # Errors
///
/// A database error.
pub async fn current_key(
    conn: &mut SqliteConnection,
    identity: IdentityId,
) -> Result<Option<IdentityKey>, LendError> {
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT public_key, set_at FROM identity_ssh_keys WHERE identity_id = ? AND ended_at IS NULL",
    )
    .bind(identity.to_string())
    .fetch_optional(conn)
    .await?;
    row.map(|(key, set_ms)| {
        let key = SshKey::parse(&key).ok_or(StoreError::Corrupt("ssh key"))?;
        Ok(IdentityKey { key, set_ms })
    })
    .transpose()
}

impl<B: Backend> Lender<B> {
    /// Sets the identity's key, in place of the one before. The same key again changes nothing.
    ///
    /// # Errors
    ///
    /// The identity is paused, it sent too many keys today, or the database failed.
    pub async fn set_ssh_key(
        &self,
        identity: IdentityId,
        key: SshKey,
    ) -> Result<IdentityKey, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        if let Some(p) = identity_row(tx.conn(), identity).await?.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        let old = current_key(tx.conn(), identity).await?;
        if let Some(old) = old.filter(|o| o.key == key) {
            return Ok(old);
        }
        let today: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM identity_ssh_keys WHERE identity_id = ? AND set_at > ?",
        )
        .bind(identity.to_string())
        .bind(now - DAY_MS)
        .fetch_one(tx.conn())
        .await?;
        if today >= KEYS_PER_DAY {
            return Err(LendError::TooManyKeys);
        }
        sqlx::query(
            "UPDATE identity_ssh_keys SET ended_at = max(set_at, ?) WHERE identity_id = ? AND ended_at IS NULL",
        )
        .bind(now)
        .bind(identity.to_string())
        .execute(tx.conn())
        .await?;
        sqlx::query(
            "INSERT INTO identity_ssh_keys (identity_id, public_key, set_at) VALUES (?, ?, ?)",
        )
        .bind(identity.to_string())
        .bind(key.to_string())
        .bind(now)
        .execute(tx.conn())
        .await?;
        tx.append_event(
            event("ssh.key_set", Actor::Identity(identity))
                .subject(identity)
                .with("fingerprint", key.fingerprint())
                .with("replaces", old.map(|o| o.key.fingerprint())),
        )
        .await?;
        tx.commit().await?;
        Ok(IdentityKey { key, set_ms: now })
    }
}
