//! `keyholder reset-owner`: the last way back in, when every passkey and the recovery sheet are lost.
//!
//! It runs from the host shell only, so whoever runs it already controls the container. It is loud and
//! destructive on purpose: every loan is taken back, every identity is paused, every person, passkey,
//! session and recovery code is removed, and the wizard starts again from a fresh setup code. Alert
//! channels are kept, so the reset itself is announced on them.

use kh_core::{LoanEnd, LoanId, RequestId};
use kh_store::rows::{self, RequestEnd};
use serde_json::json;

use crate::db::settings;
use crate::events::{Actor, Store, ev};

/// The reason written on every identity the reset pauses.
pub const PAUSE_REASON: &str = "Paused by keyholder reset-owner";

/// What a reset did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// What "Shut it all down" did first, when a vault is configured.
    pub shutdown: Option<kh_lend::ShutdownReport>,
    /// Loans ended.
    pub loans_ended: usize,
    /// Pending requests expired.
    pub requests_expired: usize,
    /// Identities paused (already paused ones are left as they were).
    pub identities_paused: u64,
    /// People removed.
    pub people_removed: u64,
    /// Passkeys deleted.
    pub passkeys_removed: u64,
}

/// Runs "Shut it all down" first when a vault is configured: every loan is taken back and its
/// token revoked (or queued), every identity paused, every pending request swept, and the vault
/// sealed. Then removes the people in one write transaction and records a
/// `recovery.owner_reset` event. Lending stays shut down until the new owner reopens it.
///
/// Without a vault, loans end in the database only: there are no tokens to revoke.
///
/// # Errors
///
/// Fails if any step fails; the database part changes nothing then.
pub async fn reset_owner(
    store: &Store,
    lending: Option<&dyn crate::lending::Lending>,
) -> anyhow::Result<Summary> {
    let shutdown = match lending {
        Some(l) => Some(l.shut_down(Actor::Recovery).await?),
        None => None,
    };
    let ms = kh_store::now_ms();
    let mut tx = store.begin_write().await?;

    let loans: Vec<String> = sqlx::query_scalar("SELECT id FROM loans WHERE state <> 'ended'")
        .fetch_all(&mut *tx.conn())
        .await?;
    for id in &loans {
        rows::end_loan(
            tx.conn(),
            LoanId::parse(id)?,
            LoanEnd::Shutdown,
            Actor::Recovery,
            ms,
        )
        .await?;
    }
    let requests: Vec<String> =
        sqlx::query_scalar("SELECT id FROM requests WHERE state = 'pending'")
            .fetch_all(&mut *tx.conn())
            .await?;
    for id in &requests {
        rows::end_request(tx.conn(), RequestId::parse(id)?, RequestEnd::Expired, ms).await?;
    }
    kh_lend::root::end_root_requests(&mut tx, None, Actor::Recovery, "the owner was reset", ms)
        .await?;
    let identities_paused = sqlx::query(
        "UPDATE identities SET paused_at = ?, paused_reason = ? WHERE paused_at IS NULL AND id <> ?",
    )
    .bind(ms)
    .bind(PAUSE_REASON)
    .bind(kh_store::DELIVERIES_IDENTITY)
    .execute(&mut *tx.conn())
    .await?
    .rows_affected();

    let now = crate::util::rfc3339(crate::util::now());
    for sql in [
        "DELETE FROM sessions",
        "DELETE FROM ceremonies",
        "DELETE FROM recovery_codes WHERE used_at IS NULL",
    ] {
        sqlx::query(sql).execute(&mut *tx.conn()).await?;
    }
    for sql in [
        "UPDATE recovery_links SET used_at = ? WHERE used_at IS NULL",
        "UPDATE setup_codes SET revoked_at = ? WHERE used_at IS NULL AND revoked_at IS NULL",
    ] {
        sqlx::query(sql).bind(&now).execute(&mut *tx.conn()).await?;
    }
    let passkeys_removed = sqlx::query("DELETE FROM passkeys")
        .execute(&mut *tx.conn())
        .await?
        .rows_affected();
    let people_removed = sqlx::query("UPDATE persons SET removed_at = ? WHERE removed_at IS NULL")
        .bind(&now)
        .execute(&mut *tx.conn())
        .await?
        .rows_affected();
    settings::set(tx.conn(), settings::SETUP_COMPLETE, "false").await?;

    let shut = shutdown.unwrap_or_default();
    let summary = Summary {
        shutdown,
        loans_ended: loans.len() + shut.loans as usize,
        requests_expired: requests.len() + shut.requests as usize,
        identities_paused: identities_paused + u64::from(shut.identities),
        people_removed,
        passkeys_removed,
    };
    tx.append_event(ev(
        "recovery.owner_reset",
        Actor::Recovery,
        None,
        json!({
            "loans_ended": summary.loans_ended,
            "requests_expired": summary.requests_expired,
            "identities_paused": summary.identities_paused,
            "people_removed": summary.people_removed,
            "passkeys_removed": summary.passkeys_removed,
            "shut_down": summary.shutdown.is_some(),
            "vault_tokens_revoked": shut.revoked,
            "vault_sealed": shut.sealed,
        }),
    ))
    .await?;
    tx.commit().await?;
    Ok(summary)
}
