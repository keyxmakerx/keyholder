//! After an older copy of the database was put back: what it still lends was perhaps taken back since, so all of it ends.

use kh_core::event::Actor;
use kh_core::id::{IdentityId, LoanId};
use kh_store::WriteTx;

use crate::error::LendError;
use crate::takeback::sweep_identity;
use crate::{event, pause_identity_in, root};

/// The reason written on every identity that is paused.
pub const RESTORED_PAUSE: &str = "An older copy of the database was put back";

/// What ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ended {
    /// Loans taken back. Their token files are the caller's to delete.
    pub loans: Vec<LoanId>,
    /// Requests that were waiting.
    pub requests: u32,
    /// Agent tokens revoked.
    pub tokens: u32,
    /// Identities paused. One that was paused already stays as it is.
    pub identities: u32,
}

/// Ends every loan, request, folder and agent token and pauses every identity, in `tx`. The revocations are queued.
///
/// # Errors
///
/// A database error.
pub async fn end_everything_in(tx: &mut WriteTx, by: Actor, now: i64) -> Result<Ended, LendError> {
    let (loans, requests) = sweep_identity(tx, None, by, now).await?;
    let roots = root::end_root_requests(tx, None, by, RESTORED_PAUSE, now).await?;
    let tokens: Vec<(String, String)> = sqlx::query_as(
        "UPDATE identity_tokens SET ended_at = ?, end_reason = 'revoked'
         WHERE ended_at IS NULL RETURNING id, identity_id",
    )
    .bind(now)
    .fetch_all(tx.conn())
    .await?;
    for (token, identity) in &tokens {
        tx.append_event(
            event("token.revoked", by)
                .subject(identity)
                .with("token", token.as_str()),
        )
        .await?;
    }
    // The holder of deliveries never has a token, and its loans ended above.
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM identities WHERE paused_at IS NULL AND id <> ?")
            .bind(kh_store::DELIVERIES_IDENTITY)
            .fetch_all(tx.conn())
            .await?;
    let mut identities = 0;
    for id in &ids {
        if let Ok(i) = IdentityId::parse(id)
            && pause_identity_in(tx, i, by, RESTORED_PAUSE, now).await?
        {
            identities += 1;
        }
    }
    Ok(Ended {
        loans,
        requests: requests + roots,
        tokens: u32::try_from(tokens.len()).unwrap_or(u32::MAX),
        identities,
    })
}
