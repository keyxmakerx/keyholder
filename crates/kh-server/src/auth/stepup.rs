//! Step-up: a fresh passkey tap whose signature covers the exact terms being approved.
//!
//! The challenge is `SHA-256("keyholder.step_up.v1" 0x00 terms_hash nonce)`, where `terms_hash` is
//! `SHA-256("keyholder.terms.v1" 0x00 terms_text)` and `terms_text` is a canonical JSON array built by the
//! server from its own records, never from what the browser sends. At finish, the server rebuilds the terms
//! from its records again and refuses if the hash differs, so terms that changed between the tap and the
//! check (a lowered limit, an edited request, a swapped subject) are never approved.
//!
//! The browser's signed assertion is kept in `step_up_proofs`, and the event chain holds its SHA-256. Anyone
//! with the database can later check that a passkey really signed those terms; see [`verify_proof`]. The terms,
//! the challenge and the check live in `kh-proof`, so that `kh-hostd` verifies with the same code.

use std::future::Future;
use std::pin::Pin;

use sqlx::SqliteConnection;

use crate::events::{PersonId, WriteTx};
use crate::web::error::AppResult;

pub use kh_proof::terms::{Terms, challenge, terms_hash};
pub use kh_proof::{ProofError, signed_challenge, verify_proof};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a step-up is about, as the server stored it when the step-up started.
#[derive(Debug, Clone)]
pub struct StepUpCtx {
    /// The signed-in person approving.
    pub person: PersonId,
    /// The id the action is about, if any (a passkey, a request).
    pub subject: Option<String>,
    /// The approver's own choices, already checked by [`StepUpAction::prepare`] (a nickname, lowered terms).
    pub input: serde_json::Value,
    /// The session the step-up belongs to.
    pub session_hash: [u8; 32],
    /// The lending core, for actions about requests and loans. `None` when no vault is configured.
    pub lending: Option<std::sync::Arc<dyn crate::lending::Lending>>,
    /// The vault client, for unsealing. `None` when no vault is configured.
    pub vault: Option<std::sync::Arc<kh_vault::VaultClient>>,
    /// The database, for actions that record an event after the proof commits.
    pub store: Option<crate::events::Store>,
    /// The whole app, for actions that send alerts.
    pub app: crate::web::AppState,
}

/// One kind of action that needs a fresh passkey tap. Taking access away never does.
///
/// To add one, implement this in its own module and list it in [`super::actions::ALL`]. `fields` is called at
/// start and again inside the finish transaction, on the same connection that `apply` then uses, so nothing
/// can change between the check and the change.
pub trait StepUpAction: Send + Sync + 'static {
    /// A lowercase dotted name, such as `passkey.remove`. It is the first field of the signed terms.
    fn name(&self) -> &'static str;

    /// Checks and normalises what the browser sent, before anything is stored.
    fn prepare(
        &self,
        subject: Option<String>,
        input: serde_json::Value,
    ) -> AppResult<(Option<String>, serde_json::Value)>;

    /// The action's fields, built from the server's own records, in a fixed order. The person approving is
    /// added in front of them.
    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>>;

    /// Does what was approved, in the transaction that holds its proof. Returns JSON for the browser.
    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<serde_json::Value>>;

    /// Whether a machine's root helper checks this signature itself (decision 0003). Such an action is for owners only,
    /// always needs the passkey's PIN or fingerprint, even after `keyholder no-pin`, and leaves the person's name out
    /// of the terms, since the helper builds the same terms and knows only the id.
    fn for_root(&self) -> bool {
        false
    }

    /// Whether the finish must carry a secret value for [`StepUpAction::after_commit`]: a new key's
    /// value, which is never part of the stored input, the terms or any event. A finish with a
    /// value when none is wanted, or without one when it is, is refused before anything changes.
    fn takes_value(&self, _ctx: &StepUpCtx) -> bool {
        false
    }

    /// Runs after the finish transaction has committed, with what `apply` returned and the value
    /// from the finish body, if [`StepUpAction::takes_value`]. Returns the JSON for the browser.
    fn after_commit<'a>(
        &'a self,
        _ctx: &'a StepUpCtx,
        reply: serde_json::Value,
        value: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<serde_json::Value>> {
        drop(value);
        Box::pin(async move { Ok(reply) })
    }
}

/// Builds the full terms: the action, the person approving, then the action's own fields.
pub async fn build_terms(
    action: &dyn StepUpAction,
    conn: &mut SqliteConnection,
    ctx: &StepUpCtx,
) -> AppResult<Terms> {
    let me = super::people::get(&mut *conn, &ctx.person)
        .await?
        .ok_or(crate::web::error::AppError::NotFound)?;
    let mut t = Terms::new(action.name()).with("person", me.id.to_string());
    if action.for_root() {
        if me.role != "owner" {
            return Err(crate::web::error::AppError::forbidden(
                "Only an owner can do this.",
            ));
        }
    } else {
        t = t.with("person_name", me.display_name);
    }
    t.fields.extend(action.fields(conn, ctx).await?);
    Ok(t)
}
