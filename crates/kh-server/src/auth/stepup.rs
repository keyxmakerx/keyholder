//! Step-up: a fresh passkey tap whose signature covers the exact terms being approved.
//!
//! The challenge is `SHA-256("keyholder.step_up.v1" 0x00 terms_hash nonce)`, where `terms_hash` is
//! `SHA-256("keyholder.terms.v1" 0x00 terms_text)` and `terms_text` is a canonical JSON array built by the
//! server from its own records, never from what the browser sends. At finish, the server rebuilds the terms
//! from its records again and refuses if the hash differs, so terms that changed between the tap and the
//! check (a lowered limit, an edited request, a swapped subject) are never approved.
//!
//! The browser's signed assertion is kept in `step_up_proofs`, and the event chain holds its SHA-256. Anyone
//! with the database can later check that a passkey really signed those terms; see [`verify_proof`].

use std::future::Future;
use std::pin::Pin;

use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;
use webauthn_rs_core::proto::{Credential, PublicKeyCredential};

use super::passkey::{PasskeyError, Passkeys};
use crate::events::{PersonId, WriteTx};
use crate::util::b64url;
use crate::web::error::AppResult;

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

/// The exact terms of one step-up, in a fixed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub action: &'static str,
    pub fields: Vec<(&'static str, String)>,
}

impl Terms {
    pub fn new(action: &'static str) -> Self {
        Self {
            action,
            fields: Vec::new(),
        }
    }

    pub fn with(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.fields.push((key, value.into()));
        self
    }

    /// The canonical text: a JSON array of `[key, value]` pairs, action first.
    pub fn text(&self) -> String {
        let mut pairs: Vec<[&str; 2]> = vec![["action", self.action]];
        pairs.extend(self.fields.iter().map(|(k, v)| [*k, v.as_str()]));
        serde_json::to_string(&pairs).unwrap_or_default()
    }

    pub fn hash(&self) -> [u8; 32] {
        terms_hash(&self.text())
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
    let mut t = Terms::new(action.name())
        .with("person", me.id.to_string())
        .with("person_name", me.display_name);
    t.fields.extend(action.fields(conn, ctx).await?);
    Ok(t)
}

pub fn terms_hash(text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"keyholder.terms.v1\0");
    h.update(text.as_bytes());
    h.finalize().into()
}

pub fn challenge(terms_hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"keyholder.step_up.v1\0");
    h.update(terms_hash);
    h.update(nonce);
    h.finalize().into()
}

/// The challenge the browser says it signed, read from the assertion's client data.
pub fn signed_challenge(rsp: &PublicKeyCredential) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&rsp.response.client_data_json).ok()?;
    v.get("challenge")?.as_str().map(str::to_owned)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("the stored terms do not match their hash")]
    TermsHash,
    #[error("the signed challenge is not derived from these terms")]
    Challenge,
    #[error("the assertion could not be read")]
    Parse,
    #[error("the signature does not verify with the passkey's public key")]
    Signature,
    #[error("user verification was required but the authenticator data does not show it")]
    UserVerification,
}

/// Re-verifies a stored step-up: the terms hash, the challenge derivation, user verification when the
/// ceremony required it, and the signature itself.
pub fn verify_proof(
    passkeys: &Passkeys,
    terms_text: &str,
    stored_terms_hash: &[u8],
    nonce: &[u8; 32],
    assertion_json: &str,
    credential: &Credential,
    uv_required: bool,
) -> Result<(), ProofError> {
    let th = terms_hash(terms_text);
    if th.as_slice() != stored_terms_hash {
        return Err(ProofError::TermsHash);
    }
    let ch = challenge(&th, nonce);
    let rsp: PublicKeyCredential =
        serde_json::from_str(assertion_json).map_err(|_| ProofError::Parse)?;
    if signed_challenge(&rsp).as_deref() != Some(b64url(&ch).as_str()) {
        return Err(ProofError::Challenge);
    }
    // When the ceremony demanded user verification, the signed authenticator data must say it happened
    // (flags byte, bit 2). webauthn-rs checks this too under a Required policy; checking it here keeps the
    // rule visible.
    if uv_required
        && rsp
            .response
            .authenticator_data
            .get(32)
            .is_none_or(|flags| flags & 0x04 == 0)
    {
        return Err(ProofError::UserVerification);
    }
    // The counter has moved on since; check the signature against a copy with no counter history.
    let mut cred = credential.clone();
    cred.counter = 0;
    let (_, state) = passkeys
        .start_bound(vec![cred.clone()], uv_required, ch)
        .map_err(|_| ProofError::Signature)?;
    passkeys
        .finish(&rsp, &state, &cred)
        .map(|_| ())
        .map_err(|e: PasskeyError| {
            tracing::debug!(error = %e, "step-up proof did not verify");
            ProofError::Signature
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_are_canonical_and_ordered() {
        let a = Terms::new("passkey.remove")
            .with("passkey", "pk_1")
            .with("nickname", "Phone");
        assert_eq!(
            a.text(),
            r#"[["action","passkey.remove"],["passkey","pk_1"],["nickname","Phone"]]"#
        );
        let b = Terms::new("passkey.remove")
            .with("passkey", "pk_2")
            .with("nickname", "Phone");
        assert_ne!(a.hash(), b.hash());
        // A value cannot smuggle in another field: JSON escaping keeps it one string.
        let c = Terms::new("passkey.remove").with("passkey", r#"pk_1"],["nickname","Phone"#);
        assert_ne!(a.text(), c.text());
    }

    #[test]
    fn challenge_depends_on_terms_and_nonce() {
        let t1 = Terms::new("passkey.add").with("nickname", "A").hash();
        let t2 = Terms::new("passkey.add").with("nickname", "B").hash();
        let n1 = [1u8; 32];
        let n2 = [2u8; 32];
        assert_ne!(challenge(&t1, &n1), challenge(&t2, &n1));
        assert_ne!(challenge(&t1, &n1), challenge(&t1, &n2));
        assert_eq!(challenge(&t1, &n1), challenge(&t1, &n1));
    }
}
