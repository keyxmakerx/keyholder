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

use serde::Serialize;
use sha2::{Digest, Sha256};
use webauthn_rs_core::proto::{Credential, PublicKeyCredential};

use super::passkey::{PasskeyError, Passkeys};
use crate::util::b64url;

/// The actions that need a step-up. Taking access away never does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Action {
    /// Add another passkey for the signed-in person.
    PasskeyAdd,
    /// Remove one of the signed-in person's passkeys.
    PasskeyRemove,
    /// Replace the recovery code.
    RecoveryRotate,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::PasskeyAdd => "passkey.add",
            Action::PasskeyRemove => "passkey.remove",
            Action::RecoveryRotate => "recovery.rotate",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Action::PasskeyAdd,
            Action::PasskeyRemove,
            Action::RecoveryRotate,
        ]
        .into_iter()
        .find(|a| a.as_str() == s)
    }
}

/// The exact terms of one step-up, in a fixed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub action: Action,
    pub fields: Vec<(&'static str, String)>,
}

impl Terms {
    pub fn new(action: Action) -> Self {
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
        let mut pairs: Vec<[&str; 2]> = vec![["action", self.action.as_str()]];
        pairs.extend(self.fields.iter().map(|(k, v)| [*k, v.as_str()]));
        serde_json::to_string(&pairs).unwrap_or_default()
    }

    pub fn hash(&self) -> [u8; 32] {
        terms_hash(&self.text())
    }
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
}

/// Re-verifies a stored step-up: the terms hash, the challenge derivation, and the signature itself.
pub fn verify_proof(
    passkeys: &Passkeys,
    terms_text: &str,
    stored_terms_hash: &[u8],
    nonce: &[u8; 32],
    assertion_json: &str,
    credential: &Credential,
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
    // The counter has moved on since; check the signature against a copy with no counter history.
    let mut cred = credential.clone();
    cred.counter = 0;
    let (_, state) = passkeys
        .start_bound(vec![cred.clone()], false, ch)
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
        let a = Terms::new(Action::PasskeyRemove)
            .with("passkey", "pk_1")
            .with("nickname", "Phone");
        assert_eq!(
            a.text(),
            r#"[["action","passkey.remove"],["passkey","pk_1"],["nickname","Phone"]]"#
        );
        let b = Terms::new(Action::PasskeyRemove)
            .with("passkey", "pk_2")
            .with("nickname", "Phone");
        assert_ne!(a.hash(), b.hash());
        // A value cannot smuggle in another field: JSON escaping keeps it one string.
        let c = Terms::new(Action::PasskeyRemove).with("passkey", r#"pk_1"],["nickname","Phone"#);
        assert_ne!(a.text(), c.text());
    }

    #[test]
    fn challenge_depends_on_terms_and_nonce() {
        let t1 = Terms::new(Action::PasskeyAdd).with("nickname", "A").hash();
        let t2 = Terms::new(Action::PasskeyAdd).with("nickname", "B").hash();
        let n1 = [1u8; 32];
        let n2 = [2u8; 32];
        assert_ne!(challenge(&t1, &n1), challenge(&t2, &n1));
        assert_ne!(challenge(&t1, &n1), challenge(&t1, &n2));
        assert_eq!(challenge(&t1, &n1), challenge(&t1, &n1));
    }

    #[test]
    fn actions_round_trip() {
        for a in [
            Action::PasskeyAdd,
            Action::PasskeyRemove,
            Action::RecoveryRotate,
        ] {
            assert_eq!(Action::parse(a.as_str()), Some(a));
        }
        assert_eq!(Action::parse("request.approve"), None);
    }
}
