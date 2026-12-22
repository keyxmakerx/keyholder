//! Step-up proofs: what a passkey signs, and how a signature is checked.
//!
//! `kh-server` uses this to run a step-up and to verify stored ones. `kh-hostd` will use it to verify an approval
//! for itself, so both must build terms and check signatures with the same code (decision 0003).

pub mod enrol;
pub mod passkey;
pub mod terms;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use webauthn_rs_core::proto::{Credential, PublicKeyCredential};

use passkey::{PasskeyError, Passkeys};
use terms::{challenge, terms_hash};

fn b64url(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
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
