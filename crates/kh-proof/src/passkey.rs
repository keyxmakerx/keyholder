//! A narrow wrapper around webauthn-rs-core.
//!
//! webauthn-rs-core is used directly, rather than the `webauthn-rs` wrapper, for two reasons that the wrapper
//! cannot express:
//!
//! 1. Keyholder needs discoverable credentials (so Bitwarden, 1Password, iCloud, Google and hardware keys all
//!    work without a username) together with an owner setting for user verification that `keyholder no-pin`
//!    can turn off.
//! 2. A step-up challenge is not random: it is `SHA-256(domain, terms hash, nonce)`, so the authenticator's
//!    signature covers the exact terms that were approved.
//!
//! Every other check (origin, RP id hash, signature, counter, backup-eligibility change, user presence) is the
//! library's.

use std::time::Duration;

use serde::Serialize;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::WebauthnError;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AuthenticationResult, AuthenticationState,
    CreationChallengeResponse, Credential, CredentialID, PublicKeyCredential,
    RegisterPublicKeyCredential, RegistrationState, RequestChallengeResponse,
    UserVerificationPolicy,
};

use crate::b64url;

#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    #[error("the passkey was refused: {0:?}")]
    WebAuthn(#[from] WebauthnError),
    #[error(
        "the authenticator did not verify the user (no PIN or biometric), and this instance requires it"
    )]
    NotVerified,
    #[error("internal state could not be built")]
    State(#[from] serde_json::Error),
}

#[derive(Debug)]
pub struct Passkeys {
    core: WebauthnCore,
}

/// What the browser needs to start a ceremony, sent as JSON.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Options {
    Create(CreationChallengeResponse),
    Get(RequestChallengeResponse),
}

impl Passkeys {
    /// Accepts passkeys for `rp_id`, used on exactly `origin`.
    pub fn new(rp_id: &str, origin: Url) -> Self {
        let core = WebauthnCore::new_unsafe_experts_only(
            "Keyholder",
            rp_id,
            vec![origin],
            Duration::from_secs(300),
            Some(false),
            Some(false),
        );
        Self { core }
    }

    fn policy(require_uv: bool) -> UserVerificationPolicy {
        if require_uv {
            UserVerificationPolicy::Required
        } else {
            UserVerificationPolicy::Preferred
        }
    }

    /// Starts creating a discoverable credential for `handle`.
    pub fn start_registration(
        &self,
        handle: &[u8],
        name: &str,
        require_uv: bool,
        exclude: Vec<CredentialID>,
    ) -> Result<(CreationChallengeResponse, RegistrationState), PasskeyError> {
        let builder = self
            .core
            .new_challenge_register_builder(handle, name, name)?
            .attestation(AttestationConveyancePreference::None)
            .user_verification_policy(Self::policy(require_uv))
            .require_resident_key(true)
            .reject_synchronised_authenticators(false)
            .exclude_credentials((!exclude.is_empty()).then_some(exclude));
        Ok(self.core.generate_challenge_register(builder)?)
    }

    /// Finishes registration. Returns the credential to store and whether the user was verified.
    ///
    /// The stored credential's own UV policy is cleared, so that Keyholder's setting decides UV at every
    /// authentication. Otherwise `keyholder no-pin` could never take effect for an existing passkey.
    pub fn finish_registration(
        &self,
        rsp: &RegisterPublicKeyCredential,
        state: &RegistrationState,
        require_uv: bool,
    ) -> Result<(Credential, bool), PasskeyError> {
        let mut cred = self.core.register_credential(rsp, state, None)?;
        let verified = cred.user_verified;
        if require_uv && !verified {
            return Err(PasskeyError::NotVerified);
        }
        cred.registration_policy = UserVerificationPolicy::Discouraged_DO_NOT_USE;
        cred.user_verified = false;
        Ok((cred, verified))
    }

    /// Starts a usernameless login with a random challenge.
    pub fn start_login(
        &self,
        require_uv: bool,
    ) -> Result<(RequestChallengeResponse, AuthenticationState), PasskeyError> {
        let b = self
            .core
            .new_challenge_authenticate_builder(Vec::new(), Some(Self::policy(require_uv)))?;
        Ok(self.core.generate_challenge_authenticate(b)?)
    }

    /// Whether a saved authentication state demands user verification. `None` if the state can't be read.
    pub fn state_requires_uv(state_json: &str) -> Option<bool> {
        let v: serde_json::Value = serde_json::from_str(state_json).ok()?;
        match v.get("policy")?.as_str()? {
            "required" => Some(true),
            "preferred" | "discouraged" => Some(false),
            _ => None,
        }
    }

    /// Starts an authentication whose challenge is the given bytes rather than random ones.
    pub fn start_bound(
        &self,
        creds: Vec<Credential>,
        require_uv: bool,
        challenge: [u8; 32],
    ) -> Result<(RequestChallengeResponse, AuthenticationState), PasskeyError> {
        let b = self
            .core
            .new_challenge_authenticate_builder(creds, Some(Self::policy(require_uv)))?;
        let (mut rcr, state) = self.core.generate_challenge_authenticate(b)?;
        rcr.public_key.challenge = challenge.to_vec();
        let state = replace_challenge(&state, &challenge)?;
        Ok((rcr, state))
    }

    /// Verifies an assertion against one stored credential.
    pub fn finish(
        &self,
        rsp: &PublicKeyCredential,
        state: &AuthenticationState,
        cred: &Credential,
    ) -> Result<AuthenticationResult, PasskeyError> {
        Ok(self.core.authenticate_single_credential(rsp, state, cred)?)
    }
}

/// The library generates a random challenge and keeps it in a private field. The state is serialisable, so the
/// challenge is replaced through its serialised form, and the replacement is checked.
fn replace_challenge(
    state: &AuthenticationState,
    challenge: &[u8; 32],
) -> Result<AuthenticationState, PasskeyError> {
    let mut v = serde_json::to_value(state)?;
    let want = serde_json::Value::String(b64url(challenge));
    match v.get_mut("challenge") {
        Some(c) if c.is_string() => *c = want.clone(),
        _ => {
            return Err(PasskeyError::State(serde::de::Error::custom(
                "no challenge field",
            )));
        }
    }
    let out: AuthenticationState = serde_json::from_value(v)?;
    if serde_json::to_value(&out)?.get("challenge") != Some(&want) {
        return Err(PasskeyError::State(serde::de::Error::custom(
            "challenge did not round-trip",
        )));
    }
    Ok(out)
}

/// The challenge inside a stored state, for checks and tests.
pub fn state_challenge(state: &AuthenticationState) -> Option<String> {
    serde_json::to_value(state)
        .ok()?
        .get("challenge")?
        .as_str()
        .map(str::to_owned)
}
