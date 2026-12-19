//! Errors. None of them carries a secret: no token, no value, no response body of a read.

use thiserror::Error;

/// Everything that can go wrong talking to the vault or handling token files.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VaultError {
    /// The configuration is unsafe or incomplete.
    #[error("vault configuration: {0}")]
    Config(String),

    /// An id failed validation.
    #[error("invalid {0} id")]
    InvalidId(&'static str),

    /// The request did not complete. Whether the vault saw it is unknown, so a loan read that ends
    /// here must be counted as a use.
    #[error("vault request to {path} failed: {kind}")]
    Transport {
        /// The API path, without the address.
        path: String,
        /// What went wrong, without the request or response.
        kind: &'static str,
    },

    /// The vault answered with an error status.
    #[error("vault answered {status} to {path}{}", errors_suffix(.errors))]
    Status {
        /// The API path, without the address.
        path: String,
        /// The HTTP status.
        status: u16,
        /// The vault's own error strings, bounded. These never echo tokens.
        errors: Vec<String>,
    },

    /// The vault is sealed.
    #[error("the vault is sealed")]
    Sealed,

    /// The vault's answer did not have the expected shape.
    #[error("unexpected vault response from {path}: {what}")]
    Response {
        /// The API path.
        path: String,
        /// The missing or malformed part.
        what: &'static str,
    },

    /// A minted loan token does not match what was approved. It has already been revoked by
    /// accessor; the loan must be marked lost.
    #[error("issued loan token does not match the approval ({field}); it was revoked")]
    IssuedTokenMismatch {
        /// The first field that differed.
        field: &'static str,
        /// Whether the revoke call succeeded. If not, the accessor must go on the revocation queue.
        revoked: bool,
    },

    /// A token file could not be written, read or decrypted.
    #[error("token file: {0}")]
    TokenFile(&'static str),

    /// An I/O error on a token file.
    #[error("token file I/O: {0}")]
    Io(#[from] std::io::Error),
}

fn errors_suffix(errors: &[String]) -> String {
    if errors.is_empty() {
        String::new()
    } else {
        format!(": {}", errors.join("; "))
    }
}

impl VaultError {
    /// The HTTP status, if the vault answered.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}
