//! Unsealing through the API: `sys/seal-status` and `sys/unseal`, which need no token.
//!
//! An unseal share is as sensitive as a root token while the vault is sealed: a threshold of them opens it. A
//! share is held in [`UnsealShare`], which zeroes its memory, never prints itself, and is sent in exactly one
//! request. Neither the share nor the request body appears in any error.

use std::fmt;

use reqwest::Method;
use reqwest::header::HeaderMap;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::client::{ok, send};
use crate::{VaultClient, VaultError};

/// The longest share accepted, in characters. OpenBao's are 44 characters of base64 or 64 of hex.
const MAX_SHARE: usize = 256;

/// One unseal key share, as a person typed it.
pub struct UnsealShare(Zeroizing<String>);

impl fmt::Debug for UnsealShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnsealShare(redacted)")
    }
}

impl UnsealShare {
    /// Checks the form: hex or base64, with surrounding space removed. The vault decides whether it is right.
    ///
    /// # Errors
    /// [`VaultError::Config`] with a message that never quotes the share.
    pub fn parse(typed: Zeroizing<String>) -> Result<Self, VaultError> {
        let s = typed.trim();
        let good = !s.is_empty()
            && s.len() <= MAX_SHARE
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
        if !good {
            return Err(VaultError::Config(
                "that is not an unseal key: it should be the hex or base64 text from the key sheet"
                    .into(),
            ));
        }
        Ok(Self(Zeroizing::new(s.to_owned())))
    }
}

/// The vault's unseal progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct SealProgress {
    /// Whether the vault has been initialised.
    pub initialized: bool,
    /// Whether it is still sealed.
    pub sealed: bool,
    /// Shares needed to unseal (`t`).
    #[serde(rename = "t")]
    pub threshold: u32,
    /// Shares that exist (`n`).
    #[serde(rename = "n")]
    pub shares: u32,
    /// Shares accepted so far in this unseal attempt.
    pub progress: u32,
}

impl VaultClient {
    /// `sys/seal-status`, without a token.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn seal_progress(&self) -> Result<SealProgress, VaultError> {
        let path = "sys/seal-status";
        let answer = send(
            &self.http,
            Method::GET,
            self.url(path)?,
            path,
            None,
            None,
            HeaderMap::new(),
        )
        .await?;
        let answer = ok(answer, path)?;
        serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
            path: path.into(),
            what: "body is not the expected seal status",
        })
    }

    /// Sends one share to `sys/unseal`, without a token, and returns the progress after it. A wrong set of
    /// shares is refused by the vault only once the threshold is reached, with an error, and the attempt starts
    /// over.
    ///
    /// # Errors
    /// Any vault or transport error. The error never holds the share.
    pub async fn submit_unseal_share(
        &self,
        share: &UnsealShare,
    ) -> Result<SealProgress, VaultError> {
        let path = "sys/unseal";
        let body = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({ "key": share.0.as_str() }))
                .map_err(|_| VaultError::Config("cannot encode the share".into()))?,
        );
        let answer = send(
            &self.once,
            Method::PUT,
            self.url(path)?,
            path,
            None,
            Some(&body),
            HeaderMap::new(),
        )
        .await?;
        let answer = ok(answer, path)?;
        serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
            path: path.into(),
            what: "body is not the expected seal status",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_are_checked_and_never_printed() {
        let s = UnsealShare::parse(Zeroizing::new(
            "  dGhpcyBpcyBub3QgYSByZWFsIHNoYXJlIGF0IGFsbA==\n".into(),
        ))
        .unwrap();
        assert_eq!(format!("{s:?}"), "UnsealShare(redacted)");
        assert!(UnsealShare::parse(Zeroizing::new("".into())).is_err());
        assert!(UnsealShare::parse(Zeroizing::new("no spaces inside".into())).is_err());
        let e = UnsealShare::parse(Zeroizing::new("secret\u{0}share".into())).unwrap_err();
        assert!(!e.to_string().contains("secret"));
        assert!(UnsealShare::parse(Zeroizing::new("a".repeat(MAX_SHARE + 1))).is_err());
    }
}
