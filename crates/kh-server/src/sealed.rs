//! Secrets Keyholder keeps in its own database, encrypted at rest.
//!
//! An alert channel's URL is a credential: whoever holds a webhook or ntfy URL can post into the channel the
//! approver trusts, for example a fake "approve this" message. So it is stored as
//! `"KHA1" || nonce(12) || AES-256-GCM(url)`, with `"KHA1" || channel id` as associated data so a sealed URL
//! cannot be moved to another channel.
//!
//! The key is derived with HKDF-SHA256 from Keyholder's own vault token, which lives outside the data
//! directory, with its own salt and info string so it never equals the token-file key. A copy of `/data`
//! alone reads nothing. If the vault token is replaced (not renewed), sealed URLs no longer open and the
//! channels must be added again; Keyholder says so rather than failing quietly.

use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context as _, bail};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"KHA1";
const NONCE_LEN: usize = 12;
const SALT: &[u8] = b"keyholder alert channels";
const INFO: &[u8] = b"KHA1 aes-256-gcm";

/// The 256-bit key for alert channel secrets.
pub struct AlertKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for AlertKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AlertKey(redacted)")
    }
}

/// A sealed value that did not open: wrong key (the vault token was replaced) or a damaged row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

impl AlertKey {
    /// Derives the key from the bytes of Keyholder's vault token.
    #[must_use]
    pub fn derive(vault_token: &[u8]) -> Self {
        let mut okm = Zeroizing::new([0u8; 32]);
        // 32 bytes is far below HKDF-SHA256's limit of 8160, so expand cannot fail.
        let _ = Hkdf::<Sha256>::new(Some(SALT), vault_token).expand(INFO, okm.as_mut());
        Self(okm)
    }

    /// Reads Keyholder's vault token file and derives the key. The file must not be inside the data
    /// directory, or a copy of `/data` would hold both the lock and the key.
    ///
    /// # Errors
    ///
    /// Fails if the file is missing, empty, holds whitespace, or is inside `data_dir`.
    pub fn from_token_file(path: &Path, data_dir: &Path) -> anyhow::Result<Self> {
        let file = std::fs::canonicalize(path)
            .with_context(|| format!("cannot open the vault token file {}", path.display()))?;
        if let Ok(data) = std::fs::canonicalize(data_dir)
            && file.starts_with(&data)
        {
            bail!("the vault token file must not be inside the data directory");
        }
        let raw = Zeroizing::new(std::fs::read(&file).context("cannot read the vault token file")?);
        let mut token: &[u8] = &raw;
        while let [rest @ .., b'\n' | b'\r'] = token {
            token = rest;
        }
        if token.is_empty() || token.iter().any(u8::is_ascii_whitespace) {
            bail!("the vault token file is empty or holds more than one token");
        }
        Ok(Self::derive(token))
    }

    fn cipher(&self) -> Aes256Gcm {
        // The key is always 32 bytes.
        Aes256Gcm::new(&(*self.0).into())
    }

    /// Seals `plain` for the row `id`.
    #[must_use]
    pub fn seal(&self, id: &str, plain: &str) -> Vec<u8> {
        let nonce = crate::util::random_bytes::<NONCE_LEN>();
        // AES-GCM encryption fails only for messages over 64 GiB.
        let sealed = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain.as_bytes(),
                    aad: &aad(id),
                },
            )
            .unwrap_or_default();
        let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + sealed.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        out
    }

    /// Opens a value sealed for the row `id`.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] if the key is wrong, the row id differs, or the bytes were changed.
    pub fn open(&self, id: &str, sealed: &[u8]) -> Result<Zeroizing<String>, Unreadable> {
        let rest = sealed.strip_prefix(MAGIC.as_slice()).ok_or(Unreadable)?;
        if rest.len() < NONCE_LEN + 16 {
            return Err(Unreadable);
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Unreadable)?;
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: ct,
                        aad: &aad(id),
                    },
                )
                .map_err(|_| Unreadable)?,
        );
        String::from_utf8(plain.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| Unreadable)
    }
}

fn aad(id: &str) -> Vec<u8> {
    let mut a = Vec::with_capacity(MAGIC.len() + id.len());
    a.extend_from_slice(MAGIC);
    a.extend_from_slice(id.as_bytes());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_binding() {
        let k = AlertKey::derive(b"s.token-one");
        let s = k.seal("ac_1", "https://hooks.example/secret");
        assert!(s.starts_with(b"KHA1"));
        assert!(!s.windows(6).any(|w| w == b"secret"));
        assert_eq!(
            k.open("ac_1", &s).unwrap().as_str(),
            "https://hooks.example/secret"
        );
        // Another row, another key, or a flipped bit: nothing opens.
        assert_eq!(k.open("ac_2", &s), Err(Unreadable));
        assert_eq!(
            AlertKey::derive(b"s.token-two").open("ac_1", &s),
            Err(Unreadable)
        );
        let mut bad = s.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(k.open("ac_1", &bad), Err(Unreadable));
        assert_eq!(k.open("ac_1", b"KHA1"), Err(Unreadable));
        // Each seal uses a fresh nonce.
        assert_ne!(s, k.seal("ac_1", "https://hooks.example/secret"));
    }

    #[test]
    fn token_file_rules() {
        let dir = std::env::temp_dir().join(format!("kh-sealed-{}", crate::util::new_id("t")));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let outside = dir.join("vault-token");
        std::fs::write(&outside, "s.abc\n").unwrap();
        let a = AlertKey::from_token_file(&outside, &data).unwrap();
        let s = a.seal("x", "y");
        assert_eq!(
            AlertKey::derive(b"s.abc").open("x", &s).unwrap().as_str(),
            "y"
        );
        let inside = data.join("vault-token");
        std::fs::write(&inside, "s.abc").unwrap();
        assert!(AlertKey::from_token_file(&inside, &data).is_err());
        std::fs::write(&outside, "\n").unwrap();
        assert!(AlertKey::from_token_file(&outside, &data).is_err());
        std::fs::write(&outside, "s.a s.b").unwrap();
        assert!(AlertKey::from_token_file(&outside, &data).is_err());
        assert!(AlertKey::from_token_file(&dir.join("missing"), &data).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
