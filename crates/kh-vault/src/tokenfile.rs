//! Encrypted loan token files (spec 6.1).
//!
//! One file per loan in `<data>/tokens/`, named after the loan id. Each holds
//! `"KHT1" || nonce(12) || AES-256-GCM(token)`, with the loan id and accessor as associated data,
//! so a file cannot be moved to another loan. The key is derived with HKDF-SHA256 from Keyholder's
//! own vault token, which lives outside the data directory: a copy of `/data` alone reads nothing.
//!
//! If Keyholder's vault token is replaced (not renewed), existing files no longer decrypt. Their
//! loans can still be taken back, because revocation needs only the accessor in the database.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::loan::Accessor;
use crate::secret::{LoanToken, VaultToken};
use kh_core::id::LoanId;

const MAGIC: &[u8; 4] = b"KHT1";
const NONCE_LEN: usize = 12;
const SALT: &[u8] = b"keyholder token files";
const INFO: &[u8] = b"KHT1 aes-256-gcm";
const SUFFIX: &str = ".tok";

/// The 256-bit key for token files.
pub struct FileKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKey(redacted)")
    }
}

impl FileKey {
    /// Derives the key from Keyholder's vault token.
    #[must_use]
    pub fn derive(token: &VaultToken) -> Self {
        let mut okm = Zeroizing::new([0u8; 32]);
        // 32 bytes is far below HKDF-SHA256's limit of 8160, so expand cannot fail.
        let _ =
            Hkdf::<Sha256>::new(Some(SALT), token.expose().as_bytes()).expand(INFO, okm.as_mut());
        Self(okm)
    }
}

/// The directory of token files.
#[derive(Debug)]
pub struct TokenFiles {
    dir: PathBuf,
    key: FileKey,
}

fn aad(loan: LoanId, accessor: &Accessor) -> Vec<u8> {
    let loan = loan.to_string();
    let mut a = Vec::with_capacity(4 + loan.len() + 1 + accessor.as_str().len());
    a.extend_from_slice(MAGIC);
    a.extend_from_slice(loan.as_bytes());
    a.push(0);
    a.extend_from_slice(accessor.as_str().as_bytes());
    a
}

impl TokenFiles {
    /// Opens (and creates, mode 0700) the token directory.
    ///
    /// # Errors
    /// I/O errors creating the directory.
    pub fn open(dir: impl Into<PathBuf>, key: FileKey) -> Result<Self, VaultError> {
        let dir = dir.into();
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir)?;
        Ok(Self { dir, key })
    }

    fn path(&self, loan: LoanId) -> PathBuf {
        self.dir.join(format!("{}{SUFFIX}", loan))
    }

    fn cipher(&self) -> Result<Aes256Gcm, VaultError> {
        Aes256Gcm::new_from_slice(self.key.0.as_ref())
            .map_err(|_| VaultError::TokenFile("bad key length"))
    }

    /// Writes a new token file. Refuses to overwrite one that exists.
    ///
    /// # Errors
    /// [`VaultError::TokenFile`] or I/O errors.
    pub fn write(
        &self,
        loan: LoanId,
        accessor: &Accessor,
        token: &LoanToken,
    ) -> Result<(), VaultError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::TokenFile("no randomness"))?;
        let sealed = self
            .cipher()?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: token.expose().as_bytes(),
                    aad: &aad(loan, accessor),
                },
            )
            .map_err(|_| VaultError::TokenFile("encryption failed"))?;
        let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + sealed.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);

        let final_path = self.path(loan);
        if final_path.exists() {
            return Err(VaultError::TokenFile(
                "a token file for this loan already exists",
            ));
        }
        let tmp = self.dir.join(format!(".{}.tmp", loan));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let result = (|| {
            let mut f = opts.open(&tmp)?;
            f.write_all(&out)?;
            f.sync_all()?;
            fs::hard_link(&tmp, &final_path)?; // fails if the final name appeared meanwhile
            fs::remove_file(&tmp)?;
            sync_dir(&self.dir)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result.map_err(VaultError::from)
    }

    /// Reads and decrypts a token file.
    ///
    /// # Errors
    /// [`VaultError::TokenFile`] if it is missing, damaged, for another loan, or was written under
    /// another vault token.
    pub fn read(&self, loan: LoanId, accessor: &Accessor) -> Result<LoanToken, VaultError> {
        let raw = match fs::read(self.path(loan)) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(VaultError::TokenFile("no token file for this loan"));
            }
            Err(e) => return Err(e.into()),
        };
        if raw.len() < MAGIC.len() + NONCE_LEN + 16 || &raw[..4] != MAGIC {
            return Err(VaultError::TokenFile("not a token file"));
        }
        let nonce: [u8; NONCE_LEN] = raw[4..4 + NONCE_LEN]
            .try_into()
            .map_err(|_| VaultError::TokenFile("not a token file"))?;
        let plain = Zeroizing::new(
            self.cipher()?
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &raw[4 + NONCE_LEN..],
                        aad: &aad(loan, accessor),
                    },
                )
                .map_err(|_| VaultError::TokenFile("cannot decrypt"))?,
        );
        let text = std::str::from_utf8(&plain).map_err(|_| VaultError::TokenFile("not a token"))?;
        Ok(LoanToken::new(text.to_owned()))
    }

    /// Deletes a loan's token file. A missing file is not an error.
    ///
    /// # Errors
    /// I/O errors other than "not found".
    pub fn delete(&self, loan: LoanId) -> Result<(), VaultError> {
        match fs::remove_file(self.path(loan)) {
            Ok(()) => sync_dir(&self.dir).map_err(VaultError::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The loans that have a token file, for sweeping files whose loan has ended.
    ///
    /// # Errors
    /// I/O errors reading the directory.
    pub fn list(&self) -> Result<Vec<LoanId>, VaultError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(SUFFIX))
                && let Ok(loan) = LoanId::parse(id)
            {
                out.push(loan);
            }
        }
        out.sort();
        Ok(out)
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const L1: &str = "l_01jfq2z8x3m4n5p6q7r8s9t0vw";
    const L2: &str = "l_01jfq2z8x3m4n5p6q7r8s9t0vx";

    fn ids() -> (LoanId, Accessor) {
        (
            LoanId::parse(L1).unwrap_or_else(|_| unreachable!()),
            Accessor::parse("acc1").unwrap_or_else(|_| unreachable!()),
        )
    }

    #[test]
    fn round_trip_and_tamper() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key = || FileKey::derive(&VaultToken::new("s.keyholder-token".into()));
        let files = TokenFiles::open(dir.path().join("tokens"), key())?;
        let (loan, acc) = ids();
        files.write(loan, &acc, &LoanToken::new("s.LOAN-MARKER".into()))?;

        let raw = fs::read(dir.path().join(format!("tokens/{L1}.tok")))?;
        assert!(
            !raw.windows(11).any(|w| w == b"LOAN-MARKER"),
            "token is stored in the clear"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dir.path().join(format!("tokens/{L1}.tok")))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(dir.path().join("tokens"))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        assert_eq!(files.read(loan, &acc)?.expose(), "s.LOAN-MARKER");
        assert!(
            files
                .write(loan, &acc, &LoanToken::new("x".into()))
                .is_err(),
            "overwrote a token file"
        );

        // Another accessor, another loan's name, another vault token: all refused.
        assert!(files.read(loan, &Accessor::parse("acc2")?).is_err());
        fs::copy(
            dir.path().join(format!("tokens/{L1}.tok")),
            dir.path().join(format!("tokens/{L2}.tok")),
        )?;
        assert!(files.read(LoanId::parse(L2)?, &acc).is_err());
        let other = TokenFiles::open(
            dir.path().join("tokens"),
            FileKey::derive(&VaultToken::new("s.other".into())),
        )?;
        assert!(other.read(loan, &acc).is_err());

        // A flipped bit is refused.
        let mut bad = raw.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        fs::write(dir.path().join(format!("tokens/{L1}.tok")), &bad)?;
        assert!(files.read(loan, &acc).is_err());

        assert_eq!(
            files
                .list()?
                .iter()
                .map(LoanId::to_string)
                .collect::<Vec<_>>(),
            [L1, L2]
        );
        files.delete(loan)?;
        files.delete(loan)?;
        assert!(files.read(loan, &acc).is_err());
        Ok(())
    }
}
