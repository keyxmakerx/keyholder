//! The client's check of its own hash (spec 4.4).
//!
//! Before `kh run` and `kh get`, the client hashes its own executable and
//! compares it with the builds the server publishes. When the owner has turned
//! enforcement on and the hash is not listed, the client refuses. The hash is
//! sent with every read too, so the server can refuse and record it.
//!
//! This catches an accidentally modified or out-of-date binary. It is not a
//! control: a modified client can skip the check and lie about its hash, and
//! nothing on the server relies on it.

use std::io::Read;

use sha2::{Digest, Sha256};

use crate::Error;
use crate::api::Api;

/// The lower-case hex SHA-256 of a file.
///
/// # Errors
/// [`Error::Io`] when the file cannot be read.
pub fn file_sha256(path: &std::path::Path) -> Result<String, Error> {
    let mut f =
        std::fs::File::open(path).map_err(|e| Error::io("cannot open this kh binary", e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Error::io("cannot read this kh binary", e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}

/// The hash of the running executable.
///
/// # Errors
/// [`Error::Io`] when the executable cannot be found or read.
pub fn own_sha256() -> Result<String, Error> {
    let exe = std::env::current_exe().map_err(|e| Error::io("cannot find this kh binary", e))?;
    file_sha256(&exe)
}

/// Checks this binary against the published hashes and returns its hash.
///
/// Fails closed: if the list cannot be fetched, the command does not go on.
///
/// # Errors
/// [`Error::SelfCheck`] when enforcement is on and this build is not listed.
pub fn check(api: &Api) -> Result<String, Error> {
    let own = own_sha256()?;
    let published = api.client_hashes()?;
    let listed = published.clients.iter().any(|c| c.sha256 == own);
    if published.enforce && !listed {
        return Err(Error::SelfCheck(format!(
            "this kh binary (sha256 {own}) is not one of the builds this Keyholder publishes, \
             so it will not read a value. Install a published release of kh {}.",
            crate::output::clean(&published.server_version, 40)
        )));
    }
    Ok(own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            file_sha256(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
