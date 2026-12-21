//! What Keyholder and the outside copy of its event log (`keyholder anchor-log`) say to each other.
//!
//! Both sides hold one shared key. Every request and every answer carries an HMAC-SHA256 over a nonce the asker chose,
//! so neither can be forged, and an old answer cannot be replayed to hide newer anchors. Nothing sent is secret (event
//! numbers and hashes), so plain HTTP between the two machines is enough.

use std::path::Path;

use anyhow::{Context as _, bail};
use hmac::{Hmac, KeyInit as _, Mac as _};
use kh_core::event::EventHash;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Carries the asker's nonce, 32 hex digits.
pub const NONCE: &str = "x-keyholder-nonce";
/// Carries the HMAC, 64 hex digits.
pub const MAC: &str = "x-keyholder-mac";
/// Where anchors are sent, and read back.
pub const PATH: &str = "/v1/anchors";
/// The most anchors in one answer.
pub const PAGE: usize = 1000;

/// One anchor as the outside copy keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// Its place in the outside copy, from 1.
    pub n: u64,
    /// Which run of anchors it belongs to.
    pub epoch: i64,
    /// On the first anchor of a run after another: the earlier runs hold only up to this event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
    /// The event.
    pub seq: i64,
    /// Its hash.
    pub hash: EventHash,
    /// When it arrived, by the outside copy's clock, in Unix milliseconds.
    pub at_ms: i64,
}

/// An anchor on its way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Send {
    /// The run.
    pub epoch: i64,
    /// Up to which event earlier runs hold.
    pub from: i64,
    /// The event.
    pub seq: i64,
    /// Its hash.
    pub hash: EventHash,
}

/// A page of anchors, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    /// The anchors.
    pub rows: Vec<Row>,
    /// Whether more follow.
    pub more: bool,
}

/// The key both sides share.
#[derive(Clone)]
pub struct Key(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(redacted)")
    }
}

/// Which way a message goes, so that a request can never pass for an answer.
#[derive(Debug, Clone, Copy)]
pub enum Side<'a> {
    /// A request's method, and its path with the query.
    Ask(&'a str, &'a str),
    /// An answer's status.
    Answer(u16),
}

impl Key {
    /// Reads the key: 64 hex digits, as `openssl rand -hex 32` makes them.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or holds something else.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("cannot read the anchor key {}", path.display()))?,
        );
        let Ok(bytes) = hex::decode(text.trim()) else {
            bail!("the anchor key must be 64 hex digits; make one with: openssl rand -hex 32");
        };
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != 32 {
            bail!("the anchor key must be 64 hex digits; make one with: openssl rand -hex 32");
        }
        Ok(Self(bytes))
    }

    /// A key from its bytes.
    #[must_use]
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b.to_vec()))
    }

    fn mac(&self, side: Side<'_>, nonce: &str, body: &[u8]) -> Hmac<Sha256> {
        // HMAC takes a key of any length, so this cannot fail.
        #[allow(clippy::expect_used)]
        let mut m = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key length");
        let mut field = |b: &[u8]| {
            m.update(&(b.len() as u64).to_be_bytes());
            m.update(b);
        };
        field(b"keyholder/anchor/v1");
        match side {
            Side::Ask(method, path) => {
                field(b"ask");
                field(method.as_bytes());
                field(path.as_bytes());
            }
            Side::Answer(status) => {
                field(b"answer");
                field(&status.to_be_bytes());
            }
        }
        field(nonce.as_bytes());
        field(body);
        m
    }

    /// The HMAC of a message, in hex.
    #[must_use]
    pub fn sign(&self, side: Side<'_>, nonce: &str, body: &[u8]) -> String {
        hex::encode(self.mac(side, nonce, body).finalize().into_bytes())
    }

    /// Whether `mac` is this message's, compared in constant time.
    #[must_use]
    pub fn check(&self, side: Side<'_>, nonce: &str, body: &[u8], mac: &str) -> bool {
        hex::decode(mac).is_ok_and(|m| self.mac(side, nonce, body).verify_slice(&m).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mac_covers_everything() {
        let k = Key::from_bytes([1; 32]);
        let ask = Side::Ask("GET", "/v1/anchors?after=0");
        let mac = k.sign(ask, "n", b"body");
        assert!(k.check(ask, "n", b"body", &mac));
        assert!(!k.check(Side::Ask("GET", "/v1/anchors?after=1"), "n", b"body", &mac));
        assert!(!k.check(Side::Ask("POST", "/v1/anchors?after=0"), "n", b"body", &mac));
        assert!(!k.check(ask, "m", b"body", &mac));
        assert!(!k.check(ask, "n", b"other", &mac));
        assert!(!k.check(Side::Answer(200), "n", b"body", &mac));
        assert!(!k.check(ask, "n", b"body", ""));
        assert!(!Key::from_bytes([2; 32]).check(ask, "n", b"body", &mac));
    }

    #[test]
    fn keys_are_64_hex_digits() {
        let dir = std::env::temp_dir().join(format!("kh-key-{}", ulid::Ulid::generate()));
        std::fs::write(&dir, format!("{}\n", "ab".repeat(32))).unwrap();
        assert!(Key::from_file(&dir).is_ok());
        for bad in ["", "short", &"ab".repeat(31), &"zz".repeat(32)] {
            std::fs::write(&dir, bad).unwrap();
            assert!(Key::from_file(&dir).is_err(), "{bad:?}");
        }
        std::fs::remove_file(&dir).unwrap();
    }
}
