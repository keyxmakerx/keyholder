//! The ways a marker may appear in output: the encodings the scanner looks for.

use std::fmt;

/// How a marker was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// The value as it is, in any letter case.
    Raw,
    /// The value backwards.
    Reversed,
    /// Hex, either case.
    Hex,
    /// Every byte as `%xx`.
    Percent,
    /// Standard-alphabet base64 at one of three byte alignments.
    Base64Std,
    /// URL-safe base64 at one of three byte alignments.
    Base64Url,
    /// The first part of the value, as a truncated or masked display would show it.
    Head,
    /// The last part of the value.
    Tail,
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Raw => "raw",
            Self::Reversed => "reversed",
            Self::Hex => "hex",
            Self::Percent => "percent-encoded",
            Self::Base64Std => "base64",
            Self::Base64Url => "base64url",
            Self::Head => "head fragment",
            Self::Tail => "tail fragment",
        })
    }
}

/// How many characters of a value a fragment match needs.
pub const FRAGMENT_LEN: usize = 12;

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(alphabet: &[u8; 64], bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// The base64 text that is the same wherever the value sits in a larger
/// byte string: the characters that depend on neighbouring bytes are cut.
fn b64_stable(alphabet: &[u8; 64], value: &[u8], pad: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; pad];
    bytes.extend_from_slice(value);
    let mut s = b64(alphabet, &bytes);
    let skip = (pad * 8).div_ceil(6);
    s.drain(..skip.min(s.len()));
    if !bytes.len().is_multiple_of(3) {
        s.pop();
    }
    s
}

/// Every pattern for one value, as raw bytes to look for. Patterns for
/// [`Encoding::Raw`], [`Encoding::Reversed`], [`Encoding::Head`],
/// [`Encoding::Tail`] and [`Encoding::Hex`] are lower case and are matched
/// against a lower-cased copy of the output.
pub(crate) fn patterns(value: &str) -> Vec<(Encoding, bool, Vec<u8>)> {
    let lower = value.to_ascii_lowercase();
    let bytes = value.as_bytes();
    let mut out: Vec<(Encoding, bool, Vec<u8>)> = vec![
        (Encoding::Raw, true, lower.clone().into_bytes()),
        (
            Encoding::Reversed,
            true,
            lower.bytes().rev().collect::<Vec<u8>>(),
        ),
        (
            Encoding::Hex,
            true,
            lower
                .bytes()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect(),
        ),
        (
            Encoding::Percent,
            true,
            lower
                .bytes()
                .flat_map(|b| format!("%{b:02x}").into_bytes())
                .collect(),
        ),
    ];
    if lower.len() > FRAGMENT_LEN {
        out.push((
            Encoding::Head,
            true,
            lower.as_bytes()[..FRAGMENT_LEN].to_vec(),
        ));
        out.push((
            Encoding::Tail,
            true,
            lower.as_bytes()[lower.len() - FRAGMENT_LEN..].to_vec(),
        ));
    }
    for pad in 0..3 {
        out.push((Encoding::Base64Std, false, b64_stable(STD, bytes, pad)));
        out.push((Encoding::Base64Url, false, b64_stable(URL, bytes, pad)));
    }
    out.retain(|(_, _, p)| !p.is_empty());
    out
}

/// Percent-encoding with `%XX` in upper case is matched through the lower-cased copy.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_known_vector() {
        assert_eq!(b64(STD, b"Man"), b"TWFu");
        assert_eq!(b64(STD, b"Ma"), b"TWE");
        assert_eq!(b64(STD, b"M"), b"TQ");
    }
}
