//! Small helpers shared by every module.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore as _;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

pub fn now_rfc3339() -> String {
    rfc3339(now())
}

pub fn parse_rfc3339(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rng().fill_bytes(&mut b);
    b
}

pub fn b64url(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// An id with a prefix, such as `pk_01J…`.
pub fn new_id(prefix: &str) -> String {
    format!(
        "{prefix}_{}",
        ulid::Ulid::generate().to_string().to_ascii_lowercase()
    )
}

/// Crockford base32 without the letters that look like digits.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A human-typable code: `groups` groups of four Crockford base32 characters, 20 bits each.
pub fn human_code(groups: usize) -> String {
    let mut out = String::new();
    for g in 0..groups {
        if g > 0 {
            out.push('-');
        }
        let b: [u8; 4] = random_bytes();
        for c in b {
            out.push(CROCKFORD[(c & 31) as usize] as char);
        }
    }
    out
}

/// Normalises what a person typed: upper case, `O` read as `0`, `I` and `L` as `1`, spaces and dashes removed.
pub fn normalise_code(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

/// Bounded, single-line text from a person or an agent, without control, zero-width or direction characters.
pub fn clean_line(s: &str, max_chars: usize) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > max_chars {
        return None;
    }
    let bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}' | '\u{061C}')
    };
    (!t.chars().any(bad)).then(|| t.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_normalise() {
        let c = human_code(4);
        assert_eq!(c.len(), 19);
        assert_eq!(normalise_code(&c.to_lowercase()), c.replace('-', ""));
        assert_eq!(normalise_code("o1l i"), "0111");
    }

    #[test]
    fn clean_lines() {
        assert_eq!(clean_line("  Kim  ", 64).as_deref(), Some("Kim"));
        assert!(clean_line("", 64).is_none());
        assert!(clean_line("a\nb", 64).is_none());
        assert!(clean_line("a\u{202E}b", 64).is_none());
        assert!(clean_line("a\u{200B}b", 64).is_none());
        assert!(clean_line(&"x".repeat(65), 64).is_none());
    }
}
