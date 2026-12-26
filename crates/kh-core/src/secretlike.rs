//! Refusing notes that look like they hold a secret.
//!
//! `kh report` sends a note a person will read. The server redacts known
//! secret shapes too, but a note should never carry a secret in the first
//! place, so `kh` refuses one that looks like it does, before anything is
//! sent. `kh` keeps no values after a command ends, so it cannot compare the
//! note with the value it lent; it looks for shapes instead:
//!
//! - known token prefixes (`kh_`, `hvs.`, `ghp_`, `glpat-`, `sk-`, `xoxb-`,
//!   `AKIA`, a JWT's `eyJ`, …) and PEM blocks;
//! - `name=value` or `name: value` where the name says password, token,
//!   secret or key;
//! - any run of 20 or more token characters that mixes letters and digits,
//!   which is what generated keys look like and ordinary words do not.
//!
//! The message names the rule and the word's position, never the word.

/// Prefixes of well-known credential formats, compared case-sensitively.
const PREFIXES: &[&str] = &[
    "kh_",
    "hvs.",
    "hvb.",
    "hvr.",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AKIA",
    "ASIA",
    "eyJ",
    "AIza",
    "ya29.",
];

/// Names that say the value after them is a secret.
const SECRET_NAMES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "token",
    "secret",
    "apikey",
    "api_key",
    "api-key",
    "key",
    "auth",
    "authorization",
    "bearer",
    "credential",
    "credentials",
];

/// Whether a word is exactly one of Keyholder's own ids: a prefix from `id.rs` and 26 lower-case
/// Crockford base-32 characters. Agents cite their loans and requests in notes, so these are allowed.
fn is_keyholder_id(word: &str) -> bool {
    let Some((prefix, rest)) = word.split_once('_') else {
        return false;
    };
    matches!(
        prefix,
        "k" | "f" | "i" | "r" | "l" | "u" | "p" | "t" | "h" | "x" | "g" | "s" | "d" | "n" | "w"
    ) && rest.len() == 26
        && rest.starts_with(|c: char| ('0'..='7').contains(&c))
        && rest.chars().all(|c| {
            c.is_ascii_digit() || (c.is_ascii_lowercase() && !matches!(c, 'i' | 'l' | 'o' | 'u'))
        })
}

/// The longest run of token characters an ordinary word is allowed.
pub const MAX_PLAIN_RUN: usize = 19;

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | '_' | '-')
}

/// Whether `s` has a run of more than `max` characters accepted by `ok` that mixes letters and digits.
fn mixed_run(s: &str, max: usize, ok: impl Fn(char) -> bool) -> bool {
    let (mut run, mut letters, mut digits) = (0usize, false, false);
    for c in s.chars() {
        if ok(c) {
            run += 1;
            letters |= c.is_ascii_alphabetic();
            digits |= c.is_ascii_digit();
            if run > max && letters && digits {
                return true;
            }
        } else {
            (run, letters, digits) = (0, false, false);
        }
    }
    false
}

/// Whether a word is a known kind of token or looks like a generated key. `word` holds no `/`.
#[must_use]
pub fn is_token(word: &str) -> bool {
    has_known_prefix(word) || (!is_keyholder_id(word) && mixed_run(word, MAX_PLAIN_RUN, token_char))
}

fn has_known_prefix(word: &str) -> bool {
    PREFIXES
        .iter()
        .any(|p| word.starts_with(p) && word.len() > p.len() + 3)
}

/// Why the text looks like it holds a secret, or `None`.
#[must_use]
pub fn looks_secret(text: &str) -> Option<String> {
    if text.contains("-----BEGIN") {
        return Some("it holds a PEM block".into());
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    for (i, raw) in words.iter().enumerate() {
        let n = i + 1;
        let word =
            raw.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')'));
        if has_known_prefix(word) {
            return Some(format!("word {n} starts like a known token"));
        }
        if let Some((name, value)) = word.split_once(['=', ':']) {
            let name = name.trim_start_matches('-').to_ascii_lowercase();
            if !value.is_empty()
                && SECRET_NAMES
                    .iter()
                    .any(|s| name == *s || name.ends_with(&format!("_{s}")))
            {
                return Some(format!("word {n} looks like a secret assigned to a name"));
            }
        }
        // `password: x` or `Authorization: Bearer x`, split over two words.
        if let Some(name) = word.strip_suffix(':') {
            let name = name.to_ascii_lowercase();
            if SECRET_NAMES.contains(&name.as_str()) && words.get(i + 1).is_some() {
                let next = words[i + 1];
                let after =
                    if next.eq_ignore_ascii_case("bearer") || next.eq_ignore_ascii_case("basic") {
                        words.get(i + 2).copied()
                    } else {
                        Some(next)
                    };
                if after.is_some_and(|w| w.chars().count() >= 6) {
                    return Some(format!("words {n} and after look like a secret header"));
                }
            }
        }
        if is_keyholder_id(word) {
            continue;
        }
        // Base64 may hold `/`, so outside URLs a longer run that includes it counts too.
        if mixed_run(word, MAX_PLAIN_RUN, token_char)
            || (!word.contains("://")
                && mixed_run(word, MAX_PLAIN_RUN + 4, |c| token_char(c) || c == '/'))
        {
            return Some(format!("word {n} looks like a generated key"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_notes_pass() {
        for t in [
            "The forge answered 401 unauthorized to the push",
            "Grafana said the API key has no access to dashboards",
            "connection refused on port 5432 after the key was read",
            "the token was rejected with error code E1234 by the service",
            "https://forge.example.test/api/v1/repos answered 403",
            "internationalization-related failure in the upload step",
        ] {
            assert_eq!(looks_secret(t), None, "{t}");
        }
    }

    #[test]
    fn secret_shapes_are_refused() {
        for t in [
            "it failed with kh_abcdef123456",
            "tried hvs.CAESIJ0abcdefgh",
            "github said ghp_16C7e42F292c6912E7710c838347Ae178B4a rejected",
            "the value was s3cr3tV4lue9aBcDeFgHiJkL",
            "got 401 using password=hunter2",
            "sent --api-key=zzzzzzzz",
            "Authorization: Bearer abcdef12345",
            "password: correcthorse",
            "-----BEGIN OPENSSH PRIVATE KEY----- was refused",
            "eyJhbGciOiJIUzI1NiJ9.e30.x was refused",
        ] {
            assert!(looks_secret(t).is_some(), "{t}");
        }
    }

    #[test]
    fn keyholder_ids_may_be_cited() {
        for p in "kfirlupthxgsdnw".chars() {
            assert!(!is_token(&format!("{p}_01jfz3q8w2k7m4n6p8r0s2t4v8")), "{p}");
        }
        assert!(is_token("z_01jfz3q8w2k7m4n6p8r0s2t4v8"));
        assert_eq!(
            looks_secret(
                "loan l_01jfz3q8w2k7m4n6p8r0s2t4v7 for request r_01jfz3q8w2k7m4n6p8r0s2t4v6 got 401"
            ),
            None
        );
        assert_eq!(
            looks_secret("key k_01jfz3q8w2k7m4n6p8r0s2t4v8, (u_01jfz3q8w2k7m4n6p8r0s2t4va) failed"),
            None
        );
        // Only the exact shape: other prefixes, upper case, wrong length or letters outside Crockford.
        for t in [
            "z_01jfz3q8w2k7m4n6p8r0s2t4v7 failed",
            "l_01JFZ3Q8W2K7M4N6P8R0S2T4V7 failed",
            "l_01jfz3q8w2k7m4n6p8r0s2t4v7a failed",
            "l_01jfz3q8w2k7m4n6p8r0s2t4vu failed",
            "l_91jfz3q8w2k7m4n6p8r0s2t4v7 failed",
            "l_01jfz3q8w2k7m4n6p8r0s2t4v7xyz123abc failed",
        ] {
            assert!(looks_secret(t).is_some(), "{t}");
        }
    }

    #[test]
    fn the_reason_never_holds_the_word() {
        let r = looks_secret("failed with s3cr3tV4lue9aBcDeFgHiJkL today").unwrap();
        assert!(!r.contains("s3cr3t"));
        assert_eq!(r, "word 3 looks like a generated key");
    }
}
