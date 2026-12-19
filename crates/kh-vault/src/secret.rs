//! Types that hold secret material.
//!
//! None of them implement `Display`, `Serialize` or `Clone`, and their `Debug`
//! output is a fixed placeholder, so a value or token cannot reach a log line,
//! an error message or a page by accident. Their memory is zeroed on drop.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

macro_rules! secret_string {
    ($(#[$doc:meta])* $name:ident, $label:literal) => {
        $(#[$doc])*
        pub struct $name(Zeroizing<String>);

        impl $name {
            /// Wraps a string. The caller must not keep another copy.
            #[must_use]
            pub fn new(value: String) -> Self {
                Self(Zeroizing::new(value))
            }

            /// Takes an already-zeroizing string without copying it.
            #[must_use]
            pub fn from_zeroizing(value: Zeroizing<String>) -> Self {
                Self(value)
            }

            /// The secret itself. Every call site is a place where it can leak, so keep them few.
            #[must_use]
            pub fn expose(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!($label, "(redacted)"))
            }
        }
    };
}

secret_string!(
    /// Keyholder's own vault token. It lives in a file outside `/data`.
    VaultToken,
    "VaultToken"
);
secret_string!(
    /// A loan token: it can read one key, a fixed number of times.
    LoanToken,
    "LoanToken"
);
secret_string!(
    /// A response-wrapping token that holds a freshly minted loan token.
    WrappingToken,
    "WrappingToken"
);
secret_string!(
    /// A secret value read from, or written to, the KV store.
    SecretValue,
    "SecretValue"
);

/// Reads a whole secret file, trimming one trailing newline, and refuses an empty one.
pub(crate) fn read_secret_file(path: &std::path::Path) -> std::io::Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(std::fs::read_to_string(path)?);
    let trimmed = raw.trim_end_matches(['\n', '\r']).len();
    raw.truncate(trimmed);
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        raw.zeroize();
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the token file must hold exactly one token",
        ));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_value() {
        let v = SecretValue::new("hunter2-marker".into());
        let t = LoanToken::new("s.marker-token".into());
        assert_eq!(format!("{v:?}"), "SecretValue(redacted)");
        assert!(!format!("{t:?} {v:#?}").contains("marker"));
    }
}
