//! Identifiers that end up in vault paths, entity aliases, token metadata and file names.
//!
//! Every one is validated strictly before it is used. This is load-bearing: the loan policy is a
//! template that puts the token's entity alias into a path. Alias names are matched
//! case-insensitively, so key ids are lower-case only (decision 0001). And HashiCorp Vault 1.21
//! treats a `*` that arrives through the template as a glob: a loan minted there for the alias
//! `k_*` reads every key.

use std::fmt;

use crate::error::VaultError;

/// Crockford base32, the ULID alphabet, in lower case.
const ULID_ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";

fn is_ulid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 26
        // The first character carries only 3 bits, so a valid ULID starts with 0 to 7.
        && matches!(b[0], b'0'..=b'7')
        && b.iter().all(|c| ULID_ALPHABET.contains(c))
}

/// A key id: `k_` followed by a lower-case ULID. It is the last segment of the key's KV path and
/// the entity alias its loan tokens carry.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// Parses a key id, refusing anything that is not exactly `k_` plus a ULID.
    ///
    /// # Errors
    /// [`VaultError::InvalidId`] for anything else.
    pub fn parse(s: &str) -> Result<Self, VaultError> {
        match s.strip_prefix("k_") {
            Some(rest) if is_ulid(rest) => Ok(Self(s.to_owned())),
            _ => Err(VaultError::InvalidId("key")),
        }
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.0)
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

macro_rules! opaque_id {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            /// Parses an id of 1 to 64 ASCII letters, digits, `_` or `-`.
            ///
            /// # Errors
            /// [`VaultError::InvalidId`] for anything else.
            pub fn parse(s: &str) -> Result<Self, VaultError> {
                let ok = (1..=64).contains(&s.len())
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
                if ok { Ok(Self(s.to_owned())) } else { Err(VaultError::InvalidId($what)) }
            }

            /// The id as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

opaque_id!(
    /// A loan's id, as Keyholder's database knows it. It goes into the token's `meta.loan`, which
    /// is how the vault's audit log is matched to Keyholder's events, and names the token file.
    LoanRef,
    "loan"
);
opaque_id!(
    /// One use's id. It is sent in the `X-Keyholder-Use` header, which the audit device records.
    UseRef,
    "use"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ids_are_strict() {
        assert!(KeyId::parse("k_01jfq2z8x3m4n5p6q7r8s9t0vw").is_ok());
        for bad in [
            "",
            "k_",
            "k_*",
            "k_a",
            "K_01jfq2z8x3m4n5p6q7r8s9t0vw",
            "k_01JFQ2Z8X3M4N5P6Q7R8S9T0VW",
            "k_01Jfq2z8x3m4n5p6q7r8s9t0vw",
            "k_81jfq2z8x3m4n5p6q7r8s9t0vw",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vi",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vwx",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v/",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v*",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v+",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vw\n",
            "../k_01jfq2z8x3m4n5p6q7r8s9t0v",
        ] {
            assert!(KeyId::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn opaque_ids_have_no_path_characters() {
        assert!(LoanRef::parse("l_01JFQ2Z8X3M4N5P6Q7R8S9T0VW").is_ok());
        for bad in ["", "a/b", "..", "a.b", "a b", "a\0", &"x".repeat(65)] {
            assert!(LoanRef::parse(bad).is_err(), "{bad:?} must be refused");
            assert!(UseRef::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }
}
