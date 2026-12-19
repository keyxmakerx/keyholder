//! Identifiers that end up in vault paths, entity aliases, token metadata and file names.
//!
//! Every one is validated strictly before it is used. This is load-bearing: the loan policy is a
//! template that puts the token's entity alias into a path. Alias names are matched
//! case-insensitively, so key ids are lower-case only (decision 0001). And HashiCorp Vault 1.21
//! treats a `*` that arrives through the template as a glob: a loan minted there for the alias
//! `k_*` reads every key.

use std::fmt;

use crate::error::VaultError;

/// A key id: `k_` followed by a lower-case ULID, parsed only in canonical form. It is the last
/// segment of the key's KV path and the entity alias its loan tokens carry, via `to_string()`.
pub use kh_core::id::KeyId;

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

    /// The alias rule is load-bearing for vault scope, so pin it here even though kh-core owns it.
    #[test]
    fn key_ids_are_strict() {
        let ok = KeyId::parse("k_01jfq2z8x3m4n5p6q7r8s9t0vw");
        assert_eq!(ok.map(|k| k.to_string()).ok().as_deref(), Some("k_01jfq2z8x3m4n5p6q7r8s9t0vw"));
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
