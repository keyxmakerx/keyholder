//! Identifiers: a short type prefix followed by a ULID.
//!
//! Key ids are the most important: a key id becomes the OpenBao entity alias
//! of every loan token for that key, and the fixed loan policy turns that
//! alias into the one path the token may read (decision 0001). OpenBao matches
//! alias names without regard to case, so an id is accepted only in its exact
//! canonical form: the prefix, then 26 lower-case Crockford base32 characters
//! whose first character is `0` to `7`. Nothing is normalised. Upper case, the
//! letters `i`, `l`, `o` and `u`, padding, whitespace and any other character
//! are refused.
//!
//! This module does no I/O. To make a new id, the caller supplies the time and
//! the random bytes; see [`Ulid::from_parts`].

use std::fmt;

/// The Crockford base32 alphabet, in value order.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Length of a ULID in characters.
pub const ULID_LEN: usize = 26;

/// The largest timestamp a ULID can hold: 48 bits of milliseconds.
pub const MAX_ULID_MS: u64 = (1 << 48) - 1;

/// Why a string is not a valid id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdError {
    /// The string does not start with the expected prefix.
    WrongPrefix,
    /// The part after the prefix is not 26 characters long.
    WrongLength,
    /// A character is not lower-case Crockford base32.
    BadCharacter,
    /// The first character is above `7`, so the value would not fit in 128 bits.
    Overflow,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongPrefix => "the id has the wrong prefix",
            Self::WrongLength => "the id has the wrong length",
            Self::BadCharacter => {
                "the id holds a character that is not lower-case Crockford base32"
            }
            Self::Overflow => "the id is out of range",
        })
    }
}

impl std::error::Error for IdError {}

/// A 128-bit ULID: 48 bits of Unix time in milliseconds, then 80 random bits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ulid(u128);

impl Ulid {
    /// Builds a ULID from a time and 80 random bits.
    ///
    /// Returns `None` if `unix_ms` does not fit in 48 bits.
    #[must_use]
    pub fn from_parts(unix_ms: u64, random: [u8; 10]) -> Option<Self> {
        if unix_ms > MAX_ULID_MS {
            return None;
        }
        let mut r: u128 = 0;
        for b in random {
            r = (r << 8) | u128::from(b);
        }
        Some(Self((u128::from(unix_ms) << 80) | r))
    }

    /// The timestamp part, in Unix milliseconds.
    #[must_use]
    pub fn unix_ms(self) -> u64 {
        // The shift leaves at most 48 bits, so this never truncates.
        u64::try_from(self.0 >> 80).unwrap_or(u64::MAX)
    }

    /// The raw 128-bit value.
    #[must_use]
    pub fn to_u128(self) -> u128 {
        self.0
    }

    /// Writes the 26-character canonical form.
    #[must_use]
    pub fn encode(self) -> [u8; ULID_LEN] {
        let mut out = [0u8; ULID_LEN];
        let mut v = self.0;
        for slot in out.iter_mut().rev() {
            *slot = ALPHABET[(v & 0x1f) as usize];
            v >>= 5;
        }
        out
    }

    /// Parses exactly 26 canonical characters.
    ///
    /// # Errors
    ///
    /// Returns an [`IdError`] for any input that is not canonical.
    pub fn decode(s: &str) -> Result<Self, IdError> {
        let bytes = s.as_bytes();
        if bytes.len() != ULID_LEN {
            return Err(IdError::WrongLength);
        }
        let mut v: u128 = 0;
        for (i, &c) in bytes.iter().enumerate() {
            let d = decode_char(c).ok_or(IdError::BadCharacter)?;
            if i == 0 && d > 7 {
                return Err(IdError::Overflow);
            }
            v = (v << 5) | u128::from(d);
        }
        Ok(Self(v))
    }
}

impl fmt::Debug for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ulid({self})")
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let enc = self.encode();
        // The alphabet is ASCII, so this cannot fail.
        f.write_str(std::str::from_utf8(&enc).map_err(|_| fmt::Error)?)
    }
}

fn decode_char(c: u8) -> Option<u8> {
    let d = match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'h' => c - b'a' + 10,
        b'j' | b'k' => c - b'j' + 18,
        b'm' | b'n' => c - b'm' + 20,
        b'p'..=b't' => c - b'p' + 22,
        b'v'..=b'z' => c - b'v' + 27,
        _ => return None,
    };
    Some(d)
}

macro_rules! prefixed_id {
    ($(#[$doc:meta])* $name:ident, $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Ulid);

        impl $name {
            /// The prefix that every id of this type starts with.
            pub const PREFIX: &'static str = $prefix;
            /// The full length of the id in characters.
            pub const LEN: usize = $prefix.len() + ULID_LEN;

            /// Wraps a ULID.
            #[must_use]
            pub fn from_ulid(ulid: Ulid) -> Self {
                Self(ulid)
            }

            /// Builds a new id from a time and 80 random bits.
            #[must_use]
            pub fn from_parts(unix_ms: u64, random: [u8; 10]) -> Option<Self> {
                Ulid::from_parts(unix_ms, random).map(Self)
            }

            /// The ULID inside.
            #[must_use]
            pub fn ulid(self) -> Ulid {
                self.0
            }

            /// Parses the canonical form, refusing anything else.
            ///
            /// # Errors
            ///
            /// Returns an [`IdError`] for any input that is not canonical.
            pub fn parse(s: &str) -> Result<Self, IdError> {
                let rest = s.strip_prefix($prefix).ok_or(IdError::WrongPrefix)?;
                Ulid::decode(rest).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", $prefix, self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl std::str::FromStr for $name {
            type Err = IdError;
            fn from_str(s: &str) -> Result<Self, IdError> {
                Self::parse(s)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                Self::parse(&s).map_err(serde::de::Error::custom)
            }
        }
    };
}

prefixed_id!(
    /// A key: `k_` plus a ULID. This string is the OpenBao entity alias of
    /// every loan token for the key, so it must match the loan role's
    /// `allowed_entity_aliases = "k_*"` and contain no `*` or `/`.
    KeyId,
    "k_"
);
prefixed_id!(
    /// A person who logs in: an owner or approver. `p_` plus a ULID.
    PersonId,
    "p_"
);
prefixed_id!(
    /// A folder of keys: `f_` plus a ULID.
    FolderId,
    "f_"
);
prefixed_id!(
    /// An AI identity: `i_` plus a ULID.
    IdentityId,
    "i_"
);
prefixed_id!(
    /// A request: `r_` plus a ULID.
    RequestId,
    "r_"
);
prefixed_id!(
    /// A loan: `l_` plus a ULID. It goes into the loan token's metadata so
    /// the vault's audit lines can be matched with Keyholder's events.
    LoanId,
    "l_"
);
prefixed_id!(
    /// One use of a loan: `u_` plus a ULID.
    UseId,
    "u_"
);
prefixed_id!(
    /// One bearer token of an AI identity: `t_` plus a ULID. It names the token in events and on
    /// screens; it is not the token.
    TokenId,
    "t_"
);

prefixed_id!(
    /// A machine with a root helper.
    HostId,
    "h_"
);
prefixed_id!(
    /// One request to run something as root.
    RootRunId,
    "x_"
);
prefixed_id!(
    /// One request for a folder on a machine, and the loan it becomes.
    FolderLoanId,
    "g_"
);
prefixed_id!(
    /// One request to log in to a machine over SSH, and the visit it becomes.
    SshVisitId,
    "s_"
);
prefixed_id!(
    /// One request to deliver a key's value to a service, and the delivery it becomes.
    DeliveryId,
    "d_"
);
prefixed_id!(
    /// Something that the watcher found (decision 0008).
    FindingId,
    "n_"
);
prefixed_id!(
    /// One review of what an AI did (decision 0008).
    ReviewId,
    "w_"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let id = KeyId::from_parts(1_766_160_000_000, [7; 10]).unwrap();
        let s = id.to_string();
        assert_eq!(s.len(), KeyId::LEN);
        assert!(s.starts_with("k_"));
        assert_eq!(KeyId::parse(&s).unwrap(), id);
        assert_eq!(id.ulid().unix_ms(), 1_766_160_000_000);
    }

    #[test]
    fn known_vector() {
        // Zero and the largest value.
        assert_eq!(Ulid(0).to_string(), "00000000000000000000000000");
        assert_eq!(Ulid(u128::MAX).to_string(), "7zzzzzzzzzzzzzzzzzzzzzzzzz");
        assert_eq!(
            Ulid::decode("7zzzzzzzzzzzzzzzzzzzzzzzzz").unwrap(),
            Ulid(u128::MAX)
        );
        assert_eq!(
            Ulid::decode("8zzzzzzzzzzzzzzzzzzzzzzzzz"),
            Err(IdError::Overflow)
        );
    }

    #[test]
    fn refuses_non_canonical() {
        let good = "k_01jfz8x4tq0000000000000000";
        assert!(KeyId::parse(good).is_ok());
        for bad in [
            "k_01JFZ8X4TQ0000000000000000", // upper case: aliases are case-insensitive
            "k_01jfz8x4tq000000000000000A", // one upper-case letter
            "K_01jfz8x4tq0000000000000000", // prefix case
            "k_01jfz8x4tq000000000000000",  // short
            "k_01jfz8x4tq00000000000000000", // long
            "k_01jfz8x4tq000000000000000i", // i is not Crockford
            "k_01jfz8x4tq000000000000000l",
            "k_01jfz8x4tq000000000000000o",
            "k_01jfz8x4tq000000000000000u",
            "k_01jfz8x4tq00000000000000*",
            "k_01jfz8x4tq0000000000000/00",
            "k_*",
            "k_01jfz8x4tq000000000000000\u{0660}",
            " k_01jfz8x4tq0000000000000000",
            "l_01jfz8x4tq0000000000000000", // another type's prefix
            "",
        ] {
            assert!(KeyId::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn every_char_round_trips() {
        for (v, &c) in ALPHABET.iter().enumerate() {
            assert_eq!(decode_char(c), Some(v as u8));
        }
        for c in 0..=255u8 {
            if !ALPHABET.contains(&c) {
                assert_eq!(decode_char(c), None, "{c}");
            }
        }
    }

    #[test]
    fn time_bounds() {
        assert!(Ulid::from_parts(MAX_ULID_MS, [0xff; 10]).is_some());
        assert!(Ulid::from_parts(MAX_ULID_MS + 1, [0; 10]).is_none());
    }

    #[test]
    fn serde_is_strict() {
        let id = KeyId::from_parts(1, [1; 10]).unwrap();
        let j = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<KeyId>(&j).unwrap(), id);
        assert!(serde_json::from_str::<KeyId>("\"k_x\"").is_err());
    }
}
