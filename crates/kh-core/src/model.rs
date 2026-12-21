//! The kinds and states that the store and the server share.
//!
//! Each enum has a fixed lower-case string form. That form is what the
//! database stores and what its `CHECK` constraints list, so the two must be
//! changed together; a test in `kh-store` checks they match.

use serde::{Deserialize, Serialize};

macro_rules! string_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $s:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord,
            ::serde::Serialize, ::serde::Deserialize,
        )]
        pub enum $name {
            $($(#[$vdoc])* #[serde(rename = $s)] $variant),+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The stored string form.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $s),+ }
            }

            /// Parses the stored string form.
            #[must_use]
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($s => Some(Self::$variant),)+ _ => None }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

pub(crate) use string_enum;

string_enum!(
    /// How much a loan of this key gives away. See `docs/threat-model.md`.
    ///
    /// The order is from least to most exposed, so a ceiling can say "at most
    /// Minted" with a comparison.
    ExposureTier {
        /// Keyholder or a proxy beside it adds the credential to the outbound
        /// request. The agent never sees the value.
        Brokered => "brokered",
        /// An issuer mints a short-lived, narrow credential for this loan and
        /// destroys it at take-back or expiry.
        Minted => "minted",
        /// A static value. No route hands one to an agent any more; keys of
        /// this tier wait for the broker, and keys lent with 0.1.0 betas,
        /// when they were handed out, should be rotated.
        Exposed => "exposed",
    }
);

string_enum!(
    /// What sort of credential a key holds. Spec 3.
    KeyKind {
        /// A password on its own.
        Password => "password",
        /// A username and password pair.
        Login => "login",
        /// An API key.
        ApiKey => "api_key",
        /// A bearer or access token.
        Token => "token",
        /// An SSH private key.
        SshKey => "ssh_key",
        /// A certificate with its private key.
        Certificate => "certificate",
        /// A `.env` blob.
        Env => "env",
        /// Free text.
        Text => "text",
    }
);

string_enum!(
    /// Where a request is. Every state but `pending` is final.
    RequestState {
        /// Waiting for a person.
        Pending => "pending",
        /// A person approved it; a loan was made.
        Approved => "approved",
        /// A person declined it.
        Declined => "declined",
        /// The ceiling refused it before it reached a person.
        Refused => "refused",
        /// The identity cancelled it.
        Cancelled => "cancelled",
        /// Nobody answered in time, or it was swept by "shut it all down".
        Expired => "expired",
    }
);

impl RequestState {
    /// Whether the request has been decided and can never change again.
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

string_enum!(
    /// Where a loan is. `ended` is final.
    LoanState {
        /// Being set up: the row and event exist, the token is not yet checked.
        Issuing => "issuing",
        /// Usable.
        Active => "active",
        /// Held: the read limit was hit, or the identity was paused.
        Paused => "paused",
        /// Over. See [`LoanEnd`] for why.
        Ended => "ended",
    }
);

string_enum!(
    /// Why a loan ended.
    LoanEnd {
        /// Its time ran out.
        Expired => "expired",
        /// Its last use was spent.
        Spent => "spent",
        /// A person took it back.
        TakenBack => "taken_back",
        /// The identity gave it back early.
        Returned => "returned",
        /// "Shut it all down", a canary or a flood brake.
        Shutdown => "shutdown",
        /// The vault issued a token that did not match what was approved, or
        /// the token could not be stored. It was revoked.
        Lost => "lost",
    }
);

/// The terms of a request or a loan: how long and how many uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terms {
    /// How long the loan lasts, in seconds.
    pub duration_secs: u32,
    /// How many reads the loan allows.
    pub uses: u32,
}

impl Terms {
    /// Terms with at least one second and at least one use.
    #[must_use]
    pub fn new(duration_secs: u32, uses: u32) -> Option<Self> {
        (duration_secs > 0 && uses > 0).then_some(Self {
            duration_secs,
            uses,
        })
    }

    /// Whether `self` is no more than `other` on every axis.
    #[must_use]
    pub fn within(self, other: Self) -> bool {
        self.duration_secs <= other.duration_secs && self.uses <= other.uses
    }
}
