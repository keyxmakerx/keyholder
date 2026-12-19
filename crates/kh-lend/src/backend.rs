//! What the lending core needs from the vault and the token files, and from the clock.
//!
//! The lending core is written against these traits so that its rules can be tested without a
//! vault. `kh-server` implements [`Backend`] over `kh_vault::VaultClient` and
//! `kh_vault::tokenfile::TokenFiles`; the real-vault tests exercise that implementation.

use kh_core::id::{KeyId, LoanId, UseId};
use std::fmt;
use std::future::Future;

/// What the seal watcher last saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    /// Unsealed, reachable, and Keyholder's token is valid.
    Ready,
    /// Sealed.
    Sealed,
    /// Not answering, or Keyholder's token is not valid.
    Unreachable,
}

/// The terms a loan token is minted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintTerms {
    /// The one key it reads.
    pub key: KeyId,
    /// The loan, written into the token's metadata.
    pub loan: LoanId,
    /// Its number of uses.
    pub uses: u32,
    /// Its TTL in whole seconds: what is left of the loan, so the token never outlives it.
    pub ttl_secs: u32,
}

/// A minted, still-wrapped loan token.
#[derive(Debug)]
pub struct Minted<W> {
    /// The loan token's accessor. Stored before the token is unwrapped.
    pub accessor: String,
    /// The wrapped token.
    pub wrapped: W,
}

/// Why a vault call failed. The message never holds a value or a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFailure {
    /// What kind of failure.
    pub kind: FailureKind,
    /// For logs and events.
    pub message: String,
}

/// The kinds of vault failure the lending core tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// The vault is sealed.
    Sealed,
    /// The vault could not be reached, or the answer was lost. A call may or may not have taken
    /// effect.
    Unreachable,
    /// The vault refused the call.
    Refused,
    /// The issued token did not match what was approved. It was revoked if `revoked`.
    Mismatch {
        /// Whether the vault confirmed the revocation.
        revoked: bool,
    },
    /// The token file could not be written, read or deleted.
    TokenFile,
}

impl VaultFailure {
    /// A failure of `kind` with `message`.
    #[must_use]
    pub fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for VaultFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VaultFailure {}

/// A secret that can be looked at, briefly. Implementations zero their memory on drop and never
/// print themselves.
pub trait Expose {
    /// The secret.
    fn expose(&self) -> &str;
}

/// The vault and the token files, as the lending core uses them.
///
/// Every method that talks to the vault uses Keyholder's own token, except [`Backend::read`],
/// which sends exactly one request with the loan's token and so spends exactly one of its uses.
pub trait Backend: Send + Sync + 'static {
    /// A wrapped loan token.
    type Wrapped: Send;
    /// An unwrapped loan token.
    type Token: Send + Sync;
    /// A value read from the vault.
    type Value: Expose + Send;

    /// What the seal watcher last saw. Must not block.
    fn state(&self) -> VaultState;

    /// Writes a key's value, for a new key saved at approval.
    fn write_value(
        &self,
        key: KeyId,
        value: &str,
    ) -> impl Future<Output = Result<(), VaultFailure>> + Send;

    /// Mints a wrapped loan token through the loan role.
    fn mint(
        &self,
        terms: MintTerms,
    ) -> impl Future<Output = Result<Minted<Self::Wrapped>, VaultFailure>> + Send;

    /// Unwraps a minted token and checks it against `terms`: one policy, not renewable, an
    /// orphan, a service token, the uses, the TTL and the loan id. A mismatch must revoke it and
    /// return [`FailureKind::Mismatch`].
    fn unwrap_checked(
        &self,
        terms: MintTerms,
        accessor: &str,
        wrapped: Self::Wrapped,
    ) -> impl Future<Output = Result<Self::Token, VaultFailure>> + Send;

    /// Reads the key with the loan token: one request, one use.
    fn read(
        &self,
        token: &Self::Token,
        key: KeyId,
        use_id: UseId,
    ) -> impl Future<Output = Result<Self::Value, VaultFailure>> + Send;

    /// Revokes a token by accessor. An accessor the vault no longer knows is success.
    fn revoke(&self, accessor: &str) -> impl Future<Output = Result<(), VaultFailure>> + Send;

    /// Seals the vault.
    fn seal(&self) -> impl Future<Output = Result<(), VaultFailure>> + Send;

    /// Encrypts a loan token into its file.
    fn store_token(
        &self,
        loan: LoanId,
        accessor: &str,
        token: &Self::Token,
    ) -> Result<(), VaultFailure>;

    /// Reads a loan token back from its file.
    fn load_token(&self, loan: LoanId, accessor: &str) -> Result<Self::Token, VaultFailure>;

    /// Deletes a loan's token file. A missing file is success.
    fn delete_token(&self, loan: LoanId) -> Result<(), VaultFailure>;
}

/// Time, so tests can move it.
pub trait Clock: Send + Sync + 'static {
    /// Now, in Unix milliseconds.
    fn now_ms(&self) -> i64;
    /// The owner's local time now, in minutes from midnight, for ceiling hours.
    fn local_minute_of_day(&self) -> u16;
}

/// The system clock, with the owner's time zone as a fixed offset from UTC.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock {
    /// Minutes east of UTC.
    pub utc_offset_minutes: i32,
}

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        kh_store::now_ms()
    }

    fn local_minute_of_day(&self) -> u16 {
        minute_of_day(self.now_ms(), self.utc_offset_minutes)
    }
}

/// Minutes from midnight at `unix_ms`, `offset` minutes east of UTC.
#[must_use]
pub fn minute_of_day(unix_ms: i64, offset: i32) -> u16 {
    let minutes = unix_ms.div_euclid(60_000) + i64::from(offset);
    u16::try_from(minutes.rem_euclid(1440)).unwrap_or(0)
}
