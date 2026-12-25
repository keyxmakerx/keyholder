//! The OpenBao (and HashiCorp Vault) client.
//!
//! Owns every call Keyholder makes to the vault: minting loan tokens through
//! the one loan role, checking that an issued token matches what was approved,
//! revoking by accessor, the seal watcher, the layout and drift checks, and
//! the encrypted per-loan token files.
//!
//! The design is decision 0001 (`docs/decisions/0001-per-key-loans-without-policy-writes.md`):
//! Keyholder never writes policies, loans carry one templated policy keyed on the token's entity
//! alias, loan tokens are verified by accessor, and one use is exactly one request.
//!
//! Spec: sections 4.5, 4.7, 5 and 6.1. Threat model: `docs/threat-model.md`.

pub mod auditlog;
mod client;
mod config;
pub mod drift;
mod error;
pub mod health;
pub mod init;
pub mod layout;
mod loan;
mod mark;
mod reader;
mod secret;
pub mod snapshot;
pub mod tokenfile;
pub mod unseal;

pub use client::VaultClient;
pub use config::VaultConfig;
pub use error::VaultError;
/// The ids kh-vault takes, from kh-core: `KeyId` is the entity alias and the last path segment,
/// `LoanId` goes into `meta.loan` and the token file name, `UseId` into `X-Keyholder-Use`.
pub use kh_core::id::{KeyId, LoanId, UseId};
pub use loan::{
    Accessor, IssuedLoan, LoanTerms, MAX_TTL, MAX_USES, MIN_TTL, Revoked, TokenInfo, WrappedLoan,
};
pub use mark::Mark;
pub use reader::LoanReader;
pub use secret::{LoanToken, SecretValue, VaultToken, WrappingToken};
