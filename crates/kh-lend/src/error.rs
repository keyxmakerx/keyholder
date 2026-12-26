//! The lending core's errors, each with the stable API code from `docs/api/openapi.yaml`.

use crate::backend::VaultFailure;
use kh_core::broker::{Denied, Invalid};
use kh_core::ceiling::{ApprovalError, Refusal};
use kh_core::id::{RequestId, RootRunId};
use kh_core::text::TextError;
use kh_store::StoreError;

/// Why lending is stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    /// The vault is sealed.
    Sealed,
    /// The vault cannot be reached, or Keyholder's token is not valid.
    VaultUnreachable,
    /// Someone pressed "Shut it all down" and nobody has reopened lending.
    ShutDown,
    /// Take-backs are still waiting for the vault.
    RevocationsPending,
    /// The drift check found the vault's layout changed, and no person has acknowledged it.
    VaultDrift,
    /// The vault's log shows a read or a loan token that was never approved, or the log can no
    /// longer be matched, and no person has acknowledged it.
    AuditMismatch,
    /// Keyholder's own event log was changed, or is not the one the outside copy knows, and no
    /// person has acknowledged it.
    LogMismatch,
    /// This database is older than the one the vault knows, and nobody has run `keyholder restored`.
    StoreBehind,
    /// Since Keyholder started, its database was not compared with the vault's note yet.
    StoreUnchecked,
}

impl Halt {
    /// The API's `halted.reason`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::VaultUnreachable => "vault_unreachable",
            Self::ShutDown => "shut_down",
            Self::RevocationsPending => "revocations_pending",
            Self::VaultDrift => "vault_drift",
            Self::AuditMismatch => "audit_mismatch",
            Self::LogMismatch => "log_mismatch",
            Self::StoreBehind => "database_behind",
            Self::StoreUnchecked => "database_unchecked",
        }
    }

    /// A sentence for a person.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Sealed => "the vault is sealed; nothing is lent until it is unsealed",
            Self::VaultUnreachable => "the vault cannot be reached; nothing is lent until it is",
            Self::ShutDown => "lending was shut down; a person must reopen it",
            Self::RevocationsPending => {
                "take-backs are still waiting for the vault; nothing is lent until they finish"
            }
            Self::VaultDrift => {
                "the vault's policies or settings changed; nothing is lent until a person checks it"
            }
            Self::AuditMismatch => {
                "the vault's log does not match what was approved; nothing is lent until a person checks it"
            }
            Self::LogMismatch => {
                "Keyholder's own log was changed; nothing is lent until a person checks it"
            }
            Self::StoreBehind => {
                "Keyholder's database is an older copy; nothing is lent until the owner runs keyholder restored"
            }
            Self::StoreUnchecked => {
                "Keyholder has not yet checked that its database is the newest; nothing is lent until it has"
            }
        }
    }
}

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum LendError {
    /// A piece of AI-written text was refused.
    #[error("{error}")]
    InvalidText {
        /// The rule it broke.
        error: TextError,
        /// For a command line, which argument.
        argv_index: Option<usize>,
    },
    /// A number or shape in the input is out of range.
    #[error("{0}")]
    BadInput(&'static str),
    /// The ceiling refused the request. The request was stored as refused.
    #[error("{refusal}")]
    Refused {
        /// The rule.
        refusal: Refusal,
        /// The stored request.
        request: RequestId,
    },
    /// The root policy refused a run, here or at the machine.
    #[error("{why}")]
    RootRefused {
        /// A stable name for the rule.
        rule: String,
        /// The rule in words.
        why: String,
        /// The stored request, if the machine may speak for that identity.
        request: Option<RootRunId>,
    },
    /// The identity is paused.
    #[error("this identity is paused; a person must resume it")]
    IdentityPaused {
        /// When, in Unix milliseconds.
        at_ms: i64,
        /// Why.
        reason: String,
    },
    /// No such request or loan for this caller.
    #[error("not found")]
    NotFound,
    /// The request is already decided.
    #[error("the request is already decided")]
    RequestDecided,
    /// The loan has already ended.
    #[error("the loan has already ended")]
    LoanEnded,
    /// The loan already has its "didn't work" report.
    #[error("this loan was already reported")]
    AlreadyReported,
    /// The access that the AI says something about isn't over.
    #[error("that access isn't over yet; say what it was for when it is")]
    NotOver,
    /// It ended too long ago.
    #[error("that access ended over an hour ago, so nothing more can be said about it")]
    TooLate,
    /// The AI already said what it was for.
    #[error("you already said what that access was for")]
    AlreadySaid,
    /// A retry named a request with no open retry invitation for this identity.
    #[error("no retry was invited for that request, or the invitation has expired or been used")]
    RetryNotInvited,
    /// A read named a key with no usable loan, a key that does not exist, or a canary.
    #[error("this identity has no usable loan for that key")]
    NoUsableLoan,
    /// A read named a loan that is issuing, ended or spent.
    #[error("that loan cannot be read now")]
    LoanNotUsable,
    /// A read named a paused loan.
    #[error("that loan is paused; a person must let it go on")]
    LoanPaused {
        /// Why.
        reason: String,
    },
    /// A loan with no destination, which the broker cannot use.
    #[error("this key has no destination yet, so it cannot be used through the broker")]
    NoDestination,
    /// The key's destination refuses a brokered request.
    #[error("{0}")]
    RequestNotAllowed(Denied),
    /// A destination that does not fit the key.
    #[error("{0}")]
    Destination(Invalid),
    /// Lending is stopped.
    #[error("{}", .0.message())]
    Halted(Halt),
    /// The machine says that recording has stopped there, or hasn't said lately that it works.
    #[error(
        "what the accounts on this machine do isn't known to be recorded, so nothing starts there"
    )]
    NotRecorded,
    /// The identity sent too many new SSH keys.
    #[error("too many new SSH keys in one day; use the one you have")]
    TooManyKeys,
    /// An approver's terms were refused.
    #[error("{0}")]
    Approval(ApprovalError),
    /// The step-up's terms no longer match the records.
    #[error("the request changed since the passkey tap; look again and approve again")]
    TermsChanged,
    /// The vault failed after the use was recorded, or while issuing.
    #[error("the vault failed: {0}")]
    Vault(VaultFailure),
    /// The database failed.
    #[error("{0}")]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for LendError {
    fn from(e: sqlx::Error) -> Self {
        Self::Store(StoreError::Db(e))
    }
}

impl LendError {
    /// The API's error `code`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidText { .. } => "invalid_text",
            Self::BadInput(_) | Self::Destination(_) | Self::Approval(_) | Self::TermsChanged => {
                "bad_request"
            }
            Self::Refused { .. } | Self::RootRefused { .. } => "refused",
            Self::IdentityPaused { .. } => "identity_paused",
            Self::NotFound => "not_found",
            Self::RequestDecided => "request_decided",
            Self::LoanEnded => "loan_ended",
            Self::AlreadyReported => "already_reported",
            Self::NotOver => "not_over",
            Self::TooLate => "too_late",
            Self::AlreadySaid => "already_said",
            Self::RetryNotInvited => "retry_not_invited",
            Self::NoUsableLoan => "no_usable_loan",
            Self::LoanNotUsable => "loan_not_usable",
            Self::LoanPaused { .. } => "loan_paused",
            Self::NoDestination => "no_destination",
            Self::RequestNotAllowed(d) => d.rule(),
            Self::Halted(_) => "lending_halted",
            Self::NotRecorded => "recording_stopped",
            Self::TooManyKeys => "rate_limited",
            Self::Vault(_) => "vault_failed",
            Self::Store(_) => "internal",
        }
    }

    /// The HTTP status the API answers with.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::BadInput(_) | Self::Destination(_) | Self::Approval(_) | Self::TermsChanged => {
                400
            }
            Self::Refused { .. }
            | Self::RootRefused { .. }
            | Self::IdentityPaused { .. }
            | Self::RequestNotAllowed(_) => 403,
            Self::NotFound => 404,
            Self::RequestDecided
            | Self::LoanEnded
            | Self::AlreadyReported
            | Self::NotOver
            | Self::TooLate
            | Self::AlreadySaid
            | Self::RetryNotInvited
            | Self::NoUsableLoan
            | Self::NoDestination
            | Self::LoanNotUsable
            | Self::NotRecorded
            | Self::LoanPaused { .. } => 409,
            Self::InvalidText { .. } => 422,
            Self::TooManyKeys => 429,
            Self::Vault(_) => 502,
            Self::Halted(_) => 503,
            Self::Store(_) => 500,
        }
    }
}

impl From<TextError> for LendError {
    fn from(error: TextError) -> Self {
        Self::InvalidText {
            error,
            argv_index: None,
        }
    }
}
