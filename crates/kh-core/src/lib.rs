//! Domain logic for Keyholder, with no I/O.
//!
//! This crate holds the types and pure rules that every other crate shares:
//! keys and their exposure tier, AI identities and their ceilings, requests,
//! loans, the ceiling check, the flood brakes, and validation of every piece
//! of text an AI writes. Keeping it free of I/O lets it be unit-tested and
//! fuzzed exhaustively.
//!
//! Spec: sections 3, 4.3 and 6.2.

pub mod activity;
pub mod broker;
pub mod ceiling;
pub mod desk;
pub mod event;
pub mod id;
pub mod model;
pub mod net;
#[cfg(target_os = "linux")]
pub mod quiet;
pub mod redact;
pub mod root;
pub mod secretlike;
pub mod text;
pub mod watch;

pub use ceiling::{Ask, Asked, Ceiling, Hours, KeyFacts, Refusal, Scope, Verdict};
pub use event::{Actor, Anchor, ChainError, ChainRecord, EventHash, EventKind, Head, Verifier};
pub use id::{
    FolderId, FolderLoanId, HostId, IdError, IdentityId, KeyId, LoanId, PersonId, RequestId,
    RootRunId, TokenId, Ulid, UseId,
};
pub use model::{ExposureTier, KeyKind, LoanEnd, LoanState, RequestState, Terms};
pub use net::Net;
pub use text::{AiText, TextError, TextField};
