//! Domain logic for Keyholder, with no I/O.
//!
//! This crate holds the types and pure rules that every other crate shares:
//! keys and their exposure tier, AI identities and their ceilings, requests,
//! loans, the ceiling check, the flood brakes, and validation of every piece
//! of text an AI writes. Keeping it free of I/O lets it be unit-tested and
//! fuzzed exhaustively.
//!
//! Spec: sections 3, 4.3 and 6.2.
