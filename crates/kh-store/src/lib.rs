//! Keyholder's own database and event log.
//!
//! SQLite schema and migrations, the triggers that make ended loans and
//! decided requests immutable, and the append-only, hash-chained event log
//! with its verifier.
//!
//! Spec: sections 4.6 and 6.1.
