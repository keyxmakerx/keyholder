//! Passkeys: registration, usernameless login, and step-up bound to the exact terms.

pub mod actions;
pub mod alert_actions;
pub mod lend_actions;
pub mod people;
pub mod routes;
pub mod stepup;
pub mod token_actions;
pub mod vault_actions;

pub use kh_proof::passkey;
