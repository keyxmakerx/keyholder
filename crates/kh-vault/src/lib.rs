//! The OpenBao (and HashiCorp Vault) client.
//!
//! Owns every call Keyholder makes to the vault: minting loan tokens through
//! the one loan role, checking that an issued token matches what was approved,
//! revoking by accessor, the seal watcher, the layout and drift checks, and
//! the encrypted per-loan token files.
//!
//! Spec: sections 4.5, 4.7, 5 and 6.1. Threat model: `docs/threat-model.md`.
