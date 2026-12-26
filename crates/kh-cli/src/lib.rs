//! `kh`, the client that AI agents use to ask for loans of keys.
//!
//! The binary in `main.rs` is a thin wrapper over this library, so that the
//! parts that matter (the transport rules and the output cleaning) can be
//! tested on their own.
//!
//! Spec: sections 4.3, 4.4 and 5 ("Private network").
//!
//! The rules this crate keeps:
//!
//! - **No command receives a value.** Keyholder never hands a stored secret
//!   to an agent, and `kh` has no route that could carry one.
//! - **The agent's token goes to Keyholder and its broker only.** `kh git`
//!   answers git's question for a credential for the broker's origin and for
//!   no other.
//! - **Plain HTTP only to loopback or private ranges**, checked on every
//!   address the name resolves to, and the connection is pinned to those
//!   addresses. No proxies and no redirects, ever: either would hand the
//!   bearer token to someone else.

pub mod api;
pub mod broker;
pub mod config;
pub mod deliver;
pub mod duration;
pub mod error;
pub mod folder;
pub mod output;
pub mod secret;
pub use kh_core::secretlike;
pub mod ssh;
pub mod sudo;
pub mod transport;
pub mod used;
pub mod visit;
pub mod wait;

pub use error::Error;
