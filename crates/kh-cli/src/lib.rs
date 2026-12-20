//! `kh`, the client that AI agents use to ask for and use keys.
//!
//! The binary in `main.rs` is a thin wrapper over this library, so that the
//! parts that matter (the transport rules, output masking, the file writer and
//! the self-hash check) can be tested on their own.
//!
//! Spec: sections 4.3, 4.4 and 5 ("Private network").
//!
//! The rules this crate keeps:
//!
//! - **No command prints a value.** Values reach a child process's
//!   environment (`kh run`) or a new file with mode 0600 (`kh get`), and
//!   nowhere else. Nothing that holds a value implements `Debug` or `Display`
//!   in a way that shows it.
//! - **Plain HTTP only to loopback or private ranges**, checked on every
//!   address the name resolves to, and the connection is pinned to those
//!   addresses. No proxies and no redirects, ever: either would hand the
//!   bearer token to someone else.
//! - **A use is not spent on a command that cannot run.** `kh run` finds the
//!   program and `kh get` creates the file before asking for the value.
//! - **The client checks its own hash** against the hashes the server
//!   publishes before any command that reads a value. This is a convenience,
//!   not a control: a modified client can skip it (see the threat model).

pub mod api;
pub mod config;
pub mod duration;
pub mod envfile;
pub mod error;
pub mod getfile;
pub mod mask;
pub mod output;
pub mod run;
pub mod secret;
pub mod secretlike;
pub mod selfhash;
pub mod transport;
pub mod wait;

pub use error::Error;
