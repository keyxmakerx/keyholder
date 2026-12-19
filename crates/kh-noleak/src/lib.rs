//! The no-leak harness.
//!
//! Plant marker secrets, drive the system, and fail if a marker shows up
//! anywhere it must not: a page, a log line, an event, an alert, a file in
//! `/data`, an error message. See `docs/no-leak.md`.
//!
//! ```
//! use kh_noleak::{Harness, Shape};
//!
//! let mut h = Harness::new();
//! let secret = h.plant("forgejo token", Shape::Secret);
//! h.observe("page /keys", b"<h1>keys</h1>");
//! h.check().unwrap();
//! h.observe("log line", secret.value().as_bytes());
//! assert!(h.check().is_err());
//! ```
//!
//! Markers are random, so a match is never a coincidence. A report names the
//! marker by its label, the sink and the encoding, and never prints a value,
//! so a failing run cannot leak into CI logs.

mod encode;
mod harness;
mod marker;

pub use encode::{Encoding, FRAGMENT_LEN};
pub use harness::{Capture, Finding, Harness, Report};
pub use marker::{Marker, Shape};
