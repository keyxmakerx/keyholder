//! The root helper: runs, as root, only what the owner's passkey signed. Decision 0003.
//!
//! This is the part that looks at the machine: whether a program is what it seems, whether an account could change
//! a file, and running a program from the very file that was hashed. The rules that need no machine are in
//! `kh_core::root`.

pub mod account;
pub mod beside;
pub mod console;
pub mod daemon;
pub mod deliver;
pub mod folders;
pub mod netproc;
pub mod paths;
pub mod procs;
pub mod program;
pub mod recording;
pub mod records;
pub mod run;
pub mod service;
pub mod ssh;
pub mod start;
pub mod trust;
pub mod wire;
