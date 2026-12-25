//! Root on a machine: the policy, the rules for commands, and the run document. Decision 0003.
//! Folders that are lent to an AI: decision 0004. Logging in over SSH: decision 0006.
//! Delivering a key's value to a service: decision 0007.
//!
//! `kh-server` checks a request with these rules before a person sees it, and `kh-hostd` checks it again before it
//! runs. Both use this code, which does no I/O of its own. What needs the machine (who owns a file, which groups an account
//! is in) is the helper's part.

pub mod account;
pub mod command;
pub mod delivery;
pub mod folder;
pub mod policy;
pub mod run;
pub mod shown;
pub mod ssh;
pub mod talk;

pub use command::{Alarm, CommandRefusal, Warning, alarm, check_command};
pub use delivery::{DeliveryDoc, DeliveryError, DeliveryRule, DeliveryWarning};
pub use folder::{FolderDoc, FolderError, FolderRule};
pub use policy::{Grant, Input, PolicyError, Section, Task};
pub use run::{FileFact, ProgramFact, RunDoc, RunError};
pub use shown::ShownError;
pub use ssh::{SshKey, SshRule, VisitDoc, VisitError};
