//! Keeps what a process has in memory out of crash dumps.

use rustix::io;
use rustix::process::{DumpableBehavior, Resource, Rlimit};

/// Turns crash dumps off for this process, and keeps other processes of the same user from reading its memory. Call it
/// before anything secret is read.
///
/// Both settings are needed: a kernel that pipes dumps to a program, as with systemd-coredump, ignores the size limit. A
/// program this process starts can be dumped again if it raises its limit, which is why the hard limit stays as it is.
///
/// # Errors
///
/// The kernel refused, which it has no reason to.
pub fn no_dumps() -> io::Result<()> {
    let now = rustix::process::getrlimit(Resource::Core);
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: now.maximum,
        },
    )?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
}
