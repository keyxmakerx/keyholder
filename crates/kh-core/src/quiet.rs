//! Keeps what a process has in memory out of crash dumps.

use rustix::io;
use rustix::process::{DumpableBehavior, Resource, Rlimit};

/// Turns crash dumps off for this process and what it starts, and keeps other processes of the same user from reading its
/// memory. Call it before anything secret is read.
///
/// Both settings are needed: a kernel that pipes dumps to a program, as with systemd-coredump, ignores the size limit, and
/// a program that this process starts is dumpable again.
///
/// # Errors
///
/// The kernel refused, which it has no reason to.
pub fn no_dumps() -> io::Result<()> {
    quiet(Some(0))
}

/// Like [`no_dumps`], for a process that starts commands which a person approved. Those may raise the limit again, up to
/// what it was.
///
/// # Errors
///
/// The kernel refused, which it has no reason to.
pub fn no_dumps_of_its_own() -> io::Result<()> {
    quiet(rustix::process::getrlimit(Resource::Core).maximum)
}

fn quiet(maximum: Option<u64>) -> io::Result<()> {
    let limit = Rlimit {
        current: Some(0),
        maximum,
    };
    rustix::process::setrlimit(Resource::Core, limit)?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
}
