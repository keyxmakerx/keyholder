//! The step between the helper and the program.
//!
//! The helper starts itself again as `kh-hostd __start …`. That short-lived copy moves into the run's own cgroup,
//! lets go of the helper's session, takes the login uid of the account that asked, and turns into the program. Doing this in a process of its own means the program
//! is in the cgroup before its first instruction, with no unsafe code.
//!
//! Standard input starts out as a pipe to the helper. Turning into the program closes it, so the helper reads either
//! nothing, which means the program started, or one word that says what failed.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

/// The argument that asks for this step.
pub const WORD: &str = "__start";
/// The argument that asks for the step before one of the helper's own tests.
pub const TEST: &str = "__test";

fn go(mut args: impl Iterator<Item = OsString>) -> Result<(), (&'static str, Option<File>)> {
    let tell = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3)
        .map(File::from)
        .map_err(|_| ("pipe", None))?;
    let mut step = || -> Result<(), &'static str> {
        let null = File::open("/dev/null").map_err(|_| "null")?;
        rustix::stdio::dup2_stdin(&null).map_err(|_| "null")?;
        let mut next = || args.next().ok_or("arguments");
        let (cgroup, login) = (next()?, next()?);
        let (dir, program, name) = (next()?, next()?, next()?);
        std::fs::write(Path::new(&cgroup).join("cgroup.procs"), "0").map_err(|_| "cgroup")?;
        // The audit rules for the account that asked then match everything that this run starts.
        std::fs::write("/proc/self/loginuid", login.as_encoded_bytes()).map_err(|_| "login")?;
        rustix::process::setsid().map_err(|_| "session")?;
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        std::env::set_current_dir(dir).map_err(|_| "folder")?;
        // Only comes back if it failed.
        let _ = Command::new(program).arg0(name).args(&mut args).exec();
        Err("program")
    };
    step().map_err(|e| (e, Some(tell)))
}

/// Runs this step. Only returns if it failed.
pub fn main(args: impl Iterator<Item = OsString>) -> ExitCode {
    if let Err((what, Some(mut tell))) = go(args) {
        let _ = tell.write_all(what.as_bytes());
    }
    ExitCode::from(127)
}

/// Moves into a cgroup, becomes another account, and turns into the program. Only returns if that failed.
///
/// An account may stop what runs as it, also before the program has begun. So the helper itself never waits for this
/// without a limit, and ends the whole cgroup afterwards.
pub fn test(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut go = || -> Option<std::io::Error> {
        let cgroup = args.next()?;
        let (uid, gid) = (args.next()?, args.next()?);
        let program = args.next()?;
        std::fs::write(Path::new(&cgroup).join("cgroup.procs"), "0").ok()?;
        // This also takes away all other groups.
        let failed = Command::new(program)
            .args(&mut args)
            .uid(uid.to_str()?.parse().ok()?)
            .gid(gid.to_str()?.parse().ok()?)
            .exec();
        Some(failed)
    };
    go();
    ExitCode::from(127)
}
