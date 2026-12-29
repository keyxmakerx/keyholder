//! What the kernel says of a process.
//!
//! A program chooses its own name, which needn't be text, and the kernel puts it among the rest as it is. So nothing here
//! may fail over that.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

/// One of a process's files, such as `status`. Nothing if the process has ended.
///
/// # Errors
///
/// It can't be read. The error names the process.
pub fn read(pid: u32, file: &str) -> io::Result<Option<String>> {
    read_in(Path::new("/proc"), pid, file)
}

/// The same with `/proc` in another place, as a test has it.
pub(crate) fn read_in(proc: &Path, pid: u32, file: &str) -> io::Result<Option<String>> {
    match fs::read(proc.join(pid.to_string()).join(file)) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("process {pid}: {e}"))),
    }
}

/// Where cgroup v2 is mounted. A machine that has cgroup v1 as well keeps it in a folder beside those.
///
/// # Errors
///
/// It isn't, or that can't be read.
pub fn cgroups() -> io::Result<PathBuf> {
    // Someone's own file system may be at a place whose name is no text.
    let mounts = fs::read("/proc/self/mounts")?;
    mounted(&String::from_utf8_lossy(&mounts))
        .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "this machine has no cgroup v2"))
}

fn mounted(mounts: &str) -> Option<PathBuf> {
    mounts.lines().find_map(|l| {
        let mut f = l.split(' ').skip(1);
        let (at, kind) = (f.next()?, f.next()?);
        (kind == "cgroup2").then(|| at.into())
    })
}

/// When a process started, in ticks since the boot. With its number, this tells it from a later one. Nothing if it has ended.
///
/// # Errors
///
/// It can't be read.
pub fn started(pid: u32) -> io::Result<Option<u64>> {
    let Some(stat) = read(pid, "stat")? else {
        return Ok(None);
    };
    // The name comes before, in brackets, and may have any in it.
    let after = stat.rsplit_once(')').map_or("", |(_, a)| a);
    let ticks = after
        .split_whitespace()
        .nth(19)
        .and_then(|n| n.parse().ok());
    ticks
        .map(Some)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, format!("process {pid}: its stat")))
}

/// What a line of a process's `status` says, such as that of `Name:`.
#[must_use]
pub fn field<'a>(status: &'a str, name: &str) -> &'a str {
    let line = status.lines().find_map(|l| l.strip_prefix(name));
    line.unwrap_or_default().trim()
}

/// The numbers in such a line.
#[must_use]
pub fn numbers(status: &str, name: &str) -> Vec<u32> {
    let all = field(status, name).split_whitespace();
    all.filter_map(|n| n.parse().ok()).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_a_process_that_has_ended_has_no_files() {
        let me = std::process::id();
        let status = read(me, "status").unwrap().unwrap();
        assert_eq!(numbers(&status, "Pid:"), [me]);
        assert_eq!(field(&status, "Nothing:"), "");
        assert!(started(me).unwrap() > started(1).unwrap());
        assert_eq!(started(u32::MAX).unwrap(), None);
        // No process gets so high a number.
        assert_eq!(read(u32::MAX, "status").unwrap(), None);
        // This one is there, and can't be read as a file.
        let e = read(me, "fd").unwrap_err().to_string();
        assert!(e.starts_with(&format!("process {me}: ")), "{e}");
    }
}
