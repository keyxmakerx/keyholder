//! What the kernel says of a process.
//!
//! A program chooses its own name, which needn't be text, and the kernel puts it among the rest as it is. So nothing here
//! may fail over that.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

/// One of a process's files, such as `status`. Nothing if the process has ended.
///
/// # Errors
///
/// It can't be read. The error names the process.
pub fn read(pid: u32, file: &str) -> io::Result<Option<String>> {
    match fs::read(Path::new("/proc").join(pid.to_string()).join(file)) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("process {pid}: {e}"))),
    }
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
        // No process gets so high a number.
        assert_eq!(read(u32::MAX, "status").unwrap(), None);
        // This one is there, and can't be read as a file.
        let e = read(me, "fd").unwrap_err().to_string();
        assert!(e.starts_with(&format!("process {me}: ")), "{e}");
    }
}
