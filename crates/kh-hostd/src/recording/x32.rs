//! Whether this kernel runs x32 programs.
//!
//! x32 is a second way of making 64-bit system calls on Intel and AMD, with numbers that audit rules can't name. A
//! kernel that has it on would run such calls unrecorded. Some distributions build it out. Others, such as Debian,
//! build it in and keep it off: their kernel starts an x32 program, but answers its calls with `ENOSYS`. No file says
//! which, so the helper tries, with the smallest x32 program there is.

use crate::run::Runner;
use rustix::fs::{MemfdFlags, memfd_create};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// The argument that makes `kh-hostd` try it.
pub const WORD: &str = "__x32";
const ON: u8 = 10;
const OFF: u8 = 11;

/// Where the program is put in memory.
const AT: u32 = 0x0040_0000;
const HEADERS: u32 = 52 + 32;
/// `ENOEXEC`: the kernel knows no such kind of program.
const NOT_A_PROGRAM: i32 = 8;
/// `ENOSYS`: the kernel knows no such system call.
const NO_SUCH_CALL: i32 = 38;
/// `exit`, by its x32 number.
const EXIT: u32 = 0x4000_003C;
/// An account without rights, which every Linux has.
const NOBODY: u32 = 65534;
/// How long it may take.
const TIME: Duration = Duration::from_secs(5);

/// A whole 32-bit ELF file for the given machine with these instructions.
fn program(machine: u16, code: &[u8]) -> Vec<u8> {
    let mut b = b"\x7fELF\x01\x01\x01".to_vec();
    b.resize(16, 0);
    let half = |b: &mut Vec<u8>, v: &[u16]| b.extend(v.iter().flat_map(|v| v.to_le_bytes()));
    let word = |b: &mut Vec<u8>, v: &[u32]| b.extend(v.iter().flat_map(|v| v.to_le_bytes()));
    let size = HEADERS + u32::try_from(code.len()).unwrap_or(0);
    // A program with a fixed place, that starts behind the headers.
    half(&mut b, &[2, machine]);
    word(&mut b, &[1, AT + HEADERS, 52, 0, 0]);
    half(&mut b, &[52, 32, 1, 0, 0, 0]);
    // One piece: the whole file, to read and to run.
    word(&mut b, &[1, 0, AT, AT, size, size, 5, 0x1000]);
    b.extend(code);
    b
}

/// Ends with 0 through system call `number`. If that call comes back, it ends with the error's number instead, through
/// the ordinary 64-bit `exit`.
fn exits(number: u32) -> Vec<u8> {
    let mut code = vec![0xB8]; // mov eax, number
    code.extend(number.to_le_bytes());
    code.extend([
        0x31, 0xFF, // xor edi, edi
        0x0F, 0x05, // syscall
        0x89, 0xC7, // mov edi, eax
        0xF7, 0xDF, // neg edi
        0xB8, 60, 0, 0, 0, // mov eax, 60
        0x0F, 0x05, // syscall
    ]);
    code
}

/// Runs this program as the caller. `None` if the kernel knows no such kind of program. (Changing the account here
/// wouldn't do: `Command` then starts it in another way, which passes unknown programs to `/bin/sh`.)
fn run(program: &[u8]) -> io::Result<Option<ExitStatus>> {
    let mut f = File::from(memfd_create("kh-x32", MemfdFlags::CLOEXEC)?);
    f.write_all(program)?;
    let started = Command::new(format!("/proc/self/fd/{}", f.as_raw_fd()))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match started {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.raw_os_error() == Some(NOT_A_PROGRAM) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether the kernel carries out system call `number` for an x32 program.
fn carries_out(number: u32) -> io::Result<bool> {
    let Some(s) = run(&program(62, &exits(number)))? else {
        return Ok(false);
    };
    match s.code() {
        Some(0) => Ok(true),
        Some(NO_SUCH_CALL) => Ok(false),
        // Such as a filter on this process alone, which says nothing about the accounts.
        _ => Err(io::Error::other(format!(
            "the x32 test ended in an unexpected way: {s}"
        ))),
    }
}

fn try_it() -> io::Result<bool> {
    if cfg!(not(target_arch = "x86_64")) {
        return Ok(false);
    }
    carries_out(EXIT)
}

/// What `kh-hostd` does when it is started with [`WORD`]: it tries, and ends with the answer.
#[must_use]
pub fn main() -> ExitCode {
    match try_it() {
        Ok(true) => ExitCode::from(ON),
        Ok(false) => ExitCode::from(OFF),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Whether x32 programs run here. `program` is `kh-hostd`, which is started as an account without rights.
///
/// # Errors
///
/// It can't be tried, which must count as yes.
pub fn is_on(runner: &Runner, program: &Path) -> io::Result<bool> {
    let mut test = runner
        .brief((NOBODY, NOBODY), program, &[WORD])
        .map_err(io::Error::other)?;
    let ended = test
        .wait(Instant::now() + TIME)?
        .ok_or_else(|| io::Error::other("the x32 test doesn't end"))?;
    match ended.code().map(u8::try_from) {
        Some(Ok(ON)) => Ok(true),
        Some(Ok(OFF)) => Ok(false),
        _ => Err(io::Error::other(format!("the x32 test failed ({ended})"))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_the_kernel_does_not_know_is_told_apart() {
        assert!(run(&program(0xFFFF, &[0])).unwrap().is_none());
        // Either answer is fine here, as long as there is one.
        try_it().unwrap();
    }

    /// On a kernel with x32 built in, this is what one that keeps it off answers to every call.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_call_that_the_kernel_does_not_know_reads_as_off() {
        assert!(!carries_out(0x4000_FFFF).unwrap());
    }

    /// The same instructions in an ordinary 64-bit program, which every kernel here runs.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_instructions_tell_a_good_call_from_a_bad_one() {
        let code = |number| run(&program64(&exits(number))).unwrap().unwrap().code();
        assert_eq!(code(60), Some(0));
        assert_eq!(code(0xFFFF), Some(NO_SUCH_CALL));
    }

    #[cfg(target_arch = "x86_64")]
    fn program64(code: &[u8]) -> Vec<u8> {
        let mut b = b"\x7fELF\x02\x01\x01".to_vec();
        b.resize(16, 0);
        let headers = 64 + 56;
        let size = headers + code.len() as u64;
        let at = u64::from(AT);
        for v in [2_u16, 62] {
            b.extend(v.to_le_bytes());
        }
        b.extend(1_u32.to_le_bytes());
        for v in [at + headers, 64, 0] {
            b.extend(v.to_le_bytes());
        }
        b.extend(0_u32.to_le_bytes());
        for v in [64_u16, 56, 1, 0, 0, 0] {
            b.extend(v.to_le_bytes());
        }
        for v in [1_u32, 5] {
            b.extend(v.to_le_bytes());
        }
        for v in [0, at, at, size, size, 0x1000] {
            b.extend(v.to_le_bytes());
        }
        b.extend(code);
        b
    }

    /// The same file with old 32-bit instructions, to show that its form is right.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_smallest_program_is_a_program() {
        // mov eax, 1; xor ebx, ebx; int 0x80
        let old = program(3, &[0xB8, 1, 0, 0, 0, 0x31, 0xDB, 0xCD, 0x80]);
        // `None` is a kernel without 32-bit programs.
        if let Some(s) = run(&old).unwrap() {
            assert!(s.success(), "{s}");
        }
    }
}
