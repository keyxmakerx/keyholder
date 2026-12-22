//! Whether this kernel runs x32 programs.
//!
//! x32 is a second way of making 64-bit system calls on Intel and AMD, with numbers that audit rules can't name. A
//! kernel that has it on would run such calls unrecorded. Distributions build it out or keep it off. No file says
//! which, so the helper tries: it starts the smallest x32 program there is, which only exits.

use rustix::fs::{MemfdFlags, memfd_create};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

/// Where the program is put in memory.
const AT: u32 = 0x0040_0000;
const HEADERS: u32 = 52 + 32;
/// `ENOEXEC`: the kernel knows no such kind of program.
const NOT_A_PROGRAM: i32 = 8;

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

/// Whether the kernel runs this program.
fn runs(program: &[u8]) -> io::Result<bool> {
    let mut f = File::from(memfd_create("kh-x32", MemfdFlags::CLOEXEC)?);
    f.write_all(program)?;
    let path = format!("/proc/self/fd/{}", f.as_raw_fd());
    let started = Command::new(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match started {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(NOT_A_PROGRAM) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether x32 programs run here.
///
/// # Errors
///
/// It can't be tried, which must count as yes.
pub fn is_on() -> io::Result<bool> {
    if cfg!(not(target_arch = "x86_64")) {
        return Ok(false);
    }
    // mov eax, 0x4000003c (x32's `exit`); xor edi, edi; syscall
    runs(&program(
        62,
        &[0xB8, 0x3C, 0, 0, 0x40, 0x31, 0xFF, 0x0F, 0x05],
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_the_kernel_does_not_know_is_told_apart() {
        assert!(!runs(&program(0xFFFF, &[0])).unwrap());
        // Either answer is fine here, as long as there is one.
        is_on().unwrap();
    }

    /// The same file with old 32-bit instructions, to show that its form is right.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_smallest_program_is_a_program() {
        // mov eax, 1; xor ebx, ebx; int 0x80
        let old = program(3, &[0xB8, 1, 0, 0, 0, 0x31, 0xDB, 0xCD, 0x80]);
        match runs(&old) {
            Ok(true) => {}
            // A kernel without 32-bit programs.
            r => assert!(!r.unwrap()),
        }
    }
}
