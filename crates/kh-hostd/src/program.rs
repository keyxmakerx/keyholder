//! Finding the program behind a path, and making sure only root could have put it there.

use kh_core::root::ProgramFact;
use kh_core::root::command::base_name;
use kh_core::root::run::Interpreter;
use rustix::fs::{FileType, Mode, OFlags, Stat, StatVfsMountFlags};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};

/// The biggest program the helper will hash.
const MAX_PROGRAM_BYTES: u64 = 1024 * 1024 * 1024;
/// How much of a script's first line the kernel reads.
const FIRST_LINE: usize = 256;

/// File systems that keep owners and modes on this machine. Anything else, such as a network or FUSE file system,
/// takes someone else's word for who owns a file.
const LOCAL: &[(i64, &str)] = &[
    (0x0000_ef53, "ext4"),
    (0x5846_5342, "xfs"),
    (0x9123_683e, "btrfs"),
    (0xf2f5_2010, "f2fs"),
    (0x2fc1_2fc1, "zfs"),
    (0xca45_1a4e, "bcachefs"),
    (0x7371_7368, "squashfs"),
    (0xe0f5_e1e2, "erofs"),
    (0x794c_7630, "overlayfs"),
    (0x0102_1994, "tmpfs"),
    (0x8584_58f6, "ramfs"),
];

/// Why a program may not run as root.
#[derive(Debug, thiserror::Error)]
pub enum ProgramError {
    /// It isn't there, or can't be read.
    #[error("the program {0} can't be read")]
    Unreadable(String),
    /// The path isn't text.
    #[error("the program's real path isn't plain text")]
    NotText,
    /// Not a plain file that can be run.
    #[error("{0} isn't a program")]
    NotAProgram(String),
    /// Someone other than root could change it.
    #[error("someone other than root could change {0}, so it can't run as root")]
    NotRoots(String),
    /// On a network, FUSE or user-mounted file system.
    #[error("{0} is on a file system that doesn't belong to this machine alone")]
    FileSystem(String),
    /// A script whose first line can't be trusted.
    #[error("{0} is a script whose first line names no plain interpreter")]
    Interpreter(String),
}

/// A program that was checked and hashed, and is still open.
#[derive(Debug)]
pub struct Program {
    /// What was found, for the run document.
    pub fact: ProgramFact,
    file: File,
}

impl Program {
    /// The open file. Running must use this, not the path.
    #[must_use]
    pub const fn file(&self) -> &File {
        &self.file
    }
}

/// Whether only root can write here. With a POSIX ACL the group bits hold the most that any named user or group gets,
/// so the mode covers ACLs too.
fn only_root_writes(st: &Stat) -> bool {
    let mode = Mode::from_raw_mode(st.st_mode);
    st.st_uid == 0 && !mode.intersects(Mode::WGRP | Mode::WOTH)
}

/// Undoes the octal escapes of `/etc/fstab`.
fn unescape(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// The places that `/etc/fstab` lets someone other than root mount.
fn user_mounts(fstab: &str) -> Vec<PathBuf> {
    fstab
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split_ascii_whitespace();
            let (dir, opts) = (f.nth(1)?, f.nth(1)?);
            opts.split(',')
                .any(|o| {
                    matches!(o, "user" | "users" | "owner" | "group") || o.starts_with("user=")
                })
                .then(|| PathBuf::from(unescape(dir)))
        })
        .collect()
}

/// Checks a real path from the root down. Once a folder is known to be root's alone, nobody else can swap what is in
/// it, so each check still holds at the next one.
fn check_chain(path: &Path) -> Result<Stat, ProgramError> {
    let name = |p: &Path| p.display().to_string();
    let user = match std::fs::read_to_string("/etc/fstab") {
        Ok(t) => user_mounts(&t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Err(ProgramError::Unreadable("/etc/fstab".to_owned())),
    };
    let mut chain: Vec<&Path> = path.ancestors().collect();
    chain.reverse();
    let mut last = None;
    for p in chain {
        let gone = |_| ProgramError::Unreadable(name(p));
        let st = rustix::fs::lstat(p).map_err(gone)?;
        let kind = FileType::from_raw_mode(st.st_mode);
        if kind != FileType::Directory && p != path {
            return Err(ProgramError::NotAProgram(name(path)));
        }
        if !only_root_writes(&st) {
            return Err(ProgramError::NotRoots(name(p)));
        }
        #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
        let magic = rustix::fs::statfs(p).map_err(gone)?.f_type as i64 & 0xffff_ffff;
        // `nosuid` is how desktop tools and `user` entries mount what an ordinary account plugged in.
        let flags = rustix::fs::statvfs(p).map_err(gone)?.f_flag;
        if !LOCAL.iter().any(|(m, _)| *m == magic)
            || flags.contains(StatVfsMountFlags::NOSUID)
            || user.iter().any(|u| u == p)
        {
            return Err(ProgramError::FileSystem(name(p)));
        }
        last = Some(st);
    }
    last.ok_or_else(|| ProgramError::Unreadable(name(path)))
}

/// Opens, checks and hashes one file. Returns its real path, its hash and its first bytes.
fn open(asked: &str) -> Result<(String, File, String, Vec<u8>), ProgramError> {
    let gone = || ProgramError::Unreadable(asked.to_owned());
    if !asked.starts_with('/') {
        return Err(gone());
    }
    let real = std::fs::canonicalize(asked).map_err(|_| gone())?;
    let path = real.to_str().ok_or(ProgramError::NotText)?.to_owned();
    let seen = check_chain(&real)?;
    if FileType::from_raw_mode(seen.st_mode) != FileType::RegularFile
        || !Mode::from_raw_mode(seen.st_mode).intersects(Mode::XUSR | Mode::XGRP | Mode::XOTH)
    {
        return Err(ProgramError::NotAProgram(path));
    }
    let fd = rustix::fs::open(
        &real,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| gone())?;
    let st = rustix::fs::fstat(&fd).map_err(|_| gone())?;
    if (st.st_dev, st.st_ino) != (seen.st_dev, seen.st_ino) || !only_root_writes(&st) {
        return Err(ProgramError::NotRoots(path));
    }
    let mut file = File::from(fd);
    let mut first = Vec::new();
    file.by_ref()
        .take(FIRST_LINE as u64)
        .read_to_end(&mut first)
        .map_err(|_| gone())?;
    file.rewind().map_err(|_| gone())?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    let mut total = 0;
    loop {
        let n = file.read(&mut buf).map_err(|_| gone())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_PROGRAM_BYTES {
            return Err(ProgramError::NotAProgram(path));
        }
        hash.update(&buf[..n]);
    }
    Ok((path, file, hex(&hash.finalize()), first))
}

/// Bytes as lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// SHA-256 in hex.
pub(crate) fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Whether a script's first line may pass this option: only letters known to hold no code and name no file.
fn plain_option(interpreter: &str, option: &str) -> bool {
    let name = interpreter.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    let letters = match name {
        "sh" | "ash" | "bash" | "dash" | "ksh" | "mksh" | "zsh" => "efhnpuvxC",
        "perl" => "tTwW",
        "python" => "bBEIOPsSuv",
        _ => return false,
    };
    option
        .strip_prefix('-')
        .is_some_and(|l| !l.is_empty() && l.chars().all(|c| letters.contains(c)))
}

/// The interpreter's path in a script's first line. `None` if the line can't be trusted.
fn shebang(first: &[u8]) -> Option<String> {
    // Without an end of line in what the kernel reads, it would cut the line short.
    let line = first.split(|b| *b == b'\n').next()?;
    if line.len() >= first.len() {
        return None;
    }
    let line = std::str::from_utf8(line.strip_prefix(b"#!")?).ok()?;
    let mut words = line.split([' ', '\t']).filter(|w| !w.is_empty());
    let path = words.next()?;
    let name = base_name(path);
    if !path.starts_with('/') || name == "env" || path.chars().any(char::is_control) {
        return None;
    }
    if let Some(o) = words.next()
        && !plain_option(name, o)
    {
        return None;
    }
    words.next().is_none().then(|| path.to_owned())
}

/// Finds, checks and hashes the program behind `asked`, and its interpreter if it is a script.
///
/// # Errors
///
/// Returns why it may not run as root. Anything that can't be determined is an error.
pub fn find(asked: &str) -> Result<Program, ProgramError> {
    let (path, file, sha256, first) = open(asked)?;
    let interpreter = if first.starts_with(b"\x7fELF") {
        None
    } else {
        let bad = || ProgramError::Interpreter(path.clone());
        if !first.starts_with(b"#!") {
            return Err(ProgramError::NotAProgram(path));
        }
        let (path, _, sha256, first) = open(&shebang(&first).ok_or_else(bad)?)?;
        // The name in the line may be a link to `env`, and an interpreter may itself be a script.
        if !first.starts_with(b"\x7fELF") || base_name(&path) == "env" {
            return Err(bad());
        }
        Some(Interpreter { path, sha256 })
    };
    Ok(Program {
        fact: ProgramFact {
            asked: asked.to_owned(),
            path,
            sha256,
            interpreter,
        },
        file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_lines() {
        for ok in [
            "#!/bin/sh\n",
            "#! /bin/sh -eu\n",
            "#!/usr/bin/python3.12 -I\n",
            "#!/usr/bin/perl -w\nx",
        ] {
            assert!(shebang(ok.as_bytes()).is_some(), "{ok:?}");
        }
        for bad in [
            "#!/bin/sh",
            "#!\n",
            "#!sh\n",
            "#!/usr/bin/env python3\n",
            "#!/bin/sh -c\n",
            "#!/bin/sh -e -c\n",
            "#!/bin/sh -\n",
            "#!/usr/bin/perl -e\n",
            "#!/usr/bin/perl -Mx\n",
            "#!/usr/bin/awk -f\n",
            "#!/bin/sh\r\n",
            "#!/bin/sh /tmp/x\n",
        ] {
            assert!(shebang(bad.as_bytes()).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn fstab_entries_that_anyone_may_mount() {
        let t = "# /dev/a /no ext4 user 0 0\n/dev/a / ext4 defaults 0 1\n/dev/b /mnt/my\\040disk ext4 noauto,users 0 0\n/dev/c /c vfat user=x\n/dev/d /d ext4 usrquota\n";
        assert_eq!(
            user_mounts(t),
            [PathBuf::from("/mnt/my disk"), PathBuf::from("/c")]
        );
    }
}
