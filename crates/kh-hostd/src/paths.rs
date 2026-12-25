//! Whether an account could change what a path leads to.

use kh_core::root::command::path_pieces;
use rustix::fs::{FileType, Mode, Stat};
use std::io;
use std::path::{Path, PathBuf};

/// The most links followed in one path, as in the kernel.
const MAX_LINKS: usize = 40;

/// Devices that any account may write to, and that hold nothing.
const HARMLESS: &[&str] = &[
    "/dev/full",
    "/dev/null",
    "/dev/random",
    "/dev/urandom",
    "/dev/zero",
];

/// An account, as far as file permissions go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    /// Its uid.
    pub uid: u32,
    /// Every group it is in.
    pub gids: Vec<u32>,
}

/// Whether `who` could change this file, or what is in this folder.
///
/// An owner can always give itself the right to write. With a POSIX ACL the group bits hold the most that any named
/// user or group gets, so a file with an ACL and a group write bit counts as writable by anyone.
fn could_write(who: &Who, st: &Stat, acl: bool) -> bool {
    let mode = Mode::from_raw_mode(st.st_mode);
    st.st_uid == who.uid
        || mode.contains(Mode::WOTH)
        || (mode.contains(Mode::WGRP) && (acl || who.gids.contains(&st.st_gid)))
}

fn has_acl(path: &Path) -> bool {
    let mut none: [u8; 0] = [];
    match rustix::fs::lgetxattr(path, "system.posix_acl_access", &mut none) {
        Ok(_) => true,
        Err(e) => !matches!(e, rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP),
    }
}

/// Whether `who` could look into this folder. With an ACL, a group's right counts as anyone's.
///
/// # Errors
///
/// It can't be looked at. A folder that isn't there can't be read either.
pub fn could_read(who: &Who, dir: &Path) -> io::Result<bool> {
    let st = match rustix::fs::stat(dir) {
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        st => st?,
    };
    let mode = Mode::from_raw_mode(st.st_mode);
    Ok(st.st_uid == who.uid
        || mode.intersects(Mode::ROTH | Mode::XOTH)
        || (mode.intersects(Mode::RGRP | Mode::XGRP)
            && (has_acl(dir) || who.gids.contains(&st.st_gid))))
}

/// The first place on `path` that `who` could change, read from `/`: a folder on the way, a link, a link's target or
/// the file itself. A path that doesn't exist is followed as far as it does.
///
/// # Errors
///
/// If something on the way can't be looked at, which the caller must treat as "could change".
pub fn could_change(who: &Who, path: &str) -> io::Result<Option<PathBuf>> {
    let look = |p: &Path| -> io::Result<Stat> { Ok(rustix::fs::lstat(p)?) };
    let mut at = PathBuf::from("/");
    if could_write(who, &look(&at)?, has_acl(&at)) {
        return Ok(Some(at));
    }
    let mut links = 0;
    let mut todo: Vec<String> = path.split('/').rev().map(str::to_owned).collect();
    while let Some(part) = todo.pop() {
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                at.pop();
                continue;
            }
            _ => {}
        }
        let next = at.join(&part);
        let st = match look(&next) {
            Ok(st) => st,
            // Nothing there. The folder it would be in was checked already.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::InvalidFilename
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Symlink => {
                // Every link has mode 777. Its owner can't edit it without the folder, but refuse one all the same.
                if st.st_uid == who.uid {
                    return Ok(Some(next));
                }
                links += 1;
                if links > MAX_LINKS {
                    return Err(io::Error::from(io::ErrorKind::InvalidInput));
                }
                let target = std::fs::read_link(&next)?;
                let target = target
                    .to_str()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
                if target.starts_with('/') {
                    at = PathBuf::from("/");
                }
                todo.extend(target.split('/').rev().map(str::to_owned));
                continue;
            }
            FileType::CharacterDevice if HARMLESS.iter().any(|h| next == Path::new(h)) => {}
            _ if could_write(who, &st, has_acl(&next)) => return Ok(Some(next)),
            _ => {}
        }
        at = next;
    }
    Ok(None)
}

/// The first thing in this folder or below it that `who` could change. Sockets and pipes are left out: they hold no code.
/// The folder itself and the way to it are for [`could_change`].
///
/// # Errors
///
/// Something can't be looked at, or there are more than `at_most` files. The caller must treat both as "could change".
pub fn could_change_inside(who: &Who, dir: &Path, at_most: usize) -> io::Result<Option<PathBuf>> {
    let mut left = at_most;
    let mut todo = vec![dir.to_owned()];
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(&dir)? {
            left = left
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("there are too many files to look through"))?;
            let path = e?.path();
            let st = match rustix::fs::lstat(&path) {
                Err(rustix::io::Errno::NOENT) => continue,
                st => st?,
            };
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Socket | FileType::Fifo => {}
                FileType::Symlink => {
                    let text = path
                        .to_str()
                        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
                    if let Some(hit) = could_change(who, text)? {
                        return Ok(Some(hit));
                    }
                }
                kind => {
                    // Only a group's right makes an ACL matter.
                    let group = Mode::from_raw_mode(st.st_mode).contains(Mode::WGRP);
                    if could_write(who, &st, group && has_acl(&path)) {
                        return Ok(Some(path));
                    }
                    if kind == FileType::Directory {
                        todo.push(path);
                    }
                }
            }
        }
    }
    Ok(None)
}

/// The first place that `who` could change on any path in a one-off command's arguments. The helper's own copies of
/// input files belong to root, so they pass.
///
/// # Errors
///
/// As [`could_change`].
pub fn could_change_args(who: &Who, args: &[String]) -> io::Result<Option<PathBuf>> {
    for a in args {
        for p in path_pieces(a) {
            if let Some(hit) = could_change(who, p)? {
                return Ok(Some(hit));
            }
        }
    }
    Ok(None)
}
