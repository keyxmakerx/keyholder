//! Going through a folder without being led out of it.
//!
//! Every name is opened relative to a handle of the folder it is in, with no links, no `..` and no other mounts, and
//! without reading it. What a visitor does, it does to that handle. So swapping a name changes nothing.

use kh_core::root::folder::is_secret_name;
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, StatxFlags, openat2};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// What one file or folder is, read from its handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// The file system.
    pub dev: u64,
    /// Its number there.
    pub inode: u64,
    /// When it was made, if the file system says so. With the number, this tells a file from a later one.
    pub born: Option<(i64, u32)>,
    /// Its owner.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// How many names it has.
    pub names: u32,
    /// Its kind and permission bits.
    pub mode: u32,
    /// Its size.
    pub size: u64,
}

impl Seen {
    /// Reads it.
    ///
    /// # Errors
    ///
    /// The handle can't be looked at.
    pub fn of(fd: impl AsFd) -> io::Result<Self> {
        let want = StatxFlags::BASIC_STATS | StatxFlags::BTIME;
        // Never waits for a server: a program's handle can be of a network drive that is gone.
        let at = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
        let s = rustix::fs::statx(fd, "", at, want)?;
        let has_birth = s.stx_mask & StatxFlags::BTIME.bits() != 0;
        Ok(Self {
            dev: rustix::fs::makedev(s.stx_dev_major, s.stx_dev_minor),
            inode: s.stx_ino,
            born: has_birth.then_some((s.stx_btime.tv_sec, s.stx_btime.tv_nsec)),
            uid: s.stx_uid,
            gid: s.stx_gid,
            names: s.stx_nlink,
            mode: u32::from(s.stx_mode),
            size: s.stx_size,
        })
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.mode)
    }

    /// Whether it is a folder.
    #[must_use]
    pub fn is_folder(&self) -> bool {
        self.kind() == FileType::Directory
    }
}

/// One file or folder on the way.
#[derive(Debug)]
pub struct Entry<'a> {
    /// A handle that can't be read from.
    pub fd: &'a OwnedFd,
    /// Its path from the lent folder. Empty for that folder itself.
    pub path: &'a Path,
    /// How deep it is. 0 for the lent folder itself.
    pub depth: usize,
    /// What it is.
    pub seen: Seen,
    /// Whether its name, or that of a folder it is in, is left out of the loan.
    pub closed: bool,
    /// Whether a folder it is in is.
    pub in_closed: bool,
}

/// Which names are left out.
#[derive(Debug, Clone, Default)]
pub struct Names {
    /// The owner's additions.
    pub more: BTreeSet<String>,
    /// The paths that the request asks to have in.
    pub included: BTreeSet<String>,
}

impl Names {
    fn closes(&self, path: &Path, name: &CStr) -> bool {
        is_secret_name(&name.to_string_lossy(), &self.more)
            && !path.to_str().is_some_and(|p| self.included.contains(p))
    }
}

/// Whether a folder is visited before what is in it, or after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// From the top down.
    Before,
    /// From the inside out, the lent folder last.
    After,
}

/// What stopped a walk.
#[derive(Debug, thiserror::Error)]
pub enum WalkError {
    /// Something else is mounted there.
    #[error("another file system is mounted at {0:?} in this folder")]
    Mount(PathBuf),
    /// It can't be looked at.
    #[error("{path:?}: {error}")]
    Io {
        /// Where.
        path: PathBuf,
        /// Why.
        error: io::Error,
    },
}

const INSIDE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);
const HANDLE: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

/// Opens a folder by its real path from `/`. A link anywhere on it is an error.
///
/// # Errors
///
/// There is no such folder, or a link is on the way.
pub fn open_real(path: &str) -> io::Result<OwnedFd> {
    let flags = HANDLE | OFlags::DIRECTORY;
    let how = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    Ok(openat2(CWD, path, flags, Mode::empty(), how)?)
}

/// Opens a folder inside another. No link, no `..`, and no other mount.
///
/// # Errors
///
/// There is no such folder, or something else is on the way.
pub fn open_inside(folder: impl AsFd, path: &str) -> io::Result<OwnedFd> {
    let path = if path.is_empty() { "." } else { path };
    let flags = HANDLE | OFlags::DIRECTORY;
    Ok(openat2(folder, path, flags, Mode::empty(), INSIDE)?)
}

/// Which folder a path was, so that another one in its place is noticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    inode: u64,
    dev: u64,
    /// The boot in which `dev` was read. Some file systems get another number at the next one.
    boot: String,
}

/// This boot's own id.
///
/// # Errors
///
/// It can't be read.
pub fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

impl Pin {
    /// The folder behind a handle.
    ///
    /// # Errors
    ///
    /// It can't be looked at.
    pub fn of(fd: impl AsFd) -> io::Result<Self> {
        let s = Seen::of(fd)?;
        Ok(Self {
            inode: s.inode,
            dev: s.dev,
            boot: boot_id()?,
        })
    }

    /// The folder's number in its file system.
    #[must_use]
    pub fn inode(&self) -> u64 {
        self.inode
    }

    /// Whether it was read since the machine started.
    ///
    /// # Errors
    ///
    /// That can't be told.
    pub fn is_of_this_boot(&self) -> io::Result<bool> {
        Ok(self.boot == boot_id()?)
    }

    /// Whether this one, read before, is the same folder as the newly read `now`.
    #[must_use]
    pub fn is(&self, now: &Self) -> bool {
        self.inode == now.inode && (self.boot != now.boot || self.dev == now.dev)
    }
}

struct Level {
    /// The folder's own handle, for a visit after its files.
    fd: OwnedFd,
    seen: Seen,
    closed: bool,
    /// To open its files from.
    dir: OwnedFd,
    names: std::vec::IntoIter<CString>,
}

fn enter(fd: OwnedFd, seen: Seen, closed: bool) -> io::Result<Level> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = openat2(&fd, ".", flags, Mode::empty(), INSIDE)?;
    let mut names = Vec::new();
    for e in Dir::read_from(&dir)? {
        let e = e?;
        if e.file_name() != c"." && e.file_name() != c".." {
            names.push(e.file_name().to_owned());
        }
    }
    names.sort_unstable();
    Ok(Level {
        fd,
        seen,
        closed,
        dir,
        names: names.into_iter(),
    })
}

/// Visits everything in a folder, and the folder itself. What disappears meanwhile is passed over.
///
/// Each folder on the way down holds two handles open, so that no depth can lead it astray. The caller raises the
/// limit of open files first.
///
/// # Errors
///
/// The first error of the visitor or of the walk itself, unless `problems` takes the walk's own.
pub fn walk<E: From<WalkError>>(
    top: &OwnedFd,
    names: &Names,
    order: Order,
    mut problems: Option<&mut Vec<WalkError>>,
    visit: &mut dyn FnMut(&Entry<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let mut path = PathBuf::new();
    let mut fail = |path: &Path, error: io::Error| -> Result<(), E> {
        let e = match Errno::from_io_error(&error) {
            Some(Errno::NOENT) => return Ok(()),
            Some(Errno::XDEV) => WalkError::Mount(path.to_owned()),
            _ => WalkError::Io {
                path: path.to_owned(),
                error,
            },
        };
        match &mut problems {
            Some(all) => {
                all.push(e);
                Ok(())
            }
            None => Err(e.into()),
        }
    };
    let opened = top
        .try_clone()
        .and_then(|fd| Seen::of(&fd).map(|seen| (fd, seen)));
    let (fd, seen) = match opened {
        Ok(o) => o,
        Err(e) => return fail(&path, e),
    };
    let dev = seen.dev;
    if order == Order::Before {
        visit(&Entry {
            fd: &fd,
            path: &path,
            depth: 0,
            seen,
            closed: false,
            in_closed: false,
        })?;
    }
    let mut levels = match enter(fd, seen, false) {
        Ok(l) => vec![l],
        Err(e) => return fail(&path, e),
    };
    while let Some(level) = levels.last_mut() {
        let Some(name) = level.names.next() else {
            let depth = levels.len() - 1;
            let Some(l) = levels.pop() else { break };
            if order == Order::After {
                visit(&Entry {
                    fd: &l.fd,
                    path: &path,
                    depth,
                    seen: l.seen,
                    closed: l.closed,
                    in_closed: levels.last().is_some_and(|up| up.closed),
                })?;
            }
            path.pop();
            continue;
        };
        path.push(OsStr::from_bytes(name.to_bytes()));
        let opened = openat2(&level.dir, &name, HANDLE, Mode::empty(), INSIDE)
            .map_err(io::Error::from)
            .and_then(|fd| Seen::of(&fd).map(|seen| (fd, seen)));
        let (fd, seen) = match opened {
            // A btrfs subvolume is another file system without being a mount.
            Ok((_, seen)) if seen.dev != dev => {
                fail(&path, Errno::XDEV.into())?;
                path.pop();
                continue;
            }
            Ok(o) => o,
            Err(e) => {
                fail(&path, e)?;
                path.pop();
                continue;
            }
        };
        let in_closed = level.closed;
        let closed = in_closed || names.closes(&path, &name);
        let depth = levels.len();
        if order == Order::Before || !seen.is_folder() {
            visit(&Entry {
                fd: &fd,
                path: &path,
                depth,
                seen,
                closed,
                in_closed,
            })?;
        }
        if seen.is_folder() {
            match enter(fd, seen, closed) {
                Ok(l) => {
                    levels.push(l);
                    continue;
                }
                Err(e) => fail(&path, e)?,
            }
        }
        path.pop();
    }
    Ok(())
}
