//! Whether a process can still get at a folder whose access entries are gone.
//!
//! The entries don't settle that. Files in a home are often readable by all, and only the closed home above them keeps
//! others out. Who is inside already stays inside: through an open file, a handle of a folder, the folder it works in,
//! or a mount of its own.

use super::walk::Seen;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, StatxFlags};
use rustix::io::Errno;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How many folders up from a handle are looked at. The account decides how deep its folders are, so whoever is deeper
/// counts as inside.
const MAX_UP: usize = 4096;
/// How long one process is looked at. Whoever has so much open that it takes longer counts as inside.
const ONE_TIME: Duration = Duration::from_secs(1);
/// The kind of file system that shows the files of others as its own.
const OVERLAY: u32 = 0x794C_7630;

/// What is in one folder, and the folder itself.
#[derive(Debug, Clone, Default)]
pub struct Files {
    /// The file system.
    pub dev: u64,
    /// The numbers of the files and folders.
    pub inodes: HashSet<u64>,
}

impl Files {
    fn has(&self, s: &Seen) -> bool {
        s.dev == self.dev && self.inodes.contains(&s.inode)
    }
}

/// One line of a `mountinfo`.
#[derive(Debug, PartialEq, Eq)]
struct Mount {
    id: u64,
    /// The file system, as `major:minor`.
    dev: Vec<u8>,
    /// Which folder of that file system is mounted.
    root: PathBuf,
    /// Where.
    at: PathBuf,
}

/// Undoes the escapes of `mountinfo`: `\040` is a space.
fn unescaped(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&b, after)) = rest.split_first() {
        let digits = after
            .get(..3)
            .filter(|d| b == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(c) = digits {
            out.push(c);
            rest = &after[3..];
        } else {
            out.push(b);
            rest = after;
        }
    }
    OsString::from_vec(out).into()
}

fn parse(text: &[u8]) -> Option<Vec<Mount>> {
    text.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&[u8]> = l.splitn(6, |b| *b == b' ').collect();
            let [id, _, dev, root, at, _] = f[..] else {
                return None;
            };
            Some(Mount {
                id: std::str::from_utf8(id).ok()?.parse().ok()?,
                dev: dev.to_vec(),
                root: unescaped(root),
                at: unescaped(at),
            })
        })
        .collect()
}

fn mounts(process: &Path) -> io::Result<Vec<Mount>> {
    parse(&fs::read(process.join("mountinfo"))?).ok_or_else(|| ErrorKind::InvalidData.into())
}

/// The process or thread ended meanwhile.
fn is_gone(e: &io::Error) -> bool {
    e.kind() == ErrorKind::NotFound || Errno::from_io_error(e) == Some(Errno::SRCH)
}

/// Which mount a handle goes through.
fn mount_of(fd: impl AsFd) -> io::Result<u64> {
    let at = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
    let s = rustix::fs::statx(fd, "", at, StatxFlags::MNT_ID)?;
    if s.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "this kernel doesn't tell which mount a file was opened through: it needs Linux 5.8",
        ));
    }
    Ok(s.stx_mnt_id)
}

/// Looks at processes for one folder. Made anew for each look, because mounts and handles change.
#[derive(Debug)]
pub struct Look<'a> {
    files: &'a Files,
    /// This process's own mount and user namespace.
    spaces: (PathBuf, PathBuf),
    mounts: HashSet<u64>,
    /// The folder as `mountinfo` would name it: its file system, and the path on that.
    named: (Vec<u8>, PathBuf),
    /// Folders that were looked at before, also on the way up from others.
    known: HashMap<Spot, bool>,
    /// When the look at the present process has to be over.
    until: Instant,
}

/// A folder as one mount shows it: the mount, the file system and the number.
type Spot = (u64, u64, u64);

fn spaces(task: &Path) -> io::Result<(PathBuf, PathBuf)> {
    Ok((
        fs::read_link(task.join("ns/mnt"))?,
        fs::read_link(task.join("ns/user"))?,
    ))
}

impl<'a> Look<'a> {
    /// Gets ready to look for `files`, which are what is in the folder `top`.
    ///
    /// # Errors
    ///
    /// The mounts can't be read, or the folder's file system isn't mounted any more.
    pub fn new(top: &OwnedFd, files: &'a Files) -> io::Result<Self> {
        let own = Path::new("/proc/self");
        let all = mounts(own)?;
        let id = mount_of(top)?;
        let path = fs::read_link(own.join("fd").join(top.as_raw_fd().to_string()))?;
        let named = all
            .iter()
            .find(|m| m.id == id)
            .and_then(|m| {
                let rest = path.strip_prefix(&m.at).ok()?;
                Some((m.dev.clone(), m.root.join(rest)))
            })
            .ok_or_else(|| {
                io::Error::other("the file system that the folder is on isn't mounted here now")
            })?;
        Ok(Self {
            files,
            spaces: spaces(own)?,
            mounts: all.iter().map(|m| m.id).collect(),
            named,
            known: HashMap::new(),
            until: Instant::now(),
        })
    }

    /// Whether a process can still get at the folder: with something open in any of its threads, in its memory, or on
    /// its way through a socket, with the folder it works in, or through a mount of its own. One that would take too
    /// long to look at counts as inside, or it could hold up the end of the loan.
    ///
    /// # Errors
    ///
    /// It can't be looked at.
    pub fn reaches(&mut self, pid: i32) -> io::Result<bool> {
        self.until = Instant::now() + ONE_TIME;
        let base = Path::new("/proc").join(pid.to_string());
        if self.any_of(&base.join("map_files"), None)? {
            return Ok(true);
        }
        let Ok(tasks) = fs::read_dir(base.join("task")) else {
            return Ok(false);
        };
        for t in tasks.flatten() {
            match self.task(&t.path()) {
                Err(e) if is_gone(&e) => {}
                Ok(false) => {}
                r => return r,
            }
        }
        Ok(false)
    }

    fn is_late(&self) -> bool {
        Instant::now() > self.until
    }

    fn task(&mut self, task: &Path) -> io::Result<bool> {
        let (mnt, user) = spaces(task)?;
        let mut theirs = None;
        if mnt != self.spaces.0 {
            // Whoever is root in a namespace can hide a mount from every list, and can show the folder's files as
            // those of another file system.
            if user != self.spaces.1 {
                return Ok(true);
            }
            let all = mounts(task)?;
            let (dev, path) = &self.named;
            if all
                .iter()
                .any(|m| m.dev == *dev && m.root.starts_with(path))
            {
                return Ok(true);
            }
            theirs = Some(all.iter().map(|m| m.id).collect::<HashSet<u64>>());
        }
        if self.has_handle_under_way(task) {
            return Ok(true);
        }
        for at in ["cwd", "root"] {
            if self.leads_in(&task.join(at), theirs.as_ref())? {
                return Ok(true);
            }
        }
        self.any_of(&task.join("fd"), theirs.as_ref())
    }

    /// Whether anything in one of a process's lists of handles leads into the folder.
    fn any_of(&mut self, dir: &Path, theirs: Option<&HashSet<u64>>) -> io::Result<bool> {
        let list = match fs::read_dir(dir) {
            Err(e) if is_gone(&e) => return Ok(false),
            l => l?,
        };
        for e in list.flatten() {
            if self.is_late() || self.leads_in(&e.path(), theirs)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether one link in `/proc` leads into the folder. `theirs` are the mounts of a process that has others.
    fn leads_in(&mut self, link: &Path, theirs: Option<&HashSet<u64>>) -> io::Result<bool> {
        // Follows the handle to the file itself, whatever its name is now.
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        let Ok(fd) = rustix::fs::openat(CWD, link, flags, Mode::empty()) else {
            return Ok(false);
        };
        let Ok(seen) = Seen::of(&fd) else {
            return Ok(false);
        };
        if self.files.has(&seen) {
            return Ok(true);
        }
        let mount = mount_of(&fd)?;
        let listed = theirs.is_some_and(|t| t.contains(&mount)) || self.mounts.contains(&mount);
        if !seen.is_folder() {
            return Ok(!listed && (is_way_in(link, &self.spaces.0) || is_overlay(&fd)?));
        }
        // The folder's own place isn't mounted by now. Neither is a copy that a program made and never put anywhere, and
        // that could begin at any folder inside.
        if !listed && !self.is_mounted(mount)? {
            return Ok(true);
        }
        self.is_inside(fd, seen, mount)
    }

    fn is_mounted(&mut self, id: u64) -> io::Result<bool> {
        if !self.mounts.contains(&id) {
            // It may be new.
            self.mounts = mounts(Path::new("/proc/self"))?
                .iter()
                .map(|m| m.id)
                .collect();
        }
        Ok(self.mounts.contains(&id))
    }

    /// Whether a folder that wasn't there when the files were listed is in the lent one all the same.
    fn is_inside(&mut self, mut fd: OwnedFd, mut seen: Seen, mut mount: u64) -> io::Result<bool> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut way = Vec::new();
        let inside = loop {
            let spot = (mount, seen.dev, seen.inode);
            if let Some(known) = self.known.get(&spot) {
                break *known;
            }
            if way.len() == MAX_UP || self.is_late() {
                // Not kept: another program's folder may be on this way too, and nearer to the top.
                return Ok(true);
            }
            way.push(spot);
            let up = rustix::fs::openat(&fd, "..", flags, Mode::empty())
                .map_err(io::Error::from)
                .and_then(|up| Seen::of(&up).map(|s| (up, s)));
            let Ok((up, above)) = up else {
                // It was removed, or it is a file system that closes itself to root.
                break false;
            };
            if self.files.has(&above) {
                break true;
            }
            if (above.dev, above.inode) == (seen.dev, seen.inode) {
                break false;
            }
            mount = mount_of(&up)?;
            (fd, seen) = (up, above);
        };
        self.known
            .extend(way.into_iter().map(|spot| (spot, inside)));
        Ok(inside)
    }

    /// Whether a socket of this thread has a handle under way that nobody took out yet.
    fn has_handle_under_way(&self, task: &Path) -> bool {
        let Ok(list) = fs::read_dir(task.join("fdinfo")) else {
            return false;
        };
        list.flatten().any(|e| {
            self.is_late()
                || fs::read_to_string(e.path()).is_ok_and(|t| {
                    t.lines()
                        .filter_map(|l| l.strip_prefix("scm_fds:"))
                        .any(|n| n.trim() != "0")
                })
        })
    }
}

/// Whether a handle is a mount namespace, which a process can enter later though nobody is in it now, or a mount that is
/// being made.
fn is_way_in(link: &Path, own: &Path) -> bool {
    fs::read_link(link).is_ok_and(|to| {
        let name = to.as_os_str().as_bytes();
        name == b"anon_inode:[fscontext]" || name.starts_with(b"mnt:[") && to != own
    })
}

fn is_overlay(fd: impl AsFd) -> io::Result<bool> {
    Ok(u32::try_from(rustix::fs::fstatfs(fd)?.f_type).is_ok_and(|t| t == OVERLAY))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_are_read_as_the_kernel_writes_them() {
        let text = b"29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n\
            301 29 8:1 /home/sam/my\\040site /run/a\\134b rw master:1 - ext4 /dev/root rw\n";
        let all = parse(text).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(
            all[1],
            Mount {
                id: 301,
                dev: b"8:1".to_vec(),
                root: "/home/sam/my site".into(),
                at: "/run/a\\b".into(),
            }
        );
        assert_eq!(parse(b"29 1 8:1 /\n"), None);
        assert_eq!(unescaped(b"a\\04"), Path::new("a\\04"));
        assert_eq!(unescaped(b"a\\999"), Path::new("a\\999"));
    }
}
