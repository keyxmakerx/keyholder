//! The file of a delivered value: writing it, telling whether it is still as it was written, and removing it wherever it
//! went meanwhile.

use crate::folders::acl::attribute;
use crate::folders::survey::Refusal;
use crate::folders::walk::{Pin, Seen, open_real};
use crate::records::{gone_is_fine, sync_dir};
use rustix::fs::{AtFlags, Dir, FileType, Gid, Mode, OFlags, Uid};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;

const LIST: &str = "system.posix_acl_access";
/// The file systems that are empty after a start of the machine: tmpfs and ramfs.
const IN_MEMORY: [u32; 2] = [0x0102_1994, 0x8584_58f6];

/// What was written, so that it is known again. Nothing of the value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Placed {
    folder: Pin,
    inode: u64,
    /// When the file was made, if the file system says so. The number of one that was deleted soon belongs to another.
    born: Option<(i64, u32)>,
    uid: u32,
    gid: u32,
    mode: u32,
    /// Whether it is gone after the machine starts again.
    in_memory: bool,
}

/// Nobody knows where the value is by now.
#[derive(Debug, thiserror::Error)]
#[error(
    "the folder that the value was in (its number was {0}) isn't at its place any more, so the value may still be somewhere"
)]
pub(super) struct Lost(u64);

impl Lost {
    pub(super) fn is(e: &io::Error) -> bool {
        e.get_ref().is_some_and(|e| e.is::<Self>())
    }
}

/// Handles of the folder and the file, which stay right whatever either is called later.
#[derive(Debug)]
pub(super) struct Held {
    pub(super) placed: Placed,
    dir: OwnedFd,
    file: Option<OwnedFd>,
}

fn split(path: &Path) -> io::Result<(&str, &OsStr)> {
    let dir = path.parent().and_then(Path::to_str);
    dir.zip(path.file_name())
        .ok_or_else(|| ErrorKind::InvalidInput.into())
}

fn is_gone(e: &io::Error) -> bool {
    e.kind() == ErrorKind::NotFound
}

/// A file in a folder, without reading it or following a link.
fn file_in(dir: &OwnedFd, name: impl rustix::path::Arg) -> io::Result<Option<(OwnedFd, Seen)>> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(None),
        fd => fd?,
    };
    let seen = Seen::of(&fd)?;
    Ok(Some((fd, seen)))
}

fn readable(dir: &OwnedFd) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::openat(dir, ".", flags, Mode::empty())?)
}

/// Writes a file whole or not at all, with its owner and rights from the start. The folder is opened with no link on the
/// way, and nothing is ever written through a name that someone could swap. `part` is what the file is called until it is
/// whole.
pub(super) fn put(
    path: &Path,
    part: &str,
    bytes: &[u8],
    (uid, gid): (u32, u32),
    mode: u32,
) -> io::Result<Held> {
    let (at, name) = split(path)?;
    let dir = open_real(at)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut f = File::from(rustix::fs::openat(&dir, part, flags, Mode::empty())?);
    let r = || -> io::Result<Held> {
        // The folder may have a list for new files.
        match rustix::fs::fremovexattr(&f, LIST) {
            Err(Errno::NODATA | Errno::NOTSUP) => {}
            r => r?,
        }
        f.write_all(bytes)?;
        rustix::fs::fchown(&f, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
        rustix::fs::fchmod(&f, Mode::from_raw_mode(mode))?;
        f.sync_all()?;
        let (file, seen) = file_in(&dir, part)?.ok_or(ErrorKind::NotFound)?;
        let system = u32::try_from(rustix::fs::fstatfs(&dir)?.f_type);
        let placed = Placed {
            folder: Pin::of(&dir)?,
            inode: seen.inode,
            born: seen.born,
            uid,
            gid,
            mode,
            in_memory: system.is_ok_and(|t| IN_MEMORY.contains(&t)),
        };
        rustix::fs::renameat(&dir, part, &dir, name)?;
        Ok(Held {
            placed,
            dir: dir.try_clone()?,
            file: Some(file),
        })
    }();
    if r.is_err() {
        let _ = rustix::fs::unlinkat(&dir, part, AtFlags::empty());
    }
    let held = r?;
    sync_dir(Path::new(at))?;
    Ok(held)
}

impl Held {
    /// Finds a value again that an earlier helper wrote, also under another name in the same folder. `None` if it is gone
    /// for sure.
    ///
    /// # Errors
    ///
    /// [`Lost`], or something can't be looked at.
    pub(super) fn find(path: &Path, placed: &Placed) -> io::Result<Option<Self>> {
        if placed.in_memory && !placed.folder.is_of_this_boot()? {
            return Ok(None);
        }
        let lost = || io::Error::other(Lost(placed.folder.inode()));
        let (at, name) = split(path)?;
        let dir = match open_real(at) {
            // A link, or no folder.
            Err(e)
                if matches!(
                    Errno::from_io_error(&e),
                    Some(Errno::NOENT | Errno::LOOP | Errno::NOTDIR)
                ) =>
            {
                return Err(lost());
            }
            d => d?,
        };
        if !placed.folder.is(&Pin::of(&dir)?) {
            return Err(lost());
        }
        let ours = |f: &(OwnedFd, Seen)| (f.1.inode, f.1.born) == (placed.inode, placed.born);
        let mut file = file_in(&dir, name)?.filter(ours);
        // Without that time, one of another name could be anybody's, and it would be emptied.
        if file.is_none() && placed.born.is_some() {
            for e in Dir::read_from(readable(&dir)?)? {
                let e = e?;
                if e.ino() == placed.inode {
                    file = file_in(&dir, e.file_name())?.filter(ours);
                }
            }
        }
        Ok(Some(Self {
            placed: placed.clone(),
            dir,
            file: file.map(|f| f.0),
        }))
    }

    /// Whether the file still has a name somewhere.
    fn exists(&self) -> io::Result<bool> {
        match &self.file {
            Some(f) => Ok(Seen::of(f)?.names > 0),
            None => Ok(false),
        }
    }

    /// Whether the very file that was written is at this path.
    pub(super) fn is_at(&self, path: &Path) -> io::Result<bool> {
        let (at, name) = split(path)?;
        let dir = match open_real(at) {
            Err(e) if is_gone(&e) => return Ok(false),
            d => d?,
        };
        let Some((_, there)) = file_in(&dir, name)? else {
            return Ok(false);
        };
        let Some(file) = &self.file else {
            return Ok(false);
        };
        let ours = Seen::of(file)?;
        Ok((ours.dev, ours.inode) == (there.dev, there.inode))
    }

    /// Why the value isn't as it was written any more, if so. That something else replaced the file in its folder is fine
    /// if its rights are.
    pub(super) fn check(&self, path: &Path) -> io::Result<Option<Refusal>> {
        let (at, name) = split(path)?;
        let exists = self.exists()?;
        let away = || {
            Some(if exists {
                Refusal::new("moved", "it isn't where it was written any more")
            } else {
                Refusal::new("gone", "someone removed it")
            })
        };
        // With a link or something else in the folder's place, this fails too.
        let Ok(dir) = open_real(at) else {
            return Ok(away());
        };
        let (was, is) = (Seen::of(&self.dir)?, Seen::of(&dir)?);
        if (was.dev, was.inode) != (is.dev, is.inode) {
            return Ok(away());
        }
        let Some((fd, f)) = file_in(&dir, name)? else {
            return Ok(away());
        };
        if exists && !self.is_at(path)? {
            return Ok(away());
        }
        if !FileType::from_raw_mode(f.mode).is_file() {
            return Ok(Some(Refusal::new("gone", "something else is in its place")));
        }
        let list = match attribute(&fd, LIST) {
            Err(e) if Errno::from_io_error(&e) == Some(Errno::NOTSUP) => None,
            l => l?,
        };
        let p = &self.placed;
        if (f.uid, f.gid) != (p.uid, p.gid) || f.mode & 0o7777 & !p.mode != 0 || list.is_some() {
            let why = "someone changed who may read it";
            return Ok(Some(Refusal::new("rights_changed", why)));
        }
        Ok(None)
    }

    /// Empties the file, whatever it is called now and however many names it has.
    pub(super) fn wipe(&self) -> io::Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        if !self.exists()? {
            return Ok(());
        }
        let own = format!("/proc/self/fd/{}", file.as_raw_fd());
        let f = OpenOptions::new().write(true).truncate(true).open(own)?;
        f.sync_all()
    }
}

/// Removes a file that was only partly written.
pub(super) fn remove_part(path: &Path, part: &str) -> io::Result<()> {
    match open_real(split(path)?.0) {
        Err(e) if is_gone(&e) => Ok(()),
        dir => unlink(&dir?, &[part.as_ref()]),
    }
}

/// Removes a value. No link on the way is followed, since a delivery may have to go exactly because someone else can change
/// a folder on the way by now. `held` is `None` if it isn't known whether it was written at all.
pub(super) fn remove(path: &Path, part: &str, held: Option<&Held>) -> io::Result<()> {
    let (at, name) = split(path)?;
    let Some(h) = held else {
        return match open_real(at) {
            Err(e) if is_gone(&e) => Ok(()),
            dir => unlink(&dir?, &[part.as_ref(), name]),
        };
    };
    h.wipe()?;
    unlink(&h.dir, &[part.as_ref(), name])
}

fn unlink(dir: &OwnedFd, names: &[&OsStr]) -> io::Result<()> {
    for n in names {
        gone_is_fine(rustix::fs::unlinkat(dir, *n, AtFlags::empty()).map_err(io::Error::from))?;
    }
    match readable(dir) {
        // The folder itself was removed.
        Err(e) if is_gone(&e) => Ok(()),
        d => File::from(d?).sync_all(),
    }
}
