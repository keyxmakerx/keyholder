//! What is done with the files of lent folders. Decision 0005.
//!
//! The kernel's records say who used which file. They don't say what changed, and a write through a memory map leaves
//! none. So the helper also keeps a list of what is in the folder, and looks again: at a file soon after a record of a
//! write, and at everything every few minutes. A difference that no record explains is never put down to the AI.
//!
//! The thread that reads the kernel's records must never wait for a disk. It only touches [`State`], which nobody holds
//! for long. Looking at files happens under [`Work`], on other threads.

use super::Recorder;
use super::log::now_ms;
use super::parse::{Event, Item, KEY_FILE, Role, Use};
use super::rules::{Rule, for_folder};
use super::{Account, Stop};
use crate::folders::keeper::Watch;
use crate::folders::walk::{Entry, Names, Order, WalkError, open_real, walk};
use crate::folders::{private, raise_limit};
use crate::program::hex;
use crate::records;
use kh_core::activity::FileAction;
use kh_core::id::FolderLoanId;
use kh_core::root::folder::{FolderDoc, is_secret_name, is_secret_text};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime};

/// How long a file has to be quiet before it is looked at.
const QUIET: Duration = Duration::from_secs(2);
/// How often a file is looked at that is never quiet.
const BUSY: Duration = Duration::from_secs(60);
/// How often everything is looked at.
const WALK: Duration = Duration::from_secs(5 * 60);
/// How often there is a look whether something is due.
const TURN: Duration = Duration::from_millis(500);
/// Files up to this size are hashed.
const HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Text files up to this size are copied.
const COPY_BYTES: u64 = 256 * 1024;
/// A folder with more files than this is listed by name, size and time only.
const MAX_HASHED: usize = 50_000;
/// So is one where the first look would have to read more than this.
const MAX_FIRST_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// The most bytes of copies for one loan. Later contents are only hashed.
const LOAN_COPIES: u64 = 1024 * 1024 * 1024;
/// The most bytes of copies of loans that are over. The oldest go first.
const OLD_COPIES: u64 = 2 * 1024 * 1024 * 1024;
/// How long what a loan left is kept.
const AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// How many files may wait for a look. What is over that is found by the next walk.
const MAX_PENDING: usize = 100_000;
/// How deep a folder can be. The kernel's own limit for a path is lower.
const MAX_DEPTH: usize = 2048;

/// One thing that a record says was done with a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deed {
    /// When, in Unix milliseconds.
    pub at: u64,
    /// The kernel's number for it.
    pub serial: u64,
    /// The loan.
    pub loan: FolderLoanId,
    /// What.
    pub action: FileAction,
    /// The file, from the lent folder. If it can't be told where that is, the name as the program gave it.
    pub path: String,
    /// Its new name.
    pub to: Option<String>,
    /// The program.
    pub program: String,
    /// The process.
    pub pid: u32,
    /// Its parent.
    pub ppid: u32,
    /// The account that logged in, or `u32::MAX`.
    pub auid: u32,
    /// The account it runs as.
    pub uid: u32,
    /// The account whose rights it uses.
    pub euid: u32,
    /// Whether something was too long to keep whole.
    pub cut: bool,
}

/// What a file held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    /// Its size.
    pub size: u64,
    /// The SHA-256, unless it is too large or a folder.
    pub sha256: Option<String>,
    /// Whether there is a copy by that name.
    pub copy: bool,
}

/// A file that is different from the last look.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    /// When it was looked at, in Unix milliseconds.
    pub at: u64,
    /// The loan.
    pub loan: FolderLoanId,
    /// Made, different, or gone.
    pub action: FileAction,
    /// The file, from the lent folder.
    pub path: String,
    /// What it held at the last look.
    pub was: Option<Content>,
    /// What it holds now.
    pub now: Option<Content>,
    /// The program that a record names for it. `None` if there is no such record.
    pub program: Option<String>,
}

/// What is known of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    /// `f` for a file, `d` for a folder, `l` for a link, and `o` for anything else.
    kind: char,
    inode: u64,
    mtime: (i64, u32),
    ctime: (i64, u32),
    content: Content,
    /// It was changed so shortly before the look that a later change could have the same time.
    fresh: bool,
    /// The AI has opened it for writing. Such a file is read again at the end, whatever its times say, since a memory
    /// map can change it without moving them.
    used: bool,
    /// The last walk that saw it.
    #[serde(skip)]
    round: u32,
}

impl Note {
    /// Whether it hasn't been changed since, going by what only the kernel can set.
    fn is_as(&self, now: &Self) -> bool {
        !self.fresh
            && self.kind == now.kind
            && self.inode == now.inode
            && self.ctime == now.ctime
            && self.mtime == now.mtime
            && self.content.size == now.content.size
    }

    /// Whether it holds the same. Without a hash, the size and time have to do.
    fn holds(&self, now: &Self) -> bool {
        if self.kind != now.kind {
            return false;
        }
        if self.kind == 'd' {
            return true;
        }
        self.content.size == now.content.size
            && match (&self.content.sha256, &now.content.sha256) {
                (Some(a), Some(b)) => a == b,
                _ => self.mtime == now.mtime && self.inode == now.inode,
            }
    }
}

/// A file that a record of a change names, until it is looked at.
#[derive(Debug, Clone)]
struct Pending {
    order: u64,
    first: Instant,
    last: Instant,
    program: String,
    wrote: bool,
}

/// What the thread that reads records needs.
#[derive(Debug, Default)]
struct State {
    /// What the folder holds, by path.
    index: BTreeMap<PathBuf, Note>,
    /// The folder and the name of each file and folder, by number.
    names: HashMap<u64, (u64, OsString)>,
    /// The lent folder's own number.
    top: u64,
    pending: BTreeMap<PathBuf, Pending>,
    /// Folders and files with a new name, which the index doesn't have yet.
    moves: Vec<(u64, PathBuf, PathBuf)>,
    order: u64,
    round: u32,
    /// More happened than could be followed, so everything has to be looked at.
    behind: bool,
}

/// What looking at files needs, one look at a time.
#[derive(Debug)]
struct Work {
    top: OwnedFd,
    journal: Option<BufWriter<File>>,
    /// Bytes of copies so far.
    copied: u64,
    /// By name, size and time only.
    thin: bool,
    /// Names that the owner added to those that look like secrets.
    secret: BTreeSet<String>,
    walked: Instant,
    /// The loan is over and its files change hands, so nothing is looked at any more.
    settled: bool,
}

/// What is needed to go on with a loan after a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    account: String,
    uid: u32,
    path: String,
    inode: u64,
}

/// One lent folder.
#[derive(Debug)]
struct Lent {
    id: FolderLoanId,
    kept: Kept,
    dir: PathBuf,
    work: Mutex<Work>,
    state: Mutex<State>,
}

/// A line of the list on disk: what a path holds now, or that it is gone or has moved.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    Is(String, Note),
    Gone(String),
    Moved(String, String),
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A path as text that leads back to the same bytes. A name can't hold a zero byte, so that marks one that isn't text.
fn written(p: &Path) -> String {
    p.to_str().map_or_else(
        || format!("\0{}", hex(p.as_os_str().as_bytes())),
        str::to_owned,
    )
}

fn read_back(t: &str) -> PathBuf {
    let Some(h) = t.strip_prefix('\0') else {
        return t.into();
    };
    let bytes: Vec<u8> = (0..h.len() / 2)
        .filter_map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    OsString::from_vec(bytes).into()
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// The path of a number, by the names on the way up.
fn climb(names: &HashMap<u64, (u64, OsString)>, top: u64, mut inode: u64) -> Option<PathBuf> {
    let mut up = Vec::new();
    while inode != top {
        let (parent, name) = names.get(&inode)?;
        up.push(name.as_os_str());
        if up.len() > MAX_DEPTH {
            return None;
        }
        inode = *parent;
    }
    Some(up.into_iter().rev().collect())
}

/// `from` and what is in it, moved to `to`.
fn moved(p: &Path, from: &Path, to: &Path) -> Option<PathBuf> {
    let rest = p.strip_prefix(from).ok()?;
    Some(if rest.as_os_str().is_empty() {
        to.to_owned()
    } else {
        to.join(rest)
    })
}

/// A name without the slashes at its end.
fn split_end(name: &[u8]) -> &[u8] {
    let end = name.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1);
    &name[..end]
}

/// The last part of a name, behind the rest of it.
fn split(name: &[u8]) -> (&[u8], &[u8]) {
    let name = split_end(name);
    match name.iter().rposition(|b| *b == b'/') {
        None => (b"", name),
        Some(i) => (split_end(&name[..i]), &name[i + 1..]),
    }
}

impl State {
    /// Where a name is that was made or removed: its folder's number and its last part. `from` is the folder that a
    /// renamed file came from.
    fn place<'i>(
        &self,
        items: &'i [Item],
        i: &'i Item,
        from: Option<u64>,
    ) -> Option<(u64, &'i OsStr)> {
        let (dir, name) = split(&i.name);
        if name.is_empty() || name == b"." || name == b".." {
            return None;
        }
        let name = OsStr::from_bytes(name);
        let parents = || items.iter().filter(|p| p.role == Role::Parent);
        // The names of the folders don't tell enough: for a file named from a handle, it is the program's own folder.
        let known = self.names.get(&i.inode).filter(|(up, n)| {
            i.role == Role::Deleted && n == name && parents().any(|p| p.inode == *up)
        });
        if let Some((up, _)) = known {
            return Some((*up, name));
        }
        // A rename names two folders, or one if the file stays in it.
        let other = from.and_then(|f| {
            parents()
                .find(|p| p.inode != f)
                .or_else(|| parents().next())
        });
        let p = other
            .or_else(|| parents().find(|p| !dir.is_empty() && split_end(&p.name) == dir))
            .or_else(|| parents().next())?;
        Some((p.inode, name))
    }

    fn wait(&mut self, path: PathBuf, program: &str, wrote: bool) {
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&path) {
            self.behind = true;
            return;
        }
        self.order += 1;
        let now = Instant::now();
        let p = self.pending.entry(path).or_insert_with(|| Pending {
            order: 0,
            first: now,
            last: now,
            program: String::new(),
            wrote: false,
        });
        p.order = self.order;
        p.last = now;
        p.wrote |= wrote;
        if p.program != program {
            program.clone_into(&mut p.program);
        }
    }

    /// What a record says, with the paths found out: the action, the path, and the new one.
    fn read(
        &mut self,
        e: &Event,
        prefix: &dyn Fn() -> PathBuf,
    ) -> Vec<(FileAction, PathBuf, Option<PathBuf>)> {
        let mut out = Vec::new();
        let by_name = |i: &Item| {
            let name = Path::new(OsStr::from_bytes(&i.name));
            let whole = Path::new(&e.cwd).join(name);
            whole
                .strip_prefix(prefix())
                .map_or_else(|_| name.to_owned(), Path::to_path_buf)
        };
        let (mut made, mut gone) = (Vec::new(), Vec::new());
        for i in &e.items {
            match i.role {
                Role::Created => made.push(i),
                Role::Deleted => gone.push(i),
                _ => {}
            }
        }
        let renames = gone.iter().any(|g| made.iter().any(|m| m.inode == g.inode));
        let quiet = made.is_empty() && gone.is_empty();
        for i in gone {
            let at = self.place(&e.items, i, None);
            let known =
                at.and_then(|(dir, name)| climb(&self.names, self.top, dir).map(|d| d.join(name)));
            let known = known.or_else(|| climb(&self.names, self.top, i.inode));
            let from = known.clone().unwrap_or_else(|| by_name(i));
            let to = made.iter().position(|m| m.inode == i.inode);
            let Some(m) = to.map(|n| made.remove(n)) else {
                self.names.remove(&i.inode);
                if known.is_some() {
                    self.wait(from.clone(), &e.exe, false);
                } else {
                    self.behind = true;
                }
                // One that a rename put another in the place of is part of that.
                if !renames {
                    out.push((FileAction::Deleted, from, None));
                }
                continue;
            };
            let to = self.add(e, m, at.map(|(dir, _)| dir));
            match (&known, &to) {
                (Some(from), Some(to)) => {
                    self.order += 1;
                    self.moves.push((self.order, from.clone(), to.clone()));
                    self.wait(from.clone(), &e.exe, false);
                    self.wait(to.clone(), &e.exe, false);
                }
                _ => self.behind = true,
            }
            let to = to.unwrap_or_else(|| by_name(m));
            out.push((FileAction::Renamed, from, Some(to)));
        }
        for m in made {
            let at = self.add(e, m, None);
            if let Some(p) = &at {
                self.wait(p.clone(), &e.exe, true);
            } else {
                self.behind = true;
            }
            out.push((FileAction::Created, at.unwrap_or_else(|| by_name(m)), None));
        }
        if quiet {
            for i in &e.items {
                let action = match e.use_ {
                    Use::Glance => continue,
                    // Looking into a folder says little, and happens all the time.
                    Use::Read if i.folder => continue,
                    _ if i.role != Role::Normal => continue,
                    Use::Read => FileAction::Read,
                    Use::Write => FileAction::Written,
                    Use::Rights => FileAction::Rights,
                };
                let known = climb(&self.names, self.top, i.inode);
                if action != FileAction::Read {
                    match &known {
                        Some(p) => self.wait(p.clone(), &e.exe, action == FileAction::Written),
                        None => self.behind = true,
                    }
                }
                out.push((action, known.unwrap_or_else(|| by_name(i)), None));
            }
        }
        out
    }

    /// Learns the name of something new, and says where it is.
    fn add(&mut self, e: &Event, i: &Item, from: Option<u64>) -> Option<PathBuf> {
        let (dir, name) = self.place(&e.items, i, from)?;
        let dir_path = climb(&self.names, self.top, dir)?;
        let path = dir_path.join(name);
        self.names.insert(i.inode, (dir, name.to_owned()));
        Some(path)
    }

    /// Gives what was in a renamed folder its new path.
    fn follow(&mut self, order: u64, from: &Path, to: &Path) {
        // Paths sort by their parts, so what is in a folder comes right behind it.
        let mine: Vec<PathBuf> = self
            .index
            .range(from.to_owned()..)
            .take_while(|(p, _)| p.starts_with(from))
            .map(|(p, _)| p.clone())
            .collect();
        for p in mine {
            if let (Some(to), Some(n)) = (moved(&p, from, to), self.index.remove(&p)) {
                // One that takes the place of another, as editors save a file, is compared with that other one.
                self.index.entry(to).or_insert(n);
            }
        }
        let waiting: Vec<PathBuf> = self
            .pending
            .iter()
            .filter(|(p, w)| w.order < order && p.starts_with(from) && *p != from)
            .map(|(p, _)| p.clone())
            .collect();
        for p in waiting {
            if let (Some(to), Some(w)) = (moved(&p, from, to), self.pending.remove(&p)) {
                self.pending.entry(to).or_insert(w);
            }
        }
    }
}

const INSIDE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// What a handle shows without reading it.
fn note_of(fd: impl AsFd) -> io::Result<Note> {
    let s = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
    let kind = match FileType::from_raw_mode(u32::from(s.stx_mode)) {
        FileType::RegularFile => 'f',
        FileType::Directory => 'd',
        FileType::Symlink => 'l',
        _ => 'o',
    };
    let ctime = (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec);
    let age = i128::from(now_ms()) - i128::from(ctime.0) * 1000 - i128::from(ctime.1 / 1_000_000);
    Ok(Note {
        kind,
        inode: s.stx_ino,
        mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
        ctime,
        content: Content {
            size: if kind == 'd' { 0 } else { s.stx_size },
            sha256: None,
            copy: false,
        },
        fresh: age < 1000,
        used: false,
        round: 0,
    })
}

/// Opens one file in the folder, with no link and no other mount on the way.
fn open_file(top: &OwnedFd, path: &Path, flags: OFlags) -> io::Result<Option<OwnedFd>> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat2(top, path, flags, Mode::empty(), INSIDE) {
        // It is gone, or something else is in its place or on the way.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => Ok(None),
        r => Ok(Some(r?)),
    }
}

/// Reads a file to its hash, and returns its bytes if they are few.
fn read_file(f: &mut impl Read, size: u64) -> io::Result<(u64, String, Option<Vec<u8>>)> {
    let mut hash = Sha256::new();
    let mut kept = (size <= COPY_BYTES).then(Vec::new);
    let mut n = 0_u64;
    let mut buf = vec![0; 128 * 1024];
    loop {
        let got = f.read(&mut buf)?;
        if got == 0 {
            break;
        }
        n += got as u64;
        hash.update(&buf[..got]);
        if n > COPY_BYTES {
            kept = None;
        }
        if let Some(k) = &mut kept {
            k.extend(&buf[..got]);
        }
        if n > HASH_BYTES {
            // It grew while it was read.
            break;
        }
    }
    Ok((n, hex(&hash.finalize()), kept))
}

fn is_text(b: &[u8]) -> bool {
    !b.contains(&0) && std::str::from_utf8(b).is_ok()
}

impl Lent {
    /// Whether a file of this name may be copied.
    fn may_copy(w: &Work, path: &Path) -> bool {
        !path
            .iter()
            .any(|n| is_secret_name(&n.to_string_lossy(), &w.secret))
    }

    /// Looks at one file, and reads it if it can be told that way what it holds. Keeps a copy of a text.
    fn examine(&self, w: &mut Work, path: &Path) -> io::Result<Option<Note>> {
        let Some(fd) = open_file(&w.top, path, OFlags::PATH)? else {
            return Ok(None);
        };
        let mut note = note_of(&fd)?;
        if w.thin {
            return Ok(Some(note));
        }
        let bytes = match note.kind {
            'l' => {
                let to = rustix::fs::readlinkat(&fd, "", Vec::new())?.into_bytes();
                note.content.sha256 = Some(hex(&Sha256::digest(&to)));
                Some(to)
            }
            'f' if note.content.size <= HASH_BYTES => {
                let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOATIME | OFlags::NOCTTY;
                let Some(f) = open_file(&w.top, path, flags)? else {
                    return Ok(None);
                };
                // The same file, so nothing that reading would do something to.
                if note_of(&f)?.inode != note.inode {
                    note.fresh = true;
                    return Ok(Some(note));
                }
                let (n, sha256, bytes) = read_file(&mut File::from(f), note.content.size)?;
                note.fresh |= n != note.content.size;
                note.content.size = n;
                note.content.sha256 = Some(sha256);
                bytes
            }
            _ => None,
        };
        if let (Some(b), Some(sha256)) = (bytes, &note.content.sha256)
            && is_text(&b)
            && Self::may_copy(w, path)
            && !is_secret_text(&b)
        {
            note.content.copy = self.copy(w, sha256, &b)?;
        }
        Ok(Some(note))
    }

    fn copies(&self) -> PathBuf {
        self.dir.join("copies")
    }

    /// Keeps these bytes under their hash. Returns whether they are kept.
    fn copy(&self, w: &mut Work, sha256: &str, b: &[u8]) -> io::Result<bool> {
        let at = self.copies().join(sha256);
        if at.try_exists()? {
            return Ok(true);
        }
        if w.copied + b.len() as u64 > LOAN_COPIES {
            return Ok(false);
        }
        // Not `replace`, which waits for the disk each time. After a crash the hash shows whether a copy is whole.
        let new = at.with_extension("new");
        records::gone_is_fine(fs::remove_file(&new))?;
        records::open(&new, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?.write_all(b)?;
        fs::rename(&new, &at)?;
        w.copied += b.len() as u64;
        Ok(true)
    }

    fn write(w: &mut Work, e: &Step) -> io::Result<()> {
        if let Some(j) = &mut w.journal {
            serde_json::to_writer(&mut *j, e)?;
            j.write_all(b"\n")?;
        }
        Ok(())
    }

    /// Brings the index to where the renames so far have led.
    fn follow(&self, w: &mut Work) -> io::Result<()> {
        loop {
            let next = {
                let mut s = lock(&self.state);
                if s.moves.is_empty() {
                    return Ok(());
                }
                let (order, from, to) = s.moves.remove(0);
                s.follow(order, &from, &to);
                (from, to)
            };
            Self::write(w, &Step::Moved(written(&next.0), written(&next.1)))?;
        }
    }

    /// Looks at one path, and notes what is different. `by` is the record that explains it, if there is one.
    fn look(&self, w: &mut Work, path: &Path, by: Option<&Pending>) -> io::Result<Option<Found>> {
        let was = lock(&self.state).index.get(path).cloned();
        let now = self.examine(w, path)?;
        let now = now.map(|mut n| {
            n.used = by.is_some_and(|b| b.wrote) || was.as_ref().is_some_and(|x| x.used);
            n
        });
        let action = match (&was, &now) {
            (None, None) => return Ok(None),
            (Some(_), None) => Some(FileAction::Deleted),
            (None, Some(_)) => Some(FileAction::Created),
            (Some(a), Some(b)) => (!a.holds(b)).then_some(FileAction::Written),
        };
        let line = {
            let mut s = lock(&self.state);
            if let Some(n) = &now {
                let round = s.round;
                s.index.insert(path.to_owned(), Note { round, ..n.clone() });
                Step::Is(written(path), n.clone())
            } else {
                s.index.remove(path);
                Step::Gone(written(path))
            }
        };
        Self::write(w, &line)?;
        let Some(action) = action else {
            return Ok(None);
        };
        let found = Found {
            at: now_ms(),
            loan: self.id,
            action,
            path: path.to_string_lossy().into_owned(),
            was: was.map(|n| n.content),
            now: now.map(|n| n.content),
            program: by.map(|b| b.program.clone()),
        };
        let mut f = records::open(
            &self.changes(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND,
        )?;
        let mut text = serde_json::to_vec(&found)?;
        text.push(b'\n');
        f.write_all(&text)?;
        Ok(Some(found))
    }

    fn changes(&self) -> PathBuf {
        self.dir.join("changes")
    }

    /// Looks at the files that records named, once they are quiet, or all of them.
    fn due(&self, w: &mut Work, all: bool, tell: &mut Tell<'_>) -> io::Result<()> {
        self.follow(w)?;
        let now = Instant::now();
        let due: Vec<(PathBuf, Pending)> = {
            let mut s = lock(&self.state);
            let ready: Vec<PathBuf> = s
                .pending
                .iter()
                .filter(|(_, p)| all || now - p.last >= QUIET || now - p.first >= BUSY)
                .map(|(p, _)| p.clone())
                .collect();
            // Taken out first: a record that comes during the look asks for another one.
            ready
                .into_iter()
                .filter_map(|p| s.pending.remove_entry(&p))
                .collect()
        };
        for (path, p) in due {
            match self.look(w, &path, Some(&p)) {
                Ok(f) => f.into_iter().try_for_each(&mut *tell)?,
                Err(e) => {
                    // Not forgotten, and not in the way of the others.
                    lock(&self.state).pending.entry(path).or_insert(p);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Fills the index for the first time.
    fn first(&self, w: &mut Work, files: u32) -> io::Result<()> {
        w.thin = files as usize > MAX_HASHED;
        let mut all = Vec::new();
        self.each(w, &mut |s, path, note| {
            all.push(path.to_owned());
            let round = s.round;
            s.index.insert(
                path.to_owned(),
                Note {
                    round,
                    ..note.clone()
                },
            );
        })?
        .into_iter()
        .next()
        .map_or(Ok(()), |e| Err(other(e)))?;
        let mut bytes = 0;
        for p in &all {
            if w.thin {
                break;
            }
            let size = lock(&self.state).index.get(p).map(|n| n.content.size);
            bytes += size.filter(|s| *s <= HASH_BYTES).unwrap_or(0);
            if bytes > MAX_FIRST_BYTES {
                w.thin = true;
                break;
            }
            if let Some(n) = self.examine(w, p)? {
                lock(&self.state).index.insert(p.clone(), n);
            }
        }
        self.save(w)
    }

    /// Writes the whole index anew, and goes on from there.
    fn save(&self, w: &mut Work) -> io::Result<()> {
        let at = self.dir.join("index");
        let new = at.with_extension("new");
        records::gone_is_fine(fs::remove_file(&new))?;
        let f = records::open(&new, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        let mut to = BufWriter::new(f);
        serde_json::to_writer(&mut to, &w.thin)?;
        to.write_all(b"\n")?;
        // Only the paths are copied under the lock.
        let paths: Vec<PathBuf> = lock(&self.state).index.keys().cloned().collect();
        for p in paths {
            let note = lock(&self.state).index.get(&p).cloned();
            if let Some(n) = note {
                serde_json::to_writer(&mut to, &Step::Is(written(&p), n))?;
                to.write_all(b"\n")?;
            }
        }
        to.flush()?;
        to.get_ref().sync_all()?;
        fs::rename(&new, &at)?;
        records::sync_dir(&self.dir)?;
        w.journal = Some(to);
        Ok(())
    }

    /// Reads the index back. Returns whether there was a whole one.
    fn load(&self, w: &mut Work) -> io::Result<bool> {
        let f = match records::open(&self.dir.join("index"), OFlags::RDONLY) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            f => f?,
        };
        let mut lines = BufReader::new(f).split(b'\n');
        w.thin = lines
            .next()
            .transpose()?
            .and_then(|l| serde_json::from_slice(&l).ok())
            .ok_or(ErrorKind::InvalidData)?;
        let mut s = lock(&self.state);
        for l in lines {
            // The last line may be half of one.
            let Ok(e) = serde_json::from_slice::<Step>(&l?) else {
                break;
            };
            match e {
                Step::Is(p, n) => {
                    s.index.insert(read_back(&p), n);
                }
                Step::Gone(p) => {
                    s.index.remove(&read_back(&p));
                }
                Step::Moved(a, b) => s.follow(0, &read_back(&a), &read_back(&b)),
            }
        }
        drop(s);
        for e in fs::read_dir(self.copies())? {
            w.copied += e?.metadata()?.len();
        }
        Ok(true)
    }

    /// Goes through the folder, and tells `visit` of each thing in it, with the state. Learns all names on the way.
    fn each(
        &self,
        w: &Work,
        visit: &mut dyn FnMut(&mut State, &Path, &Note),
    ) -> io::Result<Vec<WalkError>> {
        raise_limit();
        let mut problems = Vec::new();
        let mut above: Vec<u64> = Vec::new();
        let mut see = |e: &Entry<'_>| -> Result<(), WalkError> {
            let note = note_of(e.fd).map_err(|error| WalkError::Io {
                path: e.path.to_owned(),
                error,
            })?;
            above.truncate(e.depth);
            let mut s = lock(&self.state);
            if let (Some(up), Some(name)) = (above.last(), e.path.file_name()) {
                s.names.insert(note.inode, (*up, name.to_owned()));
            } else {
                s.top = note.inode;
            }
            above.push(note.inode);
            visit(&mut s, e.path, &note);
            Ok(())
        };
        walk(
            &w.top,
            &Names::default(),
            Order::Before,
            Some(&mut problems),
            &mut see,
        )
        .map_err(other)?;
        Ok(problems)
    }

    /// Compares the whole folder with the index. `caught_up` waits until every record of what was done before it is
    /// called has been read.
    fn compare(
        &self,
        w: &mut Work,
        last: bool,
        caught_up: &dyn Fn(),
        tell: &mut Tell<'_>,
    ) -> io::Result<()> {
        let round = {
            let mut s = lock(&self.state);
            s.round = s.round.wrapping_add(1);
            s.behind = false;
            s.round
        };
        let mut odd = Vec::new();
        let problems = self.each(w, &mut |s, path, note| {
            let same = s.index.get_mut(path).is_some_and(|n| {
                n.round = round;
                n.is_as(note) && !(last && n.used && n.kind == 'f')
            });
            if !same {
                odd.push(path.to_owned());
            }
        })?;
        for p in &problems {
            eprintln!("kh-hostd: {}: {p}", self.id);
        }
        let unseen = |p: &Path| {
            problems.iter().any(|x| match x {
                WalkError::Mount(at) | WalkError::Io { path: at, .. } => p.starts_with(at),
            })
        };
        odd.extend(
            lock(&self.state)
                .index
                .iter()
                .filter(|(p, n)| n.round != round && !unseen(p))
                .map(|(p, _)| p.clone()),
        );
        if !odd.is_empty() {
            // Only now is it known which of these a record explains.
            caught_up();
            self.due(w, last, tell)?;
            for p in odd {
                let by = {
                    let mut s = lock(&self.state);
                    if !last && s.pending.contains_key(&p) {
                        continue;
                    }
                    s.pending.remove(&p)
                };
                let found = self.look(w, &p, by.as_ref())?;
                found.into_iter().try_for_each(&mut *tell)?;
            }
        }
        if let Some(j) = &mut w.journal {
            j.flush()?;
            j.get_ref().sync_data()?;
        }
        w.walked = Instant::now();
        Ok(())
    }

    /// Whether the folder is still where the loan says, so that a rule for that path is about it.
    fn is_in_place(&self) -> bool {
        open_real(&self.kept.path)
            .and_then(note_of)
            .is_ok_and(|n| n.inode == self.kept.inode)
    }

    /// Whether the folder was deleted. Then nothing more can be done in it.
    fn is_gone(top: &OwnedFd) -> bool {
        statx(top, "", AtFlags::EMPTY_PATH, StatxFlags::NLINK).is_ok_and(|s| s.stx_nlink == 0)
    }
}

/// Takes what a look found.
type Tell<'a> = dyn FnMut(Found) -> io::Result<()> + 'a;

/// All folders that are lent now, and what is kept of earlier ones.
#[derive(Debug)]
pub struct Files {
    dir: PathBuf,
    /// Where the accounts find what is lent to them.
    places: PathBuf,
    lent: Mutex<BTreeMap<FolderLoanId, Arc<Lent>>>,
    by: OnceLock<Weak<Recorder>>,
}

impl Files {
    /// Nothing is recorded before a [`Recorder`] has it.
    #[must_use]
    pub fn new(dir: PathBuf, places: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            dir,
            places,
            lent: Mutex::default(),
            by: OnceLock::new(),
        })
    }

    pub(super) fn belongs(&self, to: Weak<Recorder>) {
        let _ = self.by.set(to);
    }

    fn recorder(&self) -> io::Result<Arc<Recorder>> {
        self.by
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| other("recording hasn't started"))
    }

    fn get(&self, id: FolderLoanId) -> Option<Arc<Lent>> {
        lock(&self.lent).get(&id).cloned()
    }

    /// The rules for all lent folders.
    ///
    /// # Errors
    ///
    /// A folder's rule is gone and can't be made again, because the folder has moved.
    pub(super) fn rules(&self, accounts: &[Account], listed: &[Rule]) -> Result<Vec<Rule>, Stop> {
        let all: Vec<Arc<Lent>> = lock(&self.lent).values().cloned().collect();
        let mut out = Vec::new();
        for l in all {
            let ranges = accounts
                .iter()
                .find(|a| a.name == l.kept.account)
                .map_or(&[][..], |a| &a.uids);
            let rules = for_folder(l.kept.uid, ranges, l.id, &l.kept.path);
            if !rules.iter().all(|r| listed.contains(r)) && !l.is_in_place() {
                // Deleted, so there is nothing to record. A look that is under way holds the handle, and then it is
                // still there.
                if l.work.try_lock().is_ok_and(|w| Lent::is_gone(&w.top)) {
                    continue;
                }
                return Err(Stop::Rules(format!(
                    "the lent folder {} isn't there any more",
                    l.kept.path
                )));
            }
            out.extend(rules);
        }
        Ok(out)
    }

    /// Reads one event about a lent folder. This is on the thread that must keep up with the kernel.
    pub(super) fn heard(&self, e: &Event) -> Vec<Deed> {
        let id = e
            .key
            .strip_prefix(KEY_FILE)
            .and_then(|k| FolderLoanId::parse(k).ok());
        let Some(loan) = id else {
            return Vec::new();
        };
        let lent = self.get(loan);
        let seen = if let Some(l) = &lent {
            lock(&l.state).read(e, &|| self.prefix(l, e))
        } else {
            State::default().read(e, &PathBuf::new)
        };
        seen.into_iter()
            .map(|(action, path, to)| Deed {
                at: e.at,
                serial: e.serial,
                loan,
                action,
                path: path.to_string_lossy().into_owned(),
                to: to.map(|t| t.to_string_lossy().into_owned()),
                program: e.exe.clone(),
                pid: e.pid,
                ppid: e.ppid,
                auid: e.auid,
                uid: e.uid,
                euid: e.euid,
                cut: e.cut,
            })
            .collect()
    }

    /// What the names in this event begin with: the folder's own path, or the place where the account sees it.
    fn prefix(&self, l: &Lent, e: &Event) -> PathBuf {
        let own = self.places.join(&l.kept.account);
        e.items
            .iter()
            .map(|i| Path::new(&e.cwd).join(OsStr::from_bytes(&i.name)))
            .find_map(|p| match p.strip_prefix(&own).ok()?.components().next() {
                Some(Component::Normal(n)) => Some(own.join(n)),
                _ => None,
            })
            .unwrap_or_else(|| PathBuf::from(&l.kept.path))
    }

    /// Looks after all lent folders. Never comes back.
    pub fn run(&self) {
        let mut pruned: Option<Instant> = None;
        loop {
            std::thread::sleep(TURN);
            let all: Vec<Arc<Lent>> = lock(&self.lent).values().cloned().collect();
            for l in all {
                if let Err(e) = self.turn(&l) {
                    eprintln!("kh-hostd: {}: the folder can't be looked at: {e}", l.id);
                    // Without a pause, one bad file would fill the log.
                    std::thread::sleep(TURN * 10);
                }
            }
            if pruned.is_none_or(|p| p.elapsed() > Duration::from_secs(3600)) {
                pruned = Some(Instant::now());
                if let Err(e) = self.prune(SystemTime::now(), OLD_COPIES) {
                    eprintln!("kh-hostd: what old loans left could not be removed: {e}");
                }
            }
        }
    }

    fn turn(&self, l: &Lent) -> io::Result<()> {
        // Someone else is at it, such as the first look or the last.
        let Ok(mut w) = l.work.try_lock() else {
            return Ok(());
        };
        if w.settled {
            return Ok(());
        }
        let r = self.recorder()?;
        let mut tell = |f: Found| r.found(&f);
        l.due(&mut w, false, &mut tell)?;
        // What couldn't be followed is looked for soon, but not all the time.
        let soon = lock(&l.state).behind && w.walked.elapsed() > QUIET * 5;
        if soon || w.walked.elapsed() > WALK {
            l.compare(&mut w, false, &|| r.caught_up(&l.kept.account), &mut tell)?;
        }
        if let Some(j) = &mut w.journal {
            j.flush()?;
        }
        Ok(())
    }

    fn folder(&self, id: FolderLoanId) -> PathBuf {
        self.dir.join(id.to_string())
    }

    /// Takes up a loan, with what is on the disk about it.
    fn take_up(&self, id: FolderLoanId, kept: Kept, top: OwnedFd) -> io::Result<(Arc<Lent>, bool)> {
        let secret = self.recorder()?.names_left_out();
        let l = Lent {
            id,
            state: Mutex::new(State {
                top: kept.inode,
                ..State::default()
            }),
            kept,
            dir: self.folder(id),
            work: Mutex::new(Work {
                top,
                journal: None,
                copied: 0,
                thin: false,
                secret,
                walked: Instant::now(),
                settled: false,
            }),
        };
        let known = l.load(&mut lock(&l.work))?;
        Ok((Arc::new(l), known))
    }

    /// Begins or goes on, with the rules in the kernel. `new` is taken out again if that fails.
    fn begin(&self, l: &Arc<Lent>, known: bool, files: u32) -> io::Result<()> {
        let r = self.recorder()?;
        let mut w = lock(&l.work);
        w.settled = false;
        lock(&self.lent).insert(l.id, l.clone());
        // First the rules, so that nothing falls between them and the look.
        drop(w);
        r.look(Some(&l.kept.account)).map_err(other)?;
        w = lock(&l.work);
        if known {
            let mut tell = |f: Found| r.found(&f);
            l.compare(&mut w, false, &|| r.caught_up(&l.kept.account), &mut tell)?;
            l.save(&mut w)
        } else {
            l.first(&mut w, files)
        }
    }

    /// Removes what is over: loans that ended long ago, and the oldest ones while the rest is too much.
    fn prune(&self, now: SystemTime, most: u64) -> io::Result<()> {
        let list = match fs::read_dir(&self.dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            l => l?,
        };
        let mut old = Vec::new();
        for e in list {
            let e = e?;
            let id = e
                .file_name()
                .to_str()
                .and_then(|n| FolderLoanId::parse(n).ok());
            // One with an index isn't over, even if the service has only just started.
            if id.is_none_or(|id| self.get(id).is_some()) || e.path().join("index").try_exists()? {
                continue;
            }
            let Ok(at) = fs::metadata(e.path().join("changes")).and_then(|m| m.modified()) else {
                // Not begun yet, or not removed wholly.
                continue;
            };
            let mut bytes = 0;
            for c in fs::read_dir(e.path().join("copies"))? {
                bytes += c?.metadata()?.len();
            }
            old.push((at, bytes, e.path()));
        }
        old.sort_unstable_by(|a, b| b.cmp(a));
        let mut total = 0;
        for (at, bytes, path) in old {
            total += bytes;
            if total > most || now.duration_since(at).is_ok_and(|a| a > AGE) {
                fs::remove_dir_all(path)?;
            }
        }
        Ok(())
    }

    /// Ends what is on the disk about a loan: keeps the changes and the copies that they name.
    fn close(&self, id: FolderLoanId) -> io::Result<()> {
        let dir = self.folder(id);
        if !dir.try_exists()? {
            return Ok(());
        }
        let mut named = BTreeSet::new();
        match records::open(&dir.join("changes"), OFlags::RDONLY) {
            Err(e) if e.kind() == ErrorKind::NotFound => return fs::remove_dir_all(dir),
            f => {
                for l in BufReader::new(f?).split(b'\n') {
                    if let Ok(f) = serde_json::from_slice::<Found>(&l?) {
                        let both = [f.was, f.now].into_iter().flatten();
                        named.extend(both.filter_map(|c| c.sha256));
                    }
                }
            }
        }
        for c in fs::read_dir(dir.join("copies"))? {
            let c = c?;
            if !c.file_name().to_str().is_some_and(|n| named.contains(n)) {
                fs::remove_file(c.path())?;
            }
        }
        // Last, since a folder without it counts as closed.
        records::gone_is_fine(fs::remove_file(dir.join("index")))
    }
}

impl Watch for Files {
    fn watch(&self, doc: &FolderDoc, top: &OwnedFd) -> io::Result<()> {
        let top = top.try_clone()?;
        if let Some(l) = self.get(doc.id) {
            lock(&l.work).top = top;
            return self.begin(&l, true, doc.files);
        }
        let dir = self.folder(doc.id);
        for d in [&self.dir, &dir, &dir.join("copies")] {
            private(d)?;
        }
        let kept = Kept {
            account: doc.account.clone(),
            uid: doc.uid,
            path: doc.path.clone(),
            inode: doc.inode,
        };
        records::replace(&dir.join("loan.json"), &serde_json::to_vec(&kept)?)?;
        let (l, known) = self.take_up(doc.id, kept, top)?;
        self.begin(&l, known, doc.files).inspect_err(|_| {
            lock(&self.lent).remove(&doc.id);
        })
    }

    fn settle(&self, id: FolderLoanId) -> io::Result<()> {
        let r = self.recorder()?;
        let l = if let Some(l) = self.get(id) {
            l
        } else {
            // The helper was started again, and the loan's time was over before the folder was opened again.
            let dir = self.folder(id);
            if !dir.join("index").try_exists()? {
                return Ok(());
            }
            let mut text = Vec::new();
            records::open(&dir.join("loan.json"), OFlags::RDONLY)?.read_to_end(&mut text)?;
            let kept: Kept = serde_json::from_slice(&text)?;
            let top = open_real(&kept.path).ok();
            let top = top.filter(|t| note_of(t).is_ok_and(|n| n.inode == kept.inode));
            let Some(top) = top else {
                return r.unchecked(id);
            };
            self.take_up(id, kept, top)?.0
        };
        let mut w = lock(&l.work);
        let mut tell = |f: Found| r.found(&f);
        let caught_up = || r.caught_up(&l.kept.account);
        caught_up();
        l.due(&mut w, true, &mut tell)?;
        l.compare(&mut w, true, &caught_up, &mut tell)?;
        w.settled = true;
        drop(w);
        r.settle()
    }

    fn unwatch(&self, id: FolderLoanId) -> io::Result<()> {
        if let Some(l) = lock(&self.lent).remove(&id) {
            // Not while someone looks.
            lock(&l.work).settled = true;
            self.recorder()?.rules_changed();
        }
        self.close(id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn note(inode: u64, sha256: &str) -> Note {
        Note {
            kind: 'f',
            inode,
            mtime: (1, 0),
            ctime: (1, 0),
            content: Content {
                size: 1,
                sha256: Some(sha256.to_owned()),
                copy: false,
            },
            fresh: false,
            used: false,
            round: 0,
        }
    }

    fn lent(dir: &Path) -> Lent {
        fs::create_dir_all(dir.join("copies")).unwrap();
        fs::create_dir_all(dir.join("top")).unwrap();
        let top = open_real(dir.join("top").to_str().unwrap()).unwrap();
        Lent {
            id: FolderLoanId::from_parts(1, [1; 10]).unwrap(),
            kept: Kept {
                account: "ai".to_owned(),
                uid: 1,
                path: String::new(),
                inode: 0,
            },
            dir: dir.to_owned(),
            work: Mutex::new(Work {
                top,
                journal: None,
                copied: 0,
                thin: false,
                secret: BTreeSet::new(),
                walked: Instant::now(),
                settled: false,
            }),
            state: Mutex::default(),
        }
    }

    #[test]
    fn a_path_of_any_bytes_comes_back() {
        for p in ["", "a b/é", "a\nb"] {
            assert_eq!(read_back(&written(Path::new(p))), Path::new(p));
        }
        let odd = Path::new(OsStr::from_bytes(b"a/\xff\xfe\x01"));
        assert_eq!(read_back(&written(odd)), odd);
        assert_eq!(split(b"/a//b/"), (b"/a".as_slice(), b"b".as_slice()));
        assert_eq!(split(b"b"), (b"".as_slice(), b"b".as_slice()));
        assert_eq!(split(b"/"), (b"".as_slice(), b"".as_slice()));
    }

    #[test]
    fn a_renamed_folder_takes_its_files_along_and_a_replaced_file_is_compared() {
        let mut s = State::default();
        for (p, i) in [("a", 1), ("a/x", 2), ("a-b", 3), ("a/y/z", 4), ("c", 5)] {
            s.index.insert(p.into(), note(i, p));
        }
        s.wait("a/x".into(), "old", true);
        let order = s.order + 1;
        s.order = order;
        s.wait("a/new".into(), "since", true);
        s.follow(order, Path::new("a"), Path::new("d"));
        let paths = |m: Vec<&PathBuf>| -> Vec<String> {
            m.iter().map(|p| p.display().to_string()).collect()
        };
        assert_eq!(
            paths(s.index.keys().collect()),
            ["a-b", "c", "d", "d/x", "d/y/z"]
        );
        // What was named after the rename is in another folder of the old name.
        assert_eq!(paths(s.pending.keys().collect()), ["a/new", "d/x"]);
        s.follow(order, Path::new("a-b"), Path::new("c"));
        assert_eq!(s.index[Path::new("c")].inode, 5);
        assert!(!s.index.contains_key(Path::new("a-b")));
    }

    #[test]
    fn the_index_reads_back_with_what_came_after_it() {
        let d = tempfile::tempdir().unwrap();
        let l = lent(d.path());
        let mut w = lock(&l.work);
        assert!(!l.load(&mut w).unwrap());
        for (p, i) in [("a", 1), ("b", 2), ("c", 3)] {
            lock(&l.state).index.insert(p.into(), note(i, p));
        }
        l.save(&mut w).unwrap();
        for s in [
            Step::Gone("a".to_owned()),
            Step::Moved("b".to_owned(), "e".to_owned()),
            Step::Is("f".to_owned(), note(6, "f")),
        ] {
            Lent::write(&mut w, &s).unwrap();
        }
        let j = w.journal.as_mut().unwrap();
        j.write_all(b"{\"is\":[\"g").unwrap();
        j.flush().unwrap();
        let back = lent(d.path());
        assert!(back.load(&mut lock(&back.work)).unwrap());
        let got: Vec<_> = lock(&back.state).index.keys().cloned().collect();
        assert_eq!(got, [Path::new("c"), Path::new("e"), Path::new("f")]);
    }

    #[test]
    fn only_texts_that_hold_no_secret_are_copied() {
        let d = tempfile::tempdir().unwrap();
        let l = lent(d.path());
        let mut w = lock(&l.work);
        w.secret.insert("own-*".to_owned());
        let key = "x\n-----BEGIN PRIVATE KEY-----\n";
        for (name, bytes, copied) in [
            ("a.txt", b"text".as_slice(), true),
            ("bin", b"\0\x01".as_slice(), false),
            (".env", b"A=1".as_slice(), false),
            ("own-notes", b"mine".as_slice(), false),
            ("key.txt", key.as_bytes(), false),
            ("long", &[b'x'; 300 * 1024], false),
        ] {
            fs::write(d.path().join("top").join(name), bytes).unwrap();
            let n = l.examine(&mut w, Path::new(name)).unwrap().unwrap();
            assert_eq!(n.content.copy, copied, "{name}");
            assert_eq!(n.content.sha256, Some(hex(&Sha256::digest(bytes))));
        }
        // Out of the folder leads nothing.
        std::os::unix::fs::symlink("/etc", d.path().join("top/out")).unwrap();
        assert_eq!(l.examine(&mut w, Path::new("out/passwd")).unwrap(), None);
        let n = l.examine(&mut w, Path::new("out")).unwrap().unwrap();
        assert_eq!((n.kind, n.content.size), ('l', 4));
    }

    #[test]
    fn old_loans_go_by_age_and_by_size() {
        let d = tempfile::tempdir().unwrap();
        let f = Files::new(d.path().join("files"), PathBuf::new());
        f.prune(SystemTime::now(), 0).unwrap();
        let id = |n| FolderLoanId::from_parts(n, [1; 10]).unwrap();
        for n in 1..5 {
            let at = f.folder(id(n));
            fs::create_dir_all(at.join("copies")).unwrap();
            fs::write(at.join("copies/x"), "1234").unwrap();
            fs::write(at.join("changes"), "").unwrap();
            if n == 4 {
                fs::write(at.join("index"), "").unwrap();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let left = || {
            (1..5)
                .filter(|n| f.folder(id(*n)).exists())
                .collect::<Vec<_>>()
        };
        f.prune(SystemTime::now(), 8).unwrap();
        assert_eq!(left(), [2, 3, 4]);
        f.prune(SystemTime::now() + AGE * 2, 8).unwrap();
        // One that isn't over stays.
        assert_eq!(left(), [4]);
    }
}
