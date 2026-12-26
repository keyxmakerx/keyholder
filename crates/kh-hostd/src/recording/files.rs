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
use super::parse::{Event, Item, KEY_FILE, KEY_TRY, Role, Use};
use super::reads::{Reads, Watched};
use super::rules::{Rule, for_folder, for_tries};
use super::{Account, Stop};
use crate::folders::keeper::Watch;
use crate::folders::walk::{Entry, Names, Order, WalkError, open_real, walk};
use crate::folders::{private, raise_limit};
use crate::program::hex;
use crate::records;
use kh_core::activity::{Answer, FileAction, Refused};
use kh_core::id::{DeliveryId, FolderLoanId};
use kh_core::root::folder::{FolderDoc, is_secret_name, is_secret_text};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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
/// How many renames may wait to be followed. After that the next walk compares what is where.
const MAX_MOVES: usize = 5000;
/// How long following renames may take in one look.
const MOVES_TIME: Duration = Duration::from_secs(5);
/// How much may be read in one look at what changed.
const LOOK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// How large the list on the disk may grow before it is written anew.
const JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
/// How large the list of a loan's changes may be. What comes after that is only in the machine's record.
const CHANGES_BYTES: u64 = 64 * 1024 * 1024;
/// How many paths that can't be looked at are named, for one loan.
const MAX_UNCHECKED: usize = 100;
/// The longest path that is opened at once. The kernel takes up to 4,096 bytes.
const ONE_PATH: usize = 2048;
/// How many refused tries of an account count as a flood, once it is this far ahead of what is forgotten each minute. The
/// audit daemon's log usually holds 40 MB, which about 45,000 of them fill. A search through a whole system makes a few
/// thousand at once.
const FLOOD: u64 = 10_000;
/// How many tries are forgotten each minute. An account that stays below this never floods.
const FORGOTTEN: u64 = 1000;
/// The least time between two notes of a flood, in milliseconds.
const FLOOD_EVERY: u64 = 60_000;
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
    /// Why it didn't work, if it was only tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Refused>,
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

/// An account that a folder is lent to makes so many refused tries, anywhere, that they could push others' records out of
/// the audit daemon's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flooded {
    /// When, in Unix milliseconds.
    pub at: u64,
    /// The account's uid.
    pub uid: u32,
    /// What is lent to it.
    pub loans: Vec<FolderLoanId>,
    /// How many tries there were since the last such note, or since the first one counted.
    pub tries: u64,
}

/// How many refused tries an account made lately.
#[derive(Debug, Default)]
struct Tries {
    /// How many aren't forgotten yet, times 60,000: that way what is forgotten in a millisecond is a whole number.
    level: u64,
    /// When that was so.
    at: u64,
    /// Since the last note.
    count: u64,
    noted: Option<u64>,
}

impl Tries {
    /// Counts one. Returns how many there were, if it is time for a note of a flood.
    fn add(&mut self, now: u64) -> Option<u64> {
        let past = now.saturating_sub(self.at).saturating_mul(FORGOTTEN);
        self.level = self.level.saturating_sub(past);
        if self.level == 0 {
            self.count = 0;
        }
        self.level += 60_000;
        self.at = self.at.max(now);
        self.count += 1;
        let due = self
            .noted
            .is_none_or(|t| now.saturating_sub(t) >= FLOOD_EVERY);
        if self.level < FLOOD * 60_000 || !due {
            return None;
        }
        self.noted = Some(now);
        Some(std::mem::take(&mut self.count))
    }
}

impl Found {
    /// That this wasn't looked at. An empty path stands for the folder.
    pub(super) fn unchecked(loan: FolderLoanId, path: &Path) -> Self {
        Self {
            at: now_ms(),
            loan,
            action: FileAction::Unchecked,
            path: path.to_string_lossy().into_owned(),
            was: None,
            now: None,
            program: None,
        }
    }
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

    /// What was done with it since, if anything. Without a hash, its size and times have to do. A program can set
    /// `mtime` back but not `ctime`. That one moves with the rights too, which lending itself changes on every file, so
    /// it only counts if `recorded` says that the account did something with the file.
    fn became(&self, now: &Self, recorded: bool) -> Option<FileAction> {
        if self.kind != now.kind {
            return Some(FileAction::Written);
        }
        if self.kind == 'd' {
            return None;
        }
        let same = self.content.size == now.content.size
            && match (&self.content.sha256, &now.content.sha256) {
                (Some(a), Some(b)) if a == b => return None,
                (Some(_), Some(_)) => false,
                _ => self.mtime == now.mtime && self.inode == now.inode,
            };
        if !same {
            return Some(FileAction::Written);
        }
        (recorded && self.ctime != now.ctime).then_some(FileAction::Rights)
    }
}

/// How much one look may do. The account decides how much there is to look at, and others may wait for the end of it.
#[derive(Debug)]
struct Limit<'a> {
    /// Until when files are read. After that, their size and times have to do.
    read: Instant,
    /// Until when there is any look at all.
    end: Instant,
    bytes: u64,
    /// Set when someone waits for the last look.
    hurry: Option<&'a AtomicBool>,
    /// The loan is over, so there is no later look. What can't be read any more is then known by its size and times.
    last: bool,
    /// Whether not everything was looked at as it should be.
    short: bool,
}

impl<'a> Limit<'a> {
    fn new(read: u64, end: u64, hurry: Option<&'a AtomicBool>) -> Self {
        let now = Instant::now();
        Self {
            read: now + Duration::from_secs(read),
            end: now + Duration::from_secs(end),
            bytes: LOOK_BYTES,
            hurry,
            last: false,
            short: false,
        }
    }

    fn may_read(&self) -> bool {
        self.bytes > 0
            && Instant::now() < self.read
            && !self.hurry.is_some_and(|h| h.load(Ordering::Relaxed))
    }

    /// Whether to stop going through the folder.
    fn ends_walk(&self) -> bool {
        Instant::now() >= self.end || self.hurry.is_some_and(|h| h.load(Ordering::Relaxed))
    }

    /// Whether nothing more is looked at now.
    fn is_over(&self) -> bool {
        Instant::now() >= self.end || !(self.last || self.may_read())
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
    /// Its file system, as major and minor number.
    dev: (u32, u32),
    /// Where the account finds it.
    place: Option<PathBuf>,
    /// The numbers of the files and folders that the loan leaves out, with everything in them.
    closed: HashSet<u64>,
    pending: BTreeMap<PathBuf, Pending>,
    /// Folders and files with a new name, which the index doesn't have yet.
    moves: VecDeque<(u64, PathBuf, PathBuf)>,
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
    /// How long the last walk took.
    took: Duration,
    /// How much was added to the list on the disk since it was written.
    added: u64,
    /// The size of the list of changes.
    listed: u64,
    /// What couldn't be looked at and was named already.
    unchecked: BTreeSet<PathBuf>,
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
    /// The loan is over, and its last look waits for the one under way.
    ending: AtomicBool,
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

fn deed(
    e: &Event,
    loan: FolderLoanId,
    (action, path, to): (FileAction, PathBuf, Option<PathBuf>),
) -> Deed {
    Deed {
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
        refused: None,
    }
}

/// The whole path of a name as the program meant it, without `.` and `..`. `None` if the folder that it begins at can't
/// be told any more.
fn meant(e: &Event, name: &Path) -> Option<PathBuf> {
    let from = match e.from {
        _ if name.is_absolute() => PathBuf::new(),
        // The process may be gone by now, or the handle closed.
        Some(fd) => fs::read_link(format!("/proc/{}/fd/{fd}", e.pid)).ok()?,
        None => PathBuf::from(&e.cwd),
    };
    let mut to = PathBuf::new();
    for c in from.join(name).components() {
        match c {
            Component::ParentDir => {
                to.pop();
            }
            Component::CurDir => {}
            c => to.push(c),
        }
    }
    Some(to)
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

    /// What a refused try was about, if it was in the lent folder at `own`. It changes nothing here.
    fn tried(&self, e: &Event, own: &str) -> Option<(FileAction, PathBuf, Refused)> {
        let here = |i: &&Item| i.inode != 0 && i.dev == self.dev;
        let at = |inode| climb(&self.names, self.top, inode);
        let refused = |path: &Path| {
            let known = |p: &Path| self.index.get(p).map(|n| n.inode);
            let mut way = path.ancestors().filter_map(known);
            if way.any(|n| self.closed.contains(&n)) {
                Refused::LeftOut
            } else {
                Refused::NoAccess
            }
        };
        let Some(i) = e.items.iter().rev().find(|i| i.role != Role::Parent) else {
            // One that would be new. The kernel names only the folder.
            let mut path = e.items.iter().rev().find(here).and_then(|i| at(i.inode))?;
            if path.as_os_str().is_empty() {
                path.push(".");
            }
            let why = refused(&path);
            path.push("");
            return Some((FileAction::Created, path, why));
        };
        let action = match e.use_ {
            Use::Read => FileAction::Read,
            _ if i.role == Role::Created => FileAction::Created,
            _ => FileAction::Written,
        };
        if let Some(path) = Some(i).filter(here).and_then(|i| at(i.inode)) {
            let why = refused(&path);
            return Some((action, path, why));
        }
        let name = Path::new(OsStr::from_bytes(&i.name));
        // The kernel got as far as the folder.
        let up = e.items.iter().find(|p| p.role == Role::Parent && here(p));
        if let (Some(up), Some(last)) = (up, name.file_name())
            && let Some(dir) = at(up.inode)
        {
            let path = dir.join(last);
            let why = refused(&path);
            return Some((action, path, why));
        }
        // The kernel stopped at a folder on the way. It says neither which nor where, so the name has to do, and only
        // counts if it leads through one that the loan leaves out.
        let whole = meant(e, name)?;
        let path = [self.place.as_deref(), Some(Path::new(own))]
            .into_iter()
            .flatten()
            .find_map(|top| whole.strip_prefix(top).ok())?;
        let why = refused(path);
        (why == Refused::LeftOut).then(|| (action, path.to_owned(), why))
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
                    if self.moves.len() < MAX_MOVES {
                        self.order += 1;
                        self.moves.push_back((self.order, from.clone(), to.clone()));
                    } else {
                        self.behind = true;
                    }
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
    match open_steps(top, path, flags) {
        // It is gone, or something else is in its place or on the way.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => Ok(None),
        r => Ok(Some(r?)),
    }
}

/// Opens a path of any length, a part at a time.
fn open_steps(top: &OwnedFd, path: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
    let step = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut at: Option<OwnedFd> = None;
    let mut part = PathBuf::new();
    for name in path {
        if part.as_os_str().len() + name.len() > ONE_PATH {
            let from = at.as_ref().unwrap_or(top);
            at = Some(openat2(from, &part, step, Mode::empty(), INSIDE)?);
            part.clear();
        }
        part.push(name);
    }
    let from = at.as_ref().unwrap_or(top);
    openat2(from, &part, flags, Mode::empty(), INSIDE)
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
    fn examine(&self, w: &mut Work, path: &Path, read: bool) -> io::Result<Option<Note>> {
        let Some(fd) = open_file(&w.top, path, OFlags::PATH)? else {
            return Ok(None);
        };
        let mut note = note_of(&fd)?;
        if w.thin || !read {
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
            let mut text = serde_json::to_vec(e)?;
            text.push(b'\n');
            j.write_all(&text)?;
            w.added += text.len() as u64;
        }
        Ok(())
    }

    /// Brings the index to where the renames so far have led. If there are too many, the next walk has to find out.
    fn follow(&self, w: &mut Work) -> io::Result<()> {
        let until = Instant::now() + MOVES_TIME;
        loop {
            let next = {
                let mut s = lock(&self.state);
                if Instant::now() > until && !s.moves.is_empty() {
                    s.moves.clear();
                    s.behind = true;
                }
                let Some((order, from, to)) = s.moves.pop_front() else {
                    return Ok(());
                };
                s.follow(order, &from, &to);
                (from, to)
            };
            Self::write(w, &Step::Moved(written(&next.0), written(&next.1)))?;
        }
    }

    /// That this path can't be looked at, once for each.
    fn unchecked(&self, w: &mut Work, path: &Path, e: &dyn std::fmt::Display) -> Option<Found> {
        if w.unchecked.len() >= MAX_UNCHECKED || !w.unchecked.insert(path.to_owned()) {
            return None;
        }
        eprintln!("kh-hostd: {}: {path:?} can't be looked at: {e}", self.id);
        Some(Found::unchecked(self.id, path))
    }

    /// Looks at one path, and notes what is different. `by` is the record that explains it, if there is one. A file that
    /// can't be looked at is no error, since the account can make one: only what the helper itself can't write is.
    fn look(
        &self,
        w: &mut Work,
        path: &Path,
        by: Option<&Pending>,
        limit: &mut Limit<'_>,
    ) -> io::Result<Option<Found>> {
        let was = lock(&self.state).index.get(path).cloned();
        let read = !limit.last || limit.may_read();
        let now = match self.examine(w, path, read) {
            Ok(n) => n,
            Err(e) => return Ok(self.unchecked(w, path, &e)),
        };
        if let Some(n) = &now {
            limit.short |= !read && !w.thin && n.kind != 'd';
            if n.content.sha256.is_some() {
                limit.bytes = limit.bytes.saturating_sub(n.content.size);
            }
        }
        let now = now.map(|mut n| {
            n.used = by.is_some_and(|b| b.wrote) || was.as_ref().is_some_and(|x| x.used);
            n
        });
        let action = match (&was, &now) {
            (None, None) => return Ok(None),
            (Some(_), None) => Some(FileAction::Deleted),
            (None, Some(_)) => Some(FileAction::Created),
            (Some(a), Some(b)) => a.became(b, by.is_some()),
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
        if w.listed < CHANGES_BYTES {
            let mut f = records::open(
                &self.changes(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND,
            )?;
            let mut text = serde_json::to_vec(&found)?;
            text.push(b'\n');
            f.write_all(&text)?;
            w.listed += text.len() as u64;
        }
        Ok(Some(found))
    }

    fn changes(&self) -> PathBuf {
        self.dir.join("changes")
    }

    /// Looks at the files that records named, once they are quiet, or all of them. What the limit leaves waits on, unless
    /// this is the last look.
    fn due(&self, w: &mut Work, limit: &mut Limit<'_>, tell: &mut Tell<'_>) -> io::Result<()> {
        self.follow(w)?;
        let now = Instant::now();
        let due: Vec<(PathBuf, Pending)> = {
            let mut s = lock(&self.state);
            let ready: Vec<PathBuf> = s
                .pending
                .iter()
                .filter(|(_, p)| limit.last || now - p.last >= QUIET || now - p.first >= BUSY)
                .map(|(p, _)| p.clone())
                .collect();
            // Taken out first: a record that comes during the look asks for another one.
            ready
                .into_iter()
                .filter_map(|p| s.pending.remove_entry(&p))
                .collect()
        };
        let mut due = due.into_iter();
        let mut done = Ok(());
        let mut left = None;
        for (path, p) in due.by_ref() {
            if limit.is_over() {
                left = Some((path, p));
                break;
            }
            let r = self.look(w, &path, Some(&p), limit);
            done = r.and_then(|f| f.into_iter().try_for_each(&mut *tell));
            if done.is_err() {
                left = Some((path, p));
                break;
            }
        }
        // Not forgotten, with who did it.
        let mut s = lock(&self.state);
        for (path, p) in left.into_iter().chain(due) {
            limit.short = true;
            s.pending.entry(path).or_insert(p);
        }
        done
    }

    /// Fills the index for the first time.
    fn first(&self, w: &mut Work, files: u32) -> io::Result<()> {
        w.thin = files as usize > MAX_HASHED;
        let mut all = Vec::new();
        self.each(w, None, &mut |s, path, note| {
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
        .flatten()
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
            // One that can't be read is known by its size and times.
            if let Ok(Some(n)) = self.examine(w, p, true) {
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
        w.added = 0;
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
        w.listed = match fs::metadata(self.changes()) {
            Err(e) if e.kind() == ErrorKind::NotFound => 0,
            m => m?.len(),
        };
        Ok(true)
    }

    /// Goes through the folder, and tells `visit` of each thing in it, with the state. Learns all names on the way.
    /// Returns what couldn't be looked at, or `None` if there was no time for all of it.
    fn each(
        &self,
        w: &Work,
        limit: Option<&Limit<'_>>,
        visit: &mut dyn FnMut(&mut State, &Path, &Note),
    ) -> io::Result<Option<Vec<WalkError>>> {
        raise_limit();
        let mut over = false;
        let mut problems = Vec::new();
        let mut above: Vec<u64> = Vec::new();
        let mut see = |e: &Entry<'_>| -> Result<(), WalkError> {
            if limit.is_some_and(Limit::ends_walk) {
                over = true;
                return Err(WalkError::Io {
                    path: e.path.to_owned(),
                    error: ErrorKind::TimedOut.into(),
                });
            }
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
        let r = walk(
            &w.top,
            &Names::default(),
            Order::Before,
            Some(&mut problems),
            &mut see,
        );
        if over {
            return Ok(None);
        }
        r.map_err(other)?;
        Ok(Some(problems))
    }

    /// Compares the whole folder with the index. `caught_up` waits until every record of what was done before it is
    /// called has been read.
    fn compare(
        &self,
        w: &mut Work,
        caught_up: &dyn Fn(),
        limit: &mut Limit<'_>,
        tell: &mut Tell<'_>,
    ) -> io::Result<()> {
        let begun = Instant::now();
        let last = limit.last;
        let round = {
            let mut s = lock(&self.state);
            s.round = s.round.wrapping_add(1);
            s.behind = false;
            s.round
        };
        let mut odd = Vec::new();
        let problems = self.each(w, Some(limit), &mut |s, path, note| {
            let Some(n) = s.index.get_mut(path) else {
                odd.push((0, path.to_owned()));
                return;
            };
            n.round = round;
            // Taking the rights back moved the `ctime` of every file, so those come last if time is short.
            let moved = n.mtime != note.mtime || n.content.size != note.content.size;
            if !n.is_as(note) || (last && n.used && n.kind == 'f') {
                odd.push((u8::from(!moved && !n.used), path.to_owned()));
            }
        })?;
        // Without a whole walk, nothing says what is gone.
        let whole = problems.as_ref().is_some_and(|p| p.len() <= MAX_UNCHECKED);
        limit.short |= !whole;
        let problems = problems.unwrap_or_default();
        for p in &problems {
            let (WalkError::Mount(at) | WalkError::Io { path: at, .. }) = p;
            let found = self.unchecked(w, at, p);
            found.into_iter().try_for_each(&mut *tell)?;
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
                .filter(|(p, n)| whole && n.round != round && !unseen(p))
                .map(|(p, _)| (0, p.clone())),
        );
        odd.sort_by_key(|(when, _)| *when);
        if !odd.is_empty() {
            // Only now is it known which of these a record explains.
            caught_up();
            self.due(w, limit, tell)?;
            for (_, p) in odd {
                // The others are different at the next walk too.
                if limit.is_over() {
                    limit.short = true;
                    break;
                }
                let by = {
                    let mut s = lock(&self.state);
                    if !last && s.pending.contains_key(&p) {
                        continue;
                    }
                    s.pending.remove(&p)
                };
                let found = self.look(w, &p, by.as_ref(), limit)?;
                found.into_iter().try_for_each(&mut *tell)?;
            }
        }
        if let Some(j) = &mut w.journal {
            j.flush()?;
            j.get_ref().sync_data()?;
        }
        if w.added > JOURNAL_BYTES && !last {
            self.save(w)?;
        }
        if limit.short {
            lock(&self.state).behind = true;
        }
        w.walked = Instant::now();
        w.took = begun.elapsed();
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
    /// Why a folder can't be looked at, or what is found can't be written.
    broken: Mutex<BTreeMap<FolderLoanId, String>>,
    dir: PathBuf,
    /// Where the accounts find what is lent to them.
    places: PathBuf,
    lent: Mutex<BTreeMap<FolderLoanId, Arc<Lent>>>,
    /// By the uid of the account that something is lent to.
    tries: Mutex<HashMap<u32, Tries>>,
    by: OnceLock<Weak<Recorder>>,
    /// Who reads delivered values.
    pub(super) reads: Reads,
}

impl Files {
    /// Nothing is recorded before a [`Recorder`] has it.
    #[must_use]
    pub fn new(dir: PathBuf, places: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            broken: Mutex::default(),
            dir,
            places,
            lent: Mutex::default(),
            tries: Mutex::default(),
            by: OnceLock::new(),
            reads: Reads::default(),
        })
    }

    /// Watches these delivered values from now on, and no others. Returns once the kernel has the rules, or can't get them,
    /// which stops the recording and is told there.
    pub fn watch_reads(&self, all: BTreeMap<DeliveryId, Watched>) {
        if self.reads.set(all)
            && let Ok(r) = self.recorder()
        {
            r.check_now();
        }
    }

    /// Who read a delivered value without being the one it is for, since this was asked last.
    #[must_use]
    pub fn strangers(&self) -> Vec<(DeliveryId, u32)> {
        self.reads.take()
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

    /// Why the record of some folder can't be kept, if so.
    pub(super) fn broken(&self) -> Option<String> {
        lock(&self.broken).values().next().cloned()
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
            // The same for all folders of an account.
            for r in for_tries(l.kept.uid) {
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
        Ok(out)
    }

    /// Reads one refused try to open a file, which can be anywhere. Only those in a folder that is lent to the account
    /// count. This is on the thread that must keep up with the kernel.
    fn tried(&self, e: &Event) -> Vec<Deed> {
        let all: Vec<Arc<Lent>> = lock(&self.lent)
            .values()
            .filter(|l| l.kept.uid == e.uid || l.kept.uid == e.auid)
            .cloned()
            .collect();
        for l in all {
            let Some((action, path, refused)) = lock(&l.state).tried(e, &l.kept.path) else {
                continue;
            };
            let d = deed(e, l.id, (action, path, None));
            return vec![Deed {
                refused: Some(refused),
                ..d
            }];
        }
        Vec::new()
    }

    /// Counts a refused try, wherever it was, and says when there were very many. This is on the thread that must keep up
    /// with the kernel.
    pub(super) fn flooded(&self, e: &Event) -> Option<Flooded> {
        if e.key != KEY_TRY {
            return None;
        }
        let lent = lock(&self.lent);
        let whose = |uid| lent.values().any(|l| l.kept.uid == uid).then_some(uid);
        let uid = whose(e.uid).or_else(|| whose(e.auid))?;
        let tries = lock(&self.tries).entry(uid).or_default().add(e.at)?;
        let mine = lent.values().filter(|l| l.kept.uid == uid);
        Some(Flooded {
            at: e.at,
            uid,
            loans: mine.map(|l| l.id).collect(),
            tries,
        })
    }

    /// Reads one event about a lent folder. This is on the thread that must keep up with the kernel.
    pub(super) fn heard(&self, e: &Event) -> Vec<Deed> {
        if e.key == KEY_TRY {
            return self.tried(e);
        }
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
        seen.into_iter().map(|x| deed(e, loan, x)).collect()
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
                let r = self.turn(&l);
                let mut broken = lock(&self.broken);
                if let Err(e) = &r {
                    broken.insert(l.id, e.to_string());
                } else {
                    broken.remove(&l.id);
                }
                drop(broken);
                if let Err(e) = r {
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
        let mut limit = Limit::new(5, 30, Some(&l.ending));
        l.due(&mut w, &mut limit, &mut tell)?;
        // What couldn't be followed is looked for soon, but not all the time.
        let pause = (QUIET * 5).max(w.took * 10);
        let soon = lock(&l.state).behind && w.walked.elapsed() > pause;
        if soon || w.walked.elapsed() > WALK {
            let caught_up = || r.caught_up(&l.kept.account);
            l.compare(&mut w, &caught_up, &mut limit, &mut tell)?;
        }
        if let Some(j) = &mut w.journal {
            j.flush()?;
        }
        Ok(())
    }

    fn folder(&self, id: FolderLoanId) -> PathBuf {
        self.dir.join(id.to_string())
    }

    /// What changed in a lent folder, for Keyholder.
    pub(super) fn changes(&self, id: FolderLoanId) -> io::Result<Answer> {
        super::changes::answer(&self.folder(id))
    }

    /// Takes up a loan, with what is on the disk about it.
    fn take_up(&self, id: FolderLoanId, kept: Kept, top: OwnedFd) -> io::Result<(Arc<Lent>, bool)> {
        let secret = self.recorder()?.names_left_out();
        let s = statx(&top, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
        let l = Lent {
            id,
            state: Mutex::new(State {
                top: kept.inode,
                dev: (s.stx_dev_major, s.stx_dev_minor),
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
                took: Duration::ZERO,
                added: 0,
                listed: 0,
                unchecked: BTreeSet::new(),
                settled: false,
            }),
            ending: AtomicBool::new(false),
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
            let caught_up = || r.caught_up(&l.kept.account);
            let mut limit = Limit::new(20, 40, None);
            l.compare(&mut w, &caught_up, &mut limit, &mut tell)?;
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

    fn leaves_out(&self, id: FolderLoanId, place: &Path, inodes: HashSet<u64>) {
        if let Some(l) = self.get(id) {
            let mut s = lock(&l.state);
            s.place = Some(place.to_owned());
            s.closed = inodes;
        }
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
        l.ending.store(true, Ordering::Relaxed);
        let mut w = lock(&l.work);
        let mut tell = |f: Found| r.found(&f);
        let caught_up = || r.caught_up(&l.kept.account);
        caught_up();
        let mut limit = Limit::new(30, 45, None);
        limit.last = true;
        l.due(&mut w, &mut limit, &mut tell)?;
        l.compare(&mut w, &caught_up, &mut limit, &mut tell)?;
        w.settled = true;
        drop(w);
        if limit.short {
            return r.unchecked(id);
        }
        r.settle()
    }

    fn unwatch(&self, id: FolderLoanId) -> io::Result<()> {
        if let Some(l) = lock(&self.lent).remove(&id) {
            // Not while someone looks.
            lock(&l.work).settled = true;
            lock(&self.broken).remove(&id);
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
                took: Duration::ZERO,
                added: 0,
                listed: 0,
                unchecked: BTreeSet::new(),
                settled: false,
            }),
            state: Mutex::default(),
            ending: AtomicBool::new(false),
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
            let n = l.examine(&mut w, Path::new(name), true).unwrap().unwrap();
            assert_eq!(n.content.copy, copied, "{name}");
            assert_eq!(n.content.sha256, Some(hex(&Sha256::digest(bytes))));
        }
        // Out of the folder leads nothing.
        std::os::unix::fs::symlink("/etc", d.path().join("top/out")).unwrap();
        assert_eq!(
            l.examine(&mut w, Path::new("out/passwd"), true).unwrap(),
            None
        );
        let n = l.examine(&mut w, Path::new("out"), true).unwrap().unwrap();
        assert_eq!((n.kind, n.content.size), ('l', 4));
    }

    fn some(l: &Lent, limit: &mut Limit<'_>) -> Vec<Found> {
        let mut all = Vec::new();
        let mut tell = |f: Found| {
            all.push(f);
            Ok(())
        };
        l.compare(&mut lock(&l.work), &|| (), limit, &mut tell)
            .unwrap();
        all.sort_by(|a, b| a.path.cmp(&b.path));
        all
    }

    fn begun(dir: &Path, files: &[(&str, &str)]) -> Lent {
        let l = lent(dir);
        for (name, text) in files {
            fs::write(dir.join("top").join(name), text).unwrap();
        }
        l.first(&mut lock(&l.work), 1).unwrap();
        l
    }

    #[test]
    fn a_long_path_is_looked_at_and_a_bad_one_stops_nothing() {
        let d = tempfile::tempdir().unwrap();
        let l = begun(d.path(), &[("zz", "before")]);
        let mut at = open_real(d.path().join("top").to_str().unwrap()).unwrap();
        let mut path = PathBuf::new();
        for _ in 0..20 {
            let name = "a".repeat(250);
            rustix::fs::mkdirat(&at, &name, Mode::from_raw_mode(0o700)).unwrap();
            at = open_file(&at, Path::new(&name), OFlags::PATH)
                .unwrap()
                .unwrap();
            path.push(name);
        }
        path.push("x");
        let flags = OFlags::WRONLY | OFlags::CREATE;
        let x = rustix::fs::openat(&at, "x", flags, Mode::from_raw_mode(0o600)).unwrap();
        File::from(x).write_all(b"deep").unwrap();
        fs::write(d.path().join("top/zz"), "after").unwrap();
        // A name that no system call takes stands for whatever can't be opened.
        let bad = PathBuf::from("b".repeat(300));
        lock(&l.state).wait(bad.clone(), "/bin/x", true);
        let found = some(&l, &mut Limit::new(60, 60, None));
        let of = |p: &Path| found.iter().find(|f| Path::new(&f.path) == p).unwrap();
        assert_eq!(of(&path).now.as_ref().unwrap().size, 4);
        assert_eq!(of(Path::new("zz")).action, FileAction::Written);
        assert!(!found.iter().any(|f| Path::new(&f.path) == bad));
        lock(&l.state).wait(bad.clone(), "/bin/x", true);
        let mut last = Limit::new(60, 60, None);
        last.last = true;
        let mut tell = |f: Found| {
            assert_eq!(
                (f.action, Path::new(&f.path)),
                (FileAction::Unchecked, &*bad)
            );
            Ok(())
        };
        l.due(&mut lock(&l.work), &mut last, &mut tell).unwrap();
        assert!(lock(&l.state).pending.is_empty() && !last.short);
    }

    #[test]
    fn a_look_that_takes_too_long_goes_on_later_or_says_so() {
        let d = tempfile::tempdir().unwrap();
        let l = begun(d.path(), &[("a", "1"), ("b", "2"), ("c", "3")]);
        fs::write(d.path().join("top/a"), "one").unwrap();
        fs::write(d.path().join("top/b"), "4").unwrap();
        lock(&l.state).wait("a".into(), "/bin/x", true);
        // No time to read: nothing is lost, and who did it is still known.
        let mut none = Limit::new(0, 60, None);
        assert_eq!(some(&l, &mut none), []);
        assert!(none.short && lock(&l.state).behind);
        assert_eq!(lock(&l.state).pending[Path::new("a")].program, "/bin/x");
        let hurry = AtomicBool::new(true);
        let mut none = Limit::new(60, 60, Some(&hurry));
        assert_eq!(some(&l, &mut none), []);
        // The last look goes by size and times then.
        let mut last = Limit::new(0, 60, None);
        last.last = true;
        let found = some(&l, &mut last);
        let names: Vec<_> = found.iter().map(|f| (f.path.as_str(), f.action)).collect();
        let written = FileAction::Written;
        assert_eq!(names, [("a", written), ("b", written)]);
        assert_eq!(found[0].program.as_deref(), Some("/bin/x"));
        assert!(last.short && found[0].now.as_ref().unwrap().sha256.is_none());
        // And without any time, it doesn't take what it hasn't seen for gone.
        fs::remove_file(d.path().join("top/c")).unwrap();
        let mut over = Limit::new(0, 0, None);
        over.last = true;
        assert_eq!(some(&l, &mut over), []);
        assert!(over.short);
    }

    #[test]
    fn only_very_many_refused_tries_are_a_flood() {
        // A search through a whole system, every five minutes.
        let mut t = Tries::default();
        for round in 0..20 {
            for i in 0..5000 {
                assert_eq!(t.add(round * 300_000 + i / 5), None);
            }
        }
        // A flood of 20 a millisecond is noted once a minute, with all of it.
        let mut t = Tries::default();
        let notes: Vec<u64> = (0..2_500_000).filter_map(|i| t.add(i / 20)).collect();
        assert_eq!(notes.len(), 3);
        assert!(notes[0] <= FLOOD + 100, "{notes:?}");
        assert!(
            notes[1..]
                .iter()
                .all(|n| (1_199_000..=1_200_000).contains(n)),
            "{notes:?}"
        );
        // So is a slow one, and one just below the limit is not.
        let mut t = Tries::default();
        assert!((0..20_000).any(|i| t.add(i * 30).is_some()));
        let mut t = Tries::default();
        assert!(!(0..50_000).any(|i| t.add(i * 60).is_some()));
    }

    #[test]
    fn a_refused_try_counts_only_if_it_was_in_the_folder() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("top/sub/.ssh")).unwrap();
        let l = begun(d.path(), &[(".env", "x"), ("plain", "x")]);
        let (own, inside) = (d.path().join("top"), d.path().join("top/sub"));
        let own = own.to_str().unwrap();
        let mut s = lock(&l.state);
        s.dev = (8, 1);
        s.place = Some("/run/keyholder/ai/top".into());
        let of = |s: &State, p: &str| s.index[Path::new(p)].inode;
        let (env, plain, ssh) = (of(&s, ".env"), of(&s, "plain"), of(&s, "sub/.ssh"));
        s.closed = [env, ssh].into();
        let item = |name: &str, inode, minor| Item {
            role: Role::Normal,
            name: name.into(),
            inode,
            dev: (8, minor),
            folder: false,
        };
        let try_ = |s: &State, i: Item, cwd: &str, from| {
            let e = Event {
                items: vec![i],
                cwd: cwd.to_owned(),
                pid: std::process::id(),
                use_: Use::Read,
                from,
                ..Event::default()
            };
            let got = s.tried(&e, own);
            got.map(|(_, p, r)| (p.to_str().unwrap().to_owned(), r))
        };
        let out = |p: &str| Some((p.to_owned(), Refused::LeftOut));
        assert_eq!(try_(&s, item("x", env, 1), "/", None), out(".env"));
        let no = Some(("plain".to_owned(), Refused::NoAccess));
        assert_eq!(try_(&s, item("x", plain, 1), "/", None), no);
        // The same number on another disk is another file.
        assert_eq!(try_(&s, item("x", env, 2), "/", None), None);
        // Where the kernel stopped on the way, the name decides, from wherever it begins.
        let key = out("sub/.ssh/id");
        let abs = "/run/keyholder/ai/top/plain/../sub/.ssh/id";
        assert_eq!(try_(&s, item(abs, 0, 0), "/", None), key);
        assert_eq!(
            try_(&s, item(".ssh/id", 0, 0), inside.to_str().unwrap(), None),
            key
        );
        let dir = File::open(&inside).unwrap();
        let fd = Some(std::os::fd::AsRawFd::as_raw_fd(&dir));
        assert_eq!(try_(&s, item(".ssh/id", 0, 0), "/", fd), key);
        assert_eq!(try_(&s, item(".ssh/id", 0, 0), "/", Some(9999)), None);
        assert_eq!(try_(&s, item(".ssh/id", 0, 0), "/home/ai", None), None);
        assert_eq!(try_(&s, item("sub/none/x", 0, 0), own, None), None);
        // A new file: only its folder is known.
        let up = |inode| Item {
            role: Role::Parent,
            ..item("x/", inode, 1)
        };
        let no = |p: &str| Some((p.to_owned(), Refused::NoAccess));
        let sub = of(&s, "sub");
        assert_eq!(try_(&s, up(sub), "/", None), no("sub/"));
        assert_eq!(try_(&s, up(s.top), "/", None), no("./"));
        assert_eq!(try_(&s, up(ssh), "/", None), out("sub/.ssh/"));
    }

    #[test]
    fn renames_without_end_are_given_up() {
        let d = tempfile::tempdir().unwrap();
        let l = begun(d.path(), &[("a", "1")]);
        {
            let mut s = lock(&l.state);
            let top = s.top;
            s.names.insert(7, (top, "x".into()));
            let item = |role, name: &str, inode| Item {
                role,
                name: name.into(),
                inode,
                dev: (0, 0),
                folder: false,
            };
            for i in 0..MAX_MOVES + 5 {
                let names = [format!("n{i}"), format!("n{}", i + 1)];
                let e = Event {
                    items: vec![
                        item(Role::Parent, "/", top),
                        item(Role::Deleted, &names[0], 7),
                        item(Role::Created, &names[1], 7),
                    ],
                    ..Event::default()
                };
                s.names.insert(7, (top, names[0].clone().into()));
                assert_eq!(s.read(&e, &PathBuf::new).len(), 1);
            }
            assert_eq!(s.moves.len(), MAX_MOVES);
            assert!(s.behind);
        }
        l.follow(&mut lock(&l.work)).unwrap();
        assert!(lock(&l.state).moves.is_empty());
    }

    #[test]
    fn without_a_hash_a_time_that_was_set_back_shows() {
        let known = |sha256: Option<&str>| {
            let mut n = note(1, "");
            n.content.sha256 = sha256.map(str::to_owned);
            n
        };
        let later = |mut n: Note| {
            n.ctime = (2, 0);
            n
        };
        let (thin, whole) = (known(None), known(Some("a")));
        let rights = Some(FileAction::Rights);
        assert_eq!(thin.became(&thin, true), None);
        assert_eq!(thin.became(&later(thin.clone()), true), rights);
        assert_eq!(whole.became(&later(thin.clone()), true), rights);
        // Lending and taking back do that to every file.
        assert_eq!(thin.became(&later(thin.clone()), false), None);
        assert_eq!(whole.became(&later(whole.clone()), true), None);
        let other = later(known(Some("b")));
        assert_eq!(whole.became(&other, false), Some(FileAction::Written));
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
