//! What is in a folder, and whether it may be lent at all.

use super::acl::{EXEC, READ, Rights, WRITE, attribute};
use super::walk::{Entry, Names, Order, Seen, WalkError, walk};
use crate::paths::Who;
use kh_core::root::Section;
use kh_core::root::command::path_pieces;
use kh_core::root::folder::{
    Listed, MAX_ENTRIES, MAX_LARGEST, MAX_SEARCHED_BYTES, SizedFile, is_secret_text,
};
use kh_core::root::shown::{check_line, shown};
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The longest path in a lent folder, as in the kernel.
const MAX_PATH: usize = 4096;
/// The longest shown path in one of the document's lists. The end is kept.
const MAX_SHOWN: usize = 120;
/// The largest unit or cron file that is read.
const MAX_UNIT_BYTES: u64 = 1024 * 1024;

/// Why a folder can't be lent. It is only told for a folder on the owner's list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Refusal {
    /// A stable name.
    pub rule: &'static str,
    /// What it is, and what the owner can do.
    pub message: String,
}

impl Refusal {
    pub(crate) fn new(rule: &'static str, message: impl Into<String>) -> Self {
        Self {
            rule,
            message: message.into(),
        }
    }
}

impl From<WalkError> for Refusal {
    fn from(e: WalkError) -> Self {
        let rule = match e {
            WalkError::Mount(_) => "mount_inside",
            WalkError::Io { .. } => "cannot_look",
        };
        Self::new(rule, e.to_string())
    }
}

fn unclear(path: &Path, e: &io::Error) -> Refusal {
    Refusal::new("cannot_look", format!("{}: {e}", one(path)))
}

/// A path as the owner may see it.
fn one(path: &Path) -> String {
    let text = shown(&path.to_string_lossy());
    let len = text.chars().count();
    if text.is_empty() {
        "the folder itself".to_owned()
    } else if len > MAX_SHOWN {
        let end: String = text.chars().skip(len + 1 - MAX_SHOWN).collect();
        format!("…{end}")
    } else {
        text
    }
}

/// What the folder document says about the contents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// How many files.
    pub files: u32,
    /// How many folders, without the lent one.
    pub folders: u32,
    /// Their size.
    pub bytes: u64,
    /// The largest.
    pub largest: Vec<SizedFile>,
    /// What stays closed.
    pub left_out: Listed,
    /// Whether there is a Git repository.
    pub git: bool,
    /// Other files that commonly start programs.
    pub starts_programs: Listed,
    /// Whether the account can already open some of it.
    pub already_open: bool,
}

/// One file or folder as it was before the loan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    /// Its path from the lent folder.
    pub path: PathBuf,
    /// What it is.
    pub seen: Seen,
    /// Its rights.
    pub rights: Rights,
    /// Whether the account gets nothing.
    pub closed: bool,
}

/// Looks through a folder for one request.
#[derive(Debug)]
pub struct Survey<'a> {
    who: &'a Who,
    write: bool,
    names: &'a Names,
    /// What was found.
    pub found: Found,
    all: Vec<Before>,
    /// How many names of each file that has several were found.
    linked: HashMap<u64, u32>,
    included: BTreeSet<String>,
    /// Whether the account can already enter each folder on the way down.
    reach: Vec<bool>,
}

const HOME_SIGNS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".profile",
    ".config",
    ".local",
];
const STARTERS: &[&str] = &[
    "makefile",
    "gnumakefile",
    "justfile",
    "package.json",
    ".envrc",
    ".vscode",
    ".husky",
    ".pre-commit-config.yaml",
];

/// Whether a small file holds a private key.
fn holds_key(fd: &OwnedFd) -> io::Result<bool> {
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOATIME | OFlags::CLOEXEC;
    let f = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    let mut text = Vec::new();
    f.take(MAX_SEARCHED_BYTES).read_to_end(&mut text)?;
    Ok(is_secret_text(&text))
}

/// What can be said about one entry without the rest: whether it may be lent, and whether it stays closed.
///
/// # Errors
///
/// The whole folder can't be lent because of it.
pub fn look(e: &Entry<'_>, write: bool) -> Result<Before, Refusal> {
    let at = |rule, what: &str| Err(Refusal::new(rule, format!("{} {what}", one(e.path))));
    let kind = e.seen.kind();
    if matches!(kind, FileType::CharacterDevice | FileType::BlockDevice) {
        return at("device", "is a device");
    }
    if write && e.seen.uid == 0 {
        return at(
            "root_owned",
            "belongs to root: give it to another account first, or ask for reading only",
        );
    }
    let file = kind == FileType::RegularFile;
    if write && file && e.seen.mode & 0o6000 != 0 {
        return at("setuid", "runs with another account's rights (setuid)");
    }
    let bad = |err: io::Error| {
        if err.kind() == ErrorKind::Unsupported {
            Refusal::new("no_acl", "this file system has no access lists")
        } else {
            unclear(e.path, &err)
        }
    };
    if write
        && file
        && attribute(e.fd, "security.capability")
            .map_err(bad)?
            .is_some()
    {
        return at("capabilities", "runs with some of root's rights");
    }
    let rights = if kind == FileType::Symlink {
        Rights {
            mode: 0o777,
            access: None,
            default: None,
        }
    } else {
        Rights::read(e.fd, e.seen.mode, e.seen.is_folder()).map_err(bad)?
    };
    let mut closed = e.closed;
    if !closed {
        closed = match kind {
            FileType::RegularFile if e.seen.size > 0 && e.seen.size <= MAX_SEARCHED_BYTES => {
                holds_key(e.fd).map_err(bad)?
            }
            // Whoever may write to a socket talks to the program behind it.
            FileType::Socket | FileType::Fifo => true,
            _ => false,
        };
    }
    Ok(Before {
        path: e.path.to_owned(),
        seen: e.seen,
        rights,
        closed,
    })
}

impl<'a> Survey<'a> {
    fn entry(&mut self, e: &Entry<'_>) -> Result<(), Refusal> {
        if self.all.len() > MAX_ENTRIES as usize {
            return Err(Refusal::new(
                "too_many_files",
                format!("it holds more than {MAX_ENTRIES} files and folders: ask for a part of it"),
            ));
        }
        if e.path.as_os_str().len() > MAX_PATH {
            return Err(Refusal::new(
                "too_deep",
                format!("{} is too deep inside", one(e.path)),
            ));
        }
        let name = e.path.file_name().unwrap_or_default().to_string_lossy();
        if e.depth == 1 && HOME_SIGNS.iter().any(|s| *s == name) {
            return Err(Refusal::new(
                "home_folder",
                format!(
                    "it holds {name}, so it looks like a person's home folder: ask for a folder in it"
                ),
            ));
        }
        let mut b = look(e, self.write)?;
        // Named in the request, so a private key in it is wanted.
        if let Some(p) = e.path.to_str().filter(|p| self.names.included.contains(*p))
            && !e.closed
        {
            self.included.insert(p.to_owned());
            b.closed = false;
        }
        self.count(e, &b, &name);
        self.all.push(b);
        Ok(())
    }

    fn count(&mut self, e: &Entry<'_>, b: &Before, name: &str) {
        let f = &mut self.found;
        let kind = e.seen.kind();
        let list = b.rights.list();
        let may = list.allows(self.who.uid, &self.who.gids, e.seen.uid, e.seen.gid);
        self.reach.truncate(e.depth + 1);
        let reached = self.reach.last().copied().unwrap_or(false);
        if e.seen.is_folder() {
            self.reach.push(reached && may & EXEC != 0);
        }
        if reached && kind != FileType::Symlink && may & (READ | WRITE) != 0 {
            f.already_open = true;
        }
        if e.depth == 0 {
            return;
        }
        if e.seen.is_folder() {
            f.folders += 1;
        } else {
            f.files += 1;
            f.bytes = f.bytes.saturating_add(e.seen.size);
            if e.seen.names > 1 {
                *self.linked.entry(e.seen.inode).or_default() += 1;
            }
            let smallest = f.largest.last().map_or(0, |l| l.bytes);
            if kind == FileType::RegularFile
                && (f.largest.len() < MAX_LARGEST || e.seen.size > smallest)
            {
                f.largest.push(SizedFile {
                    path: one(e.path),
                    bytes: e.seen.size,
                });
                f.largest.sort_by_key(|l| std::cmp::Reverse(l.bytes));
                f.largest.truncate(MAX_LARGEST);
            }
        }
        if b.closed {
            // A folder that is left out counts once, not with all it holds.
            if !e.in_closed {
                self.found.left_out.add(one(e.path));
            }
            return;
        }
        let lower = name.to_lowercase();
        if lower == ".git" || (lower.ends_with(".git") && e.seen.is_folder()) {
            f.git = true;
            return;
        }
        let in_git = e.path.components().any(|c| c.as_os_str() == ".git");
        let runs = kind == FileType::RegularFile && b.rights.mode & 0o111 != 0;
        if !in_git && (runs || STARTERS.contains(&lower.as_str())) {
            f.starts_programs.add(one(e.path));
        }
    }

    /// What needs all entries.
    fn finish(&mut self) -> Result<(), Refusal> {
        for b in &self.all {
            if b.seen.is_folder() || b.seen.names <= 1 {
                continue;
            }
            if self.linked.get(&b.seen.inode) != Some(&b.seen.names) {
                return Err(Refusal::new(
                    "linked_outside",
                    format!(
                        "{} has another name outside this folder (a hard link), so lending it would reach there too",
                        one(&b.path)
                    ),
                ));
            }
        }
        // A file with several names is closed if any of them is.
        let closed: HashSet<u64> = self
            .all
            .iter()
            .filter(|b| b.closed && !b.seen.is_folder())
            .map(|b| b.seen.inode)
            .collect();
        for b in &mut self.all {
            b.closed |= !b.seen.is_folder() && closed.contains(&b.seen.inode);
        }
        if let Some(p) = self
            .names
            .included
            .iter()
            .find(|p| !self.included.contains(*p))
        {
            return Err(Refusal::new(
                "not_included",
                format!(
                    "{} can't be included: it isn't there, or the folder it is in is left out",
                    one(Path::new(p))
                ),
            ));
        }
        Ok(())
    }
}

/// Looks through everything in a folder.
///
/// `reachable` says whether the account can already get as far as the folder.
///
/// # Errors
///
/// Returns the first reason why the folder can't be lent.
pub fn survey(
    top: &OwnedFd,
    who: &Who,
    write: bool,
    names: &Names,
    reachable: bool,
) -> Result<(Found, Vec<Before>), Refusal> {
    for p in &names.included {
        if check_line(p).is_err() {
            return Err(Refusal::new(
                "not_included",
                "a path to include can't be shown",
            ));
        }
    }
    let seen = Seen::of(top).map_err(|e| unclear(Path::new(""), &e))?;
    if seen.uid == who.uid {
        return Err(Refusal::new(
            "own_folder",
            "this folder already belongs to that account",
        ));
    }
    let mut s = Survey {
        who,
        write,
        names,
        found: Found::default(),
        all: Vec::new(),
        linked: HashMap::new(),
        included: BTreeSet::new(),
        reach: vec![reachable],
    };
    walk(top, names, Order::Before, None, &mut |e| s.entry(e))?;
    s.finish()?;
    Ok((s.found, s.all))
}

/// Whether the account can already get into every folder above this one.
///
/// # Errors
///
/// One of them can't be looked at.
pub fn reachable(who: &Who, path: &str) -> io::Result<bool> {
    for dir in Path::new(path).ancestors().skip(1) {
        let fd = super::walk::open_real(&dir.to_string_lossy())?;
        let seen = Seen::of(&fd)?;
        let list = match Rights::read(&fd, seen.mode, false) {
            Err(e) if e.kind() == ErrorKind::Unsupported => super::acl::Acl::from_mode(seen.mode),
            r => r?.list(),
        };
        if list.allows(who.uid, &who.gids, seen.uid, seen.gid) & EXEC == 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Checks that the folder is on a file system of this machine that keeps access lists.
///
/// # Errors
///
/// It isn't, or can't be determined.
pub fn check_file_system(top: impl AsFd) -> Result<(), Refusal> {
    /// ext4, xfs, btrfs, f2fs, zfs, bcachefs, tmpfs.
    const KNOWN: &[u32] = &[
        0xEF53,
        0x5846_5342,
        0x9123_683E,
        0xF2F5_2010,
        0x2FC1_2FC1,
        0xCA45_1A4E,
        0x0102_1994,
    ];
    let s = rustix::fs::fstatfs(top).map_err(|e| unclear(Path::new(""), &e.into()))?;
    if u32::try_from(s.f_type).is_ok_and(|t| KNOWN.contains(&t)) {
        Ok(())
    } else {
        Err(Refusal::new(
            "file_system",
            "it is on a network drive, or on a file system that Keyholder doesn't know",
        ))
    }
}

fn strings<'v>(v: &'v Value, out: &mut Vec<&'v str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|v| strings(v, out)),
        Value::Object(o) => o.values().for_each(|v| strings(v, out)),
        _ => {}
    }
}

/// Whether a text names this folder or something in it, also by way of a link.
fn names_folder(text: &str, folder: &Path) -> bool {
    text.contains('/')
        && path_pieces(text).into_iter().any(|p| {
            let Some(p) = p.find('/').map(|i| Path::new(&p[i..])) else {
                return false;
            };
            p.starts_with(folder) || fs::canonicalize(p).is_ok_and(|real| real.starts_with(folder))
        })
}

fn files_in(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let list = match fs::read_dir(dir) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(());
        }
        l => l?,
    };
    for e in list {
        let e = e?;
        if e.file_type()?.is_dir() {
            files_in(&e.path(), out)?;
        } else {
            out.push(e.path());
        }
    }
    Ok(())
}

/// Where the machine says what it starts by itself.
#[must_use]
pub fn unit_places() -> Vec<PathBuf> {
    [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/usr/local/lib/systemd/system",
        "/etc/crontab",
        "/etc/anacrontab",
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/periodic",
        "/etc/crontabs",
        "/var/spool/cron",
        "/etc/init.d",
        "/etc/rc.local",
    ]
    .map(PathBuf::from)
    .to_vec()
}

/// Checks that nothing the machine runs by itself, and no task of the owner's, names a path in the folder. A path
/// that a script puts together isn't found.
///
/// # Errors
///
/// Returns what names it, or that it can't be determined.
pub fn check_not_run(
    folder: &str,
    account: &str,
    section: &Section,
    places: &[PathBuf],
) -> Result<(), Refusal> {
    let folder = Path::new(folder);
    let hit = |what: String| {
        Refusal::new(
            "runs_by_itself",
            format!("{what} uses something in this folder, so it can only be lent for reading"),
        )
    };
    for (name, task) in &section.tasks {
        let v = serde_json::to_value(task)
            .map_err(|_| Refusal::new("cannot_look", "a task can't be read"))?;
        let mut all = Vec::new();
        strings(&v, &mut all);
        if all.into_iter().any(|s| names_folder(s, folder)) {
            return Err(hit(format!("the task {name}")));
        }
    }
    let mut files = Vec::new();
    for p in places {
        if p.is_file() {
            files.push(p.clone());
        } else {
            files_in(p, &mut files).map_err(|e| unclear(p, &e))?;
        }
    }
    let mut seen = HashSet::new();
    for f in files {
        // The account's own list of jobs runs as the account.
        let crontab = f
            .parent()
            .is_some_and(|d| d.starts_with("/var/spool/cron") || d == Path::new("/etc/crontabs"));
        if crontab && f.file_name().is_some_and(|n| n == account) {
            continue;
        }
        // A link to nothing, or to a unit that was read under its own name.
        let Ok(real) = fs::canonicalize(&f) else {
            continue;
        };
        if real.starts_with(folder) {
            return Err(hit(one(&f)));
        }
        if !seen.insert(real.clone()) || !real.is_file() {
            continue;
        }
        let mut text = Vec::new();
        File::open(&real)
            .and_then(|r| r.take(MAX_UNIT_BYTES).read_to_end(&mut text))
            .map_err(|e| unclear(&f, &e))?;
        let named = text
            .split(|b| *b == b'\n')
            .filter(|l| !l.trim_ascii_start().starts_with(b"#"))
            .any(|l| names_folder(&String::from_utf8_lossy(l), folder));
        if named {
            return Err(hit(one(&f)));
        }
    }
    Ok(())
}

/// The name for a folder's place: its own, in plain letters.
#[must_use]
pub fn place_name(path: &str) -> String {
    let base = Path::new(path).file_name().unwrap_or_default();
    let name: String = base
        .as_bytes()
        .iter()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-' => char::from(*b),
            _ => '_',
        })
        .take(64)
        .collect();
    let name = name.trim_start_matches(['.', '-']);
    if name.is_empty() {
        "folder".to_owned()
    } else {
        name.to_owned()
    }
}
