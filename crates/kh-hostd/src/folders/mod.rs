//! Lending a folder to an account: opening it, and undoing every bit of that. Decision 0004.
//!
//! What each entry was before is on the disk before anything changes. So whatever stops the helper, the next one can
//! take the loan back.

pub mod acl;
pub mod holders;
pub mod keeper;
pub mod reach;
pub mod survey;
pub mod sweep;
pub mod walk;

use crate::records::{Approval, gone_is_fine, open as open_own, replace, sync_dir};
use acl::{Acl, EXEC, READ, Rights, WRITE};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use holders::{Freezer, LOOK_AT_MOST, Uids, end_holders};
use kh_core::id::FolderLoanId;
use kh_core::root::folder::FolderDoc;
use reach::Files;
use rustix::fs::{AtFlags, FileType, Gid, OFlags, StatVfsMountFlags, Uid};
use rustix::mount::{MountFlags, UnmountFlags, mount_bind, mount_remount, unmount};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use survey::{Before, Refusal, look, place_name};
use walk::{Entry, Names, Order, Seen, WalkError, walk};

/// How often the folder is gone through again, until nothing in it is new.
const MAX_ROUNDS: u32 = 5;

/// The first line of a loan's file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Loan {
    /// What the owner signed.
    pub doc: FolderDoc,
    /// For how long.
    pub minutes: u32,
    /// The signature.
    pub approval: Approval,
    /// Where the account finds the folder.
    pub place: PathBuf,
    /// Who gets what the account makes.
    pub owner: u32,
    /// The group that goes with it.
    pub group: u32,
}

/// What one file or folder was before the loan. One line each in the loan's file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Was {
    /// Where it was, for a person who has to look.
    path: String,
    inode: u64,
    born: Option<(i64, u32)>,
    uid: u32,
    names: u32,
    rights: Rights,
    /// The account gets nothing.
    closed: bool,
    /// Found after the loan first opened, so the account may have made it.
    later: bool,
}

impl Was {
    fn new(b: Before, later: bool) -> Self {
        Self {
            path: STANDARD.encode(b.path.as_os_str().as_bytes()),
            inode: b.seen.inode,
            born: b.seen.born,
            uid: b.seen.uid,
            names: b.seen.names,
            rights: b.rights,
            closed: b.closed,
            later,
        }
    }

    /// Whether this is still the same file, and not a later one with its number.
    fn is(&self, s: &Seen) -> bool {
        (self.inode, self.born, self.uid) == (s.inode, s.born, s.uid)
    }

    fn lent(&self, loan: &Loan, seen: &Seen) -> Rights {
        lent(loan, &self.rights, seen, self.closed)
    }
}

fn lent(loan: &Loan, from: &Rights, seen: &Seen, closed: bool) -> Rights {
    let folder = seen.is_folder();
    let perm = match (closed, loan.doc.write) {
        (true, _) => 0,
        (_, true) if folder => READ | WRITE | EXEC,
        (_, false) if folder => READ | EXEC,
        (_, write) => {
            let run = from.list().owner() & EXEC;
            READ | run | if write { WRITE } else { 0 }
        }
    };
    from.lent(loan.doc.uid, perm, folder, loan.owner)
}

/// Why a loan didn't open.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The folder can't be lent.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The machine failed.
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl From<WalkError> for OpenError {
    fn from(e: WalkError) -> Self {
        Self::Refused(e.into())
    }
}

/// A loan that isn't taken back wholly. It has to be tried again.
#[derive(Debug, thiserror::Error)]
#[error("{}", .0.join("; "))]
pub struct Stuck(pub Vec<String>);

impl From<io::Error> for Stuck {
    fn from(e: io::Error) -> Self {
        Self(vec![e.to_string()])
    }
}

/// What the end of a loan did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ended {
    /// How many of the account's files went to the folder's owner.
    pub handed_over: u32,
    /// How many programs were ended because they could still get at the folder.
    pub programs_ended: u32,
    /// Files the account made that have another name outside the folder.
    pub linked_outside: Vec<PathBuf>,
    /// How many entries that were there at the start weren't found. Their rights may still name the account.
    pub gone: u32,
}

/// Where the helper keeps what it needs for loans.
#[derive(Debug, Clone)]
pub struct Folders {
    /// The loans' files. Only root can enter.
    pub records: PathBuf,
    /// The accounts' places, `/run/keyholder`.
    pub places: PathBuf,
    /// Where cgroup v2 is mounted, `/sys/fs/cgroup`.
    pub cgroups: PathBuf,
}

/// One loan's file, and what it says.
#[derive(Debug)]
pub struct Undo {
    path: PathBuf,
    file: File,
    /// The loan.
    pub loan: Loan,
    was: HashMap<u64, Was>,
    /// The lent folder. It stays the same if someone renames it.
    top: OwnedFd,
    freezer: Freezer,
}

pub(crate) fn private(dir: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let fd = walk::open_real(&dir.to_string_lossy())?;
    let s = Seen::of(&fd)?;
    if s.uid != rustix::process::geteuid().as_raw() || s.mode & 0o022 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("{} isn't root's alone", dir.display()),
        ));
    }
    Ok(())
}

/// Lets a walk hold as many folders open as the machine allows.
pub(crate) fn raise_limit() {
    let l = getrlimit(Resource::Nofile);
    let most = Rlimit {
        current: l.maximum,
        maximum: l.maximum,
    };
    // With the old limit, a walk through a very deep folder fails and is reported.
    let _ = setrlimit(Resource::Nofile, most);
}

/// Whether the kernel keeps an account from giving other people's files a second name. Otherwise the AI could link one
/// into the folder and have it opened.
///
/// # Errors
///
/// It doesn't, or can't be determined.
pub fn check_kernel() -> Result<(), Refusal> {
    let on = fs::read_to_string("/proc/sys/fs/protected_hardlinks");
    if on.is_ok_and(|v| v.trim() == "1") {
        Ok(())
    } else {
        Err(Refusal::new(
            "protected_hardlinks",
            "this machine lets anyone link other people's files: set fs.protected_hardlinks to 1",
        ))
    }
}

/// Whether the account has other uids or gids to use in containers. An entry names one uid, so under those others it
/// could read what is left out.
///
/// # Errors
///
/// It has, or can't be determined.
pub fn check_ranges(account: &str, uid: u32) -> Result<(), Refusal> {
    let read = |path: &str| match fs::read_to_string(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        r => r.map_err(|e| Refusal::new("cannot_look", format!("{path}: {e}"))),
    };
    no_ranges(
        account,
        uid,
        &read("/etc/subuid")?,
        &read("/etc/subgid")?,
        &read("/etc/nsswitch.conf")?,
    )
}

fn no_ranges(account: &str, uid: u32, uids: &str, gids: &str, switch: &str) -> Result<(), Refusal> {
    let theirs = |text: &str| -> Vec<String> {
        let mine = |l: &&str| {
            let who = l.split(':').next().unwrap_or("").trim();
            who == account || who.parse() == Ok(uid)
        };
        text.lines().filter(mine).map(str::to_owned).collect()
    };
    let elsewhere = switch
        .lines()
        .filter_map(|l| l.split('#').next()?.trim().strip_prefix("subid:"))
        .any(|from| from.split_whitespace().any(|s| s != "files"));
    if elsewhere {
        return Err(Refusal::new(
            "container_uids",
            "/etc/nsswitch.conf takes the uids for containers from somewhere that the helper can't read: only files works",
        ));
    }
    let (uids, gids) = (theirs(uids), theirs(gids));
    if uids.is_empty() && gids.is_empty() {
        return Ok(());
    }
    // `usermod` finds only lines with the name.
    let option = |name: &str, l: &String| {
        let mut f = l
            .strip_prefix(account)?
            .strip_prefix(':')?
            .trim()
            .split(':');
        let (first, count) = (
            f.next()?.parse::<u32>().ok()?,
            f.next()?.parse::<u32>().ok()?,
        );
        let last = first.checked_add(count.checked_sub(1)?)?;
        Some(format!(" --del-{name} {first}-{last}"))
    };
    let options: Option<String> = uids
        .iter()
        .map(|l| option("subuids", l))
        .chain(gids.iter().map(|l| option("subgids", l)))
        .collect();
    let how = options.map_or_else(
        || "remove its lines from /etc/subuid and /etc/subgid".to_owned(),
        |o| format!("run sudo usermod{o} {account}"),
    );
    Err(Refusal::new(
        "container_uids",
        format!(
            "{account} may use other uids in containers, and those could read the files that are left out. The owner \
             has to stop its containers, and then {how}"
        ),
    ))
}

impl Folders {
    fn file(&self, id: FolderLoanId) -> PathBuf {
        self.records.join(format!("{id}.loan"))
    }

    /// Pauses programs while the helper looks at what they have open. Call [`Freezer::thaw`] when the helper starts.
    #[must_use]
    pub fn freezer(&self) -> Freezer {
        Freezer {
            cgroups: self.cgroups.clone(),
            list: self.records.join("frozen"),
            look_at_most: LOOK_AT_MOST,
        }
    }

    /// The loans that aren't over, by the files that are there.
    ///
    /// # Errors
    ///
    /// The folder can't be read, or holds something else.
    pub fn all(&self) -> io::Result<Vec<FolderLoanId>> {
        let list = match fs::read_dir(&self.records) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            l => l?,
        };
        let mut out = Vec::new();
        for e in list {
            let name = e?.file_name();
            let name = name.to_string_lossy();
            // Written aside first, so a loan that never began to change anything.
            if let Some(id) = name.strip_suffix(".loan") {
                let id =
                    FolderLoanId::parse(id).map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
                out.push(id);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// A free place for a folder of this account: its own name, or that with a number.
    ///
    /// # Errors
    ///
    /// The account's own place can't be made or closed to others.
    pub fn place(&self, uid: u32, account: &str, path: &str) -> io::Result<PathBuf> {
        match DirBuilder::new().mode(0o755).create(&self.places) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let own = self.places.join(account);
        private(&own)?;
        let fd = walk::open_real(&own.to_string_lossy())?;
        Rights {
            mode: 0o700,
            access: None,
            default: None,
        }
        .lent(uid, READ | EXEC, false, 0)
        .write(&fd, false)?;
        let name = place_name(path);
        for n in 1..100 {
            let at = own.join(if n == 1 {
                name.clone()
            } else {
                format!("{name}-{n}")
            });
            match DirBuilder::new().mode(0o700).create(&at) {
                Ok(()) => return Ok(at),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(ErrorKind::AlreadyExists.into())
    }

    /// Opens a folder to an account. `before` is what [`survey::survey`] found a moment ago, and `top` the folder it
    /// looked at.
    ///
    /// # Errors
    ///
    /// Why it isn't open. If the loan's file is still there afterwards, something is left to take back.
    pub fn open(
        &self,
        loan: Loan,
        top: OwnedFd,
        before: Vec<Before>,
        names: &Names,
    ) -> Result<Undo, OpenError> {
        check_kernel()?;
        private(&self.records)?;
        let path = self.file(loan.doc.id);
        if path.try_exists()? {
            return Err(io::Error::from(ErrorKind::AlreadyExists).into());
        }
        let mut text = serde_json::to_vec(&loan).map_err(io::Error::from)?;
        text.push(b'\n');
        let mut was = HashMap::new();
        // Links have no rights. A file with several names needs one line.
        for b in before {
            let link = is_link(&b.seen);
            let w = Was::new(b, false);
            if !link && !was.contains_key(&w.inode) {
                serde_json::to_writer(&mut text, &w).map_err(io::Error::from)?;
                text.push(b'\n');
                was.insert(w.inode, w);
            }
        }
        // Complete and on the disk, or not there at all.
        replace(&path, &text)?;
        let file = open_own(&path, OFlags::WRONLY | OFlags::APPEND)?;
        let mut undo = Undo {
            path,
            file,
            loan,
            was,
            top,
            freezer: self.freezer(),
        };
        match undo.lend(names, false) {
            Ok(()) => Ok(undo),
            Err(e) => {
                // What stays behind is in the loan's file, for the next try.
                if undo.end(&mut || Ok(())).is_ok() {
                    let _ = undo.forget();
                }
                Err(e)
            }
        }
    }

    /// Reads a loan's file, for instance after the helper started anew.
    ///
    /// # Errors
    ///
    /// The file or the folder can't be read, or the folder isn't where it was.
    pub fn load(&self, id: FolderLoanId) -> io::Result<Undo> {
        let path = self.file(id);
        let mut read = BufReader::new(open_own(&path, OFlags::RDONLY)?);
        let mut line = Vec::new();
        read.read_until(b'\n', &mut line)?;
        let loan: Loan = serde_json::from_slice(&line)?;
        let mut was = HashMap::new();
        let cut = loop {
            line.clear();
            read.read_until(b'\n', &mut line)?;
            if !line.ends_with(b"\n") {
                // A crash cut this line off, before what it is about was changed.
                break line.len() as u64;
            }
            let w: Was = serde_json::from_slice(&line)?;
            was.insert(w.inode, w);
        };
        let file = open_own(&path, OFlags::WRONLY | OFlags::APPEND)?;
        if cut > 0 {
            file.set_len(file.metadata()?.len() - cut)?;
        }
        let top = walk::open_real(&loan.doc.path)?;
        // The file system's number can be another one after a restart, the folder's own can't.
        if Seen::of(&top)?.inode != loan.doc.inode {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                format!(
                    "{} is another folder now: put the lent one back",
                    loan.doc.path
                ),
            ));
        }
        Ok(Undo {
            path,
            file,
            loan,
            was,
            top,
            freezer: self.freezer(),
        })
    }
}

fn is_link(s: &Seen) -> bool {
    s.kind() == FileType::Symlink
}

fn rights(e: &Entry<'_>) -> io::Result<Rights> {
    Rights::read(e.fd, e.seen.mode, e.seen.is_folder())
}

impl Undo {
    /// The numbers of what the account gets nothing of.
    #[must_use]
    pub fn left_out(&self) -> HashSet<u64> {
        let closed = self.was.values().filter(|w| w.closed);
        closed.map(|w| w.inode).collect()
    }

    /// Opens a loan again that [`Undo::close`] closed.
    ///
    /// # Errors
    ///
    /// Why it isn't open. It is closed again, as far as that went.
    pub fn reopen(&mut self, names: &Names) -> Result<(), OpenError> {
        check_kernel()?;
        self.lend(names, true).inspect_err(|_| {
            // What is left is in the loan's file.
            let _ = self.close();
        })
    }

    /// Gives the access: first the mount, which nobody can enter yet, then the entries from the inside out.
    fn lend(&mut self, names: &Names, again: bool) -> Result<(), OpenError> {
        raise_limit();
        self.mount()?;
        for round in 0..MAX_ROUNDS {
            let new = self.note_new(names, again, round)?;
            let changed = self.set()?;
            if round > 0 && new == 0 && changed == 0 {
                return Ok(());
            }
        }
        Err(Refusal::new(
            "keeps_changing",
            "the folder keeps changing: try again when less is going on in it",
        )
        .into())
    }

    fn mount(&self) -> io::Result<()> {
        let place = &self.loan.place;
        match DirBuilder::new().mode(0o700).create(place) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        detach(place)?;
        mount_bind(
            format!("/proc/self/fd/{}", self.top.as_fd().as_raw_fd()),
            place,
        )?;
        let mut flags = MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV;
        // A bind mount takes on exactly these flags, so what the file system itself forbids is said again.
        let of = rustix::fs::fstatvfs(&self.top)?.f_flag;
        if of.contains(StatVfsMountFlags::NOEXEC) {
            flags |= MountFlags::NOEXEC;
        }
        if !self.loan.doc.write || of.contains(StatVfsMountFlags::RDONLY) {
            flags |= MountFlags::RDONLY;
        }
        Ok(mount_remount(place, flags, "")?)
    }

    /// Writes down what isn't in the loan's file yet. Returns how much that was.
    fn note_new(&mut self, names: &Names, again: bool, round: u32) -> Result<u32, OpenError> {
        let mut lines = Vec::new();
        let mut new = 0;
        let top_default = self.top_default();
        let (loan, was) = (&self.loan, &mut self.was);
        walk(&self.top, names, Order::Before, None, &mut |e| {
            if is_link(&e.seen) {
                return Ok(());
            }
            let known = was.get(&e.seen.inode).filter(|w| w.is(&e.seen));
            if let Some(w) = known {
                if e.seen.names > w.names && !e.seen.is_folder() {
                    return Err(OpenError::from(Refusal::new(
                        "linked_outside",
                        "a file got another name while the folder was being opened",
                    )));
                }
                let now = rights(e)?;
                // As it was, or as this loan makes it. Otherwise someone changed it, and that is what to go back to.
                if now == w.rights || now == w.lent(loan, &e.seen) || now.names(loan.doc.uid) {
                    return Ok(());
                }
            }
            let mut b = look(e, loan.doc.write)?;
            if known.is_none() && !again && e.seen.names > 1 && !e.seen.is_folder() {
                return Err(Refusal::new(
                    "linked_outside",
                    "a file with several names came into the folder while it was being opened",
                )
                .into());
            }
            b.closed = known.map_or(b.closed && !included(names, e), |w| w.closed);
            let later = known.map_or(again || round > 0, |w| w.later);
            if later && known.is_none() {
                // Made in a folder with the loan's entries, so it has them already.
                b.rights = new_rights(&b.rights, loan, top_default.as_ref());
            }
            let w = Was::new(b, later);
            serde_json::to_writer(&mut lines, &w).map_err(io::Error::from)?;
            lines.push(b'\n');
            was.insert(w.inode, w);
            new += 1;
            Ok::<_, OpenError>(())
        })?;
        if new > 0 {
            self.file.write_all(&lines)?;
            self.file.sync_all()?;
        }
        Ok(new)
    }

    /// Sets the entries, the lent folder's own last. Returns how many it changed.
    fn set(&self) -> Result<u32, OpenError> {
        let mut changed = 0;
        let names = Names::default();
        walk(&self.top, &names, Order::After, None, &mut |e| {
            // What came in since is for the next round.
            let Some(w) = self.was.get(&e.seen.inode).filter(|w| w.is(&e.seen)) else {
                return Ok(());
            };
            if is_link(&e.seen) {
                return Ok(());
            }
            let now = rights(e)?;
            let want = w.lent(&self.loan, &e.seen);
            if now != want && (now == w.rights || now.names(self.loan.doc.uid)) {
                want.write(e.fd, e.seen.is_folder())?;
                changed += 1;
            }
            Ok::<_, OpenError>(())
        })?;
        Ok(changed)
    }

    /// Takes the access back: the mount, every entry, and the programs that are still inside. Returns how many programs
    /// that ended. The entries that close what is left out go last, when nobody is inside any more. What the account
    /// made stays its own until [`Undo::end`].
    ///
    /// # Errors
    ///
    /// What is left. Everything else is done, and it can be tried again.
    pub fn close(&mut self) -> Result<u32, Stuck> {
        raise_limit();
        let mut files = Files::default();
        let place = detach(&self.loan.place);
        let uids = Uids::of(&self.loan.doc.account, self.loan.doc.uid);
        let mut ended = 0;
        // Whoever stands inside goes before the way through all the files, which the account can make long.
        if let (Ok(uids), Ok(top)) = (&uids, Seen::of(&self.top)) {
            let only_top = Files {
                dev: top.dev,
                inodes: HashSet::from([top.inode]),
            };
            // What goes wrong here shows below.
            ended += end_holders(uids, &self.top, &only_top, &self.freezer).unwrap_or(0);
        }
        let mut left = self.restore_all(&mut files, false);
        let r = uids.and_then(|uids| {
            ended += end_holders(&uids, &self.top, &files, &self.freezer)?;
            // Whoever was inside may have opened a file that came in after the list was made.
            let listed = files.inodes.len();
            left = self.restore_all(&mut files, false);
            if files.inodes.len() > listed {
                ended += end_holders(&uids, &self.top, &files, &self.freezer)?;
            }
            Ok(())
        });
        match r {
            Ok(()) => left = self.restore_all(&mut files, true),
            Err(e) => left.push(e.to_string()),
        }
        if let Err(e) = place {
            left.push(format!("{}: {e}", self.loan.place.display()));
        }
        if left.is_empty() {
            Ok(ended)
        } else {
            Err(Stuck(left))
        }
    }

    /// Gives every entry its old rights, until nothing is left to change. What is left out stays closed unless
    /// `left_out`. Returns what failed in the last round.
    fn restore_all(&self, files: &mut Files, left_out: bool) -> Vec<String> {
        for round in 0.. {
            let mut left = Vec::new();
            let changed = self.restore(files, &mut left, left_out);
            if changed == 0 || round == 2 * MAX_ROUNDS {
                return left;
            }
        }
        Vec::new()
    }

    /// Goes through the folder once. Returns how many entries it changed.
    fn restore(&self, files: &mut Files, left: &mut Vec<String>, left_out: bool) -> u32 {
        let mut changed = 0;
        let mut lost = Vec::new();
        let top_default = self.top_default();
        let r: Result<(), Stuck> = walk(
            &self.top,
            &Names::default(),
            Order::Before,
            Some(&mut lost),
            &mut |e| {
                files.dev = e.seen.dev;
                if is_link(&e.seen) {
                    return Ok(());
                }
                files.inodes.insert(e.seen.inode);
                let one = || -> io::Result<bool> {
                    let now = rights(e)?;
                    let known = self.was.get(&e.seen.inode).filter(|w| w.is(&e.seen));
                    let want = match known {
                        Some(w) if w.closed && !left_out => return Ok(false),
                        Some(w) => {
                            old_rights(&now, &w.rights, &w.lent(&self.loan, &e.seen), &self.loan)
                        }
                        None => new_rights(&now, &self.loan, top_default.as_ref()),
                    };
                    if now == want {
                        return Ok(false);
                    }
                    want.write(e.fd, e.seen.is_folder())?;
                    Ok(true)
                };
                match one() {
                    Ok(true) => changed += 1,
                    Ok(false) => {}
                    Err(err) => left.push(format!("{}: {err}", e.path.display())),
                }
                Ok(())
            },
        );
        left.extend(lost.iter().map(ToString::to_string));
        if let Err(Stuck(e)) = r {
            left.extend(e);
        }
        changed
    }

    /// Ends the loan: closes it, calls `settle` while the files still show who made them, and hands what the account
    /// made with write access to the folder's owner. The loan's file stays until [`Undo::forget`].
    ///
    /// # Errors
    ///
    /// What is left. Everything else is done, and it can be tried again.
    pub fn end(&mut self, settle: &mut dyn FnMut() -> io::Result<()>) -> Result<Ended, Stuck> {
        let mut out = Ended {
            programs_ended: self.close()?,
            ..Ended::default()
        };
        settle()?;
        let uids = Uids::of(&self.loan.doc.account, self.loan.doc.uid)?;
        // Without write access, what is new came in another way, and was never this loan's.
        let theirs = |s: &Seen| {
            self.loan.doc.write
                && uids.has(s.uid)
                && self.was.get(&s.inode).is_none_or(|w| w.later || !w.is(s))
        };

        // Which of them have another name outside.
        let mut names: HashMap<u64, u32> = HashMap::new();
        let mut files = Files::default();
        let mut found = HashSet::new();
        self.each(&mut |e| {
            files.dev = e.seen.dev;
            if self.was.get(&e.seen.inode).is_some_and(|w| w.is(&e.seen)) && !is_link(&e.seen) {
                found.insert(e.seen.inode);
            }
            if !e.seen.is_folder() && theirs(&e.seen) {
                files.inodes.insert(e.seen.inode);
                *names.entry(e.seen.inode).or_default() += 1;
            }
            Ok(())
        })?;
        out.gone = u32::try_from(self.was.len())
            .unwrap_or(u32::MAX)
            .saturating_sub(u32::try_from(found.len()).unwrap_or(u32::MAX));

        let default = self.top_default();
        let (owner, group) = (
            Uid::from_raw(self.loan.owner),
            Gid::from_raw(self.loan.group),
        );
        self.each(&mut |e| {
            if !theirs(&e.seen) {
                return Ok(());
            }
            let folder = e.seen.is_folder();
            let outside = names.get(&e.seen.inode).is_some_and(|n| *n < e.seen.names);
            // The owner first: until then the account could change the mode back.
            rustix::fs::chownat(e.fd, "", Some(owner), Some(group), AtFlags::EMPTY_PATH)?;
            if !is_link(&e.seen) {
                let keep = match (outside, folder) {
                    (true, _) => 0o700,
                    (_, true) => 0o2775,
                    (_, false) => 0o775,
                };
                let mode = Rights::read(e.fd, e.seen.mode, folder)?.without(&[]).mode;
                Rights {
                    mode: mode & keep | if folder { 0o700 } else { 0o600 },
                    access: None,
                    default: if folder { default.clone() } else { None },
                }
                .write(e.fd, folder)?;
            }
            if outside {
                out.linked_outside.push(e.path.to_owned());
            }
            out.handed_over = out.handed_over.saturating_add(1);
            Ok(())
        })?;
        // The account could open its own files until they changed hands.
        out.programs_ended += end_holders(&uids, &self.top, &files, &self.freezer)?;

        self.each(&mut |e| {
            if !is_link(&e.seen) && rights(e)?.names(self.loan.doc.uid) && !self.named_before(e) {
                return Err(io::Error::other("the account is still named here"));
            }
            if theirs(&e.seen) {
                return Err(io::Error::other("this still belongs to the account"));
            }
            Ok(())
        })?;
        match fs::remove_dir(&self.loan.place) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        Ok(out)
    }

    /// Removes the loan's file, after [`Undo::end`].
    ///
    /// # Errors
    ///
    /// It can't be removed.
    pub fn forget(&self) -> io::Result<()> {
        gone_is_fine(fs::remove_file(&self.path))?;
        sync_dir(self.path.parent().unwrap_or(Path::new("/")))
    }

    /// What new files in the lent folder got before the loan.
    fn top_default(&self) -> Option<Acl> {
        self.was
            .get(&self.loan.doc.inode)
            .and_then(|w| w.rights.default.clone())
    }

    fn named_before(&self, e: &Entry<'_>) -> bool {
        self.was
            .get(&e.seen.inode)
            .is_some_and(|w| w.is(&e.seen) && w.rights.names(self.loan.doc.uid))
    }

    /// Visits everything, and goes on after an error.
    fn each(&self, visit: &mut dyn FnMut(&Entry<'_>) -> io::Result<()>) -> Result<(), Stuck> {
        let (mut lost, mut left) = (Vec::new(), Vec::new());
        walk::<Stuck>(
            &self.top,
            &Names::default(),
            Order::Before,
            Some(&mut lost),
            &mut |e| {
                if let Err(err) = visit(e) {
                    left.push(format!("{}: {err}", e.path.display()));
                }
                Ok(())
            },
        )?;
        left.extend(lost.iter().map(ToString::to_string));
        if left.is_empty() {
            Ok(())
        } else {
            Err(Stuck(left))
        }
    }
}

impl From<WalkError> for Stuck {
    fn from(e: WalkError) -> Self {
        Self(vec![e.to_string()])
    }
}

fn included(names: &Names, e: &Entry<'_>) -> bool {
    !e.in_closed && e.path.to_str().is_some_and(|p| names.included.contains(p))
}

/// The rights of something that was there before: exactly the old ones, except for what someone changed since. There,
/// only the loan's own entry goes.
fn old_rights(now: &Rights, was: &Rights, lent: &Rights, loan: &Loan) -> Rights {
    let mut to = now.without(&[loan.doc.uid]);
    if (now.mode, &now.access) == (lent.mode, &lent.access) {
        (to.mode, to.access) = (was.mode, was.access.clone());
    } else if now.access == was.access {
        (to.mode, to.access) = (now.mode, now.access.clone());
    }
    if now.default == lent.default || now.default == was.default {
        to.default.clone_from(&was.default);
    }
    to
}

/// The rights of something that came into the folder during the loan, without what it got from the folder's entries.
fn new_rights(now: &Rights, loan: &Loan, default: Option<&Acl>) -> Rights {
    // The folder's own entries name its owner too, unless they did so before.
    let extra = if default.is_some_and(|d| d.names(loan.owner)) {
        vec![loan.doc.uid]
    } else {
        vec![loan.doc.uid, loan.owner]
    };
    let mut to = now.without(&extra);
    if now.default.as_ref().is_some_and(|d| d.names(loan.doc.uid)) {
        to.default = default.cloned();
    }
    to
}

/// Takes every mount away from a place. Whoever is in there stays in until it is ended.
fn detach(place: &Path) -> io::Result<()> {
    loop {
        match unmount(place, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
            Ok(()) => {}
            // Nothing is mounted there, or the place is gone.
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_with_uids_for_containers_is_refused() {
        let sam = "sam:100000:65536\n";
        for (uids, gids, switch, fine) in [
            ("", "", "", true),
            (
                sam,
                sam,
                "passwd: files sss\n# subid: sss\nsubid: files",
                true,
            ),
            ("agents:1:1\n10011:1:1\n", "", "", true),
            ("sam:1:1\nagent:200000:65536\n", "", "", false),
            ("", "agent:200000:65536", "", false),
            ("1001:200000:1\n", "", "", false),
            ("", "", "subid: sss\n", false),
            ("", "", " subid:\tfiles sss", false),
        ] {
            let r = no_ranges("agent", 1001, uids, gids, switch);
            assert_eq!(r.is_ok(), fine, "{uids:?} {gids:?} {switch:?}");
        }
        for (uids, how) in [
            (
                "agent:200000:65536\nagent:300000:1\n",
                "run sudo usermod --del-subuids 200000-265535 --del-subuids 300000-300000 \
                 --del-subgids 5-6 agent",
            ),
            ("1001:200000:1\n", "remove its lines from"),
            ("agent:200000:0\n", "remove its lines from"),
        ] {
            let e = no_ranges("agent", 1001, uids, "agent:5:2", "").unwrap_err();
            assert!(e.message.contains(how), "{}", e.message);
        }
    }
}
