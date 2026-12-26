//! The loans that run: opening one after the owner's tap, closing it when something stops, and ending it in time.
//!
//! One thread looks after all of them, about once a second. It decides, and waits for no work: closing, ending and opening
//! again happen on a thread of the loan's own, because an AI decides how much there is to do in its folder. So one can't
//! keep another open past its time. What must survive a crash is on the disk: each loan's
//! file, the time it ends, and an end that Keyholder hasn't heard of.

use super::holders::Uids;
use super::survey::{Refusal, check_file_system, check_not_run, reachable, survey, unit_places};
use super::walk::{Names, Pin, Seen, boot_id, open_inside, open_real};
use super::{Folders, Loan, OpenError, Undo};
use crate::account;
use crate::paths::Who;
use crate::recording::Ready;
use crate::records::{Approval, open as open_own, replace, sync_dir};
use crate::service::Net;
use crate::trust::TrustFile;
use crate::wire::{Call, FolderReport, Reply};
use kh_core::id::FolderLoanId;
use kh_core::root::Section;
use kh_core::root::folder::{FOLDER_VERSION, FolderDoc, FolderError, listed};
use kh_core::root::talk::LentFolder;
use rustix::fs::{FlockOperation, OFlags, flock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

/// The least time between two questions to Keyholder about one folder, in seconds. More folders are asked about less
/// often each.
const ASK_EVERY: u64 = 5;
/// How long a folder stays open without an answer.
const ALONE: u64 = 5 * 60;
/// How often the account and the rules are checked again.
const CHECK_EVERY: u64 = 30;
/// How long to wait before something that failed is tried again.
const AGAIN: u64 = 60;
/// How long the helper waits before it tries to open a closed folder again.
const REOPEN_EVERY: u64 = 30;

/// Records what is done with the files of a lent folder. Decision 0005.
pub trait Watch: std::fmt::Debug + Send + Sync {
    /// Begins, before anyone gets access. Calling it again for the same loan is fine.
    ///
    /// # Errors
    ///
    /// It can't be recorded, so the folder must not open.
    fn watch(&self, loan: &FolderDoc, top: &OwnedFd) -> io::Result<()>;

    /// Says where the account finds the folder, and the numbers of the files and folders in it that the loan leaves out.
    /// It comes after `watch`, before and after each opening.
    fn leaves_out(&self, loan: FolderLoanId, place: &Path, inodes: HashSet<u64>);

    /// Takes a last look, after the access is gone and before files change hands. For one loan, this and the others are
    /// never called at once. It may come without the folder having opened since the last `watch`.
    ///
    /// # Errors
    ///
    /// It isn't complete. It is tried again.
    fn settle(&self, loan: FolderLoanId) -> io::Result<()>;

    /// Stops.
    ///
    /// # Errors
    ///
    /// It isn't stopped. It is tried again.
    fn unwatch(&self, loan: FolderLoanId) -> io::Result<()>;
}

/// What an account asks for.
#[derive(Debug, Clone)]
pub struct Wanted {
    /// The request.
    pub id: FolderLoanId,
    /// The account.
    pub account: String,
    /// The folder.
    pub path: String,
    /// Whether to write.
    pub write: bool,
    /// For how long.
    pub minutes: u32,
    /// What is needed though it looks like a secret.
    pub names: Names,
}

/// When a loan ends. In a file beside the loan's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Until {
    boot: String,
    /// In seconds since that boot, which nobody can set and which count while the machine sleeps.
    secs: u64,
}

/// What others may know of a loan while it is worked on.
#[derive(Debug, Clone)]
struct View {
    /// `None` if its file couldn't be read yet. Then it could be any folder.
    doc: Option<FolderDoc>,
    place: PathBuf,
    until: Option<u64>,
    open: bool,
    stuck: bool,
    /// The account gives it back.
    back: bool,
    /// Nobody has access any more, and only the last look and the handing over are left.
    over: bool,
}

/// What a loan's own thread does.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Job {
    /// Takes the access back and ends the loan, for this reason.
    End(String),
    /// Takes the access back for now, for this reason.
    Close(&'static str),
    /// Takes back what was left the last time.
    CloseRest,
    /// Has everything recorded again. This can take long.
    Watch,
    /// Gives the access again.
    Open,
}

/// A loan, and what is to be done. Whoever does it has it locked meanwhile.
type Slot = Arc<Mutex<Held>>;

/// One loan as the helper sees it now.
#[derive(Debug)]
struct Held {
    /// `None` if its file or folder can't be read. That is tried again.
    undo: Option<Undo>,
    doc: Option<FolderDoc>,
    place: PathBuf,
    until: Option<u64>,
    open: bool,
    /// What Keyholder said last, and when.
    order: String,
    answered: u64,
    asked: u64,
    checked: u64,
    /// Why it must end.
    stop: Option<String>,
    /// Before this nothing is tried again.
    not_before: u64,
    /// How long to wait from the next look on, after work that came to nothing.
    pause: u64,
    stuck: bool,
    /// Recording has begun again since the folder closed.
    watched: bool,
    /// What its thread does, or is about to.
    job: Option<Job>,
    /// The names the owner leaves out, as they are now.
    more: BTreeSet<String>,
    unsent: VecDeque<FolderReport>,
}

/// All loans on this machine.
#[derive(Debug)]
pub struct Keeper {
    /// Where everything is.
    pub folders: Folders,
    /// Records what is done with files.
    pub watch: Arc<dyn Watch>,
    /// Where the machine says what it starts by itself.
    pub units: Vec<PathBuf>,
    held: Mutex<BTreeMap<FolderLoanId, Slot>>,
    /// What is lent, or being opened, right now.
    views: Mutex<BTreeMap<FolderLoanId, View>>,
    /// Seconds since the boot.
    clock: fn() -> u64,
    /// Held as long as this keeper is there, so that no command does the same work beside it.
    _lock: File,
}

fn unlocked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn slot(h: Held) -> Slot {
    Arc::new(Mutex::new(h))
}

fn overlap(a: &str, b: &str) -> bool {
    let (a, b) = (std::path::Path::new(a), std::path::Path::new(b));
    a.starts_with(b) || b.starts_with(a)
}

impl Folders {
    fn beside(&self, id: FolderLoanId, what: &str) -> PathBuf {
        self.records.join(format!("{id}.{what}"))
    }

    /// Makes this process the only one that works on loans. `None` if another one is.
    ///
    /// # Errors
    ///
    /// The folder for the loans' files can't be used.
    pub fn lock(&self) -> io::Result<Option<File>> {
        // On a new machine this is the first thing that needs either.
        if let Some(state) = self.records.parent() {
            super::private(state)?;
        }
        super::private(&self.records)?;
        let f = open_own(&self.records.join("lock"), OFlags::RDWR | OFlags::CREATE)?;
        // A program that a helper was just starting has the lock too, for the moment before it is another program. So
        // one that has ended can seem to go on for a little.
        for _ in 0..100 {
            match flock(&f, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Some(f)),
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(None)
    }

    fn read<T: serde::de::DeserializeOwned>(
        &self,
        id: FolderLoanId,
        what: &str,
    ) -> io::Result<Option<T>> {
        let mut f = match open_own(&self.beside(id, what), OFlags::RDONLY) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            f => f?,
        };
        let mut text = Vec::new();
        f.read_to_end(&mut text)?;
        Ok(Some(serde_json::from_slice(&text)?))
    }

    fn write(&self, id: FolderLoanId, what: &str, v: &impl Serialize) -> io::Result<()> {
        // `replace` writes beside it first, and the name of that file has no ending of a loan's.
        replace(&self.beside(id, what), &serde_json::to_vec(v)?)
    }

    fn remove(&self, id: FolderLoanId, what: &str) -> io::Result<()> {
        match fs::remove_file(self.beside(id, what)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => sync_dir(&self.records),
        }
    }

    /// Asks the service to end a loan, for the owner at the console. It looks for this about once a second.
    ///
    /// # Errors
    ///
    /// It can't be written.
    pub fn ask_to_end(&self, id: FolderLoanId) -> io::Result<()> {
        self.write(id, "stop", &"console")
    }

    /// Takes the access of loans back while no service runs, and keeps the loans. Returns what is left.
    ///
    /// # Errors
    ///
    /// The loans' files can't be read.
    pub fn close(&self, ids: &[FolderLoanId]) -> io::Result<Vec<String>> {
        self.freezer().thaw()?;
        let close = |id: &FolderLoanId| match self.load(*id).map(|mut u| u.close()) {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(format!("{id}: {e}")),
            Err(e) => Some(format!("{id}: {e}")),
        };
        Ok(all_at_once(ids.iter(), close)
            .into_iter()
            .flatten()
            .collect())
    }
}

/// Does something for each loan, without one waiting for another.
fn all_at_once<T: Send, R: Send>(
    of: impl Iterator<Item = T>,
    work: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    std::thread::scope(|s| {
        let all: Vec<_> = of.map(|t| s.spawn(|| work(t))).collect();
        all.into_iter()
            .map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// Asks Keyholder until it doesn't answer.
struct Patient<'a> {
    net: &'a dyn Net,
    down: AtomicBool,
}

impl Net for Patient<'_> {
    fn call(&self, call: Call) -> Reply {
        if self.down.load(Ordering::Relaxed) {
            return Reply::Unreachable;
        }
        let r = self.net.call(call);
        if matches!(r, Reply::Unreachable) {
            self.down.store(true, Ordering::Relaxed);
        }
        r
    }
}

/// What else it takes to look after loans.
#[derive(Clone, Copy)]
pub struct Around<'a> {
    /// The way to Keyholder.
    pub net: &'a dyn Net,
    /// What is pinned here.
    pub trust: &'a TrustFile,
    /// Whether everything is recorded.
    pub recording: &'a dyn Ready,
}

impl std::fmt::Debug for Around<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Around")
    }
}

impl Keeper {
    /// Takes over the loans' files, and first of all takes back the access that an earlier helper left. Loans that
    /// still have time open again once everything else is well.
    ///
    /// # Errors
    ///
    /// Another process does this already, or the files can't be read. Then nothing can be lent.
    pub fn start(folders: Folders, watch: Arc<dyn Watch>, clock: fn() -> u64) -> io::Result<Self> {
        let lock = folders
            .lock()?
            .ok_or_else(|| io::Error::other("another kh-hostd looks after the lent folders"))?;
        folders.freezer().thaw()?;
        let boot = boot_id()?;
        let now = clock();
        let mut held = BTreeMap::new();
        for id in folders.all()? {
            let until: Option<Until> = folders.read(id, "until")?;
            let same_boot = until.as_ref().is_some_and(|u| u.boot == boot);
            let stop = match &until {
                None => Some("not_opened"),
                Some(_) if !same_boot => Some("machine_restarted"),
                Some(_) => None,
            };
            let mut h = Held {
                undo: None,
                doc: None,
                place: PathBuf::new(),
                until: until.filter(|_| same_boot).map(|u| u.secs),
                open: false,
                order: "wait".to_owned(),
                answered: now,
                asked: 0,
                checked: 0,
                stop: stop.map(str::to_owned),
                not_before: 0,
                pause: 0,
                stuck: false,
                watched: false,
                job: None,
                more: BTreeSet::new(),
                unsent: VecDeque::new(),
            };
            if h.stop.is_none() {
                h.unsent.push_back(FolderReport::Closed {
                    why: "helper_restarted".to_owned(),
                });
            }
            held.insert(id, h);
        }
        all_at_once(held.iter_mut(), |(id, h)| {
            if let Err(e) = h.close(&folders, *id) {
                h.failed(*id, &e);
            }
        });
        let views = held.iter().map(|(id, h)| (*id, h.view())).collect();
        Ok(Self {
            folders,
            watch,
            units: unit_places(),
            held: Mutex::new(held.into_iter().map(|(id, h)| (id, slot(h))).collect()),
            views: Mutex::new(views),
            clock,
            _lock: lock,
        })
    }

    /// The account's folders.
    #[must_use]
    pub fn list(&self, account: &str) -> Vec<LentFolder> {
        let now = (self.clock)();
        unlocked(&self.views)
            .iter()
            .filter(|(_, v)| v.until.is_some() && !v.over)
            .filter_map(|(id, v)| {
                let doc = v.doc.as_ref().filter(|d| d.account == account)?;
                Some(v.shown(*id, doc, now))
            })
            .collect()
    }

    /// Ends one of the account's loans soon. Returns whether there is such a loan.
    pub fn give_back(&self, account: &str, id: FolderLoanId) -> bool {
        let mut views = unlocked(&self.views);
        let v = views.get_mut(&id).filter(|v| {
            v.until.is_some() && !v.over && v.doc.as_ref().is_some_and(|d| d.account == account)
        });
        if let Some(v) = v {
            v.back = true;
            return true;
        }
        false
    }

    /// Whether an account has this loan now.
    #[must_use]
    pub fn has(&self, account: &str, id: FolderLoanId) -> bool {
        let views = unlocked(&self.views);
        views.get(&id).is_some_and(|v| {
            v.until.is_some() && !v.over && v.doc.as_ref().is_some_and(|d| d.account == account)
        })
    }

    /// Whether every program of the account would end with a folder. When that can't be said, it counts as no: it is only
    /// for telling the account beforehand.
    #[must_use]
    pub fn ends_all(&self, account: &str, uid: u32) -> bool {
        Uids::of(account, uid).is_ok_and(|u| self.folders.freezer().ends_all(&u).unwrap_or(false))
    }

    /// Whether an account may still have access through a loan, and if so, whether something keeps it from ending.
    #[must_use]
    pub fn stuck(&self, id: FolderLoanId) -> Option<bool> {
        unlocked(&self.views)
            .get(&id)
            .filter(|v| !v.over)
            .map(|v| v.stuck)
    }

    /// Looks at a folder that an account asks for, and writes the folder document.
    ///
    /// # Errors
    ///
    /// Why it can't be lent.
    pub fn look(
        &self,
        section: &Section,
        who: &Who,
        pins: &BTreeMap<String, Option<Pin>>,
        w: &Wanted,
        nonce: String,
    ) -> Result<FolderDoc, OpenError> {
        let top = self.check(section, pins, w, who.uid)?;
        let seen = Seen::of(&top)?;
        let near = reachable(who, &w.path)?;
        let (found, _) = survey(&top, who, w.write, &w.names, near)?;
        let grant = section
            .accounts
            .get(&w.account)
            .ok_or_else(|| not_allowed(&FolderError::Account))?;
        let doc = FolderDoc {
            v: FOLDER_VERSION,
            id: w.id,
            host: section.host,
            nonce,
            account: w.account.clone(),
            uid: who.uid,
            identity: grant.identity,
            serial: section.serial,
            path: w.path.clone(),
            dev: seen.dev,
            inode: seen.inode,
            owner: account::name_of(seen.uid).map_err(io::Error::other)?,
            write: w.write,
            minutes: w.minutes,
            files: found.files,
            folders: found.folders,
            bytes: found.bytes,
            largest: found.largest,
            left_out: found.left_out,
            included: w.names.included.clone(),
            git: found.git,
            starts_programs: found.starts_programs,
            already_open: found.already_open,
        };
        doc.check(section).map_err(|e| not_allowed(&e))?;
        Ok(doc)
    }

    /// Everything but the contents: the list, the real folder, the file system, and what else uses it.
    fn check(
        &self,
        section: &Section,
        pins: &BTreeMap<String, Option<Pin>>,
        w: &Wanted,
        uid: u32,
    ) -> Result<OwnedFd, OpenError> {
        let entry = listed(section, &w.account, &w.path, w.write, w.minutes)
            .map_err(|e| not_allowed(&e))?;
        super::check_ranges(&w.account, uid)?;
        let again = || {
            Refusal::new(
                "folder_not_accepted",
                format!(
                    "{entry} isn't the folder that the owner accepted at this machine's console: the owner has to run \
                     kh-hostd policy accept again"
                ),
            )
        };
        let from = open_real(entry).map_err(|_| again())?;
        let pin = pins.get(entry).and_then(Option::as_ref).ok_or_else(again)?;
        if !pin.is(&Pin::of(&from)?) {
            return Err(again().into());
        }
        let rest = w.path[entry.len()..].trim_start_matches('/');
        let top = open_inside(&from, rest).map_err(|_| {
            Refusal::new(
                "no_such_folder",
                "there is no such folder, or its path goes through a link or a mount",
            )
        })?;
        check_file_system(&top)?;
        super::check_kernel()?;
        let taken = unlocked(&self.views)
            .iter()
            .any(|(id, v)| *id != w.id && v.doc.as_ref().is_none_or(|d| overlap(&d.path, &w.path)));
        if taken {
            return Err(Refusal::new(
                "already_lent",
                "this folder, or one around or inside it, is lent right now",
            )
            .into());
        }
        if w.write {
            check_not_run(&w.path, &w.account, section, &self.units)?;
        }
        Ok(top)
    }

    /// Opens a folder that the owner approved. The caller has checked the signature, and that everything is recorded.
    /// `begin` asks Keyholder to record the start, right before anything changes.
    ///
    /// # Errors
    ///
    /// Why it isn't open. If Keyholder knows of the start, it hears of the end too.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &self,
        section: &Section,
        who: &Who,
        pins: &BTreeMap<String, Option<Pin>>,
        w: &Wanted,
        doc: FolderDoc,
        minutes: u32,
        approval: Approval,
        begin: &mut dyn FnMut() -> Result<(), OpenError>,
    ) -> Result<LentFolder, OpenError> {
        // From here on nobody else can have it, or what is in it.
        let v = View {
            doc: Some(doc.clone()),
            place: PathBuf::new(),
            until: None,
            open: false,
            stuck: false,
            back: false,
            over: false,
        };
        unlocked(&self.views).insert(w.id, v);
        let r = self.try_open(section, who, pins, w, &doc, minutes, approval, begin);
        if r.is_err() && !unlocked(&self.held).contains_key(&w.id) {
            unlocked(&self.views).remove(&w.id);
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn try_open(
        &self,
        section: &Section,
        who: &Who,
        pins: &BTreeMap<String, Option<Pin>>,
        w: &Wanted,
        doc: &FolderDoc,
        minutes: u32,
        approval: Approval,
        begin: &mut dyn FnMut() -> Result<(), OpenError>,
    ) -> Result<LentFolder, OpenError> {
        let top = self.check(section, pins, w, who.uid)?;
        let seen = Seen::of(&top)?;
        if (seen.dev, seen.inode, w.path.as_str()) != (doc.dev, doc.inode, doc.path.as_str()) {
            return Err(Refusal::new(
                "folder_changed",
                "another folder has taken its place since the request",
            )
            .into());
        }
        // The files are looked at again only once their use is recorded.
        let ready = self
            .watch
            .watch(doc, &top)
            .map_err(OpenError::from)
            .and_then(|()| Ok(survey(&top, who, w.write, &w.names, false)?.1))
            .and_then(|before| begin().map(|()| before));
        let before = ready.inspect_err(|_| {
            let _ = self.watch.unwatch(w.id);
        })?;
        let r = self.begun(w, doc, minutes, approval, top, before, &seen);
        if let Err(e) = &r {
            eprintln!("kh-hostd: the folder {} was not opened: {e}", w.id);
            self.not_opened(w.id, doc);
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn begun(
        &self,
        w: &Wanted,
        doc: &FolderDoc,
        minutes: u32,
        approval: Approval,
        top: OwnedFd,
        before: Vec<super::survey::Before>,
        seen: &Seen,
    ) -> Result<LentFolder, OpenError> {
        let loan = Loan {
            doc: doc.clone(),
            minutes,
            approval,
            place: self.folders.place(doc.uid, &doc.account, &doc.path)?,
            owner: seen.uid,
            group: seen.gid,
        };
        let place = loan.place.clone();
        let closed = before.iter().filter(|b| b.closed).map(|b| b.seen.inode);
        self.watch.leaves_out(w.id, &place, closed.collect());
        let undo = self
            .folders
            .open(loan, top, before, &w.names)
            .inspect_err(|_| {
                // Only an empty folder that nothing is mounted on goes.
                let _ = fs::remove_dir(&place);
            })?;
        // Something may have come in since.
        self.watch.leaves_out(w.id, &place, undo.left_out());
        let now = (self.clock)();
        let until = now + u64::from(minutes) * 60;
        let mut h = Held {
            undo: Some(undo),
            doc: Some(doc.clone()),
            place,
            until: Some(until),
            open: true,
            order: "lend".to_owned(),
            answered: now,
            asked: now,
            checked: now,
            stop: None,
            not_before: 0,
            pause: 0,
            stuck: false,
            watched: false,
            job: None,
            more: w.names.more.clone(),
            unsent: [FolderReport::Opened].into(),
        };
        let kept = boot_id().and_then(|boot| {
            self.folders
                .write(w.id, "until", &Until { boot, secs: until })
        });
        let shown = h.view().shown(w.id, doc, now);
        if kept.is_err() {
            // Without it the next helper can't know when to end the loan.
            h.stop = Some("not_opened".to_owned());
        }
        self.keep(w.id, h);
        kept?;
        Ok(shown)
    }

    /// Keyholder knows of a start that came to nothing. Something may be left to take back.
    fn not_opened(&self, id: FolderLoanId, doc: &FolderDoc) {
        if unlocked(&self.held).contains_key(&id) {
            return;
        }
        let now = (self.clock)();
        if self.folders.beside(id, "loan").exists() {
            let h = Held {
                undo: None,
                doc: Some(doc.clone()),
                place: PathBuf::new(),
                until: None,
                open: false,
                order: "end".to_owned(),
                answered: now,
                asked: now,
                checked: now,
                stop: Some("not_opened".to_owned()),
                not_before: 0,
                pause: 0,
                stuck: false,
                watched: false,
                job: None,
                more: BTreeSet::new(),
                unsent: VecDeque::new(),
            };
            self.keep(id, h);
            return;
        }
        let _ = self.watch.unwatch(id);
        let r = FolderReport::Ended {
            why: "not_opened".to_owned(),
            handed_over: 0,
            programs_ended: 0,
            linked_outside: 0,
            not_found: 0,
        };
        if let Err(e) = self.folders.write(id, "ended", &r) {
            eprintln!("kh-hostd: the end of {id} could not be written down: {e}");
        }
    }

    fn keep(&self, id: FolderLoanId, h: Held) {
        self.show(id, &h);
        unlocked(&self.held).insert(id, slot(h));
    }

    /// Lets others see where a loan stands.
    fn show(&self, id: FolderLoanId, h: &Held) {
        let mut views = unlocked(&self.views);
        let v = views.get(&id);
        let (back, over) = (v.is_some_and(|v| v.back), v.is_some_and(|v| v.over));
        views.insert(
            id,
            View {
                back,
                over,
                ..h.view()
            },
        );
    }

    /// Looks after every loan once. Returns whether this began anything that takes longer.
    pub fn tick(self: &Arc<Self>, a: Around<'_>) -> bool {
        // One unanswered call is enough. Waiting for each loan's own would hold up those whose time is up.
        let net = Patient {
            net: a.net,
            down: AtomicBool::new(false),
        };
        let a = Around { net: &net, ..a };
        self.tell_ends(a.net);
        let all: Vec<(FolderLoanId, Slot)> = unlocked(&self.held)
            .iter()
            .map(|(id, h)| (*id, h.clone()))
            .collect();
        let every = ASK_EVERY.max(2 * all.len() as u64);
        let mut begun = false;
        for (id, slot) in all {
            let mut h = match slot.try_lock() {
                Ok(h) => h,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                // Its thread is at work, so the folder is closed, or about to be.
                Err(TryLockError::WouldBlock) => continue,
            };
            if h.job.is_some() {
                continue;
            }
            if h.pause > 0 {
                h.not_before = (self.clock)() + std::mem::take(&mut h.pause);
            }
            if unlocked(&self.views).get(&id).is_some_and(|v| v.back) && h.stop.is_none() {
                h.stop = Some("given_back".to_owned());
                h.not_before = 0;
            }
            h.job = self.one(id, &mut h, a, every);
            self.show(id, &h);
            if h.job.is_none() {
                continue;
            }
            drop(h);
            begun = true;
            let (keeper, own) = (self.clone(), slot.clone());
            if let Err(e) = std::thread::Builder::new().spawn(move || keeper.work(id, &own)) {
                eprintln!("kh-hostd: no thread for the folder {id}: {e}");
                self.work(id, &slot);
            }
        }
        begun
    }

    /// Waits until everything that [`Keeper::tick`] began is done.
    pub fn wait(&self) {
        let all: Vec<Slot> = unlocked(&self.held).values().cloned().collect();
        for slot in all {
            while unlocked(&slot).job.is_some() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Delivers ends that Keyholder hasn't heard of.
    fn tell_ends(&self, net: &dyn Net) {
        let Ok(list) = fs::read_dir(&self.folders.records) else {
            return;
        };
        for e in list.flatten() {
            let name = e.file_name();
            let id = name
                .to_str()
                .and_then(|n| n.strip_suffix(".ended"))
                .and_then(|n| FolderLoanId::parse(n).ok());
            let Some(id) = id else { continue };
            // Its loan's file goes first.
            if self.folders.beside(id, "loan").exists() {
                continue;
            }
            match self.folders.read::<FolderReport>(id, "ended") {
                Ok(Some(report)) => match net.call(Call::FolderReport { id, report }) {
                    // A no won't become a yes.
                    Reply::Done | Reply::No { .. } => {
                        let _ = self.folders.remove(id, "ended");
                    }
                    _ => return,
                },
                Ok(None) => {}
                Err(e) => eprintln!("kh-hostd: the end of {id} can't be read: {e}"),
            }
        }
    }

    /// Decides what one loan needs now.
    fn one(&self, id: FolderLoanId, h: &mut Held, a: Around<'_>, every: u64) -> Option<Job> {
        let now = (self.clock)();
        h.ask(id, a.net, now, every);
        if h.stop.is_none() && now >= h.checked + CHECK_EVERY {
            h.checked = now;
            h.stop = h.still_allowed(a.trust);
            if let Ok(more) = a.trust.with(|t| t.section().leave_out) {
                h.more = more;
            }
        }
        if h.stop.is_none() && self.folders.beside(id, "stop").exists() {
            // What can't be read is no reason to go on.
            let why = self.folders.read(id, "stop").ok().flatten();
            h.stop = Some(why.unwrap_or_else(|| "console".to_owned()));
            h.not_before = 0;
        }
        let end = h.stop.clone().or_else(|| {
            if h.until.is_none_or(|u| u <= now) {
                Some("time_up".to_owned())
            } else {
                (h.order == "end").then(|| "taken_back".to_owned())
            }
        });
        if let Some(why) = end {
            return (now >= h.not_before).then_some(Job::End(why));
        }
        let close = if a.recording.last().is_err() {
            Some("recording_stopped")
        } else if now >= h.answered + ALONE {
            Some("keyholder_unreachable")
        } else if h.order == "close" {
            Some("halted")
        } else {
            None
        };
        if close.is_some() {
            h.watched = false;
        }
        let wait = now < h.not_before;
        match close {
            Some(why) if h.open => return Some(Job::Close(why)),
            None if !h.open && h.order == "lend" && !wait => {
                return Some(if h.watched { Job::Open } else { Job::Watch });
            }
            // What couldn't be closed wholly is tried again, also while it stays closed.
            _ if h.stuck && !h.open && !wait => return Some(Job::CloseRest),
            _ => {}
        }
        h.tell(id, a.net);
        None
    }

    /// Does what [`Keeper::one`] decided. If this breaks, the loan is as it was, and the next look decides anew.
    fn work(&self, id: FolderLoanId, slot: &Slot) {
        let mut h = unlocked(slot);
        let Some(job) = h.job.take() else { return };
        let r = match &job {
            Job::End(why) => self.end(id, &mut h, why),
            Job::Close(_) | Job::CloseRest => h.close(&self.folders, id),
            // This also tests whether everything is recorded.
            Job::Watch => h
                .load(&self.folders, id)
                .and_then(|u| self.watch.watch(&u.loan.doc, &u.top)),
            Job::Open => h.reopen(&self.folders, &*self.watch, id),
        };
        match (job, r) {
            (Job::End(_), Ok(())) => {
                unlocked(&self.held).remove(&id);
                unlocked(&self.views).remove(&id);
                return;
            }
            (Job::End(why), Err(e)) => {
                h.open = false;
                h.stop = Some(why);
                h.failed(id, &e);
            }
            (Job::Close(why), r) => {
                h.open = false;
                h.pause = REOPEN_EVERY;
                match r {
                    Ok(()) => h.unsent.push_back(FolderReport::Closed {
                        why: why.to_owned(),
                    }),
                    Err(e) => h.failed(id, &e),
                }
            }
            (Job::CloseRest, Ok(())) => h.stuck = false,
            (Job::CloseRest, Err(e)) => h.failed(id, &e),
            (Job::Watch, Ok(())) => h.watched = true,
            (Job::Open, Ok(())) => {
                h.watched = false;
                h.open = true;
                h.stuck = false;
                h.unsent.push_back(FolderReport::Opened);
            }
            (Job::Watch | Job::Open, Err(e)) => {
                eprintln!("kh-hostd: the folder {id} stays closed: {e}");
                h.watched = false;
                h.pause = REOPEN_EVERY;
                if let Err(e) = h.close(&self.folders, id) {
                    h.failed(id, &e);
                }
            }
        }
        self.show(id, &h);
    }

    fn end(&self, id: FolderLoanId, h: &mut Held, why: &str) -> io::Result<()> {
        let told: Option<FolderReport> = self.folders.read(id, "ended")?;
        let undo = h.load(&self.folders, id)?;
        let mut settle = || {
            // The reason must outlast this helper, or the next one would open the folder again.
            if !self.folders.beside(id, "stop").exists() {
                self.folders.write(id, "stop", &why)?;
            }
            // From here on it only takes time, and nobody has to wait for it.
            if let Some(v) = unlocked(&self.views).get_mut(&id) {
                v.over = true;
            }
            self.watch.settle(id)
        };
        let done = undo
            .end(&mut settle)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.watch.unwatch(id)?;
        for p in &done.linked_outside {
            eprintln!(
                "kh-hostd: {id}: a file that the AI made has another name outside the folder: {}",
                p.display()
            );
        }
        if done.gone > 0 {
            eprintln!(
                "kh-hostd: {id}: {} files that were there at the start weren't found. If the owner moved them out, \
                 they may still be open to the AI",
                done.gone
            );
        }
        // An earlier try that came this far knows the numbers better.
        if told.is_none() {
            let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
            let r = FolderReport::Ended {
                why: why.to_owned(),
                handed_over: done.handed_over,
                programs_ended: done.programs_ended,
                linked_outside: count(done.linked_outside.len()),
                not_found: done.gone,
            };
            self.folders.write(id, "ended", &r)?;
        }
        undo.forget()?;
        self.folders.remove(id, "until")?;
        self.folders.remove(id, "stop")
    }
}

fn not_allowed(e: &FolderError) -> Refusal {
    Refusal::new(e.rule(), e.to_string())
}

impl View {
    fn shown(&self, id: FolderLoanId, doc: &FolderDoc, now: u64) -> LentFolder {
        let left = self.until.unwrap_or(now).saturating_sub(now);
        LentFolder {
            id,
            path: doc.path.clone(),
            place: self.place.display().to_string(),
            write: doc.write,
            minutes_left: u32::try_from(left.div_ceil(60)).unwrap_or(u32::MAX),
            closed: !self.open,
        }
    }
}

impl Held {
    fn view(&self) -> View {
        View {
            doc: self.doc.clone(),
            place: self.place.clone(),
            until: self.until,
            // Closing begins at once.
            open: self.open && self.job.is_none(),
            stuck: self.stuck,
            back: false,
            over: false,
        }
    }

    fn reopen(&mut self, folders: &Folders, watch: &dyn Watch, id: FolderLoanId) -> io::Result<()> {
        let more = self.more.clone();
        let undo = self.load(folders, id)?;
        let names = Names {
            more,
            included: undo.loan.doc.included.clone(),
        };
        watch.leaves_out(id, &undo.loan.place, undo.left_out());
        undo.reopen(&names)
            .map_err(|e| io::Error::other(e.to_string()))?;
        watch.leaves_out(id, &undo.loan.place, undo.left_out());
        Ok(())
    }

    fn close(&mut self, folders: &Folders, id: FolderLoanId) -> io::Result<()> {
        self.load(folders, id)?
            .close()
            .map(|_| ())
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Reads the loan's file, unless that was done.
    fn load(&mut self, folders: &Folders, id: FolderLoanId) -> io::Result<&mut Undo> {
        if self.undo.is_none() {
            let u = folders.load(id)?;
            self.doc = Some(u.loan.doc.clone());
            self.place.clone_from(&u.loan.place);
            self.undo = Some(u);
        }
        self.undo.as_mut().ok_or_else(|| ErrorKind::NotFound.into())
    }

    /// Notes that something is left, tells it once, and tries again later.
    fn failed(&mut self, id: FolderLoanId, e: &io::Error) {
        eprintln!("kh-hostd: the folder {id} isn't taken back wholly: {e}");
        self.pause = AGAIN;
        if !self.stuck {
            self.stuck = true;
            self.unsent.push_back(FolderReport::Stuck);
        }
    }

    /// Asks Keyholder what to do, now and then.
    fn ask(&mut self, id: FolderLoanId, net: &dyn Net, now: u64, every: u64) {
        self.tell(id, net);
        if now < self.asked + every && self.asked != 0 {
            return;
        }
        self.asked = now;
        let known = if self.open { "lend" } else { "close" };
        let call = Call::FolderWait {
            id,
            known: known.to_owned(),
            wait: false,
        };
        match net.call(call) {
            Reply::Folder { order, .. } => {
                self.order = order;
                self.answered = now;
            }
            Reply::No { code } if code == "unauthorized" => {
                self.stop
                    .get_or_insert_with(|| "machine_removed".to_owned());
            }
            Reply::No { code } if code == "not_found" => {
                self.stop.get_or_insert_with(|| "not_known".to_owned());
            }
            _ => {}
        }
    }

    /// Sends what Keyholder hasn't heard, in order.
    fn tell(&mut self, id: FolderLoanId, net: &dyn Net) {
        while let Some(report) = self.unsent.front().cloned() {
            match net.call(Call::FolderReport { id, report }) {
                Reply::Done => {}
                Reply::No { code } if code != "rate_limited" => {}
                _ => return,
            }
            self.unsent.pop_front();
        }
    }

    /// Whether the account and the owner's rules still allow this. Returns why not.
    fn still_allowed(&self, trust: &TrustFile) -> Option<String> {
        let doc = self.doc.as_ref()?;
        let Ok((section, groups)) = trust.with(|t| (t.section(), t.root_groups.clone())) else {
            return Some("cannot_check".to_owned());
        };
        // One minute, because a shorter time limit is for new loans.
        if section
            .accounts
            .get(&doc.account)
            .is_none_or(|g| g.identity != doc.identity)
            || listed(&section, &doc.account, &doc.path, doc.write, 1).is_err()
        {
            return Some("rules_changed".to_owned());
        }
        match account::check(&doc.account, &groups) {
            Ok(w) if w.uid == doc.uid => {
                super::check_ranges(&doc.account, doc.uid)
                    .err()
                    .map(|r| match r.rule {
                        "container_uids" => r.rule.to_owned(),
                        _ => "cannot_check".to_owned(),
                    })
            }
            Ok(_) => Some("account_changed".to_owned()),
            Err(account::AccountError::Unclear(_)) => Some("cannot_check".to_owned()),
            Err(_) => Some("account_has_root".to_owned()),
        }
    }
}
