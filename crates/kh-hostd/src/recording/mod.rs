//! Records what each added account does on this machine, and says whether that works. Decision 0005.
//!
//! The facts come from the kernel's audit system. Because auditing can look healthy and record nothing, the helper
//! also starts a harmless program as the account and waits for the record of it. Nothing may run as root, and no
//! folder may be lent, unless [`Ready::ready`] says yes.

pub mod changes;
pub mod files;
pub mod kernel;
pub mod log;
pub mod outbox;
pub mod parse;
pub mod reads;
pub mod rules;
pub mod x32;

use crate::account;
use crate::beside::{self, Ais, Beside, Depth, Whose};
use crate::folders::sweep::turn;
use crate::procs;
use crate::records;
use crate::run::Runner;
use crate::service::random;
use crate::trust::TrustFile;
use files::{Files, Found};
use kernel::{Control, Heard, Listener, Status};
use kh_core::activity::{Answer, Batch, Recording};
use kh_core::id::{FolderLoanId, HostId};
use log::{Line, now_ms};
use outbox::Outbox;
use parse::{Assembler, CONFIG_CHANGE, Event, KEY_FILE, KEY_READ, KEY_TRY};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// The argument that makes `kh-hostd` do nothing at all. The number after it is what the helper waits for.
pub const PROBE: &str = "__probe";

/// How often everything is checked when nothing happens.
const LOOK: Duration = Duration::from_secs(30);
/// How long a summary may wait for Keyholder before recording counts as stopped.
const UNSENT: Duration = Duration::from_secs(60 * 60);
/// How old the last check may be that still says something, in seconds.
const STALE: Duration = Duration::from_secs(3 * LOOK.as_secs());
/// How long to wait while others check.
const TURN: Duration = Duration::from_secs(15);
/// How long the helper's own program may take, from before it starts until its record is here.
const PROBE_TIME: Duration = Duration::from_secs(5);
/// How long after the audit daemon's start the helper's first look still speaks for that start, in clock ticks.
const SOON: u64 = 2 * 60 * TICKS;
/// What `/proc/<pid>/stat` counts in: hundredths of a second, on every architecture that the helper is built for.
const TICKS: u64 = 100;
/// Which folders `auditd` keeps its own copy in.
pub const AUDITD_LOG: &str = "/var/log/audit";

/// Why recording doesn't work.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Stop {
    /// It hasn't been looked at yet.
    #[error("the helper hasn't checked yet")]
    Starting,
    /// The kernel's audit system can't be reached.
    #[error("the kernel's audit system can't be used: {0}")]
    NoAudit(String),
    /// Auditing is off.
    #[error("auditing is off. Turn it on with: auditctl -e 1")]
    Off,
    /// There is no audit daemon.
    #[error("no audit daemon is running. Install and start auditd")]
    NoDaemon,
    /// The rules can't be changed.
    #[error(
        "the audit rules are locked (auditctl -e 2), so the helper can't add its own. Remove that line from \
         /etc/audit/rules.d and restart the machine"
    )]
    Locked,
    /// New processes are never recorded.
    #[error(
        "the audit rule `-a never,task` keeps every program from being recorded. Remove it from /etc/audit/rules.d \
         and restart the machine"
    )]
    TasksBlind,
    /// Records that the helper needs are dropped.
    #[error(
        "an `exclude` audit rule drops records that the helper needs (SYSCALL, EXECVE, CWD, PATH or EOE). Remove it \
         from /etc/audit/rules.d and restart auditd"
    )]
    Excluded,
    /// The helper's rules can't be put in place.
    #[error("the helper's audit rules can't be put in place: {0}")]
    Rules(String),
    /// `io_uring` isn't off.
    #[error(
        "io_uring is on for {0}, and can reach files unrecorded. Put `kernel.io_uring_disabled = 2` in \
         /etc/sysctl.d/60-keyholder.conf, then run: sysctl --system"
    )]
    Ring(String),
    /// This kernel can't turn `io_uring` off.
    #[error(
        "this kernel has no setting to turn io_uring off, which came with Linux 6.6. Install a newer kernel"
    )]
    RingUnknown,
    /// x32 programs run here.
    #[error(
        "this kernel runs x32 programs, whose system calls can't be recorded. Start it with syscall.x32=n, or use a \
         kernel without x32"
    )]
    X32,
    /// A process is older than the recording.
    #[error(
        "process {pid} of {account} is from before everything was recorded, so what it does isn't. To end all that \
         {account} runs: loginctl terminate-user {account}. Or restart the machine"
    )]
    OldProcess {
        /// The account.
        account: String,
        /// The process.
        pid: u32,
    },
    /// The helper's own program wasn't recorded.
    #[error("the helper started a program as {0} to test the recording, and no record of it came")]
    Probe(String),
    /// Records can't be kept.
    #[error("the records on this machine can't be written: {0}")]
    Disk(String),
    /// Records are gone.
    #[error(
        "records were lost, so nobody knows all that was done. Look at what happened, then run: \
         kh-hostd recording resume"
    )]
    Lost,
    /// The account wasn't added here.
    #[error("{0} isn't an account that was added here")]
    NoAccount(String),
    /// Keyholder doesn't get the summaries.
    #[error(
        "what was recorded has waited for Keyholder for over an hour. It goes on once Keyholder has it. If Keyholder \
         refuses it, which is in the log of the service, add this machine again: kh-hostd enrol"
    )]
    Unsent,
    /// Keyholder or a vault is on this very machine. What the accounts do is recorded all the same.
    #[error("{0}")]
    Beside(String),
    /// Something couldn't be determined.
    #[error("whether everything is recorded can't be checked: {0}")]
    Unclear(String),
}

impl Stop {
    /// What Keyholder is told. `None` before the first check, which says nothing yet.
    #[must_use]
    pub const fn code(&self) -> Option<Recording> {
        Some(match self {
            Self::Starting | Self::NoAccount(_) => return None,
            Self::NoAudit(_) => Recording::NoAudit,
            Self::Off => Recording::Off,
            Self::NoDaemon => Recording::NoDaemon,
            Self::Locked => Recording::Locked,
            Self::TasksBlind => Recording::TasksBlind,
            Self::Excluded => Recording::Excluded,
            Self::Rules(_) => Recording::Rules,
            Self::Ring(_) => Recording::Ring,
            Self::RingUnknown => Recording::RingUnknown,
            Self::X32 => Recording::X32,
            Self::OldProcess { .. } => Recording::OldProcess,
            Self::Probe(_) => Recording::Probe,
            Self::Disk(_) => Recording::Disk,
            Self::Lost => Recording::Lost,
            Self::Unsent => Recording::Unsent,
            Self::Beside(_) => Recording::BesideKeyholder,
            Self::Unclear(_) => Recording::Unclear,
        })
    }

    /// The word for what ends or doesn't start because of this.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::Beside(_) => "beside_keyholder",
            _ => "recording_stopped",
        }
    }
}

fn unclear(e: impl std::fmt::Display) -> Stop {
    Stop::Unclear(e.to_string())
}

/// Says whether what an account does is recorded right now.
pub trait Ready: std::fmt::Debug + Send + Sync {
    /// Tests it, for this account.
    ///
    /// # Errors
    ///
    /// Why not. Then nothing may start for it.
    fn ready(&self, account: &str) -> Result<(), Stop>;

    /// What the last check found. It costs nothing once there was one, and is no reason to let anything start.
    ///
    /// # Errors
    ///
    /// Why recording didn't work.
    fn last(&self) -> Result<(), Stop>;

    /// Looks everywhere for Keyholder and its vault, for what may also start while nothing is recorded.
    ///
    /// # Errors
    ///
    /// [`Stop::Beside`]: one of them is on this machine, or that can't be told.
    fn apart(&self) -> Result<(), Stop>;

    /// Whether Keyholder's address is one of this machine's own, as the network process sees it now.
    fn address_here(&self, here: bool);

    /// The oldest summary that this Keyholder doesn't have yet.
    ///
    /// # Errors
    ///
    /// It can't be read.
    fn unsent(&self, to: HostId) -> io::Result<Option<Batch>>;

    /// That Keyholder has this one now.
    ///
    /// # Errors
    ///
    /// It can't be removed here. Then it is sent again.
    fn delivered(&self, to: HostId, number: u64) -> io::Result<()>;

    /// When records were lost, in Unix milliseconds, if the owner hasn't looked since.
    ///
    /// # Errors
    ///
    /// It can't be determined.
    fn lost(&self) -> io::Result<Option<u64>>;

    /// The owner has looked at the loss of that time. Returns whether that is the one that waits.
    ///
    /// # Errors
    ///
    /// The note can't be removed.
    fn seen(&self, at: u64) -> io::Result<bool>;

    /// What changed in a lent folder, for the owner alone.
    ///
    /// # Errors
    ///
    /// It can't be read.
    fn changes(&self, loan: FolderLoanId) -> io::Result<Answer>;
}

/// Where the recorder has its things.
#[derive(Debug, Clone)]
pub struct Places {
    /// The records, in a folder that only root can open.
    pub log: PathBuf,
    /// What is only true until the next boot.
    pub boot: PathBuf,
    /// The program for the tests: `kh-hostd` itself, where any account may start it.
    pub probe: PathBuf,
}

impl Places {
    fn lost(&self) -> PathBuf {
        self.log.join("lost.json")
    }
}

/// Known since this boot. The console reads it too.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    /// From when on every new process is recorded, in clock ticks since the boot.
    since: Option<u64>,
    /// Whether something was wrong since the boot. The audit daemon's start then says nothing about it.
    was_blind: bool,
    /// How many records the kernel had lost when that was last dealt with.
    lost: Option<u32>,
    /// When the last check ended, in seconds since the boot.
    looked: u64,
    /// Why recording doesn't work, in words.
    stopped: Option<String>,
}

/// What the thread that reads records tells the others.
#[derive(Debug, Default)]
struct Told {
    /// The numbers that are waited for.
    probes: BTreeSet<String>,
    /// Records are gone.
    lost: bool,
    /// Records can't be written.
    disk: Option<String>,
    /// The thread has ended.
    ended: Option<String>,
    /// The rules or settings have changed.
    changed: bool,
    /// There is something to tell Keyholder.
    tell: bool,
}

#[derive(Debug, Default)]
struct Shared {
    told: Mutex<Told>,
    news: Condvar,
}

impl Shared {
    fn told(&self) -> MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Something is there for Keyholder.
    fn tell(&self) {
        self.told().tell = true;
        self.news.notify_all();
    }
}

/// One account to record.
#[derive(Debug, Clone)]
struct Account {
    name: String,
    uid: u32,
    /// The uids that its containers may use.
    uids: Vec<(u32, u32)>,
    /// The gids that it or its containers may use.
    gids: Vec<(u32, u32)>,
}

impl Account {
    fn has_uid(&self, uid: u32) -> bool {
        uid == self.uid || within(&self.uids, uid)
    }
}

fn within(ranges: &[(u32, u32)], n: u32) -> bool {
    ranges.iter().any(|(from, to)| (*from..=*to).contains(&n))
}

/// The ranges of an account in `/etc/subuid` or `/etc/subgid`: `name:first:count`, by name or number.
pub(crate) fn ranges(text: &str, name: &str, uid: u32) -> Vec<(u32, u32)> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.trim().split(':');
            let who = f.next()?;
            let first: u32 = f.next()?.parse().ok()?;
            let count: u32 = f.next()?.parse().ok()?;
            (who == name || who.parse() == Ok(uid))
                .then(|| first.checked_add(count.checked_sub(1)?))?
                .map(|last| (first, last))
        })
        .collect()
}

pub(crate) fn read_or_empty(path: &str) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        r => r,
    }
}

/// A process, as far as this matters.
struct Process {
    pid: u32,
    uids: Vec<u32>,
    gids: Vec<u32>,
    login: Option<u32>,
    started: u64,
}

/// When a process started, in clock ticks since the boot.
fn started(stat: &str) -> Option<u64> {
    // The name is in brackets, and may hold any character.
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

fn process(pid: u32) -> io::Result<Option<Process>> {
    let read = |name: &str| procs::read(pid, name);
    let (Some(status), Some(stat), Some(login)) =
        (read("status")?, read("stat")?, read("loginuid")?)
    else {
        return Ok(None);
    };
    let numbers = |name: &str| procs::numbers(&status, name);
    let mut gids = numbers("Gid:");
    gids.extend(numbers("Groups:"));
    Ok(Some(Process {
        pid,
        uids: numbers("Uid:"),
        gids,
        login: login.trim().parse().ok(),
        started: started(&stat)
            .ok_or_else(|| io::Error::other(format!("process {pid}: its start can't be told")))?,
    }))
}

fn processes() -> io::Result<Vec<Process>> {
    let mut all = Vec::new();
    for e in fs::read_dir("/proc")? {
        if let Some(pid) = e?.file_name().to_str().and_then(|n| n.parse().ok()) {
            all.extend(process(pid)?);
        }
    }
    Ok(all)
}

fn now_ticks() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    let whole = u64::try_from(t.tv_sec).unwrap_or(0).saturating_mul(TICKS);
    whole + u64::try_from(t.tv_nsec).unwrap_or(0) / (1_000_000_000 / TICKS)
}

/// Whether `io_uring` is off for an account.
fn ring_off(a: &Account, running: &[Process]) -> Result<(), Stop> {
    let read = |name: &str| fs::read_to_string(format!("/proc/sys/kernel/{name}"));
    let off = match read("io_uring_disabled") {
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(Stop::RingUnknown),
        r => r.map_err(unclear)?,
    };
    let on = || Err(Stop::Ring(a.name.clone()));
    match off.trim() {
        "2" => Ok(()),
        "1" => {
            let group = read("io_uring_group").map_err(unclear)?;
            // -1 stands for no group.
            let Ok(group) = group.trim().parse::<u32>() else {
                return Ok(());
            };
            let theirs = account::gids(&a.name).map_err(unclear)?;
            let live = running
                .iter()
                .filter(|p| p.uids.iter().any(|u| a.has_uid(*u)))
                .any(|p| p.gids.contains(&group));
            if live || theirs.contains(&group) || within(&a.gids, group) {
                return on();
            }
            Ok(())
        }
        _ => on(),
    }
}

/// What checking needs, one check at a time.
#[derive(Debug, Default)]
struct Looking {
    control: Option<Control>,
    boot: Option<Boot>,
    x32: Option<bool>,
}

/// What the last check that came to an end found, and when that was.
#[derive(Debug)]
struct Last {
    found: Result<(), Stop>,
    at: Instant,
}

impl Last {
    /// What it still says at this age. A check that hangs must not leave a good answer standing.
    fn after(&self, age: Duration) -> Result<(), Stop> {
        if self.found.is_ok() && age > STALE {
            return Err(unclear("no check has come to an end lately"));
        }
        self.found.clone()
    }
}

/// Keeps the records, and checks that there are any.
#[derive(Debug)]
pub struct Recorder {
    places: Places,
    trust: TrustFile,
    runner: Runner,
    shared: Arc<Shared>,
    looking: Mutex<Looking>,
    state: Mutex<Last>,
    log: Arc<Mutex<Outbox>>,
    files: Arc<Files>,
    beside: Beside,
    /// Keyholder's address is one of this machine's own.
    address: AtomicBool,
    /// The next look for Keyholder has to go everywhere: there was none yet, or the last one found something. Otherwise
    /// what lies on the disk is only looked at before something starts.
    everywhere: AtomicBool,
}

impl Recorder {
    /// Starts reading records. Recording counts as stopped until the first check. The helper's test programs run under
    /// `runner`.
    ///
    /// # Errors
    ///
    /// The folder for the records can't be made.
    pub fn start(
        places: Places,
        trust: TrustFile,
        files: Arc<Files>,
        runner: Runner,
        beside: Beside,
    ) -> io::Result<Arc<Self>> {
        let log = Arc::new(Mutex::new(Outbox::open(&places.log)?));
        let r = Arc::new(Self {
            places,
            trust,
            runner,
            shared: Arc::default(),
            looking: Mutex::default(),
            state: Mutex::new(Last {
                found: Err(Stop::Starting),
                at: Instant::now(),
            }),
            log,
            files,
            beside,
            address: AtomicBool::new(false),
            everywhere: AtomicBool::new(true),
        });
        r.files.belongs(Arc::downgrade(&r));
        r.listen();
        Ok(r)
    }

    fn log(&self) -> MutexGuard<'_, Outbox> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the thread that reads records, if none runs.
    fn listen(&self) {
        self.shared.told().ended = None;
        let (shared, log) = (self.shared.clone(), self.log.clone());
        let end = |shared: &Shared, e: &io::Error| {
            shared.told().ended = Some(e.to_string());
            shared.news.notify_all();
        };
        let l = match Listener::open() {
            Ok(l) => l,
            Err(e) => return end(&shared, &e),
        };
        let theirs = shared.clone();
        let files = self.files.clone();
        let begun = std::thread::Builder::new().spawn(move || {
            let e = hear(l, &theirs, &log, &files);
            end(&theirs, &e);
        });
        if let Err(e) = begun {
            end(&shared, &e);
        }
    }

    /// Checks now and then, and soon after the rules have changed. Never comes back.
    pub fn watch(&self) {
        let mut pruned = Instant::now();
        loop {
            let _ = self.look(None);
            if pruned.elapsed() > Duration::from_secs(3600) {
                pruned = Instant::now();
                if let Err(e) = self.log().prune() {
                    eprintln!("kh-hostd: old records could not be removed: {e}");
                }
            }
            let quiet = |t: &mut Told| !t.changed && !t.lost && t.disk.is_none();
            let t = self.shared.told();
            let (t, _) = self
                .shared
                .news
                .wait_timeout_while(t, LOOK, quiet)
                .unwrap_or_else(PoisonError::into_inner);
            drop(t);
            // Changes come in bursts, such as when auditd starts.
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Waits until there is something to tell Keyholder, at most this long.
    pub fn wait(&self, most: Duration) {
        let t = self.shared.told();
        let (mut t, _) = self
            .shared
            .news
            .wait_timeout_while(t, most, |t| !t.tell)
            .unwrap_or_else(PoisonError::into_inner);
        t.tell = false;
    }

    /// Makes a summary of what was recorded until now, without waiting for its minute to be over.
    ///
    /// # Errors
    ///
    /// It can't be written. What was in it is only in the record then.
    pub fn settle(&self) -> io::Result<()> {
        let r = self.log().close();
        self.shared.tell();
        r
    }

    /// Writes down what a look at a lent folder found.
    fn found(&self, f: &Found) -> io::Result<()> {
        self.log().add(&Line::Found(f))
    }

    /// Writes down that a lent folder couldn't be looked at, or not at all of it, when its loan ended.
    fn unchecked(&self, loan: FolderLoanId) -> io::Result<()> {
        self.found(&Found::unchecked(loan, Path::new("")))?;
        self.settle()
    }

    /// Waits until every record of what was done before this call has been read. Records come in order, so the one of a
    /// program that starts now is behind them all.
    fn caught_up(&self, account: &str) {
        let uid = account::numbers(account).map(|(uid, _)| uid);
        let probed = uid.is_ok_and(|uid| {
            let a = Account {
                name: account.to_owned(),
                uid,
                uids: Vec::new(),
                gids: Vec::new(),
            };
            self.probe(&a).is_ok()
        });
        if !probed {
            // The next check says why. Until then, this is long enough unless much happens.
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// The names that the owner added to those that look like secrets.
    fn names_left_out(&self) -> BTreeSet<String> {
        self.trust
            .with(|t| t.section().leave_out)
            .unwrap_or_default()
    }

    /// Has the rules looked at soon.
    fn rules_changed(&self) {
        self.shared.told().changed = true;
        self.shared.news.notify_all();
    }

    fn last_check(&self) -> MutexGuard<'_, Last> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether recording worked at the last check, if that wasn't too long ago.
    ///
    /// # Errors
    ///
    /// Why not.
    pub fn state(&self) -> Result<(), Stop> {
        let last = self.last_check();
        last.after(last.at.elapsed())
    }

    /// Checks everything, and tests it with one account or with all of them. Every step has a time limit, and so has
    /// the wait for others who check, because the caller may have loans to end.
    fn look(&self, only: Option<&str>) -> Result<(), Stop> {
        let until = Instant::now() + TURN;
        let mut l = loop {
            match self.looking.try_lock() {
                Ok(l) => break l,
                Err(TryLockError::Poisoned(l)) => break l.into_inner(),
                Err(TryLockError::WouldBlock) if Instant::now() > until => {
                    return Err(unclear("other checks take too long"));
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        let found = self.check(&mut l, only);
        // A name that wasn't added says nothing about the recording.
        if !matches!(found, Err(Stop::NoAccount(_))) {
            self.note(&mut l, &found);
        }
        found
    }

    /// Writes down how it stands, for the record and for the console.
    fn note(&self, l: &mut Looking, found: &Result<(), Stop>) {
        let mut last = self.last_check();
        let before = last.after(last.at.elapsed());
        if before != last.found {
            // Nobody could write this down while the check hung.
            let why = format!(
                "no check came to an end for {} seconds",
                last.at.elapsed().as_secs()
            );
            eprintln!("kh-hostd: recording has stopped: {why}");
            let _ = self.log().add(&Line::Off {
                at: now_ms(),
                why: &why,
            });
        }
        if let Err(Stop::Beside(why)) = found
            && before != *found
        {
            eprintln!("kh-hostd: nothing may start here: {why}");
        }
        if before != *found {
            let why = off(found);
            let at = now_ms();
            let line = match &why {
                None => Line::On { at },
                Some(why) => {
                    eprintln!("kh-hostd: recording has stopped: {why}");
                    Line::Off { at, why }
                }
            };
            let mut log = self.log();
            if off(&before) != why
                && let Err(e) = log.add(&line).and_then(|()| log.sync().map(|_| ()))
            {
                eprintln!("kh-hostd: the records can't be written: {e}");
            }
            last.found.clone_from(found);
            self.shared.tell();
        }
        last.at = Instant::now();
        drop(last);
        let boot = l.boot.get_or_insert_default();
        boot.looked = now_ticks() / TICKS;
        boot.stopped = off(found);
        if let Err(e) = save(&self.places.boot, boot) {
            eprintln!("kh-hostd: the state of the recording can't be written: {e}");
        }
    }

    fn accounts(&self) -> Result<Vec<Account>, Stop> {
        // Nothing to record before the machine is added.
        if !self.trust.exists().map_err(unclear)? {
            return Ok(Vec::new());
        }
        let (subuid, subgid) = (
            read_or_empty("/etc/subuid").map_err(unclear)?,
            read_or_empty("/etc/subgid").map_err(unclear)?,
        );
        let (host, all) = self
            .trust
            .with(|t| (t.host(), t.accounts().clone()))
            .map_err(unclear)?;
        let all: Vec<Account> = all
            .into_iter()
            .map(|(name, uid)| Account {
                uids: ranges(&subuid, &name, uid),
                gids: ranges(&subgid, &name, uid),
                name,
                uid,
            })
            .collect();
        self.log()
            .belongs(host, &all)
            .map_err(|e| Stop::Disk(e.to_string()))?;
        Ok(all)
    }

    fn check(&self, l: &mut Looking, only: Option<&str>) -> Result<(), Stop> {
        let accounts = self.accounts()?;
        if let Some(o) = only
            && !accounts.iter().any(|a| a.name == o)
        {
            return Err(Stop::NoAccount(o.to_owned()));
        }
        self.shared.told().changed = false;
        if l.boot.is_none() {
            l.boot = Some(load(&self.places.boot).map_err(unclear)?);
        }
        let boot = l.boot.get_or_insert_default();
        let no_audit = |e: io::Error| Stop::NoAudit(e.to_string());
        let control = match &mut l.control {
            Some(c) => c,
            c => c.insert(Control::open().map_err(no_audit)?),
        };
        let status = control.status().map_err(no_audit)?;
        self.losses(boot, status)?;

        let blind = self.whole(control, status, &accounts, &mut l.x32);
        if let Err(e) = blind {
            // From the next good check on, counted again.
            if matches!(
                e,
                Stop::Off | Stop::TasksBlind | Stop::Ring(_) | Stop::RingUnknown | Stop::X32
            ) {
                boot.since = None;
                boot.was_blind = true;
            }
            return Err(e);
        }
        let was_blind = boot.was_blind;
        let since = *boot.since.get_or_insert_with(|| {
            let now = now_ticks();
            if was_blind {
                return now;
            }
            process(status.daemon)
                .ok()
                .flatten()
                .map(|p| p.started)
                .filter(|s| now.saturating_sub(*s) <= SOON)
                .unwrap_or(now)
        });
        save(&self.places.boot, boot).map_err(unclear)?;
        for p in processes().map_err(unclear)? {
            let whose = accounts
                .iter()
                .find(|a| p.login == Some(a.uid) || p.uids.iter().any(|u| a.has_uid(*u)));
            if let Some(a) = whose
                && p.started < since
            {
                return Err(Stop::OldProcess {
                    account: a.name.clone(),
                    pid: p.pid,
                });
            }
        }

        if self.shared.told().ended.is_some() {
            self.listen();
        }
        if let Some(e) = self.shared.told().ended.clone() {
            return Err(Stop::NoAudit(e));
        }
        for a in &accounts {
            if only.is_none_or(|o| o == a.name) {
                self.probe(a)?;
            }
        }
        if let Some(e) = self.shared.told().disk.clone() {
            return Err(Stop::Disk(e));
        }
        if let Some(e) = self.files.broken() {
            return Err(Stop::Disk(e));
        }
        // Last, so that the rest is put right and recorded even while this waits for the owner.
        self.losses(boot, control.status().map_err(no_audit)?)?;
        if is_lost(&self.places).map_err(unclear)? {
            return Err(Stop::Lost);
        }
        if self.log().waits().is_some_and(|w| w > UNSENT) {
            return Err(Stop::Unsent);
        }
        // Behind all that is about the recording, so that this says nothing about it.
        self.keyholder(if only.is_some() {
            Depth::All
        } else {
            Depth::Running
        })
    }

    /// Whether Keyholder and its vault are elsewhere. Looks at least this far.
    fn keyholder(&self, depth: Depth) -> Result<(), Stop> {
        if self.beside.is_allowed() {
            return Ok(());
        }
        let depth = if self.everywhere.load(Ordering::SeqCst) {
            Depth::All
        } else {
            depth
        };
        // Nothing can start before the machine is added.
        if !self.trust.exists().map_err(unclear)? {
            return Ok(());
        }
        let (accounts, other) = self
            .trust
            .with(|t| (t.accounts().clone(), t.other_vault()))
            .map_err(unclear)?;
        let looked = Ais::of(&accounts).and_then(|ais| self.beside.look(&ais, depth));
        let found = looked.map(|mut signs| {
            signs.retain(|s| s.of == Whose::Keyholder || !other);
            if self.address.load(Ordering::SeqCst) {
                signs.push(beside::address());
            }
            signs
        });
        let why = match found {
            Ok(signs) if signs.is_empty() => None,
            Ok(signs) => Some(beside::line(&signs)),
            Err(e) => Some(format!(
                "whether Keyholder or its vault is on this machine can't be told, so nothing may start here: {e}"
            )),
        };
        if depth == Depth::All || why.is_some() {
            self.everywhere.store(why.is_some(), Ordering::SeqCst);
        }
        why.map_or(Ok(()), |w| Err(Stop::Beside(w)))
    }

    /// Puts the rules in place that are wanted now. What is wrong is noted as at any other check.
    fn check_now(&self) {
        let _ = self.look(None);
    }

    fn look_soon(&self) {
        self.shared.told().changed = true;
        self.shared.news.notify_all();
    }

    /// Notes lost records in a file that only the owner has removed.
    fn losses(&self, boot: &mut Boot, status: Status) -> Result<(), Stop> {
        let known = *boot.lost.get_or_insert(status.lost);
        let here = self.shared.told().lost;
        if here || status.lost > known {
            let how = if here { "helper" } else { "kernel" };
            let note = serde_json::json!({ "at": now_ms(), "how": how });
            records::replace(&self.places.lost(), note.to_string().as_bytes())
                .map_err(|e| Stop::Disk(e.to_string()))?;
            self.shared.told().lost = false;
        }
        boot.lost = Some(status.lost);
        Ok(())
    }

    /// Whether the kernel records every new process of these accounts, and puts the rules right.
    fn whole(
        &self,
        control: &mut Control,
        status: Status,
        accounts: &[Account],
        x32: &mut Option<bool>,
    ) -> Result<(), Stop> {
        if status.enabled == 0 {
            return Err(Stop::Off);
        }
        let bad = |e: io::Error| Stop::Rules(e.to_string());
        let listed = control.rules().map_err(bad)?;
        let mut wanted = self.files.rules(accounts, &listed)?;
        wanted.extend(self.files.reads.rules());
        wanted.extend(accounts.iter().flat_map(|a| rules::wanted(a.uid, &a.uids)));
        if listed.iter().any(rules::Rule::blinds_tasks) {
            return Err(Stop::TasksBlind);
        }
        if listed.iter().any(rules::Rule::drops_records) {
            return Err(Stop::Excluded);
        }
        if !rules::in_force(&wanted, &listed) {
            if status.enabled == 2 {
                return Err(Stop::Locked);
            }
            // Only what is new or not needed, if that is enough. A rule that something was put in front of has to go
            // and come back, so then all of them do.
            let ours = || listed.iter().filter(|r| r.is_ours());
            for r in ours().filter(|r| !wanted.contains(r)) {
                control.delete(r).map_err(bad)?;
            }
            for r in wanted.iter().filter(|r| !listed.contains(r)) {
                control.add(r).map_err(bad)?;
            }
            if !rules::in_force(&wanted, &control.rules().map_err(bad)?) {
                for r in &wanted {
                    control.delete(r).map_err(bad)?;
                    control.add(r).map_err(bad)?;
                }
                if !rules::in_force(&wanted, &control.rules().map_err(bad)?) {
                    return Err(Stop::Rules("they don't stay in front".to_owned()));
                }
            }
            if self.state().is_ok() {
                let _ = self.log().add(&Line::RulesPutBack { at: now_ms() });
            }
        }
        if status.daemon == 0 {
            return Err(Stop::NoDaemon);
        }
        let on = match *x32 {
            Some(on) => on,
            None => *x32.insert(x32::is_on(&self.runner, &self.places.probe).map_err(unclear)?),
        };
        if on {
            return Err(Stop::X32);
        }
        let running = processes().map_err(unclear)?;
        accounts.iter().try_for_each(|a| ring_off(a, &running))
    }

    /// Starts a program as the account, and waits for the record of it. The account can send signals to that program, so
    /// one time limit covers all of it.
    fn probe(&self, a: &Account) -> Result<(), Stop> {
        // The helper may be ending all that runs as this account, and that would end the test too.
        turn(a.uid).test(|| self.probe_once(a))
    }

    fn probe_once(&self, a: &Account) -> Result<(), Stop> {
        let number = crate::program::hex(&random::<16>().map_err(unclear)?);
        let (_, gid) = account::numbers(&a.name).map_err(unclear)?;
        self.shared.told().probes.insert(number.clone());
        let until = Instant::now() + PROBE_TIME;
        let ran = self
            .runner
            .brief((a.uid, gid), &self.places.probe, &[PROBE, &number]);
        let waiting = |t: &mut Told| t.probes.contains(&number) && t.ended.is_none();
        let t = self.shared.told();
        let (mut t, _) = self
            .shared
            .news
            .wait_timeout_while(t, until.saturating_duration_since(Instant::now()), waiting)
            .unwrap_or_else(PoisonError::into_inner);
        let missing = t.probes.remove(&number);
        drop(t);
        let mut ran = ran.map_err(|e| unclear(format!("the test program doesn't start: {e}")))?;
        if !missing {
            // The record is what counts. The account may have stopped the program since, so nobody waits for its end.
            return Ok(());
        }
        let ended = ran.wait(until).map_err(unclear)?;
        if ended.is_some_and(|s| s.code() == Some(127)) {
            return Err(unclear("the test program doesn't start"));
        }
        Err(Stop::Probe(a.name.clone()))
    }
}

impl Ready for Recorder {
    fn ready(&self, account: &str) -> Result<(), Stop> {
        self.look(Some(account))
    }

    fn last(&self) -> Result<(), Stop> {
        match self.state() {
            // The service has only just started. The answer is worth the wait for the first check.
            Err(Stop::Starting) => self.look(None),
            found => found,
        }
    }

    fn apart(&self) -> Result<(), Stop> {
        let found = self.keyholder(Depth::All);
        if found.is_err() {
            // So that what is open closes, and Keyholder hears of it.
            self.look_soon();
        }
        match found {
            Err(e @ Stop::Beside(_)) => Err(e),
            Err(e) => Err(Stop::Beside(e.to_string())),
            Ok(()) => Ok(()),
        }
    }

    fn address_here(&self, here: bool) {
        if self.address.swap(here, Ordering::SeqCst) != here {
            self.look_soon();
        }
    }

    fn unsent(&self, to: HostId) -> io::Result<Option<Batch>> {
        self.log().next(to)
    }

    fn delivered(&self, to: HostId, number: u64) -> io::Result<()> {
        self.log().delivered(to, number)?;
        if self.state() == Err(Stop::Unsent) {
            self.look_soon();
        }
        Ok(())
    }

    fn lost(&self) -> io::Result<Option<u64>> {
        lost_at(&self.places)
    }

    fn seen(&self, at: u64) -> io::Result<bool> {
        // No later loss can be noted meanwhile.
        let _looking = self.looking.lock().unwrap_or_else(PoisonError::into_inner);
        let hit = lost_at(&self.places)? == Some(at);
        if hit {
            resume(&self.places)?;
            self.look_soon();
        }
        Ok(hit)
    }

    fn changes(&self, loan: FolderLoanId) -> io::Result<Answer> {
        self.files.changes(loan)
    }
}

/// Why nothing is recorded. Keyholder on this machine doesn't change that.
fn off(found: &Result<(), Stop>) -> Option<String> {
    match found {
        Ok(()) | Err(Stop::Beside(_)) => None,
        Err(e) => Some(e.to_string()),
    }
}

/// Reads records until that fails, and returns why.
fn hear(mut from: Listener, shared: &Shared, log: &Mutex<Outbox>, files: &Files) -> io::Error {
    let lock = || log.lock().unwrap_or_else(PoisonError::into_inner);
    let kept = |r: io::Result<()>| {
        let mut t = shared.told();
        match r {
            Ok(()) => t.disk = None,
            Err(e) => {
                // What was to be written is gone.
                t.disk = Some(e.to_string());
                t.lost = true;
                shared.news.notify_all();
            }
        }
    };
    let mut events = Assembler::default();
    let mut synced = Instant::now();
    loop {
        let event = match from.next(Duration::from_secs(1)) {
            Ok(Heard::Record(kind, text)) => {
                if kind == CONFIG_CHANGE {
                    shared.told().changed = true;
                    shared.news.notify_all();
                }
                events.take(kind, text)
            }
            Ok(Heard::Lost) => {
                shared.told().lost = true;
                shared.news.notify_all();
                None
            }
            Ok(Heard::Quiet) => None,
            Err(e) => return e,
        };
        if let Some(e) = event
            && !was_probe(&e, shared)
        {
            if e.key.starts_with(KEY_READ) {
                files.reads.heard(&e);
                continue;
            }
            let r = if e.key.starts_with(KEY_FILE) || e.key == KEY_TRY {
                let deeds = files.heard(&e);
                let flood = files.flooded(&e);
                let mut log = lock();
                deeds
                    .iter()
                    .try_for_each(|d| log.file(d))
                    .and_then(|()| flood.map_or(Ok(()), |f| log.add(&Line::Flood(&f))))
            } else {
                lock().add(&Line::Did(&e))
            };
            if r.is_err() {
                kept(r);
            }
        }
        if synced.elapsed() >= Duration::from_secs(1) {
            synced = Instant::now();
            let r = lock().sync();
            if matches!(r, Ok(true)) {
                shared.tell();
            }
            kept(r.map(|_| ()));
        }
    }
}

/// Whether this is the helper's own test. Each number counts once.
fn was_probe(e: &Event, shared: &Shared) -> bool {
    let [_, word, number] = e.args.as_slice() else {
        return false;
    };
    let hit = word == PROBE && shared.told().probes.remove(number);
    if hit {
        shared.news.notify_all();
    }
    hit
}

fn save(path: &Path, b: &Boot) -> io::Result<()> {
    records::replace(path, &serde_json::to_vec(b)?)
}

fn load(path: &Path) -> io::Result<Boot> {
    let mut f = match records::open(path, rustix::fs::OFlags::RDONLY) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Boot::default()),
        f => f?,
    };
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    Ok(serde_json::from_str(&text)?)
}

/// What the service last found, for the console: `None` while recording works.
///
/// # Errors
///
/// It can't be read.
pub fn last_found(places: &Places) -> io::Result<Option<String>> {
    let b = load(&places.boot)?;
    let age = (now_ticks() / TICKS).saturating_sub(b.looked);
    if b.looked == 0 || age > STALE.as_secs() {
        return Ok(Some(
            "the service hasn't checked it lately. Is it running? See: systemctl status kh-hostd"
                .to_owned(),
        ));
    }
    Ok(b.stopped)
}

/// Whether records were lost since the owner last looked.
///
/// # Errors
///
/// It can't be determined.
pub fn is_lost(places: &Places) -> io::Result<bool> {
    places.lost().try_exists()
}

/// When that was, in Unix milliseconds. It names the loss.
fn lost_at(places: &Places) -> io::Result<Option<u64>> {
    #[derive(Deserialize)]
    struct Note {
        at: u64,
    }
    let f = match records::open(&places.lost(), rustix::fs::OFlags::RDONLY) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    let n: Note = serde_json::from_reader(f)?;
    Ok(Some(n.at))
}

/// The owner has looked at a loss at the console.
///
/// # Errors
///
/// The note can't be removed.
pub fn resume(places: &Places) -> io::Result<()> {
    fs::remove_file(places.lost())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_found_by_name_and_number() {
        let t =
            "ai:100000:65536\nother:165536:65536\n1001:300000:1\nai:x:1\nai:5:0\nai:4294967295:2\n";
        assert_eq!(
            ranges(t, "ai", 1001),
            [(100_000, 165_535), (300_000, 300_000)]
        );
        assert!(within(&ranges(t, "ai", 1001), 165_535));
        assert!(!within(&ranges(t, "ai", 1001), 165_536));
        assert!(ranges(t, "nobody", 65534).is_empty());
    }

    #[test]
    fn a_good_answer_does_not_outlive_its_checks() {
        let last = |found| Last {
            found,
            at: Instant::now(),
        };
        let more = STALE + Duration::from_secs(1);
        assert_eq!(last(Ok(())).after(STALE), Ok(()));
        let old = last(Ok(())).after(more).unwrap_err();
        assert_eq!(old.code(), Some(Recording::Unclear));
        assert_eq!(last(Err(Stop::Lost)).after(more), Err(Stop::Lost));
    }

    #[test]
    fn a_processes_start_is_read_past_any_name() {
        let own = fs::read_to_string("/proc/self/stat").unwrap();
        assert!(started(&own).unwrap() <= now_ticks());
        let odd = own.replacen('(', "(a) R 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 7 (", 1);
        assert_eq!(started(&odd), started(&own));
        assert_eq!(started("1 (x) R 1"), None);
    }
}
