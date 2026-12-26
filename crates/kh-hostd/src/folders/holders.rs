//! Ending the programs that can still get at a folder, as [`super::reach`] finds them.
//!
//! While the helper looks, the account's programs must not pass handles around. A stop signal would do that, but a
//! shell takes it for Ctrl+Z and puts its program in the background. So the helper freezes the cgroups that the
//! programs are in. That pauses everything in them for some milliseconds, and nobody can tell. It does so only if the
//! account is alone there, or in a login session, where the owner's own terminal may be: never for a service.
//!
//! Nothing stays frozen for long. A thread of its own lets everything go on when the time is up, also while the look
//! itself hangs on a disk. If the helper dies, the next one, or `kh-hostd folder close`, reads what was frozen.
//!
//! The account decides how many programs it has and what they hold, so it could make the look last. Whoever takes too
//! long to look at is ended, and when all the rounds together take too long, every program of the account is. The same
//! goes when some couldn't be frozen, or when one was gone before it could be looked at: it may have left a copy of
//! itself behind that is on no list. One account's look never waits for another's.

use super::reach::{Files, Look};
use super::sweep::sweep;
use crate::procs;
use crate::records::replace;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags, RawDir};
use rustix::process::{
    Pid, PidfdFlags, Signal, Uid, getpriority_user, pidfd_open, pidfd_send_signal,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// After how many rounds it gives up on seeing every program stand still.
const LOOSE_ROUNDS: u32 = 5;
/// How long to wait for a cgroup to freeze. A program that waits for a disk takes longer.
const FREEZE_TIME: Duration = Duration::from_millis(500);
/// How long things may be frozen in all while one folder's files are looked for. After that it goes on without.
const FROZEN_AT_MOST: Duration = Duration::from_secs(2);
/// How long all rounds together may take, for [`Freezer::look_at_most`].
pub const LOOK_AT_MOST: Duration = Duration::from_secs(5);
/// How long the programs that were ended may take to be gone.
const GONE_TIME: Duration = Duration::from_secs(5);
/// How long to look for programs that show only by their traces, before they are ended without being counted.
const SEEN_TIME: Duration = Duration::from_millis(500);
/// How many processes that started during a look are looked at too.
const NEW_AT_MOST: u32 = 64;
/// How many rounds there are at most.
const MAX_ROUNDS: u32 = 50;

/// The uids that are the account's: its own, and those it may use in containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uids(Vec<(u32, u32)>);

impl Uids {
    /// Reads the account's ranges from `/etc/subuid`.
    ///
    /// # Errors
    ///
    /// The file is there but can't be read.
    pub fn of(account: &str, uid: u32) -> io::Result<Self> {
        match fs::read_to_string("/etc/subuid") {
            Ok(t) => Ok(Self::parse(account, uid, &t)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self(vec![(uid, 1)])),
            Err(e) => Err(e),
        }
    }

    fn parse(account: &str, uid: u32, text: &str) -> Self {
        let mut all = vec![(uid, 1)];
        for l in text.lines() {
            let f: Vec<&str> = l.trim().split(':').collect();
            if let [who, first, count] = f[..]
                && (who == account || who.parse() == Ok(uid))
                && let (Ok(first), Ok(count)) = (first.parse::<u32>(), count.parse::<u32>())
                && first > 0
            {
                all.push((first, count));
            }
        }
        Self(all)
    }

    /// Whether this one is the account's.
    #[must_use]
    pub fn has(&self, uid: u32) -> bool {
        self.0
            .iter()
            .any(|(first, count)| uid.checked_sub(*first).is_some_and(|d| d < *count))
    }
}

/// Freezes cgroups, and never leaves one frozen: what is frozen is on the disk first, for the next helper.
#[derive(Debug, Clone)]
pub struct Freezer {
    /// Where cgroup v2 is mounted.
    pub cgroups: PathBuf,
    /// The list of what is frozen now. Only root can write there.
    pub list: PathBuf,
    /// How long the look for programs may take in all. After that every program of the account is ended.
    pub look_at_most: Duration,
}

/// What is frozen now. Everything goes on when this is dropped, or when its time is up.
#[derive(Debug)]
pub struct Frozen<'a> {
    freezer: &'a Freezer,
    now: Arc<Mutex<Groups>>,
    /// Dropping it ends the thread that watches the time.
    clock: Option<(Sender<()>, JoinHandle<()>)>,
}

/// What this process has frozen now, by the list that it is in. Looks at several accounts go on at the same time, and
/// they share the list, but never a cgroup: one of them would let it go on while the other still looks.
static TAKEN: Mutex<BTreeMap<PathBuf, BTreeSet<PathBuf>>> = Mutex::new(BTreeMap::new());

#[derive(Debug, Default)]
struct Groups {
    frozen: BTreeSet<PathBuf>,
    /// Its time was up, so nothing more is frozen.
    over: bool,
}

impl Groups {
    fn melt(&self) {
        for g in &self.frozen {
            // One that is gone needs nothing.
            let _ = set_frozen(g, false);
        }
    }
}

fn locked<T>(now: &Mutex<T>) -> MutexGuard<'_, T> {
    now.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for Frozen<'_> {
    fn drop(&mut self) {
        if let Some((stop, clock)) = self.clock.take() {
            drop(stop);
            let _ = clock.join();
        }
        let now = locked(&self.now);
        // Before the list, which may be on a disk that hangs.
        now.melt();
        self.freezer.give_back(&now.frozen);
    }
}

fn set_frozen(group: &Path, yes: bool) -> io::Result<()> {
    fs::write(group.join("cgroup.freeze"), if yes { "1" } else { "0" })
}

impl Freezer {
    /// Puts these on the list, before they are frozen. Returns those that nobody else in this process has frozen.
    fn take(&self, new: BTreeSet<PathBuf>) -> io::Result<BTreeSet<PathBuf>> {
        let mut taken = locked(&TAKEN);
        let own = taken.entry(self.list.clone()).or_default();
        let new: BTreeSet<PathBuf> = new.difference(own).cloned().collect();
        if !new.is_empty() {
            let all: Vec<&str> = own.union(&new).filter_map(|g| g.to_str()).collect();
            replace(&self.list, all.join("\n").as_bytes())?;
            own.extend(new.iter().cloned());
        }
        Ok(new)
    }

    /// Takes these off the list, after they go on.
    fn give_back(&self, old: &BTreeSet<PathBuf>) {
        if old.is_empty() {
            return;
        }
        let mut taken = locked(&TAKEN);
        let Some(own) = taken.get_mut(&self.list) else {
            return;
        };
        own.retain(|g| !old.contains(g));
        // A list that stays behind is read by the next helper, and letting something go on twice does no harm.
        if own.is_empty() {
            taken.remove(&self.list);
            let _ = fs::remove_file(&self.list);
        } else {
            let all: Vec<&str> = own.iter().filter_map(|g| g.to_str()).collect();
            let _ = replace(&self.list, all.join("\n").as_bytes());
        }
    }

    /// The cgroup of a process, if it may be frozen: not the top one, not one that this process is in, and none with
    /// anyone else's program in it unless it is a login session. `known` are the answers for those looked at before.
    fn group(
        &self,
        pid: &str,
        uids: &Uids,
        known: &mut BTreeMap<PathBuf, bool>,
    ) -> Option<PathBuf> {
        let of = |pid: &str| {
            let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
            let path = text.lines().find_map(|l| l.strip_prefix("0::/"))?;
            Some(PathBuf::from(path))
        };
        let (group, own) = (of(pid)?, of("self")?);
        let plain = group
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        let at = self.cgroups.join(&group);
        let may = *known.entry(at.clone()).or_insert_with(|| {
            plain && !own.starts_with(&group) && (is_session(&group) || only(&at, uids))
        });
        may.then_some(at)
    }

    /// Whether some of the account's programs can't be frozen where they are, so that closing a folder ends all of them.
    ///
    /// # Errors
    ///
    /// The processes can't be listed.
    pub fn ends_all(&self, uids: &Uids) -> io::Result<bool> {
        let mut known = BTreeMap::new();
        Ok(processes(uids, None)?.0.iter().any(|(pid, held)| {
            self.group(&pid.to_string(), uids, &mut known).is_none() && !is_gone(held)
        }))
    }

    /// Gets ready to freeze things for this long at most.
    #[must_use]
    pub fn start(&self, at_most: Duration) -> Frozen<'_> {
        let now = Arc::new(Mutex::new(Groups::default()));
        let (stop, stopped) = channel::<()>();
        let theirs = Arc::clone(&now);
        let clock = thread::Builder::new().spawn(move || {
            if stopped.recv_timeout(at_most) == Err(RecvTimeoutError::Timeout) {
                let mut now = locked(&theirs);
                now.over = true;
                now.melt();
            }
        });
        // Without a clock nothing is frozen.
        locked(&now).over |= at_most.is_zero() || clock.is_err();
        Frozen {
            freezer: self,
            now,
            clock: clock.ok().map(|c| (stop, c)),
        }
    }

    /// Lets everything go on that this or an earlier helper froze.
    ///
    /// # Errors
    ///
    /// The list can't be read or removed.
    pub fn thaw(&self) -> io::Result<()> {
        let text = match fs::read_to_string(&self.list) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            t => t?,
        };
        for g in text.lines() {
            // One that is gone needs nothing.
            let _ = set_frozen(Path::new(g), false);
        }
        fs::remove_file(&self.list)
    }
}

impl Frozen<'_> {
    /// Whether the time was up, so that everything goes on already.
    #[must_use]
    pub fn is_over(&self) -> bool {
        locked(&self.now).over
    }

    /// Freezes the cgroups of these processes. Returns whether that is all of them.
    fn freeze(&self, pids: &BTreeMap<i32, OwnedFd>, uids: &Uids) -> io::Result<bool> {
        let mut all = true;
        let mine = {
            let now = locked(&self.now);
            if now.over {
                return Ok(false);
            }
            now.frozen.clone()
        };
        let mut known = BTreeMap::new();
        let mut new = BTreeSet::new();
        for pid in pids.keys() {
            match self.freezer.group(&pid.to_string(), uids, &mut known) {
                Some(g) if mine.contains(&g) => {}
                // Someone else froze it, and may let it go on at any time.
                Some(g) if is_frozen(&g) => all = false,
                Some(g) => {
                    new.insert(g);
                }
                None => all = false,
            }
        }
        let wanted = new.len();
        // The clock isn't held up by a disk that hangs here.
        let new = self.freezer.take(new)?;
        all &= new.len() == wanted;
        if new.is_empty() {
            return Ok(all);
        }
        {
            let mut now = locked(&self.now);
            // From here on they are given back with this.
            now.frozen.extend(new.iter().cloned());
            if now.over {
                return Ok(false);
            }
            for g in &new {
                all &= set_frozen(g, true).is_ok();
            }
        }
        let until = Instant::now() + FREEZE_TIME;
        while !new.iter().all(|g| is_frozen(g)) {
            if Instant::now() > until || self.is_over() {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(all)
    }

    /// Freezes all of the account's processes that it can. Returns them, and whether all of them stand still.
    ///
    /// # Errors
    ///
    /// The processes can't be listed, or what is frozen can't be written down first.
    pub fn all_of(&self, uids: &Uids) -> io::Result<(BTreeMap<i32, OwnedFd>, bool)> {
        let mut all = processes(uids, None)?.0;
        for _ in 0..MAX_ROUNDS {
            let still = self.freeze(&all, uids)?;
            let (now, sure) = processes(uids, None)?;
            // Until no process is new, some may still start others.
            let same = sure && now.keys().eq(all.keys());
            all = now;
            if same || self.is_over() {
                return Ok((all, still && same));
            }
        }
        Ok((all, false))
    }
}

/// Whether this is what a person's login or terminal runs in, and not a service.
fn is_session(group: &Path) -> bool {
    let name = group.file_name().and_then(|n| n.to_str()).unwrap_or("");
    group.starts_with("user.slice") && name.ends_with(".scope") && name != "init.scope"
}

/// Whether every program in a cgroup, and in those inside it, is the account's. What can't be read counts as no.
#[must_use]
pub fn only(group: &Path, uids: &Uids) -> bool {
    let theirs = |l: &str| {
        // One that ended meanwhile is nobody's.
        l.parse()
            .is_ok_and(|pid| uids_of(pid).is_none_or(|of| of.iter().any(|u| uids.has(*u))))
    };
    fs::read_to_string(group.join("cgroup.procs")).is_ok_and(|t| t.lines().all(theirs))
        && fs::read_dir(group).is_ok_and(|list| {
            list.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .all(|e| only(&e.path(), uids))
        })
}

fn is_frozen(group: &Path) -> bool {
    fs::read_to_string(group.join("cgroup.events")).is_ok_and(|t| t.contains("frozen 1"))
}

/// The uids a process has.
pub(super) fn uids_of(pid: i32) -> Option<Vec<u32>> {
    let status = procs::read(u32::try_from(pid).ok()?, "status").ok()??;
    let uids = procs::numbers(&status, "Uid:");
    (!uids.is_empty()).then_some(uids)
}

/// This process, if it runs as the account. `Err` if it can't be said, mostly because it has just ended. One that had
/// ended before, and only waits for its parent to ask, is nobody's.
fn process(pid: Pid, uids: &Uids) -> Result<Option<OwnedFd>, ()> {
    // Held first, so that the number can't pass to another process after it was looked at.
    let held = pidfd_open(pid, PidfdFlags::empty()).map_err(|_| ())?;
    if is_gone(&held) {
        return Ok(None);
    }
    let theirs = uids_of(pid.as_raw_pid()).ok_or(())?;
    Ok(theirs.iter().any(|u| uids.has(*u)).then_some(held))
}

/// Whether any process has this as its real uid. The kernel keeps its own list in the order in which they started, so
/// this misses nobody, but it can't say who.
fn is_there(uid: u32) -> bool {
    getpriority_user(Uid::from_raw(uid)).is_ok()
}

/// The number that the newest process got.
fn newest() -> io::Result<i32> {
    let text = fs::read_to_string("/proc/loadavg")?;
    let last = text.split_whitespace().last().and_then(|n| n.parse().ok());
    last.ok_or_else(|| ErrorKind::InvalidData.into())
}

/// Every process that runs as the account, by number, and whether that is certain.
///
/// The list goes up by number, and a new process gets a higher one than all before it. So the list never misses a
/// program that keeps starting a copy of itself and ending. It has one of the copies on it, which may be gone when it
/// is looked at, and then this isn't certain. Only when the numbers start again from the bottom can a copy slip behind.
/// It can't do that twice in a row, so this looks twice.
///
/// It stops at `until`, and then this isn't certain either.
fn processes(uids: &Uids, until: Option<Instant>) -> io::Result<(BTreeMap<i32, OwnedFd>, bool)> {
    let (mut all, once) = listed(uids, until)?;
    let (more, twice) = listed(uids, until)?;
    all.extend(more);
    Ok((all, once && twice))
}

/// One look. The list could run after a program that starts copies for long, so it doesn't follow for more than
/// [`NEW_AT_MOST`].
fn listed(uids: &Uids, until: Option<Instant>) -> io::Result<(BTreeMap<i32, OwnedFd>, bool)> {
    let mut all = BTreeMap::new();
    let before = newest()?;
    let mut sure = true;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let proc = rustix::fs::open("/proc", flags, Mode::empty())?;
    // Room for a few names only, so that they are looked at right after they are listed.
    let mut few = [MaybeUninit::<u8>::uninit(); 160];
    let mut list = RawDir::new(&proc, &mut few);
    let mut new = 0;
    while let Some(e) = list.next() {
        let name = e?.file_name().to_str().ok().and_then(|n| n.parse().ok());
        let Some(pid) = name.and_then(Pid::from_raw) else {
            continue;
        };
        if pid.as_raw_pid() > before {
            new += 1;
        }
        if new > NEW_AT_MOST || until.is_some_and(|u| Instant::now() > u) {
            sure = false;
            break;
        }
        match process(pid, uids) {
            Ok(Some(held)) => {
                all.insert(pid.as_raw_pid(), held);
            }
            Ok(None) => {}
            Err(()) => sure = false,
        }
    }
    Ok((all, sure && newest()? >= before))
}

/// Ends every process of the account that can still get at the folder `top` with these files in it. Returns how many.
/// If that takes too long, or not every one of the account's processes could be held still, it ends them all.
///
/// # Errors
///
/// The processes can't be looked at, or they don't end.
pub fn end_holders(
    uids: &Uids,
    top: &OwnedFd,
    files: &Files,
    freezer: &Freezer,
) -> io::Result<u32> {
    let account = uids.0.first().map_or(0, |u| u.0);
    // One at a time for one account, whose programs would be frozen for the other look too.
    let turn = {
        static TURNS: Mutex<BTreeMap<u32, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());
        Arc::clone(locked(&TURNS).entry(account).or_default())
    };
    let _turn = locked(&turn);
    let ended = &Mutex::new(BTreeSet::new());
    let done = thread::scope(|s| {
        let (tell, told) = channel();
        // On a thread of its own, because a file system that a program of the account serves can hold it up for good.
        // It goes on when that program ends.
        let look = thread::Builder::new().spawn_scoped(s, move || {
            let _ = tell.send(end_found(uids, top, files, freezer, ended));
        });
        if look.is_ok()
            && let Ok(r) = told.recv_timeout(freezer.look_at_most)
            && !matches!(r, Ok(false))
        {
            return r;
        }
        eprintln!(
            "kh-hostd: not every program of uid {account} could be held still while kh-hostd looked who was still in a \
             folder, so all of them were ended"
        );
        end_all(uids, ended, None).map(|()| true)
    });
    done?;
    let n = locked(ended).len();
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Looks until nobody is found while all of them stand still. Returns whether it got that far.
fn end_found(
    uids: &Uids,
    top: &OwnedFd,
    files: &Files,
    freezer: &Freezer,
    ended: &Mutex<BTreeSet<i32>>,
) -> io::Result<bool> {
    let until = Instant::now() + freezer.look_at_most;
    let mut loose = 0;
    let mut time = FROZEN_AT_MOST;
    for _ in 0..MAX_ROUNDS {
        let began = Instant::now();
        let frozen = freezer.start(time);
        let (all, mut still) = frozen.all_of(uids)?;
        let mut look = Look::new(top, files)?;
        let mut found = false;
        for (pid, held) in &all {
            if Instant::now() > until {
                return Ok(false);
            }
            // The account may be able to make the look at a process fail, so that counts as inside too.
            if look.reaches(*pid).unwrap_or(true) {
                // An error means that it has ended already, which is as good.
                let _ = pidfd_send_signal(held, Signal::KILL);
                locked(ended).insert(*pid);
                found = true;
            }
        }
        still &= !frozen.is_over();
        drop(frozen);
        time = time.saturating_sub(began.elapsed());
        if still && !found {
            return Ok(true);
        }
        // Without that, all of them are ended anyway, so there is no use in going on for long.
        loose += u32::from(!still);
        if loose == LOOSE_ROUNDS {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(false)
}

/// Ends every program of the account but those in the cgroup `spare`, where the helper's own tests run, and waits until
/// they are gone. Returns how many there were.
///
/// # Errors
///
/// The processes can't be looked at, or they don't end.
pub fn end_account(uids: &Uids, spare: &Path) -> io::Result<u32> {
    let ended = Mutex::new(BTreeSet::new());
    end_all(uids, &ended, Some(spare))?;
    let n = locked(&ended).len();
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Whether a process is in this cgroup or one right inside it. Only root can put one there.
fn is_in(pid: i32, group: &Path) -> bool {
    let has = |dir: &Path| {
        fs::read_to_string(dir.join("cgroup.procs"))
            .is_ok_and(|t| t.lines().any(|l| l.parse() == Ok(pid)))
    };
    let inside = fs::read_dir(group).into_iter().flatten().flatten();
    has(group) || inside.into_iter().any(|e| has(&e.path()))
}

/// Ends all of the account's processes, and waits until they are gone. Those in `spare` are only left alone while the
/// helper runs a test there: see [`super::sweep::Turn`].
///
/// An account can leave so many ended programs behind that one look at the list takes seconds. So the count is cut short,
/// and the end never waits for it.
fn end_all(uids: &Uids, ended: &Mutex<BTreeSet<i32>>, spare: Option<&Path>) -> io::Result<()> {
    let account = uids.0.first().map_or(0, |u| u.0);
    let seen = Instant::now() + SEEN_TIME;
    let mut gone = seen + GONE_TIME;
    let mut swept = false;
    loop {
        // All of them first: some end by themselves once another is gone, and would be missing from the count.
        let (mut left, sure) = processes(uids, (!swept).then_some(seen))?;
        let found = left.len();
        left.retain(|pid, _| !spare.is_some_and(|s| is_in(*pid, s)));
        if left.is_empty() && swept {
            return Ok(());
        }
        for held in left.values() {
            let _ = pidfd_send_signal(held, Signal::KILL);
        }
        // Someone may be there who hasn't been seen yet, so look again: the owner is told how many there were.
        if found == 0 && !sure && is_there(account) {
            if Instant::now() < seen {
                continue;
            }
            // Never seen, but it is there. It counts as one, under a number that no process has.
            locked(ended).insert(0);
        }
        locked(ended).extend(left.into_keys());
        // It fails when no thread can be started, as when there are too many processes. What was just ended may make room.
        let r = sweep(account);
        if r.is_ok() && !swept {
            swept = true;
            gone = Instant::now() + GONE_TIME;
        }
        if Instant::now() > gone {
            return Err(r.err().unwrap_or_else(|| {
                io::Error::new(ErrorKind::TimedOut, "programs of the account don't end")
            }));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Whether a process has ended with all its threads. Its number stays until its parent asks for it.
fn is_gone(held: &OwnedFd) -> bool {
    let mut of = [PollFd::new(held, PollFlags::IN)];
    poll(&mut of, Some(&Timespec::default())).is_ok_and(|n| n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_login_sessions_may_hold_others() {
        for (group, yes) in [
            ("user.slice/user-1000.slice/session-3.scope", true),
            (
                "user.slice/user-1000.slice/user@1000.service/app.slice/vte-1.scope",
                true,
            ),
            (
                "user.slice/user-1000.slice/user@1000.service/init.scope",
                false,
            ),
            (
                "user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
                false,
            ),
            ("user.slice", false),
            ("system.slice/nginx.service", false),
            ("system.slice/run-1.scope", false),
            ("init.scope", false),
        ] {
            assert_eq!(is_session(Path::new(group)), yes, "{group}");
        }
    }

    #[test]
    fn the_ranges_are_the_accounts_own() {
        let u = Uids::parse(
            "agent",
            1001,
            "sam:100000:65536\nagent:200000:10\n1001:300000:1\nagent:x:1\nagent:0:5\n",
        );
        for (uid, mine) in [
            (1001, true),
            (1000, false),
            (100_000, false),
            (199_999, false),
            (200_000, true),
            (200_009, true),
            (200_010, false),
            (300_000, true),
            (0, false),
        ] {
            assert_eq!(u.has(uid), mine, "{uid}");
        }
    }
}
