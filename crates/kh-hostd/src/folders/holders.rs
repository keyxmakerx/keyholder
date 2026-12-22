//! Ending the programs that still have a file of a folder open. An open file keeps working whatever its rights say.
//!
//! While the helper looks, the account's programs must not pass handles around. A stop signal would do that, but a
//! shell takes it for Ctrl+Z and puts its program in the background. So the helper freezes the cgroups that the
//! programs are in. That pauses everything in them for some milliseconds, and nobody can tell. It does so only if the
//! account is alone there, or in a login session, where the owner's own terminal may be: never for a service.

use super::walk::Seen;
use crate::records::replace;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// How many rounds in a row must find nothing, if some programs couldn't be frozen.
const CLEAN_ROUNDS: u32 = 5;
/// How long to wait for a cgroup to freeze. A program that waits for a disk takes longer.
const FREEZE_TIME: Duration = Duration::from_millis(500);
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

/// The files of one folder.
#[derive(Debug, Clone, Default)]
pub struct Files {
    /// The file system.
    pub dev: u64,
    /// Their numbers. Folders aren't among them: a handle of a folder gives nothing once its rights are gone.
    pub inodes: HashSet<u64>,
}

/// Freezes cgroups, and never leaves one frozen: what is frozen is on the disk first, for the next helper.
#[derive(Debug, Clone)]
pub struct Freezer {
    /// Where cgroup v2 is mounted.
    pub cgroups: PathBuf,
    /// The list of what is frozen now. Only root can write there.
    pub list: PathBuf,
}

#[derive(Debug)]
struct Frozen<'a> {
    freezer: &'a Freezer,
    groups: BTreeSet<PathBuf>,
}

impl Drop for Frozen<'_> {
    fn drop(&mut self) {
        // A list that stays behind is read by the next helper.
        let _ = self.freezer.thaw();
    }
}

fn set_frozen(group: &Path, yes: bool) -> io::Result<()> {
    fs::write(group.join("cgroup.freeze"), if yes { "1" } else { "0" })
}

impl Freezer {
    /// The cgroup of a process, if it may be frozen: not the top one, not one that this process is in, and none with
    /// anyone else's program in it unless it is a login session.
    fn group(&self, pid: &str, uids: &Uids) -> Option<PathBuf> {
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
        (plain && !own.starts_with(&group) && (is_session(&group) || only(&at, uids))).then_some(at)
    }

    /// Freezes the cgroups of these processes. Returns whether that is all of them.
    fn freeze(
        &self,
        frozen: &mut Frozen<'_>,
        pids: &BTreeMap<i32, OwnedFd>,
        uids: &Uids,
    ) -> io::Result<bool> {
        let mut all = true;
        let mut new = BTreeSet::new();
        for pid in pids.keys() {
            match self.group(&pid.to_string(), uids) {
                Some(g) if frozen.groups.contains(&g) => {}
                // Someone else froze it, and will want it to stay so.
                Some(g) if is_frozen(&g) => {}
                Some(g) => {
                    new.insert(g);
                }
                None => all = false,
            }
        }
        if new.is_empty() {
            return Ok(all);
        }
        frozen.groups.extend(new.iter().cloned());
        let lines: Vec<&str> = frozen.groups.iter().filter_map(|g| g.to_str()).collect();
        replace(&self.list, lines.join("\n").as_bytes())?;
        for g in &new {
            all &= set_frozen(g, true).is_ok();
        }
        let until = Instant::now() + FREEZE_TIME;
        while !new.iter().all(|g| is_frozen(g)) {
            if Instant::now() > until {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(all)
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
fn uids_of(pid: i32) -> Option<Vec<u32>> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().map(|n| n.parse().ok()).collect()
}

/// Every process that runs as the account, by number.
fn processes(uids: &Uids) -> io::Result<BTreeMap<i32, OwnedFd>> {
    let mut all = BTreeMap::new();
    for e in fs::read_dir("/proc")? {
        let Some(pid) = e?
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
            .and_then(Pid::from_raw)
        else {
            continue;
        };
        // Held first, so that the number can't pass to another process after it was looked at.
        let Ok(held) = pidfd_open(pid, PidfdFlags::empty()) else {
            continue;
        };
        let pid = pid.as_raw_pid();
        if uids_of(pid).is_some_and(|of| of.iter().any(|u| uids.has(*u))) {
            all.insert(pid, held);
        }
    }
    Ok(all)
}

/// Whether anything in one of a process's lists of handles is a file of the folder.
fn any_of(dir: &Path, files: &Files) -> io::Result<bool> {
    let list = match fs::read_dir(dir) {
        // The process or thread ended.
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
            return Ok(false);
        }
        l => l?,
    };
    for e in list.flatten() {
        // Follows the handle to the file itself, whatever its name is now.
        let at = rustix::fs::openat(
            rustix::fs::CWD,
            e.path(),
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        );
        if let Ok(seen) = at.map_err(io::Error::from).and_then(Seen::of)
            && seen.dev == files.dev
            && files.inodes.contains(&seen.inode)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a socket of this thread has a handle under way that nobody took out yet.
fn has_handle_under_way(task: &Path) -> bool {
    let Ok(list) = fs::read_dir(task.join("fdinfo")) else {
        return false;
    };
    list.flatten()
        .filter_map(|e| fs::read_to_string(e.path()).ok())
        .any(|t| {
            t.lines()
                .filter_map(|l| l.strip_prefix("scm_fds:"))
                .any(|n| n.trim() != "0")
        })
}

/// Whether a process holds a file of the folder: open in any of its threads, in its memory, or on its way through a
/// socket.
fn holds(pid: i32, files: &Files) -> io::Result<bool> {
    let base = Path::new("/proc").join(pid.to_string());
    if any_of(&base.join("map_files"), files)? {
        return Ok(true);
    }
    let Ok(tasks) = fs::read_dir(base.join("task")) else {
        return Ok(false);
    };
    for t in tasks.flatten() {
        if has_handle_under_way(&t.path()) || any_of(&t.path().join("fd"), files)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Ends every process of the account that holds a file of the folder. Returns how many.
///
/// # Errors
///
/// The processes can't be looked at, or new ones that hold a file kept coming.
pub fn end_holders(uids: &Uids, files: &Files, freezer: &Freezer) -> io::Result<u32> {
    let mut ended = 0;
    let mut clean = 0;
    for _ in 0..MAX_ROUNDS {
        let mut frozen = Frozen {
            freezer,
            groups: BTreeSet::new(),
        };
        // Until no process is new, all of them stand still.
        let mut all = processes(uids)?;
        let mut still = false;
        for _ in 0..MAX_ROUNDS {
            still = freezer.freeze(&mut frozen, &all, uids)?;
            let now = processes(uids)?;
            let same = now.keys().eq(all.keys());
            all = now;
            if same {
                break;
            }
            still = false;
        }
        let mut found = 0;
        for (pid, held) in &all {
            if holds(*pid, files)? {
                // An error means that it has ended already, which is as good.
                let _ = pidfd_send_signal(held, Signal::KILL);
                found += 1;
            }
        }
        drop(frozen);
        ended += found;
        clean = if found == 0 { clean + 1 } else { 0 };
        if clean == CLEAN_ROUNDS || (clean == 1 && still) {
            return Ok(ended);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err(io::Error::new(
        ErrorKind::TimedOut,
        "programs that hold a file of the folder keep coming",
    ))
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
