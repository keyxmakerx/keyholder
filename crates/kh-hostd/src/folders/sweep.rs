//! Ending every program of an account at one stroke.
//!
//! Whoever lists the programs and then ends them one by one is late for one that keeps starting a copy of itself and
//! ending: it never has the number that was listed. `kill(-1)` is not late. The kernel goes through all processes
//! while none can start another, and one that has the signal can't start any more.
//!
//! It reaches everything that the caller may send signals to, so the caller must be nobody but the account. A thread
//! of the helper becomes that for this one call, and ends. Only its effective uid is the account's. The other two are
//! ones that nothing on the machine has, so the account can't end or trace the thread before it is done. The account
//! also owns the user namespaces that it made, so this reaches what runs in its containers under another uid.

use rustix::process::{Pid, Signal, geteuid, kill_process_group};
use rustix::thread::{capabilities, set_thread_res_uid};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

/// Far from the ranges that anything gives out: systemd's end below 2^31.
const UNUSED: u32 = 4_000_000_000;
/// How many uids to try from there down.
const TRIES: u32 = 1000;
/// How long to wait for a test of the helper's own. An account can hold it up, and must not hold up its own end.
const WAIT: Duration = Duration::from_secs(1);

/// Keeps the helper's own tests under an account apart from its ends, which would end those too.
#[derive(Debug, Default)]
pub struct Turn {
    test: Mutex<()>,
    ends: AtomicU64,
}

/// The one for this uid.
#[must_use]
pub fn turn(uid: u32) -> Arc<Turn> {
    static ALL: Mutex<BTreeMap<u32, Arc<Turn>>> = Mutex::new(BTreeMap::new());
    let mut all = ALL.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(all.entry(uid).or_default())
}

impl Turn {
    /// Runs a test under the account. One that failed while an end was going on says nothing, and is run again.
    ///
    /// # Errors
    ///
    /// The test's own.
    pub fn test<T, E>(&self, mut run: impl FnMut() -> Result<T, E>) -> Result<T, E> {
        let _turn = self.test.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 0..2 {
            let before = self.ends.load(Ordering::SeqCst);
            let r = run();
            if r.is_ok() || self.ends.load(Ordering::SeqCst) == before {
                return r;
            }
        }
        run()
    }

    fn wait(&self) -> Option<MutexGuard<'_, ()>> {
        let until = Instant::now() + WAIT;
        loop {
            match self.test.try_lock() {
                Ok(g) => return Some(g),
                Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
                Err(TryLockError::WouldBlock) if Instant::now() > until => return None,
                Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(2)),
            }
        }
    }
}

/// Sends the kill signal to every process of this uid, and to those in the user namespaces it made.
///
/// # Errors
///
/// It couldn't become the account. Then nothing was sent.
pub fn sweep(uid: u32) -> io::Result<()> {
    if uid == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "root's programs are never ended",
        ));
    }
    let other = unused()?;
    let turn = turn(uid);
    let _turn = turn.wait();
    let done = thread::Builder::new()
        .spawn(move || strike(uid, other))?
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("the thread that ends programs failed")));
    turn.ends.fetch_add(1, Ordering::SeqCst);
    done
}

/// Has to be the last thing that a thread does: there is no way back to root.
fn strike(uid: u32, other: u32) -> io::Result<()> {
    let id = rustix::process::Uid::from_raw;
    // Only this thread. The rest of the helper stays root.
    set_thread_res_uid(id(other), id(uid), id(other))?;
    // With any power of root's left, the next call would end the whole machine.
    let has = capabilities(None)?;
    if geteuid().as_raw() != uid || !has.effective.is_empty() || !has.permitted.is_empty() {
        return Err(io::Error::other("the thread kept some of root's powers"));
    }
    match kill_process_group(Pid::INIT, Signal::KILL) {
        // There may be nobody, or nobody that it may end.
        Ok(()) | Err(rustix::io::Errno::SRCH | rustix::io::Errno::PERM) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// A uid that no process has, and no account.
fn unused() -> io::Result<u32> {
    // In a container, the uids may end much earlier.
    let map = fs::read_to_string("/proc/self/uid_map")?;
    let top = map.lines().filter_map(|l| {
        let mut f = l.split_whitespace().map(str::parse::<u32>);
        let (Some(Ok(first)), _, Some(Ok(count))) = (f.next(), f.next(), f.next()) else {
            return None;
        };
        first.checked_add(count.checked_sub(1)?)
    });
    let top = top.max().unwrap_or(0).min(UNUSED);
    let mut used = BTreeSet::<u32>::new();
    for l in fs::read_to_string("/etc/passwd")?.lines() {
        used.extend(l.split(':').nth(2).and_then(|n| n.parse::<u32>().ok()));
    }
    for e in fs::read_dir("/proc")? {
        let pid = e?.file_name().to_str().and_then(|n| n.parse().ok());
        used.extend(pid.and_then(super::holders::uids_of).into_iter().flatten());
    }
    (top.saturating_sub(TRIES).max(1)..=top)
        .rev()
        .find(|u| !used.contains(u))
        .ok_or_else(|| io::Error::other("every uid is in use"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_that_an_end_got_in_the_way_of_is_run_again() {
        let t = Turn::default();
        let mut runs = 0;
        let r = t.test(|| {
            runs += 1;
            if runs == 1 {
                t.ends.fetch_add(1, Ordering::SeqCst);
                return Err("ended");
            }
            Ok(())
        });
        assert_eq!((r, runs), (Ok(()), 2));
        runs = 0;
        let r: Result<(), _> = t.test(|| {
            runs += 1;
            Err("its own fault")
        });
        assert_eq!((r, runs), (Err("its own fault"), 1));
    }

    #[test]
    fn root_is_never_ended() {
        assert!(sweep(0).is_err());
    }
}
