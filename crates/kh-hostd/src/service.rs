//! From an agent's request to the end of its run.
//!
//! The helper believes nobody here. Not the agent about who it is, and not Keyholder about what was approved: the
//! owner's signature and the policy are checked with what was pinned at this machine's console, before Keyholder is
//! asked to record the start. Keyholder's own checks are a second lock.

mod deliver;
mod folders;

use crate::account::{self, AccountError};
use crate::deliver::keeper::Deliveries;
use crate::folders::keeper::{Around, Keeper};
use crate::paths::{Who, could_change_args};
use crate::procs;
use crate::program::{self, Program, hash};
use crate::recording::Ready;
use crate::recording::log::now_ms;
use crate::records::{Approval, RecordError, Records, Report};
use crate::run::Runner;
use crate::trust::{Look, Trust, TrustFile};
use crate::wire::{Call, Order, Reply};
use kh_core::activity::{Answer, Recording};
use kh_core::id::RootRunId;
use kh_core::root::account::root_group;
use kh_core::root::policy::{ONE_OFF, is_slug};
use kh_core::root::run::{MAX_FILES, Planned, RUN_VERSION, file_path, plan_one_off, plan_task};
use kh_core::root::shown::{MAX_FILES_BYTES, check_file};
use kh_core::root::talk::{Ask, MAX_ASK_BYTES, MAX_SAY_BYTES, Say, What, receive, send};
use kh_core::root::{FileFact, RunDoc, RunError};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{PidfdFlags, pidfd_open};
use rustix::time::{ClockId, clock_gettime};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

/// How long an approval may take, counted while the machine sleeps too.
pub const RUN_TTL: Duration = Duration::from_secs(15 * 60);
/// How much longer to wait for Keyholder to end a request in time by itself, so that its record says so. Nothing starts
/// after [`RUN_TTL`], whatever it answers.
pub(crate) const EXPIRY_GRACE: Duration = Duration::from_secs(30);
/// How long an agent may take to send its request.
const ASK_TIME: Duration = Duration::from_secs(5);
/// How many summaries of what was recorded are sent in one go.
const BATCHES: usize = 20;
/// How many requests one account may have under way.
const PER_ACCOUNT: usize = 4;

/// The way to Keyholder.
pub trait Net: Send + Sync {
    /// Makes one call and waits for its answer. A failure is [`Reply::Unreachable`].
    fn call(&self, call: Call) -> Reply;
}

impl<T: Net + ?Sized> Net for Arc<T> {
    fn call(&self, call: Call) -> Reply {
        (**self).call(call)
    }
}

/// The helper's service.
#[derive(Debug)]
pub struct Service<N> {
    /// The way to Keyholder.
    pub net: N,
    /// What is pinned here.
    pub trust: TrustFile,
    /// The machine's own records.
    pub records: Records,
    /// Whether what an account does is recorded.
    pub recording: Arc<dyn Ready>,
    /// Where programs run.
    pub runner: Runner,
    /// The lent folders.
    pub keeper: Arc<Keeper>,
    /// The delivered values.
    pub deliveries: Arc<Deliveries>,
    /// Held from the last check to the delivered result: one run at a time.
    pub running: Mutex<()>,
    /// How many requests each account has under way.
    pub busy: Mutex<BTreeMap<u32, usize>>,
}

/// Who is on the other end of the socket.
#[derive(Debug, Clone)]
pub struct Caller {
    /// Its uid.
    pub uid: u32,
    /// The groups its process has right now, by number.
    pub gids: Vec<u32>,
}

impl Caller {
    /// Reads the caller's uid from the socket, and its live groups from its process.
    ///
    /// # Errors
    ///
    /// It is gone, or changed who it runs as.
    pub fn of(s: &UnixStream) -> io::Result<Self> {
        let cred = rustix::net::sockopt::socket_peercred(s)?;
        // Held while reading, so that the number can't pass to another process in between.
        let held = pidfd_open(cred.pid, PidfdFlags::empty())?;
        let pid = u32::try_from(cred.pid.as_raw_pid()).map_err(io::Error::other)?;
        let status = procs::read(pid, "status")?.ok_or(ErrorKind::NotFound)?;
        let ended = poll(
            &mut [PollFd::new(&held, PollFlags::IN)],
            Some(&Timespec::default()),
        )?;
        let numbers = |name: &str| -> Option<Vec<u32>> {
            let l = status.lines().find_map(|l| l.strip_prefix(name))?;
            l.split_whitespace().map(|n| n.parse().ok()).collect()
        };
        let uid = cred.uid.as_raw();
        let (Some(uids), Some(gids), Some(more)) =
            (numbers("Uid:"), numbers("Gid:"), numbers("Groups:"))
        else {
            return Err(ErrorKind::InvalidData.into());
        };
        if ended != 0 || uids.iter().any(|u| *u != uid) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            uid,
            gids: gids.into_iter().chain(more).collect(),
        })
    }
}

/// Why a request ends without a run.
#[derive(Debug)]
struct Stop(Say);

fn refused(rule: &str, message: impl std::fmt::Display) -> Stop {
    Stop(Say::Refused {
        rule: rule.to_owned(),
        message: message.to_string(),
    })
}

fn failed(part: &str, message: impl std::fmt::Display) -> Stop {
    Stop(Say::Failed {
        part: part.to_owned(),
        message: message.to_string(),
        started: false,
    })
}

fn machine(e: impl std::fmt::Display) -> Stop {
    failed("machine", e)
}

impl From<RunError> for Stop {
    fn from(e: RunError) -> Self {
        refused(e.rule(), e)
    }
}

/// What Keyholder's "no" means for the agent, in the helper's words.
fn keyholder_no(reply: &Reply) -> Stop {
    let Reply::No { code } = reply else {
        return failed("keyholder", "Keyholder can't be reached");
    };
    match code.as_str() {
        "refused" => refused("refused", "Keyholder refused this by the owner's rules"),
        "identity_paused" => refused("identity_paused", "the owner has paused this AI"),
        "lending_halted" => failed("keyholder", "Keyholder has stopped everything for now"),
        "recording_stopped" => failed(
            "machine",
            "Keyholder doesn't hear that recording works on this machine, so nothing starts",
        ),
        "rate_limited" => failed("keyholder", "too many requests; try again later"),
        "unauthorized" => failed("keyholder", "Keyholder doesn't know this machine any more"),
        _ => failed("keyholder", "Keyholder didn't take the request"),
    }
}

fn not_recording(e: &crate::recording::Stop) -> Stop {
    if matches!(e, crate::recording::Stop::Beside(_)) {
        return beside(e);
    }
    eprintln!("kh-hostd: a run was not started, because recording has stopped: {e}");
    failed(
        "machine",
        "recording has stopped on this machine, so nothing starts",
    )
}

/// Keyholder or a vault is on this machine.
fn beside(e: &crate::recording::Stop) -> Stop {
    eprintln!("kh-hostd: something was not started: {e}");
    refused(e.rule(), e)
}

pub(crate) fn boot_secs() -> u64 {
    u64::try_from(clock_gettime(ClockId::Boottime).tv_sec).unwrap_or(u64::MAX)
}

pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    let n = rustix::rand::getrandom(&mut b, rustix::rand::GetRandomFlags::empty())?;
    if n == N {
        Ok(b)
    } else {
        Err(ErrorKind::UnexpectedEof.into())
    }
}

/// The time and the random bytes of a new id.
fn new_id<T>(from: impl Fn(u64, [u8; 10]) -> Option<T>) -> io::Result<T> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
    from(now, random()?).ok_or_else(|| ErrorKind::InvalidData.into())
}

/// The helper's copies of a run's input files. Gone with the run.
#[derive(Debug)]
struct Inputs(PathBuf);

impl Inputs {
    fn write(id: RootRunId, files: &BTreeMap<String, String>) -> io::Result<Self> {
        let dir = PathBuf::from(file_path(id, "").trim_end_matches('/'));
        if let Some(all) = dir.parent() {
            DirBuilder::new().recursive(true).mode(0o755).create(all)?;
        }
        DirBuilder::new().mode(0o700).create(&dir)?;
        let made = Self(dir);
        for (name, text) in files {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(made.0.join(name))?;
            f.write_all(text.as_bytes())?;
        }
        Ok(made)
    }
}

impl Drop for Inputs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn check_inputs(files: &BTreeMap<String, String>) -> Result<BTreeMap<String, FileFact>, Stop> {
    let total: usize = files.values().map(String::len).sum();
    if files.len() > MAX_FILES || total > MAX_FILES_BYTES {
        return Err(RunError::Files.into());
    }
    files
        .iter()
        .map(|(name, text)| {
            // The name becomes a file name, so it is checked before anything is written.
            if !is_slug(name) {
                return Err(RunError::Input(name.clone()).into());
            }
            check_file(text.as_bytes()).map_err(RunError::Shown)?;
            let fact = FileFact {
                size: text.len() as u64,
                sha256: hash(text.as_bytes()),
            };
            Ok((name.clone(), fact))
        })
        .collect()
}

fn account_stop(e: &AccountError) -> Stop {
    match e {
        AccountError::Unclear(_) => machine(e),
        _ => refused("account_has_root", e),
    }
}

fn unlocked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts one request of an account while it is under way.
struct Slot<'a>(&'a Mutex<BTreeMap<u32, usize>>, u32);

impl<'a> Slot<'a> {
    fn take(busy: &'a Mutex<BTreeMap<u32, usize>>, uid: u32) -> Option<Self> {
        let mut b = unlocked(busy);
        let n = b.entry(uid).or_default();
        (*n < PER_ACCOUNT).then(|| {
            *n += 1;
            Self(busy, uid)
        })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut b = unlocked(self.0);
        if let Some(n) = b.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                b.remove(&self.1);
            }
        }
    }
}

/// A request that the owner can see, with everything needed to check it again.
struct Written {
    doc: RunDoc,
    who: Who,
    asked_at: u64,
    // Its files go when this does.
    _inputs: Inputs,
}

/// Fetches the newest policy and applies what it takes away.
///
/// # Errors
///
/// Keyholder can't be reached ([`ErrorKind::NotConnected`]) or says no, or the machine's own file can't be
/// used. A policy that isn't believed is left out, and what was in force stays.
pub fn refresh(
    net: &impl Net,
    trust: &TrustFile,
    records: &Records,
    recording: Option<Recording>,
    lost_at: Option<u64>,
) -> io::Result<Option<String>> {
    let (policy, passkeys, trusts, broker) = match net.call(Call::Policy) {
        Reply::Policy {
            policy,
            passkeys,
            trusts,
            broker,
        } => (policy, passkeys, trusts, broker),
        Reply::No { code } => {
            return Err(io::Error::other(match code.as_str() {
                "unauthorized" => {
                    "Keyholder doesn't know this machine. If it was removed there, add it again with kh-hostd enrol"
                }
                "lending_halted" => "Keyholder has stopped all lending. Its own pages say why",
                "rate_limited" => "Keyholder got too many requests. Try again in a minute",
                _ => "Keyholder answers, but gave this machine no rules",
            }));
        }
        _ => return Err(ErrorKind::NotConnected.into()),
    };
    let accepted_serial = trust.with(|t| {
        if let Some(p) = policy
            && let Err(e) = t.take_policy(&p.proof, p.section.as_deref())
        {
            eprintln!("kh-hostd: a policy from Keyholder was not taken: {e}");
        }
        for v in trusts {
            if let Err(e) = t.take_passkey(v.passkey, &v.proof) {
                eprintln!("kh-hostd: a new passkey from Keyholder was not taken: {e}");
            }
        }
        t.keep_passkeys(&passkeys);
        t.accepted_serial()
    })?;
    net.call(status(accepted_serial, records, recording, lost_at));
    Ok(broker)
}

/// How things stand here.
pub(crate) fn status(
    accepted_serial: u64,
    records: &Records,
    recording: Option<Recording>,
    lost_at: Option<u64>,
) -> Call {
    Call::Status {
        accepted_serial,
        low_disk: records.low_disk().unwrap_or(true),
        recording,
        lost_at,
    }
}

impl<N: Net> Service<N> {
    /// Fetches the newest policy, as [`refresh`] does.
    ///
    /// # Errors
    ///
    /// As [`refresh`].
    pub fn refresh(&self) -> io::Result<Option<String>> {
        let lost_at = self.recording.lost().ok().flatten();
        refresh(
            &self.net,
            &self.trust,
            &self.records,
            self.recorded(),
            lost_at,
        )
    }

    /// Waits for what the owner signed about the recording here, and does it. Returns whether Keyholder answered.
    pub fn follow_orders(&self) -> bool {
        let Reply::Orders { orders } = self.net.call(Call::Orders) else {
            return false;
        };
        for o in orders {
            let id = o.id.clone();
            let Some(answer) = self.follow(&o) else {
                continue;
            };
            if let Reply::No { code } = self.net.call(Call::Answered { id, answer }) {
                eprintln!("kh-hostd: Keyholder didn't take an answer about the recording: {code}");
            }
        }
        true
    }

    /// `None` if this signature was used already.
    fn follow(&self, o: &Order) -> Option<Answer> {
        let now = now_ms() / 1000;
        let look = match self.trust.with(|t| t.take_order(&o.action, &o.proof, now)) {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                eprintln!("kh-hostd: an order about the recording was refused: {e}");
                return Some(Answer::Refused {});
            }
            Err(e) => {
                eprintln!("kh-hostd: an order about the recording can't be checked: {e}");
                return Some(Answer::Failed {});
            }
        };
        // Each signature counts once. The nonce is part of what was signed.
        match self.trust.first_use(&o.proof.nonce, now) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => {
                eprintln!("kh-hostd: an order about the recording can't be noted: {e}");
                return Some(Answer::Failed {});
            }
        }
        let did = match look {
            Look::Seen(at) => self.recording.seen(at).map(|hit| {
                if hit {
                    eprintln!("kh-hostd: the owner has seen that records were lost, so recording may go on");
                    Answer::Seen {}
                } else {
                    Answer::Nothing {}
                }
            }),
            Look::Changes(loan) => self.recording.changes(loan),
        };
        Some(did.unwrap_or_else(|e| {
            eprintln!("kh-hostd: an order about the recording could not be followed: {e}");
            Answer::Failed {}
        }))
    }

    /// How recording stood at the last look, for Keyholder.
    fn recorded(&self) -> Option<Recording> {
        match self.recording.last() {
            Ok(()) => Some(Recording::On),
            Err(e) => e.code(),
        }
    }

    /// Sends what was recorded, oldest first, up to a number of summaries. Returns whether none is left.
    ///
    /// # Errors
    ///
    /// Something can't be read here.
    pub fn send_activity(&self) -> io::Result<bool> {
        let host = self.trust.with(|t| t.host())?;
        for _ in 0..BATCHES {
            let Some(batch) = self.recording.unsent(host)? else {
                return Ok(true);
            };
            let number = batch.number;
            match self.net.call(Call::Activity { batch }) {
                Reply::Done => self.recording.delivered(host, number)?,
                Reply::No { code } => {
                    eprintln!(
                        "kh-hostd: Keyholder refused summary {number} of what was recorded: {code}"
                    );
                    return Ok(true);
                }
                // It goes on once Keyholder can be reached.
                _ => return Ok(true),
            }
        }
        Ok(false)
    }

    /// What the service does every so often: the newest policy, how things stand here, what was recorded, a result
    /// that is still here, and old output. Returns whether it can rest until the next time.
    pub fn tick(&self) -> bool {
        // Nothing to look after until the machine is added.
        if matches!(self.trust.exists(), Ok(false)) {
            return true;
        }
        let told = |what: &str, r: io::Result<()>| {
            if let Err(e) = r
                && e.kind() != ErrorKind::NotFound
            {
                eprintln!("kh-hostd: {what}: {e}");
            }
        };
        told("the policy could not be fetched", self.refresh().map(drop));
        // Its name may lead elsewhere by now. If that can't be told, what was last known stands.
        if let Reply::Here { here } = self.net.call(Call::Here) {
            self.recording.address_here(here);
        }
        let sent = self.send_activity();
        let done = !matches!(sent, Ok(false));
        told("what was recorded could not be sent", sent.map(|_| ()));
        // Never beside a run, which delivers its own result.
        let one = match self.running.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return done,
        };
        told(
            "a result could not be delivered",
            self.deliver().map(|_| ()),
        );
        told("old output could not be removed", self.records.prune());
        drop(one);
        done
    }

    /// Delivers a result that Keyholder may not have. Returns whether nothing is left to deliver.
    ///
    /// # Errors
    ///
    /// The records can't be read or written.
    pub fn deliver(&self) -> io::Result<bool> {
        let Some(open) = self.records.open_run()? else {
            return Ok(true);
        };
        let Some(report) = open.report else {
            return Ok(false);
        };
        match self.net.call(Call::Result {
            id: open.id,
            report,
        }) {
            Reply::Done => {}
            // It already has one, or it doesn't know the run: sending it again won't help.
            Reply::No { code } if code == "request_decided" || code == "not_found" => {}
            _ => return Ok(false),
        }
        self.records.delivered()?;
        Ok(true)
    }

    /// Looks after the lent folders once. This has to happen about once a second. Returns whether it began anything that
    /// takes longer.
    pub fn keep_folders(&self) -> bool {
        self.keeper.tick(Around {
            net: &self.net,
            trust: &self.trust,
            recording: self.recording.as_ref(),
        })
    }

    /// Serves one connection of `kh sudo` or `kh folder`.
    pub fn serve(&self, mut s: UnixStream) {
        let end = match self.request(&mut s) {
            Ok(say) | Err(Stop(say)) => say,
        };
        let _ = send(&mut s, &end, MAX_SAY_BYTES);
    }

    fn request(&self, s: &mut UnixStream) -> Result<Say, Stop> {
        s.set_read_timeout(Some(ASK_TIME)).map_err(machine)?;
        s.set_write_timeout(Some(ASK_TIME)).map_err(machine)?;
        let caller = Caller::of(s).map_err(|_| machine("the caller can't be identified"))?;
        // An account that was never added gets no further, whatever it sends.
        let account = self
            .trust
            .with(|t| t.account(caller.uid).map(str::to_owned))
            .map_err(machine)?
            .ok_or_else(|| {
                refused(
                    "account_not_added",
                    "this account was not added at this machine's console",
                )
            })?;
        let _slot = Slot::take(&self.busy, caller.uid)
            .ok_or_else(|| refused("too_many", "this account has too many requests under way"))?;
        let ask: Ask = receive(s, MAX_ASK_BYTES)
            .map_err(|_| refused("bad_form", "the request is not in the expected form"))?;
        self.say(s, &Say::Received)?;
        match &ask.what {
            What::DeliveryList => return self.delivery_list(&account),
            What::Delivery { name } => return self.delivery(s, &account, &caller, name, &ask),
            _ => {}
        }
        if !matches!(ask.what, What::Task { .. } | What::OneOff { .. }) {
            return self.folder(s, &account, &caller, ask);
        }

        // So that the owner isn't asked about a run that couldn't start. The check that counts comes right before it.
        self.recording.last().map_err(|e| not_recording(&e))?;
        let id = new_id(RootRunId::from_parts).map_err(machine)?;
        self.refresh()
            .map_err(|_| failed("keyholder", "Keyholder can't be reached"))?;
        let w = match self.write(id, &account, &caller, &ask) {
            Ok(w) => w,
            Err(stop) => {
                if let Stop(Say::Refused { rule, .. }) = &stop {
                    // So the owner sees it, and the brakes count it. The agent gets its answer either way.
                    self.net.call(Call::Refused {
                        id,
                        account,
                        task: match &ask.what {
                            What::Task { name, .. } => name.clone(),
                            _ => ONE_OFF.to_owned(),
                        },
                        reason: ask.reason,
                        rule: rule.clone(),
                    });
                }
                return Err(stop);
            }
        };
        let reply = self.net.call(Call::Ask {
            run: w.doc.text(),
            reason: ask.reason,
            files: ask.files,
        });
        if !matches!(&reply, Reply::State { state, .. } if state == "pending") {
            return Err(keyholder_no(&reply));
        }
        if self.say(s, &Say::Waiting { id }).is_err() {
            self.net.call(Call::Cancel { id });
            return Ok(Say::Expired);
        }
        let approval = self.wait(s, &w)?;
        self.start(s, &w, &approval)
    }

    fn say(&self, s: &mut UnixStream, say: &Say) -> Result<(), Stop> {
        send(s, say, MAX_SAY_BYTES).map_err(|_| Stop(Say::Expired))
    }

    /// The account checks, at the request and again before the run.
    fn check_account(&self, account: &str, caller: &Caller) -> Result<Who, Stop> {
        let added = self
            .trust
            .with(|t| t.root_groups.clone())
            .map_err(machine)?;
        let who = account::check(account, &added).map_err(|e| account_stop(&e))?;
        if who.uid != caller.uid {
            return Err(refused(
                "account_not_added",
                "this account's name belongs to someone else now",
            ));
        }
        // A process can hold a group that its account no longer has, or never had.
        let extra: Vec<u32> = caller
            .gids
            .iter()
            .copied()
            .filter(|g| !who.gids.contains(g))
            .collect();
        let names = account::group_names(&extra).map_err(|e| account_stop(&e))?;
        if extra.contains(&0) || root_group(&names, &added).is_some() {
            return Err(refused(
                "account_has_root",
                "this process is in a group that amounts to root",
            ));
        }
        Ok(Who {
            uid: who.uid,
            gids: who.gids.into_iter().chain(extra).collect(),
        })
    }

    fn check_paths(who: &Who, one_off: bool, args: &[String]) -> Result<(), Stop> {
        if !one_off {
            return Ok(());
        }
        match could_change_args(who, args).map_err(machine)? {
            None => Ok(()),
            Some(p) => Err(refused(
                "path_can_change",
                format!(
                    "this account could change {} after the owner has looked; pass the file with --file",
                    p.display()
                ),
            )),
        }
    }

    fn find(path: &str) -> Result<Program, Stop> {
        program::find(path).map_err(|e| refused("program_not_safe", e))
    }

    /// Writes the run document: what exactly would run, from what the helper sees.
    fn write(
        &self,
        id: RootRunId,
        account: &str,
        caller: &Caller,
        ask: &Ask,
    ) -> Result<Written, Stop> {
        let who = self.check_account(account, caller)?;
        let files = check_inputs(&ask.files)?;
        let names: Vec<&str> = files.keys().map(String::as_str).collect();
        let section = self.trust.with(|t| t.section()).map_err(machine)?;
        let (task, inputs, plan): (_, _, Planned) = match &ask.what {
            What::Task { name, inputs } => (
                name.clone(),
                inputs.clone(),
                plan_task(&section, id, account, name, inputs, &names)?,
            ),
            What::OneOff { program, args } => (
                ONE_OFF.to_owned(),
                BTreeMap::new(),
                plan_one_off(&section, id, account, program, args, &names)?,
            ),
            _ => return Err(refused("bad_form", "this isn't something to run")),
        };
        let kept = Inputs::write(id, &ask.files).map_err(machine)?;
        Self::check_paths(&who, task == ONE_OFF, &plan.args)?;
        let program = Self::find(&plan.program)?;
        let doc = RunDoc {
            v: RUN_VERSION,
            id,
            host: section.host,
            nonce: program::hex(&random::<32>().map_err(machine)?),
            account: account.to_owned(),
            uid: caller.uid,
            identity: plan.identity,
            serial: section.serial,
            task,
            inputs,
            program: program.fact,
            args: plan.args,
            dir: plan.dir,
            env: plan.env,
            files,
            timeout_secs: plan.timeout_secs,
        };
        doc.check(&section)?;
        Ok(Written {
            doc,
            who,
            asked_at: boot_secs(),
            _inputs: kept,
        })
    }

    /// Waits for the owner. The agent hanging up calls the request off.
    fn wait(&self, s: &UnixStream, w: &Written) -> Result<Approval, Stop> {
        let id = w.doc.id;
        loop {
            let waited = boot_secs().saturating_sub(w.asked_at);
            if hung_up(s) || waited >= (RUN_TTL + EXPIRY_GRACE).as_secs() {
                self.net.call(Call::Cancel { id });
                return Err(Stop(Say::Expired));
            }
            match self.net.call(Call::Wait { id }) {
                Reply::State { state, proof } => match (state.as_str(), proof) {
                    ("pending", _) => {}
                    ("approved", Some(p)) => {
                        return Ok(Approval {
                            passkey: p.passkey,
                            nonce: p.nonce,
                            assertion: p.assertion,
                        });
                    }
                    ("declined", _) => return Err(Stop(Say::Declined)),
                    ("expired" | "cancelled", _) => return Err(Stop(Say::Expired)),
                    _ => return Err(failed("keyholder", "Keyholder's answer makes no sense")),
                },
                // It may come back in time, and nothing has started.
                Reply::Unreachable => std::thread::sleep(Duration::from_secs(1)),
                no => return Err(keyholder_no(&no)),
            }
        }
    }

    /// Every check again, then the start, the run and the report.
    fn start(&self, s: &mut UnixStream, w: &Written, a: &Approval) -> Result<Say, Stop> {
        let _one = unlocked(&self.running);
        let (doc, id) = (&w.doc, w.doc.id);
        if boot_secs().saturating_sub(w.asked_at) >= RUN_TTL.as_secs() {
            return Err(Stop(Say::Expired));
        }
        // The owner's signature first, with the keys pinned here. Nothing Keyholder says can stand in for it.
        self.trust
            .with(|t: &mut Trust| t.check_run(doc, a))
            .map_err(machine)?
            .map_err(|e| refused("approval_not_valid", e))?;
        let caller = Caller {
            uid: w.who.uid,
            gids: w.who.gids.clone(),
        };
        let who = self.check_account(&doc.account, &caller)?;
        Self::check_paths(&who, doc.is_one_off(), &doc.args)?;
        let program = Self::find(&doc.program.asked)?;
        if program.fact != doc.program {
            return Err(refused(
                "program_changed",
                "the program has changed since the request",
            ));
        }
        for (name, fact) in &doc.files {
            let now = fs::read(file_path(id, name)).map_err(machine)?;
            if hash(&now) != fact.sha256 {
                return Err(machine("an input file has changed"));
            }
        }
        if !self.deliver().map_err(machine)? {
            return Err(failed(
                "keyholder",
                "the last run's result hasn't reached Keyholder yet, so nothing else starts",
            ));
        }
        // Last of the helper's own checks, because it may only just have stopped.
        self.recording
            .ready(&doc.account)
            .map_err(|e| not_recording(&e))?;
        // Keyholder starts nothing for a machine that it hasn't heard this from lately.
        let accepted = self.trust.with(|t| t.accepted_serial()).map_err(machine)?;
        self.net
            .call(status(accepted, &self.records, Some(Recording::On), None));
        match self.net.call(Call::Start { id }) {
            Reply::Done => {}
            no => return Err(keyholder_no(&no)),
        }
        // From here on Keyholder waits for a result, so each way out reports one.
        let mut out = match self.records.start(id, &doc.text(), a) {
            Ok(f) => f,
            Err(e) => {
                if !matches!(e, RecordError::Busy(_)) {
                    self.report(id, &Report::not_started(), true, true);
                }
                return Err(machine(e));
            }
        };
        // The agent may be gone. The owner approved the run all the same.
        let _ = self.say(s, &Say::Starting);
        let (report, say) = match self.runner.run(doc, &program, &mut out) {
            Ok(o) => {
                let r = Report::from(&o);
                self.report(id, &r, o.output_whole, o.cleared);
                let say = match (r.outcome.as_str(), r.exit_code) {
                    ("exited", Some(code)) => Say::Exited { code },
                    ("timed_out", _) => Say::TimedOut,
                    _ => Say::Killed,
                };
                return Ok(say);
            }
            Err(crate::run::RunFailed::Io(e)) => (
                Report {
                    outcome: "killed".to_owned(),
                    ..Report::not_started()
                },
                Say::Failed {
                    part: "machine".to_owned(),
                    message: e.to_string(),
                    started: true,
                },
            ),
            Err(e) => (Report::not_started(), machine(e).0),
        };
        self.report(id, &report, true, true);
        Ok(say)
    }

    fn report(&self, id: RootRunId, r: &Report, whole: bool, cleared: bool) {
        if let Err(e) = self.records.end(id, r, whole, cleared) {
            // The next start fails at the same place, so nothing runs unrecorded.
            eprintln!("kh-hostd: a result could not be written down: {e}");
        }
        if let Err(e) = self.deliver() {
            eprintln!("kh-hostd: a result could not be delivered: {e}");
        }
    }
}

/// Whether the other side closed the connection.
fn hung_up(s: &UnixStream) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(s.as_fd(), PollFlags::RDHUP)];
    poll(&mut fds, Some(&Timespec::default())).is_ok_and(|n| n > 0)
}

/// Removes input files that an earlier helper left behind.
///
/// # Errors
///
/// They can't be removed.
pub fn clear_inputs(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
