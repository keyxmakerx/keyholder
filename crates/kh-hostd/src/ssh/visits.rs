//! Visits: opening one after the owner's tap, ending it in time, and ending whatever runs under a visiting account
//! outside one. Decision 0006.
//!
//! A visit never opens twice. Whatever ends it, also a crash of the helper, ends it for good. The door is one file with
//! one line in it: without that file nobody new gets in, and then everything that runs under the account is ended.
//!
//! Three loops share the work, so that none waits for another: [`Visits::tick`] ends things and talks to nobody,
//! [`Visits::follow`] waits for Keyholder, and [`Visits::chores`] does what may take longer.

use super::server::Server;
use super::{Trouble, check_account, trouble, utc};
use crate::folders::holders::{Uids, end_account};
use crate::folders::private;
use crate::folders::walk::boot_id;
use crate::program::hex;
use crate::recording::Ready;
use crate::records::{Approval, Records, gone_is_fine, open as open_own, replace, sync_dir};
use crate::service::{EXPIRY_GRACE, Net, RUN_TTL, random, status};
use crate::trust::{Trust, TrustFile};
use crate::wire::{Call, Reply, SshReport, SshWork};
use kh_core::activity::Recording;
use kh_core::id::SshVisitId;
use kh_core::root::ssh::{VISIT_VERSION, VisitDoc, VisitError};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, ErrorKind, Read as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a visit goes on without an answer from Keyholder, in seconds.
const ALONE: u64 = 5 * 60;
/// How often the account, the rules and the SSH server's settings are checked again during a visit.
const CHECK_EVERY: u64 = 30;
/// How often to look for programs outside a visit.
const STRAY_EVERY: u64 = 3;
/// For how long after a visit, or after `kh-hostd ssh setup`, what is left of it isn't worth telling the owner.
const QUIET: u64 = 60;
/// The least time between two reports of strays under one account.
const STRAY_AGAIN: u64 = 10 * 60;
/// How long to wait before an end that failed is tried again.
const AGAIN: u64 = 5;

/// What a visit's file holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// The document's exact text.
    visit: String,
    minutes: u32,
    approval: Approval,
    boot: String,
    /// When it ends, in seconds since that boot.
    until: u64,
}

#[derive(Debug)]
struct Open {
    doc: VisitDoc,
    until: u64,
    checked: u64,
    /// Why it must end.
    stop: Option<String>,
    not_before: u64,
    /// Keyholder was told that something is left.
    stuck: bool,
}

#[derive(Debug, Default)]
struct State {
    /// Documents that this helper wrote, and when. Each is good for one opening.
    asked: BTreeMap<SshVisitId, (VisitDoc, u64)>,
    /// Accounts whose visit is about to open.
    opening: BTreeSet<String>,
    open: BTreeMap<SshVisitId, Open>,
    /// Until when strays under an account are ended without a word.
    quiet: BTreeMap<String, u64>,
    /// When Keyholder answered last.
    answered: u64,
    looked: u64,
    unsent: VecDeque<Call>,
}

/// What it takes to look after visits.
#[derive(Clone, Copy)]
pub struct With<'a> {
    /// The way to Keyholder.
    pub net: &'a dyn Net,
    /// What is pinned here.
    pub trust: &'a TrustFile,
    /// Whether everything is recorded.
    pub recording: &'a dyn Ready,
    /// The machine's records.
    pub records: &'a Records,
}

impl std::fmt::Debug for With<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("With")
    }
}

/// All visits to this machine.
#[derive(Debug)]
pub struct Visits {
    /// One file for each open visit, and one for each end that Keyholder hasn't heard of. Only root can enter.
    records: PathBuf,
    /// `None` if there is no OpenSSH server here.
    server: Option<Server>,
    /// Where the helper's own programs run, some of them under the AI's account. They aren't strays.
    spare: PathBuf,
    /// Seconds since the boot.
    clock: fn() -> u64,
    state: Mutex<State>,
    /// Held while an account's programs are ended or its door is opened, so that the one can't hit the other.
    turns: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
}

/// Why no visit opens: a stable word for Keyholder, and the reason in full for this machine's own log.
struct No(&'static str, String);

impl From<Trouble> for No {
    fn from(e: Trouble) -> Self {
        Self("machine", e.0)
    }
}

impl From<io::Error> for No {
    fn from(e: io::Error) -> Self {
        Self("machine", e.to_string())
    }
}

impl From<VisitError> for No {
    fn from(e: VisitError) -> Self {
        Self(e.rule(), e.to_string())
    }
}

fn unlocked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The first address of each range stands for all of it.
fn samples(from: &BTreeSet<String>) -> Vec<IpAddr> {
    from.iter()
        .filter_map(|f| f.split('/').next()?.parse().ok())
        .collect()
}

/// The files of one ending, such as `visit`, in the folder.
fn list(records: &Path, what: &str) -> io::Result<Vec<SshVisitId>> {
    let dir = match fs::read_dir(records) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        d => d?,
    };
    let mut all = Vec::new();
    for e in dir {
        let name = e?.file_name();
        let id = (name.to_str())
            .and_then(|n| n.strip_suffix(what)?.strip_suffix('.'))
            .and_then(|n| SshVisitId::parse(n).ok());
        all.extend(id);
    }
    Ok(all)
}

fn file(records: &Path, id: SshVisitId, what: &str) -> PathBuf {
    records.join(format!("{id}.{what}"))
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    let mut f = match open_own(path, OFlags::RDONLY) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    let mut text = Vec::new();
    f.read_to_end(&mut text)?;
    Ok(Some(serde_json::from_slice(&text)?))
}

fn write(path: &Path, v: &impl Serialize) -> io::Result<()> {
    replace(path, &serde_json::to_vec(v)?)
}

fn remove(path: &Path) -> io::Result<()> {
    gone_is_fine(fs::remove_file(path))?;
    sync_dir(path.parent().unwrap_or(Path::new("/")))
}

/// Every open visit as its file has it.
///
/// # Errors
///
/// A file can't be read.
pub fn all(records: &Path) -> io::Result<Vec<(SshVisitId, VisitDoc)>> {
    let mut all = Vec::new();
    for id in list(records, "visit")? {
        if let Some(k) = read::<Kept>(&file(records, id, "visit"))? {
            let doc = VisitDoc::parse(&k.visit).map_err(io::Error::other)?;
            all.push((id, doc));
        }
    }
    Ok(all)
}

/// Asks the service to end a visit, for the owner at the console. It looks for this about once a second.
///
/// # Errors
///
/// It can't be written.
pub fn ask_to_end(records: &Path, id: SshVisitId) -> io::Result<()> {
    write(&file(records, id, "stop"), &"console")
}

/// Ends every visit while no service runs, for good. First of all it closes every door.
///
/// # Errors
///
/// What is left. It has to be tried again.
pub fn close(records: &Path, keys: &Path, spare: &Path, why: &str) -> io::Result<()> {
    // Whatever is in there, and also if no visit's file is.
    match fs::read_dir(keys) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        d => {
            for e in d? {
                gone_is_fine(fs::remove_file(e?.path()))?;
            }
        }
    }
    let boot = boot_id()?;
    let mut left = Vec::new();
    for id in list(records, "visit")? {
        let one = || -> io::Result<()> {
            let at = file(records, id, "visit");
            let Some(k) = read::<Kept>(&at)? else {
                return Ok(());
            };
            let doc = VisitDoc::parse(&k.visit).map_err(io::Error::other)?;
            let why = if k.boot == boot {
                why
            } else {
                "machine_restarted"
            };
            let programs_ended = end_account(&Uids::of(&doc.account, doc.uid)?, spare)?;
            let end = SshReport::Ended {
                why: why.to_owned(),
                programs_ended,
            };
            write(&file(records, id, "ended"), &end)?;
            remove(&file(records, id, "stop"))?;
            remove(&at)
        };
        if let Err(e) = one() {
            left.push(format!("{id}: {e}"));
        }
    }
    if left.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(left.join("; ")))
    }
}

impl Visits {
    /// Ends whatever an earlier helper left open. No visit goes on after that. What can't be ended yet is tried again by
    /// [`Visits::tick`], so that a stuck program doesn't keep the service from starting.
    ///
    /// # Errors
    ///
    /// The records can't be read or written.
    pub fn start(
        records: PathBuf,
        keys: &Path,
        server: Option<Server>,
        spare: PathBuf,
        clock: fn() -> u64,
    ) -> io::Result<Self> {
        if let Some(state) = records.parent() {
            private(state)?;
        }
        private(&records)?;
        let mut state = State::default();
        if let Err(e) = close(&records, keys, &spare, "helper_restarted") {
            eprintln!("kh-hostd: a visit from before can't be ended wholly: {e}");
            for (id, doc) in all(&records)? {
                let v = Open {
                    doc,
                    until: 0,
                    checked: 0,
                    stop: Some("helper_restarted".to_owned()),
                    not_before: 0,
                    stuck: false,
                };
                state.open.insert(id, v);
            }
        }
        Ok(Self {
            records,
            server,
            spare,
            clock,
            state: Mutex::new(state),
            turns: Mutex::default(),
        })
    }

    fn turn(&self, account: &str) -> Arc<Mutex<()>> {
        let mut turns = unlocked(&self.turns);
        Arc::clone(turns.entry(account.to_owned()).or_default())
    }

    fn file(&self, id: SshVisitId, what: &str) -> PathBuf {
        file(&self.records, id, what)
    }

    fn server(&self) -> Result<&Server, No> {
        let none = || No("server_not_ready", "there is no OpenSSH server here".into());
        self.server.as_ref().ok_or_else(none)
    }

    /// Waits up to 25 seconds for what Keyholder wants done, and does it. Returns whether it answered.
    pub fn follow(&self, w: With<'_>) -> bool {
        let Reply::SshWork { work } = w.net.call(Call::SshWork) else {
            return false;
        };
        let now = (self.clock)();
        {
            let mut s = unlocked(&self.state);
            s.answered = now;
            let keeps = |id: &SshVisitId| {
                work.iter()
                    .any(|t| matches!(t, SshWork::Open { id: i, .. } | SshWork::Keep { id: i } if i == id))
            };
            // One that Keyholder doesn't name is over as well.
            for (id, v) in &mut s.open {
                if !keeps(id) && v.stop.is_none() {
                    v.stop = Some("taken_back".to_owned());
                }
            }
            let ttl = (RUN_TTL + EXPIRY_GRACE).as_secs();
            s.asked.retain(|_, (_, at)| now < *at + ttl);
        }
        for t in work {
            match t {
                SshWork::Look {
                    id,
                    account,
                    minutes,
                } => self.look(w, id, &account, minutes),
                SshWork::Open { id, minutes, proof } => {
                    let approval = Approval {
                        passkey: proof.passkey,
                        nonce: proof.nonce,
                        assertion: proof.assertion,
                    };
                    self.open(w, id, minutes, approval);
                }
                SshWork::Keep { id } | SshWork::End { id } => self.missing(id),
            }
        }
        true
    }

    /// Keyholder takes this one for open. If nothing is known of it here, it has to hear that it isn't.
    fn missing(&self, id: SshVisitId) {
        let known = unlocked(&self.state).open.contains_key(&id)
            || ["visit", "ended"].iter().any(|w| self.file(id, w).exists());
        if !known {
            let report = SshReport::Ended {
                why: "not_open".to_owned(),
                programs_ended: 0,
            };
            unlocked(&self.state)
                .unsent
                .push_back(Call::SshReport { id, report });
        }
    }

    /// Writes the visit document for a request, or says why there is none.
    fn look(&self, w: With<'_>, id: SshVisitId, account: &str, minutes: u32) {
        let known = unlocked(&self.state).asked.get(&id).map(|(d, _)| d.clone());
        // Keyholder may not have got it the first time.
        let doc = known.map_or_else(|| self.write_doc(w, id, account, minutes), Ok);
        match doc {
            Ok(d) => {
                let visit = d.text();
                let now = (self.clock)();
                unlocked(&self.state).asked.entry(id).or_insert((d, now));
                w.net.call(Call::SshVisit { id, visit });
            }
            Err(No(rule, why)) => {
                eprintln!("kh-hostd: the visit {id} was refused: {why}");
                w.net.call(Call::SshRefused {
                    id,
                    rule: rule.to_owned(),
                });
            }
        }
    }

    fn write_doc(
        &self,
        w: With<'_>,
        id: SshVisitId,
        account: &str,
        minutes: u32,
    ) -> Result<VisitDoc, No> {
        let t = w.trust.with(|t| t.clone())?;
        let section = t.section();
        let grant = section.accounts.get(account).ok_or(VisitError::Account)?;
        let rule = grant.ssh.as_ref().ok_or(VisitError::Account)?;
        let doc = VisitDoc {
            v: VISIT_VERSION,
            id,
            host: section.host,
            nonce: hex(&random::<32>()?),
            account: account.to_owned(),
            uid: *t.accounts().get(account).ok_or(VisitError::Account)?,
            identity: grant.identity,
            serial: section.serial,
            key: rule.key().ok_or(VisitError::Form)?.fingerprint(),
            from: rule.from.clone(),
            minutes,
        };
        doc.check(&section)?;
        self.free(account)?;
        self.fit(&t, &doc)?;
        // So that the owner isn't asked in vain. The test that counts comes right before it opens.
        w.recording
            .last()
            .map_err(|e| No("recording_stopped", e.to_string()))?;
        Ok(doc)
    }

    /// An account has one visit at a time.
    fn free(&self, account: &str) -> Result<(), No> {
        let s = unlocked(&self.state);
        if s.opening.contains(account) || s.open.values().any(|v| v.doc.account == account) {
            return Err(No("already_open", format!("{account} has a visit now")));
        }
        Ok(())
    }

    /// Whether the account and the SSH server are still as a visit needs them.
    fn fit(&self, t: &Trust, doc: &VisitDoc) -> Result<(), No> {
        let who = check_account(&doc.account, &t.root_groups)
            .map_err(|e| No("account_not_ready", e.0))?;
        if who.uid != doc.uid {
            let why = format!("{} is another account than it was", doc.account);
            return Err(No("account_not_ready", why));
        }
        let not_ready = |e: Trouble| No("server_not_ready", e.0);
        let server = self.server()?;
        if !server.accounts()?.contains(&doc.account) {
            let why = format!("the SSH server isn't set up for {}", doc.account);
            return Err(No("server_not_ready", why));
        }
        server
            .check(&doc.account, &samples(&doc.from))
            .map_err(not_ready)
    }

    fn open(&self, w: With<'_>, id: SshVisitId, minutes: u32, a: Approval) {
        let asked = {
            let mut s = unlocked(&self.state);
            if s.open.contains_key(&id) {
                return;
            }
            s.asked.remove(&id)
        };
        // A helper that started since doesn't know the document, and an end is on its way already if there is a file.
        let r = match asked {
            _ if self.file(id, "ended").exists() => return,
            None => Err(No("not_asked", "this helper wrote no such document".into())),
            Some((doc, at)) => {
                let account = doc.account.clone();
                let r = self.free(&account).and_then(|()| {
                    unlocked(&self.state).opening.insert(account.clone());
                    let r = self.try_open(w, doc, at, minutes, a);
                    unlocked(&self.state).opening.remove(&account);
                    r
                });
                if r.is_err() {
                    let now = (self.clock)();
                    unlocked(&self.state).quiet.insert(account, now + QUIET);
                }
                r
            }
        };
        let report = match r {
            Ok((host_keys, port)) => SshReport::Opened { host_keys, port },
            Err(No(rule, why)) => {
                eprintln!("kh-hostd: the visit {id} was not opened: {why}");
                let report = SshReport::Ended {
                    why: rule.to_owned(),
                    programs_ended: 0,
                };
                if let Err(e) = write(&self.file(id, "ended"), &report) {
                    eprintln!("kh-hostd: the end of {id} could not be written down: {e}");
                }
                return;
            }
        };
        unlocked(&self.state)
            .unsent
            .push_back(Call::SshReport { id, report });
    }

    /// Every check again, and then the door opens.
    fn try_open(
        &self,
        w: With<'_>,
        doc: VisitDoc,
        asked_at: u64,
        minutes: u32,
        approval: Approval,
    ) -> Result<(Vec<String>, u16), No> {
        if (self.clock)().saturating_sub(asked_at) >= RUN_TTL.as_secs() {
            return Err(No("expired", "the approval came too late".into()));
        }
        let t = w.trust.with(|t| t.clone())?;
        t.check_visit(&doc, minutes, &approval)
            .map_err(|e| No("approval_not_valid", e.to_string()))?;
        self.fit(&t, &doc)?;
        let server = self.server()?;
        let not_ready = |e: Trouble| No("server_not_ready", e.0);
        server.check_running().map_err(not_ready)?;
        let host_keys = server.host_keys().map_err(not_ready)?;
        let port = server.port().map_err(not_ready)?;
        let section = t.section();
        let rule = section
            .accounts
            .get(&doc.account)
            .and_then(|g| g.ssh.as_ref())
            .ok_or(VisitError::Account)?;
        let key = rule.key().ok_or(VisitError::Form)?;

        let turn = self.turn(&doc.account);
        let _turn = unlocked(&turn);
        if server.is_tried() {
            let why = "kh-hostd ssh setup is under way";
            return Err(No("server_not_ready", why.into()));
        }
        // Nothing from before may be there, also because it could run unrecorded.
        end_account(&Uids::of(&doc.account, doc.uid)?, &self.spare)?;
        w.recording
            .ready(&doc.account)
            .map_err(|e| No("recording_stopped", e.to_string()))?;
        let time = Duration::from_secs(u64::from(minutes) * 60);
        // Both clocks are read before Keyholder is asked, so that it never is longer than what was approved.
        let (until, wall) = (
            (self.clock)() + time.as_secs(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                + time,
        );
        let id = doc.id;
        let kept = Kept {
            visit: doc.text(),
            minutes,
            approval,
            boot: boot_id()?,
            until,
        };
        write(&self.file(id, "visit"), &kept)?;
        let account = doc.account.clone();
        let r = self
            .begin(w, id)
            .and_then(|()| {
                let from = Vec::from_iter(doc.from.iter().map(String::as_str)).join(",");
                let from = if from.is_empty() {
                    from
                } else {
                    format!("from=\"{from}\",")
                };
                let line = format!("restrict,pty,{from}expiry-time=\"{}\" {key}", utc(wall));
                server.open(&doc.account, &line).map_err(No::from)
            })
            .map(|()| {
                let mut s = unlocked(&self.state);
                // Keyholder has just answered.
                s.answered = (self.clock)();
                let v = Open {
                    doc,
                    until,
                    // The rules may have changed since they were read above.
                    checked: 0,
                    stop: None,
                    not_before: 0,
                    stuck: false,
                };
                s.open.insert(id, v);
            });
        if r.is_err() {
            server.close(&account)?;
            remove(&self.file(id, "visit"))?;
        }
        r.map(|()| (host_keys, port))
    }

    /// Keyholder's record of the start. Nothing opens without it.
    fn begin(&self, w: With<'_>, id: SshVisitId) -> Result<(), No> {
        // It starts nothing for a machine that it hasn't heard this from lately.
        let accepted = w.trust.with(|t| t.accepted_serial())?;
        w.net
            .call(status(accepted, w.records, Some(Recording::On), None));
        match w.net.call(Call::SshStart { id }) {
            Reply::Done => Ok(()),
            Reply::No { code } => Err(No("keyholder", format!("Keyholder said no: {code}"))),
            _ => Err(No("keyholder", "Keyholder didn't answer".into())),
        }
    }

    /// Ends what has to end, and every few seconds what runs outside a visit. It asks nobody anything, so nothing can
    /// hold it up but the account's own programs, and each account's only its own end. This has to happen about once a
    /// second.
    pub fn tick(&self, w: With<'_>) {
        let now = (self.clock)();
        let recorded = w.recording.last().is_ok();
        let mut over = Vec::new();
        {
            let mut s = unlocked(&self.state);
            let alone = now >= s.answered + ALONE;
            for (id, v) in &mut s.open {
                if v.stop.is_none() {
                    v.stop = if v.until <= now {
                        Some("time_up".to_owned())
                    } else if self.file(*id, "stop").exists() {
                        Some("console".to_owned())
                    } else if !recorded {
                        Some("recording_stopped".to_owned())
                    } else if alone {
                        Some("keyholder_unreachable".to_owned())
                    } else {
                        None
                    };
                }
                if let Some(why) = &v.stop
                    && now >= v.not_before
                {
                    over.push((*id, v.doc.account.clone(), v.doc.uid, why.clone()));
                }
            }
        }
        // Every door first. This is quick, and from here on nobody new gets in.
        for (id, account, ..) in &over {
            if let Err(e) = self.server().and_then(|s| Ok(s.close(account)?)) {
                eprintln!("kh-hostd: the key line of {id} can't be removed: {}", e.1);
            }
        }
        std::thread::scope(|s| {
            for (id, account, uid, why) in &over {
                s.spawn(move || self.end(*id, account, *uid, why, now));
            }
        });
        let look = {
            let mut s = unlocked(&self.state);
            let look = now >= s.looked + STRAY_EVERY;
            if look {
                s.looked = now;
            }
            look
        };
        if look && let Err(e) = self.strays(w, now) {
            eprintln!("kh-hostd: the accounts for visits can't be looked at: {e}");
        }
    }

    fn end(&self, id: SshVisitId, account: &str, uid: u32, why: &str, now: u64) {
        let r = || -> io::Result<()> {
            let turn = self.turn(account);
            let _turn = unlocked(&turn);
            // Again, in case it failed above.
            if let Some(s) = &self.server {
                s.close(account)?;
            }
            let programs_ended = end_account(&Uids::of(account, uid)?, &self.spare)?;
            let end = SshReport::Ended {
                why: why.to_owned(),
                programs_ended,
            };
            write(&self.file(id, "ended"), &end)?;
            remove(&self.file(id, "stop"))?;
            remove(&self.file(id, "visit"))
        }();
        let mut s = unlocked(&self.state);
        match r {
            Ok(()) => {
                s.quiet.insert(account.to_owned(), now + QUIET);
                s.open.remove(&id);
            }
            Err(e) => {
                eprintln!("kh-hostd: the visit {id} can't be ended wholly: {e}");
                let Some(v) = s.open.get_mut(&id) else { return };
                v.not_before = now + AGAIN;
                if !std::mem::replace(&mut v.stuck, true) {
                    let report = SshReport::Stuck;
                    s.unsent.push_back(Call::SshReport { id, report });
                }
            }
        }
    }

    /// Ends what runs under a visiting account that has no visit. Only one that the rules name and that the SSH server
    /// is set up for counts, so an account that is in use is never touched before the owner's `ssh setup`.
    fn strays(&self, w: With<'_>, now: u64) -> Result<(), Trouble> {
        let Some(server) = &self.server else {
            return Ok(());
        };
        let ready = server.accounts()?;
        if ready.is_empty() {
            return Ok(());
        }
        let t = w.trust.with(|t| t.clone())?;
        let section = t.section();
        let passwd = fs::read_to_string("/etc/passwd")?;
        for account in ready {
            let ruled = section
                .accounts
                .get(&account)
                .is_some_and(|g| g.ssh.is_some());
            let Some(uid) = t.accounts().get(&account).filter(|_| ruled) else {
                continue;
            };
            // The name may stand for someone else by now, or the uid may.
            let same = passwd.lines().any(|l| {
                let mut f = l.split(':');
                f.next() == Some(&account) && f.nth(1).and_then(|n| n.parse().ok()) == Some(*uid)
            });
            if !same || *uid == 0 {
                continue;
            }
            let turn = self.turn(&account);
            // Someone is at work there. The next look comes soon.
            let Ok(_turn) = turn.try_lock() else {
                continue;
            };
            if self.free(&account).is_err() {
                continue;
            }
            if server.is_tried() {
                unlocked(&self.state).quiet.insert(account, now + QUIET);
                continue;
            }
            // Without a visit there is no key line, wherever it came from.
            server.close(&account)?;
            match end_account(&Uids::of(&account, *uid)?, &self.spare) {
                Ok(0) => {}
                Ok(programs_ended) => {
                    let mut s = unlocked(&self.state);
                    if s.quiet.get(&account).is_some_and(|q| now < *q) {
                        continue;
                    }
                    s.quiet.insert(account.clone(), now + STRAY_AGAIN);
                    eprintln!(
                        "kh-hostd: {programs_ended} programs ran under {account} outside a visit, and were ended"
                    );
                    s.unsent.push_back(Call::SshStray {
                        account,
                        programs_ended,
                    });
                }
                Err(e) => eprintln!("kh-hostd: something runs under {account} for good: {e}"),
            }
        }
        Ok(())
    }

    /// Checks open visits again, and tells Keyholder what it doesn't know. This may take some seconds. It has to happen
    /// about once a second too.
    pub fn chores(&self, w: With<'_>) {
        let now = (self.clock)();
        let due: Vec<(SshVisitId, VisitDoc)> = unlocked(&self.state)
            .open
            .iter_mut()
            .filter(|(_, v)| v.stop.is_none() && (v.checked == 0 || now >= v.checked + CHECK_EVERY))
            .map(|(id, v)| {
                v.checked = now;
                (*id, v.doc.clone())
            })
            .collect();
        for (id, doc) in due {
            if let Some((why, more)) = self.not_allowed(w.trust, &doc) {
                eprintln!("kh-hostd: the visit {id} has to end: {more}");
                if let Some(v) = unlocked(&self.state).open.get_mut(&id) {
                    v.stop.get_or_insert(why.to_owned());
                }
            }
        }
        if let Err(e) = self.tell(w.net) {
            eprintln!("kh-hostd: what happened with visits can't be read: {e}");
        }
    }

    /// Why a visit may not go on.
    fn not_allowed(&self, trust: &TrustFile, doc: &VisitDoc) -> Option<(&'static str, String)> {
        let t = match trust.with(|t| t.clone()) {
            Ok(t) => t,
            Err(e) => return Some(("machine", e.to_string())),
        };
        if t.accounts().get(&doc.account) != Some(&doc.uid) || doc.check(&t.section()).is_err() {
            return Some(("rules_changed", "the rules no longer allow it".into()));
        }
        self.fit(&t, doc).err().map(|No(rule, why)| (rule, why))
    }

    fn tell(&self, net: &dyn Net) -> io::Result<()> {
        loop {
            let Some(call) = unlocked(&self.state).unsent.front().cloned() else {
                break;
            };
            // A no won't become a yes.
            if !matches!(net.call(call), Reply::Done | Reply::No { .. }) {
                return Ok(());
            }
            unlocked(&self.state).unsent.pop_front();
        }
        for id in list(&self.records, "ended")? {
            // The visit's own file goes last.
            if self.file(id, "visit").exists() {
                continue;
            }
            let at = self.file(id, "ended");
            let Some(report) = read(&at)? else { continue };
            if !matches!(
                net.call(Call::SshReport { id, report }),
                Reply::Done | Reply::No { .. }
            ) {
                return Ok(());
            }
            remove(&at)?;
        }
        Ok(())
    }
}

/// Finds one visit by its id as the owner typed it.
///
/// # Errors
///
/// There is no such visit.
pub fn find(all: &[(SshVisitId, VisitDoc)], typed: &str) -> Result<SshVisitId, Trouble> {
    match all.iter().find(|(id, _)| id.to_string() == typed) {
        Some((id, _)) => Ok(*id),
        None => trouble(format!("there is no such visit now: {typed:?}")),
    }
}
