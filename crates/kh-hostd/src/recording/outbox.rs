//! What goes to Keyholder about the record: numbered batches, about one a minute, that wait on the disk until they
//! arrive.
//!
//! The log is the truth. A line in it marks where each batch ends, so after a restart the lines behind the last mark
//! are put into a batch again. A batch is only sent once its mark is in the log.

use super::Account;
use super::files::{Deed, Flooded, Found};
use super::log::{Line, Log, now_ms};
use super::parse::{Event, KEY_RING};
use crate::program::hex;
use crate::records;
use crate::service::random;
use kh_core::activity::{
    Batch, FileAction, Flood, MAX_FILES_BYTES, MAX_ROWS, MAX_ROWS_BYTES, Ran, Refused, Touched,
};
use kh_core::id::HostId;
use kh_core::watch::{Rule, rules};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How long a batch is added to.
const EVERY: Duration = Duration::from_secs(60);
/// How many batches may wait. After that the last one is added to until there is room.
const MOST: usize = 500;
/// How many of a batch's files may only have been read, so that reading can't crowd out changes.
const MOST_READ: usize = MAX_ROWS / 2;
/// How many rows of a batch only tries of left-out files may take, so that nothing else can crowd them out.
const FOR_LEFT_OUT: usize = 50;
const BYTES_FOR_LEFT_OUT: usize = 40 * 1024;
/// How many rows of a batch only starts that one of the watcher's rules matches may take, for the same reason.
const FOR_RULES: usize = 50;
const BYTES_FOR_RULES: usize = 60 * 1024;
/// How many of the kept rows one rule may take, so that it can't crowd out another.
const FOR_ONE_RULE: usize = 10;
/// How many different things done with files one batch remembers, to write each of them once.
const MOST_KNOWN: usize = 50_000;

/// Kept beside the batches, for when the log's last mark was removed with an old file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Last {
    host: HostId,
    number: u64,
}

/// A batch that is being added to.
#[derive(Debug)]
struct Open {
    since: Instant,
    from: u64,
    to: u64,
    ran: Vec<Ran>,
    bytes: usize,
    more: u64,
    files: Vec<Touched>,
    files_bytes: usize,
    files_read: usize,
    more_files: u64,
    floods: Vec<Flood>,
    /// How many of the kept rows each rule took.
    kept: BTreeMap<Rule, usize>,
    /// The place in `files` of what was done already, or `None` if there was no room for it.
    known: HashMap<Deed, Option<usize>>,
}

impl Open {
    fn new(at: u64) -> Self {
        Self {
            since: Instant::now(),
            from: at,
            to: at,
            ran: Vec::new(),
            bytes: 0,
            more: 0,
            files: Vec::new(),
            files_bytes: 0,
            files_read: 0,
            more_files: 0,
            floods: Vec::new(),
            kept: BTreeMap::new(),
            known: HashMap::new(),
        }
    }

    fn reach(&mut self, at: u64) {
        self.from = self.from.min(at);
        self.to = self.to.max(at);
    }

    /// Whether one of these rules still has kept rows, and takes one.
    fn keep(&mut self, rules: &[Rule]) -> bool {
        let took = |r: &Rule| self.kept.get(r).copied().unwrap_or(0);
        let ok = rules.iter().any(|r| took(r) < FOR_ONE_RULE);
        if ok {
            for r in rules {
                *self.kept.entry(*r).or_default() += 1;
            }
        }
        ok
    }

    /// Lists a program that was started, or counts it if there is no room.
    fn start(&mut self, r: Ran) {
        if let Some(x) = self
            .ran
            .iter_mut()
            .find(|x| x.same(&r) && x.times < u32::MAX)
        {
            x.times += 1;
            return;
        }
        let bytes = serde_json::to_vec(&r).map_or(usize::MAX, |v| v.len() + 1);
        let after = self.bytes.saturating_add(bytes);
        let fits =
            self.ran.len() < MAX_ROWS - FOR_RULES && after <= MAX_ROWS_BYTES - BYTES_FOR_RULES;
        let ok = fits
            || (self.ran.len() < MAX_ROWS
                && after <= MAX_ROWS_BYTES
                && self.keep(&rules::of_program(&r.program, &r.line)));
        if !ok {
            self.more += 1;
            return;
        }
        self.bytes = after;
        self.ran.push(r);
    }

    /// Lists something that was done with a file. Returns its place, if there was room.
    fn list(&mut self, t: Touched) -> Option<usize> {
        let t = t.fit();
        if let Some(i) = self.files.iter().position(|x| x.same(&t)) {
            self.files[i].times = self.files[i].times.saturating_add(1);
            return Some(i);
        }
        let bytes = serde_json::to_vec(&t).map_or(usize::MAX, |v| v.len() + 1);
        let left_out = t.refused == Some(Refused::LeftOut);
        let read = t.action == FileAction::Read && !left_out;
        let after = self.files_bytes.saturating_add(bytes);
        let fits = self.files.len() < MAX_ROWS - FOR_LEFT_OUT
            && after <= MAX_FILES_BYTES - BYTES_FOR_LEFT_OUT
            && !(read && self.files_read >= MOST_READ);
        let ok = fits
            || (self.files.len() < MAX_ROWS
                && after <= MAX_FILES_BYTES
                && (left_out || self.keep(&rules::of_file(&t.path, t.to.as_deref(), t.refused))));
        if !ok {
            self.more_files += 1;
            return None;
        }
        self.files_read += usize::from(read);
        self.files_bytes = after;
        self.files.push(t);
        Some(self.files.len() - 1)
    }
}

/// The number that a batch's record starts with, and the hash of it so far.
#[derive(Debug)]
struct Sum {
    salt: String,
    hash: Sha256,
}

impl Sum {
    fn new() -> io::Result<Self> {
        let salt = hex(&random::<32>()?);
        Ok(Self {
            hash: Sha256::new_with_prefix(&salt),
            salt,
        })
    }
}

/// What belongs to one Keyholder.
#[derive(Debug)]
struct To {
    host: HostId,
    last: u64,
    sum: Sum,
    open: Option<Open>,
    /// The batches that wait, with when each was closed.
    waiting: VecDeque<(u64, SystemTime)>,
}

/// The log, and what goes to Keyholder from it.
#[derive(Debug)]
pub struct Outbox {
    log: Log,
    /// The log's folder.
    dir: PathBuf,
    accounts: Vec<Account>,
    to: Option<To>,
}

/// The lines of a log file that are whole.
fn whole_lines(path: &Path) -> io::Result<impl Iterator<Item = io::Result<Vec<u8>>>> {
    let mut f = BufReader::new(records::open(path, OFlags::RDONLY)?);
    Ok(std::iter::from_fn(move || {
        let mut l = Vec::new();
        match f.read_until(b'\n', &mut l) {
            Err(e) => Some(Err(e)),
            Ok(_) if l.ends_with(b"\n") => Some(Ok(l)),
            Ok(_) => None,
        }
    }))
}

/// A mark in the log, if this line is one: its host and number.
fn mark(line: &[u8]) -> Option<(HostId, u64)> {
    #[derive(Deserialize)]
    struct Mark {
        what: String,
        host: HostId,
        number: u64,
    }
    let m: Mark = serde_json::from_slice(line).ok()?;
    (m.what == "batch").then_some((m.host, m.number))
}

/// What a line says that goes into a batch.
enum Old {
    Did(Event),
    File(Deed),
    Found(Found),
    Flood(Flooded),
}

fn old(line: &[u8]) -> Option<Old> {
    let mut v: serde_json::Value = serde_json::from_slice(line).ok()?;
    let what = v.as_object_mut()?.remove("what")?;
    match what.as_str()? {
        "did" => serde_json::from_value(v).ok().map(Old::Did),
        "file" => serde_json::from_value(v).ok().map(Old::File),
        "found" => serde_json::from_value(v).ok().map(Old::Found),
        "flood" => serde_json::from_value(v).ok().map(Old::Flood),
        _ => None,
    }
}

/// Whose an event is, and the other account that its login names, if any. The uid says who did it. A process whose login
/// was never set can choose one freely, so that only counts for uids that are no account's, such as root in an approved
/// run.
fn whose(accounts: &[Account], auid: u32, uid: u32) -> Option<(&Account, Option<&Account>)> {
    let login = accounts.iter().find(|a| a.uid == auid);
    let by_uid = accounts
        .iter()
        .find(|a| a.uid == uid)
        .or_else(|| accounts.iter().find(|a| a.has_uid(uid)));
    match by_uid {
        Some(a) => Some((a, login.filter(|l| l.uid != a.uid))),
        None => login.map(|a| (a, None)),
    }
}

impl To {
    /// Adds one event to the batch.
    fn count(&mut self, e: &Event, accounts: &[Account]) {
        let o = self.open.get_or_insert_with(|| Open::new(e.at));
        o.reach(e.at);
        let Some((a, login)) = whose(accounts, e.auid, e.uid) else {
            o.more += 1;
            return;
        };
        let mut r = Ran::new(
            e.at,
            &a.name,
            &e.exe,
            &e.args,
            e.uid == 0 || e.euid == 0,
            e.key == KEY_RING,
        );
        r.cut |= e.cut;
        r.login = login.map(|l| l.name.clone());
        o.start(r);
    }

    /// Whether the same was done in this batch already, and counts it then.
    fn again(&mut self, d: &Deed) -> bool {
        let Some(o) = &mut self.open else {
            return false;
        };
        let Some(at) = o.known.get(&same(d)) else {
            return false;
        };
        match at {
            Some(i) => o.files[*i].times = o.files[*i].times.saturating_add(1),
            None => o.more_files += 1,
        }
        o.reach(d.at);
        true
    }

    /// Adds something that was done with a file.
    fn file(&mut self, d: &Deed, accounts: &[Account]) {
        let o = self.open.get_or_insert_with(|| Open::new(d.at));
        o.reach(d.at);
        let (account, login) = whose(accounts, d.auid, d.uid).unzip();
        let at = o.list(Touched {
            at: d.at,
            times: 1,
            account: account.map(|a| a.name.clone()),
            loan: d.loan,
            action: d.action,
            path: d.path.clone(),
            to: d.to.clone(),
            program: d.program.clone(),
            size: None,
            cut: d.cut,
            root: d.uid == 0 || d.euid == 0,
            login: login.flatten().map(|l| l.name.clone()),
            refused: d.refused,
        });
        if o.known.len() < MOST_KNOWN {
            o.known.insert(same(d), at);
        }
    }

    /// Adds that an account made very many refused tries.
    fn flood(&mut self, f: &Flooded) {
        let o = self.open.get_or_insert_with(|| Open::new(f.at));
        o.reach(f.at);
        for loan in &f.loans {
            if let Some(x) = o.floods.iter_mut().find(|x| x.loan == *loan) {
                x.tries = x.tries.saturating_add(f.tries);
            } else if o.floods.len() < MAX_ROWS {
                o.floods.push(Flood {
                    loan: *loan,
                    tries: f.tries,
                });
            }
        }
    }

    /// Adds what a look found. If a record explains it, that has a row already, which only gets the size.
    fn found(&mut self, f: &Found) {
        let size = f.now.as_ref().map(|c| c.size);
        if f.program.is_some() {
            let rows = self.open.iter_mut().flat_map(|o| &mut o.files);
            for r in rows.filter(|r| r.loan == f.loan && r.path == f.path) {
                if r.refused.is_none()
                    && matches!(r.action, FileAction::Created | FileAction::Written)
                {
                    r.size = size;
                }
            }
            return;
        }
        let o = self.open.get_or_insert_with(|| Open::new(f.at));
        o.reach(f.at);
        o.list(Touched {
            at: f.at,
            times: 1,
            account: None,
            loan: f.loan,
            action: f.action,
            path: f.path.clone(),
            to: None,
            program: String::new(),
            size,
            cut: false,
            root: false,
            login: None,
            refused: None,
        });
    }
}

/// What tells one thing from another, without the time and the process.
fn same(d: &Deed) -> Deed {
    Deed {
        at: 0,
        serial: 0,
        pid: 0,
        ppid: 0,
        ..d.clone()
    }
}

impl Outbox {
    /// Opens the log in `dir`.
    ///
    /// # Errors
    ///
    /// The folders can't be made.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let log = Log::open(dir)?;
        match DirBuilder::new().mode(0o700).create(dir.join("out")) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        Ok(Self {
            log,
            dir: dir.to_owned(),
            accounts: Vec::new(),
            to: None,
        })
    }

    fn waits_at(&self, number: u64) -> PathBuf {
        self.dir.join("out").join(format!("{number}.json"))
    }

    fn last_file(&self) -> PathBuf {
        self.dir.join("sent.json")
    }

    /// Removes files of the log that are too old or too many.
    ///
    /// # Errors
    ///
    /// As [`Log::prune`].
    pub fn prune(&self) -> io::Result<()> {
        self.log.prune()
    }

    /// Adds a line to the log, and what it says to the batch.
    ///
    /// # Errors
    ///
    /// As [`Log::add`].
    pub fn add(&mut self, line: &Line<'_>) -> io::Result<()> {
        let text = self.log.add(line)?;
        if let Some(to) = &mut self.to {
            to.sum.hash.update(&text);
            match line {
                Line::Did(e) => to.count(e, &self.accounts),
                Line::File(d) => to.file(d, &self.accounts),
                Line::Found(f) => to.found(f),
                Line::Flood(f) => to.flood(f),
                _ => {}
            }
        }
        Ok(())
    }

    /// Adds something that was done with a file, or counts it if the same was done in this batch before.
    ///
    /// # Errors
    ///
    /// As [`Log::add`].
    pub fn file(&mut self, d: &Deed) -> io::Result<()> {
        if self.to.as_mut().is_some_and(|t| t.again(d)) {
            return Ok(());
        }
        self.add(&Line::File(d))
    }

    /// Puts everything on the disk, and closes a batch that is due. Returns whether it closed one.
    ///
    /// # Errors
    ///
    /// Something can't be written.
    pub fn sync(&mut self) -> io::Result<bool> {
        self.log.sync()?;
        let due = self.to.as_ref().is_some_and(|t| {
            t.waiting.len() < MOST && t.open.as_ref().is_some_and(|o| o.since.elapsed() >= EVERY)
        });
        if due {
            self.close()?;
        }
        Ok(due)
    }

    /// Closes the batch, if there is anything in it.
    ///
    /// # Errors
    ///
    /// It can't be written. Then what was in it is only in the log.
    pub fn close(&mut self) -> io::Result<()> {
        let Some(to) = &mut self.to else {
            return Ok(());
        };
        let Some(o) = to.open.take() else {
            return Ok(());
        };
        let sum = std::mem::replace(&mut to.sum, Sum::new()?);
        let (host, number) = (to.host, to.last + 1);
        let batch = Batch {
            number,
            from: o.from,
            to: o.to,
            ran: o.ran,
            more: o.more,
            files: o.files,
            more_files: o.more_files,
            floods: o.floods,
            record_sha256: hex(&sum.hash.finalize()),
        };
        self.log.sync()?;
        let path = self.waits_at(number);
        let done = records::replace(&path, &serde_json::to_vec(&batch)?)
            .and_then(|()| self.mark(host, number, &sum.salt, &batch.record_sha256));
        if let Err(e) = done {
            // Without its mark it must not be sent, or its number would be used twice.
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        if let Some(to) = &mut self.to {
            to.last = number;
            to.waiting.push_back((number, SystemTime::now()));
        }
        Ok(())
    }

    fn mark(&mut self, host: HostId, number: u64, salt: &str, sha256: &str) -> io::Result<()> {
        let at = now_ms();
        self.log.add(&Line::Batch {
            at,
            host,
            number,
            salt,
            sha256,
        })?;
        self.log.sync()?;
        records::replace(
            &self.last_file(),
            &serde_json::to_vec(&Last { host, number })?,
        )
    }

    /// Says whose activity this is and which Keyholder it goes to. For a new Keyholder it starts from nothing: what
    /// was done before is only on this machine.
    ///
    /// # Errors
    ///
    /// The disk can't be read or written.
    pub(super) fn belongs(&mut self, host: HostId, accounts: &[Account]) -> io::Result<()> {
        accounts.clone_into(&mut self.accounts);
        if self.to.as_ref().is_some_and(|t| t.host == host) {
            return Ok(());
        }
        self.to = None;
        self.log.sync()?;
        let kept: Option<Last> = match records::open(&self.last_file(), OFlags::RDONLY) {
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            f => {
                let mut text = String::new();
                f?.read_to_string(&mut text)?;
                Some(serde_json::from_str(&text)?)
            }
        };
        let mut to = To {
            host,
            last: 0,
            sum: Sum::new()?,
            open: None,
            waiting: VecDeque::new(),
        };
        if let Some(l) = kept.filter(|l| l.host == host) {
            to.last = l.number;
            self.catch_up(&mut to)?;
        } else {
            for e in fs::read_dir(self.dir.join("out"))? {
                fs::remove_file(e?.path())?;
            }
            self.mark(host, 0, "", "")?;
        }
        self.to = Some(to);
        Ok(())
    }

    /// Finds the batches that wait, and puts the lines behind the last mark into a new one.
    fn catch_up(&self, to: &mut To) -> io::Result<()> {
        let mut files = self.log.files()?;
        files.sort_unstable();
        // The newest file with a mark, and the mark's place in it.
        let mut from = (0, None);
        for (i, f) in files.iter().enumerate().rev() {
            for (n, l) in whole_lines(f)?.enumerate() {
                if let Some((host, number)) = mark(&l?)
                    && host == to.host
                {
                    from = (i, Some(n));
                    to.last = to.last.max(number);
                }
            }
            if from.1.is_some() {
                break;
            }
        }
        for (i, f) in files.iter().enumerate().skip(from.0) {
            for (n, l) in whole_lines(f)?.enumerate() {
                let l = l?;
                if i == from.0 && from.1.is_some_and(|m| n <= m) {
                    continue;
                }
                to.sum.hash.update(&l);
                match old(&l) {
                    Some(Old::Did(e)) => to.count(&e, &self.accounts),
                    Some(Old::File(d)) => to.file(&d, &self.accounts),
                    Some(Old::Found(f)) => to.found(&f),
                    Some(Old::Flood(f)) => to.flood(&f),
                    None => {}
                }
            }
        }
        let mut waiting = Vec::new();
        for e in fs::read_dir(self.dir.join("out"))? {
            let e = e?;
            let number = e
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .and_then(|n| n.parse::<u64>().ok());
            match number {
                Some(n) if n <= to.last => waiting.push((n, e.metadata()?.modified()?)),
                // It broke off before the mark, or is no batch.
                _ => fs::remove_file(e.path())?,
            }
        }
        waiting.sort_unstable();
        to.waiting = waiting.into();
        Ok(())
    }

    /// The oldest batch that waits, if it goes to this Keyholder.
    ///
    /// # Errors
    ///
    /// It can't be read.
    pub fn next(&self, host: HostId) -> io::Result<Option<Batch>> {
        let first = self
            .to
            .as_ref()
            .filter(|t| t.host == host)
            .and_then(|t| t.waiting.front());
        let Some((n, _)) = first else {
            return Ok(None);
        };
        let f: File = records::open(&self.waits_at(*n), OFlags::RDONLY)?;
        Ok(Some(serde_json::from_reader(BufReader::new(f))?))
    }

    /// Keyholder has this one.
    ///
    /// # Errors
    ///
    /// It can't be removed. Then it is sent again, which does no harm.
    pub fn delivered(&mut self, host: HostId, number: u64) -> io::Result<()> {
        let path = self.waits_at(number);
        if let Some(to) = self.to.as_mut().filter(|t| t.host == host)
            && to.waiting.front().is_some_and(|(n, _)| *n == number)
        {
            fs::remove_file(path)?;
            to.waiting.pop_front();
        }
        Ok(())
    }

    /// How long the oldest batch has waited.
    #[must_use]
    pub fn waits(&self) -> Option<Duration> {
        let (_, since) = self.to.as_ref()?.waiting.front()?;
        // A clock that was set back must not make it look new for long, but there is nothing better to go by.
        Some(SystemTime::now().duration_since(*since).unwrap_or_default())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn host(n: u64) -> HostId {
        HostId::from_parts(n, [1; 10]).unwrap()
    }

    fn ai() -> Vec<Account> {
        vec![Account {
            name: "ai".to_owned(),
            uid: 1001,
            uids: vec![(100_000, 165_535)],
            gids: Vec::new(),
        }]
    }

    fn event(at: u64, uid: u32, args: &[&str]) -> Event {
        Event {
            at,
            uid,
            euid: uid,
            auid: u32::MAX,
            exe: "/bin/x".to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            ..Event::default()
        }
    }

    fn open(dir: &Path, h: u64) -> Outbox {
        let mut o = Outbox::open(dir).unwrap();
        o.belongs(host(h), &ai()).unwrap();
        o
    }

    fn all(o: &mut Outbox, h: u64) -> Vec<Batch> {
        let mut v = Vec::new();
        while let Some(b) = o.next(host(h)).unwrap() {
            b.check().unwrap();
            o.delivered(host(h), b.number).unwrap();
            v.push(b);
        }
        v
    }

    fn lines(b: &Batch) -> Vec<(&str, u32)> {
        b.ran.iter().map(|r| (r.line.as_str(), r.times)).collect()
    }

    /// The hash of a batch's lines, worked out from the log and its marks alone, as an owner could.
    fn from_the_log(dir: &Path, number: u64) -> (String, String) {
        let mut files = Log::open(dir).unwrap().files().unwrap();
        files.sort();
        let mut kept = Vec::new();
        for l in files.iter().flat_map(|f| whole_lines(f).unwrap()) {
            let l = l.unwrap();
            if let Some((_, n)) = mark(&l) {
                if n == number {
                    let v: serde_json::Value = serde_json::from_slice(&l).unwrap();
                    let salt = v["salt"].as_str().unwrap();
                    let sum = Sha256::new_with_prefix(salt).chain_update(&kept).finalize();
                    return (hex(&sum), v["sha256"].as_str().unwrap().to_owned());
                }
                kept.clear();
            } else {
                kept.extend(l);
            }
        }
        panic!("no mark for {number}");
    }

    #[test]
    fn repeats_are_counted_and_what_does_not_fit_is_a_number() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        assert!(!o.sync().unwrap());
        for i in 0..MAX_ROWS + 7 {
            o.add(&Line::Did(&event(9, 1001, &[&format!("n{i}")])))
                .unwrap();
        }
        o.add(&Line::Did(&event(3, 100_001, &["n0"]))).unwrap();
        // Of no account that is here.
        o.add(&Line::Did(&event(4, 7, &["other"]))).unwrap();
        o.close().unwrap();
        // Nothing more happened, so there is nothing to send.
        o.close().unwrap();
        let sent = all(&mut o, 1);
        let [b] = sent.as_slice() else {
            panic!("{sent:?}")
        };
        assert_eq!((b.number, b.from, b.to, b.more), (1, 3, 9, 58));
        assert_eq!(b.ran.len(), MAX_ROWS - FOR_RULES);
        assert_eq!(b.ran[0].times, 2);
        let (made, noted) = from_the_log(d.path(), 1);
        assert_eq!((&made, &noted), (&b.record_sha256, &b.record_sha256));
    }

    #[test]
    fn a_busy_minute_hides_nothing_from_the_rules() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        for i in 0..MAX_ROWS {
            o.add(&Line::Did(&event(9, 1001, &[&format!("n{i}")])))
                .unwrap();
        }
        // One rule can't use up what is kept for the others.
        for i in 0..MAX_ROWS {
            o.add(&Line::Did(&event(9, 1001, &["sudo", &format!("n{i}")])))
                .unwrap();
        }
        o.add(&Line::Did(&event(9, 1001, &["cat", ".ssh/id_rsa"])))
            .unwrap();
        o.close().unwrap();
        let sent = all(&mut o, 1);
        let b = &sent[0];
        let sudo = b.ran.iter().filter(|r| r.line.starts_with("sudo ")).count();
        assert_eq!(sudo, FOR_ONE_RULE);
        assert_eq!(b.ran.last().unwrap().line, "cat .ssh/id_rsa");
        assert_eq!(b.ran.len(), MAX_ROWS - FOR_RULES + FOR_ONE_RULE + 1);
        b.check().unwrap();
    }

    #[test]
    fn a_flood_reaches_keyholder_also_after_a_restart() {
        let d = tempfile::tempdir().unwrap();
        let loans: Vec<_> = (1..3)
            .map(|n| kh_core::id::FolderLoanId::from_parts(1, [n; 10]).unwrap())
            .collect();
        let flood = |at, tries| Flooded {
            at,
            uid: 1001,
            loans: loans.clone(),
            tries,
        };
        let mut o = open(d.path(), 1);
        o.add(&Line::Flood(&flood(5, 10_000))).unwrap();
        o.sync().unwrap();
        drop(o);
        let mut o = open(d.path(), 1);
        o.add(&Line::Flood(&flood(6, 7))).unwrap();
        o.close().unwrap();
        let sent = all(&mut o, 1);
        let got: Vec<_> = sent[0].floods.iter().map(|f| (f.loan, f.tries)).collect();
        assert_eq!(got, [(loans[0], 10_007), (loans[1], 10_007)]);
    }

    fn deed(at: u64, action: FileAction, path: &str) -> Deed {
        Deed {
            at,
            serial: at,
            loan: kh_core::id::FolderLoanId::from_parts(1, [1; 10]).unwrap(),
            action,
            path: path.to_owned(),
            to: None,
            program: "/bin/x".to_owned(),
            pid: 1,
            ppid: 1,
            auid: u32::MAX,
            uid: 1001,
            euid: 1001,
            cut: false,
            refused: None,
        }
    }

    fn found(path: &str, size: u64, program: Option<&str>) -> Found {
        Found {
            at: 9,
            loan: kh_core::id::FolderLoanId::from_parts(1, [1; 10]).unwrap(),
            action: FileAction::Written,
            path: path.to_owned(),
            was: None,
            now: Some(super::super::files::Content {
                size,
                sha256: Some("only-on-this-machine".to_owned()),
                copy: true,
            }),
            program: program.map(str::to_owned),
        }
    }

    #[test]
    fn nothing_crowds_out_a_try_of_what_was_left_out() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        for i in 0..MAX_ROWS {
            o.file(&deed(1, FileAction::Written, &format!("w{i}")))
                .unwrap();
        }
        let tried = Deed {
            refused: Some(Refused::LeftOut),
            ..deed(2, FileAction::Read, ".env")
        };
        o.file(&tried).unwrap();
        o.close().unwrap();
        let sent = all(&mut o, 1);
        let b = &sent[0];
        assert_eq!(b.files.len(), MAX_ROWS - FOR_LEFT_OUT + 1);
        assert_eq!(b.more_files, FOR_LEFT_OUT as u64);
        assert_eq!(b.files.last().unwrap().refused, Some(Refused::LeftOut));
        b.check().unwrap();
    }

    #[test]
    fn uses_of_files_are_written_once_and_counted_and_reading_leaves_room() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        for i in 0..400 {
            for _ in 0..2 {
                o.file(&deed(1, FileAction::Read, &format!("r{i}")))
                    .unwrap();
            }
        }
        for at in 2..5 {
            o.file(&deed(at, FileAction::Written, "w")).unwrap();
        }
        o.add(&Line::Found(&found("w", 7, Some("/bin/x")))).unwrap();
        o.add(&Line::Found(&found("theirs", 8, None))).unwrap();
        o.log.sync().unwrap();
        // It ends here, and goes on from the log.
        drop(o);
        let mut o = open(d.path(), 1);
        o.close().unwrap();
        let sent = all(&mut o, 1);
        let b = &sent[0];
        let row = |p: &str| b.files.iter().find(|f| f.path == p).unwrap();
        assert_eq!(b.files.len(), MOST_READ + 2);
        // After a restart, only what was written down counts.
        assert_eq!((b.more_files, row("r0").times), (400 - 250, 1));
        assert_eq!((row("w").times, row("w").size), (1, Some(7)));
        assert_eq!(
            (&row("theirs").account, row("theirs").size),
            (&None, Some(8))
        );
        assert!(!serde_json::to_string(b).unwrap().contains("only-on"));
        let (made, noted) = from_the_log(d.path(), 1);
        assert_eq!((&made, &noted), (&b.record_sha256, &b.record_sha256));

        for at in 2..5 {
            o.file(&deed(at, FileAction::Written, "w")).unwrap();
        }
        o.close().unwrap();
        let sent = all(&mut o, 1);
        assert_eq!((sent[0].files[0].times, sent[0].to), (3, 4));
    }

    #[test]
    fn a_root_command_belongs_to_the_account_that_asked() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        let mut e = event(1, 0, &["systemctl"]);
        e.auid = 1001;
        o.add(&Line::Did(&e)).unwrap();
        o.close().unwrap();
        let b = o.next(host(1)).unwrap().unwrap();
        assert!(b.ran[0].root && b.ran[0].account == "ai");
    }

    #[test]
    fn the_uid_says_who_did_it_and_another_login_shows() {
        let account = |name: &str, uid: u32| Account {
            name: name.to_owned(),
            uid,
            uids: vec![(uid * 100, uid * 100 + 9)],
            gids: Vec::new(),
        };
        let all = [account("one", 1001), account("two", 1002)];
        let names = |login, uid| {
            whose(&all, login, uid).map(|(a, l)| (a.name.as_str(), l.map(|l| l.name.as_str())))
        };
        assert_eq!(names(1002, 1001), Some(("one", Some("two"))));
        assert_eq!(names(1002, 100_105), Some(("one", Some("two"))));
        assert_eq!(names(1001, 1001), Some(("one", None)));
        assert_eq!(names(u32::MAX, 1002), Some(("two", None)));
        // Someone else's login is no account's.
        assert_eq!(names(1000, 1002), Some(("two", None)));
        assert_eq!(names(1002, 0), Some(("two", None)));
        assert_eq!(names(1000, 0), None);

        let d = tempfile::tempdir().unwrap();
        let mut o = Outbox::open(d.path()).unwrap();
        o.belongs(host(1), &all).unwrap();
        let mut e = event(1, 1001, &["x"]);
        o.add(&Line::Did(&e)).unwrap();
        e.auid = 1002;
        o.add(&Line::Did(&e)).unwrap();
        let mut f = deed(1, FileAction::Read, "a");
        o.file(&f).unwrap();
        f.auid = 1002;
        o.file(&f).unwrap();
        o.close().unwrap();
        let b = o.next(host(1)).unwrap().unwrap();
        b.check().unwrap();
        let two = [None, Some("two".to_owned())];
        let ran: Vec<_> = b.ran.iter().map(|r| r.login.clone()).collect();
        let files: Vec<_> = b.files.iter().map(|f| f.login.clone()).collect();
        assert_eq!((ran, files), (two.to_vec(), two.to_vec()));
        assert!(b.ran.iter().all(|r| r.account == "one"));
    }

    #[test]
    fn after_a_restart_nothing_is_missing_and_no_number_is_used_twice() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        o.add(&Line::Did(&event(1, 1001, &["one"]))).unwrap();
        o.close().unwrap();
        o.add(&Line::Did(&event(2, 1001, &["two"]))).unwrap();
        o.add(&Line::On { at: 3 }).unwrap();
        assert!(!o.sync().unwrap());
        // It ends here, in the middle of a line and of closing a batch.
        let newest = o.log.files().unwrap().into_iter().max().unwrap();
        drop(o);
        let mut text = fs::read(&newest).unwrap();
        text.extend(b"{\"what\":\"did\",\"ser");
        fs::write(&newest, text).unwrap();
        fs::write(d.path().join("out/2.json"), "{").unwrap();

        // Recording goes on before it is known whose it is.
        let mut o = Outbox::open(d.path()).unwrap();
        o.add(&Line::Did(&event(4, 1001, &["three"]))).unwrap();
        o.belongs(host(1), &ai()).unwrap();
        o.belongs(host(1), &ai()).unwrap();
        o.add(&Line::Did(&event(5, 1001, &["four"]))).unwrap();
        o.close().unwrap();
        assert!(o.waits().unwrap() < Duration::from_secs(60));
        // Not to any other Keyholder.
        assert_eq!(o.next(host(2)).unwrap(), None);
        let sent = all(&mut o, 1);
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].number, lines(&sent[0])), (1, vec![("one", 1)]));
        assert_eq!(
            (sent[1].number, lines(&sent[1])),
            (2, vec![("two", 1), ("three", 1), ("four", 1)])
        );
        assert_eq!(o.waits(), None);
        for b in &sent {
            let (made, noted) = from_the_log(d.path(), b.number);
            assert_eq!((&made, &noted), (&b.record_sha256, &b.record_sha256));
        }

        // The mark went away with an old file, and the number is still known.
        drop(o);
        for f in Log::open(d.path()).unwrap().files().unwrap() {
            fs::remove_file(f).unwrap();
        }
        let mut o = open(d.path(), 1);
        o.add(&Line::Did(&event(6, 1001, &["five"]))).unwrap();
        o.close().unwrap();
        assert_eq!(all(&mut o, 1)[0].number, 3);
    }

    #[test]
    fn another_keyholder_gets_nothing_from_before() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        o.add(&Line::Did(&event(1, 1001, &["one"]))).unwrap();
        o.close().unwrap();
        o.add(&Line::Did(&event(2, 1001, &["two"]))).unwrap();
        o.belongs(host(2), &ai()).unwrap();
        o.close().unwrap();
        assert_eq!(o.next(host(2)).unwrap(), None);
        o.add(&Line::Did(&event(3, 1001, &["three"]))).unwrap();
        drop(o);
        let mut o = open(d.path(), 2);
        o.close().unwrap();
        let sent = all(&mut o, 2);
        assert_eq!((sent[0].number, lines(&sent[0])), (1, vec![("three", 1)]));
        assert_eq!(sent.len(), 1);
    }

    #[test]
    fn a_batch_that_cannot_be_written_is_not_sent_and_the_next_one_is() {
        let d = tempfile::tempdir().unwrap();
        let mut o = open(d.path(), 1);
        o.add(&Line::Did(&event(1, 1001, &["one"]))).unwrap();
        fs::remove_dir(d.path().join("out")).unwrap();
        assert!(o.close().is_err());
        fs::create_dir(d.path().join("out")).unwrap();
        o.add(&Line::Did(&event(2, 1001, &["two"]))).unwrap();
        o.close().unwrap();
        let sent = all(&mut o, 1);
        assert_eq!((sent[0].number, lines(&sent[0])), (1, vec![("two", 1)]));
    }
}
