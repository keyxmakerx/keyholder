//! Delivered values, from the owner's tap until they are gone: writing one, looking after it, and removing it.
//!
//! What is about to be written is on the disk first, so a crash in the middle is undone at the next start. A delivery stands
//! also while the helper doesn't run or Keyholder can't be reached, because a service needs its value to start.

use super::{Around, Found, ReaderId, Refusal, Systemd, every_ai, no_systemd, unclear};
use crate::account::{self, uid_of};
use crate::folders::private;
use crate::folders::walk::open_real;
use crate::program::hex;
use crate::recording::files::Files;
use crate::recording::reads::Watched;
use crate::records::{Approval, gone_is_fine, open as open_own, replace, sync_dir};
use crate::service::{Net, random};
use crate::trust::TrustFile;
use crate::wire::{Call, DeliveryReport, Reply};
use kh_core::id::DeliveryId;
use kh_core::root::Section;
use kh_core::root::delivery::{DELIVERY_VERSION, DeliveryDoc, DeliveryRule, Reader, Target};
use kh_core::root::talk::Delivered;
use kh_seal::{OneTimeKey, Purpose};
use rustix::fs::{AtFlags, Gid, Mode, OFlags, Uid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

/// How often a delivery is looked at again, in seconds.
const CHECK_EVERY: u64 = 30;
/// For how long it may stay unclear whether a delivery is still right, in seconds. Such as while the owner changes the unit.
const UNCLEAR: u64 = 5 * 60;
/// How long to wait before a removal that failed is tried again.
const AGAIN: u64 = 30;
/// The least time between two reports of the same reader.
const READ_AGAIN: u64 = 60 * 60;

/// What a delivery's file holds. Nothing of the value, not even its hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// The document's exact text.
    delivery: String,
    approval: Approval,
    /// Whether it was written wholly. If not, a crash came in between.
    written: bool,
}

#[derive(Debug, Clone)]
struct Stands {
    doc: DeliveryDoc,
    /// Why it must go.
    stop: Option<String>,
    not_before: u64,
    checked: u64,
    /// Since when it can't be told whether it is still right.
    unclear: Option<u64>,
    /// Keyholder was told that something is left.
    stuck: bool,
}

impl Stands {
    fn new(doc: DeliveryDoc) -> Self {
        Self {
            doc,
            stop: None,
            not_before: 0,
            checked: 0,
            unclear: None,
            stuck: false,
        }
    }
}

#[derive(Debug, Default)]
struct State {
    stands: BTreeMap<DeliveryId, Stands>,
    /// When each reader was told of last.
    read: BTreeMap<(DeliveryId, u32), u64>,
    unsent: VecDeque<Call>,
}

/// All deliveries to this machine's services.
#[derive(Debug)]
pub struct Deliveries {
    /// One file for each delivery that stands, and one for each end that Keyholder hasn't heard of. Only root can enter.
    records: PathBuf,
    /// `None` if there is no systemd here.
    systemd: Option<Systemd>,
    /// Who reads the values.
    files: Arc<Files>,
    /// Seconds since the boot.
    clock: fn() -> u64,
    state: Mutex<State>,
    /// Held while anything is written, removed or checked.
    turn: Mutex<()>,
}

fn unlocked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn list(records: &Path, what: &str) -> io::Result<Vec<DeliveryId>> {
    let dir = match fs::read_dir(records) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        d => d?,
    };
    let mut all = Vec::new();
    for e in dir {
        let name = e?.file_name();
        let id = (name.to_str())
            .and_then(|n| n.strip_suffix(what)?.strip_suffix('.'))
            .and_then(|n| DeliveryId::parse(n).ok());
        all.extend(id);
    }
    all.sort_unstable();
    Ok(all)
}

fn file(records: &Path, id: DeliveryId, what: &str) -> PathBuf {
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
    match path.parent() {
        Some(d) if d.is_dir() => sync_dir(d),
        _ => Ok(()),
    }
}

/// Removes a value. No link on the way is followed, since a delivery may have to go exactly because someone else can change
/// a folder on the way by now.
fn remove_value(path: &Path) -> io::Result<()> {
    let bad = || io::Error::from(ErrorKind::InvalidInput);
    let (Some(dir), Some(name)) = (path.parent().and_then(Path::to_str), path.file_name()) else {
        return Err(bad());
    };
    let dir = match open_real(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        d => d?,
    };
    gone_is_fine(rustix::fs::unlinkat(&dir, name, AtFlags::empty()).map_err(io::Error::from))?;
    let dir = rustix::fs::openat(
        &dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    File::from(dir).sync_all()
}

/// Every delivery that stands, as its file has it.
///
/// # Errors
///
/// A file can't be read.
pub fn all(records: &Path) -> io::Result<Vec<(DeliveryId, DeliveryDoc)>> {
    Ok(all_kept(records)?
        .into_iter()
        .map(|(doc, _)| (doc.id, doc))
        .collect())
}

/// The files that hold a value of the rule of this name, which are no reason against it.
///
/// # Errors
///
/// A record can't be read.
pub fn ours(records: &Path, systemd: &Systemd, name: &str) -> io::Result<Vec<String>> {
    let all = all(records)?
        .into_iter()
        .filter(|(_, d)| d.delivery == name);
    Ok(all
        .map(|(_, d)| systemd.kept(name, &d.rule).display().to_string())
        .collect())
}

fn all_kept(records: &Path) -> io::Result<Vec<(DeliveryDoc, bool)>> {
    let mut all = Vec::new();
    for id in list(records, "delivery")? {
        if let Some(k) = read::<Kept>(&file(records, id, "delivery"))? {
            let doc = DeliveryDoc::parse(&k.delivery).map_err(io::Error::other)?;
            all.push((doc, k.written));
        }
    }
    Ok(all)
}

/// Asks the service to remove a delivery, for the owner at the console. It looks for this about once a second.
///
/// # Errors
///
/// It can't be written.
pub fn ask_to_remove(records: &Path, id: DeliveryId) -> io::Result<()> {
    write(&file(records, id, "stop"), &"console")
}

/// Writes a file whole or not at all, with its owner and rights from the start. The folder is opened with no link on the
/// way, and nothing is ever written through a name that someone could swap.
fn put(path: &Path, bytes: &[u8], owner: (u32, u32), mode: u32) -> io::Result<()> {
    let bad = || io::Error::from(ErrorKind::InvalidInput);
    let (dir, name) = (
        path.parent().ok_or_else(bad)?,
        path.file_name().ok_or_else(bad)?,
    );
    let dir = open_real(dir.to_str().ok_or_else(bad)?)?;
    let tmp = format!(".keyholder-{}", hex(&random::<8>()?));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut f = File::from(rustix::fs::openat(&dir, &tmp, flags, Mode::empty())?);
    let r = || -> io::Result<()> {
        f.write_all(bytes)?;
        rustix::fs::fchown(
            &f,
            Some(Uid::from_raw(owner.0)),
            Some(Gid::from_raw(owner.1)),
        )?;
        rustix::fs::fchmod(&f, Mode::from_raw_mode(mode))?;
        f.sync_all()?;
        rustix::fs::renameat(&dir, &tmp, &dir, name)?;
        Ok(())
    }();
    if r.is_err() {
        let _ = rustix::fs::unlinkat(&dir, &tmp, AtFlags::empty());
    }
    r?;
    sync_dir(path.parent().ok_or_else(bad)?)
}

/// Lets `program` read `input`, and returns what it prints.
fn pipe(program: &Path, args: &[&str], input: &[u8]) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .map_or(Ok(()), |mut to| to.write_all(input));
    let out = child.wait_with_output()?;
    sent?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err(io::Error::other(format!("{} failed", program.display())));
    }
    Ok(out.stdout)
}

impl Systemd {
    /// Where the helper keeps the value of the rule of this name.
    fn kept(&self, name: &str, rule: &DeliveryRule) -> PathBuf {
        match &rule.to {
            Target::Credential { .. } => self.credstore.join(name),
            Target::File { path, .. } => PathBuf::from(path),
        }
    }

    fn dropin(&self, name: &str, rule: &DeliveryRule) -> PathBuf {
        self.dropins
            .join(format!("{}.d", rule.service))
            .join(format!("60-keyholder-{name}.conf"))
    }

    fn reload(&self) -> Result<(), Refusal> {
        self.run(&self.systemctl, &["daemon-reload"]).map(|_| ())
    }

    fn store(
        &self,
        doc: &DeliveryDoc,
        value: &[u8],
        reader: Option<ReaderId>,
    ) -> Result<(), Refusal> {
        let no =
            |e: io::Error| Refusal::new("cannot_write", format!("the value can't be written: {e}"));
        let at = self.kept(&doc.delivery, &doc.rule);
        let Target::Credential { name } = &doc.rule.to else {
            let (owner, mode) = match reader {
                Some(ReaderId::User(u)) => ((u, 0), 0o400),
                Some(ReaderId::Group(g)) => ((0, g), 0o440),
                None => ((0, 0), 0o400),
            };
            return put(&at, value, owner, mode).map_err(no);
        };
        if let Some(d) = self.credstore.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(d)
                .map_err(no)?;
        }
        private(&self.credstore).map_err(no)?;
        let (how, sealed) = match &self.creds {
            Some(creds) if doc.encrypted => {
                let name = format!("--name={name}");
                let args = ["encrypt", name.as_str(), "-", "-"];
                (
                    "LoadCredentialEncrypted",
                    pipe(creds, &args, value).map_err(no)?,
                )
            }
            _ => ("LoadCredential", Vec::new()),
        };
        let bytes = if sealed.is_empty() { value } else { &sealed };
        put(&at, bytes, (0, 0), 0o400).map_err(no)?;
        let text = format!(
            "# Written by kh-hostd for the delivery {}, which the owner approved. Take it back in Keyholder, or with\n\
             # kh-hostd delivery end {}\n[Service]\n{how}={name}:{}\n",
            doc.delivery,
            doc.id,
            at.display()
        );
        let dropin = self.dropin(&doc.delivery, &doc.rule);
        if let Some(d) = dropin.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(d)
                .map_err(no)?;
        }
        put(&dropin, text.as_bytes(), (0, 0), 0o644).map_err(no)?;
        self.reload()
    }

    /// Removes the value and the drop-in. A service that runs still knows the value.
    fn clear(&self, name: &str, rule: &DeliveryRule) -> io::Result<()> {
        let value = remove_value(&self.kept(name, rule));
        if matches!(rule.to, Target::File { .. }) {
            return value;
        }
        let dropin = self.dropin(name, rule);
        let had = dropin.symlink_metadata().is_ok();
        remove(&dropin)?;
        if let Some(d) = dropin.parent() {
            // Only if nothing else is in it.
            let _ = fs::remove_dir(d);
        }
        value?;
        if had {
            self.reload().map_err(|e| io::Error::other(e.message))?;
        }
        Ok(())
    }

    /// Whether everything that a delivery put there still is.
    fn is_there(&self, name: &str, rule: &DeliveryRule) -> bool {
        let there = |p: &Path| p.symlink_metadata().is_ok_and(|m| m.is_file());
        there(&self.kept(name, rule))
            && (matches!(rule.to, Target::File { .. }) || there(&self.dropin(name, rule)))
    }
}

/// Where the service finds the value, in words.
fn place(rule: &DeliveryRule) -> String {
    match &rule.to {
        Target::Credential { name } => format!("$CREDENTIALS_DIRECTORY/{name}"),
        Target::File { path, .. } => path.clone(),
    }
}

/// Who may read the value without anyone being told.
fn readers(doc: &DeliveryDoc) -> io::Result<BTreeSet<u32>> {
    let mut all = BTreeSet::from([0, doc.service.uid]);
    match &doc.rule.to {
        Target::File {
            reader: Reader::User(u),
            ..
        } => all.extend(uid_of(u).map_err(io::Error::other)?),
        // A service that starts as root often hands its work to a user of that group.
        Target::File {
            reader: Reader::Group(g),
            ..
        } if doc.service.uid == 0 => {
            let gid = account::gid_of(g)?;
            let passwd = fs::read_to_string("/etc/passwd")?;
            all.extend(passwd.lines().filter_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.get(3)?.parse().ok() == gid).then(|| f.get(2)?.parse::<u32>().ok())?
            }));
        }
        _ => {}
    }
    Ok(all)
}

impl Deliveries {
    /// Takes up what stands. What an earlier helper left half written is removed.
    ///
    /// # Errors
    ///
    /// The records can't be read or written.
    pub fn start(
        records: PathBuf,
        systemd: Option<Systemd>,
        files: Arc<Files>,
        clock: fn() -> u64,
    ) -> io::Result<Self> {
        if let Some(state) = records.parent() {
            private(state)?;
        }
        private(&records)?;
        let mut state = State::default();
        for (doc, written) in all_kept(&records)? {
            // It was over, and the crash came before its file was gone. Its place may hold a newer value by now.
            if file(&records, doc.id, "ended").exists() {
                remove(&file(&records, doc.id, "delivery"))?;
                continue;
            }
            let mut s = Stands::new(doc);
            if !written {
                s.stop = Some("helper_restarted".to_owned());
            }
            state.stands.insert(s.doc.id, s);
        }
        let d = Self {
            records,
            systemd,
            files,
            clock,
            state: Mutex::new(state),
            turn: Mutex::new(()),
        };
        d.watch();
        Ok(d)
    }

    fn file(&self, id: DeliveryId, what: &str) -> PathBuf {
        file(&self.records, id, what)
    }

    fn systemd(&self) -> Result<&Systemd, Refusal> {
        self.systemd.as_ref().ok_or_else(no_systemd)
    }

    /// Tells the recorder which files to watch.
    fn watch(&self) {
        let Some(systemd) = &self.systemd else { return };
        let docs: Vec<DeliveryDoc> = {
            let s = unlocked(&self.state);
            s.stands.values().map(|s| s.doc.clone()).collect()
        };
        let mut all = BTreeMap::new();
        for d in docs {
            let path = systemd.kept(&d.delivery, &d.rule);
            let watched = readers(&d).map(|readers| Watched {
                path: path.display().to_string(),
                readers,
            });
            match watched {
                Ok(w) => {
                    all.insert(d.id, w);
                }
                Err(e) => eprintln!("kh-hostd: reads of {} can't be watched: {e}", d.id),
            }
        }
        self.files.watch_reads(all);
    }

    /// Looks whether the rule of this name can be delivered now, for the account that asks and all others.
    fn look(
        &self,
        trust: &TrustFile,
        lent: &[String],
        name: &str,
        rule: &DeliveryRule,
    ) -> Result<Found, Refusal> {
        let systemd = self.systemd()?;
        let t = trust.with(|t| t.clone()).map_err(unclear)?;
        let ais = every_ai(&t, &t.section())?;
        let ours: Vec<String> = unlocked(&self.state)
            .stands
            .values()
            .filter(|s| s.doc.delivery == name)
            .map(|s| systemd.kept(name, &s.doc.rule).display().to_string())
            .collect();
        let a = Around {
            ais: &ais,
            lent,
            ours: &ours,
        };
        systemd.look(name, rule, a)
    }

    /// Writes the document for a request that `account` may make. `key` is the one that the value will be sealed to.
    ///
    /// # Errors
    ///
    /// Returns why nothing is delivered.
    pub fn write_doc(
        &self,
        trust: &TrustFile,
        lent: &[String],
        (id, account): (DeliveryId, &str),
        name: &str,
        key: &OneTimeKey,
    ) -> Result<DeliveryDoc, Refusal> {
        let _turn = unlocked(&self.turn);
        let t = trust.with(|t| t.clone()).map_err(unclear)?;
        let section = t.section();
        let not_listed = || {
            Refusal::new(
                "delivery_not_allowed",
                "the owner's rules don't let this account ask for that. See: kh deliver list",
            )
        };
        let grant = section.accounts.get(account).ok_or_else(not_listed)?;
        let rule = (section.deliveries.get(name))
            .filter(|_| grant.deliveries.contains(name))
            .ok_or_else(not_listed)?;
        let found = self.look(trust, lent, name, rule)?;
        let doc = DeliveryDoc {
            v: DELIVERY_VERSION,
            id,
            host: section.host,
            nonce: hex(&random::<32>().map_err(unclear)?),
            account: account.to_owned(),
            uid: *t.accounts().get(account).ok_or_else(not_listed)?,
            identity: grant.identity,
            serial: section.serial,
            delivery: name.to_owned(),
            rule: rule.clone(),
            service: found.service,
            encrypted: found.encrypted,
            seal_to: hex(key.public()),
        };
        doc.check(&section)
            .map_err(|e| Refusal::new(e.rule(), e.to_string()))?;
        Ok(doc)
    }

    /// Every check again, and then the value is fetched and written. `fetch` returns what the broker sealed. Whatever goes
    /// wrong ends the request, and Keyholder hears of it.
    ///
    /// # Errors
    ///
    /// Returns why nothing was delivered.
    pub fn deliver(
        &self,
        trust: &TrustFile,
        lent: &[String],
        doc: DeliveryDoc,
        approval: Approval,
        key: OneTimeKey,
        fetch: &mut dyn FnMut() -> Result<Vec<u8>, Refusal>,
    ) -> Result<Delivered, Refusal> {
        let _turn = unlocked(&self.turn);
        let (id, name, rule) = (doc.id, doc.delivery.clone(), doc.rule.clone());
        let r = self.try_deliver(trust, lent, doc, approval, key, fetch);
        match r {
            Ok(restarted) => {
                unlocked(&self.state)
                    .unsent
                    .push_back(Call::DeliveryReport {
                        id,
                        report: DeliveryReport::Written { restarted },
                    });
                Ok(delivered(Some(id), &name, &rule))
            }
            Err(e) => {
                let stands = {
                    let mut s = unlocked(&self.state);
                    let one = s.stands.get_mut(&id);
                    one.map(|s| s.stop = Some(e.rule.to_owned())).is_some()
                };
                if stands {
                    self.end(id);
                } else if let Err(e) = self.write_end(id, e.rule) {
                    eprintln!("kh-hostd: the end of {id} could not be written down: {e}");
                }
                Err(e)
            }
        }
    }

    fn try_deliver(
        &self,
        trust: &TrustFile,
        lent: &[String],
        doc: DeliveryDoc,
        approval: Approval,
        key: OneTimeKey,
        fetch: &mut dyn FnMut() -> Result<Vec<u8>, Refusal>,
    ) -> Result<bool, Refusal> {
        trust
            .with(|t| t.check_delivery(&doc, &approval))
            .map_err(unclear)?
            .map_err(|e| Refusal::new("approval_not_valid", e.to_string()))?;
        let systemd = self.systemd()?;
        // One of a rule that changed goes first, since its value may lie elsewhere.
        for old in self.of_rule(&doc.delivery) {
            if old.rule != doc.rule {
                self.stop(old.id, "rules_changed");
                self.end(old.id);
            }
        }
        let found = self.look(trust, lent, &doc.delivery, &doc.rule)?;
        let (a, b) = (&found.service, &doc.service);
        if (a.uid, &a.user, &a.groups, &a.unit, &a.programs)
            != (b.uid, &b.user, &b.groups, &b.unit, &b.programs)
            || found.encrypted != doc.encrypted
        {
            return Err(Refusal::new(
                "service_changed_since",
                format!(
                    "{} isn't as it was when the owner was asked",
                    doc.rule.service
                ),
            ));
        }

        let sealed = fetch()?;
        let text = doc.text();
        let purpose = Purpose {
            host: doc.host,
            delivery: doc.id,
            document: &text,
        };
        let value: Zeroizing<Vec<u8>> = key
            .open(purpose, &sealed)
            .map_err(|e| Refusal::new("fetch_failed", e.to_string()))?;
        let no =
            |e: io::Error| Refusal::new("cannot_write", format!("the value can't be written: {e}"));
        let mut kept = Kept {
            delivery: text.clone(),
            approval,
            written: false,
        };
        write(&self.file(doc.id, "delivery"), &kept).map_err(no)?;
        let olds = self.of_rule(&doc.delivery);
        unlocked(&self.state)
            .stands
            .insert(doc.id, Stands::new(doc.clone()));
        // Before anyone could read it.
        self.watch();
        systemd.store(&doc, &value, found.reader)?;
        kept.written = true;
        write(&self.file(doc.id, "delivery"), &kept).map_err(no)?;
        // The old value was in the same place, so only its record is left.
        for old in olds {
            self.write_end(old.id, "replaced").map_err(no)?;
            unlocked(&self.state).stands.remove(&old.id);
        }
        self.watch();
        if !doc.rule.restart {
            return Ok(false);
        }
        // It isn't started if it doesn't run, and nobody waits for it.
        match systemd.run(
            &systemd.systemctl,
            &["try-restart", "--no-block", "--", &doc.rule.service],
        ) {
            Ok(_) => Ok(true),
            Err(e) => {
                eprintln!(
                    "kh-hostd: {} has its value but didn't restart: {}",
                    doc.rule.service, e.message
                );
                Ok(false)
            }
        }
    }

    fn of_rule(&self, name: &str) -> Vec<DeliveryDoc> {
        let s = unlocked(&self.state);
        s.stands
            .values()
            .filter(|s| s.doc.delivery == name)
            .map(|s| s.doc.clone())
            .collect()
    }

    fn stop(&self, id: DeliveryId, why: &str) {
        if let Some(s) = unlocked(&self.state).stands.get_mut(&id) {
            s.stop.get_or_insert(why.to_owned());
        }
    }

    /// What an account may ask for, and what stands.
    ///
    /// # Errors
    ///
    /// The rules can't be read.
    pub fn list(&self, trust: &TrustFile, account: &str) -> io::Result<Vec<Delivered>> {
        let section: Section = trust.with(|t| t.section())?;
        let Some(grant) = section.accounts.get(account) else {
            return Ok(Vec::new());
        };
        Ok(section
            .deliveries
            .iter()
            .filter(|(name, _)| grant.deliveries.contains(*name))
            .map(|(name, rule)| {
                let id = self.of_rule(name).first().map(|d| d.id);
                delivered(id, name, rule)
            })
            .collect())
    }

    /// Notes for good that a delivery is over. Its own file goes last.
    fn write_end(&self, id: DeliveryId, why: &str) -> io::Result<()> {
        let report = DeliveryReport::Removed {
            why: why.to_owned(),
        };
        write(&self.file(id, "ended"), &report)?;
        remove(&self.file(id, "stop"))?;
        remove(&self.file(id, "delivery"))
    }

    /// Removes a delivery that has to go. The caller has the turn.
    fn end(&self, id: DeliveryId) {
        let Some(s) = unlocked(&self.state).stands.get(&id).cloned() else {
            return;
        };
        let why = s.stop.as_deref().unwrap_or("taken_back");
        let r = self
            .systemd()
            .map_err(|e| io::Error::other(e.message))
            .and_then(|d| d.clear(&s.doc.delivery, &s.doc.rule))
            .and_then(|()| self.write_end(id, why));
        match r {
            Ok(()) => {
                eprintln!("kh-hostd: the delivery {id} was removed: {why}");
                let mut state = unlocked(&self.state);
                state.stands.remove(&id);
                state.read.retain(|(d, _), _| *d != id);
                drop(state);
                self.watch();
            }
            Err(e) => {
                eprintln!("kh-hostd: the delivery {id} can't be removed wholly: {e}");
                let mut state = unlocked(&self.state);
                let Some(s) = state.stands.get_mut(&id) else {
                    return;
                };
                s.not_before = (self.clock)() + AGAIN;
                if !std::mem::replace(&mut s.stuck, true) {
                    let report = DeliveryReport::Stuck;
                    state.unsent.push_back(Call::DeliveryReport { id, report });
                }
            }
        }
    }

    /// Removes what has to go, and looks at each delivery again now and then. It asks nobody but this machine. This has to
    /// happen about once a second.
    pub fn tick(&self, trust: &TrustFile, lent: &[String]) {
        let now = (self.clock)();
        for (id, uid) in self.files.strangers() {
            let mut s = unlocked(&self.state);
            if !s.stands.contains_key(&id)
                || s.read
                    .get(&(id, uid))
                    .is_some_and(|at| now < at + READ_AGAIN)
            {
                continue;
            }
            eprintln!(
                "kh-hostd: uid {uid} read the value of the delivery {id}, which isn't for it"
            );
            s.read.insert((id, uid), now);
            let report = DeliveryReport::ReadByOther { uid };
            s.unsent.push_back(Call::DeliveryReport { id, report });
        }
        let ids: Vec<DeliveryId> = unlocked(&self.state).stands.keys().copied().collect();
        for id in ids {
            // One at a time, so that a request isn't held up by all of them.
            let _turn = unlocked(&self.turn);
            if self.file(id, "stop").exists() {
                self.stop(id, "console");
            }
            let Some(s) = unlocked(&self.state).stands.get(&id).cloned() else {
                continue;
            };
            if s.stop.is_none() && (s.checked == 0 || now >= s.checked + CHECK_EVERY) {
                let wrong = self.wrong(trust, lent, &s.doc);
                let mut state = unlocked(&self.state);
                if let Some(s) = state.stands.get_mut(&id) {
                    s.checked = now;
                    match wrong {
                        None => s.unclear = None,
                        Some(e) => {
                            // The owner may be in the middle of changing the unit.
                            let passes = matches!(
                                e.rule,
                                "cannot_look" | "service_changed" | "no_such_service"
                            );
                            let since = *s.unclear.get_or_insert(now);
                            if !passes || now >= since + UNCLEAR {
                                eprintln!("kh-hostd: the delivery {id} has to go: {}", e.message);
                                s.stop = Some(e.rule.to_owned());
                            }
                        }
                    }
                }
            }
            let due = {
                let state = unlocked(&self.state);
                let s = state.stands.get(&id);
                s.is_some_and(|s| s.stop.is_some() && now >= s.not_before)
            };
            if due {
                self.end(id);
            }
        }
    }

    /// Why a delivery may not stand any longer.
    fn wrong(&self, trust: &TrustFile, lent: &[String], doc: &DeliveryDoc) -> Option<Refusal> {
        let section = match trust.with(|t| t.section()) {
            Ok(s) => s,
            Err(e) => return Some(unclear(e)),
        };
        let allowed = section.deliveries.get(&doc.delivery) == Some(&doc.rule)
            && (section.accounts.get(&doc.account)).is_some_and(|g| {
                g.identity == doc.identity && g.deliveries.contains(&doc.delivery)
            });
        if !allowed {
            return Some(Refusal::new(
                "rules_changed",
                "the owner's rules no longer allow it",
            ));
        }
        match self.systemd() {
            Ok(s) if !s.is_there(&doc.delivery, &doc.rule) => {
                return Some(Refusal::new("gone", "someone removed a part of it"));
            }
            Ok(_) => {}
            Err(e) => return Some(e),
        }
        match self.look(trust, lent, &doc.delivery, &doc.rule) {
            Ok(f) if f.service.uid != doc.service.uid => Some(Refusal::new(
                "service_has_another_user",
                format!("{} runs as {} now", doc.rule.service, f.service.user),
            )),
            Ok(_) => None,
            Err(e) => Some(e),
        }
    }

    /// Waits up to 25 seconds for what Keyholder wants gone. Returns whether it answered.
    pub fn follow(&self, net: &dyn Net) -> bool {
        // What is written while this waits isn't in the answer.
        let before: Vec<DeliveryId> = unlocked(&self.state).stands.keys().copied().collect();
        let work = match net.call(Call::DeliveryWork) {
            Reply::DeliveryWork { work } => work,
            Reply::No { code } if code == "unauthorized" => {
                before
                    .iter()
                    .for_each(|id| self.stop(*id, "machine_removed"));
                return false;
            }
            _ => return false,
        };
        for id in &before {
            let keep = work.iter().any(|t| t.id == *id && t.order == "keep");
            // One that Keyholder doesn't name is over as well.
            if !keep {
                self.stop(*id, "taken_back");
            }
        }
        for t in work {
            // It takes this one for delivered, and nothing is known of it here.
            let known = unlocked(&self.state).stands.contains_key(&t.id)
                || self.file(t.id, "ended").exists();
            let _turn = match self.turn.try_lock() {
                Ok(g) if !known => g,
                // It may be on its way in right now.
                _ => continue,
            };
            let known = unlocked(&self.state).stands.contains_key(&t.id);
            if !known && let Err(e) = self.write_end(t.id, "not_here") {
                eprintln!(
                    "kh-hostd: the end of {} could not be written down: {e}",
                    t.id
                );
            }
        }
        true
    }

    /// Tells Keyholder what it doesn't know. This has to happen about once a second too.
    pub fn tell(&self, net: &dyn Net) {
        loop {
            let Some(call) = unlocked(&self.state).unsent.front().cloned() else {
                break;
            };
            // A no won't become a yes.
            if !matches!(net.call(call), Reply::Done | Reply::No { .. }) {
                return;
            }
            unlocked(&self.state).unsent.pop_front();
        }
        let r = || -> io::Result<()> {
            for id in list(&self.records, "ended")? {
                if self.file(id, "delivery").exists() {
                    continue;
                }
                let at = self.file(id, "ended");
                let Some(report) = read(&at)? else { continue };
                if !matches!(
                    net.call(Call::DeliveryReport { id, report }),
                    Reply::Done | Reply::No { .. }
                ) {
                    return Ok(());
                }
                remove(&at)?;
            }
            Ok(())
        }();
        if let Err(e) = r {
            eprintln!("kh-hostd: what happened with deliveries can't be read: {e}");
        }
    }

    /// Removes one delivery, or all, while no service runs. Keyholder hears of it once it does.
    ///
    /// # Errors
    ///
    /// What is left.
    pub fn remove_now(&self, ids: &[DeliveryId]) -> io::Result<()> {
        let _turn = unlocked(&self.turn);
        for id in ids {
            self.stop(*id, "console");
            self.end(*id);
        }
        let s = unlocked(&self.state);
        let left: Vec<String> = (ids.iter())
            .filter(|id| s.stands.contains_key(*id))
            .map(ToString::to_string)
            .collect();
        if left.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "not removed wholly: {}",
                left.join(", ")
            )))
        }
    }
}

fn delivered(id: Option<DeliveryId>, name: &str, rule: &DeliveryRule) -> Delivered {
    Delivered {
        name: name.to_owned(),
        id,
        key_name: rule.key_name.clone(),
        service: rule.service.clone(),
        place: place(rule),
        restart: rule.restart,
    }
}

/// How long the threads that look after deliveries rest.
pub const REST: Duration = Duration::from_secs(1);
