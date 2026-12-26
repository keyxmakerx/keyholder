//! Delivered values, from the owner's tap until they are gone: writing one, looking after it, and removing it.
//!
//! What is about to be written is on the disk first, so a crash in the middle is undone at the next start. A delivery stands
//! also while the helper doesn't run or Keyholder can't be reached, because a service needs its value to start.

use super::place::{self, Held, Lost, Placed, put};
use super::{Around, Found, ReaderId, Refusal, Systemd, every_ai, no_systemd, unclear};
use crate::account::{self, MOST_READ, ask_with, uid_of};
use crate::folders::private;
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
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind, Read as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

/// How often a delivery is looked at again, in seconds.
const CHECK_EVERY: u64 = 30;
/// For how long it may stay unclear whether a delivery is still right, in seconds. Such as while the owner changes the unit.
const UNCLEAR: u64 = 5 * 60;
/// How long to wait before a removal that failed is tried again.
const AGAIN: u64 = 30;
/// How many deliveries may be on their way again at once. Each has a call to Keyholder waiting.
const MOST_RENEWING: usize = 32;
/// The least time between two reports of the same reader.
const READ_AGAIN: u64 = 60 * 60;

/// What a delivery's file holds. Nothing of the value, not even its hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// The document's exact text.
    delivery: String,
    approval: Approval,
    /// What the owner signed for this one and others, if it was delivered again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    list: Option<String>,
    /// What was written. If nothing is said of it, a crash came in between.
    placed: Option<Placed>,
    /// The owner was told that nobody knows where the value is, and has to look.
    #[serde(default)]
    lost: bool,
}

#[derive(Debug, Clone)]
struct Stands {
    doc: DeliveryDoc,
    /// The value's file, once it was written.
    held: Option<Arc<Held>>,
    placed: Option<Placed>,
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
            held: None,
            placed: None,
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
    /// The ones that a newer value is on its way for.
    renewing: BTreeSet<DeliveryId>,
}

/// Held while a newer value for this delivery is on its way.
#[derive(Debug)]
pub struct Renewing<'a>(&'a Deliveries, DeliveryId);

impl Drop for Renewing<'_> {
    fn drop(&mut self) {
        unlocked(&self.0.state).renewing.remove(&self.1);
    }
}

/// The owner's signature on a delivery.
#[derive(Debug, Clone)]
pub struct Tap {
    /// The signature.
    pub approval: Approval,
    /// What it covers, if that is this one and others, delivered again.
    pub list: Option<String>,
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

/// What a delivery's file is called until it is whole. After a crash, this says whose it is.
fn part(id: DeliveryId) -> String {
    format!(".keyholder-{id}")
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

fn all_kept(records: &Path) -> io::Result<Vec<(DeliveryDoc, Option<Placed>)>> {
    let mut all = Vec::new();
    for id in list(records, "delivery")? {
        if let Some(k) = read::<Kept>(&file(records, id, "delivery"))? {
            let doc = DeliveryDoc::parse(&k.delivery).map_err(io::Error::other)?;
            all.push((doc, k.placed));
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
        done: &mut dyn FnMut(Held),
    ) -> Result<(), Refusal> {
        let part = part(doc.id);
        let no =
            |e: io::Error| Refusal::new("cannot_write", format!("the value can't be written: {e}"));
        let at = self.kept(&doc.delivery, &doc.rule);
        let Target::Credential { name } = &doc.rule.to else {
            let (owner, mode) = match reader {
                Some(ReaderId::User(u)) => ((u, 0), 0o400),
                Some(ReaderId::Group(g)) => ((0, g), 0o440),
                None => ((0, 0), 0o400),
            };
            return put(&at, &part, value, owner, mode).map(done).map_err(no);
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
                    encrypt(creds, &args, value).map_err(no)?,
                )
            }
            _ => ("LoadCredential", Vec::new()),
        };
        let bytes = if sealed.is_empty() { value } else { &sealed };
        done(put(&at, &part, bytes, (0, 0), 0o400).map_err(no)?);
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
        put(&dropin, &part, text.as_bytes(), (0, 0), 0o644).map_err(no)?;
        self.reload()
    }

    /// Removes the value and the drop-in. A service that runs still knows the value.
    fn clear(&self, doc: &DeliveryDoc, held: Option<&Held>) -> io::Result<()> {
        let (name, rule, part) = (&doc.delivery, &doc.rule, part(doc.id));
        let value = place::remove(&self.kept(name, rule), &part, held);
        self.clear_dropin(name, rule, &part)?;
        value
    }

    fn clear_dropin(&self, name: &str, rule: &DeliveryRule, part: &str) -> io::Result<()> {
        if matches!(rule.to, Target::File { .. }) {
            return Ok(());
        }
        let dropin = self.dropin(name, rule);
        let had = dropin.symlink_metadata().is_ok();
        remove(&dropin)?;
        place::remove_part(&dropin, part)?;
        if let Some(d) = dropin.parent() {
            // Only if nothing else is in it.
            let _ = fs::remove_dir(d);
        }
        if had {
            self.reload().map_err(|e| io::Error::other(e.message))?;
        }
        Ok(())
    }

    /// Removes what is left of a delivery whose place holds the value of another one.
    fn clear_own(&self, doc: &DeliveryDoc, held: Option<&Held>) -> io::Result<()> {
        let part = part(doc.id);
        place::remove_part(&self.kept(&doc.delivery, &doc.rule), &part)?;
        if matches!(doc.rule.to, Target::Credential { .. }) {
            place::remove_part(&self.dropin(&doc.delivery, &doc.rule), &part)?;
        }
        held.map_or(Ok(()), Held::wipe)
    }

    /// Why what a delivery put there isn't as it was any more, if so.
    fn check_place(&self, s: &Stands) -> Option<Refusal> {
        let (name, rule) = (&s.doc.delivery, &s.doc.rule);
        let Some(held) = &s.held else {
            return Some(Refusal::new("gone", "the value isn't where it was"));
        };
        let dropin = self.dropin(name, rule);
        if matches!(rule.to, Target::Credential { .. })
            && !dropin.symlink_metadata().is_ok_and(|m| m.is_file())
        {
            return Some(Refusal::new("gone", "someone removed its drop-in"));
        }
        held.check(&self.kept(name, rule))
            .unwrap_or_else(|e| Some(unclear(e)))
    }
}

/// Encrypts a value for this machine.
fn encrypt(program: &Path, args: &[&str], value: &[u8]) -> io::Result<Vec<u8>> {
    let out = ask_with(program, args, value)?;
    let whole = !out.stdout.is_empty() && out.stdout.len() < MOST_READ;
    if out.status.success() && whole {
        Ok(out.stdout)
    } else {
        Err(io::Error::other(format!("{} failed", program.display())))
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
        for (doc, placed) in all_kept(&records)? {
            // It was over, and the crash came before its file was gone. Its place may hold a newer value by now.
            if file(&records, doc.id, "ended").exists() {
                remove(&file(&records, doc.id, "delivery"))?;
                continue;
            }
            let mut s = Stands::new(doc);
            if let (Some(p), Some(systemd)) = (&placed, &systemd) {
                let at = systemd.kept(&s.doc.delivery, &s.doc.rule);
                match Held::find(&at, p) {
                    Ok(h) => s.held = h.map(Arc::new),
                    // It is tried again when it goes.
                    Err(e) => eprintln!("kh-hostd: the delivery {}: {e}", s.doc.id),
                }
            } else if placed.is_none() {
                s.stop = Some("helper_restarted".to_owned());
            }
            s.placed = placed;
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
        tap: Tap,
        key: OneTimeKey,
        fetch: &mut dyn FnMut() -> Result<Vec<u8>, Refusal>,
    ) -> Result<Delivered, Refusal> {
        let _turn = unlocked(&self.turn);
        let (id, name, rule) = (doc.id, doc.delivery.clone(), doc.rule.clone());
        let r = self.try_deliver(trust, lent, doc, tap, key, fetch);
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
        tap: Tap,
        key: OneTimeKey,
        fetch: &mut dyn FnMut() -> Result<Vec<u8>, Refusal>,
    ) -> Result<bool, Refusal> {
        trust
            .with(|t| match &tap.list {
                None => t.check_delivery(&doc, &tap.approval),
                Some(list) => t.check_renewed(&doc, &tap.approval, list),
            })
            .map_err(unclear)?
            .map_err(|e| Refusal::new("approval_not_valid", e.to_string()))?;
        let systemd = self.systemd()?;
        for old in self.of_rule(&doc.delivery) {
            // One of a rule that changed goes first, since its value may lie elsewhere. The same if it was moved.
            if old.doc.rule != doc.rule {
                self.stop(old.doc.id, "rules_changed");
            } else if let Some(e) = systemd.check_place(&old)
                && e.rule != "cannot_look"
            {
                self.stop(old.doc.id, e.rule);
            }
            let stopped = |id| {
                let s = unlocked(&self.state);
                s.stands.get(&id).is_some_and(|s| s.stop.is_some())
            };
            if stopped(old.doc.id) {
                self.end(old.doc.id);
            }
            // Its next try would remove the new value.
            if stopped(old.doc.id) {
                return Err(Refusal::new(
                    "cannot_write",
                    "the value from before can't be removed yet: see journalctl -u kh-hostd on the machine",
                ));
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
            approval: tap.approval,
            list: tap.list,
            placed: None,
            lost: false,
        };
        write(&self.file(doc.id, "delivery"), &kept).map_err(no)?;
        let olds = self.of_rule(&doc.delivery);
        unlocked(&self.state)
            .stands
            .insert(doc.id, Stands::new(doc.clone()));
        // Before anyone could read it.
        self.watch();
        systemd.store(&doc, &value, found.reader, &mut |held| {
            kept.placed = Some(held.placed.clone());
            if let Some(s) = unlocked(&self.state).stands.get_mut(&doc.id) {
                s.placed.clone_from(&kept.placed);
                s.held = Some(Arc::new(held));
            }
        })?;
        write(&self.file(doc.id, "delivery"), &kept).map_err(no)?;
        // The old value was in the same place.
        for old in olds {
            self.stop(old.doc.id, "replaced");
            self.end(old.doc.id);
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

    fn of_rule(&self, name: &str) -> Vec<Stands> {
        let s = unlocked(&self.state);
        s.stands
            .values()
            .filter(|s| s.doc.delivery == name)
            .cloned()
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
                let id = self.of_rule(name).first().map(|s| s.doc.id);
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
        let mut why = s.stop.as_deref().unwrap_or("taken_back");
        let mut replaced = Vec::new();
        let r = self.clear(&s, &mut replaced).or_else(|e| {
            // Only the owner can say that it is gone, and only after being told to look.
            if Lost::is(&e) && self.owner_has_looked(id)? {
                why = "console";
                Ok(())
            } else {
                Err(e)
            }
        });
        match r.and_then(|()| self.write_end(id, why)) {
            Ok(()) => {
                eprintln!("kh-hostd: the delivery {id} was removed: {why}");
                let mut state = unlocked(&self.state);
                state.stands.remove(&id);
                state.read.retain(|(d, _), _| *d != id);
                drop(state);
                self.watch();
                for old in replaced {
                    self.stop(old, "replaced");
                    self.end(old);
                }
            }
            Err(e) => {
                eprintln!("kh-hostd: the delivery {id} can't be removed wholly: {e}");
                if Lost::is(&e) {
                    eprintln!(
                        "kh-hostd: look for that folder, and put it back or remove the value. Then run: \
                         kh-hostd delivery end {id}"
                    );
                }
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

    /// Removes what a delivery put there, and nothing of another one of its rule that is still in place. `replaced` gets the
    /// others, if this one took their place.
    fn clear(&self, s: &Stands, replaced: &mut Vec<DeliveryId>) -> io::Result<()> {
        let systemd = self.systemd().map_err(|e| io::Error::other(e.message))?;
        let at = systemd.kept(&s.doc.delivery, &s.doc.rule);
        let mut others = self.of_rule(&s.doc.delivery);
        others.retain(|o| o.doc.id != s.doc.id && systemd.kept(&o.doc.delivery, &o.doc.rule) == at);
        for o in &others {
            if let Some(h) = &o.held
                && h.is_at(&at)?
            {
                return systemd.clear_own(&s.doc, s.held.as_deref());
            }
        }
        replaced.extend(others.iter().map(|o| o.doc.id));
        let held = match (&s.held, &s.placed) {
            (None, Some(p)) => match Held::find(&at, p) {
                Ok(Some(h)) => Some(Arc::new(h)),
                // It went with the machine's memory.
                Ok(None) => None,
                Err(e) => {
                    systemd.clear_dropin(&s.doc.delivery, &s.doc.rule, &part(s.doc.id))?;
                    return Err(e);
                }
            },
            (h, _) => h.clone(),
        };
        systemd.clear(&s.doc, held.as_deref())
    }

    /// Whether the owner asked at the console for a delivery to go, after being told that its value can't be found.
    fn owner_has_looked(&self, id: DeliveryId) -> io::Result<bool> {
        let at = self.file(id, "delivery");
        let Some(mut kept) = read::<Kept>(&at)? else {
            return Ok(false);
        };
        if kept.lost {
            return Ok(self.file(id, "stop").exists());
        }
        kept.lost = true;
        write(&at, &kept)?;
        // Asked before that was known.
        remove(&self.file(id, "stop"))?;
        Ok(false)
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
                let wrong = self.wrong(trust, lent, &s);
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
    fn wrong(&self, trust: &TrustFile, lent: &[String], s: &Stands) -> Option<Refusal> {
        let doc = &s.doc;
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
        match self.systemd().map(|d| d.check_place(s)) {
            Ok(None) => {}
            Ok(e) => return e,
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

    /// Marks a delivery that stands as being delivered again. `None` if it is already, or doesn't stand, or if so many are
    /// that no more calls to Keyholder should wait.
    pub fn renewing(&self, id: DeliveryId) -> Option<(Renewing<'_>, DeliveryDoc)> {
        let mut s = unlocked(&self.state);
        let doc = s.stands.get(&id).filter(|s| s.stop.is_none())?.doc.clone();
        let free = s.renewing.len() < MOST_RENEWING && s.renewing.insert(id);
        drop(s);
        free.then(|| (Renewing(self, id), doc))
    }

    /// Waits up to 25 seconds for what Keyholder wants gone. Returns the ones that the owner wants delivered again, or `None`
    /// if it didn't answer.
    pub fn follow(&self, net: &dyn Net) -> Option<Vec<DeliveryId>> {
        // What is written while this waits isn't in the answer.
        let before: Vec<DeliveryId> = unlocked(&self.state).stands.keys().copied().collect();
        let work = match net.call(Call::DeliveryWork) {
            Reply::DeliveryWork { work } => work,
            Reply::No { code } if code == "unauthorized" => {
                before
                    .iter()
                    .for_each(|id| self.stop(*id, "machine_removed"));
                return None;
            }
            _ => return None,
        };
        let is = |id: DeliveryId, order| work.iter().any(|t| t.id == id && t.order == order);
        let (again, others): (Vec<DeliveryId>, Vec<DeliveryId>) =
            before.into_iter().partition(|id| is(*id, "renew"));
        for id in others {
            let keep = is(id, "keep");
            // One that Keyholder doesn't name is over as well.
            if !keep {
                self.stop(id, "taken_back");
            }
        }
        for t in &work {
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
        Some(again)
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

    /// Removes what a helper that was killed left half written, while no service runs.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn close(&self) -> io::Result<()> {
        let _turn = unlocked(&self.turn);
        let half = || -> Vec<DeliveryId> {
            let s = unlocked(&self.state);
            let half = s.stands.values().filter(|s| s.placed.is_none());
            half.map(|s| s.doc.id).collect()
        };
        half().into_iter().for_each(|id| self.end(id));
        match half().len() {
            0 => Ok(()),
            n => Err(io::Error::other(format!("{n} not removed wholly"))),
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
            ask_to_remove(&self.records, *id)?;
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
