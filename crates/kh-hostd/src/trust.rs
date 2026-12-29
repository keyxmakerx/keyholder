//! What this machine trusts: the owner's passkeys, the accounts added at its console, and the policy accepted there.
//!
//! Everything from Keyholder is checked here with keys that were pinned at the console. A signature alone never
//! widens anything: what is new waits as "pending" until someone at the console accepts exactly that.

use crate::folders::walk::Pin;
use crate::program::{hash, hex};
use crate::records::{self, Approval};
use kh_core::id::{FolderLoanId, HostId};
use kh_core::root::delivery::{
    DELIVERY_APPROVE_ACTION, DELIVERY_RENEW_ACTION, DeliveryDoc, DeliveryError, is_renewed,
};
use kh_core::root::folder::{FolderDoc, FolderError};
use kh_core::root::ssh::SSH_APPROVE_ACTION;
use kh_core::root::{PolicyError, RunDoc, RunError, Section, VisitDoc, VisitError};
use kh_proof::enrol::{Answer, TrustedKey};
use kh_proof::passkey::Passkeys;
use kh_proof::terms::{Terms, terms_hash};
use kh_proof::{ProofError, verify_proof};
use rustix::fs::{FlockOperation, OFlags, flock};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read};
use std::path::PathBuf;
use url::Url;

/// The most bytes in the signed terms. One line of hash for each machine, or one run document.
pub const MAX_TERMS_BYTES: usize = 256 * 1024;
/// The most bytes in the browser's answer.
pub const MAX_ASSERTION_BYTES: usize = 16 * 1024;

/// Why something from Keyholder isn't believed.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// Signed by a passkey that this machine doesn't trust.
    #[error("it was signed by a passkey that this machine doesn't trust")]
    UnknownKey,
    /// The signature doesn't fit.
    #[error("the owner's signature doesn't fit: {0}")]
    Proof(#[from] ProofError),
    /// Not in the expected form.
    #[error("it isn't in the expected form")]
    Form,
    /// An older policy than one this machine has seen.
    #[error("the policy is older than one this machine has already seen")]
    Old,
    /// The section doesn't match the signed list.
    #[error("this machine's part of the policy isn't the one the owner signed")]
    Section,
    /// The section breaks a rule.
    #[error("the policy breaks a rule: {0}")]
    Policy(#[from] PolicyError),
    /// The run isn't allowed.
    #[error(transparent)]
    Run(#[from] RunError),
    /// The folder isn't allowed.
    #[error(transparent)]
    Folder(#[from] FolderError),
    /// The visit isn't allowed.
    #[error(transparent)]
    Visit(#[from] VisitError),
    /// The delivery document doesn't fit the policy.
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
    /// Someone else's account has this name now, or it was never added.
    #[error("the account {0:?} was not added at this machine's console")]
    Account(String),
    /// The signature is for another time.
    #[error("it was signed too long ago, or this machine's clock is wrong")]
    Late,
    /// What is waiting isn't what was shown.
    #[error("what is waiting has changed since it was shown")]
    Changed,
}

/// A signature with the terms it is over, as Keyholder passes a policy or a new passkey on.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// Which passkey, by Keyholder's id.
    pub passkey: String,
    /// The terms' exact text.
    pub terms: String,
    /// The number in the challenge, in hex.
    pub nonce: String,
    /// The browser's answer.
    pub assertion: String,
}

impl Signed {
    /// What the terms say under this name, if they are in the known form. It counts for nothing until terms that are made
    /// here with it pass the check of the signature.
    #[must_use]
    pub fn term(&self, name: &str) -> Option<String> {
        let all: Vec<(String, String)> = serde_json::from_str(&self.terms).ok()?;
        all.into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }
}

/// How far the time in a signature may be from this machine's.
const ORDER_SECS: u64 = 10 * 60;

/// What the owner wants with the recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// They have looked at the records lost at that time.
    Seen(u64),
    /// They want to see what changed in a lent folder.
    Changes(FolderLoanId),
}

/// Everything pinned on this machine. Kept in a file that only root can read or write.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    host: HostId,
    origin: String,
    rp_id: String,
    keys: Vec<TrustedKey>,
    /// Accounts added at the console, with the uid each had then.
    accounts: BTreeMap<String, u32>,
    /// The owner's additions to the groups that amount to root.
    pub root_groups: Vec<String>,
    /// The highest policy serial seen.
    seen: u64,
    /// The serial of the newest policy that was wholly in force.
    accepted: u64,
    /// What applies now.
    in_force: Section,
    /// The newest policy, if it allows something that `in_force` doesn't.
    pending: Option<Section>,
    /// Passkeys that a trusted one vouched for.
    pending_keys: Vec<TrustedKey>,
    /// Which real folder each path on the owner's lists was when the console accepted it.
    #[serde(default)]
    folders: BTreeMap<String, Pin>,
    /// The broker that the owner accepted at the console. This machine's token goes nowhere else but to Keyholder.
    #[serde(default)]
    broker: Option<String>,
    /// The owner said at the console that the vault on this machine isn't Keyholder's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    other_vault: bool,
}

/// An address of `https` with a host, maybe a port, and nothing else.
#[must_use]
pub fn plain_https(origin: &str) -> Option<Url> {
    let u = Url::parse(origin).ok()?;
    let plain = u.scheme() == "https"
        && u.host_str().is_some()
        && u.origin().ascii_serialization() == origin.trim_end_matches('/');
    plain.then_some(u)
}

fn nonce(text: &str) -> Result<[u8; 32], TrustError> {
    let mut out = [0; 32];
    if text.len() != 64 || !text.is_ascii() {
        return Err(TrustError::Form);
    }
    for (b, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *b = std::str::from_utf8(pair)
            .ok()
            .filter(|p| !p.starts_with('+'))
            .and_then(|p| u8::from_str_radix(p, 16).ok())
            .ok_or(TrustError::Form)?;
    }
    Ok(out)
}

impl Trust {
    /// What an enrolment pins, after the owner compared the fingerprints and typed `yes`. The caller has checked the
    /// answer's proof with the code.
    ///
    /// # Errors
    ///
    /// The answer holds no passkey, or an origin that isn't one.
    pub fn new(a: Answer) -> Result<Self, TrustError> {
        let origin = Url::parse(&a.origin).map_err(|_| TrustError::Form)?;
        if a.passkeys.is_empty() || origin.host_str().is_none() {
            return Err(TrustError::Form);
        }
        Ok(Self {
            host: a.host,
            origin: a.origin,
            rp_id: a.rp_id,
            keys: a.passkeys,
            accounts: BTreeMap::new(),
            root_groups: Vec::new(),
            seen: 0,
            accepted: 0,
            in_force: Section::empty(a.host),
            pending: None,
            pending_keys: Vec::new(),
            folders: BTreeMap::new(),
            broker: None,
            other_vault: false,
        })
    }

    /// This machine.
    #[must_use]
    pub const fn host(&self) -> HostId {
        self.host
    }

    /// The newest policy that was wholly in force, for the machine's page. 0 if there is none.
    #[must_use]
    pub const fn accepted_serial(&self) -> u64 {
        self.accepted
    }

    /// The broker that the owner accepted at the console.
    #[must_use]
    pub fn broker(&self) -> Option<&str> {
        self.broker.as_deref()
    }

    /// Pins the broker. The owner has just agreed to it at the console.
    pub fn pin_broker(&mut self, origin: String) {
        self.broker = Some(origin);
    }

    /// Whether a vault on this machine is known not to be Keyholder's.
    #[must_use]
    pub const fn other_vault(&self) -> bool {
        self.other_vault
    }

    /// Notes that. The owner has just said so at the console.
    pub const fn accept_other_vault(&mut self) {
        self.other_vault = true;
    }

    /// What applies now. An account that wasn't added at the console has nothing, whatever the policy says.
    #[must_use]
    pub fn section(&self) -> Section {
        let mut s = self.in_force.clone();
        s.accounts.retain(|a, _| self.accounts.contains_key(a));
        s
    }

    /// The accounts added at the console, with their uids.
    #[must_use]
    pub const fn accounts(&self) -> &BTreeMap<String, u32> {
        &self.accounts
    }

    /// What was accepted, for accounts that aren't here too.
    #[must_use]
    pub const fn in_force(&self) -> &Section {
        &self.in_force
    }

    /// The policy that waits for the console.
    #[must_use]
    pub const fn pending(&self) -> Option<&Section> {
        self.pending.as_ref()
    }

    /// The passkeys that wait for the console.
    #[must_use]
    pub fn pending_keys(&self) -> &[TrustedKey] {
        &self.pending_keys
    }

    /// The trusted passkeys.
    #[must_use]
    pub fn keys(&self) -> &[TrustedKey] {
        &self.keys
    }

    /// What the owner should do when no trusted passkey is left, for instance because Keyholder removed them all.
    /// Nothing can be approved for this machine then.
    #[must_use]
    pub fn no_key_left(&self) -> Option<&'static str> {
        match (self.keys.as_slice(), self.pending_keys.as_slice()) {
            ([_, ..], _) => None,
            ([], [_, ..]) => Some(
                "No trusted passkey is left, so nothing can run. One waits for you: kh-hostd trust accept",
            ),
            ([], []) => Some(
                "No trusted passkey is left, so nothing can run. If you didn't remove them yourself, look into \
                 Keyholder first. To trust one again, add this machine again: kh-hostd enrol",
            ),
        }
    }

    /// Checks a signature over `terms` by a trusted passkey, with its PIN or fingerprint. Returns who signed.
    fn signer(
        &self,
        passkey: &str,
        terms: &str,
        nonce_hex: &str,
        assertion: &str,
    ) -> Result<&TrustedKey, TrustError> {
        if terms.len() > MAX_TERMS_BYTES || assertion.len() > MAX_ASSERTION_BYTES {
            return Err(TrustError::Form);
        }
        let key = self
            .keys
            .iter()
            .find(|k| k.id == passkey)
            .ok_or(TrustError::UnknownKey)?;
        let origin = Url::parse(&self.origin).map_err(|_| TrustError::Form)?;
        verify_proof(
            &Passkeys::new(&self.rp_id, origin),
            terms,
            &terms_hash(terms),
            &nonce(nonce_hex)?,
            assertion,
            &key.credential,
            true,
        )?;
        Ok(key)
    }

    /// Checks that a trusted passkey signed exactly this run, and that the policy in force still allows it. The terms
    /// are built here from the helper's own document; Keyholder's are never read.
    ///
    /// # Errors
    ///
    /// The run must not start.
    pub fn check_run(&self, doc: &RunDoc, a: &Approval) -> Result<(), TrustError> {
        if doc.host != self.host {
            return Err(TrustError::Form);
        }
        if self.accounts.get(&doc.account) != Some(&doc.uid) {
            return Err(TrustError::Account(doc.account.clone()));
        }
        doc.check(&self.section())?;
        let key = self
            .keys
            .iter()
            .find(|k| k.id == a.passkey)
            .ok_or(TrustError::UnknownKey)?;
        let terms = Terms::new("root.approve")
            .with("person", key.person.to_string())
            .with("run", doc.text());
        self.signer(&a.passkey, &terms.text(), &a.nonce, &a.assertion)?;
        Ok(())
    }

    /// The same for a folder and the minutes the owner gave.
    ///
    /// # Errors
    ///
    /// The folder must not be opened.
    pub fn check_folder(
        &self,
        doc: &FolderDoc,
        minutes: u32,
        a: &Approval,
    ) -> Result<(), TrustError> {
        if doc.host != self.host || !(1..=doc.minutes).contains(&minutes) {
            return Err(TrustError::Form);
        }
        if self.accounts.get(&doc.account) != Some(&doc.uid) {
            return Err(TrustError::Account(doc.account.clone()));
        }
        doc.check(&self.section())?;
        let key = self
            .keys
            .iter()
            .find(|k| k.id == a.passkey)
            .ok_or(TrustError::UnknownKey)?;
        let terms = Terms::new("grant.approve")
            .with("person", key.person.to_string())
            .with("folder", doc.text())
            .with("minutes", minutes.to_string());
        self.signer(&a.passkey, &terms.text(), &a.nonce, &a.assertion)?;
        Ok(())
    }

    /// Checks that an owner approved exactly this delivery, and that it still fits the policy.
    ///
    /// # Errors
    ///
    /// Returns why nothing may be delivered.
    pub fn check_delivery(&self, doc: &DeliveryDoc, a: &Approval) -> Result<(), TrustError> {
        let terms = |t: Terms| t.with("delivery", doc.text());
        self.check_delivery_terms(doc, a, DELIVERY_APPROVE_ACTION, terms)
    }

    /// The same for one that the owner wants again after its key changed. One signature covers several of them, so it is over
    /// `list`, which has to name this document.
    ///
    /// # Errors
    ///
    /// Returns why nothing may be delivered.
    pub fn check_renewed(
        &self,
        doc: &DeliveryDoc,
        a: &Approval,
        list: &str,
    ) -> Result<(), TrustError> {
        if !is_renewed(list, &doc.text()) {
            return Err(TrustError::Form);
        }
        let terms = |t: Terms| {
            t.with("key", doc.rule.key.to_string())
                .with("deliveries", list)
        };
        self.check_delivery_terms(doc, a, DELIVERY_RENEW_ACTION, terms)
    }

    fn check_delivery_terms(
        &self,
        doc: &DeliveryDoc,
        a: &Approval,
        action: &'static str,
        terms: impl FnOnce(Terms) -> Terms,
    ) -> Result<(), TrustError> {
        if doc.host != self.host {
            return Err(TrustError::Form);
        }
        if self.accounts.get(&doc.account) != Some(&doc.uid) {
            return Err(TrustError::Account(doc.account.clone()));
        }
        doc.check(&self.section())?;
        let key = self
            .keys
            .iter()
            .find(|k| k.id == a.passkey)
            .ok_or(TrustError::UnknownKey)?;
        let terms = terms(Terms::new(action).with("person", key.person.to_string()));
        self.signer(&a.passkey, &terms.text(), &a.nonce, &a.assertion)?;
        Ok(())
    }

    /// The same for a visit over SSH and the minutes the owner gave.
    ///
    /// # Errors
    ///
    /// Nobody may be let in.
    pub fn check_visit(
        &self,
        doc: &VisitDoc,
        minutes: u32,
        a: &Approval,
    ) -> Result<(), TrustError> {
        if doc.host != self.host || !(1..=doc.minutes).contains(&minutes) {
            return Err(TrustError::Form);
        }
        if self.accounts.get(&doc.account) != Some(&doc.uid) {
            return Err(TrustError::Account(doc.account.clone()));
        }
        doc.check(&self.section())?;
        let key = self
            .keys
            .iter()
            .find(|k| k.id == a.passkey)
            .ok_or(TrustError::UnknownKey)?;
        let terms = Terms::new(SSH_APPROVE_ACTION)
            .with("person", key.person.to_string())
            .with("visit", doc.text())
            .with("minutes", minutes.to_string());
        self.signer(&a.passkey, &terms.text(), &a.nonce, &a.assertion)?;
        Ok(())
    }

    /// Every path on the owner's lists that is in force, with the folder it was at the console, if any.
    #[must_use]
    pub fn listed_folders(&self) -> BTreeMap<String, Option<Pin>> {
        let all = self
            .in_force
            .accounts
            .values()
            .flat_map(|g| g.folders.keys());
        all.map(|p| (p.clone(), self.folders.get(p).cloned()))
            .collect()
    }

    /// The folders that the console accepted, by their paths.
    #[must_use]
    pub const fn pinned_folders(&self) -> &BTreeMap<String, Pin> {
        &self.folders
    }

    /// The console accepts that these are the folders the owner means.
    pub fn pin_folders(&mut self, pins: BTreeMap<String, Pin>) {
        self.folders = pins;
    }

    /// Reads what the owner signed about the recording here.
    ///
    /// Each loss of records has a time of its own, so that a signature about one is good for no other. One that asks to
    /// see what changed says when it was asked for, and is good for a short time only. `now` is in Unix seconds.
    ///
    /// # Errors
    ///
    /// It isn't believed.
    pub fn take_order(&self, action: &str, s: &Signed, now: u64) -> Result<Look, TrustError> {
        let said: Vec<(String, String)> = match action {
            "activity.gap_seen" | "activity.show" => self.read(s, action)?.collect(),
            _ => return Err(TrustError::Form),
        };
        let said: Vec<(&str, &str)> = said.iter().map(|(k, v)| (&**k, &**v)).collect();
        let host = self.host.to_string();
        let number = |v: &str| v.parse::<u64>().map_err(|_| TrustError::Form);
        match (action, said.as_slice()) {
            ("activity.gap_seen", [("machine", h), ("lost_at", at)]) if *h == host => {
                Ok(Look::Seen(number(at)?))
            }
            ("activity.show", [("machine", h), ("loan", loan), ("asked_at", at)]) if *h == host => {
                if number(at)?.abs_diff(now) > ORDER_SECS {
                    return Err(TrustError::Late);
                }
                FolderLoanId::parse(loan)
                    .map(Look::Changes)
                    .map_err(|_| TrustError::Form)
            }
            _ => Err(TrustError::Form),
        }
    }

    /// Reads signed terms as `[key, value]` pairs, after checking who signed them and for what.
    fn read(
        &self,
        s: &Signed,
        action: &str,
    ) -> Result<impl Iterator<Item = (String, String)> + use<>, TrustError> {
        let key = self.signer(&s.passkey, &s.terms, &s.nonce, &s.assertion)?;
        let pairs: Vec<(String, String)> =
            serde_json::from_str(&s.terms).map_err(|_| TrustError::Form)?;
        let mut pairs = pairs.into_iter();
        for (want, value) in [("action", action), ("person", &key.person.to_string())] {
            if !pairs.next().is_some_and(|(k, v)| k == want && v == value) {
                return Err(TrustError::Form);
            }
        }
        Ok(pairs)
    }

    /// Takes the newest policy. What it takes away applies at once; anything it adds waits for the console. Returns
    /// whether something changed.
    ///
    /// `section` is this machine's part, or `None` if the policy has none for it, which allows nothing.
    ///
    /// # Errors
    ///
    /// It isn't believed, and nothing changed.
    pub fn take_policy(&mut self, s: &Signed, section: Option<&str>) -> Result<bool, TrustError> {
        let mut pairs = self.read(s, "root.policy")?;
        let serial: u64 = pairs
            .next()
            .filter(|(k, _)| k == "serial")
            .and_then(|(_, v)| v.parse().ok())
            .ok_or(TrustError::Form)?;
        let mut mine = Vec::new();
        for (k, v) in pairs {
            let (host, sum) = v
                .split_once(' ')
                .filter(|_| k == "section")
                .ok_or(TrustError::Form)?;
            if host == self.host.to_string() {
                mine.push(sum.to_owned());
            }
        }
        if serial < self.seen {
            return Err(TrustError::Old);
        }
        let new = match (mine.as_slice(), section) {
            ([], None) => Section {
                serial,
                ..Section::empty(self.host)
            },
            ([sum], Some(text)) => {
                let new = Section::parse(text)?;
                if hex(&new.hash()) != *sum || new.serial != serial || new.host != self.host {
                    return Err(TrustError::Section);
                }
                new.check()?;
                new
            }
            _ => return Err(TrustError::Section),
        };
        if serial == self.seen && serial != 0 {
            // Seen before. The owner signs each serial once, so there is nothing new in it.
            return Ok(false);
        }
        self.seen = serial;
        self.in_force = self.in_force.in_force(&new);
        self.pending = (self.in_force != new).then_some(new);
        if self.pending.is_none() {
            self.accepted = serial;
        }
        Ok(true)
    }

    /// Drops trusted passkeys that Keyholder no longer has. It can only take access away, so it needs no signature.
    /// Returns whether something changed.
    pub fn keep_passkeys(&mut self, ids: &[String]) -> bool {
        let before = self.keys.len() + self.pending_keys.len();
        self.keys.retain(|k| ids.contains(&k.id));
        self.pending_keys.retain(|k| ids.contains(&k.id));
        before != self.keys.len() + self.pending_keys.len()
    }

    /// Takes a new passkey that a trusted one vouched for. It waits for the console. Returns whether it is new.
    ///
    /// # Errors
    ///
    /// It isn't believed.
    pub fn take_passkey(&mut self, key: TrustedKey, s: &Signed) -> Result<bool, TrustError> {
        let said: Vec<(String, String)> = self.read(s, "host.trust")?.collect();
        let want = [
            ("passkey", key.id.clone()),
            ("belongs_to", key.person.to_string()),
            ("fingerprint", key.fingerprint()),
        ];
        if s.passkey == key.id || said != want.map(|(k, v)| (k.to_owned(), v)) {
            return Err(TrustError::Form);
        }
        if self
            .keys
            .iter()
            .chain(&self.pending_keys)
            .any(|k| k.id == key.id)
        {
            return Ok(false);
        }
        self.pending_keys.push(key);
        Ok(true)
    }

    /// Names what is waiting, so that the console accepts exactly what it showed.
    #[must_use]
    pub fn pending_mark(&self) -> String {
        hash(&serde_json::to_vec(&(&self.pending, &self.pending_keys)).unwrap_or_default())
    }

    /// The console accepts the waiting policy.
    ///
    /// # Errors
    ///
    /// Nothing waits, or not what was shown.
    pub fn accept_policy(&mut self, mark: &str) -> Result<(), TrustError> {
        if mark != self.pending_mark() {
            return Err(TrustError::Changed);
        }
        self.in_force = self.pending.take().ok_or(TrustError::Changed)?;
        self.accepted = self.in_force.serial;
        Ok(())
    }

    /// The console accepts one waiting passkey.
    ///
    /// # Errors
    ///
    /// It isn't waiting, or not as it was shown.
    pub fn accept_passkey(&mut self, mark: &str, id: &str) -> Result<(), TrustError> {
        let at = self.pending_keys.iter().position(|k| k.id == id);
        let at = at
            .filter(|_| mark == self.pending_mark())
            .ok_or(TrustError::Changed)?;
        self.keys.push(self.pending_keys.remove(at));
        Ok(())
    }

    /// The console removes everything that is allowed. A later policy has to be accepted from nothing.
    pub fn drop_policy(&mut self) {
        self.in_force = Section {
            serial: self.in_force.serial,
            ..Section::empty(self.host)
        };
        self.pending = None;
        self.accepted = 0;
    }

    /// The console adds an account. The caller has checked it.
    pub fn add_account(&mut self, name: &str, uid: u32) {
        self.accounts.insert(name.to_owned(), uid);
    }

    /// The console removes an account.
    pub fn remove_account(&mut self, name: &str) -> bool {
        self.accounts.remove(name).is_some()
    }

    /// The account that was added with this uid, if any.
    #[must_use]
    pub fn account(&self, uid: u32) -> Option<&str> {
        self.accounts
            .iter()
            .find(|(_, u)| **u == uid)
            .map(|(a, _)| a.as_str())
    }
}

/// The file that keeps [`Trust`]. The service and the console's commands both use it, one at a time.
#[derive(Debug, Clone)]
pub struct TrustFile {
    path: PathBuf,
}

impl TrustFile {
    /// The file at `path`, in a folder that only root can write to.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Whether this machine is enrolled.
    ///
    /// # Errors
    ///
    /// It can't be determined.
    pub fn exists(&self) -> io::Result<bool> {
        self.path.try_exists()
    }

    /// Writes the first one.
    ///
    /// # Errors
    ///
    /// It can't be written.
    pub fn create(&self, t: &Trust) -> io::Result<()> {
        records::replace(&self.path, &serde_json::to_vec(t)?)
    }

    /// Reads it, lets `f` change it, and writes it back if it did. Nobody else can change it meanwhile.
    ///
    /// # Errors
    ///
    /// It can't be read or written. Then nothing in it can be relied on, so nothing may run.
    pub fn with<T>(&self, f: impl FnOnce(&mut Trust) -> T) -> io::Result<T> {
        let lock = records::open(
            &self.path.with_extension("lock"),
            OFlags::RDWR | OFlags::CREATE,
        )?;
        flock(&lock, FlockOperation::LockExclusive)?;
        let mut text = Vec::new();
        records::open(&self.path, OFlags::RDONLY)?.read_to_end(&mut text)?;
        let mut t: Trust = serde_json::from_slice(&text)?;
        let out = f(&mut t);
        let new = serde_json::to_vec(&t)?;
        if new != text {
            records::replace(&self.path, &new)?;
        }
        Ok(out)
    }

    /// Notes that a signed order is being followed, by its nonce. Returns whether that is the first time, also over
    /// restarts of the helper. `now` is in Unix seconds.
    ///
    /// # Errors
    ///
    /// It can't be noted, so it must not be followed.
    pub fn first_use(&self, nonce: &str, now: u64) -> io::Result<bool> {
        let path = self.path.with_file_name("orders.json");
        let lock = records::open(&path.with_extension("lock"), OFlags::RDWR | OFlags::CREATE)?;
        flock(&lock, FlockOperation::LockExclusive)?;
        let mut used: BTreeMap<String, u64> = match records::open(&path, OFlags::RDONLY) {
            Err(e) if e.kind() == ErrorKind::NotFound => BTreeMap::new(),
            f => serde_json::from_reader(io::BufReader::new(f?))?,
        };
        // An order's time may be that far ahead of this clock, and it is good for as long again.
        used.retain(|_, at| now <= at.saturating_add(3 * ORDER_SECS));
        // Hex can be written in two ways, and the signature holds for both.
        if used.insert(nonce.to_lowercase(), now).is_some() {
            return Ok(false);
        }
        records::replace(&path, &serde_json::to_vec(&used)?)?;
        Ok(true)
    }
}
