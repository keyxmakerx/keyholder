//! Lending a folder: which ones may be asked for, which files in it look like secrets, and the document the owner
//! signs. Decision 0004.
//!
//! These rules go by names alone. What only the machine knows (who owns a file, what is mounted where) is checked by
//! the helper.

use super::command::under;
use super::policy::{Section, plain_path};
use super::shown::{ShownError, check_line};
use crate::id::{FolderLoanId, HostId, IdentityId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// The longest a folder may be lent.
pub const MAX_MINUTES: u32 = 24 * 60;
/// The most files and folders a lent folder may hold.
pub const MAX_ENTRIES: u32 = 200_000;
/// The most bytes a folder document may have.
pub const MAX_FOLDER_DOC_BYTES: usize = 64 * 1024;
/// The version of the document's form.
pub const FOLDER_VERSION: u32 = 1;
/// How many of the largest files the document names.
pub const MAX_LARGEST: usize = 10;
/// How many files each of its other lists names. The count next to a list is the whole number.
pub const MAX_LISTED: usize = 50;
/// How many secret-looking files a request may ask to have in.
pub const MAX_INCLUDED: usize = 20;
/// Files up to this size are searched for a private key.
pub const MAX_SEARCHED_BYTES: u64 = 64 * 1024;

/// What the owner allows for one folder and everything in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderRule {
    /// Whether it may be lent for writing.
    pub write: bool,
    /// The longest it may be lent.
    pub max_minutes: u32,
}

impl FolderRule {
    pub(crate) fn check(&self, path: &str) -> Result<(), &'static str> {
        if !plain_path(path) {
            return Err("it must be a plain absolute path");
        }
        if let Some(why) = never_lent(path) {
            return Err(why);
        }
        if !(1..=MAX_MINUTES).contains(&self.max_minutes) {
            return Err("the time limit is 1 minute to 24 hours");
        }
        Ok(())
    }

    /// What both allow.
    #[must_use]
    pub(crate) fn narrower(&self, other: &Self) -> Self {
        Self {
            write: self.write && other.write,
            max_minutes: self.max_minutes.min(other.max_minutes),
        }
    }
}

/// Why a folder may never be lent, going by its clean absolute path. The helper refuses more.
#[must_use]
pub fn never_lent(path: &str) -> Option<&'static str> {
    const SYSTEM: &[&str] = &[
        "/bin", "/boot", "/dev", "/etc", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr",
        "/var",
    ];
    if path == "/" {
        return Some("the whole machine can't be lent");
    }
    if path == "/home"
        || path
            .strip_prefix("/home/")
            .is_some_and(|p| !p.contains('/'))
    {
        return Some("a person's whole home folder can't be lent, only folders in it");
    }
    let top = path[1..].split('/').next().unwrap_or_default();
    if (SYSTEM.iter().any(|s| under(path, s)) || top.starts_with("lib")) && !under(path, "/var/www")
    {
        return Some("it belongs to the system");
    }
    None
}

/// Whether the owner may add this to the names that are left out: a name, or one with a `*` at its start or end.
#[must_use]
pub fn is_name_rule(rule: &str) -> bool {
    let name = rule.strip_prefix('*').or_else(|| rule.strip_suffix('*'));
    let name = name.unwrap_or(rule);
    (1..=128).contains(&name.len())
        && !name.contains(['*', '/'])
        && name != "."
        && name != ".."
        && check_line(name).is_ok()
}

fn fits(name: &str, rule: &str) -> bool {
    if let Some(end) = rule.strip_prefix('*') {
        name.ends_with(end)
    } else if let Some(start) = rule.strip_suffix('*') {
        name.starts_with(start)
    } else {
        name == rule
    }
}

/// Whether a file or folder of this name is left out of a lent folder. Upper and lower case count as the same.
#[must_use]
pub fn is_secret_name(name: &str, more: &BTreeSet<String>) -> bool {
    const RULES: &[&str] = &[
        ".env",
        ".env.*",
        "*.env",
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        "*.jks",
        "*.keystore",
        "*.ppk",
        "*.kdbx",
        "*.tfstate",
        "*.tfstate.backup",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_ed25519",
        "id_ed25519_sk",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".my.cnf",
        ".git-credentials",
        ".htpasswd",
        ".vault-token",
        ".terraform",
        ".aws",
        ".azure",
        ".docker",
        ".gnupg",
        ".kube",
        ".ssh",
    ];
    const EXAMPLES: &[&str] = &[".example", ".sample", ".template", ".dist"];
    const DATA: &[&str] = &[
        "",
        "json",
        "yml",
        "yaml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "env",
        "txt",
        "xml",
        "csv",
        "properties",
    ];
    let name = name.to_lowercase();
    if more.iter().any(|r| fits(&name, &r.to_lowercase())) {
        return true;
    }
    if name.starts_with(".env.") && EXAMPLES.iter().any(|e| name.ends_with(e)) {
        return false;
    }
    let (stem, end) = name.split_once('.').unwrap_or((&name, ""));
    RULES.iter().any(|r| fits(&name, r))
        || (matches!(stem, "credentials" | "credential" | "secrets" | "secret")
            && DATA.contains(&end))
}

/// Whether a file's contents hold a private key. Only a line that begins with one counts, not code that names one.
#[must_use]
pub fn is_secret_text(bytes: &[u8]) -> bool {
    bytes.split(|b| *b == b'\n').any(|line| {
        let line = line.trim_ascii();
        (line.starts_with(b"-----BEGIN ") && line.ends_with(b"PRIVATE KEY-----"))
            || line.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK")
            || line.starts_with(b"PuTTY-User-Key-File-")
            || line.starts_with(b"AGE-SECRET-KEY-1")
    })
}

/// A file in the folder, by its path from there. Characters that can't be shown are written out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SizedFile {
    /// The path.
    pub path: String,
    /// Its size in bytes.
    pub bytes: u64,
}

/// Some files, and how many there are in all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    /// How many there are.
    pub count: u32,
    /// The first ones, at most [`MAX_LISTED`].
    pub first: Vec<String>,
}

impl Listed {
    /// Adds one, by its shown path.
    pub fn add(&mut self, path: String) {
        self.count = self.count.saturating_add(1);
        if self.first.len() < MAX_LISTED {
            self.first.push(path);
        }
    }

    fn is_sound(&self) -> bool {
        self.first.len() <= MAX_LISTED
            && usize::try_from(self.count).is_ok_and(|c| c.min(MAX_LISTED) == self.first.len())
    }
}

/// Exactly what will be lent, written by the helper and signed by the owner. The order of the fields is part of the
/// form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderDoc {
    /// [`FOLDER_VERSION`].
    pub v: u32,
    /// This loan.
    pub id: FolderLoanId,
    /// The machine.
    pub host: HostId,
    /// 32 random bytes in hex, used once.
    pub nonce: String,
    /// The calling account.
    pub account: String,
    /// Its uid.
    pub uid: u32,
    /// The identity it belongs to.
    pub identity: IdentityId,
    /// The serial of the policy that allowed it.
    pub serial: u64,
    /// The folder's real path.
    pub path: String,
    /// The file system it is on.
    pub dev: u64,
    /// Its inode there.
    pub inode: u64,
    /// The account it belongs to, which gets what the AI makes.
    pub owner: String,
    /// Whether the AI may write to it.
    pub write: bool,
    /// How long the AI asks for it. The owner may give less.
    pub minutes: u32,
    /// How many files it holds.
    pub files: u32,
    /// How many folders.
    pub folders: u32,
    /// The size of all files together.
    pub bytes: u64,
    /// The largest files, at most [`MAX_LARGEST`].
    pub largest: Vec<SizedFile>,
    /// What looks like a secret and stays closed.
    pub left_out: Listed,
    /// What looks like a secret and is lent because the request names it.
    pub included: BTreeSet<String>,
    /// Whether it is, or holds, a Git repository.
    pub git: bool,
    /// Other files that commonly start programs for whoever works in the folder.
    pub starts_programs: Listed,
    /// What the account can already open today, through "everyone" or a group.
    pub already_open: bool,
}

/// Why a folder is not lent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderError {
    /// The document is not in the exact form the helper writes.
    Form,
    /// The account has no grant on this machine, or it belongs to another identity.
    Account,
    /// The folder is not on the owner's list. Says nothing about whether it exists.
    NotListed,
    /// The owner's list has it for reading only.
    ReadOnly,
    /// The owner's list has it for a shorter time.
    TooLong(u32),
    /// Something can't be shown.
    Shown(ShownError),
    /// The document doesn't match the policy.
    Mismatch,
}

impl FolderError {
    /// A stable name for events and the API.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::Form => "bad_form",
            Self::Account => "account_not_allowed",
            Self::NotListed => "folder_not_listed",
            Self::ReadOnly => "folder_read_only",
            Self::TooLong(_) => "time_too_long",
            Self::Shown(_) => "cannot_be_shown",
            Self::Mismatch => "policy_mismatch",
        }
    }
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str("the request is not in the expected form"),
            Self::Account => f.write_str("this account may not ask for anything on this machine"),
            Self::NotListed => f.write_str("this folder isn't on the owner's list"),
            Self::ReadOnly => f.write_str("the owner lends this folder for reading only"),
            Self::TooLong(m) => write!(f, "the owner lends this folder for {m} minutes at most"),
            Self::Shown(e) => write!(f, "the folder can't be shown to a person: {e}"),
            Self::Mismatch => f.write_str("the policy on this machine and in Keyholder differ"),
        }
    }
}

impl std::error::Error for FolderError {}

/// Finds the entry on the owner's list that allows a request, and returns its path.
///
/// # Errors
///
/// Returns why none does. For a folder outside the list this is always the same answer.
pub fn listed<'a>(
    section: &'a Section,
    account: &str,
    path: &str,
    write: bool,
    minutes: u32,
) -> Result<&'a str, FolderError> {
    let grant = section.accounts.get(account).ok_or(FolderError::Account)?;
    if !plain_path(path) || never_lent(path).is_some() {
        return Err(FolderError::NotListed);
    }
    let over = || grant.folders.iter().filter(|(p, _)| under(path, p));
    if over().next().is_none() {
        return Err(FolderError::NotListed);
    }
    let writable = || over().filter(|(_, r)| r.write || !write);
    let longest = writable()
        .map(|(_, r)| r.max_minutes)
        .max()
        .ok_or(FolderError::ReadOnly)?;
    writable()
        .find(|(_, r)| (1..=r.max_minutes).contains(&minutes))
        .map(|(p, _)| p.as_str())
        .ok_or(FolderError::TooLong(longest))
}

impl FolderDoc {
    /// The exact text that is signed.
    #[must_use]
    pub fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Reads a document. It must be byte for byte what [`FolderDoc::text`] writes.
    ///
    /// # Errors
    ///
    /// [`FolderError::Form`].
    pub fn parse(text: &str) -> Result<Self, FolderError> {
        if text.len() > MAX_FOLDER_DOC_BYTES {
            return Err(FolderError::Form);
        }
        let d: Self = serde_json::from_str(text).map_err(|_| FolderError::Form)?;
        (d.v == FOLDER_VERSION && d.text() == text)
            .then_some(d)
            .ok_or(FolderError::Form)
    }

    /// Checks the document against a policy. The server does this before a person sees it, and the helper before it
    /// lends anything.
    ///
    /// # Errors
    ///
    /// Returns why it is refused.
    pub fn check(&self, section: &Section) -> Result<(), FolderError> {
        if self.v != FOLDER_VERSION
            || self.uid == 0
            || !super::run::is_hex32(&self.nonce)
            || !self.left_out.is_sound()
            || !self.starts_programs.is_sound()
            || self.largest.len() > MAX_LARGEST
            || self.included.len() > MAX_INCLUDED
            || self.files.saturating_add(self.folders) > MAX_ENTRIES
            || self.text().len() > MAX_FOLDER_DOC_BYTES
        {
            return Err(FolderError::Form);
        }
        if self.host != section.host {
            return Err(FolderError::Mismatch);
        }
        [&self.path, &self.owner]
            .into_iter()
            .chain(self.largest.iter().map(|f| &f.path))
            .chain(&self.left_out.first)
            .chain(&self.included)
            .chain(&self.starts_programs.first)
            .try_for_each(|t| check_line(t))
            .map_err(FolderError::Shown)?;
        section
            .accounts
            .get(&self.account)
            .filter(|g| g.identity == self.identity)
            .ok_or(FolderError::Account)?;
        // Nothing an AI made may end up as root's file.
        if self.write && self.owner == "root" {
            return Err(FolderError::Form);
        }
        listed(section, &self.account, &self.path, self.write, self.minutes).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn section(folders: &Value) -> Section {
        serde_json::from_value(json!({
            "host": HostId::from_parts(1, [1; 10]).unwrap(), "serial": 1,
            "accounts": { "agent": {
                "identity": IdentityId::from_parts(1, [2; 10]).unwrap(), "folders": folders } },
            "tasks": {},
        }))
        .unwrap()
    }

    fn doc() -> FolderDoc {
        FolderDoc {
            v: FOLDER_VERSION,
            id: FolderLoanId::from_parts(1, [3; 10]).unwrap(),
            host: HostId::from_parts(1, [1; 10]).unwrap(),
            nonce: "ab".repeat(32),
            account: "agent".into(),
            uid: 1001,
            identity: IdentityId::from_parts(1, [2; 10]).unwrap(),
            serial: 1,
            path: "/home/sam/projects/site".into(),
            dev: 1,
            inode: 2,
            owner: "sam".into(),
            write: true,
            minutes: 60,
            files: 2,
            folders: 1,
            bytes: 10,
            largest: vec![],
            left_out: Listed::default(),
            included: BTreeSet::new(),
            git: true,
            starts_programs: Listed::default(),
            already_open: false,
        }
    }

    fn rules() -> Section {
        section(&json!({
            "/home/sam/projects": { "write": true, "max_minutes": 60 },
            "/home/sam/projects/docs": { "write": false, "max_minutes": 480 },
        }))
    }

    #[test]
    fn some_folders_can_never_be_listed() {
        for no in [
            "/",
            "/etc",
            "/etc/app",
            "/lib64/x",
            "/libexec",
            "/usr/local/x",
            "/var",
            "/var/lib/x",
            "/run/x",
            "/tmp/x",
            "/home",
            "/home/sam",
            "/root/x",
            "home/sam/x",
            "/srv/../etc",
            "/srv/",
            "/srv/a\u{202e}b",
            "/var/wwwroot",
        ] {
            let s = section(&json!({ no: { "write": false, "max_minutes": 1 } }));
            assert!(
                matches!(s.check(), Err(super::super::PolicyError::Folder { .. })),
                "{no:?}"
            );
        }
        for yes in [
            "/srv",
            "/home/sam/x",
            "/var/www",
            "/var/www/html",
            "/opt/app",
            "/data",
            "/etcetera",
        ] {
            let s = section(&json!({ yes: { "write": true, "max_minutes": 1440 } }));
            assert_eq!(s.check(), Ok(()), "{yes:?}");
        }
        for minutes in [0, 1441] {
            let s = section(&json!({ "/srv/x": { "write": true, "max_minutes": minutes } }));
            assert!(s.check().is_err());
        }
    }

    #[test]
    fn a_request_must_fit_one_entry_whole() {
        let s = rules();
        let ask = |p: &str, w, m| listed(&s, "agent", p, w, m);
        assert_eq!(
            ask("/home/sam/projects", true, 60),
            Ok("/home/sam/projects")
        );
        assert_eq!(
            ask("/home/sam/projects/docs/a", false, 480),
            Ok("/home/sam/projects/docs")
        );
        // Writing for long is in no single entry, though each half is in one.
        assert_eq!(
            ask("/home/sam/projects/docs", true, 61),
            Err(FolderError::TooLong(60))
        );
        for outside in [
            "/home/sam/projects2",
            "/home/sam",
            "/etc/shadow",
            "/home/sam/projects/../.ssh",
            "/home/sam/projects/",
            "relative",
        ] {
            assert_eq!(
                ask(outside, false, 1),
                Err(FolderError::NotListed),
                "{outside}"
            );
        }
        assert_eq!(
            ask("/home/sam/projects", false, 0),
            Err(FolderError::TooLong(60))
        );
        assert_eq!(
            listed(&s, "other", "/home/sam/projects", false, 1),
            Err(FolderError::Account)
        );
        let read = section(&json!({ "/srv/x": { "write": false, "max_minutes": 5 } }));
        assert_eq!(
            listed(&read, "agent", "/srv/x", true, 1),
            Err(FolderError::ReadOnly)
        );
    }

    #[test]
    fn only_what_takes_access_away_applies_at_once() {
        let old = rules();
        let allows = |s: &Section, p: &str, w, m| listed(s, "agent", p, w, m).is_ok();
        // Longer, writable and new folders wait. A shorter time and a removed folder don't.
        let new = section(&json!({
            "/home/sam/projects": { "write": true, "max_minutes": 30 },
            "/srv/new": { "write": false, "max_minutes": 5 },
        }));
        let now = old.in_force(&new);
        assert!(!allows(&now, "/home/sam/projects", true, 60));
        assert!(allows(&now, "/home/sam/projects", true, 30));
        assert!(!allows(&now, "/home/sam/projects/docs", false, 480));
        assert!(!allows(&now, "/srv/new", false, 5));
        assert_ne!(now, new);
        // Without the narrower entry, nothing more is allowed than before.
        let fewer = section(&json!({ "/home/sam/projects": { "write": true, "max_minutes": 60 } }));
        assert_eq!(old.in_force(&fewer), fewer);

        let mut named = fewer.clone();
        named.leave_out.insert("*.sqlite".into());
        assert_eq!(
            fewer.in_force(&named),
            named,
            "adding a name waits for nothing"
        );
        assert_eq!(named.in_force(&fewer), named, "removing one waits");
    }

    #[test]
    fn a_policy_without_folders_reads_as_before() {
        let text = section(&json!({})).text();
        assert!(
            !text.contains("folders") && !text.contains("leave_out"),
            "{text}"
        );
        assert!(Section::parse(&text).is_ok());
    }

    #[test]
    fn names_that_look_like_secrets_are_left_out() {
        let none = BTreeSet::new();
        for yes in [
            ".env",
            ".ENV",
            ".env.local",
            "prod.env",
            "server.key",
            "a.PEM",
            "id_ed25519",
            ".aws",
            "credentials",
            "credentials.json",
            "secrets.yml",
            "terraform.tfstate",
            ".terraform",
            ".htpasswd",
            ".git-credentials",
        ] {
            assert!(is_secret_name(yes, &none), "{yes}");
        }
        for no in [
            ".env.example",
            "env",
            "secrets.py",
            "credentials.rs",
            "id_ed25519.pub",
            "keys.md",
            "monkey",
            ".git",
            "Makefile",
            "environment",
            "",
        ] {
            assert!(!is_secret_name(no, &none), "{no}");
        }
        let more = BTreeSet::from([
            "*.sqlite".to_owned(),
            "Private*".to_owned(),
            "notes".to_owned(),
        ]);
        for yes in ["app.sqlite", "private-plan.md", "NOTES", ".env"] {
            assert!(is_secret_name(yes, &more), "{yes}");
        }
        assert!(!is_secret_name("notes.md", &more));
    }

    #[test]
    fn the_owners_names_are_simple() {
        for ok in ["*.db", "data*", "x", "dump.sql"] {
            assert!(is_name_rule(ok), "{ok}");
        }
        for no in ["", "*", "**", "a*b", "*a*", "a/b", ".", "..", "a\nb"] {
            assert!(!is_name_rule(no), "{no:?}");
        }
    }

    #[test]
    fn a_private_key_is_found_and_code_about_one_is_not() {
        for yes in [
            "x\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            "-----BEGIN PRIVATE KEY-----\r\nabc",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "AGE-SECRET-KEY-1ABC",
        ] {
            assert!(is_secret_text(yes.as_bytes()), "{yes}");
        }
        for no in [
            "if s.starts_with(\"-----BEGIN PRIVATE KEY-----\")",
            "-----BEGIN PUBLIC KEY-----",
            "",
        ] {
            assert!(!is_secret_text(no.as_bytes()), "{no}");
        }
    }

    #[test]
    fn a_document_is_checked_whole() {
        let s = rules();
        assert_eq!(doc().check(&s), Ok(()));
        assert_eq!(FolderDoc::parse(&doc().text()), Ok(doc()));
        assert_eq!(
            FolderDoc::parse(&format!(" {}", doc().text())),
            Err(FolderError::Form)
        );
        let bad = |change: fn(&mut FolderDoc)| {
            let mut d = doc();
            change(&mut d);
            d.check(&s).unwrap_err().rule()
        };
        assert_eq!(bad(|d| d.owner = "root".into()), "bad_form");
        assert_eq!(bad(|d| d.uid = 0), "bad_form");
        assert_eq!(bad(|d| d.nonce = "ab".into()), "bad_form");
        assert_eq!(bad(|d| d.left_out.count = 3), "bad_form");
        assert_eq!(bad(|d| d.files = MAX_ENTRIES), "bad_form");
        assert_eq!(bad(|d| d.minutes = 61), "time_too_long");
        assert_eq!(bad(|d| d.path = "/srv/x".into()), "folder_not_listed");
        assert_eq!(
            bad(|d| d.identity = IdentityId::from_parts(1, [9; 10]).unwrap()),
            "account_not_allowed"
        );
        assert_eq!(
            bad(|d| d.host = HostId::from_parts(1, [9; 10]).unwrap()),
            "policy_mismatch"
        );
        assert_eq!(
            bad(|d| d.starts_programs.add("a\u{202e}b".into())),
            "cannot_be_shown"
        );
    }

    #[test]
    fn a_list_keeps_the_whole_number() {
        let mut l = Listed::default();
        for i in 0..60 {
            l.add(i.to_string());
        }
        assert_eq!((l.count, l.first.len()), (60, MAX_LISTED));
        assert!(l.is_sound());
    }
}
