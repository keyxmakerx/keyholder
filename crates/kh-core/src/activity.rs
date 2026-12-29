//! What a machine tells Keyholder about what an AI's account did there (decision 0005).
//!
//! The full record stays on the machine. Both sides use these types: the helper makes them so that they pass
//! [`Batch::check`], and Keyholder checks them again, since it trusts no machine.

use crate::id::FolderLoanId;
use crate::redact::redact_args;
use crate::root::shown::{check_line, shown};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// The most characters of a program's arguments that leave the machine.
pub const MAX_LINE: usize = 1000;
/// The most characters of a program's path that leave the machine.
pub const MAX_PROGRAM: usize = 300;
/// The most characters of a file's path that leave the machine.
pub const MAX_PATH: usize = 500;
/// The most programs one batch lists, and the most things done with files.
pub const MAX_ROWS: usize = 500;
/// The most bytes of JSON for all programs of a batch.
pub const MAX_ROWS_BYTES: usize = 250 * 1024;
/// The most bytes of JSON for all things done with files.
pub const MAX_FILES_BYTES: usize = 150 * 1024;
/// How long Keyholder believes a machine's last word that recording works.
pub const REPORT_COUNTS_MS: i64 = 5 * 60 * 1000;

/// How recording stands on a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recording {
    /// It works.
    On,
    /// The kernel's audit system can't be reached.
    NoAudit,
    /// Auditing is turned off.
    Off,
    /// No audit daemon runs.
    NoDaemon,
    /// The audit settings are locked without the helper's rules.
    Locked,
    /// A rule turns auditing off for new processes.
    TasksBlind,
    /// A rule leaves out records that are needed.
    Excluded,
    /// The helper's rules can't be put in place.
    Rules,
    /// `io_uring` is on for an account.
    Ring,
    /// The kernel has no setting for `io_uring`.
    RingUnknown,
    /// The kernel runs x32 programs.
    X32,
    /// An account has a process from before the recording.
    OldProcess,
    /// A test program left no record.
    Probe,
    /// Records can't be written.
    Disk,
    /// Records were lost.
    Lost,
    /// Summaries wait too long for Keyholder.
    Unsent,
    /// Recording works, but Keyholder or a vault is on the same machine, so nothing may start there.
    BesideKeyholder,
    /// It couldn't be checked.
    Unclear,
}

impl Recording {
    /// The name in the API, the database and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::NoAudit => "no_audit",
            Self::Off => "off",
            Self::NoDaemon => "no_daemon",
            Self::Locked => "locked",
            Self::TasksBlind => "tasks_blind",
            Self::Excluded => "excluded",
            Self::Rules => "rules",
            Self::Ring => "ring",
            Self::RingUnknown => "ring_unknown",
            Self::X32 => "x32",
            Self::OldProcess => "old_process",
            Self::Probe => "probe",
            Self::Disk => "disk",
            Self::Lost => "lost",
            Self::Unsent => "unsent",
            Self::BesideKeyholder => "beside_keyholder",
            Self::Unclear => "unclear",
        }
    }

    /// Reads such a name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::from(s)).ok()
    }

    /// For the machine's page: how it stands, as a sentence.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::On => "Every program its AI accounts start is recorded.",
            Self::NoAudit => "The Linux audit system can't be reached there.",
            Self::Off => "Auditing is turned off there.",
            Self::NoDaemon => "The audit daemon, auditd, doesn't run there.",
            Self::Locked => "The audit settings are locked there, without Keyholder's rules.",
            Self::TasksBlind => "An audit rule there turns recording off for new programs.",
            Self::Excluded => "An audit rule there leaves out records that are needed.",
            Self::Rules => "Keyholder's audit rules can't be put in place there.",
            Self::Ring => {
                "io_uring is on for an AI's account there, and what it does can't be recorded."
            }
            Self::RingUnknown => "The Linux version there can't turn off io_uring.",
            Self::X32 => "The kernel there runs x32 programs, which can't be recorded.",
            Self::OldProcess => {
                "An AI's account has a program running from before the recording began. “sudo kh-hostd doctor” there says \
                 which, and how to end it."
            }
            Self::Probe => "A test program there left no record.",
            Self::Disk => "The records can't be written there.",
            Self::Lost => "Records were lost there. It waits for you to look.",
            Self::Unsent => "What was recorded there didn't reach Keyholder for over an hour.",
            Self::BesideKeyholder => {
                "Keyholder or a vault is on that same machine, where root could take every key. What the AI accounts do is \
                 still recorded."
            }
            Self::Unclear => "The machine can't tell whether everything is recorded.",
        }
    }
}

/// One program that an account started, or the same one several times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ran {
    /// When first, in Unix milliseconds.
    pub at: u64,
    /// How often in this batch.
    pub times: u32,
    /// The account.
    pub account: String,
    /// The program's file.
    pub program: String,
    /// Its arguments with its own name first, without what looks like a secret.
    pub line: String,
    /// Whether something was left off.
    pub cut: bool,
    /// Whether it ran as root, for the account.
    pub root: bool,
    /// Whether this is a use of `io_uring` instead, whose work can't be recorded.
    pub ring: bool,
    /// The other added account that its login names, if there is one. `account` is the one it ran as.
    pub login: Option<String>,
}

/// Shortens a text to `most` characters. Returns whether it had to.
fn cut(text: &mut String, most: usize) -> bool {
    match text.char_indices().nth(most) {
        None => false,
        Some((i, _)) => {
            text.truncate(i);
            true
        }
    }
}

/// Arguments as one line, quoted the way a shell would need it.
fn joined(args: &[String]) -> String {
    let mut out = String::new();
    for a in args {
        if !out.is_empty() {
            out.push(' ');
        }
        let plain = !a.is_empty()
            && a.chars()
                .all(|c| c.is_alphanumeric() || "_@%+=:,./-[]".contains(c));
        if plain {
            out.push_str(a);
        } else {
            let _ = write!(out, "'{}'", a.replace('\'', "'\\''"));
        }
    }
    out
}

/// The text with only those characters written out that can't be shown.
fn visible(text: &str) -> String {
    if check_line(text).is_ok() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if check_line(c.encode_utf8(&mut [0; 4])).is_ok() {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
    }
    // Such as a long run of accents, each of which is fine by itself.
    shown(&out)
}

impl Ran {
    /// What may leave the machine about one start.
    #[must_use]
    pub fn new(
        at: u64,
        account: &str,
        program: &str,
        args: &[String],
        root: bool,
        ring: bool,
    ) -> Self {
        let mut line = visible(&joined(&redact_args(args)));
        let mut program = visible(program);
        let short = cut(&mut line, MAX_LINE) | cut(&mut program, MAX_PROGRAM);
        Self {
            at,
            times: 1,
            account: account.to_owned(),
            program,
            line,
            cut: short,
            root,
            ring,
            login: None,
        }
    }

    /// Whether both are the same but for the time and the count.
    #[must_use]
    pub fn same(&self, o: &Self) -> bool {
        (
            &self.account,
            &self.program,
            &self.line,
            self.cut,
            self.root,
            self.ring,
            &self.login,
        ) == (
            &o.account, &o.program, &o.line, o.cut, o.root, o.ring, &o.login,
        )
    }
}

/// What was done with a file in a lent folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    /// Opened for reading.
    Read,
    /// Made.
    Created,
    /// Opened for writing, or found to be different.
    Written,
    /// Given another name.
    Renamed,
    /// Removed.
    Deleted,
    /// Its owner, mode or attributes were changed.
    Rights,
    /// Nothing is known: the folder couldn't be looked at.
    Unchecked,
}

impl FileAction {
    /// The name in the API and the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Created => "created",
            Self::Written => "written",
            Self::Renamed => "renamed",
            Self::Deleted => "deleted",
            Self::Rights => "rights",
            Self::Unchecked => "unchecked",
        }
    }
}

/// One thing that was done with a file in a lent folder, or the same thing several times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Touched {
    /// When first, in Unix milliseconds.
    pub at: u64,
    /// How often in this batch.
    pub times: u32,
    /// The account, or `None` if no record says who it was.
    pub account: Option<String>,
    /// The loan.
    pub loan: FolderLoanId,
    /// What was done.
    pub action: FileAction,
    /// The file, from the lent folder. Empty for that folder itself.
    pub path: String,
    /// Its new name, if it was renamed.
    pub to: Option<String>,
    /// The program that did it. Empty if that isn't known.
    pub program: String,
    /// Its size afterwards, if that was looked at.
    pub size: Option<u64>,
    /// Whether something was left off.
    pub cut: bool,
    /// Whether root did it, for the account.
    pub root: bool,
    /// As in [`Ran`].
    pub login: Option<String>,
    /// If it was only tried, why it didn't work. Then `action` is what the program wanted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Refused>,
}

/// Why a file couldn't be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refused {
    /// The account has no right to do that with it.
    NoAccess,
    /// The loan left it out, such as one that looks like a secret.
    LeftOut,
}

impl Refused {
    /// The word for it in the API and the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoAccess => "no_access",
            Self::LeftOut => "left_out",
        }
    }
}

impl Touched {
    /// Makes every text in it fit to be shown.
    #[must_use]
    pub fn fit(mut self) -> Self {
        let texts = [
            (Some(&mut self.path), MAX_PATH),
            (self.to.as_mut(), MAX_PATH),
            (Some(&mut self.program), MAX_PROGRAM),
        ];
        for (t, most) in texts {
            if let Some(t) = t {
                *t = visible(t);
                self.cut |= cut(t, most);
            }
        }
        self
    }

    /// Whether both are the same but for the time, the count and the size.
    #[must_use]
    pub fn same(&self, o: &Self) -> bool {
        (self.loan, self.action, &self.path, &self.to, &self.program)
            == (o.loan, o.action, &o.path, &o.to, &o.program)
            && (&self.account, self.cut, self.root, &self.login)
                == (&o.account, o.cut, o.root, &o.login)
            && self.refused == o.refused
    }
}

/// An account that a folder is lent to made so many refused tries that they could push others' records out of the
/// machine's audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flood {
    /// The loan.
    pub loan: FolderLoanId,
    /// How many tries there were, in the lent folder and anywhere else.
    pub tries: u64,
}

/// What the accounts of one machine did in about a minute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    /// Counted from 1 for each machine, without gaps.
    pub number: u64,
    /// The time of the first thing in it, in Unix milliseconds.
    pub from: u64,
    /// The time of the last.
    pub to: u64,
    /// The programs.
    pub ran: Vec<Ran>,
    /// How many more starts there were than fit.
    pub more: u64,
    /// What was done with files in lent folders.
    pub files: Vec<Touched>,
    /// How many more of those there were than fit.
    pub more_files: u64,
    /// The loans whose account made very many refused tries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub floods: Vec<Flood>,
    /// The SHA-256 of the machine's full record for it, in hex. That record starts with a random number, so nothing in
    /// it can be guessed from this.
    pub record_sha256: String,
}

/// Why a batch isn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadBatch(pub &'static str);

impl std::fmt::Display for BadBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BadBatch {}

/// Times that fit a database's signed number and are not nonsense: up to the year 9999.
const LAST_MS: u64 = 253_402_300_799_999;

impl Batch {
    /// Checks every limit.
    ///
    /// # Errors
    ///
    /// The first thing that is wrong. It never names a value.
    pub fn check(&self) -> Result<(), BadBatch> {
        let bad = |ok: bool, why| if ok { Ok(()) } else { Err(BadBatch(why)) };
        bad(
            (1..=LAST_MS).contains(&self.number),
            "the number is out of range",
        )?;
        bad(
            self.from <= self.to && self.to <= LAST_MS,
            "the times are out of range",
        )?;
        bad(
            self.more <= LAST_MS && self.more_files <= LAST_MS,
            "the count is out of range",
        )?;
        bad(
            self.ran.len() <= MAX_ROWS
                && self.files.len() <= MAX_ROWS
                && self.floods.len() <= MAX_ROWS,
            "there are too many rows",
        )?;
        bad(
            self.floods.iter().all(|f| (1..=LAST_MS).contains(&f.tries)),
            "a row is out of range",
        )?;
        bad(
            self.record_sha256.len() == 64
                && self
                    .record_sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "a hash is 64 hex digits",
        )?;
        let fits = |t: &str, most| t.chars().count() <= most && check_line(t).is_ok();
        let name = |a: &str| {
            bad(
                !a.is_empty() && fits(a, 64),
                "an account's name can't be shown",
            )
        };
        for f in &self.files {
            bad(
                f.times >= 1 && f.at <= LAST_MS && f.size.is_none_or(|s| s <= LAST_MS),
                "a row is out of range",
            )?;
            bad(
                (f.action == FileAction::Renamed) == f.to.is_some(),
                "only a renamed file has another name",
            )?;
            bad(
                f.refused.is_none()
                    || matches!(
                        f.action,
                        FileAction::Read | FileAction::Created | FileAction::Written
                    ),
                "only opening can be refused",
            )?;
            f.account.as_deref().map_or(Ok(()), name)?;
            f.login.as_deref().map_or(Ok(()), name)?;
            bad(fits(&f.program, MAX_PROGRAM), "a program can't be shown")?;
            bad(
                fits(&f.path, MAX_PATH) && f.to.as_ref().is_none_or(|t| fits(t, MAX_PATH)),
                "a path can't be shown",
            )?;
        }
        for r in &self.ran {
            bad(r.times >= 1 && r.at <= LAST_MS, "a row is out of range")?;
            name(&r.account)?;
            r.login.as_deref().map_or(Ok(()), name)?;
            bad(fits(&r.program, MAX_PROGRAM), "a program can't be shown")?;
            bad(fits(&r.line, MAX_LINE), "arguments can't be shown")?;
        }
        Ok(())
    }

    /// The SHA-256 over all of it, which the event log keeps.
    ///
    /// # Panics
    ///
    /// Never: these types always have a JSON form.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(serde_json::to_vec(self).unwrap_or_default()).into()
    }
}

/// The most bytes of JSON that say what changed in a folder.
pub const MAX_CHANGES_BYTES: usize = 1024 * 1024;
/// The most files that one such answer names.
pub const MAX_CHANGES: usize = 2000;
/// The most programs that one [`Change`] names.
pub const MAX_CHANGE_PROGRAMS: usize = 5;
/// The longest path in it.
const MAX_CHANGED_PATH: usize = 4096;

/// Why there are no lines to show for a file.
pub const NO_TEXT: &str = "Its contents aren't kept: it is a folder or a link, too large, not text, or it looks like it holds a secret.";

/// How one file in a lent folder differs from what it was before the loan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// The file, from the lent folder.
    pub path: String,
    /// Its size before, or `None` if it wasn't there.
    pub was: Option<u64>,
    /// Its size at the last look, or `None` if it was gone.
    pub now: Option<u64>,
    /// The programs that the kernel's records name for it. If there are none, it isn't known who changed it.
    pub programs: Vec<String>,
    /// Whether some of the changes have no record.
    pub unexplained: bool,
    /// What it held in the end is what it held before.
    pub same: bool,
    /// The lines that differ, or `None` if the machine kept no text of it.
    pub lines: Option<String>,
    /// Whether some of the lines are left out here.
    pub cut: bool,
}

impl Change {
    /// Whether its names are short enough for an answer.
    #[must_use]
    pub fn fits(&self) -> bool {
        self.path.len() <= MAX_CHANGED_PATH
            && self.programs.len() <= MAX_CHANGE_PROGRAMS
            && self.programs.iter().all(|p| p.len() <= MAX_CHANGED_PATH)
    }
}

/// What a machine answers to an order that the owner signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// What changed in the folder.
    Changes {
        /// By path.
        files: Vec<Change>,
        /// How many more changed than are listed.
        more: u32,
    },
    /// Recording may go on after lost records.
    Seen {},
    /// The machine has nothing of the kind.
    Nothing {},
    /// The machine doesn't believe the order.
    Refused {},
    /// It couldn't be done. The machine's own log says why.
    Failed {},
}

impl Answer {
    /// Whether it keeps to the limits.
    ///
    /// # Errors
    ///
    /// It doesn't.
    pub fn check(&self) -> Result<(), BadBatch> {
        let Self::Changes { files, .. } = self else {
            return Ok(());
        };
        if files.len() > MAX_CHANGES || !files.iter().all(Change::fits) {
            return Err(BadBatch("there is more than fits in one answer"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ran(args: &[&str]) -> Ran {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        Ran::new(5, "ai", "/bin/x", &args, false, false)
    }

    fn batch(ran: Vec<Ran>) -> Batch {
        Batch {
            number: 1,
            from: 1,
            to: 9,
            ran,
            more: 0,
            files: Vec::new(),
            more_files: 0,
            floods: Vec::new(),
            record_sha256: "0a".repeat(32),
        }
    }

    #[test]
    fn whatever_an_ai_types_makes_a_row_that_passes() {
        let long = "é ".repeat(5000);
        let rows = vec![
            ran(&[]),
            ran(&["sh", "-c", "a\nb\u{202e}c\u{1b}[2K"]),
            ran(&["x", &long]),
            ran(&[
                "x",
                &"e\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}".repeat(3),
            ]),
            Ran::new(1, "ai", &"/\n".repeat(900), &[], true, true),
        ];
        assert!(rows[2].cut && rows[4].cut && !rows[1].cut);
        batch(rows).check().unwrap();
    }

    #[test]
    fn a_line_reads_like_a_shells_and_holds_no_password() {
        assert_eq!(
            ran(&["touch", "it's", "", "a b"]).line,
            "touch 'it'\\''s' '' 'a b'"
        );
        assert_eq!(ran(&["mysql", "-phunter2"]).line, "mysql -p[redacted]");
        assert_eq!(ran(&["é", "a\u{202e}\"b"]).line, "é 'a\\u{202e}\"b'");
        // The secret goes before the cut, so half of one can't be left.
        let near = format!("{} PASSWORD=hunter2", "x".repeat(985));
        assert!(!ran(&["sh", "-c", &near]).line.contains("hunt"));
    }

    #[test]
    fn a_batch_out_of_its_limits_is_refused() {
        let ok = batch(vec![ran(&["ls"])]);
        ok.check().unwrap();
        let change = |f: fn(&mut Batch)| {
            let mut b = ok.clone();
            f(&mut b);
            b.check().unwrap_err();
            assert_ne!(b.sha256(), ok.sha256());
        };
        change(|b| b.number = 0);
        change(|b| b.from = 10);
        change(|b| b.to = u64::MAX);
        change(|b| b.record_sha256 = "0A".repeat(32));
        change(|b| b.ran[0].times = 0);
        change(|b| {
            b.floods = vec![Flood {
                loan: FolderLoanId::from_parts(1, [1; 10]).unwrap(),
                tries: 0,
            }];
        });
        change(|b| b.ran[0].line = "a\nb".to_owned());
        change(|b| b.ran[0].line = "x".repeat(MAX_LINE + 1));
        change(|b| b.ran[0].account.clear());
        change(|b| b.ran = vec![b.ran[0].clone(); MAX_ROWS + 1]);
    }

    #[test]
    fn whatever_a_file_is_called_makes_a_row_that_passes() {
        let row = |path: &str| {
            Touched {
                at: 1,
                times: 1,
                account: None,
                loan: FolderLoanId::from_parts(1, [1; 10]).unwrap(),
                action: FileAction::Renamed,
                path: path.to_owned(),
                to: Some(format!("{path}x")),
                program: path.to_owned(),
                size: Some(1),
                cut: false,
                root: false,
                login: None,
                refused: None,
            }
            .fit()
        };
        let mut b = batch(Vec::new());
        let long = "a/".repeat(900);
        b.files = [
            "",
            " ",
            "a\nb",
            "\u{202e}gpj.exe",
            "e\u{301}\u{301}\u{301}\u{301}",
            &long,
        ]
        .map(row)
        .into();
        b.check().unwrap();
        assert!(b.files[5].cut && !b.files[2].cut);
        let change = |f: fn(&mut Touched)| {
            let mut b = b.clone();
            f(&mut b.files[2]);
            b.check().unwrap_err();
        };
        change(|f| f.to = None);
        change(|f| f.action = FileAction::Read);
        change(|f| f.path = "a\nb".to_owned());
        change(|f| f.account = Some(String::new()));
        change(|f| f.times = 0);
    }

    #[test]
    fn names_go_both_ways() {
        for r in [
            Recording::On,
            Recording::X32,
            Recording::RingUnknown,
            Recording::NoAudit,
        ] {
            assert_eq!(Recording::parse(r.as_str()), Some(r));
        }
        assert_eq!(Recording::parse("fine"), None);
    }
}
