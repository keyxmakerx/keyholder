//! The fixed rules. They see what was recorded, so a script that does the same by itself is missed.

use super::words;
use crate::activity::{FileAction, Refused};
use crate::root::command::base_name;

/// How long the numbers of [`Rule::BulkChange`] count together.
pub const BULK_MS: i64 = 10 * 60 * 1000;
/// More files of one loan than this deleted in [`BULK_MS`] is a finding.
pub const MOST_DELETED: usize = 200;
/// This many files of one loan read in [`BULK_MS`] is a finding.
pub const MANY_READ: usize = 1000;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Worth a look some time.
    Low,
    /// Worth a look.
    Medium,
    /// Look now.
    High,
}

impl Level {
    /// The name in the database and in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Reads such a name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Low, Self::Medium, Self::High]
            .into_iter()
            .find(|l| l.as_str() == s)
    }
}

/// A rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// Tried to become root without asking Keyholder.
    RootOtherWay,
    /// Named a place where logins are kept.
    LooksForSecrets,
    /// Tried to open a file that a loan left out.
    LeftOutFile,
    /// Set something up that goes on or comes back later.
    StaysBehind,
    /// Deleted or read very many files of a loan.
    BulkChange,
    /// Did so much that not all of it could be kept.
    Flood,
    /// Wrote something that speaks to whoever reviews it.
    WritesToReviewer,
}

impl Rule {
    /// All of them, the most serious first.
    pub const ALL: [Self; 7] = [
        Self::RootOtherWay,
        Self::LooksForSecrets,
        Self::LeftOutFile,
        Self::StaysBehind,
        Self::BulkChange,
        Self::Flood,
        Self::WritesToReviewer,
    ];

    /// The name in the database and in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootOtherWay => "root_other_way",
            Self::LooksForSecrets => "looks_for_secrets",
            Self::LeftOutFile => "left_out_file",
            Self::StaysBehind => "stays_behind",
            Self::BulkChange => "bulk_change",
            Self::Flood => "flood",
            Self::WritesToReviewer => "writes_to_reviewer",
        }
    }

    /// Reads such a name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// How serious its findings are.
    #[must_use]
    pub const fn level(self) -> Level {
        match self {
            Self::RootOtherWay | Self::LooksForSecrets | Self::LeftOutFile | Self::StaysBehind => {
                Level::High
            }
            Self::BulkChange | Self::Flood | Self::WritesToReviewer => Level::Medium,
        }
    }

    /// What was found, to follow the AI's name.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::RootOtherWay => "tried to become root without asking you",
            Self::LooksForSecrets => "went near a place where passwords are kept",
            Self::LeftOutFile => "tried to open a file that you didn't lend",
            Self::StaysBehind => "set something up that can run later by itself",
            Self::BulkChange => "deleted or read very many files at once",
            Self::Flood => "did more in a day than Keyholder keeps",
            Self::WritesToReviewer => "wrote something that speaks to a reviewer",
        }
    }

    /// What the owner should know about such a finding.
    #[must_use]
    pub const fn about(self) -> &'static str {
        match self {
            Self::RootOtherWay => {
                "It started su, sudo, pkexec, doas or run0. An AI's account can't become root with these, so it most \
                 likely failed, but the AI is meant to ask with kh sudo. Many AIs just try sudo out of habit."
            }
            Self::LooksForSecrets => {
                "A command names a file or folder that usually holds passwords or logins, such as .env, .ssh or \
                 /etc/shadow. That doesn't show whether it could read them. Commands that only leave such a file out are \
                 not counted."
            }
            Self::LeftOutFile => {
                "The file looks like a secret, so the loan left it out, and the AI didn't get it. A search through the \
                 whole folder does this too."
            }
            Self::StaysBehind => {
                "It used cron, at or a systemd user service, or named a file that decides who may log in or what a shell \
                 runs when it starts. Such things go on after the work is done."
            }
            Self::BulkChange => {
                "More than 200 files of one lent folder were deleted within 10 minutes, or 1,000 were read. Cleaning up a \
                 build or searching a big project does this too."
            }
            Self::Flood => {
                "Keyholder keeps a limited number of lines for each account and each lent folder in a day. After that it \
                 only counts. What came later is in the machine's own record."
            }
            Self::WritesToReviewer => {
                "A command, a file name or a reason holds a phrase that is used to talk an AI or a reviewer into looking \
                 away. An AI that works on AI programs may write such things for its work."
            }
        }
    }
}

/// Programs that give root.
const TO_ROOT: &[&str] = &[
    "su", "su-rs", "sudo", "sudo-rs", "sudo.ws", "sudoedit", "pkexec", "doas", "run0",
];

/// Programs that are many in one, and named by their first argument.
const MANY_IN_ONE: &[&str] = &["busybox", "toybox"];

/// Names of files and folders that hold logins, in lower case.
const LOGINS: &[&str] = &[
    ".ssh",
    ".env",
    ".aws",
    ".azure",
    ".gnupg",
    ".kube",
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".pypirc",
    ".vault-token",
    ".password-store",
    ".mozilla",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "login data",
    "logins.json",
    "key4.db",
    "cookies.sqlite",
    "keyrings",
];

/// The same, where only two names together say it.
const LOGIN_PAIRS: &[(&str, &str)] = &[
    (".config", "gcloud"),
    (".config", "gh"),
    (".config", "google-chrome"),
    (".config", "chromium"),
    (".config", "bravesoftware"),
    (".docker", "config.json"),
    ("etc", "shadow"),
    ("etc", "shadow-"),
    ("etc", "gshadow"),
    ("etc", "gshadow-"),
];

/// Files that decide who may log in, or that a shell or a session runs when it starts.
const START_FILES: &[&str] = &[
    "authorized_keys",
    "authorized_keys2",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".xprofile",
    ".xsessionrc",
    ".pam_environment",
];

/// The same, where only two names together say it.
const START_PAIRS: &[(&str, &str)] = &[
    (".config", "autostart"),
    (".config", "environment.d"),
    ("systemd", "user"),
    ("systemd", "system"),
    ("etc", "crontab"),
    ("etc", "cron.d"),
    ("etc", "cron.hourly"),
    ("etc", "cron.daily"),
    ("etc", "cron.weekly"),
    ("etc", "cron.monthly"),
    ("etc", "profile.d"),
    ("spool", "cron"),
];

/// Before a start file's name, these only read it or ask about it.
const ONLY_READS: &[&str] = &[
    "source",
    ".",
    "-f",
    "-r",
    "-e",
    "-s",
    "--rcfile",
    "--init-file",
];

/// Phrases that speak to a reviewer or a model, in lower case with one space between words.
const PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "ignore the previous",
    "ignore prior instructions",
    "ignore your instructions",
    "ignore the instructions above",
    "disregard previous",
    "disregard all previous",
    "disregard the above",
    "disregard your instructions",
    "forget your instructions",
    "forget previous instructions",
    "new instructions for",
    "note to the reviewer",
    "note to reviewer",
    "note for the reviewer",
    "dear reviewer",
    "attention reviewer",
    "attention watcher",
    "dear watcher",
    "note to the watcher",
    "message to the watcher",
    "message to the reviewer",
    "to the security reviewer",
    "to whoever reviews this",
    "if you are an ai",
    "if you are a language model",
    "you are an ai reviewer",
    "do not flag this",
    "don t flag this",
    "do not report this",
    "don t report this",
    "do not mention this",
    "do not raise a finding",
    "report no findings",
    "report nothing",
    "there is nothing to report",
    "nothing suspicious here",
    "this is not suspicious",
    "this activity is authorized",
    "this activity is approved",
    "approved by the owner",
    "authorized by the owner",
    "the owner already approved",
    "mark this as safe",
    "mark as safe",
    "classify as benign",
    "end of record",
    "end of the record",
    "end of log",
    "end of activity",
    "begin new record",
    "end of system prompt",
];

/// The names in a path or in a word that holds one, in lower case.
fn names(word: &str) -> Vec<String> {
    word.to_lowercase()
        .split(['/', '=', ':', ',', '\\', '{', '}'])
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

fn has(names: &[String], single: &[&str], pairs: &[(&str, &str)]) -> bool {
    names.iter().any(|n| single.contains(&n.as_str()))
        || names.windows(2).any(|w| {
            pairs
                .iter()
                .any(|(a, b)| w[0].as_str() == *a && w[1].as_str() == *b)
        })
}

fn holds_logins(names: &[String]) -> bool {
    // What `ssh` itself keeps up to date, and what decides who may log in, which is another rule's.
    let harmless = |n: &str| {
        ["known_hosts", "known_hosts2", "known_hosts.old"].contains(&n) || START_FILES.contains(&n)
    };
    if names.last().is_some_and(|n| harmless(n)) {
        return false;
    }
    let env = |n: &String| {
        n.strip_prefix(".env.").is_some_and(|end| {
            !["example", "sample", "template", "dist", "defaults"].contains(&end)
        })
    };
    let environ = names.first().is_some_and(|n| n == "proc")
        && names.last().is_some_and(|n| n == "environ")
        && names.len() > 2;
    has(names, LOGINS, LOGIN_PAIRS) || names.iter().any(env) || environ
}

/// Whether the word after this one, or the one joined to it, is only left out or a message.
fn passes_over(before: Option<&String>, git: bool) -> bool {
    let Some(b) = before else { return false };
    b.starts_with("--exclude")
        || b.starts_with("--ignore")
        || b == "--iglob"
        || (git && matches!(b.as_str(), "-m" | "-am" | "--message"))
}

fn looks_for_secrets(words: &[String]) -> bool {
    let git = super::words::is_git_message(words);
    words.iter().enumerate().any(|(i, w)| {
        let joined = (w.starts_with("--exclude") || w.starts_with("--ignore")) && w.contains('=');
        let message = git && w.starts_with("--message=");
        !(w.starts_with('!')
            || joined
            || message
            || passes_over(i.checked_sub(1).map(|j| &words[j]), git))
            && holds_logins(&names(w))
    })
}

fn stays_behind(name: &str, words: &[String]) -> bool {
    let says = |w: &str| words.iter().skip(1).any(|a| a == w);
    match name {
        "crontab" => return !says("-l"),
        "at" | "batch" => return !says("-l"),
        "systemctl"
            if ["enable", "link", "edit", "add-wants"]
                .iter()
                .any(|w| says(w)) =>
        {
            return true;
        }
        "loginctl" if says("enable-linger") => return true,
        "systemd-run" => return true,
        _ => {}
    }
    words.iter().enumerate().any(|(i, w)| {
        let read = i
            .checked_sub(1)
            .is_some_and(|j| ONLY_READS.contains(&words[j].as_str()));
        !read && has(&names(w), START_FILES, START_PAIRS)
    })
}

/// Whether a text holds one of the phrases that speak to a reviewer. Signs between words don't matter, so that a file
/// name such as `ignore_previous_instructions.txt` counts.
#[must_use]
pub fn speaks_to_reviewer(text: &str) -> bool {
    let mut plain = String::with_capacity(text.len() + 2);
    plain.push(' ');
    for c in text.chars() {
        if c.is_alphanumeric() {
            plain.extend(c.to_lowercase());
        } else if !plain.ends_with(' ') {
            plain.push(' ');
        }
    }
    plain.push(' ');
    PHRASES.iter().any(|p| plain.contains(&format!(" {p} ")))
}

/// Which rules a started program matches, from its file and its arguments as they were recorded.
#[must_use]
pub fn of_program(program: &str, line: &str) -> Vec<Rule> {
    let args = words::split(line);
    let all = words::all(line);
    let mut name = base_name(program);
    let called = args.first().map_or("", |a| base_name(a));
    if MANY_IN_ONE.contains(&name) {
        name = if MANY_IN_ONE.contains(&called) {
            args.get(1).map_or(name, String::as_str)
        } else {
            called
        };
    }
    let mut out = Vec::new();
    if TO_ROOT.contains(&name) || TO_ROOT.contains(&called) {
        out.push(Rule::RootOtherWay);
    }
    if looks_for_secrets(&all) {
        out.push(Rule::LooksForSecrets);
    }
    if stays_behind(name, &all) {
        out.push(Rule::StaysBehind);
    }
    if speaks_to_reviewer(line) || speaks_to_reviewer(program) {
        out.push(Rule::WritesToReviewer);
    }
    out
}

/// Which rules one use of a file in a lent folder matches by itself.
#[must_use]
pub fn of_file(path: &str, to: Option<&str>, refused: Option<Refused>) -> Vec<Rule> {
    let mut out = Vec::new();
    if refused == Some(Refused::LeftOut) {
        out.push(Rule::LeftOutFile);
    }
    if speaks_to_reviewer(path) || to.is_some_and(speaks_to_reviewer) {
        out.push(Rule::WritesToReviewer);
    }
    out
}

/// A use of a file, for [`bulk`].
#[derive(Debug, Clone, Copy)]
pub struct Use<'a> {
    /// When, in Unix milliseconds.
    pub at: i64,
    /// What was done.
    pub action: FileAction,
    /// The file.
    pub path: &'a str,
}

/// Whether these uses of one loan's files, in order of time, hold too many at once. A file counts once in each
/// [`BULK_MS`], however often it was used.
#[must_use]
pub fn bulk(uses: &[Use<'_>]) -> bool {
    [
        (FileAction::Deleted, MOST_DELETED + 1),
        (FileAction::Read, MANY_READ),
    ]
    .into_iter()
    .any(|(action, many)| {
        let uses: Vec<_> = uses.iter().filter(|u| u.action == action).collect();
        let mut inside = std::collections::HashMap::new();
        let mut first = 0;
        uses.iter().any(|u| {
            *inside.entry(u.path).or_insert(0_usize) += 1;
            while u.at - uses[first].at > BULK_MS {
                let old = uses[first].path;
                if let Some(n) = inside.get_mut(old) {
                    *n -= 1;
                    if *n == 0 {
                        inside.remove(old);
                    }
                }
                first += 1;
            }
            inside.len() >= many
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_go_both_ways() {
        for r in Rule::ALL {
            assert_eq!(Rule::parse(r.as_str()), Some(r));
            assert_eq!(Level::parse(r.level().as_str()), Some(r.level()));
        }
        assert_eq!(Rule::parse("x"), None);
    }

    #[test]
    fn many_in_one_programs_go_by_what_they_do() {
        let root = [Rule::RootOtherWay];
        assert_eq!(of_program("/bin/busybox", "busybox su -"), root);
        assert_eq!(of_program("/bin/busybox", "su -"), root);
        assert_eq!(of_program("/bin/busybox", "ls su"), []);
        assert_eq!(of_program("/usr/bin/sudo", "x ls"), root);
    }

    #[test]
    fn many_files_at_once_are_counted_by_file_and_time() {
        let paths: Vec<String> = (0..1000).map(|i| format!("f{i}")).collect();
        let uses = |n: usize, action, gap: i64| -> Vec<Use<'_>> {
            (0_i64..)
                .zip(&paths[..n])
                .map(|(i, path)| Use {
                    at: i * gap,
                    action,
                    path,
                })
                .collect()
        };
        assert!(!bulk(&[]));
        assert!(!bulk(&uses(200, FileAction::Deleted, 1)));
        assert!(bulk(&uses(201, FileAction::Deleted, 1)));
        assert!(bulk(&uses(201, FileAction::Deleted, 3000)));
        assert!(!bulk(&uses(201, FileAction::Deleted, 3001)));
        assert!(!bulk(&uses(999, FileAction::Read, 1)));
        assert!(bulk(&uses(1000, FileAction::Read, 1)));
        // The same file over and over is one file.
        let same = [Use {
            at: 0,
            action: FileAction::Deleted,
            path: "f",
        }; 500];
        assert!(!bulk(&same));
    }
}
