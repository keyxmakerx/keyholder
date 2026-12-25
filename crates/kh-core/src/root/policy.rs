//! The policy for one machine: who may ask for what.
//!
//! The owner signs the hash of every machine's section with a passkey. A section that allows more than the one in
//! force waits for the machine's console; see [`Section::in_force`].

use super::command::{Alarm, CommandRefusal, alarm, check_command, clean_path};
use super::delivery::{self, DeliveryRule, MAX_DELIVERIES};
use super::folder::{self, FolderRule};
use super::shown::{ShownError, check_line, shown};
use super::ssh::SshRule;
use crate::id::{HostId, IdentityId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The most bytes a section may have.
pub const MAX_SECTION_BYTES: usize = 256 * 1024;
/// The longest a task may run.
pub const MAX_TIMEOUT_SECS: u32 = 3600;
/// How long a one-off command may run.
pub const ONE_OFF_TIMEOUT_SECS: u32 = 300;
/// The name that stands for a one-off command, so no task may have it.
pub const ONE_OFF: &str = "one-off";

const MAX_TASKS: usize = 200;
const MAX_GRANTS: usize = 50;
const MAX_ITEMS: usize = 64;

/// One value an agent may fill in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    /// One of these.
    Choice {
        /// The allowed values.
        values: Vec<String>,
    },
    /// A whole number in this range.
    Int {
        /// The smallest allowed.
        min: i64,
        /// The largest allowed.
        max: i64,
    },
    /// A plain name: letters, digits, `.`, `_`, `@` and `-`, not starting with `-` or `.`.
    Name {},
    /// A file the agent sends. The command gets the path of the helper's own copy.
    File {},
}

impl Input {
    /// Whether an agent may give this value. A file has no value here.
    #[must_use]
    pub fn accepts(&self, value: &str) -> bool {
        match self {
            Self::Choice { values } => values.iter().any(|v| v == value),
            // Only the plain form of a number, so `+5`, `05` and `-0` are refused.
            Self::Int { min, max } => value
                .parse::<i64>()
                .is_ok_and(|n| n.to_string() == value && (*min..=*max).contains(&n)),
            Self::Name {} => {
                (1..=64).contains(&value.len())
                    && !value.starts_with(['-', '.'])
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
            }
            Self::File {} => false,
        }
    }
}

/// A named task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// What the card calls it.
    pub title: String,
    /// The program's absolute path.
    pub program: String,
    /// Its arguments. `{name}` at the end of one stands for an input.
    #[serde(default)]
    pub args: Vec<String>,
    /// What the agent may fill in.
    #[serde(default)]
    pub inputs: BTreeMap<String, Input>,
    /// More environment variables.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The folder it runs in.
    #[serde(default = "root_dir")]
    pub dir: String,
    /// How long it may run.
    pub timeout_secs: u32,
}

fn root_dir() -> String {
    "/".to_owned()
}

/// What one account may ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// The AI identity the account belongs to.
    pub identity: IdentityId,
    /// The tasks it may ask for.
    #[serde(default)]
    pub tasks: BTreeSet<String>,
    /// Whether it may ask for one-off commands.
    #[serde(default)]
    pub one_off: bool,
    /// The folders it may ask for, by real path. A request must fit one of them whole, so that taking one away never
    /// allows more.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub folders: BTreeMap<String, FolderRule>,
    /// Lets the identity ask to log in to this account from another machine. Then the account is only for that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshRule>,
    /// The deliveries it may ask for.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub deliveries: BTreeSet<String>,
}

/// The policy for one machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    /// The machine.
    pub host: HostId,
    /// The policy's serial number, which only goes up.
    pub serial: u64,
    /// What each account may ask for.
    pub accounts: BTreeMap<String, Grant>,
    /// The tasks.
    pub tasks: BTreeMap<String, Task>,
    /// The owner's additions to the alarm list.
    #[serde(default)]
    pub alarms: BTreeSet<String>,
    /// The owner's additions to the names that are left out of a lent folder.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub leave_out: BTreeSet<String>,
    /// The keys whose values may be delivered to services.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deliveries: BTreeMap<String, DeliveryRule>,
}

/// Why a section is not valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// It is too big, or has too many of something.
    TooBig,
    /// It is not JSON in the exact form Keyholder writes.
    Form,
    /// An account or alarm entry is not valid.
    Entry(String),
    /// A folder may not be on the list.
    Folder {
        /// Which one.
        path: String,
        /// What is wrong.
        problem: &'static str,
    },
    /// The SSH entry of an account is not valid.
    Ssh {
        /// Which account.
        account: String,
        /// What is wrong.
        problem: &'static str,
    },
    /// A delivery is not valid.
    Delivery {
        /// Which one.
        delivery: String,
        /// What is wrong.
        problem: &'static str,
    },
    /// A task is not valid.
    Task {
        /// Which one.
        task: String,
        /// What is wrong.
        problem: TaskProblem,
    },
}

/// What is wrong with a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskProblem {
    /// Its name is not lower-case letters, digits and dashes, or is reserved.
    Name,
    /// The program or folder is not a plain absolute path.
    Path,
    /// Something in it can't be shown.
    Shown(ShownError),
    /// `{…}` is used other than once, at the end of an argument, for an input that exists.
    Placeholder,
    /// An input is not used, or its definition makes no sense.
    Input(String),
    /// A number that fills a whole argument could be negative, and so read as an option.
    NegativeInt(String),
    /// This environment variable may not be set.
    Env(String),
    /// The timeout is 0 or over an hour.
    Timeout,
    /// The command may never run.
    Command(CommandRefusal),
    /// The command sets off the alarm.
    Alarm(Alarm),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooBig => f.write_str("the policy is too big"),
            Self::Form => f.write_str("the policy is not in the expected form"),
            Self::Entry(e) => write!(f, "{e:?} is not valid"),
            Self::Folder { path, problem } => write!(f, "the folder {path:?}: {problem}"),
            Self::Ssh { account, problem } => write!(f, "SSH for {account:?}: {problem}"),
            Self::Delivery { delivery, problem } => write!(f, "delivery {delivery:?}: {problem}"),
            Self::Task { task, problem } => {
                write!(f, "task {task:?}: ")?;
                match problem {
                    TaskProblem::Name => {
                        f.write_str("a name is lower-case letters, digits and dashes")
                    }
                    TaskProblem::Path => {
                        f.write_str("the program and folder must be plain absolute paths")
                    }
                    TaskProblem::Shown(e) => e.fmt(f),
                    TaskProblem::Placeholder => {
                        f.write_str("{input} may stand once in an argument, at its end")
                    }
                    TaskProblem::Input(i) => write!(f, "the input {i:?} is unused or not valid"),
                    TaskProblem::NegativeInt(i) => {
                        write!(
                            f,
                            "the number {i:?} fills a whole argument, so it can't be negative"
                        )
                    }
                    TaskProblem::Env(v) => write!(f, "the variable {v:?} may not be set"),
                    TaskProblem::Timeout => f.write_str("the time limit is 1 second to 1 hour"),
                    TaskProblem::Command(e) => e.fmt(f),
                    TaskProblem::Alarm(_) => f.write_str("it does something on the alarm list"),
                }
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Whether a name fits a task or an input.
#[must_use]
pub fn is_slug(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether a name fits a Unix account, by the strict common rule.
#[must_use]
pub fn is_account(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && s != "root"
}

/// Whether a task may set this variable. Refuses those that load code or change how a program reads its input, and
/// those the helper sets itself.
#[must_use]
pub fn env_allowed(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "PATH",
        "HOME",
        "LANG",
        "ENV",
        "IFS",
        "GCONV_PATH",
        "NODE_OPTIONS",
        "NODE_PATH",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "GLIBC_TUNABLES",
        "LOCPATH",
        "NLSPATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "PAGER",
        "EDITOR",
        "VISUAL",
        "MAKEFLAGS",
        "TAR_OPTIONS",
        "OPENSSL_CONF",
        "LESSOPEN",
        "LESSCLOSE",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        // It can name a program that fetches the credentials. So can the settings behind `AWS_`.
        "KUBECONFIG",
        "RUSTFLAGS",
        "R_PROFILE",
        "R_PROFILE_USER",
        "R_ENVIRON",
        "R_ENVIRON_USER",
        "ZDOTDIR",
    ];
    const PREFIX: &[&str] = &[
        "LD_",
        "PYTHON",
        "PERL",
        "RUBY",
        "BASH_",
        "GIT_",
        "DYLD_",
        "LUA_",
        "RUSTC",
        "CARGO_",
        "GEM_",
        "AWS_",
        // npm reads both spellings.
        "npm_config_",
        "NPM_CONFIG_",
    ];
    (1..=64).contains(&name.len())
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !EXACT.contains(&name)
        && !PREFIX.iter().any(|p| name.starts_with(p))
}

/// Splits an argument into its fixed text and the input at its end, if any. `None` if braces stand anywhere else.
pub(crate) fn template(arg: &str) -> Option<(&str, Option<&str>)> {
    let Some(open) = arg.find('{') else {
        return (!arg.contains('}')).then_some((arg, None));
    };
    let name = arg[open + 1..].strip_suffix('}')?;
    is_slug(name).then_some((&arg[..open], Some(name)))
}

pub(crate) fn plain_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 1024 && check_line(p).is_ok() && clean_path(p) == p
}

impl Task {
    fn check(&self, alarms: &BTreeSet<String>) -> Result<(), TaskProblem> {
        if self.title.is_empty() || self.title.chars().count() > 120 {
            return Err(TaskProblem::Shown(ShownError::TooLong));
        }
        check_line(&self.title).map_err(TaskProblem::Shown)?;
        super::shown::check_args(&self.args).map_err(TaskProblem::Shown)?;
        if !plain_path(&self.program) || self.program == "/" || !plain_path(&self.dir) {
            return Err(TaskProblem::Path);
        }
        if !(1..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs) {
            return Err(TaskProblem::Timeout);
        }
        let mut used = BTreeSet::new();
        for a in &self.args {
            let (fixed, input) = template(a).ok_or(TaskProblem::Placeholder)?;
            let Some(name) = input else { continue };
            let input = self.inputs.get(name).ok_or(TaskProblem::Placeholder)?;
            if fixed.is_empty() && matches!(input, Input::Int { min, .. } if *min < 0) {
                return Err(TaskProblem::NegativeInt(name.to_owned()));
            }
            used.insert(name);
        }
        for (name, input) in &self.inputs {
            let sound = match input {
                Input::Choice { values } => {
                    (1..=MAX_ITEMS).contains(&values.len())
                        && values.iter().all(|v| {
                            !v.is_empty() && v.chars().count() <= 200 && check_line(v).is_ok()
                        })
                }
                Input::Int { min, max } => min <= max,
                Input::Name {} | Input::File {} => true,
            };
            if !sound || !is_slug(name) || !used.contains(name.as_str()) {
                return Err(TaskProblem::Input(name.clone()));
            }
        }
        for (k, v) in &self.env {
            if !env_allowed(k) || v.chars().count() > 1000 || check_line(v).is_err() {
                return Err(TaskProblem::Env(k.clone()));
            }
        }
        // With every choice filled in by its own values, so an option hidden in a list is caught here too.
        let mut tries: Vec<Vec<String>> = vec![self.args.clone()];
        for (name, input) in &self.inputs {
            if let Input::Choice { values } = input {
                let hole = format!("{{{name}}}");
                for v in values {
                    tries.push(self.args.iter().map(|a| a.replace(&hole, v)).collect());
                }
            }
        }
        for args in &tries {
            check_command(&self.program, args).map_err(TaskProblem::Command)?;
            if let Some(a) = alarm(&self.program, args, alarms) {
                return Err(TaskProblem::Alarm(a));
            }
        }
        Ok(())
    }
}

impl Section {
    /// Reads a section. It must be byte for byte what [`Section::text`] writes, so nothing in it can be read two
    /// ways, and must pass [`Section::check`].
    ///
    /// # Errors
    ///
    /// Returns why it is refused.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        if text.len() > MAX_SECTION_BYTES {
            return Err(PolicyError::TooBig);
        }
        let s: Self = serde_json::from_str(text).map_err(|_| PolicyError::Form)?;
        if s.text() != text {
            return Err(PolicyError::Form);
        }
        s.check()?;
        Ok(s)
    }

    /// The exact text that is hashed and signed.
    #[must_use]
    pub fn text(&self) -> String {
        // Maps with string keys and plain values always serialise.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The hash that the owner's signature covers.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"keyholder.root_policy.v1\0");
        h.update(self.text().as_bytes());
        h.finalize().into()
    }

    /// Checks every rule for a policy.
    ///
    /// # Errors
    ///
    /// Returns the first problem.
    pub fn check(&self) -> Result<(), PolicyError> {
        if self.tasks.len() > MAX_TASKS
            || self.accounts.len() > MAX_GRANTS
            || self.alarms.len() > MAX_TASKS
            || self.leave_out.len() > MAX_TASKS
            || self.deliveries.len() > MAX_DELIVERIES
            || self.text().len() > MAX_SECTION_BYTES
        {
            return Err(PolicyError::TooBig);
        }
        for a in &self.alarms {
            let ok = if a.starts_with('/') {
                plain_path(a) && a != "/"
            } else {
                (1..=64).contains(&a.len()) && !a.contains('/') && check_line(a).is_ok()
            };
            if !ok {
                return Err(PolicyError::Entry(a.clone()));
            }
        }
        for (name, t) in &self.tasks {
            let err = |problem| PolicyError::Task {
                task: name.clone(),
                problem,
            };
            if !is_slug(name) || name == ONE_OFF {
                return Err(err(TaskProblem::Name));
            }
            t.check(&self.alarms).map_err(err)?;
        }
        for (account, g) in &self.accounts {
            if !is_account(account)
                || g.tasks.iter().any(|t| !self.tasks.contains_key(t))
                || g.deliveries
                    .iter()
                    .any(|d| !self.deliveries.contains_key(d))
            {
                return Err(PolicyError::Entry(account.clone()));
            }
            if g.folders.len() > MAX_ITEMS {
                return Err(PolicyError::TooBig);
            }
            for (path, rule) in &g.folders {
                rule.check(path).map_err(|problem| PolicyError::Folder {
                    path: path.clone(),
                    problem,
                })?;
            }
            if let Some(rule) = &g.ssh {
                rule.check().map_err(|problem| PolicyError::Ssh {
                    account: account.clone(),
                    problem,
                })?;
            }
        }
        if let Some(n) = self.leave_out.iter().find(|n| !folder::is_name_rule(n)) {
            return Err(PolicyError::Entry(n.clone()));
        }
        delivery::check_all(self)
            .map_err(|(delivery, problem)| PolicyError::Delivery { delivery, problem })
    }

    /// What applies at once when `new` arrives while `self` is accepted at the console: the tasks, accounts and
    /// permissions `new` removes, its narrower folders and SSH entries, its shorter timeouts, the deliveries it drops, and its added alarms and left-out
    /// names. Nothing it adds applies yet. A task changed in any other way keeps its old form, even where the new one
    /// allows less, because telling narrower from wider for every input is easy to get wrong. `new` waits for the
    /// console if the result differs from it.
    #[must_use]
    pub fn in_force(&self, new: &Self) -> Self {
        let mut tasks = BTreeMap::new();
        for (name, old) in &self.tasks {
            let Some(t) = new.tasks.get(name) else {
                continue;
            };
            let mut kept = old.clone();
            if t.timeout_secs < old.timeout_secs {
                kept.timeout_secs = t.timeout_secs;
            }
            tasks.insert(name.clone(), kept);
        }
        let deliveries: BTreeMap<_, _> = self
            .deliveries
            .iter()
            .filter_map(|(n, r)| Some((n.clone(), r.narrower(new.deliveries.get(n)?))))
            .collect();
        let mut accounts = BTreeMap::new();
        for (account, old) in &self.accounts {
            // An account that now belongs to another identity loses what it had.
            let Some(g) = new
                .accounts
                .get(account)
                .filter(|g| g.identity == old.identity)
            else {
                continue;
            };
            accounts.insert(
                account.clone(),
                Grant {
                    identity: old.identity,
                    tasks: old.tasks.intersection(&g.tasks).cloned().collect(),
                    one_off: old.one_off && g.one_off,
                    folders: old
                        .folders
                        .iter()
                        .filter_map(|(p, r)| Some((p.clone(), r.narrower(g.folders.get(p)?))))
                        .collect(),
                    ssh: old
                        .ssh
                        .as_ref()
                        .zip(g.ssh.as_ref())
                        .and_then(|(o, n)| o.narrower(n)),
                    deliveries: old
                        .deliveries
                        .intersection(&g.deliveries)
                        .filter(|d| deliveries.contains_key(*d))
                        .cloned()
                        .collect(),
                },
            );
        }
        Self {
            host: self.host,
            serial: new.serial,
            accounts,
            tasks,
            alarms: self.alarms.union(&new.alarms).cloned().collect(),
            leave_out: self.leave_out.union(&new.leave_out).cloned().collect(),
            deliveries,
        }
    }

    /// The section before anything was accepted: it allows nothing.
    #[must_use]
    pub fn empty(host: HostId) -> Self {
        Self {
            host,
            serial: 0,
            accounts: BTreeMap::new(),
            tasks: BTreeMap::new(),
            alarms: BTreeSet::new(),
            leave_out: BTreeSet::new(),
            deliveries: BTreeMap::new(),
        }
    }

    /// Everything in the section but its machine and serial, one fact to a line. Nothing can be left out: it goes by
    /// what is written.
    #[must_use]
    pub fn facts(&self) -> BTreeMap<String, String> {
        fn walk(path: &str, v: &Value, out: &mut BTreeMap<String, String>) {
            match v {
                Value::Object(m) if !m.is_empty() => {
                    for (k, v) in m {
                        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
                        let at = if k.bytes().all(plain) {
                            format!("{path}.{k}")
                        } else {
                            format!("{path}[{k:?}]")
                        };
                        walk(&at, v, out);
                    }
                }
                v => {
                    out.insert(shown(path), shown(&v.to_string()));
                }
            }
        }
        let mut out = BTreeMap::new();
        if let Ok(Value::Object(mut m)) = serde_json::to_value(self) {
            m.remove("serial");
            m.remove("host");
            m.retain(|_, v| *v != serde_json::json!({}) && *v != serde_json::json!([]));
            for (k, v) in &m {
                walk(k, v, &mut out);
            }
        }
        out
    }

    /// What `new` takes away (`-`) and what it adds (`+`). The machine's console and the web app print the same lines, so
    /// the owner can compare them.
    #[must_use]
    pub fn difference(&self, new: &Self) -> Vec<String> {
        let (old, new) = (self.facts(), new.facts());
        let mut paths: Vec<&String> = old.keys().chain(new.keys()).collect();
        paths.sort();
        paths.dedup();
        let mut out = Vec::new();
        for p in paths {
            let (a, b) = (old.get(p), new.get(p));
            if a != b {
                out.extend(a.map(|v| format!("- {p} = {v}")));
                out.extend(b.map(|v| format!("+ {p} = {v}")));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(v: Value) -> Section {
        let mut all = serde_json::json!({
            "host": crate::id::HostId::from_parts(1, [1; 10]).unwrap(),
            "serial": 1, "accounts": {}, "tasks": {}, "alarms": [],
        });
        for (k, v) in v.as_object().unwrap() {
            all[k] = v.clone();
        }
        serde_json::from_value(all).unwrap()
    }

    #[test]
    fn the_difference_names_every_change_and_nothing_else() {
        let task = |unit: &str, timeout: u32| {
            serde_json::json!({ "title": "Restart", "program": "/usr/bin/systemctl", "args": ["restart", unit],
                "timeout_secs": timeout })
        };
        let old = section(serde_json::json!({ "tasks": { "restart": task("nginx", 60) } }));
        let new = section(
            serde_json::json!({ "serial": 2, "tasks": { "restart": task("ssh", 60) }, "alarms": ["mount"] }),
        );
        assert_eq!(
            old.difference(&new),
            [
                r#"+ alarms = ["mount"]"#,
                r#"- tasks.restart.args = ["restart","nginx"]"#,
                r#"+ tasks.restart.args = ["restart","ssh"]"#,
            ]
        );
        assert!(old.difference(&old).is_empty());
        let all = section(serde_json::json!({})).difference(&old);
        assert!(
            all.contains(&"+ tasks.restart.timeout_secs = 60".to_owned()),
            "{all:?}"
        );
        assert!(
            all.iter().all(|l| l.starts_with('+')) && all.len() == 7,
            "{all:?}"
        );
    }

    #[test]
    fn variables_that_load_code_are_refused() {
        for no in [
            "OPENSSL_CONF",
            "LESSOPEN",
            "LESSCLOSE",
            "LUA_INIT",
            "LUA_INIT_5_4",
            "LUA_PATH",
            "PHPRC",
            "PHP_INI_SCAN_DIR",
            "KUBECONFIG",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTFLAGS",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_HOME",
            "R_PROFILE",
            "R_PROFILE_USER",
            "R_ENVIRON",
            "R_ENVIRON_USER",
            "ZDOTDIR",
            "GEM_HOME",
            "GEM_PATH",
            "npm_config_script_shell",
            "NPM_CONFIG_SCRIPT_SHELL",
            "AWS_CONFIG_FILE",
            "AWS_PROFILE",
            "LD_PRELOAD",
            "PYTHONPATH",
            "PATH",
        ] {
            assert!(!env_allowed(no), "{no}");
        }
        for yes in ["DEBIAN_FRONTEND", "APP_MODE", "TZ", "PHP_MODE", "R_LIMIT"] {
            assert!(env_allowed(yes), "{yes}");
        }
    }
}
