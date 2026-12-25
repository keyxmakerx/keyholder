//! The run document: exactly what will run, written by the helper and signed by the owner.

use super::command::{
    Alarm, CommandRefusal, Warning, alarm, base_name, check_command, check_real_file,
};
use super::policy::{Input, ONE_OFF, ONE_OFF_TIMEOUT_SECS, Section, is_slug, template};
use super::shown::{MAX_FILE_BYTES, MAX_FILES_BYTES, ShownError, check_args, check_line};
use crate::id::{HostId, IdentityId, RootRunId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The most bytes a run document may have.
pub const MAX_RUN_BYTES: usize = 64 * 1024;
/// The most input files one run may have.
pub const MAX_FILES: usize = 8;
/// The version of the document's form.
pub const RUN_VERSION: u32 = 1;

/// A program as the helper found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramFact {
    /// The path that was asked for. Its last part is the name the program is called by.
    pub asked: String,
    /// The real path of the file.
    pub path: String,
    /// SHA-256 of the file, in hex.
    pub sha256: String,
    /// The interpreter, for a script: its real path and SHA-256.
    pub interpreter: Option<Interpreter>,
}

/// A script's interpreter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interpreter {
    /// The real path.
    pub path: String,
    /// SHA-256 of the file, in hex.
    pub sha256: String,
}

/// An input file, as the helper copied it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileFact {
    /// Its size in bytes.
    pub size: u64,
    /// SHA-256 of its contents, in hex.
    pub sha256: String,
}

/// Exactly what will run. The order of the fields is part of the form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunDoc {
    /// [`RUN_VERSION`].
    pub v: u32,
    /// This run.
    pub id: RootRunId,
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
    /// The task's name, or `one-off`.
    pub task: String,
    /// What the agent filled in, for a task.
    pub inputs: BTreeMap<String, String>,
    /// The program.
    pub program: ProgramFact,
    /// Every argument, as the program gets it.
    pub args: Vec<String>,
    /// The folder it runs in.
    pub dir: String,
    /// The whole environment.
    pub env: BTreeMap<String, String>,
    /// The input files, by name.
    pub files: BTreeMap<String, FileFact>,
    /// How long it may run.
    pub timeout_secs: u32,
}

/// Why a run is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The document is not in the exact form the helper writes.
    Form,
    /// The account has no grant on this machine, or it belongs to another identity.
    Account,
    /// The account may not ask for this task, or there is no such task.
    Task,
    /// One-off commands are not allowed for this account.
    OneOff,
    /// An input is missing, unknown or not allowed.
    Input(String),
    /// Something can't be shown.
    Shown(ShownError),
    /// The input files are too many or too big.
    Files,
    /// The command may never run.
    Command(CommandRefusal),
    /// The command sets off the alarm.
    Alarm(Alarm),
    /// The document doesn't match what the policy says would run.
    Mismatch,
}

impl RunError {
    /// A stable name for events and the API.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::Form => "bad_form",
            Self::Account => "account_not_allowed",
            Self::Task => "task_not_allowed",
            Self::OneOff => "one_off_not_allowed",
            Self::Input(_) => "input_not_allowed",
            Self::Shown(_) => "cannot_be_shown",
            Self::Files => "files_too_big",
            Self::Command(_) => "command_never_allowed",
            Self::Alarm(_) => "alarm",
            Self::Mismatch => "policy_mismatch",
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str("the request is not in the expected form"),
            Self::Account => f.write_str("this account may not ask for root on this machine"),
            Self::Task => f.write_str("this account may not ask for that task"),
            Self::OneOff => f.write_str("this account may only ask for named tasks"),
            Self::Input(i) => write!(f, "the input {i:?} is missing or not allowed"),
            Self::Shown(e) => write!(f, "the command can't be shown to a person: {e}"),
            Self::Files => f.write_str("the input files are too many or too big"),
            Self::Command(e) => e.fmt(f),
            Self::Alarm(_) => f.write_str("this is on the owner's list of things an AI never does"),
            Self::Mismatch => f.write_str("the policy on this machine and in Keyholder differ"),
        }
    }
}

impl std::error::Error for RunError {}

/// What will run, before the helper has looked at the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The identity.
    pub identity: IdentityId,
    /// The program's path, as asked for.
    pub program: String,
    /// The arguments.
    pub args: Vec<String>,
    /// The folder.
    pub dir: String,
    /// The whole environment.
    pub env: BTreeMap<String, String>,
    /// How long it may run.
    pub timeout_secs: u32,
}

/// Where the helper keeps its copy of an input file.
#[must_use]
pub fn file_path(run: RootRunId, name: &str) -> String {
    format!("/run/kh-hostd/in/{run}/{name}")
}

/// The environment every run starts from.
#[must_use]
pub fn base_env() -> BTreeMap<String, String> {
    [
        ("HOME", "/root"),
        ("LANG", "C.UTF-8"),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .into()
}

/// Refuses what sets off the alarm. It looks at the arguments without the helper's own copies of input files, whose
/// folder is on the alarm list.
fn not_alarming(
    section: &Section,
    run: RootRunId,
    program: &str,
    args: &[String],
) -> Result<(), RunError> {
    let own = file_path(run, "");
    let seen: Vec<String> = args.iter().map(|a| a.replace(&own, "")).collect();
    alarm(program, &seen, &section.alarms).map_or(Ok(()), |a| Err(RunError::Alarm(a)))
}

/// The last checks, on the arguments as the program gets them.
fn finish(section: &Section, run: RootRunId, p: Planned) -> Result<Planned, RunError> {
    check_line(&p.program).map_err(RunError::Shown)?;
    check_args(&p.args).map_err(RunError::Shown)?;
    not_alarming(section, run, &p.program, &p.args)?;
    check_command(&p.program, &p.args).map_err(RunError::Command)?;
    Ok(p)
}

/// Works out what a task would run. `files` names the input files that came with the request.
///
/// # Errors
///
/// Returns why it is refused.
pub fn plan_task(
    section: &Section,
    run: RootRunId,
    account: &str,
    task: &str,
    inputs: &BTreeMap<String, String>,
    files: &[&str],
) -> Result<Planned, RunError> {
    let grant = section.accounts.get(account).ok_or(RunError::Account)?;
    let t = section
        .tasks
        .get(task)
        .filter(|_| grant.tasks.contains(task))
        .ok_or(RunError::Task)?;
    for name in inputs
        .keys()
        .map(String::as_str)
        .chain(files.iter().copied())
    {
        if !t.inputs.contains_key(name) {
            return Err(RunError::Input(name.to_owned()));
        }
    }
    let mut args = Vec::with_capacity(t.args.len());
    for a in &t.args {
        let (fixed, input) = template(a).ok_or(RunError::Mismatch)?;
        let Some(name) = input else {
            args.push(fixed.to_owned());
            continue;
        };
        let bad = || RunError::Input(name.to_owned());
        let value = match t.inputs.get(name).ok_or_else(bad)? {
            Input::File {} => {
                if !files.contains(&name) || inputs.contains_key(name) {
                    return Err(bad());
                }
                file_path(run, name)
            }
            other => {
                let v = inputs.get(name).ok_or_else(bad)?;
                if files.contains(&name) || !other.accepts(v) {
                    return Err(bad());
                }
                v.clone()
            }
        };
        args.push(format!("{fixed}{value}"));
    }
    let mut env = base_env();
    env.extend(t.env.clone());
    finish(
        section,
        run,
        Planned {
            identity: grant.identity,
            program: t.program.clone(),
            args,
            dir: t.dir.clone(),
            env,
            timeout_secs: t.timeout_secs,
        },
    )
}

/// Works out what a one-off command would run. `{name}` at the end of an argument stands for the input file of that
/// name; braces that name no file are left alone. The helper must still check the paths in the arguments.
///
/// # Errors
///
/// Returns why it is refused.
pub fn plan_one_off(
    section: &Section,
    run: RootRunId,
    account: &str,
    program: &str,
    args: &[String],
    files: &[&str],
) -> Result<Planned, RunError> {
    let grant = section.accounts.get(account).ok_or(RunError::Account)?;
    if !grant.one_off {
        return Err(RunError::OneOff);
    }
    if !program.starts_with('/') {
        return Err(RunError::Form);
    }
    let mut used = Vec::new();
    let mut out = Vec::with_capacity(args.len());
    for a in args {
        match template(a) {
            Some((fixed, Some(name))) if files.contains(&name) => {
                used.push(name);
                out.push(format!("{fixed}{}", file_path(run, name)));
            }
            _ => out.push(a.clone()),
        }
    }
    if let Some(f) = files.iter().find(|f| !is_slug(f) || !used.contains(f)) {
        return Err(RunError::Input((*f).to_owned()));
    }
    finish(
        section,
        run,
        Planned {
            identity: grant.identity,
            program: program.to_owned(),
            args: out,
            dir: "/".to_owned(),
            env: base_env(),
            timeout_secs: ONE_OFF_TIMEOUT_SECS,
        },
    )
}

pub(super) fn is_hex32(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl RunDoc {
    /// The exact text that is signed.
    #[must_use]
    pub fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Reads a document. It must be byte for byte what [`RunDoc::text`] writes.
    ///
    /// # Errors
    ///
    /// [`RunError::Form`].
    pub fn parse(text: &str) -> Result<Self, RunError> {
        if text.len() > MAX_RUN_BYTES {
            return Err(RunError::Form);
        }
        let d: Self = serde_json::from_str(text).map_err(|_| RunError::Form)?;
        (d.v == RUN_VERSION && d.text() == text)
            .then_some(d)
            .ok_or(RunError::Form)
    }

    /// Whether this is a one-off command.
    #[must_use]
    pub fn is_one_off(&self) -> bool {
        self.task == ONE_OFF
    }

    /// What the approval card must warn about, by the name asked for and by the real file.
    #[must_use]
    pub fn warnings(&self) -> BTreeSet<Warning> {
        let mut w = check_command(&self.program.asked, &self.args).unwrap_or_default();
        w.extend(check_real_file(&self.program.path, &self.args).unwrap_or_default());
        w
    }

    /// Checks the document against a policy by working out again what would run. The server does this before a person
    /// sees it, and the helper before it runs.
    ///
    /// # Errors
    ///
    /// Returns why it is refused.
    pub fn check(&self, section: &Section) -> Result<(), RunError> {
        let p = &self.program;
        let hashes = [&self.nonce, &p.sha256]
            .into_iter()
            .chain(p.interpreter.iter().map(|i| &i.sha256))
            .chain(self.files.values().map(|f| &f.sha256));
        if self.v != RUN_VERSION || self.uid == 0 || !hashes.into_iter().all(|h| is_hex32(h)) {
            return Err(RunError::Form);
        }
        for path in [&p.path]
            .into_iter()
            .chain(p.interpreter.iter().map(|i| &i.path))
        {
            if !path.starts_with('/') {
                return Err(RunError::Form);
            }
            check_line(path).map_err(RunError::Shown)?;
        }
        let sizes = self.files.values().map(|f| f.size);
        if self.files.len() > MAX_FILES
            || sizes.clone().any(|s| s > MAX_FILE_BYTES as u64)
            || sizes.sum::<u64>() > MAX_FILES_BYTES as u64
        {
            return Err(RunError::Files);
        }
        if self.host != section.host {
            return Err(RunError::Mismatch);
        }
        // A script's interpreter must be one, not a shell given code; `#!/usr/bin/env` hides which one runs.
        if let Some(i) = &p.interpreter
            && base_name(&i.path) == "env"
        {
            return Err(RunError::Command(CommandRefusal::Shell("env".to_owned())));
        }
        let files: Vec<&str> = self.files.keys().map(String::as_str).collect();
        let plan = if self.is_one_off() {
            // The arguments already hold the copies' paths, so give them back their names first.
            let own = file_path(self.id, "");
            let args: Vec<String> = self
                .args
                .iter()
                .map(|a| match a.split_once(&own) {
                    Some((fixed, name)) if files.contains(&name) => format!("{fixed}{{{name}}}"),
                    _ => a.clone(),
                })
                .collect();
            if !self.inputs.is_empty() {
                return Err(RunError::Form);
            }
            plan_one_off(section, self.id, &self.account, &p.asked, &args, &files)?
        } else {
            plan_task(
                section,
                self.id,
                &self.account,
                &self.task,
                &self.inputs,
                &files,
            )?
        };
        let same = plan.identity == self.identity
            && plan.program == p.asked
            && plan.args == self.args
            && plan.dir == self.dir
            && plan.env == self.env
            && plan.timeout_secs == self.timeout_secs;
        if !same {
            return Err(RunError::Mismatch);
        }
        // The plan was checked by the name asked for. Its real file must pass the same rules.
        not_alarming(section, self.id, &p.path, &self.args)?;
        check_real_file(&p.path, &self.args).map_err(RunError::Command)?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::root::policy::{Grant, PolicyError, Task, TaskProblem};

    fn map<V>(items: Vec<(&str, V)>) -> BTreeMap<String, V> {
        items.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }
    fn strs(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }
    fn identity(n: u8) -> IdentityId {
        IdentityId::from_parts(1, [n; 10]).unwrap()
    }
    fn run() -> RootRunId {
        RootRunId::from_parts(1, [7; 10]).unwrap()
    }
    fn task(program: &str, args: &[&str], inputs: Vec<(&str, Input)>) -> Task {
        Task {
            title: "A task".into(),
            program: program.into(),
            args: strs(args),
            inputs: map(inputs),
            env: BTreeMap::new(),
            dir: "/".into(),
            timeout_secs: 60,
        }
    }
    fn section() -> Section {
        let units = Input::Choice {
            values: strs(&["nginx.service", "site.service"]),
        };
        let mut s = Section::empty(HostId::from_parts(1, [1; 10]).unwrap());
        s.serial = 3;
        s.tasks = map(vec![
            (
                "restart",
                task(
                    "/usr/bin/systemctl",
                    &["restart", "{unit}"],
                    vec![("unit", units)],
                ),
            ),
            (
                "install-conf",
                task(
                    "/usr/bin/install",
                    &["-m", "644", "{conf}", "/etc/app/app.conf"],
                    vec![("conf", Input::File {})],
                ),
            ),
            (
                "scale",
                task(
                    "/opt/scale",
                    &["{n}", "--by={d}"],
                    vec![
                        ("n", Input::Int { min: 0, max: 9 }),
                        ("d", Input::Int { min: -9, max: 9 }),
                    ],
                ),
            ),
        ]);
        s.accounts = map(vec![
            (
                "agent",
                Grant {
                    identity: identity(1),
                    tasks: ["restart".into(), "install-conf".into(), "scale".into()].into(),
                    one_off: true,
                    folders: BTreeMap::new(),
                    ssh: None,
                    deliveries: BTreeSet::new(),
                },
            ),
            (
                "other",
                Grant {
                    identity: identity(2),
                    tasks: ["restart".into()].into(),
                    one_off: false,
                    folders: BTreeMap::new(),
                    ssh: None,
                    deliveries: BTreeSet::new(),
                },
            ),
        ]);
        s
    }

    fn doc(s: &Section, task: &str, account: &str, p: Planned, files: &[&str]) -> RunDoc {
        RunDoc {
            v: RUN_VERSION,
            id: run(),
            host: s.host,
            nonce: "0".repeat(64),
            account: account.into(),
            uid: 1001,
            identity: p.identity,
            serial: s.serial,
            task: task.into(),
            inputs: BTreeMap::new(),
            program: ProgramFact {
                asked: p.program.clone(),
                path: p.program,
                sha256: "a".repeat(64),
                interpreter: None,
            },
            args: p.args,
            dir: p.dir,
            env: p.env,
            files: files
                .iter()
                .map(|f| {
                    (
                        (*f).to_owned(),
                        FileFact {
                            size: 3,
                            sha256: "b".repeat(64),
                        },
                    )
                })
                .collect(),
            timeout_secs: p.timeout_secs,
        }
    }

    #[test]
    fn a_task_runs_only_as_defined() {
        let s = section();
        s.check().unwrap();
        let plan = |task: &str, account: &str, inputs: Vec<(&str, &str)>, files: &[&str]| {
            let inputs = inputs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect();
            plan_task(&s, run(), account, task, &inputs, files)
        };
        let p = plan("restart", "agent", vec![("unit", "nginx.service")], &[]).unwrap();
        assert_eq!(p.args, strs(&["restart", "nginx.service"]));
        assert_eq!(p.env, base_env());

        let input = |n: &str| Err(RunError::Input(n.into()));
        assert_eq!(
            plan("restart", "agent", vec![("unit", "ssh.service")], &[]),
            input("unit")
        );
        assert_eq!(plan("restart", "agent", vec![], &[]), input("unit"));
        assert_eq!(
            plan(
                "restart",
                "agent",
                vec![("unit", "nginx.service"), ("x", "y")],
                &[]
            ),
            input("x")
        );
        assert_eq!(
            plan("restart", "nobody", vec![], &[]),
            Err(RunError::Account)
        );
        assert_eq!(plan("scale", "other", vec![], &[]), Err(RunError::Task));
        assert_eq!(plan("no-such", "agent", vec![], &[]), Err(RunError::Task));

        // A file is the helper's copy, and never a path the agent names.
        let p = plan("install-conf", "agent", vec![], &["conf"]).unwrap();
        assert_eq!(p.args[2], file_path(run(), "conf"));
        assert_eq!(
            plan("install-conf", "agent", vec![("conf", "/etc/shadow")], &[]),
            input("conf")
        );
        assert_eq!(
            plan("install-conf", "agent", vec![("conf", "x")], &["conf"]),
            input("conf")
        );

        for (n, d, ok) in [
            ("5", "-3", true),
            ("-1", "1", false),
            ("05", "1", false),
            ("10", "1", false),
        ] {
            assert_eq!(
                plan("scale", "agent", vec![("n", n), ("d", d)], &[]).is_ok(),
                ok,
                "{n} {d}"
            );
        }
    }

    #[test]
    fn one_offs_need_the_owners_permission() {
        let s = section();
        let args = strs(&["-m", "644", "{conf}", "/etc/app/app.conf"]);
        let p = plan_one_off(&s, run(), "agent", "/usr/bin/install", &args, &["conf"]).unwrap();
        assert_eq!(p.args[2], file_path(run(), "conf"));
        assert_eq!(
            plan_one_off(&s, run(), "other", "/usr/bin/install", &args, &["conf"]),
            Err(RunError::OneOff)
        );
        // Every file must be used, and must have a plain name.
        assert!(plan_one_off(&s, run(), "agent", "/usr/bin/install", &[], &["conf"]).is_err());
        let up = strs(&["{../x}"]);
        assert!(plan_one_off(&s, run(), "agent", "/usr/bin/install", &up, &["../x"]).is_err());
        assert!(matches!(
            plan_one_off(
                &s,
                run(),
                "agent",
                "/usr/sbin/useradd",
                &strs(&["eve"]),
                &[]
            ),
            Err(RunError::Alarm(_))
        ));
        assert!(matches!(
            plan_one_off(&s, run(), "agent", "/bin/bash", &strs(&["x"]), &[]),
            Err(RunError::Command(_))
        ));
        assert!(matches!(
            plan_one_off(&s, run(), "agent", "/bin/echo", &strs(&["a\u{202E}b"]), &[]),
            Err(RunError::Shown(_))
        ));
        assert!(plan_one_off(&s, run(), "agent", "install", &[], &[]).is_err());
    }

    #[test]
    fn the_real_file_is_checked_like_the_name() {
        let mut s = section();
        s.alarms.insert("iptables".into());
        let one = |asked: &str, path: &str, args: &[&str]| {
            let p = plan_one_off(&s, run(), "agent", asked, &strs(args), &[]).unwrap();
            let mut d = doc(&s, ONE_OFF, "agent", p, &[]);
            d.program.path = path.into();
            d
        };
        let shell = one(
            "/usr/bin/other",
            "/usr/bin/setarch",
            &["x86_64", "/bin/bash", "-c", "x"],
        );
        assert!(matches!(
            shell.check(&s),
            Err(RunError::Command(CommandRefusal::Shell(_)))
        ));
        assert!(matches!(
            one("/usr/bin/other", "/usr/bin/dash", &["/x"]).check(&s),
            Err(RunError::Command(CommandRefusal::Shell(_)))
        ));
        assert!(matches!(
            one("/usr/bin/other", "/usr/bin/python3.13", &["-c", "x"]).check(&s),
            Err(RunError::Command(CommandRefusal::InlineCode(_)))
        ));
        for real in ["/usr/sbin/usermod", "/usr/sbin/iptables"] {
            assert!(matches!(
                one("/usr/bin/other", real, &["x"]).check(&s),
                Err(RunError::Alarm(_))
            ));
        }

        let vim = one("/usr/bin/other", "/usr/bin/vim.basic", &["/etc/hosts"]);
        vim.check(&s).unwrap();
        assert_eq!(vim.warnings(), [Warning::StartsPrograms].into());
        // Where many tools are one file, a tool is still allowed under its own name.
        for real in ["/bin/busybox", "/usr/bin/coreutils"] {
            let ls = one("/bin/ls", real, &["/srv"]);
            ls.check(&s).unwrap();
            assert!(ls.warnings().is_empty());
        }
    }

    #[test]
    fn a_document_must_match_the_policy_exactly() {
        let s = section();
        let args = strs(&["{conf}", "/etc/app/x"]);
        let p = plan_one_off(&s, run(), "agent", "/usr/bin/install", &args, &["conf"]).unwrap();
        let one = doc(&s, ONE_OFF, "agent", p, &["conf"]);
        one.check(&s).unwrap();
        let inputs = map(vec![("unit", "nginx.service".to_owned())]);
        let p = plan_task(&s, run(), "agent", "restart", &inputs, &[]).unwrap();
        let mut good = doc(&s, "restart", "agent", p, &[]);
        good.inputs = inputs;
        good.check(&s).unwrap();
        assert_eq!(RunDoc::parse(&good.text()), Ok(good.clone()));

        type Change = fn(&mut RunDoc);
        let changes: &[(&str, Change)] = &[
            ("args", |d| d.args.push("--force".into())),
            ("env", |d| {
                d.env.insert("LD_PRELOAD".into(), "/x".into());
            }),
            ("dir", |d| d.dir = "/tmp".into()),
            ("program", |d| d.program.asked = "/bin/other".into()),
            ("timeout", |d| d.timeout_secs = 3600),
            ("account", |d| d.account = "nobody".into()),
            ("identity", |d| d.identity = identity(9)),
            ("host", |d| d.host = HostId::from_parts(1, [9; 10]).unwrap()),
            ("task", |d| d.task = "scale".into()),
            ("one-off", |d| d.task = ONE_OFF.into()),
            ("root", |d| d.uid = 0),
            ("nonce", |d| d.nonce = "short".into()),
            ("path", |d| d.program.path = "bin".into()),
            ("env script", |d| {
                d.program.interpreter = Some(Interpreter {
                    path: "/usr/bin/env".into(),
                    sha256: "c".repeat(64),
                });
            }),
        ];
        for (what, change) in changes {
            let mut d = good.clone();
            change(&mut d);
            assert!(d.check(&s).is_err(), "{what}");
        }
    }

    #[test]
    fn documents_have_one_form() {
        let s = section();
        let t = s.text();
        assert_eq!(Section::parse(&t), Ok(s));
        assert_eq!(Section::parse(&format!("{t} ")), Err(PolicyError::Form));
        // A name given twice reads as the last one, so the text no longer matches.
        let twice = t.replacen("\"serial\":3", "\"serial\":3,\"serial\":3", 1);
        assert_eq!(Section::parse(&twice), Err(PolicyError::Form));
        let doubled = t.replacen("\"tasks\":[", "\"one_off\":true,\"tasks\":[", 1);
        assert_eq!(Section::parse(&doubled), Err(PolicyError::Form));
    }

    #[test]
    fn unsafe_tasks_are_refused() {
        let problem = |t: Task| {
            let mut s = Section::empty(HostId::from_parts(1, [1; 10]).unwrap());
            s.tasks = map(vec![("t", t)]);
            match s.check() {
                Err(PolicyError::Task { problem, .. }) => problem,
                other => panic!("{other:?}"),
            }
        };
        let choice = |v: &[&str]| Input::Choice { values: strs(v) };
        assert_eq!(
            problem(task("/x", &["a{b}c"], vec![("b", Input::Name {})])),
            TaskProblem::Placeholder
        );
        assert_eq!(
            problem(task("/x", &["{b}"], vec![])),
            TaskProblem::Placeholder
        );
        assert_eq!(
            problem(task("/x", &[], vec![("b", Input::Name {})])),
            TaskProblem::Input("b".into())
        );
        assert_eq!(
            problem(task(
                "/bin/kill",
                &["{pid}"],
                vec![("pid", Input::Int { min: -1, max: 9 })]
            )),
            TaskProblem::NegativeInt("pid".into())
        );
        assert_eq!(problem(task("x", &[], vec![])), TaskProblem::Path);
        assert_eq!(problem(task("/usr/../x", &[], vec![])), TaskProblem::Path);
        assert!(matches!(
            problem(task("/bin/sh", &["/x"], vec![])),
            TaskProblem::Command(_)
        ));
        assert!(matches!(
            problem(task(
                "/usr/bin/env",
                &["{p}"],
                vec![("p", choice(&["ls", "sh"]))]
            )),
            TaskProblem::Command(_)
        ));
        assert!(matches!(
            problem(task(
                "/bin/rm",
                &["{p}"],
                vec![("p", choice(&["/a", "/etc/sudoers"]))]
            )),
            TaskProblem::Alarm(_)
        ));
        for name in [
            "LD_PRELOAD",
            "PYTHONPATH",
            "PERL5LIB",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ENV",
            "IFS",
            "GCONV_PATH",
            "PATH",
            "A=B",
            "",
        ] {
            let mut t = task("/x", &[], vec![]);
            t.env.insert(name.into(), "x".into());
            assert_eq!(problem(t), TaskProblem::Env(name.into()));
        }
        let mut t = task("/x", &[], vec![]);
        t.timeout_secs = 3601;
        assert_eq!(problem(t), TaskProblem::Timeout);
    }

    #[test]
    fn only_removals_apply_without_the_console() {
        let old = section();
        // The first policy waits whole.
        let nothing = Section::empty(old.host).in_force(&old);
        assert!(nothing.accounts.is_empty() && nothing.tasks.is_empty());

        // Removals apply at once, and leave nothing waiting.
        let mut less = old.clone();
        less.serial = 4;
        less.tasks.remove("scale");
        less.tasks.get_mut("restart").unwrap().timeout_secs = 10;
        less.accounts.remove("other");
        let g = less.accounts.get_mut("agent").unwrap();
        g.tasks.remove("scale");
        g.one_off = false;
        less.alarms.insert("iptables".into());
        assert_eq!(old.in_force(&less), less);

        // Every way to add leaves the old rule in place, and the new policy waiting.
        type Change = fn(&mut Section);
        let adds: &[(&str, Change)] = &[
            ("task", |s| {
                let t = s.tasks["scale"].clone();
                s.tasks.insert("new".into(), t);
            }),
            ("grant", |s| {
                s.accounts
                    .get_mut("other")
                    .unwrap()
                    .tasks
                    .insert("scale".into());
            }),
            ("one-off", |s| {
                s.accounts.get_mut("other").unwrap().one_off = true
            }),
            ("account", |s| {
                let g = s.accounts["agent"].clone();
                s.accounts.insert("new".into(), g);
            }),
            ("identity", |s| {
                s.accounts.get_mut("agent").unwrap().identity = identity(2)
            }),
            ("args", |s| {
                s.tasks.get_mut("scale").unwrap().args.push("x".into())
            }),
            ("time", |s| {
                s.tasks.get_mut("scale").unwrap().timeout_secs = 61
            }),
            ("title", |s| {
                s.tasks.get_mut("scale").unwrap().title = "Harmless".into()
            }),
        ];
        for (what, change) in adds {
            let mut new = old.clone();
            new.serial = 4;
            change(&mut new);
            let now = old.in_force(&new);
            assert_ne!(now, new, "{what}");
            for (a, g) in &now.accounts {
                let was = &old.accounts[a];
                assert!(
                    g.identity == was.identity && g.tasks.is_subset(&was.tasks),
                    "{what}"
                );
                assert!(was.one_off || !g.one_off, "{what}");
            }
            for (n, t) in &now.tasks {
                assert_eq!(t, &old.tasks[n], "{what}");
            }
            now.check().unwrap();
        }
        // Taking an owner's alarm away waits too.
        let mut fewer = less.clone();
        fewer.serial = 5;
        fewer.alarms.clear();
        assert!(less.in_force(&fewer).alarms.contains("iptables"));
    }
}
