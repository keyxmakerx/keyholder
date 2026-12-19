//! `kh run`: one use, with the value in the command's environment only.
//!
//! The order matters:
//!
//! 1. the reason and key are checked here, so a bad one costs nothing;
//! 2. the program is found on `PATH`, so a typo does not spend a use;
//! 3. this binary checks its own hash against the published builds;
//! 4. one read, never retried;
//! 5. the command runs with the value in its environment, with `kh`'s own
//!    settings (including the agent's token) removed, and with its stdout and
//!    stderr passed through the masker.
//!
//! `SIGTERM` and `SIGHUP` sent to `kh` are passed on to the command. `SIGINT`
//! and `SIGQUIT` from a terminal already reach the command, because it is in
//! the same process group, so `kh` only ignores them and waits.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;

use kh_core::text::{TextField, forbidden_class, validate};

use crate::api::{Api, ReadBody};
use crate::envfile;
use crate::mask::{Masker, Patterns};
use crate::output;
use crate::{Error, selfhash};

/// What `kh run` was asked to do.
#[derive(Debug)]
pub struct RunArgs {
    /// The key, by id or name.
    pub key: String,
    /// A particular loan.
    pub loan: Option<kh_core::LoanId>,
    /// Why.
    pub why: String,
    /// The variable for a single-value key.
    pub env: String,
    /// The command and its arguments.
    pub argv: Vec<String>,
}

/// Checks the agent's text the same way the server will, so a refusal costs
/// nothing.
///
/// # Errors
/// [`Error::Usage`] naming the field and position, never the character.
pub fn check_text(field: TextField, text: &str) -> Result<(), Error> {
    validate(field, text).map_err(|e| Error::Usage(e.to_string()))
}

/// The command line as the server is told it: each argument made safe to
/// show, so an argument with a newline or a direction mark is still described
/// rather than refused. The real arguments go to the program unchanged.
#[must_use]
pub fn describe_argv(argv: &[String]) -> Vec<String> {
    const MAX_TOTAL: usize = 2000;
    const MAX_ARGS: usize = 256;
    let mut out = Vec::new();
    let mut total = 0usize;
    for (i, arg) in argv.iter().enumerate() {
        if i == MAX_ARGS - 1 && argv.len() > MAX_ARGS {
            out.push(format!("[+{} more arguments]", argv.len() - i));
            break;
        }
        let mut s = describe_arg(arg);
        let room = MAX_TOTAL.saturating_sub(total + usize::from(i > 0));
        if s.chars().count() > room {
            let more = argv.len() - i - 1;
            let keep = room.saturating_sub(40);
            s = s.chars().take(keep).collect::<String>();
            s.push_str(&format!("[cut; +{more} more arguments]"));
            out.push(s);
            break;
        }
        total += s.chars().count() + usize::from(i > 0);
        out.push(s);
    }
    out
}

fn describe_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "''".into();
    }
    let chars: Vec<char> = arg.chars().collect();
    let mut s = String::new();
    let mut ws_run = 0;
    for (i, &c) in chars.iter().enumerate() {
        let edge = i == 0 || i == chars.len() - 1;
        let ws = c.is_whitespace();
        ws_run = if ws { ws_run + 1 } else { 0 };
        if c.is_control()
            || forbidden_class(c).is_some()
            || (ws && (edge || ws_run > 3 || c != ' '))
            || c == '\\'
        {
            if c == '\\' {
                s.push_str("\\\\");
            } else {
                s.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
                ws_run = 0;
            }
        } else {
            s.push(c);
        }
    }
    s
}

/// Finds the program before any use is spent.
///
/// # Errors
/// [`Error::Usage`] when it cannot be found.
pub fn find_program(name: &str) -> Result<PathBuf, Error> {
    which::which(name).map_err(|_| {
        Error::Usage(format!(
            "cannot find the program '{}'; no use was spent",
            output::clean(name, 100)
        ))
    })
}

/// Where `kh run` writes: the command's masked stdout and stderr, and `kh`'s
/// own notes, which go with stderr.
pub struct Sinks {
    /// The command's standard output, masked.
    pub out: Box<dyn Write + Send>,
    /// The command's standard error, masked, and `kh`'s notes.
    pub err: Box<dyn Write + Send>,
}

impl std::fmt::Debug for Sinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sinks")
    }
}

impl Sinks {
    /// This process's own stdout and stderr.
    #[must_use]
    pub fn std() -> Self {
        Self {
            out: Box::new(std::io::stdout()),
            err: Box::new(std::io::stderr()),
        }
    }
}

/// Runs the command with this process's stdout and stderr and returns its
/// exit code.
///
/// # Errors
/// Any check, refusal or failure before the command starts.
pub fn run(api: &Api, args: &RunArgs) -> Result<i32, Error> {
    run_to(api, args, Sinks::std())
}

/// Runs the command, writing to `sinks`, and returns its exit code.
///
/// # Errors
/// Any check, refusal or failure before the command starts.
pub fn run_to(api: &Api, args: &RunArgs, sinks: Sinks) -> Result<i32, Error> {
    let Sinks {
        out: out_sink,
        err: mut err_sink,
    } = sinks;
    check_text(TextField::Reason, &args.why)?;
    check_text(TextField::KeyRef, &args.key)?;
    if !envfile::allowed_name(&args.env) {
        return Err(Error::Usage(format!(
            "kh will not set the variable '{}'",
            output::clean(&args.env, 40)
        )));
    }
    let Some(program) = args.argv.first() else {
        return Err(Error::Usage("give the command after --".into()));
    };
    let program = find_program(program)?;
    let own = selfhash::check(api)?;

    let result = api.read(&ReadBody {
        key: &args.key,
        loan: args.loan.map(|l| l.to_string()),
        reason: &args.why,
        client_sha256: Some(&own),
        argv: Some(describe_argv(&args.argv)),
    })?;
    let vars = envfile::variables(result.kind, &result.fields, &args.env)?;
    let mut labelled: Vec<(&str, &str)> = vars
        .iter()
        .map(|(name, v)| (name.as_str(), v.expose()))
        .collect();
    if result.kind == kh_core::KeyKind::Env {
        labelled.extend(
            result
                .fields
                .values()
                .map(|v| ("the env key as a whole", v.expose())),
        );
    }
    let (patterns, too_short) = Patterns::new(labelled);
    for label in &too_short {
        output::note_to(
            &mut err_sink,
            &format!(
                "kh: {label} is shorter than {} characters, so it is not masked in the output",
                crate::mask::MIN_LEN
            ),
        );
    }
    output::note_to(
        &mut err_sink,
        &format!(
            "kh: use {} of loan {}; {} left, until {}",
            result.use_.n,
            output::clean(&result.loan.id, 40),
            result.loan.uses_left,
            output::clean(&result.loan.expires_at, 40)
        ),
    );

    let mut cmd = Command::new(&program);
    cmd.args(&args.argv[1..]);
    for v in crate::config::OWN_VARS {
        cmd.env_remove(v);
    }
    for (name, value) in &vars {
        cmd.env(name, value.expose());
    }
    cmd.stdin(Stdio::inherit());
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::io(format!("cannot start {}", program.display()), e))?;
    drop(cmd);
    drop(vars);
    drop(result);

    #[cfg(unix)]
    let _signals = forward_signals(child.id());

    let mut pumps = Vec::new();
    if let Some(out) = child.stdout.take() {
        let p = patterns.clone();
        pumps.push(thread::spawn(move || pump(out, out_sink, p)));
    }
    if let Some(err) = child.stderr.take() {
        pumps.push(thread::spawn(move || pump(err, err_sink, patterns)));
    }
    let status = child
        .wait()
        .map_err(|e| Error::io("cannot wait for the command", e))?;
    for p in pumps {
        let _ = p.join();
    }
    Ok(exit_code(status))
}

fn pump(mut from: impl Read, mut to: impl Write, patterns: Option<Patterns>) {
    let mut masker = patterns.map(Masker::new);
    let mut buf = vec![0u8; 8192];
    let mut out = Vec::with_capacity(8192);
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.clear();
                match &mut masker {
                    Some(m) => m.push(&buf[..n], &mut out),
                    None => out.extend_from_slice(&buf[..n]),
                }
                if to.write_all(&out).and_then(|()| to.flush()).is_err() {
                    // Our side is closed; keep draining so the command is not blocked.
                    continue;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    out.clear();
    if let Some(m) = &mut masker {
        m.finish(&mut out);
    }
    let _ = to.write_all(&out).and_then(|()| to.flush());
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(unix)]
fn forward_signals(pid: u32) -> Option<signal_hook::iterator::Handle> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    let mut signals =
        signal_hook::iterator::Signals::new([SIGTERM, SIGHUP, SIGINT, SIGQUIT]).ok()?;
    let handle = signals.handle();
    let pid = Pid::from_raw(i32::try_from(pid).ok()?);
    thread::spawn(move || {
        for sig in signals.forever() {
            if (sig == SIGTERM || sig == SIGHUP)
                && let Ok(s) = Signal::try_from(sig)
            {
                let _ = kill(pid, s);
            }
        }
    });
    Some(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn describes_awkward_arguments_without_losing_them() {
        let d = describe_argv(&v(&[
            "sh",
            "-c",
            "echo a\necho b",
            "",
            " x",
            "a\u{202E}b",
            "c:\\d",
        ]));
        assert_eq!(
            d,
            v(&[
                "sh",
                "-c",
                "echo a\\u{000A}echo b",
                "''",
                "\\u{0020}x",
                "a\\u{202E}b",
                "c:\\\\d"
            ])
        );
        for a in &d {
            assert!(validate(TextField::CommandLine, a).is_ok(), "{a}");
        }
    }

    #[test]
    fn keeps_the_described_command_line_bounded() {
        let long = "x".repeat(1500);
        let d = describe_argv(&v(&["prog", &long, &long, "tail"]));
        let joined = d.join(" ");
        assert!(joined.chars().count() <= 2000, "{}", joined.chars().count());
        assert!(joined.contains("more arguments"));
        let many: Vec<String> = (0..300).map(|i| i.to_string()).collect();
        assert_eq!(describe_argv(&many).len(), 256);
    }
}
