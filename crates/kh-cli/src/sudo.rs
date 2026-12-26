//! `kh sudo`: ask this machine's helper to run something as root, once the owner has approved exactly that.
//!
//! This only asks. The helper finds out by itself who is asking, and tells nothing about the program but its exit
//! code.

use crate::Error;
use crate::output;
use kh_core::root::policy::is_slug;
use kh_core::root::shown::{MAX_FILE_BYTES, check_file};
use kh_core::root::talk::{Ask, SOCKET, Say, What};
#[cfg(unix)]
use kh_core::root::talk::{MAX_ASK_BYTES, MAX_SAY_BYTES, receive, send};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(unix)]
use std::io::ErrorKind;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

/// Not allowed. Nothing ran.
pub const REFUSED: i32 = 120;
/// The owner said no. Nothing ran.
pub const DECLINED: i32 = 121;
/// Nobody decided in time. Nothing ran.
pub const EXPIRED: i32 = 122;
/// The helper or Keyholder didn't work or can't be reached. Nothing ran.
pub const FAILED: i32 = 123;
/// It ran, but didn't exit by itself: it was ended, or its result isn't known.
pub const ENDED: i32 = 124;

/// How long the helper may take to say anything at all.
#[cfg(unix)]
const FIRST: Duration = Duration::from_secs(5);

/// What was asked for on the command line.
#[derive(Debug)]
pub struct Asked<'a> {
    /// A task's name and `input=value`s, or with `once` a program and its arguments.
    pub words: &'a [String],
    /// Whether it is an exact command.
    pub once: bool,
    /// `name=path` for each input file.
    pub files: &'a [String],
    /// Why, for the owner.
    pub why: &'a str,
}

fn usage<T>(m: impl Into<String>) -> Result<T, Error> {
    Err(Error::Usage(m.into()))
}

fn pair<'a>(text: &'a str, example: &str) -> Result<(&'a str, &'a str), Error> {
    match text.split_once('=') {
        Some((name, v)) if is_slug(name) => Ok((name, v)),
        _ => usage(format!(
            "'{}' must look like {example}",
            output::clean(text, 60)
        )),
    }
}

/// Reads an input file with this account's own rights, and checks that the owner can be shown all of it.
fn read(path: &Path) -> Result<String, Error> {
    let at = path.display();
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| Error::io(format!("cannot read {at}"), e))?;
    match check_file(&bytes) {
        Ok(t) => Ok(t.to_owned()),
        Err(e) => usage(format!("{at} can't be an input file: {e}")),
    }
}

/// Builds the request.
///
/// # Errors
/// Something in it is out of form, or an input file can't be read. Nothing was sent.
pub fn ask(a: &Asked<'_>) -> Result<Ask, Error> {
    let mut files = BTreeMap::new();
    for f in a.files {
        let (name, path) = pair(f, "conf=./app.conf")?;
        if files
            .insert(name.to_owned(), read(Path::new(path))?)
            .is_some()
        {
            return usage(format!("the file {name} is given twice"));
        }
    }
    let Some((first, rest)) = a.words.split_first() else {
        return usage("say what to run");
    };
    let what = if a.once {
        if !first.starts_with('/') {
            return usage("give the program's whole path, such as /usr/bin/install");
        }
        What::OneOff {
            program: first.clone(),
            args: rest.to_vec(),
        }
    } else {
        if !is_slug(first) {
            return usage(format!(
                "'{}' is not a task's name. For an exact command, use --once",
                output::clean(first, 60)
            ));
        }
        let mut inputs = BTreeMap::new();
        for w in rest {
            let (name, v) = pair(w, "unit=nginx.service")?;
            if inputs.insert(name.to_owned(), v.to_owned()).is_some() {
                return usage(format!("the input {name} is given twice"));
            }
        }
        What::Task {
            name: first.clone(),
            inputs,
        }
    };
    Ok(Ask {
        reason: a.why.to_owned(),
        what,
        files,
    })
}

/// Sends the request and tells each step. Returns the program's exit code, or one of this module's.
pub fn run(ask: &Ask, socket: Option<PathBuf>, json: bool) -> (i32, Option<String>) {
    let id = RefCell::new(None);
    let end = follow(ask, &socket.unwrap_or_else(|| SOCKET.into()), |say| {
        if let Say::Waiting { id: run } = say {
            id.replace(Some(run.to_string()));
        }
        if !json {
            output::note(&format!("kh: {}", words(say)));
        }
    });
    if json {
        output::json(&serde_json::to_value(&end).unwrap_or_default());
    } else {
        output::note(&format!("kh: {}", words(&end)));
    }
    let ran = matches!(end, Say::Exited { .. } | Say::Killed | Say::TimedOut);
    (exit_code(&end), id.into_inner().filter(|_| ran))
}

fn failed(part: &str, message: &str, started: bool) -> Say {
    Say::Failed {
        part: part.to_owned(),
        message: message.to_owned(),
        started,
    }
}

#[cfg(not(unix))]
pub(crate) fn follow(_: &Ask, _: &Path, _: impl Fn(&Say)) -> Say {
    failed(
        "helper",
        "the root helper is for Linux machines only",
        false,
    )
}

/// Sends the request and returns the last thing the helper says.
#[cfg(unix)]
pub(crate) fn follow(ask: &Ask, socket: &Path, tell: impl Fn(&Say)) -> Say {
    let mut s = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return failed(
                "helper",
                "the root helper isn't running on this machine",
                false,
            );
        }
        Err(e) => return failed("helper", &e.to_string(), false),
    };
    let _ = s.set_write_timeout(Some(FIRST));
    // A helper that has already answered, such as with a refusal, may not read all of it.
    let sent = send(&mut s, ask, MAX_ASK_BYTES);
    let mut limit = FIRST;
    let mut started = false;
    loop {
        let _ = s.set_read_timeout(Some(limit));
        let say: Say = match receive(&mut s, MAX_SAY_BYTES) {
            Ok(say) => say,
            Err(_) if started => {
                let m = "the root helper went away while it ran, so its result isn't known";
                return failed("helper", m, true);
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return failed("helper", "the root helper doesn't answer", false);
            }
            Err(_) if sent.is_err() => {
                return failed("helper", "the request could not be sent", false);
            }
            Err(_) => return failed("helper", "the root helper went away", false),
        };
        // Each is longer than the helper's own limit for that step.
        limit = match &say {
            Say::Received | Say::EndsAll => Duration::from_secs(60),
            Say::Waiting { .. } | Say::FolderWaiting { .. } | Say::DeliveryWaiting { .. } => {
                Duration::from_secs(20 * 60)
            }
            Say::Starting => {
                started = true;
                Duration::from_secs(70 * 60)
            }
            _ => return say,
        };
        tell(&say);
    }
}

fn words(say: &Say) -> String {
    match say {
        Say::Received => "the root helper has the request".to_owned(),
        Say::Waiting { id } => format!("{id} is waiting for the owner's approval"),
        Say::Starting => "approved, and starting".to_owned(),
        Say::Exited { code } => format!("it ran and exited with code {code}"),
        Say::Killed => "it ran, and a signal ended it".to_owned(),
        Say::TimedOut => "it ran, and was ended because it took too long".to_owned(),
        Say::Refused { rule, message } => format!(
            "refused ({}): {}. Nothing ran",
            output::clean(rule, 40),
            output::clean(message, 500)
        ),
        Say::Declined => "the owner declined. Nothing ran".to_owned(),
        Say::Expired => "nobody approved it in time. Nothing ran".to_owned(),
        Say::Failed {
            part,
            message,
            started,
        } => format!(
            "{} ({}). {}",
            output::clean(message, 500),
            output::clean(part, 40),
            if *started {
                "It may have run"
            } else {
                "Nothing ran"
            }
        ),
        _ => "the root helper's answer makes no sense".to_owned(),
    }
}

fn exit_code(end: &Say) -> i32 {
    match end {
        Say::Exited { code } => i32::from(*code),
        Say::Refused { .. } => REFUSED,
        Say::Declined => DECLINED,
        Say::Expired => EXPIRED,
        Say::Failed { started: false, .. } => FAILED,
        _ => ENDED,
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    fn asked(words: &[&str], once: bool, files: &[&str]) -> Result<Ask, Error> {
        let own = |l: &[&str]| l.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        ask(&Asked {
            words: &own(words),
            once,
            files: &own(files),
            why: "to test it",
        })
    }

    #[test]
    fn requests_are_built_from_the_command_line() {
        let a = asked(&["restart", "unit=a=b"], false, &[]).unwrap();
        let What::Task { name, inputs } = a.what else {
            panic!("{a:?}")
        };
        assert_eq!((name.as_str(), inputs["unit"].as_str()), ("restart", "a=b"));
        let a = asked(&["/usr/bin/id", "-u"], true, &[]).unwrap();
        assert!(matches!(a.what, What::OneOff { args, .. } if args == ["-u"]));
        for (words, once) in [
            (&["restart", "nginx"][..], false),
            (&["restart", "a=1", "a=2"], false),
            (&["/usr/bin/id"], false),
            (&["id"], true),
            (&[], true),
        ] {
            assert!(
                matches!(asked(words, once, &[]), Err(Error::Usage(_))),
                "{words:?}"
            );
        }
    }

    #[test]
    fn input_files_must_be_showable_text() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            File::create(&p).unwrap().write_all(bytes).unwrap();
            format!("conf={}", p.display())
        };
        let good = file("good", b"a = 1\n");
        let a = asked(&["t"], false, &[&good]).unwrap();
        assert_eq!(a.files["conf"], "a = 1\n");
        assert!(asked(&["t"], false, &[&good, &good]).is_err());
        for bad in [&b"\0"[..], b"a\x1b[2K", &vec![b'x'; MAX_FILE_BYTES + 1]] {
            assert!(asked(&["t"], false, &[&file("bad", bad)]).is_err());
        }
        assert!(asked(&["t"], false, &["conf=/no/such/file"]).is_err());
    }

    /// Runs a helper that says `says` and then closes, or stays silent if there is nothing to say.
    fn with_helper(says: &[Say]) -> Say {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("s");
        let l = UnixListener::bind(&at).unwrap();
        let ask = asked(&["t"], false, &[]).unwrap();
        std::thread::scope(|t| {
            t.spawn(|| {
                let (mut s, _) = l.accept().unwrap();
                let _: Ask = receive(&mut s, MAX_ASK_BYTES).unwrap();
                for say in says {
                    send(&mut s, say, MAX_SAY_BYTES).unwrap();
                }
                if says.is_empty() {
                    let _ = s.read(&mut [0]);
                }
            });
            follow(&ask, &at, |_| {})
        })
    }

    #[test]
    fn every_end_is_told_apart() {
        let ran = |code| [Say::Received, Say::Starting, Say::Exited { code }];
        assert_eq!(exit_code(&with_helper(&ran(0))), 0);
        assert_eq!(exit_code(&with_helper(&ran(7))), 7);
        assert_eq!(exit_code(&with_helper(&[Say::Declined])), DECLINED);
        // It goes away before and after the start.
        assert_eq!(exit_code(&with_helper(&[Say::Received])), FAILED);
        assert_eq!(exit_code(&with_helper(&ran(0)[..2])), ENDED);
        let ask = asked(&["t"], false, &[]).unwrap();
        let none = follow(&ask, Path::new("/no/such/socket"), |_| {});
        assert_eq!(exit_code(&none), FAILED);
        let begun = Instant::now();
        assert_eq!(exit_code(&with_helper(&[])), FAILED);
        assert!(begun.elapsed() < Duration::from_secs(7));
    }
}
