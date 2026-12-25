//! Whether an account may use `kh sudo` on this machine: only one with no other way to root that shows.

use crate::paths::Who;
use kh_core::root::account::{doas_names, root_group, sudo_denied};
use kh_core::root::policy::is_account;
use std::io::{self, ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Where the machine's own tools are looked for.
const TOOL_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/run/wrappers/bin",
];
/// The most that is read of what a tool prints.
pub(crate) const MOST_READ: usize = 1024 * 1024;
/// How long one tool may take.
const TOOL_TIME: Duration = Duration::from_secs(10);

/// Why an account may not use `kh sudo`.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// No such account, or a name that can't be one.
    #[error("there is no account {0:?} on this machine")]
    Unknown(String),
    /// It is root.
    #[error("{0:?} is root itself")]
    Root(String),
    /// It is in a group that amounts to root.
    #[error("{account:?} is in the group {group:?}, which amounts to root")]
    Group {
        /// The account.
        account: String,
        /// The group.
        group: String,
    },
    /// `sudo` has a rule for it, or didn't clearly say that it has none.
    #[error(
        "sudo didn't clearly say that {0:?} has no sudo rights: run `sudo -l -U {0}` as root to see why"
    )]
    Sudo(String),
    /// `doas` names it.
    #[error("the doas configuration names {0:?} or one of its groups")]
    Doas(String),
    /// Something couldn't be determined.
    #[error("the account can't be checked: {0}")]
    Unclear(String),
}

/// One of the machine's own tools, if it is there.
pub(crate) fn tool(name: &str) -> io::Result<Option<PathBuf>> {
    for d in TOOL_DIRS {
        let p = Path::new(d).join(name);
        // Only "not there" counts as absent.
        if p.try_exists()? {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// Runs one of the machine's tools in the C locale.
pub(crate) fn ask(program: &Path, args: &[&str]) -> io::Result<Output> {
    ask_with(program, args, &[])
}

/// Runs one of the machine's tools and lets it read `input`. Whatever hangs, this ends in time.
pub(crate) fn ask_with(program: &Path, args: &[&str], input: &[u8]) -> io::Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let until = Instant::now() + TOOL_TIME;
    if let Some(mut to) = child.stdin.take() {
        let input = Zeroizing::new(input.to_vec());
        // One that doesn't read it all has failed, or doesn't need it.
        std::thread::spawn(move || to.write_all(&input));
    }
    let (out, err) = (read_all(child.stdout.take()), read_all(child.stderr.take()));
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() > until {
            child.kill()?;
            child.wait()?;
            return Err(ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Something that it left running may hold on to them.
    let read = |from: Receiver<io::Result<Vec<u8>>>| {
        let left = until.saturating_duration_since(Instant::now());
        from.recv_timeout(left)
            .map_err(|_| io::Error::from(ErrorKind::TimedOut))?
    };
    Ok(Output {
        status,
        stdout: read(out)?,
        stderr: read(err)?,
    })
}

fn read_all(from: Option<impl Read + Send + 'static>) -> Receiver<io::Result<Vec<u8>>> {
    let (to, all) = channel();
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let r = from.map_or(Ok(0), |f| f.take(MOST_READ as u64).read_to_end(&mut v));
        // Nobody waits any longer if it took too long.
        let _ = to.send(r.map(|_| v));
    });
    all
}

/// The words `id` prints, or `None` if it knows no such account.
fn id(option: &str, account: &str) -> Result<Option<Vec<String>>, AccountError> {
    let unclear = |e: &dyn std::fmt::Display| AccountError::Unclear(format!("id: {e}"));
    let program = tool("id")
        .map_err(|e| unclear(&e))?
        .ok_or_else(|| unclear(&"not found"))?;
    let out = ask(&program, &[option, account]).map_err(|e| unclear(&e))?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8(out.stdout).map_err(|e| unclear(&e))?;
    Ok(Some(text.split_whitespace().map(str::to_owned).collect()))
}

fn number(s: &str) -> Result<u32, AccountError> {
    s.parse()
        .map_err(|_| AccountError::Unclear(format!("id printed {s:?} for a number")))
}

/// Every `doas` configuration file there may be.
fn doas_files() -> io::Result<Vec<PathBuf>> {
    let mut all = vec![
        PathBuf::from("/etc/doas.conf"),
        PathBuf::from("/usr/local/etc/doas.conf"),
    ];
    match std::fs::read_dir("/etc/doas.d") {
        Ok(d) => {
            for e in d {
                all.push(e?.path());
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(all)
}

/// Checks an account by name, when it is added and again before every run. `added` are the owner's additions to the
/// groups that amount to root. The caller's live groups are checked where its connection is taken.
///
/// # Errors
///
/// Returns why it may not use `kh sudo`. Anything that can't be determined is an error.
pub fn check(account: &str, added: &[String]) -> Result<Who, AccountError> {
    let unknown = || AccountError::Unknown(account.to_owned());
    if account == "root" {
        return Err(AccountError::Root(account.to_owned()));
    }
    if !is_account(account) {
        return Err(unknown());
    }
    let uids = id("-u", account)?.ok_or_else(unknown)?;
    let [uid_text] = uids.as_slice() else {
        return Err(unknown());
    };
    let uid = number(uid_text)?;
    if uid == 0 {
        return Err(AccountError::Root(account.to_owned()));
    }
    let gid_texts = id("-G", account)?.ok_or_else(unknown)?;
    let gids = gid_texts
        .iter()
        .map(|g| number(g))
        .collect::<Result<Vec<_>, _>>()?;
    // `id` leaves a number where a group has no name.
    let names = id("-Gn", account)?.ok_or_else(unknown)?;
    if gids.is_empty() || names.len() != gids.len() {
        return Err(AccountError::Unclear(
            "its groups' names and numbers don't match".to_owned(),
        ));
    }
    let group = if gids.contains(&0) {
        Some("root")
    } else {
        root_group(&names, added)
    };
    if let Some(g) = group {
        return Err(AccountError::Group {
            account: account.to_owned(),
            group: g.to_owned(),
        });
    }

    let unclear = |e: io::Error| AccountError::Unclear(e.to_string());
    if let Some(sudo) = tool("sudo").map_err(unclear)? {
        let o = ask(&sudo, &["-n", "-l", "-U", account]).map_err(unclear)?;
        if !sudo_denied(account, o.status.code(), &o.stdout, &o.stderr) {
            return Err(AccountError::Sudo(account.to_owned()));
        }
    }
    let who = [account.to_owned(), uid_text.clone()];
    let groups: Vec<String> = names.into_iter().chain(gid_texts).collect();
    for f in doas_files().map_err(unclear)? {
        match std::fs::read_to_string(&f) {
            Ok(t) if doas_names(&t, &who, &groups) => {
                return Err(AccountError::Doas(account.to_owned()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(unclear(e)),
        }
    }
    Ok(Who { uid, gids })
}

/// The uid and main gid of the account for the network process.
///
/// # Errors
///
/// There is no such account, or it is root.
pub fn numbers(account: &str) -> Result<(u32, u32), AccountError> {
    let one = |option| match id(option, account)?.as_deref() {
        Some([n]) => number(n),
        _ => Err(AccountError::Unknown(account.to_owned())),
    };
    let (uid, gid) = (one("-u")?, one("-g")?);
    if uid == 0 || gid == 0 {
        return Err(AccountError::Root(account.to_owned()));
    }
    Ok((uid, gid))
}

/// The uid of an account by its name or its number, or `None` if there is no such account.
///
/// # Errors
///
/// It can't be looked up.
pub(crate) fn uid_of(account: &str) -> Result<Option<u32>, AccountError> {
    match id("-u", account)?.as_deref() {
        None => Ok(None),
        Some([n]) => number(n).map(Some),
        Some(_) => Err(AccountError::Unclear("id printed more than one uid".into())),
    }
}

/// The number of a group by its name or its number, or `None` if `/etc/group` has no such name.
///
/// # Errors
///
/// The machine's groups can't be read.
pub(crate) fn gid_of(group: &str) -> io::Result<Option<u32>> {
    if let Ok(n) = group.parse() {
        return Ok(Some(n));
    }
    let text = std::fs::read_to_string("/etc/group")?;
    Ok(text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == group).then(|| f.nth(1)?.parse().ok())?
    }))
}

/// The numbers of every group that an account is in.
///
/// # Errors
///
/// There is no such account, or it can't be determined.
pub(crate) fn gids(account: &str) -> Result<Vec<u32>, AccountError> {
    id("-G", account)?
        .ok_or_else(|| AccountError::Unknown(account.to_owned()))?
        .iter()
        .map(|g| number(g))
        .collect()
}

/// The name of an account by its number, or the number if it has none.
///
/// # Errors
///
/// It can't be looked up.
pub(crate) fn name_of(uid: u32) -> Result<String, AccountError> {
    let number = uid.to_string();
    Ok(match id("-nu", &number)?.as_deref() {
        Some([name]) => name.clone(),
        _ => number,
    })
}

/// The names of these groups. A group with no name keeps its number.
///
/// # Errors
///
/// The machine's groups can't be read.
pub(crate) fn group_names(gids: &[u32]) -> Result<Vec<String>, AccountError> {
    if gids.is_empty() {
        return Ok(Vec::new());
    }
    let unclear = |e: io::Error| AccountError::Unclear(format!("/etc/group: {e}"));
    let text = std::fs::read_to_string("/etc/group").map_err(unclear)?;
    Ok(gids
        .iter()
        .flat_map(|g| {
            // Two names may share a number, and either may amount to root.
            let mut names: Vec<String> = text
                .lines()
                .filter_map(|l| {
                    let mut f = l.split(':');
                    let (name, gid) = (f.next()?, f.nth(1)?);
                    (gid.parse() == Ok(*g)).then(|| name.to_owned())
                })
                .collect();
            if names.is_empty() {
                names.push(g.to_string());
            }
            names
        })
        .collect())
}
