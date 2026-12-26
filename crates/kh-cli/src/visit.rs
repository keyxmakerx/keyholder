//! `kh ssh <machine>`: asks to get in, waits for the owner, and starts the system's `ssh` with settings of its own.
//!
//! The connection goes to the machine itself, never through Keyholder. The settings name the one key pair and the host
//! keys that the machine's helper reported, so nobody is ever asked whether to trust whoever answers. The AI's other SSH
//! settings, keys and agent count for nothing here.

use std::fmt::Write as _;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use kh_core::id::SshVisitId;
use kh_core::root::policy::is_account;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{Api, CallError, RuleBrief};
use crate::sudo::{DECLINED, ENDED, EXPIRED, FAILED, REFUSED};
use crate::{Error, output, ssh, used};

/// How often to ask again at most, should the server not hold the call.
const LEAST: Duration = Duration::from_secs(1);
/// A request waits 15 minutes for the owner, and Keyholder ends it then.
const LONGEST: Duration = Duration::from_secs(20 * 60);

/// A visit as Keyholder describes it. All of it is checked before it goes into a file for `ssh`.
#[derive(Debug, Clone, Deserialize)]
pub struct Visit {
    id: SshVisitId,
    machine: String,
    account: String,
    state: String,
    minutes: u32,
    #[serde(default)]
    ends_at: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    host_keys: Vec<String>,
    #[serde(default)]
    refusal: Option<RuleBrief>,
    #[serde(default)]
    ended_why: Option<String>,
}

/// What was asked for on the command line.
#[derive(Debug)]
pub struct Asked<'a> {
    /// The machine's name in Keyholder.
    pub machine: &'a str,
    /// The account there, if the rules name several.
    pub account: Option<&'a str>,
    /// The machine's address, if it isn't its name.
    pub at: Option<&'a str>,
    /// For how long, and why. Without them only a visit that is open counts.
    pub terms: Option<(u32, &'a str)>,
    /// What to run there. Empty for a shell.
    pub command: &'a [String],
}

/// Gets in, asking for it first if need be. Returns the exit code of `ssh`, or one of the codes of `kh sudo` if it was
/// never started. With `json`, it starts nothing, and says where the settings for `ssh` are.
///
/// # Errors
/// The request is out of form, or something here can't be read or written.
pub fn run(api: &Api, a: &Asked<'_>, json: bool) -> Result<i32, Error> {
    // Before the owner is asked for something that can't work.
    let dir = ssh::dir()?;
    let key = ssh::pair(&dir)?;
    let place = Place::of(&dir, a.machine)?;
    let address = place.address(a.machine, a.at)?;
    let (v, whole, new) = match ask(api, a, json) {
        Ok(v) => v,
        Err(Error::Refused(r)) => {
            if json {
                let e =
                    json!({ "error": { "code": r.code, "message": r.message, "rule": r.rule } });
                output::json(&e);
            } else {
                output::note(&format!("kh: {r}"));
            }
            return Ok(REFUSED);
        }
        Err(Error::Transport(m)) => {
            output::note(&format!("kh: {m}"));
            return Ok(FAILED);
        }
        Err(e) => return Err(e),
    };
    if let Some(code) = not_open(&v) {
        if json {
            output::json(&whole);
        } else {
            output::note(&format!("kh: {}", words(&v)));
        }
        return Ok(code);
    }
    let config = place.write(&v, &address, &key)?;
    if json {
        let mut whole = whole;
        whole["ssh_config"] = config.display().to_string().into();
        whole["ssh_host"] = place.alias.clone().into();
        output::json(&whole);
        return Ok(0);
    }
    // Only for a new one: a command in a visit that was open already says nothing of its own.
    if new {
        output::note(&format!("kh: {}", words(&v)));
        output::note(&format!(
            "kh: for scp, rsync or git, use: ssh -F '{}' {}",
            config.display(),
            place.alias
        ));
    }
    let mut c = Command::new("ssh");
    c.arg("-F").arg(&config).arg(&place.alias);
    if !a.command.is_empty() {
        c.arg("--").args(a.command);
    }
    let status = c
        .status()
        .map_err(|e| Error::io("cannot run ssh; install OpenSSH's client", e))?;
    Ok(status.code().unwrap_or(ENDED))
}

/// This AI's visits that aren't over.
///
/// # Errors
/// Any refusal or transport failure.
pub fn list(api: &Api, json: bool) -> Result<i32, Error> {
    let all = api.visits()?;
    if json {
        output::json(&all);
        return Ok(0);
    }
    let all = read_all(&all)?;
    if all.is_empty() {
        output::note("kh: no visit is open or waiting");
    }
    for v in &all {
        output::line(&format!(
            "{}  {}@{}  {}",
            v.id,
            output::clean(&v.account, 32),
            output::clean(&v.machine, 120),
            words(v)
        ));
    }
    Ok(0)
}

/// Gives one up, or ends it early.
///
/// # Errors
/// It isn't the id of a visit, or any refusal or transport failure.
pub fn done(api: &Api, id: &str, json: bool) -> Result<i32, Error> {
    let id = SshVisitId::parse(id).map_err(|_| {
        Error::Usage(format!(
            "'{}' isn't a visit, which looks like s_…",
            output::clean(id, 60)
        ))
    })?;
    let v = api.visit_done(id)?;
    if json {
        output::json(&v);
    } else {
        let v = read(&v)?;
        output::note(&format!("kh: {}", words(&v)));
        if v.ends_at.is_some() && matches!(v.state.as_str(), "ending" | "ended") {
            used::ask(&id.to_string());
        }
    }
    Ok(0)
}

fn bad_answer() -> Error {
    Error::Transport("Keyholder's answer about a visit makes no sense".into())
}

fn read(v: &Value) -> Result<Visit, Error> {
    serde_json::from_value(v.clone()).map_err(|_| bad_answer())
}

fn read_all(v: &Value) -> Result<Vec<Visit>, Error> {
    serde_json::from_value(v["visits"].clone()).map_err(|_| bad_answer())
}

/// Finds the visit or asks for one, and waits until it is open or never will be. Also says whether that took waiting.
fn ask(api: &Api, a: &Asked<'_>, json: bool) -> Result<(Visit, Value, bool), Error> {
    let all = api.visits()?;
    let there = |v: &Visit| {
        v.machine == a.machine
            && a.account.is_none_or(|n| n == v.account)
            && matches!(v.state.as_str(), "waiting" | "opening" | "open")
    };
    let mut whole = match read_all(&all)?.iter().position(there) {
        Some(n) => all["visits"][n].clone(),
        None => {
            let Some((secs, why)) = a.terms else {
                return Err(Error::Usage(format!(
                    "no visit to {} is open; ask for one with --for and --why",
                    output::clean(a.machine, 120)
                )));
            };
            api.ask_visit(&json!({
                "machine": a.machine, "account": a.account, "minutes": secs.div_ceil(60), "reason": why,
            }))?
        }
    };
    let deadline = Instant::now() + LONGEST;
    let (mut told, mut failures, mut new) = (String::new(), 0u32, false);
    loop {
        let v = read(&whole)?;
        if !matches!(v.state.as_str(), "waiting" | "opening") || Instant::now() >= deadline {
            return Ok((v, whole, new));
        }
        if told != v.state && !json {
            output::note(&format!("kh: {}", words(&v)));
        }
        new = true;
        told.clone_from(&v.state);
        let started = Instant::now();
        match api.visit(v.id, 30) {
            Ok(new) => {
                failures = 0;
                whole = new;
                std::thread::sleep(LEAST.saturating_sub(started.elapsed()));
            }
            Err(CallError::Refused(r, Some(after))) if r.status == 429 => std::thread::sleep(after),
            // Asking again spends nothing.
            Err(CallError::Other(Error::Transport(_))) if failures < 5 => {
                failures += 1;
                std::thread::sleep(Duration::from_secs(2u64.pow(failures)));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The exit code, if the AI can't log in.
fn not_open(v: &Visit) -> Option<i32> {
    Some(match v.state.as_str() {
        "open" => return None,
        "refused" => REFUSED,
        "declined" => DECLINED,
        "expired" | "cancelled" | "waiting" => EXPIRED,
        "ending" | "ended" => ENDED,
        _ => FAILED,
    })
}

fn words(v: &Visit) -> String {
    let id = v.id;
    match v.state.as_str() {
        "waiting" => {
            format!("{id} is waiting for the machine's check and then the owner's approval")
        }
        "opening" => "approved, and the machine is about to let you in".to_owned(),
        "open" => format!(
            "open for {} minutes, until {}. At the end every program you started there is ended. If you are done \
             before: kh ssh done {id}",
            v.minutes,
            output::clean(v.ends_at.as_deref().unwrap_or("?"), 40)
        ),
        "ending" => "the machine is ending it, with all that runs in it".to_owned(),
        "ended" if v.ends_at.is_none() => format!(
            "approved, but the machine never opened it ({}). Ask again",
            output::clean(v.ended_why.as_deref().unwrap_or("no reason given"), 60)
        ),
        "ended" => format!(
            "over ({})",
            output::clean(v.ended_why.as_deref().unwrap_or("no reason given"), 60)
        ),
        "declined" => "the owner declined".to_owned(),
        "expired" => "nobody approved it in time".to_owned(),
        "cancelled" => "given up".to_owned(),
        "refused" => v.refusal.as_ref().map_or_else(
            || "refused".to_owned(),
            |r| {
                format!(
                    "refused ({}): {}",
                    output::clean(&r.rule, 40),
                    output::clean(&r.message, 500)
                )
            },
        ),
        _ => "Keyholder's answer makes no sense".to_owned(),
    }
}

/// Where the settings for one machine are.
struct Place {
    dir: PathBuf,
    /// What `ssh` calls the machine: its name, with anything but plain characters replaced.
    alias: String,
}

/// Whether `ssh` would take it for an address and nothing else, such as an option. Only an IPv6 address has a colon: a
/// name with a port isn't one.
fn is_address(s: &str) -> bool {
    if s.contains(':') {
        return s.parse::<Ipv6Addr>().is_ok();
    }
    (1..=253).contains(&s.len())
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A public host key: one of the usual kinds, and base64.
fn is_host_key(s: &str) -> bool {
    let Some((kind, key)) = s.split_once(' ') else {
        return false;
    };
    (kind == "ssh-ed25519" || kind == "ssh-rsa" || kind.starts_with("ecdsa-sha2-nistp"))
        && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// A path as `ssh` reads it in its settings.
fn quoted(p: &Path) -> Result<String, Error> {
    // Windows' `ssh` takes both kinds of slashes, and a backslash could mean something else.
    let s = p.to_str().map(|s| {
        if cfg!(windows) {
            s.replace('\\', "/")
        } else {
            s.to_owned()
        }
    });
    let s = s.filter(|s| {
        !s.bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'\\' | b'$' | b'%'))
    });
    s.map(|s| format!("\"{s}\"")).ok_or_else(|| {
        Error::Config(format!(
            "ssh can't use a folder with this name: {}",
            p.display()
        ))
    })
}

impl Place {
    fn of(dir: &Path, machine: &str) -> Result<Self, Error> {
        let plain = |c: char| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        };
        let name: String = machine.chars().take(100).map(plain).collect();
        // Never `..`, a hidden file, or an option.
        let alias = if name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            name
        } else {
            format!("m{name}")
        };
        let dir = dir.join("ssh");
        ssh::make_private_dir(&dir)
            .map_err(|e| Error::io(format!("cannot make {}", dir.display()), e))?;
        Ok(Self { dir, alias })
    }

    fn file(&self, kind: &str) -> PathBuf {
        self.dir.join(format!("{}.{kind}", self.alias))
    }

    fn put(&self, kind: &str, text: &str) -> Result<PathBuf, Error> {
        let at = self.file(kind);
        let new = self.file(&format!("{kind}.{}", std::process::id()));
        std::fs::write(&new, text)
            .and_then(|()| std::fs::rename(&new, &at))
            .map_err(|e| Error::io(format!("cannot write {}", at.display()), e))?;
        Ok(at)
    }

    /// The one that was given, or was given the last time, or the machine's name. It needs no trust: whoever answers
    /// there has to have the machine's key.
    fn address(&self, machine: &str, given: Option<&str>) -> Result<String, Error> {
        if let Some(a) = given {
            if !is_address(a) {
                return Err(Error::Usage(
                    "--at takes a host name or an address, without a port: the machine says its port itself".into(),
                ));
            }
            self.put("address", a)?;
            return Ok(a.to_owned());
        }
        let last = std::fs::read_to_string(self.file("address")).ok();
        last.as_deref()
            .into_iter()
            .chain([machine])
            .map(str::trim)
            .find(|a| is_address(a))
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::Usage("say where that machine is, with --at and its address".into())
            })
    }

    /// Writes the settings for `ssh`. Everything in them that Keyholder said is checked: one line too many would be a
    /// setting that runs a program here.
    fn write(&self, v: &Visit, address: &str, key: &Path) -> Result<PathBuf, Error> {
        let port = v.port.filter(|p| *p > 0).ok_or_else(bad_answer)?;
        if !is_account(&v.account)
            || v.host_keys.is_empty()
            || !v.host_keys.iter().all(|k| is_host_key(k))
        {
            return Err(bad_answer());
        }
        let known = v.host_keys.iter().fold(String::new(), |mut s, k| {
            let _ = writeln!(s, "{} {k}", self.alias);
            s
        });
        let known = self.put("hosts", &known)?;
        let text = format!(
            "# Written by kh for each visit.\n\
             Host {alias}\n  HostName {address}\n  Port {port}\n  User {account}\n  HostKeyAlias {alias}\n  \
             IdentityFile {key}\n  UserKnownHostsFile {known}\n  \
             GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n  CheckHostIP no\n  \
             VerifyHostKeyDNS no\n  IdentitiesOnly yes\n  IdentityAgent none\n  CertificateFile none\n  \
             PreferredAuthentications publickey\n  ForwardAgent no\n  ForwardX11 no\n  ClearAllForwardings yes\n  \
             PermitLocalCommand no\n  ConnectTimeout 20\n  ServerAliveInterval 15\n  LogLevel ERROR\n",
            alias = self.alias,
            account = v.account,
            key = quoted(key)?,
            known = quoted(&known)?,
        );
        self.put("config", &text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HOST: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjfC5B3eTTgI015cQlZU2FXKHk9";

    fn visit() -> Visit {
        serde_json::from_value(json!({
            "id": "s_01jfz3q8w2k7m4n6p8r0s2t4va", "machine": "web 1", "account": "visitor", "state": "open",
            "minutes": 30, "port": 2222, "host_keys": [HOST],
        }))
        .unwrap()
    }

    #[test]
    fn nothing_that_keyholder_says_becomes_a_setting() {
        let dir = tempfile::tempdir().unwrap();
        let place = Place::of(dir.path(), "web 1").unwrap();
        assert_eq!(place.alias, "web_1");
        let write = |v: &Visit| place.write(v, "192.0.2.10", Path::new("/k"));
        let text = std::fs::read_to_string(write(&visit()).unwrap()).unwrap();
        assert!(text.contains("  User visitor\n") && text.contains("  Port 2222\n"));
        let hosts = std::fs::read_to_string(place.file("hosts")).unwrap();
        assert_eq!(hosts, format!("web_1 {HOST}\n"));

        type Change = fn(&mut Visit);
        let bad: [Change; 5] = [
            |v| v.account = "a\n  ProxyCommand touch /tmp/x".into(),
            |v| v.account = "-oProxyCommand=x".into(),
            |v| v.host_keys = vec![format!("{HOST}\n* {HOST}")],
            |v| v.host_keys.clear(),
            |v| v.port = None,
        ];
        for change in bad {
            let mut v = visit();
            change(&mut v);
            assert!(write(&v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn names_and_addresses_stay_what_they_are() {
        let dir = tempfile::tempdir().unwrap();
        for (name, alias) in [
            ("..", "m.."),
            ("../x", "m.._x"),
            ("-oX", "m-oX"),
            ("a/b", "a_b"),
        ] {
            assert_eq!(Place::of(dir.path(), name).unwrap().alias, alias);
        }
        for good in ["web", "web.example", "192.0.2.10", "2001:db8::1", "::1"] {
            assert!(is_address(good), "{good}");
        }
        for bad in [
            "",
            "-oX",
            "a b",
            "a\nb",
            "%h",
            ".",
            ":1",
            "$(x)",
            "web:22",
            "192.0.2.10:22",
            "[::1]:22",
        ] {
            assert!(!is_address(bad), "{bad}");
        }
        let p = Place::of(dir.path(), "web").unwrap();
        assert_eq!(p.address("web", None).unwrap(), "web");
        assert_eq!(p.address("web", Some("192.0.2.1")).unwrap(), "192.0.2.1");
        assert_eq!(p.address("web", None).unwrap(), "192.0.2.1", "remembered");
        assert!(p.address("web", Some("192.0.2.2:22")).is_err());
        assert_eq!(
            p.address("web", None).unwrap(),
            "192.0.2.1",
            "not remembered"
        );
        // One that an earlier version remembered.
        p.put("address", "192.0.2.2:22").unwrap();
        assert_eq!(p.address("web", None).unwrap(), "web");
        assert!(quoted(Path::new("/a\"b")).is_err() && quoted(Path::new("/a%d")).is_err());
        assert!(
            Place::of(dir.path(), "two words")
                .unwrap()
                .address("two words", None)
                .is_err()
        );
    }
}
