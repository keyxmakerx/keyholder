//! The settings of the machine's own SSH server for visiting accounts. Only the owner's console changes them.
//!
//! The owner must never be locked out by this, so every change is compared, tried, and put back if anything is wrong.

use super::{Trouble, trouble, utc};
use crate::account::{ask, tool};
use kh_core::root::policy::is_account;
use rustix::fs::{Mode, OFlags};
use rustix::process::{Pid, Signal, kill_process};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, BufRead as _, BufReader, ErrorKind, Read as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The oldest OpenSSH that takes the end of a key line in UTC.
const OLDEST: (u32, u32) = (9, 1);
/// How long the server may take to answer before anything is changed. One that has refused this machine a few times
/// makes it wait.
const FIRST_ANSWER: Duration = Duration::from_secs(30);
/// How long it may take after it was told to read its settings again.
const ANSWER: Duration = Duration::from_secs(10);
/// Stands for every account without a name in the settings. No account has this name.
const ANYONE_ELSE: &str = "kh-anyone-else";
/// Settings that keep accounts out, whatever a visit says.
const DOORS: [&str; 4] = ["allowusers", "allowgroups", "denyusers", "denygroups"];
/// Programs with an SSH server of their own, which these settings don't reach.
const OTHER_SERVERS: [&str; 5] = [
    "dropbear",
    "dropbearmulti",
    "tailscaled",
    "teleport",
    "tinysshd",
];

/// The longest file of keys that is shown.
const KEYS_AT_MOST: u64 = 64 * 1024;
/// The folder beside the key lines that is there while the lock is tried.
const TRY: &str = "ssh-try";
/// How long that takes at most.
const TRY_AT_MOST: Duration = Duration::from_secs(5 * 60);

/// How the server is told to read its settings again.
#[derive(Debug, Clone)]
pub enum Manager {
    /// systemd looks after it.
    Systemd,
    /// It writes its process id to this file. Only a test uses this.
    Process(PathBuf),
}

/// The machine's SSH server.
#[derive(Debug, Clone)]
pub struct Server {
    /// Its program, by its whole path.
    pub program: PathBuf,
    /// Its main settings file.
    pub settings: PathBuf,
    /// The one file that the helper writes.
    pub file: PathBuf,
    /// Where the key line of an open visit is.
    pub keys: PathBuf,
    /// How it is told to read its settings again.
    pub manager: Manager,
}

/// The server's answer to a new connection.
struct Hello {
    at: SocketAddr,
    /// Where the connection came from.
    from: IpAddr,
    line: String,
}

/// The version in a greeting, if it is OpenSSH and new enough.
fn check_version(line: &str) -> Result<(), Trouble> {
    let name = line
        .strip_prefix("SSH-2.0-")
        .and_then(|l| l.split(' ').next())
        .unwrap_or(line);
    let version = name.strip_prefix("OpenSSH_").and_then(|v| {
        let (major, rest) = v.split_once('.')?;
        let end = rest.find(|c: char| !c.is_ascii_digit());
        let minor = &rest[..end.unwrap_or(rest.len())];
        Some((major.parse().ok()?, minor.parse().ok()?))
    });
    if version.is_some_and(|v: (u32, u32)| v >= OLDEST) {
        return Ok(());
    }
    trouble(format!(
        "the SSH server here is {name:?}, and visits need OpenSSH {}.{} or newer. Ubuntu 22.04 has 8.9, and RHEL, \
         Rocky and Alma 9 have 8.7 before their release 9.8. Update the system, then try again",
        OLDEST.0, OLDEST.1
    ))
}

/// A public host key without its comment, if it is one of the usual kinds.
fn host_key(text: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    let (kind, key) = (words.next()?, words.next()?);
    let known = kind == "ssh-ed25519" || kind == "ssh-rsa" || kind.starts_with("ecdsa-sha2-nistp");
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-');
    let short = kind.len() < 32 && key.len() < 2048;
    (known && short && kind.bytes().chain(key.bytes()).all(plain)).then(|| format!("{kind} {key}"))
}

/// The accounts that a file of ours names.
fn named(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|l| l.strip_prefix("Match User "))
        .map(str::to_owned)
        .collect()
}

/// Reads a file that the account can put anything in place of.
fn read_keys(path: &Path) -> io::Result<String> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let f = fs::File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("it is no plain file"));
    }
    let mut text = Vec::new();
    f.take(KEYS_AT_MOST + 1).read_to_end(&mut text)?;
    if text.len() as u64 > KEYS_AT_MOST {
        return Err(io::Error::other("it is very long"));
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// The first line that only one of the two has.
fn first_difference(old: &str, new: &str) -> String {
    let (o, n): (BTreeSet<&str>, BTreeSet<&str>) = (old.lines().collect(), new.lines().collect());
    let line = n.difference(&o).next().or_else(|| o.difference(&n).next());
    line.copied().unwrap_or("their order").to_owned()
}

/// What in a server's settings keeps an account out, as far as it shows.
fn closed_doors(effective: &str, account: &str, groups: &[String]) -> Vec<String> {
    let lists = |name: &str| -> Vec<&str> {
        effective
            .lines()
            .filter_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
            .flat_map(str::split_whitespace)
            .collect()
    };
    let mine = |name: &str, who: &str| match name {
        "allowusers" | "denyusers" => who == account,
        _ => groups.iter().any(|g| g == who),
    };
    // A pattern may mean anyone, so it is only shown.
    let pattern = |w: &&str| w.contains(['*', '?', '!', '@']);
    DOORS
        .iter()
        .filter_map(|name| {
            let all = lists(name);
            let hit = all.iter().any(|w| mine(name, w));
            let out = if name.starts_with("allow") {
                !all.is_empty() && !hit
            } else {
                hit || all.iter().any(pattern)
            };
            out.then(|| format!("{name} {}", all.join(" ")))
        })
        .collect()
}

/// Who connects, as the server's program is asked about it. A `Match` that asks for something that isn't given here would
/// be an error.
fn who(account: &str, from: IpAddr) -> String {
    format!("user={account},host={from},addr={from},laddr=127.0.0.1,lport=22,rdomain=")
}

/// The values of a setting in what the server prints.
fn values(effective: &str, name: &str) -> Vec<String> {
    let of = |l: &str| Some(l.strip_prefix(name)?.strip_prefix(' ')?.to_owned());
    effective.lines().filter_map(of).collect()
}

impl Server {
    /// The one that the system came with.
    ///
    /// # Errors
    ///
    /// There is none.
    pub fn installed(keys: PathBuf) -> Result<Self, Trouble> {
        let Some(program) = tool("sshd")? else {
            return trouble("there is no OpenSSH server on this machine");
        };
        Ok(Self {
            program,
            settings: "/etc/ssh/sshd_config".into(),
            file: "/etc/ssh/sshd_config.d/00-keyholder.conf".into(),
            keys,
            manager: Manager::Systemd,
        })
    }

    /// What must hold for a visiting account, by the setting's name as the server prints it.
    fn wanted(&self) -> Vec<(&'static str, String)> {
        let keys = self.keys.display();
        let mut all = vec![
            ("AuthorizedKeysFile", format!("{keys}/%u")),
            // It never exists, which refuses every certificate. `none` would let them in.
            (
                "AuthorizedPrincipalsFile",
                format!("{keys}/no-certificates"),
            ),
        ];
        for (name, value) in [
            ("AuthorizedKeysCommand", "none"),
            ("TrustedUserCAKeys", "none"),
            ("AuthenticationMethods", "publickey"),
            ("PubkeyAuthentication", "yes"),
            ("PasswordAuthentication", "no"),
            ("KbdInteractiveAuthentication", "no"),
            ("HostbasedAuthentication", "no"),
            ("GSSAPIAuthentication", "no"),
            ("PermitEmptyPasswords", "no"),
            ("DisableForwarding", "yes"),
            ("PermitTunnel", "no"),
            ("PermitUserRC", "no"),
        ] {
            all.push((name, value.to_owned()));
        }
        all
    }

    fn text(&self, accounts: &BTreeSet<String>) -> String {
        let mut t = "# Written by `kh-hostd ssh setup`, which writes over any change. To take it away: sudo kh-hostd ssh remove\n"
            .to_owned();
        for a in accounts {
            t += &format!("\nMatch User {a}\n");
            for (name, value) in self.wanted() {
                t += &format!("  {name} {value}\n");
            }
        }
        t
    }

    fn old(&self) -> io::Result<Option<String>> {
        match fs::read_to_string(&self.file) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The accounts that were set up for visits.
    ///
    /// # Errors
    ///
    /// The file can't be read.
    pub fn accounts(&self) -> io::Result<BTreeSet<String>> {
        Ok(self.old()?.as_deref().map(named).unwrap_or_default())
    }

    fn sshd(&self, args: &[&str]) -> Result<String, Trouble> {
        self.answer(&self.program, &[], args)
    }

    /// Runs the server's program, or `first` with the words `before` and then that program.
    fn answer(&self, first: &Path, before: &[&str], args: &[&str]) -> Result<String, Trouble> {
        let settings = self.settings.to_string_lossy();
        let mut all = before.to_vec();
        all.extend(["-f", &settings]);
        all.extend(args);
        let o = ask(first, &all)?;
        if !o.status.success() {
            let why = String::from_utf8_lossy(&o.stderr).trim().to_owned();
            return trouble(format!("the SSH server doesn't take its settings: {why}"));
        }
        String::from_utf8(o.stdout).map_err(|_| Trouble("sshd -T printed no plain text".into()))
    }

    /// What the server would do for an account that comes from an address.
    fn effective(&self, account: &str, from: IpAddr) -> Result<String, Trouble> {
        self.sshd(&["-T", "-C", &who(account, from)])
    }

    /// The same once the helper's own file is gone. The owner's own settings may have a block for this account, which
    /// that file hides now. The file stays where it is for everyone else: only this one question doesn't see it.
    fn effective_without_ours(&self, account: &str) -> Result<String, Trouble> {
        if self.old()?.is_none() {
            return self.effective(account, Ipv4Addr::LOCALHOST.into());
        }
        let (Some(unshare), Some(sh)) = (tool("unshare")?, tool("sh")?) else {
            return trouble("this needs the program unshare, from util-linux");
        };
        let (sh, program) = (sh.to_string_lossy(), self.program.to_string_lossy());
        let file = self.file.to_string_lossy();
        let hide = r#"mount --bind /dev/null "$1" && shift && exec "$@""#;
        let before = [
            "--mount",
            "--propagation",
            "private",
            &sh,
            "-c",
            hide,
            "hide",
            &file,
            &program,
        ];
        let from = Ipv4Addr::LOCALHOST.into();
        let text = self.answer(&unshare, &before, &["-T", "-C", &who(account, from)])?;
        let ours = format!("{}/", self.keys.display()).to_ascii_lowercase();
        if text.to_ascii_lowercase().contains(&ours) {
            return trouble("the SSH server's settings can't be read without Keyholder's own");
        }
        Ok(text)
    }

    /// Whether the server would do for a visiting account exactly what a visit needs, also for one that comes from each
    /// of these addresses.
    ///
    /// # Errors
    ///
    /// The first setting that differs.
    pub fn check(&self, account: &str, from: &[IpAddr]) -> Result<(), Trouble> {
        for at in [IpAddr::V4(Ipv4Addr::LOCALHOST)].iter().chain(from) {
            let now = self.effective(account, *at)?;
            for (name, value) in self.wanted() {
                let line = now.lines().find_map(|l| {
                    let (n, v) = l.split_once(' ')?;
                    n.eq_ignore_ascii_case(name).then_some(v)
                });
                match line {
                    Some(v) if v == value => {}
                    // A server built without it has no such line.
                    None if name == "GSSAPIAuthentication" => {}
                    v => {
                        return trouble(format!(
                            "for {account}, the SSH server has {name} {} and not {value}. Either {} doesn't read {}, \
                             or another setting comes first. This line has to come before any other setting there:\n  \
                             Include {}/*.conf",
                            v.unwrap_or("not set"),
                            self.settings.display(),
                            self.file.display(),
                            self.folder().display()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn folder(&self) -> &Path {
        self.file.parent().unwrap_or(Path::new("/"))
    }

    /// Where the server listens, as this machine reaches it.
    fn addresses(&self) -> Result<Vec<SocketAddr>, Trouble> {
        let text = self.effective(ANYONE_ELSE, Ipv4Addr::LOCALHOST.into())?;
        Ok(text
            .lines()
            .filter_map(|l| l.strip_prefix("listenaddress ")?.split(' ').next())
            .filter_map(|a| a.parse::<SocketAddr>().ok())
            .map(|mut a| {
                if a.ip().is_unspecified() {
                    a.set_ip(if a.is_ipv4() {
                        Ipv4Addr::LOCALHOST.into()
                    } else {
                        Ipv6Addr::LOCALHOST.into()
                    });
                }
                a
            })
            .collect())
    }

    /// Connects, and waits for the server's first line.
    fn hello(&self, patience: Duration) -> Result<Hello, Trouble> {
        let one = |at: &SocketAddr| -> io::Result<Hello> {
            let s = TcpStream::connect_timeout(at, Duration::from_secs(3))?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            let from = s.local_addr()?.ip();
            let mut line = String::new();
            BufReader::new(s.take(256)).read_line(&mut line)?;
            let line = line.trim_end().to_owned();
            if line.starts_with("SSH-2.0-") {
                Ok(Hello {
                    at: *at,
                    from,
                    line,
                })
            } else {
                Err(io::Error::other(format!("it says {line:?}")))
            }
        };
        let all = self.addresses()?;
        let until = Instant::now() + patience;
        loop {
            let mut why = "it listens nowhere".to_owned();
            for at in &all {
                match one(at) {
                    Ok(h) => return Ok(h),
                    Err(e) => why = format!("{at}: {e}"),
                }
            }
            if Instant::now() > until {
                return trouble(format!("no SSH server answers here: {why}"));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// The systemd unit of a server that runs now. One that systemd starts for each connection has none, and reads its
    /// settings each time.
    fn unit(&self) -> Result<Option<&'static str>, Trouble> {
        let Some(systemctl) = tool("systemctl")? else {
            return trouble("this needs systemd");
        };
        for unit in ["ssh.service", "sshd.service"] {
            let o = ask(&systemctl, &["show", "-p", "ActiveState", "--value", unit])?;
            if o.stdout.trim_ascii() == b"active" {
                return Ok(Some(unit));
            }
        }
        Ok(None)
    }

    fn systemctl(what: &str, unit: &str) -> Result<(), Trouble> {
        let Some(systemctl) = tool("systemctl")? else {
            return trouble("this needs systemd");
        };
        let o = ask(&systemctl, &[what, unit])?;
        if o.status.success() {
            return Ok(());
        }
        let why = String::from_utf8_lossy(&o.stderr).trim().to_owned();
        trouble(format!("systemctl {what} {unit}: {why}"))
    }

    /// Has the server read its settings again. Open sessions go on.
    fn reload(&self, unit: Option<&str>) -> Result<(), Trouble> {
        match &self.manager {
            Manager::Systemd => unit.map_or(Ok(()), |u| Self::systemctl("reload", u)),
            Manager::Process(file) => {
                let pid = fs::read_to_string(file)?.trim().parse().ok();
                let pid = pid.and_then(Pid::from_raw);
                let pid = pid.ok_or_else(|| Trouble("the SSH server doesn't run".into()))?;
                Ok(kill_process(pid, Signal::HUP).map_err(io::Error::from)?)
            }
        }
    }

    fn start(&self, unit: Option<&str>) -> Result<(), Trouble> {
        match &self.manager {
            Manager::Systemd => unit.map_or(Ok(()), |u| Self::systemctl("start", u)),
            Manager::Process(_) => self.sshd(&[]).map(|_| ()),
        }
    }

    /// Accounts whose settings may not change: every one here that can log in, and one that stands for all others.
    fn others(&self, ours: &BTreeSet<String>) -> io::Result<Vec<String>> {
        let text = fs::read_to_string("/etc/passwd")?;
        let mut all: Vec<String> = text
            .lines()
            .filter_map(|l| {
                let name = l.split(':').next()?;
                let shell = l.rsplit(':').next()?;
                let closed = shell.ends_with("/nologin") || shell.ends_with("/false");
                // A name with these in it can't be asked about, and no account of ours has them.
                let odd = name.is_empty() || name.contains([',', '=']);
                (!closed && !odd && !ours.contains(name)).then(|| name.to_owned())
            })
            .collect();
        all.extend(["root".to_owned(), ANYONE_ELSE.to_owned()]);
        Ok(all)
    }

    fn put(&self, text: Option<&str>) -> io::Result<()> {
        match text {
            Some(t) => crate::records::replace(&self.file, t.as_bytes()),
            None => match fs::remove_file(&self.file) {
                Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }

    /// Whether a visit is open for any account.
    fn no_visit(&self) -> Result<(), Trouble> {
        let all = match fs::read_dir(&self.keys) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            d => d?,
        };
        for e in all {
            let name = e?.file_name();
            let name = name.to_string_lossy();
            if is_account(&name) {
                return trouble(format!("{name} has a visit now. Try again when it is over"));
            }
        }
        Ok(())
    }

    /// Changes the one file, and makes sure that nobody else's settings change and that the server still answers.
    /// Otherwise everything is as before.
    fn change(
        &self,
        accounts: Option<&BTreeSet<String>>,
        hello: &Hello,
        done: impl Fn(&Hello) -> Result<(), Trouble>,
    ) -> Result<(), Trouble> {
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let none = BTreeSet::new();
        let new = accounts.map(|a| self.text(a));
        let old = self.old()?;
        self.sshd(&["-t"])?;
        let mut ours = old.as_deref().map(named).unwrap_or_default();
        ours.extend(accounts.unwrap_or(&none).iter().cloned());
        let mut before = BTreeMap::new();
        for a in self.others(&ours)? {
            let text = self.effective(&a, local)?;
            before.insert(a, text);
        }
        let unit = match self.manager {
            Manager::Systemd => self.unit()?,
            Manager::Process(_) => None,
        };

        let tried = self
            .put(new.as_deref())
            .map_err(Trouble::from)
            .and_then(|()| {
                self.sshd(&["-t"])?;
                for (a, was) in &before {
                    let now = self.effective(a, local)?;
                    if now != *was {
                        let line = first_difference(was, &now);
                        return trouble(format!("it would change something for {a}: {line}"));
                    }
                }
                for a in accounts.unwrap_or(&none) {
                    self.check(a, &[hello.from])?;
                }
                Ok(())
            });
        if let Err(e) = tried {
            self.back(old.as_deref())?;
            return trouble(format!("{e}\nNothing was changed"));
        }
        // From here on the running server is told.
        let tried = self
            .reload(unit)
            .and_then(|()| self.hello(ANSWER))
            .and_then(|h| done(&h))
            // Once more, since a server that is told to read its settings answers the old way for a moment.
            .and_then(|()| self.hello(ANSWER));
        let Err(e) = tried else {
            return Ok(());
        };
        self.back(old.as_deref())?;
        let _ = self.reload(unit);
        if self.hello(ANSWER).is_err() {
            let _ = self.start(unit);
            if let Err(none) = self.hello(ANSWER) {
                return trouble(format!(
                    "{e}\nThe old settings are back, but the SSH server doesn't answer: {none}\nKEEP THIS SESSION OPEN \
                     until it does. Its state: systemctl status ssh sshd"
                ));
            }
        }
        trouble(format!(
            "{e}\nThe old settings are back, and the SSH server answers"
        ))
    }

    fn back(&self, old: Option<&str>) -> Result<(), Trouble> {
        self.put(old).map_err(|e| {
            Trouble(format!(
                "the old settings can't be put back: {e}. Do it by hand: sudo rm {}",
                self.file.display()
            ))
        })
    }

    /// Sets the server up for visits to these accounts, and tries the lock with a key made for this. One that it was set
    /// up for before stays in the file, and so stays shut: an AI may have left a key of its own there. Only
    /// [`Server::release`] lets it go.
    ///
    /// # Errors
    ///
    /// Why not. Everything is as before then, unless it says otherwise.
    pub fn setup(&self, accounts: &BTreeSet<String>) -> Result<(), Trouble> {
        if let Some(bad) = accounts.iter().find(|a| !is_account(a)) {
            return trouble(format!("{bad:?} can't be an account for visits"));
        }
        self.no_visit()?;
        if !self.folder().is_dir() {
            return trouble(format!(
                "there is no folder {}. Make it, and put this line at the top of {}:\n  Include {}/*.conf",
                self.folder().display(),
                self.settings.display(),
                self.folder().display()
            ));
        }
        let hello = self.hello(FIRST_ANSWER)?;
        check_version(&hello.line)?;
        let key = TryKey::new(&self.keys)?;
        let mut all = self.accounts()?;
        all.extend(accounts.iter().cloned());
        self.change(Some(&all), &hello, |h| {
            accounts.iter().try_for_each(|a| self.try_lock(a, h, &key))
        })
    }

    /// Takes these accounts out of the file, or all of it away if none is left. They are then like any other, so what
    /// is in [`Server::own_keys`] gets in.
    ///
    /// # Errors
    ///
    /// Why not. Everything is as before then, unless it says otherwise.
    pub fn release(&self, accounts: &BTreeSet<String>) -> Result<(), Trouble> {
        self.no_visit()?;
        let hello = self.hello(FIRST_ANSWER)?;
        let mut left = self.accounts()?;
        left.retain(|a| !accounts.contains(a));
        self.change((!left.is_empty()).then_some(&left), &hello, |_| Ok(()))
    }

    /// The files of keys that count for an account once it is like any other, and what is in them. An account that is
    /// gone has none.
    ///
    /// # Errors
    ///
    /// The server's settings or the accounts can't be read.
    pub fn own_keys(&self, account: &str) -> Result<Vec<(PathBuf, io::Result<String>)>, Trouble> {
        let passwd = fs::read_to_string("/etc/passwd")?;
        let Some(user) = passwd.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 7 && f[0] == account).then_some(f)
        }) else {
            return Ok(Vec::new());
        };
        let (uid, home) = (user[2], Path::new(user[5]));
        let lists = values(&self.effective_without_ours(account)?, "authorizedkeysfile");
        let names = lists.iter().flat_map(|l| l.split_whitespace());
        Ok(names
            .filter(|n| *n != "none")
            .map(|n| {
                let mut path = String::new();
                let mut rest = n.chars();
                while let Some(c) = rest.next() {
                    match (c, if c == '%' { rest.next() } else { None }) {
                        ('%', Some('h')) => path += user[5],
                        ('%', Some('u')) => path += account,
                        ('%', Some('U')) => path += uid,
                        ('%', _) => path.push('%'),
                        _ => path.push(c),
                    }
                }
                let path = home.join(path);
                let text = read_keys(&path);
                (path, text)
            })
            .filter(|(_, text)| !matches!(text, Err(e) if e.kind() == ErrorKind::NotFound))
            .collect())
    }

    /// Writes the one line that lets a key in, so that it is never half there.
    pub(crate) fn open(&self, account: &str, line: &str) -> io::Result<()> {
        // It is in memory, so it is gone after the machine restarted.
        keys_folder(&self.keys)?;
        let new = self.keys.join(".new");
        fs::write(&new, format!("{line}\n"))?;
        fs::set_permissions(&new, Permissions::from_mode(0o644))?;
        fs::rename(new, self.keys.join(account))
    }

    pub(crate) fn close(&self, account: &str) -> io::Result<()> {
        match fs::remove_file(self.keys.join(account)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether the lock is being tried now, so that programs under the accounts are nobody's stray. A trial that was
    /// broken off counts for some minutes only.
    pub(crate) fn is_tried(&self) -> bool {
        fs::metadata(self.keys.with_file_name(TRY))
            .and_then(|m| m.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|e| e < TRY_AT_MOST))
    }

    /// The server's settings that are the same for everyone, each with its value.
    fn general(&self, name: &str) -> Result<Vec<String>, Trouble> {
        let text = self.effective(ANYONE_ELSE, Ipv4Addr::LOCALHOST.into())?;
        Ok(values(&text, name))
    }

    /// The server's public host keys, each as its kind and the key, so that an AI needn't trust whoever answers.
    ///
    /// # Errors
    ///
    /// None can be read.
    pub fn host_keys(&self) -> Result<Vec<String>, Trouble> {
        let one = |private: &String| {
            let text = fs::read_to_string(format!("{private}.pub")).ok()?;
            host_key(&text)
        };
        let all: Vec<String> = self.general("hostkey")?.iter().filter_map(one).collect();
        if all.is_empty() {
            return trouble("the public host keys of the SSH server can't be read");
        }
        Ok(all)
    }

    /// The first port that the server listens on.
    ///
    /// # Errors
    ///
    /// There is none.
    pub fn port(&self) -> Result<u16, Trouble> {
        let all = self.general("port")?;
        all.iter()
            .find_map(|p| p.parse().ok())
            .ok_or_else(|| Trouble("the SSH server has no port".into()))
    }

    /// Refused without a line, let in with one, and refused again.
    fn try_lock(&self, account: &str, hello: &Hello, key: &TryKey) -> Result<(), Trouble> {
        let refused = |when: &str| match key.login(account, hello.at)? {
            Err(why) if why.contains("Permission denied") => Ok(()),
            Err(why) => trouble(format!("the lock can't be tried for {account}: {why}")),
            Ok(()) => trouble(format!("{account} could be logged in to {when} a visit")),
        };
        refused("without")?;
        let end = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            + Duration::from_secs(60);
        let line = format!(
            "restrict,pty,from=\"{}\",expiry-time=\"{}\" {}",
            hello.from,
            utc(end),
            key.public
        );
        let within = self
            .open(account, &line)
            .map_err(Trouble::from)
            .and_then(|()| key.login(account, hello.at));
        self.close(account)?;
        if let Err(why) = within? {
            let doors = closed_doors(&self.effective(account, hello.from)?, account, &[]);
            let hint = if doors.is_empty() {
                String::new()
            } else {
                format!("\nThese settings may keep it out: {}", doors.join("; "))
            };
            return trouble(format!(
                "{account} can't be logged in to, also with a key that should fit: {why}{hint}\nThe server's own log \
                 says more: journalctl -t sshd"
            ));
        }
        refused("after")
    }

    /// What the owner should know of the server and one account that isn't about the settings of a visit.
    ///
    /// # Errors
    ///
    /// The settings can't be read.
    pub fn doors(&self, account: &str, groups: &[String]) -> Result<Vec<String>, Trouble> {
        let now = self.effective(account, Ipv4Addr::LOCALHOST.into())?;
        Ok(closed_doors(&now, account, groups))
    }

    /// Whether the server that answers now is new enough.
    ///
    /// # Errors
    ///
    /// It isn't, or none answers.
    pub fn check_running(&self) -> Result<(), Trouble> {
        check_version(&self.hello(ANSWER)?.line)
    }

    /// Whether a settings file was changed after the running server last read them. `None` if that doesn't show.
    ///
    /// # Errors
    ///
    /// The files can't be looked at.
    pub fn stale(&self) -> Result<Option<bool>, Trouble> {
        let (Manager::Systemd, Some(unit), Some(systemctl)) =
            (&self.manager, self.unit()?, tool("systemctl")?)
        else {
            return Ok(None);
        };
        let args = [
            "show",
            "-p",
            "StateChangeTimestamp",
            "--value",
            "--timestamp=unix",
            unit,
        ];
        let o = ask(&systemctl, &args)?;
        let read = String::from_utf8_lossy(&o.stdout);
        let Some(read) = read
            .trim()
            .strip_prefix('@')
            .and_then(|s| s.parse::<u64>().ok())
        else {
            return Ok(None);
        };
        let mut files = vec![self.settings.clone()];
        if let Ok(d) = fs::read_dir(self.folder()) {
            for e in d {
                files.push(e?.path());
            }
        }
        for f in files {
            let changed = fs::metadata(&f)?.modified()?;
            if changed
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                > read
            {
                return Ok(Some(true));
            }
        }
        Ok(Some(false))
    }
}

/// The names of programs that run now and may be another SSH server.
///
/// # Errors
///
/// The machine's processes can't be listed.
pub fn other_servers() -> io::Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    for e in fs::read_dir("/proc")? {
        // One that ended in between has no name any more.
        let Ok(name) = fs::read_to_string(e?.path().join("comm")) else {
            continue;
        };
        if OTHER_SERVERS.contains(&name.trim()) {
            found.insert(name.trim().to_owned());
        }
    }
    Ok(found)
}

/// Makes the folder for the key lines, if it isn't there. The server reads them with the account's rights.
fn keys_folder(keys: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o755).create(keys)?;
    fs::set_permissions(keys, Permissions::from_mode(0o755))
}

/// A key pair that exists only while the lock is tried.
struct TryKey {
    dir: PathBuf,
    ssh: PathBuf,
    public: String,
}

impl TryKey {
    fn new(keys: &Path) -> Result<Self, Trouble> {
        let (Some(ssh), Some(keygen)) = (tool("ssh")?, tool("ssh-keygen")?) else {
            return trouble(
                "ssh and ssh-keygen are needed here to try the lock. Install openssh-client (openssh-clients on RHEL)",
            );
        };
        keys_folder(keys)?;
        let dir = keys.with_file_name(TRY);
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        DirBuilder::new().mode(0o700).create(&dir)?;
        let mut key = Self {
            dir,
            ssh,
            public: String::new(),
        };
        let file = key.file();
        let args = ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", &file];
        let o = ask(&keygen, &args)?;
        if !o.status.success() {
            return trouble("ssh-keygen made no key");
        }
        key.public = fs::read_to_string(format!("{file}.pub"))?.trim().to_owned();
        Ok(key)
    }

    fn file(&self) -> String {
        self.dir.join("key").to_string_lossy().into_owned()
    }

    /// Logs in once. The inner error is what `ssh` said.
    fn login(&self, account: &str, at: SocketAddr) -> Result<Result<(), String>, Trouble> {
        let (file, port, ip) = (self.file(), at.port().to_string(), at.ip().to_string());
        let mut args = vec!["-F", "none", "-i", &file, "-p", &port, "-l", account, "-T"];
        for o in [
            "BatchMode=yes",
            "ConnectTimeout=8",
            "GlobalKnownHostsFile=/dev/null",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "LogLevel=ERROR",
            "PreferredAuthentications=publickey",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
        ] {
            args.extend(["-o", o]);
        }
        args.extend([&ip, "true"]);
        let o = ask(&self.ssh, &args)?;
        if o.status.success() {
            return Ok(Ok(()));
        }
        let said = String::from_utf8_lossy(&o.stderr).trim().to_owned();
        Ok(Err(if said.is_empty() {
            "its shell doesn't run commands".to_owned()
        } else {
            said
        }))
    }
}

impl Drop for TryKey {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_a_new_enough_openssh_will_do() {
        for good in [
            "SSH-2.0-OpenSSH_9.1",
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20",
            "SSH-2.0-OpenSSH_10.0p2",
        ] {
            check_version(good).unwrap();
        }
        for bad in [
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
            "SSH-2.0-OpenSSH_8.7",
            "SSH-2.0-OpenSSH_9.0p1",
            "SSH-2.0-OpenSSH_9",
            "SSH-2.0-OpenSSH_for_Windows_9.5",
            "SSH-2.0-dropbear_2024.86",
            "",
        ] {
            let e = check_version(bad).unwrap_err().to_string();
            assert!(e.contains("9.1") && e.contains("Ubuntu 22.04") && e.contains("Rocky"));
            assert!(
                e.contains(
                    bad.strip_prefix("SSH-2.0-")
                        .unwrap_or("")
                        .split(' ')
                        .next()
                        .unwrap()
                )
            );
        }
    }

    #[test]
    fn host_keys_are_passed_on_without_anything_else() {
        assert_eq!(
            host_key("ssh-ed25519 AAAAC3Nz+/= root@web\n").as_deref(),
            Some("ssh-ed25519 AAAAC3Nz+/=")
        );
        assert!(host_key("ecdsa-sha2-nistp256 AAAA").is_some());
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-dss AAAA",
            "@cert-authority * ssh-rsa AAAA",
            "ssh-rsa AA\"A",
        ] {
            assert_eq!(host_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn settings_that_keep_an_account_out_are_named() {
        let look = |text: &str| closed_doors(text, "visitor", &["visitor".into(), "guests".into()]);
        assert!(look("port 22\nallowusers visitor\nallowgroups guests\n").is_empty());
        assert_eq!(
            look("allowusers sam\nallowusers max\n"),
            ["allowusers sam max"]
        );
        assert_eq!(look("allowgroups ssh-users\n"), ["allowgroups ssh-users"]);
        assert_eq!(look("denyusers visitor\n"), ["denyusers visitor"]);
        assert_eq!(look("denyusers *\n"), ["denyusers *"]);
        assert!(look("denyusers sam\ndenygroups other\n").is_empty());
    }
}
