//! Which words of a command line are secrets because of the program they are for.

use super::QUOTES;

/// Programs whose `-p` is no password, such as a port or "make parents".
const PLAIN_P: &[&str] = &[
    "mkdir", "cp", "install", "ps", "tar", "cargo", "patch", "git", "read", "node", "lsof", "nc",
    "nmap",
];

/// Programs that start the program named behind them.
const WRAPPERS: &[&str] = &[
    "sudo", "doas", "env", "exec", "nohup", "time", "timeout", "nice", "busybox", "xargs", "stdbuf",
];

/// The short flags of `ssh` that have a value.
const SSH_VALUES: &[u8] = b"BbcDEeFIiJLlmOopQRSWw";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// One with nothing special about it. `-p` counts as a password.
    Other,
    PlainP,
    Wrapper,
    /// `echo` or `printf`.
    Echo,
    Ssh,
    /// `docker` or `podman`: `-p` is a port, but a password after `login`.
    Docker,
    DockerExec,
    Redis,
    Ldap,
    Samba,
    Htpasswd,
}

/// The program that the words of a command line are for, and what is known from the words so far.
#[derive(Debug, Clone, Copy)]
pub(super) struct Tool {
    kind: Kind,
    /// The next word is the value of a flag.
    skip: bool,
    /// How many words came that are neither a flag nor its value.
    place: usize,
    /// Everything from here on is a secret.
    rest: bool,
    /// `ldappasswd`, which has more flags with passwords.
    changes: bool,
    /// `htpasswd -b`: the password is on the command line.
    batch: bool,
    /// `htpasswd -n`: there is no file name before the user.
    no_file: bool,
}

/// What the program makes of a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Took {
    /// It is a secret from this byte on.
    From(usize),
    /// It is `user%password` from this byte on.
    Percent(usize),
    /// The next one is a secret.
    Next,
    /// The next one is `user%password`.
    NextPercent,
}

/// The file name of a program, without quotes around it.
fn program(word: &str) -> &str {
    let w = word.trim_matches(QUOTES);
    w.rsplit('/').next().unwrap_or(w)
}

/// Whether a group of short flags such as `-nb` has this one.
fn has(flags: &str, one: char) -> bool {
    flags.starts_with('-') && !flags.starts_with("--") && flags.contains(one)
}

impl Tool {
    pub(super) fn of(word: &str) -> Self {
        let name = program(word);
        let kind = match name {
            "ssh" => Kind::Ssh,
            "docker" | "podman" => Kind::Docker,
            "echo" | "printf" => Kind::Echo,
            _ if PLAIN_P.contains(&name) => Kind::PlainP,
            _ if WRAPPERS.contains(&name) => Kind::Wrapper,
            _ => special(name).unwrap_or(Kind::Other),
        };
        Self {
            kind,
            skip: false,
            place: 0,
            rest: false,
            changes: name == "ldappasswd",
            batch: false,
            no_file: false,
        }
    }

    pub(super) fn plain_p(&self) -> bool {
        !matches!(self.kind, Kind::Other | Kind::Wrapper | Kind::Echo)
    }

    /// Whether it only writes its arguments.
    pub(super) fn echoes(&self) -> bool {
        self.kind == Kind::Echo
    }

    /// The next word was the value of a flag that means the same for every program.
    pub(super) fn passed(&mut self) {
        self.skip = false;
    }

    /// Looks at the next word, without the quotes before it.
    pub(super) fn word(&mut self, bare: &str) -> Option<Took> {
        if self.rest {
            return Some(Took::From(0));
        }
        if std::mem::take(&mut self.skip) {
            return None;
        }
        let w = bare.trim_end_matches(QUOTES);
        if w.len() > 1 && w.starts_with('-') {
            return self.flag(w);
        }
        self.place += 1;
        // `docker run x redis-cli -a y`, and whatever else starts one.
        if special(program(w)).is_some_and(|k| k != self.kind) {
            *self = Self::of(w);
            return None;
        }
        match self.kind {
            Kind::Wrapper if !w.contains('=') && !w.starts_with(|c: char| c.is_ascii_digit()) => {
                *self = Self::of(w);
            }
            // The first is the machine or the container.
            Kind::Ssh | Kind::DockerExec if self.place == 2 => *self = Self::of(w),
            Kind::Docker if w == "login" => self.kind = Kind::Other,
            Kind::Docker if w == "exec" => {
                self.kind = Kind::DockerExec;
                self.place = 0;
            }
            Kind::Redis => {
                let l = w.to_ascii_lowercase();
                // `AUTH` can have a user first.
                self.rest = matches!(l.as_str(), "auth" | "requirepass" | "masterauth");
            }
            Kind::Samba if self.place == 2 => return Some(Took::From(0)),
            Kind::Htpasswd if self.batch && self.place == if self.no_file { 2 } else { 3 } => {
                return Some(Took::From(0));
            }
            _ => {}
        }
        None
    }

    fn flag(&mut self, w: &str) -> Option<Took> {
        let joined = |yes| if w.len() > 2 { yes } else { Took::Next };
        match self.kind {
            Kind::Wrapper => self.skip = matches!(w, "-u" | "-g" | "-U" | "-C" | "-h" | "-p"),
            Kind::Ssh => self.skip = w.len() == 2 && SSH_VALUES.contains(&w.as_bytes()[1]),
            Kind::DockerExec => {
                self.skip = matches!(
                    w,
                    "-e" | "-u" | "-w" | "--env" | "--env-file" | "--user" | "--workdir"
                );
            }
            Kind::Redis if w == "-a" => return Some(Took::Next),
            Kind::Ldap if w.starts_with("-w") => return Some(joined(Took::From(2))),
            Kind::Ldap if self.changes && (w.starts_with("-s") || w.starts_with("-a")) => {
                return Some(joined(Took::From(2)));
            }
            Kind::Samba => {
                if matches!(w, "-U" | "--user") {
                    return Some(Took::NextPercent);
                }
                if let Some(v) = w.strip_prefix("--user=") {
                    return Some(Took::Percent(w.len() - v.len()));
                }
                if w.starts_with("-U") {
                    return Some(Took::Percent(2));
                }
                self.skip = w.len() == 2
                    && w.contains(|c| {
                        matches!(
                            c,
                            'A' | 'b'
                                | 'c'
                                | 'D'
                                | 'd'
                                | 'I'
                                | 'm'
                                | 'n'
                                | 'O'
                                | 'p'
                                | 's'
                                | 'T'
                                | 't'
                                | 'W'
                        )
                    });
            }
            Kind::Htpasswd => {
                self.batch |= has(w, 'b');
                self.no_file |= has(w, 'n');
                self.skip = !w.starts_with("--") && w.ends_with(['C', 'r']);
            }
            _ => {}
        }
        None
    }
}

/// Programs with secrets in places of their own, wherever their name comes up.
fn special(name: &str) -> Option<Kind> {
    Some(match name {
        "redis-cli" | "valkey-cli" | "keydb-cli" => Kind::Redis,
        "ldapsearch" | "ldapmodify" | "ldapadd" | "ldapdelete" | "ldapmodrdn" | "ldapcompare"
        | "ldapwhoami" | "ldapexop" | "ldappasswd" => Kind::Ldap,
        "smbclient" | "smbget" | "smbcacls" | "smbcquotas" | "rpcclient" => Kind::Samba,
        "htpasswd" => Kind::Htpasswd,
        _ => return None,
    })
}
