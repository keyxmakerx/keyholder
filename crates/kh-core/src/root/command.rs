//! Rules about programs: which are refused, which get a warning, and which raise the alarm.
//!
//! None of these lists can be complete, and nothing may rely on them alone. What limits an agent is the owner's
//! allow-list, and a person who sees the whole command.

use std::collections::BTreeSet;
use std::fmt;

/// Programs that run a command line, open a shell, or change who they run as.
const SHELLS: &[&str] = &[
    "ash",
    "bash",
    "csh",
    "dash",
    "doas",
    "expect",
    "fish",
    "gosu",
    "ksh",
    "machinectl",
    "mksh",
    "newgrp",
    "nsenter",
    "parallel",
    "pkexec",
    "rbash",
    "run0",
    "runuser",
    "screen",
    "script",
    "sg",
    "sh",
    "ssh",
    "su",
    "su-exec",
    "su-rs",
    "sudo",
    "sudo-rs",
    "tclsh",
    "tcsh",
    "tmux",
    "unshare",
    "watch",
    "zsh",
    "chroot",
    "at",
    "batch",
    "crontab",
];

/// One file that holds many tools: called by its own name, its first argument picks the tool. Builds have endings, as in
/// `busybox.static`.
const MULTI_CALL: &[&str] = &["busybox", "coreutils", "toybox"];

/// Interpreters whose program is always, or usually, an argument.
const TEXT_PROGRAMS: &[&str] = &["awk", "gawk", "mawk", "nawk", "original-awk"];

/// Interpreters, the short options that take code, and the long ones.
const INLINE: &[(&str, &str, &[&str])] = &[
    ("python", "c", &[]),
    ("pypy", "c", &[]),
    ("perl", "eE", &[]),
    ("ruby", "e", &[]),
    ("node", "ep", &["--eval", "--print"]),
    ("nodejs", "ep", &["--eval", "--print"]),
    ("bun", "ep", &["--eval", "--print"]),
    ("deno", "", &["eval"]),
    (
        "php",
        "rBRE",
        &[
            "--run",
            "--process-begin",
            "--process-code",
            "--process-end",
        ],
    ),
    ("lua", "e", &[]),
    ("luajit", "e", &[]),
    ("guile", "c", &[]),
    ("Rscript", "e", &[]),
];

/// Programs that can start any other program named in their arguments.
const LAUNCHERS: &[&str] = &[
    "aa-exec",
    "bwrap",
    "capsh",
    "cgexec",
    "choom",
    "chrt",
    "dbus-run-session",
    "ed",
    "editor",
    "emacs",
    "env",
    "ex",
    "find",
    "flock",
    "gdb",
    "git",
    "i386",
    "ionice",
    "ip",
    "less",
    "linux32",
    "linux64",
    "ltrace",
    "make",
    "man",
    "more",
    "nano",
    "nice",
    "nohup",
    "numactl",
    "nvim",
    "pager",
    "prlimit",
    "rsync",
    "run-parts",
    "runcon",
    "rview",
    "rvim",
    "sed",
    "sensible-editor",
    "sensible-pager",
    "setarch",
    "setpriv",
    "setsid",
    "socat",
    "sqlite3",
    "start-stop-daemon",
    "stdbuf",
    "strace",
    "systemctl",
    "systemd-run",
    "tar",
    "taskset",
    "time",
    "timeout",
    "uclampset",
    "uname26",
    "vi",
    "view",
    "vim",
    "vimdiff",
    "x86_64",
    "xargs",
    "zip",
];

/// Programs that unpack, install or fetch things that are not on the card.
const BRINGS_IN: &[&str] = &[
    "apk", "apt", "apt-get", "aptitude", "cargo", "cpio", "curl", "dnf", "docker", "dpkg",
    "flatpak", "gem", "git", "helm", "kubectl", "npm", "pacman", "pip", "pip3", "pipx", "podman",
    "rpm", "rsync", "scp", "sftp", "snap", "tar", "unzip", "wget", "yum", "zypper",
];

/// Programs that change accounts, groups, passwords, or who may become root.
const ALARM_PROGRAMS: &[&str] = &[
    "addgroup",
    "adduser",
    "authselect",
    "chage",
    "chfn",
    "chgpasswd",
    "chpasswd",
    "chsh",
    "delgroup",
    "deluser",
    "gpasswd",
    "groupadd",
    "groupdel",
    "groupmems",
    "groupmod",
    "newusers",
    "pam-auth-update",
    "passwd",
    "pwconv",
    "pwunconv",
    "ssh-copy-id",
    "useradd",
    "userdel",
    "usermod",
    "vigr",
    "vipw",
    "visudo",
    "visudo-rs",
    "kh-hostd",
    "kh-hostd-net",
];

/// Files and folders that decide who may log in or become root, and the helper's own.
pub(super) const ALARM_PATHS: &[&str] = &[
    "/etc/passwd",
    "/etc/passwd-",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/group",
    "/etc/group-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/subuid",
    "/etc/subgid",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/sudoers-rs",
    "/etc/sudo.conf",
    "/etc/doas.conf",
    "/etc/doas.d",
    "/etc/pam.d",
    "/etc/pam.conf",
    "/etc/security",
    "/etc/polkit-1",
    "/usr/share/polkit-1",
    "/etc/ssh",
    "/etc/nsswitch.conf",
    "/etc/ld.so.preload",
    "/etc/kh-hostd",
    "/var/lib/kh-hostd",
    "/var/log/kh-hostd",
    "/run/kh-hostd",
    "/usr/local/sbin/kh-hostd",
    "/usr/local/sbin/kh-hostd-net",
    "/etc/systemd/system/kh-hostd.service",
    "/etc/systemd/system/kh-hostd.service.d",
];

/// Why a command is refused before anyone sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandRefusal {
    /// A shell, or a program that opens one or changes who it runs as.
    Shell(String),
    /// An interpreter with its program in the arguments.
    InlineCode(String),
    /// A many-in-one program called by its own name.
    MultiCall(String),
}

impl fmt::Display for CommandRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shell(p) => write!(f, "{p} can run anything, so it is never allowed"),
            Self::InlineCode(p) => write!(f, "{p} may not be given code in its arguments"),
            Self::MultiCall(p) => write!(f, "name the tool itself, not {p}"),
        }
    }
}

impl std::error::Error for CommandRefusal {}

/// Something the approval card must say about a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Warning {
    /// It can start other programs.
    StartsPrograms,
    /// It unpacks, installs or fetches things that the card doesn't show.
    BringsThingsIn,
}

/// What set off the alarm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alarm {
    /// This program.
    Program(String),
    /// An argument under this path.
    Path(String),
}

/// The last part of a path, which is the name a many-in-one program goes by.
#[must_use]
pub fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A name without a version at its end: `python3.12` is `python`.
fn family(name: &str) -> &str {
    let t = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    if t.is_empty() { name } else { t }
}

fn is_shell(name: &str) -> bool {
    SHELLS.contains(&name) || SHELLS.contains(&family(name))
}

fn is_multi_call(name: &str) -> bool {
    MULTI_CALL.iter().any(|m| name.starts_with(m))
}

fn is_loader(name: &str) -> bool {
    name.starts_with("ld-linux") || name.starts_with("ld-musl") || name == "ld.so"
}

/// Whether it can start another program. Debian names its builds of Vim `vim.basic`, `vim.tiny` and so on.
fn is_launcher(name: &str) -> bool {
    LAUNCHERS.contains(&name) || is_loader(name) || name.starts_with("vim.")
}

fn inline_code(name: &str, args: &[String]) -> bool {
    if TEXT_PROGRAMS.contains(&name) {
        return true;
    }
    let Some((_, short, long)) = INLINE
        .iter()
        .find(|(n, _, _)| *n == name || *n == family(name))
    else {
        return false;
    };
    // Any cluster of short options that holds the letter counts, wherever it stands: refusing too much here only
    // costs the owner a named task that runs a script file.
    args.iter().any(|a| {
        let word = a.split('=').next().unwrap_or(a);
        long.contains(&word)
            || (a.starts_with('-')
                && !a.starts_with("--")
                && a.chars().skip(1).any(|c| short.contains(c)))
    })
}

/// Checks a command by the name it is called by, and says what its card must warn about. Once the real file is known,
/// [`check_real_file`] checks that too.
///
/// # Errors
///
/// Returns why it may never run.
pub fn check_command(program: &str, args: &[String]) -> Result<BTreeSet<Warning>, CommandRefusal> {
    let name = base_name(program);
    if is_multi_call(name) {
        return Err(CommandRefusal::MultiCall(name.to_owned()));
    }
    if is_shell(name) {
        return Err(CommandRefusal::Shell(name.to_owned()));
    }
    if inline_code(name, args) {
        return Err(CommandRefusal::InlineCode(name.to_owned()));
    }
    let launcher = is_launcher(name);
    if launcher {
        for (i, a) in args.iter().enumerate() {
            // `--opt=/bin/sh` names a program as much as `/bin/sh` does.
            for word in a.split(['=', ' ', ',', ';', '|', '!']) {
                let inner = base_name(word);
                if is_shell(inner) || is_multi_call(inner) {
                    return Err(CommandRefusal::Shell(inner.to_owned()));
                }
                if inline_code(inner, args.get(i + 1..).unwrap_or_default()) {
                    return Err(CommandRefusal::InlineCode(inner.to_owned()));
                }
            }
        }
    }
    let mut w = BTreeSet::new();
    if launcher {
        w.insert(Warning::StartsPrograms);
    }
    if BRINGS_IN.contains(&name) {
        w.insert(Warning::BringsThingsIn);
    }
    Ok(w)
}

/// Checks the same command by the name of the program's real file, which a link can hide: `editor` may be Vim.
///
/// A many-in-one program is fine here, because on some systems `ls` really is busybox; the name it is called by picks
/// the tool, and [`check_command`] has checked that one.
///
/// # Errors
///
/// Returns why it may never run.
pub fn check_real_file(path: &str, args: &[String]) -> Result<BTreeSet<Warning>, CommandRefusal> {
    if is_multi_call(base_name(path)) {
        return Ok(BTreeSet::new());
    }
    check_command(path, args)
}

/// A path with `//`, `.` and `..` worked out, always from the root.
#[must_use]
pub fn clean_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether a clean path is this folder or inside it.
pub(crate) fn under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// How many odd characters a path inside a longer argument may hold before it is no longer looked for. An agent can't
/// use this to hide a path: what counts is the first folder on it that the agent could change, and the folders above
/// that one were named by root.
const MAX_CUTS: usize = 16;

/// Every piece of an argument that could be a path: the whole argument, and what lies between any two characters that
/// don't belong in a plain path, such as `=` or `:`. The text is as given, with any `..` still in it, since a `..`
/// after a link leads somewhere that only the machine knows.
#[must_use]
pub fn path_pieces(arg: &str) -> Vec<&str> {
    let odd: Vec<(usize, usize)> = arg
        .char_indices()
        .filter(|(_, c)| !(c.is_alphanumeric() || "/._-@+".contains(*c)))
        .map(|(i, c)| (i, i + c.len_utf8()))
        .collect();
    let mut starts = vec![0];
    starts.extend(odd.iter().map(|(_, after)| *after));
    // `-C/etc`: a short option with its path attached.
    if arg.starts_with('-')
        && let Some(i) = arg.find('/')
    {
        starts.push(i);
    }
    let mut out = Vec::new();
    for s in starts {
        out.push(&arg[s..]);
        let ends = odd.iter().map(|(at, _)| *at).filter(|at| *at > s);
        out.extend(ends.take(MAX_CUTS).map(|e| &arg[s..e]));
    }
    out
}

/// The [`path_pieces`] of an argument, cleaned. All are read from `/`, where commands run.
#[must_use]
pub fn paths_in(arg: &str) -> Vec<String> {
    path_pieces(arg).into_iter().map(clean_path).collect()
}

/// Whether a command sets off the alarm: the built-in list, plus the owner's `extra` entries. An entry that starts
/// with `/` is a path and everything under it; any other is a program's name.
#[must_use]
pub fn alarm(program: &str, args: &[String], extra: &BTreeSet<String>) -> Option<Alarm> {
    let name = base_name(program);
    let listed = |n: &str| ALARM_PROGRAMS.contains(&n) || extra.contains(n);
    if listed(name) {
        return Some(Alarm::Program(name.to_owned()));
    }
    let launcher = is_launcher(name);
    for a in args {
        if launcher && listed(base_name(a)) {
            return Some(Alarm::Program(base_name(a).to_owned()));
        }
        // The helper's own service, whatever acts on it.
        if a.contains("kh-hostd") {
            return Some(Alarm::Program("kh-hostd".to_owned()));
        }
        for p in paths_in(a) {
            if p.split('/')
                .any(|s| s == "authorized_keys" || s == "authorized_keys2")
            {
                return Some(Alarm::Path("authorized_keys".to_owned()));
            }
            let hit = ALARM_PATHS
                .iter()
                .copied()
                .chain(
                    extra
                        .iter()
                        .map(String::as_str)
                        .filter(|e| e.starts_with('/')),
                )
                .find(|d| under(&p, d));
            if let Some(d) = hit {
                return Some(Alarm::Path(d.to_owned()));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(line: &str) -> (String, Vec<String>) {
        let mut w = line.split(' ').map(str::to_owned);
        (w.next().unwrap(), w.collect())
    }

    #[test]
    fn shells_and_inline_code_never_pass() {
        for line in [
            "/bin/sh -c id",
            "/bin/bash /tmp/x",
            "/usr/bin/su -",
            "/usr/bin/sudo id",
            "/usr/sbin/chroot /mnt",
            "/bin/busybox sh",
            "/bin/busybox.static sh -c id",
            "/usr/bin/env busybox-extras sh",
            "/usr/bin/choom -n 5 /bin/bash -c id",
            "/usr/bin/uclampset -m 5 /bin/bash -c id",
            "/usr/bin/sqlite3 x .shell bash",
            "/usr/bin/python3 -c x",
            "/usr/bin/python3.12 -Bcx",
            "/usr/bin/perl -ne x",
            "/usr/bin/node --eval=x",
            "/usr/bin/awk BEGIN{system(1)}",
            "/usr/bin/env sh -c id",
            "/usr/bin/env -i python3 -c x",
            "/usr/bin/find / -exec /bin/sh {} ;",
            "/usr/bin/tar -cf /dev/null x --checkpoint-action=exec=sh",
            "/usr/bin/timeout 5 bash",
            "/usr/bin/systemd-run bash",
            "/lib64/ld-linux-x86-64.so.2 /bin/sh",
            "/usr/bin/linux64 /bin/bash -c id",
            "/usr/bin/x86_64 /bin/sh",
            "/usr/sbin/gosu nobody id",
            "/sbin/su-exec nobody id",
        ] {
            let (p, a) = split(line);
            assert!(check_command(&p, &a).is_err(), "{line}");
        }
    }

    #[test]
    fn ordinary_commands_pass_with_their_warnings() {
        for (line, warnings) in [
            ("/usr/bin/install -m 644 /a /b", vec![]),
            ("/usr/bin/python3 /opt/tool/run.py", vec![]),
            (
                "/usr/bin/systemctl restart nginx",
                vec![Warning::StartsPrograms],
            ),
            (
                "/usr/bin/apt-get install nginx",
                vec![Warning::BringsThingsIn],
            ),
            (
                "/usr/bin/tar -xf /a -C /srv",
                vec![Warning::StartsPrograms, Warning::BringsThingsIn],
            ),
            ("/usr/bin/editor /etc/hosts", vec![Warning::StartsPrograms]),
            (
                "/usr/bin/vim.basic /etc/hosts",
                vec![Warning::StartsPrograms],
            ),
            ("/usr/bin/less /etc/hosts", vec![Warning::StartsPrograms]),
            (
                "/usr/bin/sqlite3 x .system id",
                vec![Warning::StartsPrograms],
            ),
            ("/opt/site/watch.sh", vec![]),
        ] {
            let (p, a) = split(line);
            assert_eq!(
                check_command(&p, &a),
                Ok(warnings.into_iter().collect()),
                "{line}"
            );
        }
    }

    #[test]
    fn alarm_catches_the_plain_attempts() {
        let none = BTreeSet::new();
        for line in [
            "/usr/sbin/useradd -o -u 0 eve",
            "/usr/bin/env /usr/sbin/useradd eve",
            "/usr/bin/install x /etc/sudoers.d/eve",
            "/usr/bin/install x //etc/./sudoers",
            "/usr/bin/install x /srv/../etc/shadow",
            "/usr/bin/install x etc/passwd",
            "/usr/bin/dd of=/etc/passwd",
            "/usr/bin/thing a:../etc/passwd",
            "/usr/bin/tar -C/etc/ssh -xf x",
            "/usr/bin/docker run -v=/etc/passwd:/x image",
            "/usr/bin/thing a,/home/eve/.ssh/authorized_keys,b",
            "/usr/bin/install x /home/eve/.ssh/authorized_keys",
            "/usr/bin/systemctl stop kh-hostd.service",
            "/usr/bin/rm /usr/bin/kh-hostd",
        ] {
            let (p, a) = split(line);
            assert!(alarm(&p, &a, &none).is_some(), "{line}");
        }
        for line in [
            "/usr/bin/systemctl restart nginx",
            "/usr/bin/install x /etc/passwdish",
            "/usr/bin/install x /srv/etc/passwd",
        ] {
            let (p, a) = split(line);
            assert_eq!(alarm(&p, &a, &none), None, "{line}");
        }
        let extra: BTreeSet<String> = ["iptables".into(), "/srv/db".into()].into();
        for line in ["/sbin/iptables -F", "/usr/bin/rm /srv/db/x"] {
            let (p, a) = split(line);
            assert!(alarm(&p, &a, &extra).is_some(), "{line}");
        }
    }
}
