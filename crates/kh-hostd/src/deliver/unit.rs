//! One service, as systemd shows it, and everything that decides what it does when it starts.

use super::{Ai, Systemd, changeable, check_groups, check_path, unclear};
use crate::account::{self, gid_of, name_of, uid_of};
use crate::folders::survey::Refusal;
use crate::paths::{could_change_args, could_change_inside};
use crate::program::hex;
use kh_core::root::command::base_name;
use kh_core::root::delivery::{MAX_FACTS, ServiceFile};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// The most files that are looked through below one folder that the service works in.
const MAX_INSIDE: usize = 100_000;
/// The largest program that is hashed.
const MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// How much of a script's first line the kernel reads.
const FIRST_LINE: u64 = 256;
/// Where a program without a folder is looked for.
const PROGRAM_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];
/// Programs that run something in a container, or start others that the helper can't follow.
const CONTAINERS: &[&str] = &[
    "bwrap",
    "conmon",
    "containerd",
    "crun",
    "ctr",
    "docker",
    "docker-compose",
    "dockerd",
    "incus",
    "incusd",
    "k3s",
    "kubelet",
    "lxc",
    "lxc-start",
    "lxd",
    "nerdctl",
    "podman",
    "podman-compose",
    "runc",
    "systemd-nspawn",
    "unshare",
    "youki",
];
/// Programs that start something as another user, so that `User=` says nothing.
const SWITCHERS: &[&str] = &[
    "capsh",
    "chpst",
    "doas",
    "gosu",
    "pkexec",
    "runuser",
    "setpriv",
    "setuidgid",
    "su",
    "su-exec",
    "sudo",
];

/// What a unit starts, in the order systemd does.
const EXEC: &[&str] = &[
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
];
/// Properties that hold paths which decide what the service is or reads.
const PATHS: &[&str] = &[
    "BindPaths",
    "BindReadOnlyPaths",
    "EnvironmentFiles",
    "ExecPaths",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "WorkingDirectory",
];
/// Properties that give the service a root of its own, where its paths aren't the machine's.
const OWN_ROOT: &[&str] = &[
    "ExtensionDirectories",
    "ExtensionImages",
    "MountImages",
    "RootDirectory",
    "RootImage",
];
const OTHERS: &[&str] = &[
    "ControlGroup",
    "Delegate",
    "DropInPaths",
    "DynamicUser",
    "Environment",
    "FragmentPath",
    "Group",
    "Id",
    "LoadState",
    "NeedDaemonReload",
    "SourcePath",
    "SupplementaryGroups",
    "TriggeredBy",
    "User",
];

/// Where systemd reads units and their drop-ins.
#[must_use]
pub fn places() -> Vec<PathBuf> {
    [
        "/etc/systemd/system.control",
        "/run/systemd/system.control",
        "/run/systemd/transient",
        "/run/systemd/generator.early",
        "/etc/systemd/system",
        "/etc/systemd/system.attached",
        "/run/systemd/system",
        "/run/systemd/system.attached",
        "/run/systemd/generator",
        "/usr/local/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/run/systemd/generator.late",
    ]
    .map(PathBuf::from)
    .to_vec()
}

/// Reads what `systemctl show` printed. A line that isn't `name=value` belongs to the one before.
pub(super) fn parse(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut all: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut last: Option<String> = None;
    for l in text.lines() {
        let named = l
            .split_once('=')
            .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric()));
        if let Some((name, value)) = named {
            all.entry(name.to_owned())
                .or_default()
                .push(value.to_owned());
            last = Some(name.to_owned());
        } else if let Some(v) = last.as_ref().and_then(|n| all.get_mut(n)?.last_mut()) {
            v.push('\n');
            v.push_str(l);
        }
    }
    all
}

/// Where a unit is on systemd's bus: every byte but a letter or a digit is written as `_` and two hex digits, and so is a
/// digit in front.
pub(super) fn object(unit: &str) -> String {
    let mut path = "/org/freedesktop/systemd1/unit/".to_owned();
    for (i, b) in unit.bytes().enumerate() {
        if b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()) {
            path.push(char::from(b));
        } else {
            path.push_str(&format!("_{b:02x}"));
        }
    }
    path
}

/// Reads a property that is a list of pairs, as `busctl --json=short` prints it.
pub(super) fn pairs(text: &str) -> Option<Vec<(String, String)>> {
    #[derive(Deserialize)]
    struct Property {
        r#type: String,
        data: Vec<(String, String)>,
    }
    let p: Property = serde_json::from_str(text).ok()?;
    (p.r#type == "a(ss)").then_some(p.data)
}

/// The program and the whole command in one line of `Exec…=`.
fn command(line: &str) -> Option<(&str, &str)> {
    let (path, rest) = line.strip_prefix("{ path=")?.split_once(" ; argv[]=")?;
    Some((path, &rest[..rest.rfind(" ; ignore_errors=")?]))
}

/// The names under which systemd looks for a unit and its drop-ins.
fn names(service: &str) -> Vec<String> {
    let stem = service.strip_suffix(".service").unwrap_or(service);
    let mut all = vec![
        service.to_owned(),
        format!("{service}.d/x.conf"),
        "service.d/x.conf".to_owned(),
    ];
    let mut prefixed = |stem: &str| {
        all.extend(
            stem.match_indices('-')
                .map(|(i, _)| format!("{}.service.d/x.conf", &stem[..=i])),
        );
    };
    prefixed(stem);
    if let Some((family, _)) = stem.split_once('@') {
        all.push(format!("{family}@.service"));
        all.push(format!("{family}@.service.d/x.conf"));
    }
    all
}

/// Who a service runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RunsAs {
    pub(super) user: String,
    pub(super) uid: u32,
    pub(super) gids: Vec<u32>,
}

/// What the running service shows.
#[derive(Debug, Default)]
pub(super) struct Live {
    pub(super) ports: BTreeSet<u16>,
}

/// A loaded unit.
#[derive(Debug)]
pub(super) struct Unit {
    name: String,
    has: BTreeMap<String, Vec<String>>,
    /// The credentials it gets from elsewhere, as name and source.
    credentials: Vec<(String, String)>,
}

impl Unit {
    /// Asks systemd for a service. One that it hasn't read, or that was changed since it did, is refused.
    pub(super) fn show(s: &Systemd, service: &str, version: u32) -> Result<Self, Refusal> {
        let wanted: Vec<&str> = [EXEC, PATHS, OWN_ROOT, OTHERS].concat();
        let mut unit = Self {
            name: service.to_owned(),
            has: s.show(service, &wanted)?,
            credentials: Vec::new(),
        };
        match unit.one("LoadState") {
            "loaded" => {}
            "not-found" => {
                return Err(Refusal::new(
                    "no_such_service",
                    format!("there is no service {service} on this machine"),
                ));
            }
            "masked" => {
                return Err(Refusal::new(
                    "no_such_service",
                    format!("{service} is masked"),
                ));
            }
            _ => return Err(unclear(format!("systemd couldn't read {service}"))),
        }
        // Another name for a unit has rules of its own, for the same service.
        if unit.one("Id") != service {
            return Err(Refusal::new(
                "service_has_another_name",
                format!(
                    "{service} is another name of {}: use that one in the rule",
                    unit.one("Id")
                ),
            ));
        }
        if unit.one("NeedDaemonReload") != "no" {
            return Err(Refusal::new(
                "service_changed",
                format!("{service} was changed since systemd read it: systemctl daemon-reload"),
            ));
        }
        unit.credentials = s.credentials(service, version)?;
        Ok(unit)
    }

    fn all(&self, name: &str) -> &[String] {
        self.has.get(name).map_or(&[], Vec::as_slice)
    }

    fn one(&self, name: &str) -> &str {
        self.all(name).first().map_or("", String::as_str)
    }

    /// The service's cgroup, or nothing if it doesn't run.
    pub(super) fn group(&self) -> &str {
        self.one("ControlGroup")
    }

    /// Who the service runs as. An AI's account, and a group that one is in, are refused.
    pub(super) fn runs_as(&self, ais: &[Ai]) -> Result<RunsAs, Refusal> {
        let service = &self.name;
        if self.one("DynamicUser") == "yes" {
            return Err(Refusal::new(
                "service_has_no_fixed_user",
                format!(
                    "{service} has DynamicUser=, so its user changes, and could be one of an AI's. Give it a user of \
                     its own"
                ),
            ));
        }
        let user = match self.one("User") {
            "" => "root",
            u => u,
        };
        let gone = |what: &str| {
            Refusal::new(
                "service_has_no_fixed_user",
                format!("{service} runs with {what}, which isn't on this machine"),
            )
        };
        let uid = uid_of(user).map_err(unclear)?.ok_or_else(|| gone(user))?;
        if let Some(ai) = ais.iter().find(|ai| ai.uids.has(uid)) {
            return Err(own_service(service, ai));
        }
        let mut gids = account::gids(user).map_err(unclear)?;
        let more = self
            .all("Group")
            .iter()
            .chain(self.all("SupplementaryGroups"));
        for g in more.flat_map(|l| l.split_whitespace()) {
            gids.push(gid_of(g).map_err(unclear)?.ok_or_else(|| gone(g))?);
        }
        gids.sort_unstable();
        gids.dedup();
        check_groups(ais, &gids, &format!("{service} runs with"))?;
        Ok(RunsAs {
            user: name_of(uid).map_err(unclear)?,
            uid,
            gids,
        })
    }

    /// Looks at the processes that the service has now, if it runs.
    pub(super) fn running(&self, cgroups: &Path, ais: &[Ai]) -> Result<Live, Refusal> {
        if let Some(p) = OWN_ROOT.iter().find(|p| !self.one(p).is_empty()) {
            return Err(self.contained(&format!("{p}=")));
        }
        if self.one("Delegate") == "yes" {
            return Err(self.contained("Delegate="));
        }
        let group = self.one("ControlGroup");
        if group.starts_with("/user.slice") {
            return Err(self.contained("a person's own service manager"));
        }
        let mut live = Live::default();
        if group.is_empty() || group == "/" {
            return Ok(live);
        }
        let mut sockets = HashSet::new();
        let mut listening = BTreeMap::new();
        let mut todo = vec![cgroups.join(group.trim_start_matches('/'))];
        while let Some(dir) = todo.pop() {
            let no = |e: io::Error| unclear(format!("{}: {e}", dir.display()));
            let pids = match fs::read_to_string(dir.join("cgroup.procs")) {
                // It ended meanwhile.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                t => t.map_err(no)?,
            };
            for pid in pids.lines() {
                let proc = Path::new("/proc").join(pid);
                let Ok(status) = fs::read_to_string(proc.join("status")) else {
                    continue;
                };
                self.check_process(&status, ais)?;
                sockets.extend(sockets_of(&proc));
                for f in ["net/tcp", "net/tcp6"] {
                    listening.extend(listeners(
                        &fs::read_to_string(proc.join(f)).unwrap_or_default(),
                    ));
                }
            }
            for e in fs::read_dir(&dir).map_err(no)? {
                let e = e.map_err(no)?;
                if e.file_type().map_err(no)?.is_dir() {
                    todo.push(e.path());
                }
            }
        }
        live.ports = listening
            .into_iter()
            .filter_map(|(inode, port)| sockets.contains(&inode).then_some(port))
            .collect();
        Ok(live)
    }

    fn check_process(&self, status: &str, ais: &[Ai]) -> Result<(), Refusal> {
        let line = |name: &str| {
            let l = status.lines().find_map(|l| l.strip_prefix(name));
            l.unwrap_or_default()
                .split_whitespace()
                .filter_map(|n| n.parse::<u32>().ok())
                .collect::<Vec<_>>()
        };
        let uids = line("Uid:");
        if let Some(ai) = ais.iter().find(|ai| uids.iter().any(|u| ai.uids.has(*u))) {
            return Err(own_service(&self.name, ai));
        }
        if line("NSpid:").len() > 1 {
            return Err(self.contained("processes in a space of their own"));
        }
        Ok(())
    }

    fn contained(&self, by: &str) -> Refusal {
        Refusal::new(
            "service_in_a_container",
            format!(
                "{} has {by}, so the helper can't see from outside who would read the value",
                self.name
            ),
        )
    }

    /// Checks everything that decides what the service does at its start, and describes the unit's files and its programs.
    pub(super) fn check_files(
        &self,
        places: &[PathBuf],
        ais: &[Ai],
    ) -> Result<(Vec<ServiceFile>, Vec<ServiceFile>), Refusal> {
        let what = format!("which decides what {} does", self.name);
        for name in names(&self.name) {
            for place in places {
                let p = place.join(&name);
                check_path(
                    ais,
                    p.to_str().ok_or_else(|| unclear("a unit's path"))?,
                    &what,
                )?;
            }
        }
        let mut units: Vec<&str> = [self.one("FragmentPath"), self.one("SourcePath")]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();
        units.extend(
            self.all("DropInPaths")
                .iter()
                .flat_map(|l| l.split_whitespace()),
        );
        for u in &units {
            check_path(ais, u, &what)?;
        }

        let mut programs = BTreeSet::new();
        let mut words: Vec<String> = Vec::new();
        for p in PATHS.iter().chain(&["Environment"]) {
            words.extend(
                self.all(p)
                    .iter()
                    .map(|v| v.trim_start_matches('!').to_owned()),
            );
        }
        words.extend(self.credentials.iter().map(|(_, from)| from.clone()));
        for line in EXEC.iter().flat_map(|p| self.all(p)) {
            let (program, argv) =
                command(line).ok_or_else(|| unclear(format!("a command of {}", self.name)))?;
            let mut first = vec![program.to_owned()];
            first.extend(interpreter(Path::new(program))?);
            first.extend(argv.split_whitespace().skip(1).map(str::to_owned));
            for w in &first {
                let name = base_name(w);
                if CONTAINERS.contains(&name) {
                    return Err(self.contained(name));
                }
                if SWITCHERS.contains(&name) {
                    return Err(Refusal::new(
                        "service_changes_its_user",
                        format!(
                            "{} uses {name}, so its unit doesn't say who it runs as. Use User= in the unit instead",
                            self.name
                        ),
                    ));
                }
            }
            // `env python3` finds its program by name.
            for w in first
                .iter()
                .filter(|w| !w.contains('/') && !w.starts_with('-'))
            {
                words.extend(PROGRAM_DIRS.iter().map(|d| format!("{d}/{w}")));
            }
            programs.insert(program);
            words.extend(first);
            words.push(argv.to_owned());
        }

        let home = self.work_dir()?;
        let mut folders = BTreeSet::new();
        folders.extend(home.clone());
        // What stands in front of a path in the unit's own words, such as `-` for one that may be missing, is no part of it.
        for ai in ais {
            let hit = could_change_args(&ai.who, &words).map_err(unclear)?;
            if let Some(hit) = hit {
                return Err(changeable(ai, &hit, &what));
            }
        }
        // What the service only reads or writes may be large, and isn't what it runs.
        let data = |w: &&String| {
            !(self.all("ReadOnlyPaths").contains(w) || self.all("ReadWritePaths").contains(w))
        };
        for w in words
            .iter()
            .filter(data)
            .flat_map(|w| w.split([' ', '=', ':', ',', '"', '\'']))
        {
            // Without a slash in front it counts from the folder that the service works in.
            let p = match &home {
                Some(h) => h.join(w),
                None => PathBuf::from("/").join(w),
            };
            let Some(text) = p.to_str().filter(|_| !w.is_empty()) else {
                continue;
            };
            let Ok(m) = fs::metadata(&p) else { continue };
            if !w.starts_with('/') {
                check_path(ais, text, &what)?;
            }
            // Next to a script lies what it loads.
            if m.is_dir() && w.starts_with('/') {
                folders.insert(p);
            } else if m.is_file()
                && is_code(&p)
                && let Some(d) = p.parent()
            {
                folders.insert(d.to_owned());
            }
        }
        for dir in folders.iter().filter(|d| !is_the_systems(d)) {
            for ai in ais {
                let hit = could_change_inside(&ai.who, dir, MAX_INSIDE)
                    .map_err(|e| unclear(format!("{}: {e}", dir.display())))?;
                if let Some(hit) = hit {
                    return Err(changeable(ai, &hit, &what));
                }
            }
        }
        let units: BTreeSet<&str> = units.into_iter().collect();
        Ok((self.describe(&units)?, self.describe(&programs)?))
    }

    /// The folder that the service works in, if it says one.
    fn work_dir(&self) -> Result<Option<PathBuf>, Refusal> {
        let dir = self.one("WorkingDirectory").trim_start_matches(['!', '-']);
        if dir.is_empty() {
            return Ok(None);
        }
        if dir == "~" {
            let user = self.one("User");
            let text = fs::read_to_string("/etc/passwd").map_err(unclear)?;
            let home = text.lines().find_map(|l| {
                let mut f = l.split(':');
                (f.next()? == user).then(|| f.nth(4))?
            });
            return home
                .map(|h| Some(PathBuf::from(h)))
                .ok_or_else(|| unclear(format!("the home of {user}")));
        }
        Ok(Some(PathBuf::from(dir)))
    }

    fn describe(&self, paths: &BTreeSet<&str>) -> Result<Vec<ServiceFile>, Refusal> {
        if paths.is_empty() || paths.len() > MAX_FACTS {
            return Err(unclear(format!(
                "{} has no file or program of its own, or more than {MAX_FACTS}",
                self.name
            )));
        }
        paths
            .iter()
            .map(|p| describe(Path::new(p)).map_err(|e| unclear(format!("{p}: {e}"))))
            .collect()
    }

    /// Refuses a credential of a name that the unit gives the service already, from somewhere else than `kept`.
    pub(super) fn check_credential(&self, name: &str, kept: &str) -> Result<(), Refusal> {
        let taken = self
            .credentials
            .iter()
            .any(|(n, from)| n == name && from != kept);
        if taken {
            return Err(Refusal::new(
                "credential_exists",
                format!(
                    "{} has a credential {name} from somewhere else already",
                    self.name
                ),
            ));
        }
        Ok(())
    }

    /// The TCP ports that systemd listens on for the service.
    pub(super) fn socket_ports(&self, s: &Systemd) -> Result<BTreeSet<u16>, Refusal> {
        let mut all = BTreeSet::new();
        let by = self
            .all("TriggeredBy")
            .iter()
            .flat_map(|l| l.split_whitespace());
        for socket in by.filter(|u| u.ends_with(".socket")) {
            let has = s.show(socket, &["Listen", "ListenStream"])?;
            for l in has.values().flatten() {
                let address = l.split_whitespace().next().unwrap_or_default();
                if l.ends_with("(Stream)") || !l.contains('(') {
                    all.extend(
                        address
                            .rsplit(':')
                            .next()
                            .and_then(|p| p.parse::<u16>().ok()),
                    );
                }
            }
        }
        Ok(all)
    }
}

fn own_service(service: &str, ai: &Ai) -> Refusal {
    Refusal::new(
        "service_is_an_ai",
        format!(
            "{service} runs as {}, an AI's own account, which could read the value",
            ai.account
        ),
    )
}

/// Folders of the machine's own, where `check_path` has looked at the file itself and its folder. The rest of what lies
/// there isn't the service's.
fn is_the_systems(dir: &Path) -> bool {
    dir == Path::new("/")
        || [
            "/bin", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr",
            "/var",
        ]
        .iter()
        .any(|d| dir == Path::new(d))
        || dir.starts_with("/proc")
        || dir.starts_with("/sys")
        || dir.starts_with("/dev")
        || (dir.starts_with("/usr") && !dir.starts_with("/usr/local"))
}

/// Whether this looks like something that is run rather than read: a script, or a file of a language that loads what lies
/// next to it.
fn is_code(p: &Path) -> bool {
    const ENDS: &[&str] = &[
        "cgi", "cjs", "ex", "exs", "jar", "js", "lua", "mjs", "php", "pl", "ps1", "py", "pyc",
        "rb", "ru", "sh", "tcl", "ts", "war",
    ];
    p.extension().is_some_and(|e| ENDS.iter().any(|x| e == *x))
        || first_line(p).is_ok_and(|l| l.starts_with(b"#!"))
}

fn first_line(p: &Path) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    BufReader::new(File::open(p)?.take(FIRST_LINE)).read_until(b'\n', &mut line)?;
    Ok(line)
}

/// The words of a script's first line, or none if this is no script.
fn interpreter(p: &Path) -> Result<Vec<String>, Refusal> {
    // A pipe would never answer.
    if !p.is_file() {
        return Err(unclear(format!("{} isn't a program here", p.display())));
    }
    let line = first_line(p).map_err(|e| unclear(format!("{}: {e}", p.display())))?;
    let Some(words) = line.strip_prefix(b"#!") else {
        return Ok(Vec::new());
    };
    let words = std::str::from_utf8(words)
        .map_err(|_| unclear(format!("the first line of {}", p.display())))?;
    Ok(words.split_whitespace().map(str::to_owned).collect())
}

/// Opens a file by its real path and hashes it. No AI could change it: that was checked before.
fn describe(p: &Path) -> io::Result<ServiceFile> {
    let real = p.canonicalize()?;
    let path = real
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
        .to_owned();
    if !real.is_file() {
        return Err(io::Error::other("it isn't a file"));
    }
    let file = File::open(&real)?;
    let owner = file.metadata()?.uid();
    let mut from = file.take(MAX_BYTES + 1);
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    loop {
        match from.read(&mut buf)? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    if from.limit() == 0 {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(ServiceFile {
        path,
        owner,
        sha256: hex(&hash.finalize()),
    })
}

/// The numbers of the sockets that a process has open.
fn sockets_of(proc: &Path) -> Vec<u64> {
    fs::read_dir(proc.join("fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let to = fs::read_link(e.path()).ok()?;
            let n = to.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
            n.parse().ok()
        })
        .collect()
}

/// The listening sockets in `/proc/…/net/tcp`: their number and port.
fn listeners(text: &str) -> Vec<(u64, u16)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let port = u16::from_str_radix(f.get(1)?.rsplit(':').next()?, 16).ok()?;
            (*f.get(3)? == "0A").then_some((f.get(9)?.parse().ok()?, port))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_systemctl_shows_is_read() {
        let has = parse(
            "Id=site.service\nExecStart={ path=/usr/bin/a ; argv[]=/usr/bin/a -x ; b ; ignore_errors=no ; pid=0 }\n\
             ExecStart={ path=/usr/bin/c ; argv[]=/usr/bin/c ; ignore_errors=no ; pid=0 }\nEnvironment=A=1 B=2\n more\n",
        );
        assert_eq!(has["Environment"], ["A=1 B=2\n more"]);
        let all: Vec<_> = has["ExecStart"].iter().map(|l| command(l)).collect();
        assert_eq!(
            all,
            [
                Some(("/usr/bin/a", "/usr/bin/a -x ; b")),
                Some(("/usr/bin/c", "/usr/bin/c"))
            ]
        );
        assert_eq!(command("{ path=/x"), None);
    }

    #[test]
    fn what_busctl_prints_is_read() {
        assert_eq!(
            object("my-app@1.service"),
            "/org/freedesktop/systemd1/unit/my_2dapp_401_2eservice"
        );
        assert!(object("1.service").ends_with("/_31_2eservice"));
        let two = r#"{"type":"a(ss)","data":[["db","/etc/a b"],["own","own"]]}"#;
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(
            pairs(two),
            Some(vec![pair("db", "/etc/a b"), pair("own", "own")])
        );
        assert_eq!(pairs(r#"{"type":"a(ss)","data":[]}"#), Some(vec![]));
        for other in [
            "",
            "[]",
            r#"{"type":"as","data":[]}"#,
            r#"{"type":"a(ss)"}"#,
        ] {
            assert_eq!(pairs(other), None, "{other}");
        }
    }

    #[test]
    fn every_place_for_a_drop_in_is_known() {
        let all = names("my-web-app@blue.service");
        for n in [
            "my-web-app@blue.service",
            "my-web-app@blue.service.d/x.conf",
            "my-web-app@.service",
            "my-web-app@.service.d/x.conf",
            "my-.service.d/x.conf",
            "my-web-.service.d/x.conf",
            "service.d/x.conf",
        ] {
            assert!(all.iter().any(|a| a == n), "{n}");
        }
    }

    #[test]
    fn listening_ports_are_found() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 33 0 4242 1 0 100 0 0 10 0\n\
            1: 0100007F:1F91 0100007F:0050 01 00000000:00000000 00:00000000 00000000 33 0 4243 1 0 100 0 0 10 0\n";
        assert_eq!(listeners(text), [(4242, 8080)]);
    }
}
