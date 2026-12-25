//! Whether anything but the service itself could read its value, because it runs as the same user or, for a file, with
//! the same group.

use super::unit::parse;
use super::{ReaderId, Systemd, unclear};
use crate::account::{gid_of, gids, uid_of};
use crate::folders::survey::Refusal;
use kh_core::root::shown::shown;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The kinds of unit that start programs.
const KINDS: &str = "--type=service,socket,mount,swap";
const WANTED: &str = "--property=Id,User,Group,SupplementaryGroups";

/// Who else could read what the service gets.
#[derive(Debug, Clone, Copy)]
pub(super) struct Alone<'a> {
    pub(super) service: &'a str,
    /// The service's cgroup. Empty if it doesn't run.
    pub(super) group: &'a str,
    pub(super) reader: ReaderId,
    /// The name of that user or group.
    pub(super) name: &'a str,
}

impl Alone<'_> {
    fn shared(&self, by: &str) -> Refusal {
        let (what, own) = match self.reader {
            ReaderId::User(_) => ("as", "user"),
            ReaderId::Group(_) => ("with the group", "group"),
        };
        Refusal::new(
            "user_is_shared",
            format!(
                "{by} runs {what} {} too, so it could read the value. Give {} a {own} of its own",
                self.name, self.service
            ),
        )
    }

    /// Looks at every unit that systemd has loaded, also those that don't run now, and at every process.
    pub(super) fn check(&self, s: &Systemd, cgroups: &Path) -> Result<(), Refusal> {
        // Root reads everything anyway.
        if matches!(self.reader, ReaderId::User(0)) {
            return Ok(());
        }
        self.units(s)?;
        let first = self.processes(cgroups);
        if first.is_ok() {
            return first;
        }
        // The service may have started after systemd was asked for its cgroup, and the process be its own.
        let has = s.show(self.service, &["ControlGroup"])?;
        let group = has
            .get("ControlGroup")
            .and_then(|v| v.first())
            .map_or("", String::as_str);
        if group == self.group {
            return first;
        }
        Alone { group, ..*self }.processes(cgroups)
    }

    fn units(&self, s: &Systemd) -> Result<(), Refusal> {
        let args = [
            "show",
            "--system",
            "--no-pager",
            "--all",
            KINDS,
            WANTED,
            "--",
            "*",
        ];
        // Most units have one of a few users.
        let mut known = BTreeMap::<String, bool>::new();
        let mut any = false;
        for unit in s.run(&s.systemctl, &args)?.split("\n\n") {
            let has = parse(unit);
            let of = |n: &str| {
                has.get(n)
                    .into_iter()
                    .flatten()
                    .flat_map(|v| v.split_whitespace())
            };
            let Some(id) = of("Id").next() else { continue };
            any = true;
            if id == self.service {
                continue;
            }
            let mut hit = false;
            for user in of("User") {
                hit |= match known.get(user) {
                    Some(k) => *k,
                    None => {
                        let k = self.is_user(user)?;
                        known.insert(user.to_owned(), k);
                        k
                    }
                };
            }
            if let ReaderId::Group(g) = self.reader {
                for group in of("Group").chain(of("SupplementaryGroups")) {
                    hit |= gid_of(group).map_err(unclear)? == Some(g);
                }
            }
            if hit {
                return Err(self.shared(&shown(id)));
            }
        }
        // Every machine with systemd has some.
        if any {
            Ok(())
        } else {
            Err(unclear("systemctl listed no units"))
        }
    }

    /// Whether this user could read it. One that isn't there runs nothing.
    fn is_user(&self, user: &str) -> Result<bool, Refusal> {
        Ok(match self.reader {
            ReaderId::User(u) => uid_of(user).map_err(unclear)? == Some(u),
            ReaderId::Group(g) => {
                uid_of(user).map_err(unclear)?.is_some_and(|u| u != 0)
                    && gids(user).map_err(unclear)?.contains(&g)
            }
        })
    }

    fn processes(&self, cgroups: &Path) -> Result<(), Refusal> {
        for e in fs::read_dir("/proc").map_err(unclear)? {
            let e = e.map_err(unclear)?;
            let name = e.file_name();
            let Some(pid) = name.to_str().filter(|n| n.parse::<u32>().is_ok()) else {
                continue;
            };
            // One that has ended reads nothing.
            let Ok(status) = fs::read_to_string(e.path().join("status")) else {
                continue;
            };
            let numbers = |name: &str| {
                let l = status.lines().find_map(|l| l.strip_prefix(name));
                l.unwrap_or_default()
                    .split_whitespace()
                    .filter_map(|n| n.parse::<u32>().ok())
                    .collect::<Vec<_>>()
            };
            let uids = numbers("Uid:");
            let hit = match self.reader {
                ReaderId::User(u) => uids.contains(&u),
                ReaderId::Group(g) => {
                    uids.iter().any(|u| *u != 0)
                        && (numbers("Gid:").contains(&g) || numbers("Groups:").contains(&g))
                }
            };
            if hit && !self.is_the_services(pid, cgroups) {
                let program = status.lines().find_map(|l| l.strip_prefix("Name:"));
                let program = shown(program.unwrap_or_default().trim());
                return Err(self.shared(&format!("the program {program} (process {pid})")));
            }
        }
        Ok(())
    }

    /// Whether a process is in the service's cgroup or one inside it.
    fn is_the_services(&self, pid: &str, cgroups: &Path) -> bool {
        let group = self.group.trim_matches('/');
        let proc = Path::new("/proc").join(pid);
        let Ok(text) = fs::read_to_string(proc.join("cgroup")) else {
            // It ended meanwhile.
            return !proc.exists();
        };
        if group.is_empty() {
            return false;
        }
        let below = |at: &str| Path::new(at.trim_start_matches('/')).starts_with(group);
        text.lines()
            .filter_map(|l| l.strip_prefix("0::"))
            .any(below)
            || is_listed(&cgroups.join(group), pid)
    }
}

/// Whether a process is listed in this cgroup or below it.
fn is_listed(dir: &Path, pid: &str) -> bool {
    fs::read_to_string(dir.join("cgroup.procs")).is_ok_and(|t| t.lines().any(|l| l == pid))
        || fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_type().is_ok_and(|t| t.is_dir()) && is_listed(&e.path(), pid))
}
