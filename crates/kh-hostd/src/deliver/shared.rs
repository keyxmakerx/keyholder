//! Whether anything but the service itself could read its value, because it runs as the same user or, for a file, with
//! the same group.

use super::unit::parse;
use super::{ReaderId, Systemd, unclear};
use crate::account::{gid_of, gids, uid_of};
use crate::folders::survey::Refusal;
use crate::procs;
use kh_core::root::shown::shown;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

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
        self.processes(s, cgroups)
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

    fn processes(&self, s: &Systemd, cgroups: &Path) -> Result<(), Refusal> {
        let mut group = self.group.to_owned();
        for e in fs::read_dir("/proc").map_err(unclear)? {
            let name = e.map_err(unclear)?.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            // Only one that has ended reads nothing.
            let Some(status) = procs::read(pid, "status").map_err(unclear)? else {
                continue;
            };
            let numbers = |name: &str| procs::numbers(&status, name);
            let uids = numbers("Uid:");
            let hit = match self.reader {
                ReaderId::User(u) => uids.contains(&u),
                ReaderId::Group(g) => {
                    uids.iter().any(|u| *u != 0)
                        && (numbers("Gid:").contains(&g) || numbers("Groups:").contains(&g))
                }
            };
            if hit && self.is_a_stranger(s, cgroups, pid, &mut group)? {
                let program = shown(procs::field(&status, "Name:"));
                return Err(self.shared(&format!("the program {program} (process {pid})")));
            }
        }
        Ok(())
    }

    /// Whether a process isn't the service's. A service that starts just now gets a cgroup that systemd didn't name when it
    /// was asked, so it is asked again.
    fn is_a_stranger(
        &self,
        s: &Systemd,
        cgroups: &Path,
        pid: u32,
        group: &mut String,
    ) -> Result<bool, Refusal> {
        let now = || -> Result<_, Refusal> {
            let at = procs::read(pid, "cgroup").map_err(unclear)?;
            let since = procs::started(pid).map_err(unclear)?;
            Ok(at.zip(since))
        };
        let Some((first, since)) = now()? else {
            return Ok(false);
        };
        if is_inside(&first, group, cgroups, pid) {
            return Ok(false);
        }
        for _ in 0..LOOKS {
            std::thread::sleep(BETWEEN);
            let has = s.show(self.service, &["ControlGroup"])?;
            *group = has
                .get("ControlGroup")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default();
            match now()? {
                Some((at, t)) if t == since => {
                    if is_inside(&at, group, cgroups, pid) {
                        return Ok(false);
                    }
                }
                // It has ended. One that never lives long is a stranger all the same, if it was in a cgroup of another name.
                _ => return Ok(!may_be_of(&first, self.service)),
            }
        }
        Ok(true)
    }
}

/// How often a process that seems to be a stranger is looked at again, and how long after the last time.
const LOOKS: u32 = 3;
const BETWEEN: Duration = Duration::from_millis(50);

/// Where a process is in the only kind of cgroup that systemd 247 and later can't do without.
fn unified(text: &str) -> Option<&str> {
    let at = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    Some(at.strip_suffix(" (deleted)").unwrap_or(at))
}

/// Whether a process that has ended may have been the service's, by the name of its cgroup.
fn may_be_of(text: &str, service: &str) -> bool {
    unified(text).is_none_or(|at| at.split('/').any(|n| n == service))
}

/// Whether a process is in the service's cgroup or one inside it. `text` is what the kernel says of it.
fn is_inside(text: &str, group: &str, cgroups: &Path, pid: u32) -> bool {
    let group = group.trim_matches('/');
    !group.is_empty()
        && (unified(text)
            .is_some_and(|at| Path::new(at.trim_start_matches('/')).starts_with(group))
            || is_listed(&cgroups.join(group), &pid.to_string()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_that_has_ended_is_judged_by_its_cgroup() {
        let of = |t: &str| may_be_of(t, "site.service");
        assert!(of("0::/system.slice/site.service\n"));
        assert!(of("0::/system.slice/site.service (deleted)\n"));
        assert!(of("1:name=systemd:/a\n0::/x.slice/site.service/worker\n"));
        // It isn't said.
        assert!(of("1:name=systemd:/system.slice/cron.service\n"));
        assert!(!of("0::/system.slice/cron.service\n"));
        assert!(!of("0::/system.slice/site.service.d\n"));
        assert!(!of("0::/\n"));
    }
}
