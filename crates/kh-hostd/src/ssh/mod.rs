//! Letting an AI into an account over SSH: which accounts can be visited, and what the machine's own SSH server has to
//! do for it. Decision 0006.
//!
//! Nothing opens a visit yet.

pub mod server;

use crate::account::{self, AccountError};
use crate::folders::check_ranges;
use crate::paths::Who;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::time::Duration;

/// Why something about SSH didn't work, in words for the owner.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Trouble(pub(crate) String);

impl From<io::Error> for Trouble {
    fn from(e: io::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<AccountError> for Trouble {
    fn from(e: AccountError) -> Self {
        Self(e.to_string())
    }
}

pub(crate) fn trouble<T>(why: impl Into<String>) -> Result<T, Trouble> {
    Err(Trouble(why.into()))
}

/// Whether nobody can log in with a password that `/etc/passwd` or `/etc/shadow` holds in this field.
fn unusable(field: &str) -> bool {
    field.starts_with(['!', '*'])
}

/// The account's name in the texts of `/etc/passwd` and `/etc/shadow`: whether it is the only one with its uid, and
/// has no password.
fn alone_and_locked(account: &str, uid: u32, passwd: &str, shadow: &str) -> Result<(), Trouble> {
    let mut found = false;
    for l in passwd.lines() {
        let mut f = l.split(':');
        let (Some(name), Some(password), Some(number)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if name == account {
            found = true;
            if password != "x" && !unusable(password) {
                return trouble(format!(
                    "{account} has a password in /etc/passwd: sudo passwd -l {account}"
                ));
            }
        } else if number.parse() == Ok(uid) {
            return trouble(format!("{name} is the same account as {account}"));
        }
    }
    if !found {
        return trouble(format!("{account} is not in /etc/passwd"));
    }
    let password = shadow.lines().find_map(|l| {
        let (name, rest) = l.split_once(':')?;
        (name == account).then(|| rest.split(':').next().unwrap_or(""))
    });
    match password {
        Some(p) if unusable(p) => Ok(()),
        Some(_) => trouble(format!(
            "{account} can be used with a password. Take that away: sudo passwd -l {account}"
        )),
        None => trouble(format!("{account} is not in /etc/shadow")),
    }
}

/// Whether an account can be one for visits. `added` are the owner's additions to the groups that amount to root.
///
/// # Errors
///
/// Why it can't, or that it can't be determined.
pub fn check_account(account: &str, added: &[String]) -> Result<Who, Trouble> {
    let who = account::check(account, added)?;
    check_ranges(account, who.uid).map_err(|e| Trouble(e.message))?;
    alone_and_locked(
        account,
        who.uid,
        &fs::read_to_string("/etc/passwd")?,
        &fs::read_to_string("/etc/shadow")?,
    )?;
    if Path::new("/var/lib/systemd/linger")
        .join(account)
        .try_exists()?
    {
        return trouble(format!(
            "{account}'s programs go on with nobody logged in: sudo loginctl disable-linger {account}"
        ));
    }
    Ok(who)
}

/// The programs that run under a uid now, by number and name.
///
/// # Errors
///
/// The machine's processes can't be listed.
pub fn running(uid: u32) -> io::Result<Vec<String>> {
    let uid = uid.to_string();
    let mut all = Vec::new();
    for e in fs::read_dir("/proc")? {
        let e = e?;
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let status = match fs::read_to_string(e.path().join("status")) {
            Ok(s) => s,
            // It ended in between.
            Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => continue,
            Err(e) => return Err(e),
        };
        let field = |name| status.lines().find_map(|l| l.strip_prefix(name));
        if field("Uid:").is_some_and(|l| l.split_whitespace().any(|n| n == uid)) {
            all.push(format!("{pid} ({})", field("Name:").unwrap_or("").trim()));
        }
    }
    Ok(all)
}

/// A moment as the SSH server reads it in UTC, such as `20261225143000Z`. `at` is the time since 1970.
#[must_use]
pub fn utc(at: Duration) -> String {
    let (days, secs) = (at.as_secs() / 86_400, at.as_secs() % 86_400);
    // Counted in years that start in March, so that a leap day is a year's last. 719468 days lie before 1970.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn moments_are_written_in_utc() {
        for (at, text) in [
            (0, "19700101000000Z"),
            (951_782_399, "20000228235959Z"),
            (951_782_400, "20000229000000Z"),
            (951_868_800, "20000301000000Z"),
            (1_798_209_000, "20261225143000Z"),
            (1_798_761_599, "20261231235959Z"),
            (4_107_542_400, "21000301000000Z"),
        ] {
            assert_eq!(utc(Duration::from_secs(at)), text);
        }
    }

    #[test]
    fn an_account_for_visits_is_the_only_one_with_its_uid_and_has_no_password() {
        let passwd = "root:x:0:0::/root:/bin/sh\nvisitor:x:1002:1002::/home/visitor:/bin/sh\n";
        let look = |passwd: &str, shadow: &str| alone_and_locked("visitor", 1002, passwd, shadow);
        for locked in ["!", "*", "!!", "!$y$j9T$abc"] {
            look(
                passwd,
                &format!("root:*:1::::::\nvisitor:{locked}:1::::::\n"),
            )
            .unwrap();
        }
        for bad in [
            "visitor::1::::::",
            "visitor:$y$j9T$abc:1::::::",
            "visitors:!:1",
            "",
        ] {
            look(passwd, bad).unwrap_err();
        }
        let good = "visitor:!:1::::::\n";
        look("root:x:0:0::/root:/bin/sh\n", good).unwrap_err();
        look(&passwd.replace("visitor:x", "visitor:"), good).unwrap_err();
        look(&passwd.replace("visitor:x", "visitor:$y$j9T$abc"), good).unwrap_err();
        look(&format!("{passwd}twin:x:1002:1::/:/bin/sh\n"), good).unwrap_err();
    }
}
