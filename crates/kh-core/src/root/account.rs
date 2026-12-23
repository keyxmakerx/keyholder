//! Which accounts may use `kh sudo`: never one that already has root by another way.
//!
//! The helper reads the machine (the account's groups, the caller's live groups, what `sudo -l` prints). The
//! answers are judged here, so they can be tested without a machine. Anything not understood counts as root.

/// Groups that amount to root. The owner can add to this list, not take away from it.
pub const ROOT_GROUPS: &[&str] = &[
    "sudo",
    "wheel",
    "admin",
    "root",
    "docker",
    "lxd",
    "incus",
    "incus-admin",
    "libvirt",
    "disk",
    "shadow",
    "kmem",
    // Debian lets this group write to /usr/local, which comes first in root's PATH.
    "staff",
    "lxc",
    "microk8s",
    "snap_microk8s",
];

/// The first of `groups` that amounts to root, by the built-in list or the owner's additions.
#[must_use]
pub fn root_group<'a>(groups: &'a [String], added: &[String]) -> Option<&'a str> {
    groups
        .iter()
        .map(String::as_str)
        .find(|g| ROOT_GROUPS.contains(g) || added.iter().any(|a| a == g))
}

/// Whether `sudo -n -l -U <account>`, run in the C locale, said that the account may not use sudo.
///
/// The exit code can't tell: sudo 1.9.15 and sudo-rs 0.2.13 both exit 0 either way. So the text must be exactly the
/// one line both print for an account with no rule, with nothing on standard error. A sudoers file with a mistake in
/// it still gives that line, but the rule that was skipped might be the account's, so an error counts as "has sudo".
#[must_use]
pub fn sudo_denied(account: &str, exit: Option<i32>, stdout: &[u8], stderr: &[u8]) -> bool {
    if account.is_empty() || exit != Some(0) || !stderr.is_empty() {
        return false;
    }
    let Ok(out) = std::str::from_utf8(stdout) else {
        return false;
    };
    let Some(host) = out
        .strip_prefix("User ")
        .and_then(|s| s.strip_prefix(account))
        .and_then(|s| s.strip_prefix(" is not allowed to run sudo on "))
        .and_then(|s| s.strip_suffix(".\n"))
    else {
        return false;
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Whether a `doas` configuration mentions the account or one of its groups (names or numbers) anywhere outside a
/// comment. What the rule says isn't judged: an account that `doas` knows about is not one for an agent.
#[must_use]
pub fn doas_names(conf: &str, account: &[String], groups: &[String]) -> bool {
    conf.lines()
        .map(|l| l.split('#').next().unwrap_or(l))
        .flat_map(|l| l.split(|c: char| c.is_whitespace() || "\"\\{}".contains(c)))
        .any(|w| {
            account.iter().any(|a| a == w)
                || w.strip_prefix(':')
                    .is_some_and(|g| groups.iter().any(|x| x == g))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO: &[u8] = b"User agent is not allowed to run sudo on web-1.\n";

    #[test]
    fn a_plain_no_is_the_only_no() {
        assert!(sudo_denied("agent", Some(0), NO, b""));
        assert!(!sudo_denied("agent", Some(1), NO, b""));
        assert!(!sudo_denied("agent", None, NO, b""));
        assert!(!sudo_denied("other", Some(0), NO, b""));
        assert!(!sudo_denied("agen", Some(0), NO, b""));
        assert!(!sudo_denied("", Some(0), NO, b""));
    }

    #[test]
    fn rules_errors_and_unknown_words_count_as_sudo() {
        // What sudo 1.9.15 and sudo-rs 0.2.13 print for an account with a rule.
        let rule: &[u8] =
            b"User agent may run the following commands on web-1:\n    (root) NOPASSWD: /usr/bin/true\n";
        assert!(!sudo_denied("agent", Some(0), rule, b""));
        // A broken sudoers file: the "no" is printed all the same.
        let broken = b"/etc/sudoers.d/x:1:9: syntax error\n";
        assert!(!sudo_denied("agent", Some(0), NO, broken));
        for out in [
            &b""[..],
            b"\xff",
            b"User agent is not allowed to run sudo on web-1.",
            b"User agent is not allowed to run sudo on .\n",
            b"User agent is not allowed to run sudo on a.\nUser agent may run ALL.\n",
            b"Sorry, user agent may not run sudo on web-1.\n",
        ] {
            assert!(!sudo_denied("agent", Some(0), out, b""), "{out:?}");
        }
    }

    #[test]
    fn root_groups_are_found_and_only_added_to() {
        let g = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(root_group(&g(&["agent", "docker"]), &[]), Some("docker"));
        assert_eq!(root_group(&g(&["agent", "staff"]), &[]), Some("staff"));
        assert_eq!(root_group(&g(&["agent", "users"]), &[]), None);
        assert_eq!(
            root_group(&g(&["agent", "deploy"]), &g(&["deploy"])),
            Some("deploy")
        );
    }

    #[test]
    fn doas_rules_that_name_the_account() {
        let who = ["agent".to_owned(), "1001".to_owned()];
        let groups = ["agents".to_owned(), "1002".to_owned()];
        for conf in [
            "permit nopass agent as root\n",
            "permit persist :agents\n",
            "permit \"agent\"\n",
            "permit :1002 cmd /sbin/reboot",
            "permit 1001",
            "permit \\\n  agent\n",
        ] {
            assert!(doas_names(conf, &who, &groups), "{conf}");
        }
        for conf in [
            "",
            "# permit agent\n",
            "permit :wheel\n",
            "permit agent2\n",
            "permit owner # agent",
        ] {
            assert!(!doas_names(conf, &who, &groups), "{conf}");
        }
    }
}
