//! Letting an AI into an account over SSH: the key that is pinned in the rules, and the document the owner signs.
//! Decision 0006.

use super::policy::Section;
use crate::id::{HostId, IdentityId, SshVisitId};
use crate::net::Net;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

/// The longest a visit may last.
pub const MAX_MINUTES: u32 = 24 * 60;
/// The most bytes a visit document may have.
pub const MAX_VISIT_DOC_BYTES: usize = 8 * 1024;
/// The version of the document's form.
pub const VISIT_VERSION: u32 = 1;
/// The step-up that approves one visit.
pub const SSH_APPROVE_ACTION: &str = "ssh.approve";
/// The most address ranges one entry may name.
pub const MAX_FROM: usize = 16;

const KIND: &str = "ssh-ed25519";

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SshKey([u8; 32]);

impl SshKey {
    /// Reads the one line of a public key file. A comment after the key is dropped. `None` for any other kind of key,
    /// for options before the key, and for more than one line.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        if line.len() > 1024 {
            return None;
        }
        let line = line.strip_suffix('\n').unwrap_or(line);
        if line.contains(|c: char| c.is_control()) {
            return None;
        }
        let mut words = line.split(' ');
        let blob = (words.next()? == KIND).then(|| words.next())??;
        let blob = STANDARD.decode(blob).ok()?;
        let (kind, rest) = field(&blob)?;
        let (key, rest) = field(rest)?;
        (kind == KIND.as_bytes() && rest.is_empty())
            .then(|| key.try_into().ok().map(Self))
            .flatten()
    }

    fn blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(51);
        for part in [KIND.as_bytes(), &self.0] {
            // Both parts are shorter than 256 bytes.
            out.extend([0, 0, 0, u8::try_from(part.len()).unwrap_or(0)]);
            out.extend(part);
        }
        out
    }

    /// The fingerprint, as `ssh-keygen -l` shows it.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(self.blob()))
        )
    }
}

/// Splits off one field: four bytes of length, then that many bytes.
fn field(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = b.split_first_chunk::<4>()?;
    rest.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)
}

impl fmt::Display for SshKey {
    /// The one way this key is written, with no comment.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{KIND} {}", STANDARD.encode(self.blob()))
    }
}

impl fmt::Debug for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SshKey({})", self.fingerprint())
    }
}

/// Lets an identity ask to log in to the account over SSH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshRule {
    /// The AI's own public key, as [`SshKey`] writes it.
    pub key: String,
    /// The longest a visit may last.
    pub max_minutes: u32,
    /// The addresses it may come from. Empty means from anywhere.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub from: BTreeSet<String>,
}

impl SshRule {
    /// The pinned key, if the entry is valid.
    #[must_use]
    pub fn key(&self) -> Option<SshKey> {
        SshKey::parse(&self.key).filter(|k| k.to_string() == self.key)
    }

    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if self.key().is_none() {
            return Err("the key must be the line that kh ssh key shows: ssh-ed25519 AAAA…");
        }
        if !(1..=MAX_MINUTES).contains(&self.max_minutes) {
            return Err("the time limit is 1 minute to 24 hours");
        }
        if self.from.len() > MAX_FROM {
            return Err("too many addresses");
        }
        let nets: Vec<Net> = self
            .from
            .iter()
            .map(|f| Net::parse(f).filter(|n| n.to_string() == *f))
            .collect::<Option<_>>()
            .ok_or("an address is written like 192.0.2.10, 192.0.2.0/24 or 2001:db8::/64")?;
        if nets
            .iter()
            .any(|a| nets.iter().any(|b| a != b && a.covers(b)))
        {
            return Err("an address is already covered by another one");
        }
        Ok(())
    }

    /// What both allow, or `None` if that is nothing.
    #[must_use]
    pub(crate) fn narrower(&self, other: &Self) -> Option<Self> {
        if self.key != other.key {
            return None;
        }
        let from = match (self.from.is_empty(), other.from.is_empty()) {
            (true, _) => other.from.clone(),
            (_, true) => self.from.clone(),
            (false, false) => {
                let both: BTreeSet<String> = (within(&self.from, &other.from))
                    .chain(within(&other.from, &self.from))
                    .collect();
                // An empty list would mean from anywhere.
                if both.is_empty() {
                    return None;
                }
                both
            }
        };
        Some(Self {
            key: self.key.clone(),
            max_minutes: self.max_minutes.min(other.max_minutes),
            from,
        })
    }
}

/// The ranges in `some` that one in `others` covers whole. Two ranges overlap only if one covers the other.
fn within<'a>(
    some: &'a BTreeSet<String>,
    others: &'a BTreeSet<String>,
) -> impl Iterator<Item = String> + 'a {
    some.iter()
        .filter(|s| {
            Net::parse(s).is_some_and(|s| {
                others
                    .iter()
                    .filter_map(|o| Net::parse(o))
                    .any(|o| o.covers(&s))
            })
        })
        .cloned()
}

/// Exactly what a visit allows, written by the target's helper and signed by the owner. The order of the fields is part
/// of the form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisitDoc {
    /// [`VISIT_VERSION`].
    pub v: u32,
    /// This visit.
    pub id: SshVisitId,
    /// The machine the AI wants to log in to.
    pub host: HostId,
    /// 32 random bytes in hex, used once.
    pub nonce: String,
    /// The account there.
    pub account: String,
    /// Its uid.
    pub uid: u32,
    /// The identity it belongs to.
    pub identity: IdentityId,
    /// The serial of the policy that allowed it.
    pub serial: u64,
    /// The fingerprint of the pinned key.
    pub key: String,
    /// The addresses it may come from. Empty means from anywhere.
    pub from: BTreeSet<String>,
    /// How long the AI asks for. The owner may give less.
    pub minutes: u32,
}

/// Why nobody is let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisitError {
    /// The document is not in the exact form the helper writes.
    Form,
    /// The account isn't in the rules, belongs to another identity, or isn't for visits.
    Account,
    /// The owner allows a shorter time.
    TooLong(u32),
    /// The document doesn't match the policy.
    Mismatch,
}

impl VisitError {
    /// A stable name for events and the API.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::Form => "bad_form",
            Self::Account => "account_not_allowed",
            Self::TooLong(_) => "time_too_long",
            Self::Mismatch => "policy_mismatch",
        }
    }
}

impl fmt::Display for VisitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str("the request is not in the expected form"),
            Self::Account => f.write_str("this AI may not log in to that account"),
            Self::TooLong(m) => write!(f, "the owner allows {m} minutes at most"),
            Self::Mismatch => f.write_str("the policy on this machine and in Keyholder differ"),
        }
    }
}

impl std::error::Error for VisitError {}

impl VisitDoc {
    /// The exact text that is signed.
    #[must_use]
    pub fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Reads a document. It must be byte for byte what [`VisitDoc::text`] writes.
    ///
    /// # Errors
    ///
    /// [`VisitError::Form`].
    pub fn parse(text: &str) -> Result<Self, VisitError> {
        if text.len() > MAX_VISIT_DOC_BYTES {
            return Err(VisitError::Form);
        }
        let d: Self = serde_json::from_str(text).map_err(|_| VisitError::Form)?;
        (d.v == VISIT_VERSION && d.text() == text)
            .then_some(d)
            .ok_or(VisitError::Form)
    }

    /// Checks the document against a policy. The server does this before a person sees it, and the helper before it
    /// lets anyone in.
    ///
    /// # Errors
    ///
    /// Returns why it is refused.
    pub fn check(&self, section: &Section) -> Result<(), VisitError> {
        if self.v != VISIT_VERSION || self.uid == 0 || !super::run::is_hex32(&self.nonce) {
            return Err(VisitError::Form);
        }
        if self.host != section.host {
            return Err(VisitError::Mismatch);
        }
        let rule = section
            .accounts
            .get(&self.account)
            .filter(|g| g.identity == self.identity)
            .and_then(|g| g.ssh.as_ref())
            .ok_or(VisitError::Account)?;
        let key = rule.key().ok_or(VisitError::Form)?;
        if self.key != key.fingerprint() || self.from != rule.from {
            return Err(VisitError::Mismatch);
        }
        if !(1..=rule.max_minutes).contains(&self.minutes) {
            return Err(VisitError::TooLong(rule.max_minutes));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Both made with ssh-keygen for this test. Their private halves are gone.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjfC5B3eTTgI015cQlZU2FXKHk9/jJxMFy/WSwk06Tq";
    const PRINT: &str = "SHA256:dFfD+ODBPR8XK72Cd29OOqf+Qavvi7B0+LyWKxAy9EM";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdZBsrvhNic17rD40fcyVWY/oCdJp/7IzpcDov1pwxu";

    fn section(ssh: &serde_json::Value) -> Section {
        serde_json::from_value(json!({
            "host": HostId::from_parts(1, [1; 10]).unwrap(), "serial": 1,
            "accounts": { "visitor": {
                "identity": IdentityId::from_parts(1, [2; 10]).unwrap(), "ssh": ssh } },
            "tasks": {},
        }))
        .unwrap()
    }

    fn rule(key: &str, minutes: u32, from: &[&str]) -> Section {
        section(&json!({ "key": key, "max_minutes": minutes, "from": from }))
    }

    fn doc() -> VisitDoc {
        VisitDoc {
            v: VISIT_VERSION,
            id: SshVisitId::from_parts(1, [3; 10]).unwrap(),
            host: HostId::from_parts(1, [1; 10]).unwrap(),
            nonce: "ab".repeat(32),
            account: "visitor".into(),
            uid: 1001,
            identity: IdentityId::from_parts(1, [2; 10]).unwrap(),
            serial: 1,
            key: PRINT.into(),
            from: BTreeSet::from(["192.0.2.10".to_owned()]),
            minutes: 30,
        }
    }

    #[test]
    fn a_public_key_is_read_and_written_in_one_way() {
        let key = SshKey::parse(&format!("{KEY} someone@somewhere\n")).unwrap();
        assert_eq!(key.to_string(), KEY);
        assert_eq!(key.fingerprint(), PRINT);
        let short = &KEY[..KEY.len() - 4];
        for no in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 ",
            "ssh-ed25519 AAAA",
            short,
            &format!("{KEY}AAAA"),
            &format!(" {KEY}"),
            &format!("restrict {KEY}"),
            &format!("{KEY}\n{OTHER}"),
            &format!("{KEY}\r\n"),
            &KEY.replace("ssh-ed25519", "ssh-rsa"),
            &KEY.replace(' ', "\t"),
            // The right length, but another kind of key inside.
            &KEY.replace("AAAAC3NzaC1lZDI1NTE5", "AAAAC3NzaC1lZDI1NTE4"),
        ] {
            assert_eq!(SshKey::parse(no), None, "{no:?}");
        }
    }

    #[test]
    fn an_entry_is_checked() {
        for ok in [
            rule(KEY, 1, &[]),
            rule(
                KEY,
                1440,
                &["192.0.2.10", "2001:db8::/64", "198.51.100.0/24"],
            ),
        ] {
            assert_eq!(ok.check(), Ok(()));
            assert_eq!(Section::parse(&ok.text()), Ok(ok));
        }
        for no in [
            rule(KEY, 0, &[]),
            rule(KEY, 1441, &[]),
            rule(&format!("{KEY} me"), 5, &[]),
            rule(&format!("{KEY}\n"), 5, &[]),
            rule("", 5, &[]),
            rule(KEY, 5, &["example.org"]),
            rule(KEY, 5, &["*"]),
            rule(KEY, 5, &["!192.0.2.10"]),
            rule(KEY, 5, &["192.0.2.10\",command=\"x"]),
            rule(KEY, 5, &["192.0.2.10/32"]),
            rule(KEY, 5, &["0.0.0.0/0"]),
            rule(KEY, 5, &["192.0.2.0/24", "192.0.2.10"]),
        ] {
            assert!(
                matches!(no.check(), Err(super::super::PolicyError::Ssh { .. })),
                "{no:?}"
            );
        }
    }

    #[test]
    fn only_what_takes_access_away_applies_at_once() {
        let old = rule(KEY, 60, &["192.0.2.0/24", "198.51.100.7"]);
        // Shorter, and from fewer addresses.
        for new in [
            rule(KEY, 30, &["192.0.2.0/24", "198.51.100.7"]),
            rule(KEY, 60, &["198.51.100.7"]),
            rule(KEY, 60, &["192.0.2.10", "192.0.2.128/25"]),
            section(&json!(null)),
        ] {
            assert_eq!(old.in_force(&new), new);
        }
        let anywhere = rule(KEY, 60, &[]);
        assert_eq!(anywhere.in_force(&old), old, "naming addresses narrows");

        // Everything else waits, and what is in force meanwhile is what both allow.
        assert_eq!(old.in_force(&anywhere), old);
        assert_eq!(old.in_force(&rule(KEY, 90, &["198.51.0.0/16"])), {
            rule(KEY, 60, &["198.51.100.7"])
        });
        let none = section(&json!(null));
        assert_eq!(none.in_force(&old), none, "a new entry waits");
        assert_eq!(
            old.in_force(&rule(OTHER, 60, &["192.0.2.0/24"])),
            none,
            "another key waits, and the old one stops"
        );
        assert_eq!(
            old.in_force(&rule(KEY, 60, &["203.0.113.5"])),
            none,
            "no address in common isn't any address"
        );
    }

    #[test]
    fn a_policy_without_ssh_reads_as_before() {
        assert!(!section(&json!(null)).text().contains("ssh"));
    }

    #[test]
    fn a_document_is_checked_whole() {
        let s = rule(KEY, 30, &["192.0.2.10"]);
        assert_eq!(doc().check(&s), Ok(()));
        assert_eq!(VisitDoc::parse(&doc().text()), Ok(doc()));
        assert_eq!(
            VisitDoc::parse(&format!("{} ", doc().text())),
            Err(VisitError::Form)
        );
        let bad = |change: fn(&mut VisitDoc)| {
            let mut d = doc();
            change(&mut d);
            d.check(&s).unwrap_err().rule()
        };
        assert_eq!(bad(|d| d.v = 2), "bad_form");
        assert_eq!(bad(|d| d.uid = 0), "bad_form");
        assert_eq!(bad(|d| d.nonce = "ab".into()), "bad_form");
        assert_eq!(
            bad(|d| d.host = HostId::from_parts(1, [9; 10]).unwrap()),
            "policy_mismatch"
        );
        assert_eq!(bad(|d| d.key = "SHA256:x".into()), "policy_mismatch");
        assert_eq!(bad(|d| d.from.clear()), "policy_mismatch");
        assert_eq!(bad(|d| d.account = "other".into()), "account_not_allowed");
        assert_eq!(
            bad(|d| d.identity = IdentityId::from_parts(1, [9; 10]).unwrap()),
            "account_not_allowed"
        );
        assert_eq!(bad(|d| d.minutes = 31), "time_too_long");
        assert_eq!(bad(|d| d.minutes = 0), "time_too_long");
        assert_eq!(
            doc().check(&section(&json!(null))),
            Err(VisitError::Account)
        );
    }
}
